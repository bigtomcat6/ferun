//! Audit-log schema and secure JSONL writer.
//!
//! The public schema is intentionally small and versioned. Other Ferun
//! workers may rely on these names:
//!
//! ```json
//! {"schema":"ferun.audit/v1","ts_unix_ms":0,"command":"gc","action":"evict-unit",
//!  "status":"ok","path":"/target/debug/build/pkg/0123456789abcdef","bytes":123,
//!  "reason":"idle 8d; superseded by ...",
//!  "unit":{"stable_id":"...","package":"pkg","crate_name":"pkg",
//!          "layout":"modern","layout_hash":"0123456789abcdef",
//!          "artifact_paths":["/target/debug/build/pkg/0123456789abcdef/out/lib.rlib"]}}
//! ```
//!
//! Only operations that were actually attempted are written. Dry-run plans
//! exist only in stdout/JSON reports, never in the audit log.
//!
//! Automatic state creation revalidates pathname-to-held-directory identity
//! around every mkdir/open boundary and, on Linux, maps paths through
//! `/proc/self/mountinfo` so a bind alias cannot hide a write inside a
//! protected managed tree. A same-UID process able to rename directories or
//! change our mount namespace is still trusted; this code does not claim to
//! defend against a same-UID namespace adversary.

use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::ffi::{CString, OsStr};
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;

/// Stable audit schema identifier.
pub const AUDIT_SCHEMA: &str = "ferun.audit/v1";

/// The operation being recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditAction {
    /// Remove one complete modern build-unit directory.
    EvictUnit,
    /// Remove one complete incremental-compilation directory.
    EvictIncremental,
    /// Remove one verified CARGO_INCREMENTAL=0 loose codegen object.
    RemoveLooseObject,
    /// Clean a quarantine directory left by an interrupted earlier run.
    CleanupQuarantine,
    /// Replace one duplicate file with a same-volume CoW clone.
    DedupeClone,
}

/// Final status of an attempted operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditStatus {
    /// The operation completed and was revalidated.
    Ok,
    /// The operation was attempted and failed.
    Failed,
    /// The operation was deliberately not attempted after planning.
    Skipped,
}

/// The layout family that owned the affected bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnitLayout {
    /// Cargo 1.100+ build-dir layout (`build/<pkg>/<meta>`).
    Modern,
    /// Pre-1.100 target layout (`.fingerprint`, `deps`, `build`).
    Legacy,
    /// An `incremental/<crate>-<hash>` directory.
    Incremental,
    /// A loose codegen object in `deps/`.
    LooseObject,
}

/// Structured identity for a build unit or artifact group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitRef {
    /// Stable identity within the target layout. Does not depend on wall time.
    pub stable_id: String,
    /// Cargo package name when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    /// Cargo crate/target name when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crate_name: Option<String>,
    /// Layout classification.
    pub layout: UnitLayout,
    /// Cargo metadata/unit hash when it can be recovered from the path or
    /// fingerprint, never a content hash invented by Ferun.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layout_hash: Option<String>,
    /// Exact paths that belong to the old unit/group. These are the paths
    /// removed by a whole-unit operation or replaced by a dedupe operation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifact_paths: Vec<PathBuf>,
}

/// One JSONL record for one actually attempted operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    /// Always [`AUDIT_SCHEMA`].
    pub schema: String,
    /// Wall-clock time in Unix milliseconds.
    pub ts_unix_ms: u64,
    /// `gc` or `dedupe`.
    pub command: String,
    /// Operation family.
    pub action: AuditAction,
    /// Final operation status.
    pub status: AuditStatus,
    /// Primary path removed or replaced.
    pub path: PathBuf,
    /// Optional clone source for dedupe operations.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<PathBuf>,
    /// Logical bytes represented by the operation.
    pub bytes: u64,
    /// Estimated allocated blocks the operation expects to make reclaimable.
    /// Never a verified physical measurement, and always zero for failed or
    /// skipped operations.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub reclaimable_bytes: u64,
    /// Accounting basis for [`Self::reclaimable_bytes`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reclaim_basis: Option<String>,
    /// Human-readable rationale.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Error detail for failed operations.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Structured unit identity when the operation affected a Cargo unit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit: Option<UnitRef>,
}

impl AuditRecord {
    #[must_use]
    pub fn new(
        command: &str,
        action: AuditAction,
        status: AuditStatus,
        path: PathBuf,
        bytes: u64,
    ) -> Self {
        Self {
            schema: AUDIT_SCHEMA.to_owned(),
            ts_unix_ms: now_unix_ms(),
            command: command.to_owned(),
            action,
            status,
            path,
            source: None,
            bytes,
            reclaimable_bytes: 0,
            reclaim_basis: None,
            reason: None,
            error: None,
            unit: None,
        }
    }
}

/// A secure append-only audit log.
#[derive(Debug)]
pub struct AuditLog {
    file: File,
    path: PathBuf,
}

/// Audit-log creation failure.
#[derive(Debug)]
pub enum AuditError {
    Io { path: PathBuf, source: io::Error },
    Insecure { path: PathBuf, reason: String },
    NotOutsideTarget { path: PathBuf },
    DefaultPath { source: io::Error },
}

impl std::fmt::Display for AuditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(f, "cannot open audit log {}: {source}", path.display())
            }
            Self::Insecure { path, reason } => {
                write!(
                    f,
                    "refusing insecure audit log {}: {reason}",
                    path.display()
                )
            }
            Self::NotOutsideTarget { path } => write!(
                f,
                "refusing audit log {}: it is inside a protected managed path",
                path.display()
            ),
            Self::DefaultPath { source } => {
                write!(f, "cannot resolve trusted default audit path: {source}")
            }
        }
    }
}

impl std::error::Error for AuditError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } | Self::DefaultPath { source } => Some(source),
            _ => None,
        }
    }
}

impl AuditLog {
    /// Open an explicit audit log by path.
    ///
    /// This is a thin alias for [`Self::open_explicit`]. The caller must
    /// authorize the path. Its parent directory must already exist and is
    /// never created or chmodded, even when the spelling is exactly the
    /// account-derived default candidate. [`Self::open_default`] is the only
    /// automatic entry point that may create missing standard state
    /// components. Every parent must resolve outside every protected path. On
    /// Unix the path is resolved handle-relative without following symlinks in
    /// any ancestor or the final component. A preexisting rejected path is
    /// never written to, truncated, or otherwise mutated.
    ///
    /// An existing file must be a regular single-link file owned by the
    /// current effective user with no group/other permissions or extended ACL.
    /// A new file is created exclusively with mode 0600 and checked for
    /// inherited ACLs before use. Platforms without an equivalent
    /// trustworthy handle/ACL check refuse rather than fall back to pathname
    /// checks.
    pub fn open(path: &Path, target_dirs: &[PathBuf]) -> Result<Self, AuditError> {
        Self::open_explicit(path, target_dirs)
    }

    /// Open an explicit (CLI or TOML) audit destination.
    ///
    /// Explicit destinations are never created, even when their spelling is
    /// exactly the platform default path. Their parent must already exist and
    /// pass the same ownership, mode, no-symlink, ACL, identity, and protected
    /// path checks as any other explicit audit file.
    pub fn open_explicit(path: &Path, protected_paths: &[PathBuf]) -> Result<Self, AuditError> {
        validate_raw_path(path)?;
        #[cfg(unix)]
        {
            open_explicit_unix(path, protected_paths)
        }
        #[cfg(not(unix))]
        {
            let _ = protected_paths;
            Err(AuditError::Insecure {
                path: path.to_path_buf(),
                reason: "secure audit-log open is not implemented on this platform".to_owned(),
            })
        }
    }

    /// Open the automatic, account-derived audit destination.
    ///
    /// On Unix this is the only entry point that may create missing standard
    /// state components. It resolves the trusted account path, verifies it is
    /// outside the complete protected root set, creates only missing state
    /// directories by verified handle, and opens the log through the final
    /// verified directory descriptor without a pathname canonicalization
    /// round-trip.
    pub fn open_default(protected_paths: &[PathBuf]) -> Result<Self, AuditError> {
        let path = default_audit_path().map_err(|source| AuditError::DefaultPath { source })?;
        validate_raw_path(&path)?;
        #[cfg(unix)]
        {
            open_default_unix(&path, protected_paths, None)
        }
        #[cfg(not(unix))]
        {
            let _ = protected_paths;
            let _ = path;
            Err(AuditError::Insecure {
                path: PathBuf::from("<default>"),
                reason: "secure audit-log open is not implemented on this platform".to_owned(),
            })
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append one record and flush it before returning.
    pub fn write(&mut self, record: &AuditRecord) -> io::Result<()> {
        let mut line = serde_json::to_vec(record)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        line.push(b'\n');
        self.file.write_all(&line)?;
        self.file.flush()
    }
}

// Components/normalization silently erase some terminal directory spellings.
// Never turn one of those (or a symlink followed by `..`) into a file name.
pub(crate) fn validate_raw_path(path: &Path) -> Result<(), AuditError> {
    let bytes = path.as_os_str().as_encoded_bytes();
    let separator = |byte| byte == b'/' || (cfg!(windows) && byte == b'\\');
    let reason = if path.file_name().is_none() {
        "audit requires a file path, not a directory"
    } else if path.components().any(|part| part == Component::ParentDir) {
        "audit path must not contain '..'"
    } else if bytes.contains(&0)
        || (cfg!(unix) && bytes.starts_with(b"//"))
        || bytes.last().copied().is_some_and(separator)
        || bytes.ends_with(b".") && bytes.iter().rev().nth(1).copied().is_some_and(separator)
    {
        "ambiguous audit file path"
    } else {
        return Ok(());
    };
    Err(AuditError::Insecure {
        path: path.to_path_buf(),
        reason: reason.to_owned(),
    })
}

/// Resolve the trusted platform default audit path.
///
/// The path is derived from the effective account record (or the Windows
/// LocalAppData known folder), never from `HOME`, `FERUN_STATE_DIR`, or
/// `XDG_STATE_HOME`. This function itself is read-only: it performs no
/// filesystem mutation, so previews may resolve it safely.
/// [`AuditLog::open_default`] recognizes this exact candidate and, on Unix,
/// securely creates only the missing standard state components immediately
/// before opening the log. Windows resolves the path but deliberately refuses
/// the open until a native DACL-equivalent audit writer is implemented.
pub fn default_audit_path() -> io::Result<PathBuf> {
    crate::audit_state::default_audit_path().map_err(io::Error::other)
}

/// Current Unix time in milliseconds.
#[must_use]
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

#[cfg(unix)]
fn open_explicit_unix(path: &Path, protected_paths: &[PathBuf]) -> Result<AuditLog, AuditError> {
    use std::os::unix::fs::MetadataExt;

    let normalized = std::path::absolute(path).map_err(|source| AuditError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let (requested_parent, file_name) =
        split_parent_name(&normalized).ok_or_else(|| AuditError::Insecure {
            path: normalized.clone(),
            reason: "audit path has no parent directory".to_owned(),
        })?;
    let protected = ProtectedSet::new(protected_paths)?;
    protected.ensure_path_outside(&normalized, false)?;

    // Explicit destinations keep the established parent-must-exist contract.
    // Canonicalization is only for opening the existing parent; it never
    // creates a missing component, even when the spelling equals the platform
    // default candidate.
    let canonical_parent = fs::canonicalize(requested_parent).map_err(|source| AuditError::Io {
        path: requested_parent.to_path_buf(),
        source,
    })?;
    if !canonical_parent.is_dir() {
        return Err(AuditError::Insecure {
            path: normalized,
            reason: "audit parent is not a directory".to_owned(),
        });
    }
    let expected_parent_meta =
        fs::metadata(&canonical_parent).map_err(|source| AuditError::Io {
            path: canonical_parent.clone(),
            source,
        })?;
    let parent_fd = open_parent_no_follow(&canonical_parent).map_err(|source| AuditError::Io {
        path: canonical_parent.clone(),
        source,
    })?;
    validate_parent_handle(&normalized, &parent_fd)?;
    let parent_meta = parent_fd.metadata().map_err(|source| AuditError::Io {
        path: canonical_parent.clone(),
        source,
    })?;
    if expected_parent_meta.dev() != parent_meta.dev()
        || expected_parent_meta.ino() != parent_meta.ino()
    {
        return Err(AuditError::Insecure {
            path: normalized,
            reason: "audit parent changed while opening".to_owned(),
        });
    }
    protected.ensure_dir_outside(&canonical_parent, &parent_fd, false)?;

    finish_audit_file(
        parent_fd,
        &canonical_parent,
        &normalized,
        file_name,
        &protected,
    )
}

#[cfg(unix)]
fn open_default_unix(
    path: &Path,
    protected_paths: &[PathBuf],
    injected_home: Option<&Path>,
) -> Result<AuditLog, AuditError> {
    let normalized = std::path::absolute(path).map_err(|source| AuditError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let (_requested_parent, file_name) =
        split_parent_name(&normalized).ok_or_else(|| AuditError::Insecure {
            path: normalized.clone(),
            reason: "audit path has no parent directory".to_owned(),
        })?;
    let home = match injected_home {
        Some(home) => home.to_path_buf(),
        None => crate::audit_state::account_home().map_err(|error| AuditError::DefaultPath {
            source: io::Error::other(error.to_string()),
        })?,
    };
    let expected =
        crate::audit_state::default_audit_path_for_account_home(&home).map_err(|error| {
            AuditError::DefaultPath {
                source: io::Error::other(error.to_string()),
            }
        })?;
    if normalize_lexical(&expected) != normalized {
        return Err(AuditError::Insecure {
            path: normalized,
            reason: "automatic audit path is not the trusted account default".to_owned(),
        });
    }

    let protected = ProtectedSet::new(protected_paths)?;
    protected.ensure_path_outside(&normalized, false)?;
    let (parent_fd, parent_path) = prepare_default_state_parent(&normalized, &home, &protected)?;
    finish_audit_file(parent_fd, &parent_path, &normalized, file_name, &protected)
}

#[cfg(all(unix, test))]
fn open_default_in_account_home(
    home: &Path,
    protected_paths: &[PathBuf],
) -> Result<AuditLog, AuditError> {
    let path = crate::audit_state::default_audit_path_for_account_home(home).map_err(|error| {
        AuditError::DefaultPath {
            source: io::Error::other(error.to_string()),
        }
    })?;
    open_default_unix(&path, protected_paths, Some(home))
}

/// Open the audit file relative to a verified directory descriptor.
///
/// The descriptor is the authority. The intended pathname is compared with
/// the held descriptor immediately before every mkdir/open boundary, and the
/// file is opened relative to the descriptor rather than by reopening a
/// canonicalized pathname.
#[cfg(unix)]
fn finish_audit_file(
    parent_fd: File,
    parent_path: &Path,
    normalized: &Path,
    file_name: &OsStr,
    protected: &ProtectedSet,
) -> Result<AuditLog, AuditError> {
    use std::os::unix::fs::MetadataExt;

    verify_path_identity(parent_path, &parent_fd)?;
    validate_parent_handle(normalized, &parent_fd)?;
    protected.ensure_dir_outside(parent_path, &parent_fd, false)?;
    protected.ensure_path_outside(normalized, false)?;
    let parent_before = parent_fd.metadata().map_err(|source| AuditError::Io {
        path: parent_path.to_path_buf(),
        source,
    })?;

    let name_c = c_string(file_name).map_err(|_| AuditError::Insecure {
        path: normalized.to_path_buf(),
        reason: "audit filename contains a NUL byte".to_owned(),
    })?;

    // Inspect the final component without following it before opening. This
    // rejects FIFOs, devices, directories, symlinks, hardlinks, and unsafe
    // modes without ever blocking or touching the rejected object.
    let existing_stat = match stat_at(parent_fd.as_raw_fd(), &name_c) {
        Ok(stat) => stat,
        Err(source) => {
            return Err(AuditError::Io {
                path: normalized.to_path_buf(),
                source,
            });
        }
    };
    let mut created = false;
    let file = if let Some(existing_stat) = existing_stat {
        validate_existing_audit_stat(normalized, &existing_stat)?;
        verify_path_identity(parent_path, &parent_fd)?;
        let existing_fd = unsafe {
            libc::openat(
                parent_fd.as_raw_fd(),
                name_c.as_ptr(),
                libc::O_WRONLY
                    | libc::O_APPEND
                    | libc::O_CLOEXEC
                    | libc::O_NOFOLLOW
                    | libc::O_NONBLOCK,
            )
        };
        if existing_fd < 0 {
            return Err(AuditError::Io {
                path: normalized.to_path_buf(),
                source: io::Error::last_os_error(),
            });
        }
        // SAFETY: openat returned a fresh descriptor uniquely owned here.
        let file = unsafe { File::from_raw_fd(existing_fd) };
        let meta = file.metadata().map_err(|source| AuditError::Io {
            path: normalized.to_path_buf(),
            source,
        })?;
        if meta.dev() != stat_dev(&existing_stat) || meta.ino() != stat_ino(&existing_stat) {
            return Err(AuditError::Insecure {
                path: normalized.to_path_buf(),
                reason: "audit file changed while opening".to_owned(),
            });
        }
        validate_existing_audit_file(normalized, &meta)?;
        file
    } else {
        verify_path_identity(parent_path, &parent_fd)?;
        // Create the file exclusively with mode 0600. O_EXCL guarantees we do
        // not race with another creator, and O_NONBLOCK keeps us from hanging
        // if something else replaces the name with a FIFO between our check
        // and the create.
        let created_fd = unsafe {
            libc::openat(
                parent_fd.as_raw_fd(),
                name_c.as_ptr(),
                libc::O_WRONLY
                    | libc::O_APPEND
                    | libc::O_CREAT
                    | libc::O_EXCL
                    | libc::O_CLOEXEC
                    | libc::O_NOFOLLOW
                    | libc::O_NONBLOCK,
                0o600,
            )
        };
        if created_fd < 0 {
            return Err(AuditError::Io {
                path: normalized.to_path_buf(),
                source: io::Error::last_os_error(),
            });
        }
        // SAFETY: created_fd is a freshly owned descriptor.
        let file = unsafe { File::from_raw_fd(created_fd) };
        created = true;
        // A file descriptor created by O_EXCL names our inode, so normalizing
        // only that descriptor cannot chmod a replacement path entry.
        if unsafe { libc::fchmod(created_fd, 0o600) } != 0 {
            let source = io::Error::last_os_error();
            remove_if_same(parent_fd.as_raw_fd(), &name_c, &file);
            return Err(AuditError::Io {
                path: normalized.to_path_buf(),
                source,
            });
        }
        let meta = file.metadata().map_err(|source| AuditError::Io {
            path: normalized.to_path_buf(),
            source,
        })?;
        if !meta.is_file() || meta.nlink() != 1 {
            // Something replaced the name between our exclusive create and the
            // metadata check. Remove only our exact inode and refuse.
            remove_if_same(parent_fd.as_raw_fd(), &name_c, &file);
            return Err(AuditError::Insecure {
                path: normalized.to_path_buf(),
                reason: "newly created audit entry is not a regular single-link file".to_owned(),
            });
        }
        if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
            remove_if_same(parent_fd.as_raw_fd(), &name_c, &file);
            return Err(AuditError::Insecure {
                path: normalized.to_path_buf(),
                reason: "newly created audit file has unexpected ownership or permissions"
                    .to_owned(),
            });
        }
        file
    };

    // Re-check both identities after opening the file. A concurrent rename of
    // the parent would otherwise let us write into a moved (possibly
    // protected) directory while holding a stale descriptor.
    let parent_after = parent_fd.metadata().map_err(|source| AuditError::Io {
        path: parent_path.to_path_buf(),
        source,
    })?;
    if parent_after.dev() != parent_before.dev() || parent_after.ino() != parent_before.ino() {
        if created {
            // Do not leave a new empty file behind when the parent race was
            // detected after creation. Remove only the exact inode we created.
            remove_if_same(parent_fd.as_raw_fd(), &name_c, &file);
        }
        return Err(AuditError::Insecure {
            path: normalized.to_path_buf(),
            reason: "audit parent changed during open".to_owned(),
        });
    }
    if let Err(error) = verify_path_identity(parent_path, &parent_fd) {
        if created {
            remove_if_same(parent_fd.as_raw_fd(), &name_c, &file);
        }
        return Err(error);
    }
    let file_after = file.metadata().map_err(|source| AuditError::Io {
        path: normalized.to_path_buf(),
        source,
    })?;
    let file_path_meta =
        stat_at(parent_fd.as_raw_fd(), &name_c).map_err(|source| AuditError::Io {
            path: normalized.to_path_buf(),
            source,
        })?;
    let Some(file_path_meta) = file_path_meta else {
        return Err(AuditError::Insecure {
            path: normalized.to_path_buf(),
            reason: "audit file disappeared during open".to_owned(),
        });
    };
    if stat_dev(&file_path_meta) != file_after.dev()
        || stat_ino(&file_path_meta) != file_after.ino()
    {
        return Err(AuditError::Insecure {
            path: normalized.to_path_buf(),
            reason: "audit file was replaced during open".to_owned(),
        });
    }
    if let Err(error) = validate_existing_audit_file(normalized, &file_after).and_then(|()| {
        require_no_extended_acl(&file).map_err(|error| AuditError::Insecure {
            path: normalized.to_path_buf(),
            reason: error.to_string(),
        })
    }) {
        if created {
            remove_if_same(parent_fd.as_raw_fd(), &name_c, &file);
        }
        return Err(error);
    }

    Ok(AuditLog {
        file,
        path: normalized.to_path_buf(),
    })
}

#[cfg(unix)]
fn validate_parent_handle(path: &Path, parent: &File) -> Result<(), AuditError> {
    use std::os::unix::fs::MetadataExt;

    let metadata = parent.metadata().map_err(|source| AuditError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_dir() {
        return Err(AuditError::Insecure {
            path: path.to_path_buf(),
            reason: "audit parent is not a directory".to_owned(),
        });
    }
    if metadata.uid() != unsafe { libc::geteuid() } {
        return Err(AuditError::Insecure {
            path: path.to_path_buf(),
            reason: "audit parent is not owned by the current user".to_owned(),
        });
    }
    if metadata.mode() & 0o022 != 0 {
        return Err(AuditError::Insecure {
            path: path.to_path_buf(),
            reason: "audit parent is writable by group or other".to_owned(),
        });
    }
    Ok(())
}

#[cfg(unix)]
fn verify_path_identity(path: &Path, file: &File) -> Result<(), AuditError> {
    use std::os::unix::fs::MetadataExt;

    let held = file.metadata().map_err(|source| AuditError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let named = fs::symlink_metadata(path).map_err(|source| AuditError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if named.file_type().is_symlink() || named.dev() != held.dev() || named.ino() != held.ino() {
        return Err(AuditError::Insecure {
            path: path.to_path_buf(),
            reason: "intended pathname no longer names the verified directory".to_owned(),
        });
    }
    Ok(())
}

#[cfg(unix)]
struct ProtectedEntry {
    path: PathBuf,
    id: Option<(u64, u64)>,
}

#[cfg(unix)]
struct ProtectedSet {
    entries: Vec<ProtectedEntry>,
}

#[cfg(unix)]
impl ProtectedSet {
    fn new(paths: &[PathBuf]) -> Result<Self, AuditError> {
        use std::os::unix::fs::MetadataExt;

        let mut entries = Vec::with_capacity(paths.len());
        for path in paths {
            let (path, metadata) =
                resolve_with_missing_suffix(path).map_err(|source| AuditError::Insecure {
                    path: path.clone(),
                    reason: format!("cannot resolve protected managed path: {source}"),
                })?;
            entries.push(ProtectedEntry {
                path,
                id: metadata.map(|metadata| (metadata.dev(), metadata.ino())),
            });
        }
        Ok(Self { entries })
    }

    fn ensure_path_outside(
        &self,
        path: &Path,
        include_descendants: bool,
    ) -> Result<(), AuditError> {
        let normalized = normalize_lexical(path);
        for entry in &self.entries {
            if normalized.starts_with(&entry.path)
                || (include_descendants && entry.path.starts_with(&normalized))
            {
                return Err(AuditError::NotOutsideTarget {
                    path: path.to_path_buf(),
                });
            }
        }
        #[cfg(target_os = "linux")]
        {
            let (canonical, _) = resolve_with_missing_suffix(&normalized)
                .map_err(|source| mount_topology_error(path, source))?;
            ensure_mount_outside(
                fs::read("/proc/self/mountinfo"),
                &canonical,
                self.entries.iter().map(|entry| entry.path.as_path()),
                include_descendants,
            )?;
        }
        Ok(())
    }

    fn ensure_dir_outside(
        &self,
        path: &Path,
        file: &File,
        include_descendants: bool,
    ) -> Result<(), AuditError> {
        use std::os::unix::fs::MetadataExt;

        let metadata = file.metadata().map_err(|source| AuditError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if self
            .entries
            .iter()
            .any(|entry| entry.id == Some((metadata.dev(), metadata.ino())))
        {
            return Err(AuditError::NotOutsideTarget {
                path: path.to_path_buf(),
            });
        }
        self.ensure_path_outside(path, include_descendants)
    }
}

#[cfg(unix)]
fn resolve_with_missing_suffix(path: &Path) -> io::Result<(PathBuf, Option<fs::Metadata>)> {
    // Strip trailing separators before lstat, so `dangling/` doesn't look
    // like a missing directory. Components preserve `..` for the lookup.
    let spelling = path.as_os_str().as_bytes();
    let requires_directory = spelling.ends_with(b"/") || spelling.ends_with(b"/.");
    let absolute: PathBuf = std::path::absolute(path)?.components().collect();
    let mut existing = absolute.as_path();
    let mut missing = Vec::new();
    loop {
        match fs::symlink_metadata(existing) {
            Ok(_) => break,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let (Some(parent), Some(name)) = (existing.parent(), existing.file_name()) else {
                    return Err(error);
                };
                missing.push(name);
                existing = parent;
            }
            Err(error) => return Err(error),
        }
    }
    // lstat stops at a dangling symlink too; canonicalization must succeed
    // here, or the location of the missing suffix is not proven.
    let mut canonical = fs::canonicalize(existing)?;
    let metadata = fs::metadata(&canonical)?;
    if !metadata.is_dir() && (requires_directory || !missing.is_empty()) {
        return Err(io::ErrorKind::NotADirectory.into());
    }
    if missing.is_empty() {
        return Ok((canonical, Some(metadata)));
    }
    canonical.extend(missing.into_iter().rev());
    Ok((canonical, None))
}

#[cfg(all(unix, any(target_os = "linux", test)))]
fn mount_field_path(field: &[u8]) -> Option<PathBuf> {
    let mut out = Vec::with_capacity(field.len());
    let mut rest = field;
    while let Some((&byte, tail)) = rest.split_first() {
        if byte == b'\\' {
            let decoded = match tail.get(..3)? {
                b"011" => b'\t',
                b"012" => b'\n',
                b"040" => b' ',
                b"134" => b'\\',
                _ => return None,
            };
            out.push(decoded);
            rest = &tail[3..];
        } else {
            out.push(byte);
            rest = tail;
        }
    }
    let path = Path::new(OsStr::from_bytes(&out));
    (path.is_absolute()
        && !out.contains(&0)
        && normalize_lexical(path).as_os_str() == path.as_os_str())
    .then(|| path.to_path_buf())
}

#[cfg(all(unix, any(target_os = "linux", test)))]
struct MountRegion {
    superblock: (u32, u32),
    root: PathBuf,
    mountpoint: PathBuf,
}

#[cfg(all(unix, any(target_os = "linux", test)))]
fn parse_mountinfo(mountinfo: &[u8]) -> Option<Vec<MountRegion>> {
    let mut ids = std::collections::HashSet::new();
    let number = |field: &[u8]| std::str::from_utf8(field).ok()?.parse::<u32>().ok();
    mountinfo
        .strip_suffix(b"\n")?
        .split(|byte| *byte == b'\n')
        .map(|line| {
            let fields: Vec<&[u8]> = line.split(|byte| *byte == b' ').collect();
            let [id, parent, device, root, mountpoint, _, tail @ ..] = fields.as_slice() else {
                return None;
            };
            if !ids.insert(number(id)?) || fields.iter().any(|field| field.is_empty()) {
                return None;
            }
            number(parent)?;
            let separator = tail.iter().position(|field| *field == b"-")?;
            if tail.len() != separator + 4 {
                return None;
            }
            let colon = device.iter().position(|&byte| byte == b':')?;
            Some(MountRegion {
                superblock: (number(&device[..colon])?, number(&device[colon + 1..])?),
                root: mount_field_path(root)?,
                mountpoint: mount_field_path(mountpoint)?,
            })
        })
        .collect()
}

#[cfg(all(unix, any(target_os = "linux", test)))]
impl MountRegion {
    fn backing(&self, path: &Path, include_mounts_below: bool) -> Option<PathBuf> {
        if let Ok(suffix) = path.strip_prefix(&self.mountpoint) {
            Some(self.root.join(suffix))
        } else if include_mounts_below && self.mountpoint.starts_with(path) {
            Some(self.root.clone())
        } else {
            None
        }
    }
}

#[cfg(all(unix, any(target_os = "linux", test)))]
fn mount_topology_error(path: &Path, source: io::Error) -> AuditError {
    AuditError::Insecure {
        path: path.to_path_buf(),
        reason: format!("cannot verify mount topology: {source}"),
    }
}

#[cfg(all(unix, any(target_os = "linux", test)))]
pub(crate) struct MountBacking(Vec<MountRegion>);

#[cfg(all(unix, any(target_os = "linux", test)))]
impl MountBacking {
    #[cfg(target_os = "linux")]
    pub(crate) fn current() -> io::Result<Self> {
        Self::parse(&fs::read("/proc/self/mountinfo")?)
    }

    fn parse(mountinfo: &[u8]) -> io::Result<Self> {
        parse_mountinfo(mountinfo)
            .filter(|mounts| {
                mounts
                    .iter()
                    .any(|mount| mount.mountpoint == Path::new("/"))
            })
            .map(Self)
            .ok_or_else(|| io::Error::other("incomplete mountinfo"))
    }

    /// Compare absolute, resolved paths, including mounts reached below `tree`.
    pub(crate) fn contains_path(&self, tree: &Path, path: &Path) -> bool {
        // A bind has a different mount ID but keeps the same superblock and
        // filesystem-relative coordinates. Keep covered mounts too: their
        // backing may still be accessible through another bind.
        self.0.iter().any(|mount| {
            mount.backing(path, false).is_some_and(|backing| {
                self.0.iter().any(|other| {
                    mount.superblock == other.superblock
                        && other
                            .backing(tree, true)
                            .is_some_and(|root| backing.starts_with(root))
                })
            })
        })
    }
}

#[cfg(all(unix, any(target_os = "linux", test)))]
fn ensure_mount_outside<'a>(
    mountinfo: io::Result<impl AsRef<[u8]>>,
    path: &Path,
    protected: impl Iterator<Item = &'a Path>,
    include_descendants: bool,
) -> Result<(), AuditError> {
    let mountinfo = mountinfo.map_err(|source| mount_topology_error(path, source))?;
    let mounts = MountBacking::parse(mountinfo.as_ref())
        .map_err(|source| mount_topology_error(path, source))?;
    for root in protected {
        if mounts.contains_path(root, path)
            || (include_descendants && mounts.contains_path(path, root))
        {
            return Err(AuditError::NotOutsideTarget {
                path: path.to_path_buf(),
            });
        }
    }
    Ok(())
}

#[cfg(unix)]
fn open_dir_at(dir_fd: std::os::fd::RawFd, name: &CString) -> io::Result<File> {
    // SAFETY: name is NUL-terminated and relative to the open directory
    // descriptor. O_NOFOLLOW refuses a component swapped for a symlink.
    let fd = unsafe {
        libc::openat(
            dir_fd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: fd is a fresh descriptor uniquely owned here.
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

#[cfg(unix)]
fn validate_state_dir_handle(path: &Path, file: &File, created: bool) -> Result<(), AuditError> {
    use std::os::unix::fs::MetadataExt;

    let metadata = file.metadata().map_err(|source| AuditError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_dir() {
        return Err(AuditError::Insecure {
            path: path.to_path_buf(),
            reason: "state component is not a directory".to_owned(),
        });
    }
    if metadata.uid() != unsafe { libc::geteuid() } {
        return Err(AuditError::Insecure {
            path: path.to_path_buf(),
            reason: "state directory is not owned by the current user".to_owned(),
        });
    }
    if created {
        if metadata.mode() & 0o7777 != 0o700 {
            return Err(AuditError::Insecure {
                path: path.to_path_buf(),
                reason: "newly created state directory is not exactly mode 0700".to_owned(),
            });
        }
    } else if metadata.mode() & 0o022 != 0 {
        return Err(AuditError::Insecure {
            path: path.to_path_buf(),
            reason: "state directory is writable by group or other".to_owned(),
        });
    }
    require_no_granting_state_acl(file).map_err(|error| AuditError::Insecure {
        path: path.to_path_buf(),
        reason: error.to_string(),
    })?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn require_no_granting_state_acl(file: &File) -> io::Result<()> {
    unsafe extern "C" {
        fn acl_get_fd_np(fd: libc::c_int, acl_type: libc::c_int) -> *mut libc::c_void;
        fn acl_to_text(acl: *mut libc::c_void, length: *mut libc::ssize_t) -> *mut libc::c_char;
        fn acl_free(acl: *mut libc::c_void) -> libc::c_int;
    }
    const ACL_TYPE_EXTENDED: libc::c_int = 0x100; // <sys/acl.h>

    // SAFETY: acl_get_fd_np only reads the descriptor and returns either a
    // live ACL object or null.
    let acl = unsafe { acl_get_fd_np(file.as_raw_fd(), ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENOENT) {
            return Ok(());
        }
        return Err(io::Error::other(format!(
            "cannot inspect state-directory ACL: {error}"
        )));
    }
    let mut length: libc::ssize_t = 0;
    // SAFETY: acl is live and length points at writable storage.
    let text = unsafe { acl_to_text(acl, &mut length) };
    if text.is_null() || length < 0 {
        let error = io::Error::last_os_error();
        // SAFETY: acl was returned live by acl_get_fd_np and is released once.
        unsafe { acl_free(acl) };
        return Err(io::Error::other(format!(
            "cannot inspect state-directory ACL: {error}"
        )));
    }
    // SAFETY: acl_to_text reports `length` initialized bytes at `text`.
    let bytes = unsafe { std::slice::from_raw_parts(text.cast::<u8>(), length as usize) };
    // Darwin's canonical text is `tag:qualifier:perms:allow:rights`; the
    // `ls -le` form separates the same fields with spaces. Treat any `allow`
    // field as a possible grant outside the mode bits rather than trying to
    // model every ACL right here.
    let has_grant = String::from_utf8_lossy(bytes).lines().any(|line| {
        line.split(|byte: char| byte == ':' || byte.is_ascii_whitespace())
            .any(|field| field == "allow")
    });
    // SAFETY: both objects were allocated by the ACL API and are released once.
    unsafe {
        acl_free(text.cast());
        acl_free(acl);
    }
    if has_grant {
        return Err(io::Error::other(
            "state directory has an ACL entry that grants access",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn require_no_granting_state_acl(file: &File) -> io::Result<()> {
    // Any POSIX access ACL can add a grant outside the mode bits. Refuse it
    // rather than adopting a directory whose effective access we cannot bound.
    require_no_extended_acl(file)
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn require_no_granting_state_acl(_file: &File) -> io::Result<()> {
    Err(io::Error::other(
        "cannot verify state-directory ACLs on this platform",
    ))
}

#[cfg(target_os = "linux")]
fn require_no_default_state_acl(file: &File) -> io::Result<()> {
    let fd = file.as_raw_fd();
    // A POSIX default ACL can grant access to a child created after the parent
    // access-ACL check. Refuse it before the first mkdir rather than relying on
    // the child's inherited access ACL being noticed afterwards.
    let size = unsafe {
        libc::fgetxattr(
            fd,
            c"system.posix_acl_default".as_ptr(),
            std::ptr::null_mut(),
            0,
        )
    };
    if size >= 0 {
        return Err(io::Error::other("state directory has a POSIX default ACL"));
    }
    let error = io::Error::last_os_error();
    if matches!(error.raw_os_error(), Some(libc::ENODATA | libc::EOPNOTSUPP)) {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "cannot inspect state-directory default ACL: {error}"
    )))
}

#[cfg(all(unix, not(target_os = "linux")))]
fn require_no_default_state_acl(_file: &File) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn prepare_default_state_parent(
    path: &Path,
    account_home: &Path,
    protected: &ProtectedSet,
) -> Result<(File, PathBuf), AuditError> {
    let parent = path.parent().ok_or_else(|| AuditError::Insecure {
        path: path.to_path_buf(),
        reason: "audit path has no parent directory".to_owned(),
    })?;
    let home = normalize_lexical(account_home);
    let parent = normalize_lexical(parent);
    let relative = parent
        .strip_prefix(&home)
        .map_err(|_| AuditError::Insecure {
            path: path.to_path_buf(),
            reason: "default state path is not below the account home".to_owned(),
        })?;
    if relative.as_os_str().is_empty() {
        return Err(AuditError::Insecure {
            path: path.to_path_buf(),
            reason: "default state path has no state components".to_owned(),
        });
    }

    // Preflight the complete intended state path, including mount aliases,
    // before the first mkdir. Exclusions and skipped/uninventoried roots are
    // already represented in the protected set by the caller.
    protected.ensure_path_outside(&parent, true)?;
    let home_file = open_parent_no_follow(&home).map_err(|source| AuditError::Io {
        path: home.clone(),
        source,
    })?;
    validate_state_dir_handle(&home, &home_file, false)?;
    verify_path_identity(&home, &home_file)?;
    protected.ensure_dir_outside(&home, &home_file, false)?;

    let mut current = home_file;
    let mut current_path = home;
    for component in relative.components() {
        let Component::Normal(name) = component else {
            return Err(AuditError::Insecure {
                path: path.to_path_buf(),
                reason: "default state path contains a non-normal component".to_owned(),
            });
        };
        let name_c = c_string(name).map_err(|_| AuditError::Insecure {
            path: path.to_path_buf(),
            reason: "default state component is not a valid C string".to_owned(),
        })?;
        let next_path = current_path.join(name);

        verify_path_identity(&current_path, &current)?;
        protected.ensure_dir_outside(&current_path, &current, false)?;
        // The shared account/state ancestors need only be outside protected
        // paths. Only the actual Ferun directory must not contain one either.
        let is_ferun_subtree = next_path == parent;
        protected.ensure_path_outside(&next_path, is_ferun_subtree)?;

        let (next, created) = match open_dir_at(current.as_raw_fd(), &name_c) {
            Ok(file) => (file, false),
            Err(source) if source.raw_os_error() == Some(libc::ENOENT) => {
                // #4: check the parent's default ACL before creating a child.
                require_no_default_state_acl(&current).map_err(|error| AuditError::Insecure {
                    path: next_path.clone(),
                    reason: error.to_string(),
                })?;
                // Revalidate the intended parent and protected-path decision
                // immediately before the first/next write.
                verify_path_identity(&current_path, &current)?;
                protected.ensure_path_outside(&next_path, is_ferun_subtree)?;
                // mkdirat's mode is filtered by the process umask. We refuse
                // any resulting mode other than exactly 0700 below instead of
                // chmodding a name that may have been replaced after mkdirat.
                let rc = unsafe { libc::mkdirat(current.as_raw_fd(), name_c.as_ptr(), 0o700) };
                if rc != 0 {
                    let source = io::Error::last_os_error();
                    if source.raw_os_error() != Some(libc::EEXIST) {
                        return Err(AuditError::Io {
                            path: next_path,
                            source,
                        });
                    }
                    let file = open_dir_at(current.as_raw_fd(), &name_c).map_err(|source| {
                        AuditError::Io {
                            path: next_path.clone(),
                            source,
                        }
                    })?;
                    (file, false)
                } else {
                    let file = open_dir_at(current.as_raw_fd(), &name_c).map_err(|source| {
                        AuditError::Io {
                            path: next_path.clone(),
                            source,
                        }
                    })?;
                    (file, true)
                }
            }
            Err(source) => {
                return Err(match source.raw_os_error() {
                    Some(libc::ELOOP | libc::ENOTDIR) => AuditError::Insecure {
                        path: next_path,
                        reason: "state component is a symlink or not a directory".to_owned(),
                    },
                    _ => AuditError::Io {
                        path: next_path,
                        source,
                    },
                });
            }
        };
        validate_state_dir_handle(&next_path, &next, created)?;
        verify_path_identity(&next_path, &next)?;
        protected.ensure_dir_outside(&next_path, &next, is_ferun_subtree)?;
        current = next;
        current_path = next_path;
    }
    verify_path_identity(&current_path, &current)?;
    Ok((current, current_path))
}

#[cfg(target_os = "macos")]
fn require_no_extended_acl(file: &File) -> io::Result<()> {
    unsafe extern "C" {
        fn acl_get_fd_np(fd: libc::c_int, acl_type: libc::c_int) -> *mut libc::c_void;
        fn acl_free(acl: *mut libc::c_void) -> libc::c_int;
    }
    const ACL_TYPE_EXTENDED: libc::c_int = 0x100; // <sys/acl.h>
    // A Darwin ACL can grant access independently of the mode. Only ENOENT
    // from the handle query is evidence that this inode has no stored ACL.
    let acl = unsafe { acl_get_fd_np(file.as_raw_fd(), ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENOENT) {
            return Ok(());
        }
        return Err(io::Error::other(format!(
            "cannot inspect audit ACL: {error}"
        )));
    }
    unsafe { acl_free(acl) };
    Err(io::Error::other("audit file has an extended ACL"))
}

#[cfg(target_os = "linux")]
fn require_no_extended_acl(file: &File) -> io::Result<()> {
    let fd = file.as_raw_fd();
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(fd, stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // Only trust the POSIX ACL/mode contract on known local filesystems.
    // Remote and opaque filesystems can provide ACLs outside that contract.
    if !matches!(
        unsafe { stat.assume_init() }.f_type as u64,
        0xef53 | 0x58465342 | 0x9123683e | 0x2fc12fc1 | 0x01021994 | 0x794c7630
    ) {
        return Err(io::Error::other(
            "cannot verify audit ACL semantics on this filesystem",
        ));
    }
    let size = unsafe {
        libc::fgetxattr(
            fd,
            c"system.posix_acl_access".as_ptr(),
            std::ptr::null_mut(),
            0,
        )
    };
    if size >= 0 {
        return Err(io::Error::other("audit file has a POSIX access ACL"));
    }
    let error = io::Error::last_os_error();
    if matches!(error.raw_os_error(), Some(libc::ENODATA | libc::EOPNOTSUPP)) {
        // No ACL, or POSIX ACLs are disabled/unsupported. The already-checked
        // group bits would also bound named POSIX entries via the ACL mask.
        return Ok(());
    }
    Err(io::Error::other(format!(
        "cannot inspect audit ACL: {error}"
    )))
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn require_no_extended_acl(_file: &File) -> io::Result<()> {
    Err(io::Error::other(
        "cannot verify audit ACLs on this platform",
    ))
}

/// Remove `name` in `dir_fd` only if it still refers to the exact inode held
/// by `file`. A concurrent rename can never make us delete an unrelated entry.
#[cfg(unix)]
fn remove_if_same(dir_fd: std::os::fd::RawFd, name: &CString, file: &File) {
    use std::os::unix::fs::MetadataExt;

    let Ok(Some(stat)) = stat_at(dir_fd, name) else {
        return;
    };
    let Ok(meta) = file.metadata() else {
        return;
    };
    if stat_dev(&stat) == meta.dev() && stat_ino(&stat) == meta.ino() {
        // SAFETY: name is NUL-terminated and relative to dir_fd. The identity
        // check above ensures we only unlink the inode we created.
        unsafe {
            libc::unlinkat(dir_fd, name.as_ptr(), 0);
        }
    }
}

#[cfg(unix)]
fn stat_at(dir_fd: std::os::fd::RawFd, name: &CString) -> io::Result<Option<libc::stat>> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: name is NUL-terminated, dir_fd is an open directory descriptor,
    // and stat points to writable storage. AT_SYMLINK_NOFOLLOW makes this an
    // lstat-like check of the entry itself.
    let rc = unsafe {
        libc::fstatat(
            dir_fd,
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc == 0 {
        // SAFETY: fstatat succeeded and initialized stat.
        Ok(Some(unsafe { stat.assume_init() }))
    } else {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::NotFound {
            Ok(None)
        } else {
            Err(error)
        }
    }
}

// `dev_t` and `ino_t` have different widths across Unix targets even when the
// values originate from the same kernel object; the casts are required.
#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
fn stat_dev(stat: &libc::stat) -> u64 {
    stat.st_dev as u64
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
fn stat_ino(stat: &libc::stat) -> u64 {
    stat.st_ino as u64
}

#[cfg(unix)]
fn stat_is_regular(stat: &libc::stat) -> bool {
    stat.st_mode & libc::S_IFMT == libc::S_IFREG
}

#[cfg(unix)]
fn stat_has_single_link(stat: &libc::stat) -> bool {
    stat.st_nlink == 1
}

#[cfg(unix)]
fn stat_owned_by_euid(stat: &libc::stat) -> bool {
    stat.st_uid == unsafe { libc::geteuid() }
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
fn stat_mode_bits(stat: &libc::stat) -> u32 {
    stat.st_mode as u32
}

#[cfg(unix)]
fn validate_existing_audit_stat(path: &Path, stat: &libc::stat) -> Result<(), AuditError> {
    if !stat_is_regular(stat) {
        return Err(AuditError::Insecure {
            path: path.to_path_buf(),
            reason: "not a regular file".to_owned(),
        });
    }
    if !stat_has_single_link(stat) {
        return Err(AuditError::Insecure {
            path: path.to_path_buf(),
            reason: "file has multiple hard links".to_owned(),
        });
    }
    if !stat_owned_by_euid(stat) {
        return Err(AuditError::Insecure {
            path: path.to_path_buf(),
            reason: "file is not owned by the current user".to_owned(),
        });
    }
    if stat_mode_bits(stat) & 0o077 != 0 {
        return Err(AuditError::Insecure {
            path: path.to_path_buf(),
            reason: "file is readable or writable by group/other".to_owned(),
        });
    }
    Ok(())
}

#[cfg(unix)]
fn validate_existing_audit_file(path: &Path, meta: &std::fs::Metadata) -> Result<(), AuditError> {
    use std::os::unix::fs::MetadataExt;

    if !meta.is_file() {
        return Err(AuditError::Insecure {
            path: path.to_path_buf(),
            reason: "not a regular file".to_owned(),
        });
    }
    if meta.nlink() != 1 {
        return Err(AuditError::Insecure {
            path: path.to_path_buf(),
            reason: "file has multiple hard links".to_owned(),
        });
    }
    if meta.uid() != unsafe { libc::geteuid() } {
        return Err(AuditError::Insecure {
            path: path.to_path_buf(),
            reason: "file is not owned by the current user".to_owned(),
        });
    }
    if meta.mode() & 0o077 != 0 {
        return Err(AuditError::Insecure {
            path: path.to_path_buf(),
            reason: "file is readable or writable by group/other".to_owned(),
        });
    }
    Ok(())
}

#[cfg(unix)]
fn open_parent_no_follow(path: &Path) -> io::Result<File> {
    let mut components = path.components().peekable();
    let first = match components.next() {
        Some(Component::RootDir) => {
            // Open "/" without following symlinks.
            let fd = unsafe {
                libc::open(
                    c"/".as_ptr(),
                    libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: fd is a fresh descriptor owned by this function.
            unsafe { File::from_raw_fd(fd) }
        }
        Some(Component::CurDir) => {
            // Relative paths are resolved against cwd, opened without follow.
            let fd = unsafe {
                libc::open(
                    c".".as_ptr(),
                    libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            unsafe { File::from_raw_fd(fd) }
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "audit parent path must be absolute or cwd-relative, got {:?}",
                    other
                ),
            ));
        }
    };

    let mut current = first;
    for component in components {
        let name = match component {
            Component::Normal(name) => name,
            Component::CurDir => continue,
            Component::ParentDir => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "audit parent path may not contain '..' after normalization",
                ));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unexpected root/prefix in normalized audit parent",
                ));
            }
        };
        let name_c = c_string(name).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "audit parent component is not a valid C string",
            )
        })?;
        let next_fd = unsafe {
            libc::openat(
                current.as_raw_fd(),
                name_c.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            )
        };
        if next_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: next_fd is uniquely owned; drop the previous descriptor.
        current = unsafe { File::from_raw_fd(next_fd) };
    }
    Ok(current)
}

#[cfg(unix)]
fn c_string(name: &OsStr) -> Result<CString, std::ffi::NulError> {
    CString::new(name.as_bytes())
}

#[cfg(unix)]
fn split_parent_name(path: &Path) -> Option<(&Path, &OsStr)> {
    let name = path.file_name()?;
    let parent = path.parent()?;
    Some((parent, name))
}

#[cfg(unix)]
fn normalize_lexical(path: &Path) -> PathBuf {
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(path)
    };
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(component.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::fs;
    #[cfg(unix)]
    use std::process::{Command, Stdio};
    #[cfg(unix)]
    use std::thread;
    #[cfg(unix)]
    use std::time::{Duration, Instant};
    use tempfile::TempDir;

    #[test]
    fn audit_record_contains_public_fields() {
        let mut record = AuditRecord::new(
            "gc",
            AuditAction::EvictUnit,
            AuditStatus::Ok,
            PathBuf::from("/t/debug/build/pkg/0123456789abcdef"),
            42,
        );
        record.reason = Some("superseded".to_owned());
        record.unit = Some(UnitRef {
            stable_id: "modern:pkg:0123456789abcdef".to_owned(),
            package: Some("pkg".to_owned()),
            crate_name: Some("pkg".to_owned()),
            layout: UnitLayout::Modern,
            layout_hash: Some("0123456789abcdef".to_owned()),
            artifact_paths: vec![PathBuf::from(
                "/t/debug/build/pkg/0123456789abcdef/out/x.rlib",
            )],
        });
        let value = serde_json::to_value(&record).unwrap();
        assert_eq!(value["schema"], AUDIT_SCHEMA);
        assert_eq!(value["action"], "evict-unit");
        assert_eq!(value["status"], "ok");
        assert_eq!(value["unit"]["layout"], "modern");
        assert_eq!(value["unit"]["layout_hash"], "0123456789abcdef");
        assert!(value["unit"]["artifact_paths"].is_array());
        assert!(value["path"].is_string());
        assert!(value["bytes"].is_number());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_audit_inside_target_and_symlink() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        fs::create_dir_all(&target).unwrap();
        let err =
            AuditLog::open(&target.join("audit.jsonl"), std::slice::from_ref(&target)).unwrap_err();
        assert!(matches!(err, AuditError::NotOutsideTarget { .. }));
        assert!(
            !target.join("audit.jsonl").exists(),
            "an inside-target refusal must not create the audit file"
        );

        let outside = dir.path().join("outside.jsonl");
        fs::write(&outside, b"").unwrap();
        let link = dir.path().join("link.jsonl");
        symlink(&outside, &link).unwrap();
        let err = AuditLog::open(&link, &[]).unwrap_err();
        assert!(matches!(err, AuditError::Insecure { .. }), "{err:?}");
        assert_eq!(
            fs::read(&outside).unwrap(),
            b"",
            "a symlink refusal must not write through to its target"
        );
    }

    #[cfg(not(unix))]
    #[test]
    fn refuses_audit_open_on_unsupported_platform() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let err = AuditLog::open(&path, &[]).unwrap_err();
        assert!(matches!(err, AuditError::Insecure { .. }), "{err:?}");
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_missing_parent_through_symlink_into_target() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        fs::create_dir(&target).unwrap();
        let alias = dir.path().join("alias");
        symlink(&target, &alias).unwrap();

        // The parent `alias/missing` does not exist. A lexical check alone
        // cannot see that the alias resolves into the target, and creating the
        // missing directories would follow the alias into managed state.
        let path = alias.join("missing").join("audit.jsonl");
        let err = AuditLog::open(&path, std::slice::from_ref(&target)).unwrap_err();
        assert!(
            matches!(
                err,
                AuditError::NotOutsideTarget { .. }
                    | AuditError::Io { .. }
                    | AuditError::Insecure { .. }
            ),
            "{err:?}"
        );
        assert!(
            !target.join("missing").exists(),
            "audit open must never create directories through an alias into target"
        );
        assert!(!path.exists());
        assert_eq!(fs::read_dir(&target).unwrap().count(), 0);

        // The alias can also name an already-existing directory inside the
        // target. Handle-relative resolution must see through it too.
        let existing_inside = target.join("existing");
        fs::create_dir(&existing_inside).unwrap();
        let existing_alias = alias.join("existing");
        let direct_path = existing_alias.join("audit.jsonl");
        let err = AuditLog::open(&direct_path, std::slice::from_ref(&target)).unwrap_err();
        assert!(
            matches!(err, AuditError::NotOutsideTarget { .. }),
            "{err:?}"
        );
        assert!(!existing_inside.join("audit.jsonl").exists());
        assert_eq!(fs::read_dir(&existing_inside).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_target_symlink_equivalence() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        fs::create_dir(&target).unwrap();
        let target_alias = dir.path().join("target-alias");
        symlink(&target, &target_alias).unwrap();

        let path = target.join("audit.jsonl");
        let err = AuditLog::open(&path, &[target_alias]).unwrap_err();
        assert!(
            matches!(err, AuditError::NotOutsideTarget { .. }),
            "{err:?}"
        );
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_missing_parent_without_creating_directories() {
        let dir = TempDir::new().unwrap();
        let path = dir
            .path()
            .join("missing")
            .join("nested")
            .join("audit.jsonl");
        let err = AuditLog::open(&path, &[]).unwrap_err();
        assert!(matches!(err, AuditError::Io { .. }), "{err:?}");
        assert!(!dir.path().join("missing").exists());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_hardlink_to_target_file_without_changing_content() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        fs::create_dir(&target).unwrap();
        let secret = target.join("state.bin");
        fs::write(&secret, b"keep").unwrap();

        let audit = dir.path().join("audit.jsonl");
        fs::hard_link(&secret, &audit).unwrap();
        let err = AuditLog::open(&audit, std::slice::from_ref(&target)).unwrap_err();
        assert!(matches!(err, AuditError::Insecure { .. }), "{err:?}");
        assert_eq!(fs::read(&secret).unwrap(), b"keep");
        assert_eq!(fs::read(&audit).unwrap(), b"keep");
    }

    #[cfg(unix)]
    #[test]
    fn refuses_unsafe_existing_mode_without_changing_content() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let audit = dir.path().join("audit.jsonl");
        fs::write(&audit, b"keep").unwrap();
        fs::set_permissions(&audit, fs::Permissions::from_mode(0o644)).unwrap();

        let err = AuditLog::open(&audit, &[]).unwrap_err();
        assert!(matches!(err, AuditError::Insecure { .. }), "{err:?}");
        assert_eq!(fs::read(&audit).unwrap(), b"keep");
        assert_eq!(
            fs::metadata(&audit).unwrap().permissions().mode() & 0o777,
            0o644,
            "a rejected preexisting audit file must not be chmodded"
        );
    }

    #[cfg(unix)]
    #[test]
    fn audit_refuses_ambiguous_raw_paths_without_creating_either_file() {
        let dir = TempDir::new().unwrap();
        let real = dir.path().join("real");
        fs::create_dir_all(real.join("child")).unwrap();
        std::os::unix::fs::symlink(real.join("child"), dir.path().join("hop")).unwrap();
        for name in ["hop/../audit.jsonl", "audit.jsonl/", "audit.jsonl/."] {
            let result = AuditLog::open(&dir.path().join(name), &[]);
            assert!(
                matches!(result, Err(AuditError::Insecure { .. })),
                "{name}: {result:?}"
            );
            assert!(!dir.path().join("audit.jsonl").exists());
            assert!(!real.join("audit.jsonl").exists());
        }
    }

    #[cfg(target_os = "macos")]
    fn add_test_acl(path: &Path, ace: &str) -> bool {
        let output = Command::new("/bin/chmod")
            .args(["+a", ace])
            .arg(path)
            .output()
            .unwrap();
        if !output.status.success() {
            let reason = String::from_utf8_lossy(&output.stderr);
            assert!(reason.contains("not supported"), "chmod +a: {reason}");
            eprintln!("temporary filesystem cannot install an ACL: {reason}");
        }
        output.status.success()
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn audit_refuses_extended_acl_despite_private_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let audit = dir.path().join("audit.jsonl");
        fs::write(&audit, b"keep").unwrap();
        fs::set_permissions(&audit, fs::Permissions::from_mode(0o600)).unwrap();
        if !add_test_acl(&audit, "everyone allow read") {
            return;
        }
        assert_eq!(
            fs::metadata(&audit).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let result = AuditLog::open(&audit, &[]);
        assert!(
            matches!(result, Err(AuditError::Insecure { .. })),
            "{result:?}"
        );
        assert_eq!(fs::read(&audit).unwrap(), b"keep");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn audit_refuses_inherited_acl_without_leaving_new_file() {
        let dir = TempDir::new().unwrap();
        if !add_test_acl(dir.path(), "everyone allow read,file_inherit,only_inherit") {
            return;
        }
        let audit = dir.path().join("audit.jsonl");
        let probe = dir.path().join("probe");
        fs::write(&probe, b"").unwrap();
        let output = Command::new("/bin/ls")
            .arg("-le")
            .arg(&probe)
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&output.stdout).contains("inherited allow"));
        let result = AuditLog::open(&audit, &[]);
        assert!(
            matches!(result, Err(AuditError::Insecure { .. })),
            "{result:?}"
        );
        assert!(!audit.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn audit_refuses_masked_posix_acl_despite_private_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let audit = dir.path().join("audit.jsonl");
        fs::write(&audit, b"keep").unwrap();
        fs::set_permissions(&audit, fs::Permissions::from_mode(0o600)).unwrap();
        // Linux POSIX ACL xattr v2: owner rw, a named user r, group/mask/other
        // none. The mask keeps the inode mode at 0600 even with a named entry.
        let mut value = 2_u32.to_le_bytes().to_vec();
        let owner = unsafe { libc::geteuid() };
        for (tag, perm, id) in [
            (1_u16, 6_u16, u32::MAX),
            (2, 4, if owner == 65534 { 65533 } else { 65534 }),
            (4, 0, u32::MAX),
            (16, 0, u32::MAX),
            (32, 0, u32::MAX),
        ] {
            value.extend(tag.to_le_bytes());
            value.extend(perm.to_le_bytes());
            value.extend(id.to_le_bytes());
        }
        let path = c_string(audit.as_os_str()).unwrap();
        let result = unsafe {
            libc::setxattr(
                path.as_ptr(),
                c"system.posix_acl_access".as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
            )
        };
        if result != 0 {
            let error = io::Error::last_os_error();
            assert_eq!(error.raw_os_error(), Some(libc::EOPNOTSUPP), "{error}");
            eprintln!("fixture filesystem does not support POSIX ACLs");
            return;
        }
        assert_eq!(
            fs::metadata(&audit).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let result = AuditLog::open(&audit, &[]);
        assert!(
            matches!(result, Err(AuditError::Insecure { .. })),
            "{result:?}"
        );
        assert_eq!(fs::read(&audit).unwrap(), b"keep");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_default_acl_refuses_before_creating_a_child() {
        use std::os::unix::fs::PermissionsExt;

        let (_dir, home) = canonical_fake_home();
        let components = state_components(&home);
        fs::create_dir(&components[0]).unwrap();
        fs::set_permissions(&components[0], fs::Permissions::from_mode(0o700)).unwrap();
        let mut value = 2_u32.to_le_bytes().to_vec();
        let owner = unsafe { libc::geteuid() };
        for (tag, perm, id) in [
            (1_u16, 6_u16, u32::MAX),
            (2, 4, if owner == 65534 { 65533 } else { 65534 }),
            (4, 0, u32::MAX),
            (16, 0, u32::MAX),
            (32, 0, u32::MAX),
        ] {
            value.extend(tag.to_le_bytes());
            value.extend(perm.to_le_bytes());
            value.extend(id.to_le_bytes());
        }
        let path = c_string(components[0].as_os_str()).unwrap();
        let result = unsafe {
            libc::setxattr(
                path.as_ptr(),
                c"system.posix_acl_default".as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
            )
        };
        if result != 0 {
            let error = io::Error::last_os_error();
            assert_eq!(error.raw_os_error(), Some(libc::EOPNOTSUPP), "{error}");
            eprintln!("fixture filesystem does not support POSIX default ACLs");
            return;
        }

        let error = open_default_in_account_home(&home, &[]).unwrap_err();
        assert!(matches!(error, AuditError::Insecure { .. }), "{error:?}");
        assert!(!components[1].exists());
        assert!(!default_path_for_home(&home).exists());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_fifo_without_blocking() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let dir = TempDir::new().unwrap();
        let fifo = dir.path().join("audit.fifo");
        let fifo_c = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: fifo_c is NUL-terminated and names a fresh path in a
        // temporary directory.
        let rc = unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo: {}", io::Error::last_os_error());

        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["audit_child_probe", "--nocapture"])
            .env("FERUN_AUDIT_TEST_PROBE", "fifo-refuses")
            .env("FERUN_AUDIT_TEST_PATH", &fifo)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if child.try_wait().unwrap().is_some() {
                break;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("AuditLog::open blocked while opening a FIFO");
            }
            thread::sleep(Duration::from_millis(10));
        }
        let output = child.wait_with_output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "FIFO refusal probe failed:\nstdout: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(unix)]
    #[test]
    fn refuses_group_writable_parent_without_creating_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let shared = dir.path().join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();

        let path = shared.join("audit.jsonl");
        let err = AuditLog::open(&path, &[]).unwrap_err();
        assert!(matches!(err, AuditError::Insecure { .. }), "{err:?}");
        assert!(!path.exists());
        assert_eq!(
            fs::metadata(&shared).unwrap().permissions().mode() & 0o777,
            0o777,
            "the parent directory must not be chmodded"
        );
    }

    #[cfg(unix)]
    fn canonical_fake_home() -> (TempDir, PathBuf) {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let home = dir.path().join("home");
        fs::create_dir(&home).unwrap();
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
        let home = fs::canonicalize(&home).unwrap();
        (dir, home)
    }

    #[cfg(unix)]
    fn default_path_for_home(home: &Path) -> PathBuf {
        crate::audit_state::default_audit_path_for_account_home(home).unwrap()
    }

    #[cfg(unix)]
    fn state_components(home: &Path) -> Vec<PathBuf> {
        let path = default_path_for_home(home);
        let relative = path.parent().unwrap().strip_prefix(home).unwrap();
        let mut components = Vec::new();
        let mut current = home.to_path_buf();
        for component in relative.components() {
            current.push(component.as_os_str());
            components.push(current.clone());
        }
        components
    }

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[cfg(unix)]
    #[test]
    fn default_state_creates_only_missing_components_with_private_modes() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, home) = canonical_fake_home();
        let components = state_components(&home);
        fs::create_dir(&components[0]).unwrap();
        fs::set_permissions(&components[0], fs::Permissions::from_mode(0o755)).unwrap();
        let path = default_path_for_home(&home);
        assert!(!path.exists());

        let log = open_default_in_account_home(&home, &[]).unwrap();
        drop(log);

        assert_eq!(
            mode(&components[0]),
            0o755,
            "an existing state component must not be chmodded"
        );
        for component in &components[1..] {
            assert_eq!(mode(component), 0o700, "{}", component.display());
        }
        assert_eq!(mode(&path), 0o600);
        assert!(path.is_file());
    }

    #[cfg(unix)]
    #[test]
    fn default_state_does_not_chmod_or_adopt_existing_components() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, home) = canonical_fake_home();
        let components = state_components(&home);
        for component in &components {
            fs::create_dir(component).unwrap();
            fs::set_permissions(component, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = default_path_for_home(&home);

        let log = open_default_in_account_home(&home, &[]).unwrap();
        drop(log);

        for component in &components {
            assert_eq!(mode(component), 0o755, "{}", component.display());
        }
        assert_eq!(mode(&path), 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn default_state_refuses_unsafe_existing_component_without_chmod() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, home) = canonical_fake_home();
        let components = state_components(&home);
        fs::create_dir(&components[0]).unwrap();
        fs::set_permissions(&components[0], fs::Permissions::from_mode(0o777)).unwrap();
        let path = default_path_for_home(&home);

        let error = open_default_in_account_home(&home, &[]).unwrap_err();
        assert!(matches!(error, AuditError::Insecure { .. }), "{error:?}");
        assert_eq!(mode(&components[0]), 0o777);
        assert!(!components[1].exists());
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn default_state_refuses_created_mode_without_fchmod_rescue() {
        let (_dir, home) = canonical_fake_home();
        let components = state_components(&home);
        let path = default_path_for_home(&home);

        let output = Command::new(std::env::current_exe().unwrap())
            .args(["audit_child_probe", "--nocapture"])
            .env("FERUN_AUDIT_TEST_PROBE", "default-state-restrictive-umask")
            .env("FERUN_AUDIT_TEST_HOME", &home)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "umask probe failed:\nstdout: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(mode(&components[0]), 0o500);
        assert!(!components[1].exists());
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn default_state_refuses_symlink_component_without_writing_through() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::fs::symlink;

        let (dir, home) = canonical_fake_home();
        let outside = dir.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let components = state_components(&home);
        fs::create_dir(&components[0]).unwrap();
        fs::set_permissions(&components[0], fs::Permissions::from_mode(0o700)).unwrap();
        symlink(&outside, &components[1]).unwrap();
        let path = default_path_for_home(&home);

        let error = open_default_in_account_home(&home, &[]).unwrap_err();
        assert!(matches!(error, AuditError::Insecure { .. }), "{error:?}");
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn default_state_refuses_existing_final_symlink_without_writing_through() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::fs::symlink;

        let (dir, home) = canonical_fake_home();
        let outside = dir.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let components = state_components(&home);
        for component in &components[..components.len() - 1] {
            fs::create_dir(component).unwrap();
            fs::set_permissions(component, fs::Permissions::from_mode(0o700)).unwrap();
        }
        symlink(&outside, components.last().unwrap()).unwrap();
        let path = default_path_for_home(&home);

        let error = open_default_in_account_home(&home, &[]).unwrap_err();
        assert!(matches!(error, AuditError::Insecure { .. }), "{error:?}");
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn default_state_refuses_target_alias_before_first_write() {
        let (_dir, home) = canonical_fake_home();
        let components = state_components(&home);
        let path = default_path_for_home(&home);

        let error = open_default_in_account_home(&home, std::slice::from_ref(&home)).unwrap_err();
        assert!(
            matches!(error, AuditError::NotOutsideTarget { .. }),
            "{error:?}"
        );
        for component in &components {
            assert!(!component.exists(), "{}", component.display());
        }
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn default_state_refuses_dangling_exclusion_before_first_write() {
        use std::os::unix::fs::symlink;

        let (dir, home) = canonical_fake_home();
        let components = state_components(&home);
        let missing_target = components.last().unwrap().clone();
        let alias = dir.path().join("missing-target-alias");
        symlink(&missing_target, &alias).unwrap();
        let path = default_path_for_home(&home);

        let error = open_default_in_account_home(&home, &[alias]).unwrap_err();
        assert!(matches!(error, AuditError::Insecure { .. }), "{error:?}");
        for component in &components {
            assert!(!component.exists(), "{}", component.display());
        }
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn default_state_refuses_missing_exclusion_below_a_symlinked_ancestor() {
        use std::os::unix::fs::symlink;

        let (dir, home) = canonical_fake_home();
        let alias = dir.path().join("home-alias");
        symlink(&home, &alias).unwrap();
        let excluded = default_path_for_home(&alias)
            .parent()
            .unwrap()
            .join("excluded/target");
        assert!(!excluded.exists());

        let result = open_default_in_account_home(&home, &[excluded]);
        assert!(
            !state_components(&home)[0].exists(),
            "preflight created audit state despite the exclusion: {result:?}"
        );
        assert!(matches!(result, Err(AuditError::NotOutsideTarget { .. })));
    }

    #[cfg(unix)]
    #[test]
    fn default_state_refuses_dangling_exclusion_ancestor() {
        use std::os::unix::fs::symlink;

        let (dir, home) = canonical_fake_home();
        let alias = dir.path().join("dangling");
        symlink(dir.path().join("missing"), &alias).unwrap();
        for exclusion in [alias.join("target"), alias.join("")] {
            let result = open_default_in_account_home(&home, &[exclusion]);
            assert!(!state_components(&home)[0].exists(), "{result:?}");
            assert!(matches!(result, Err(AuditError::Insecure { .. })));
        }
    }

    #[cfg(unix)]
    #[test]
    fn default_state_refuses_exclusion_lookup_error_other_than_not_found() {
        let (dir, home) = canonical_fake_home();
        let file = dir.path().join("file");
        fs::write(&file, b"").unwrap();
        for exclusion in [file.join("target"), file.join("")] {
            let result = open_default_in_account_home(&home, &[exclusion]);
            assert!(!state_components(&home)[0].exists(), "{result:?}");
            assert!(matches!(result, Err(AuditError::Insecure { .. })));
        }
    }

    #[cfg(unix)]
    #[test]
    fn default_state_allows_a_project_sharing_the_account_home() {
        let (_dir, home) = canonical_fake_home();
        let target = home.join("src/project/target");
        fs::create_dir_all(&target).unwrap();

        let log = open_default_in_account_home(&home, &[target]).unwrap();
        assert_eq!(log.path(), default_path_for_home(&home));
        assert!(log.path().is_file());
    }

    #[cfg(unix)]
    #[test]
    fn default_state_allows_a_project_under_a_shared_state_ancestor() {
        let (_dir, home) = canonical_fake_home();
        let components = state_components(&home);
        let target = components[components.len() - 2].join("project/target");
        fs::create_dir_all(&target).unwrap();

        let log = open_default_in_account_home(&home, &[target]).unwrap();
        assert!(log.path().is_file());
    }

    #[cfg(unix)]
    #[test]
    fn default_state_refuses_a_protected_descendant_of_ferun_state() {
        let (_dir, home) = canonical_fake_home();
        let components = state_components(&home);
        let target = components.last().unwrap().join("project/target");

        let result = open_default_in_account_home(&home, &[target]);
        assert!(matches!(result, Err(AuditError::NotOutsideTarget { .. })));
        assert!(!components[0].exists());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn default_state_refuses_granting_acl_on_home_before_creating_state() {
        let (_dir, home) = canonical_fake_home();
        if !add_test_acl(&home, "everyone allow read") {
            return;
        }
        let components = state_components(&home);
        let path = default_path_for_home(&home);

        let error = open_default_in_account_home(&home, &[]).unwrap_err();
        assert!(matches!(error, AuditError::Insecure { .. }), "{error:?}");
        for component in &components {
            assert!(!component.exists(), "{}", component.display());
        }
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn explicit_default_spelling_never_creates_state() {
        let (_dir, home) = canonical_fake_home();
        let components = state_components(&home);
        let path = default_path_for_home(&home);

        let error = AuditLog::open_explicit(&path, &[]).unwrap_err();
        assert!(matches!(error, AuditError::Io { .. }), "{error:?}");
        for component in &components {
            assert!(!component.exists(), "{}", component.display());
        }
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn automatic_open_rejects_a_non_default_candidate_without_creation() {
        let (_dir, home) = canonical_fake_home();
        let components = state_components(&home);
        let candidate = home.join("other").join("audit.jsonl");

        let error = open_default_unix(&candidate, &[], Some(&home)).unwrap_err();
        assert!(matches!(error, AuditError::Insecure { .. }), "{error:?}");
        for component in &components {
            assert!(!component.exists(), "{}", component.display());
        }
        assert!(!candidate.exists());
    }

    #[cfg(unix)]
    #[test]
    fn default_state_refuses_excluded_or_skipped_protected_root() {
        let (_dir, home) = canonical_fake_home();
        let components = state_components(&home);
        let path = default_path_for_home(&home);

        let error =
            open_default_in_account_home(&home, std::slice::from_ref(&components[0])).unwrap_err();
        assert!(
            matches!(error, AuditError::NotOutsideTarget { .. }),
            "{error:?}"
        );
        for component in &components {
            assert!(!component.exists(), "{}", component.display());
        }
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn held_directory_identity_rejects_a_replaced_pathname() {
        let (_dir, home) = canonical_fake_home();
        let original = home.join("state");
        let replacement = home.join("replacement");
        fs::create_dir(&original).unwrap();
        let held = open_parent_no_follow(&original).unwrap();
        fs::rename(&original, &replacement).unwrap();
        fs::create_dir(&original).unwrap();

        let error = verify_path_identity(&original, &held).unwrap_err();
        assert!(matches!(error, AuditError::Insecure { .. }), "{error:?}");
    }

    #[cfg(unix)]
    #[test]
    fn finish_open_uses_the_held_directory_not_a_reopened_pathname() {
        let (_dir, home) = canonical_fake_home();
        let held_path = home.join("held");
        let other_path = home.join("other");
        fs::create_dir(&held_path).unwrap();
        fs::create_dir(&other_path).unwrap();
        let held = open_parent_no_follow(&held_path).unwrap();
        let protected = ProtectedSet::new(&[]).unwrap();
        let audit_path = other_path.join("audit.jsonl");

        let error = finish_audit_file(
            held,
            &other_path,
            &audit_path,
            std::ffi::OsStr::new("audit.jsonl"),
            &protected,
        )
        .unwrap_err();
        assert!(matches!(error, AuditError::Insecure { .. }), "{error:?}");
        assert!(!audit_path.exists());
        assert!(!held_path.join("audit.jsonl").exists());
    }

    #[cfg(unix)]
    #[test]
    fn mount_backing_detects_a_subdirectory_bind_alias() {
        let mountinfo = b"35 27 8:1 / / rw - ext4 /dev/sda1 rw\n\
            36 35 8:1 /target\\040dir/sub /safe rw - ext4 /dev/sda1 rw\n";
        let result = ensure_mount_outside(
            Ok(mountinfo),
            Path::new("/safe/audit.jsonl"),
            std::iter::once(Path::new("/target dir")),
            false,
        );
        assert!(matches!(result, Err(AuditError::NotOutsideTarget { .. })));
    }

    #[cfg(unix)]
    #[test]
    fn mount_preflight_refuses_an_alias_of_a_distinct_descendant_filesystem() {
        let mountinfo = b"35 27 8:1 / / rw - ext4 /dev/sda1 rw\n\
            36 35 8:2 / /target/mounted rw - ext4 /dev/sda2 rw\n\
            37 35 8:2 /sub /safe rw - ext4 /dev/sda2 rw\n";
        let result = ensure_mount_outside(
            Ok(mountinfo),
            Path::new("/safe/audit.jsonl"),
            std::iter::once(Path::new("/target")),
            false,
        );
        assert!(
            matches!(result, Err(AuditError::NotOutsideTarget { .. })),
            "{result:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn mount_preflight_refuses_an_alias_of_a_covered_descendant_mount() {
        // The unrelated mount stacked above /target/mounted must not obscure
        // the older filesystem that is still reachable through /safe.
        let mountinfo = b"35 27 8:1 / / rw - ext4 /dev/sda1 rw\n\
            38 36 8:3 / /target/mounted rw - ext4 /dev/sda3 rw\n\
            36 35 8:2 / /target/mounted rw - ext4 /dev/sda2 rw\n\
            37 35 8:2 /sub /safe rw - ext4 /dev/sda2 rw\n";
        let result = ensure_mount_outside(
            Ok(mountinfo),
            Path::new("/safe/audit.jsonl"),
            std::iter::once(Path::new("/target")),
            false,
        );
        assert!(
            matches!(result, Err(AuditError::NotOutsideTarget { .. })),
            "{result:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn mount_preflight_distinguishes_identical_paths_on_unrelated_filesystems() {
        let mountinfo = b"35 27 8:1 / / rw - ext4 /dev/sda1 rw\n\
            36 35 8:2 /same /target rw - ext4 /dev/sda2 rw\n\
            37 35 8:3 /same /safe rw - ext4 /dev/sda3 rw\n";
        ensure_mount_outside(
            Ok(mountinfo),
            Path::new("/safe/audit.jsonl"),
            std::iter::once(Path::new("/target")),
            false,
        )
        .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn mount_preflight_refuses_an_incomplete_table() {
        let mountinfo = b"35 27 8:1 / / rw - ext4 /dev/sda1 rw\n\
            36 35 8:invalid / /target/mounted rw - ext4 /dev/sda2 rw\n";
        let result = ensure_mount_outside(
            Ok(mountinfo),
            Path::new("/safe/audit.jsonl"),
            std::iter::once(Path::new("/target")),
            false,
        );
        assert!(
            matches!(result, Err(AuditError::Insecure { .. })),
            "{result:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn mount_preflight_refuses_a_mountinfo_read_error() {
        let result = ensure_mount_outside(
            Err::<Vec<u8>, _>(io::Error::from(io::ErrorKind::PermissionDenied)),
            Path::new("/safe/audit.jsonl"),
            std::iter::once(Path::new("/target")),
            false,
        );
        assert!(
            matches!(result, Err(AuditError::Insecure { .. })),
            "{result:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn mount_preflight_refuses_a_protected_alias_below_ferun_state() {
        let mountinfo = b"35 27 8:1 / / rw - ext4 /dev/sda1 rw\n\
            36 35 8:2 / /home/ferun/mounted rw - ext4 /dev/sda2 rw\n\
            37 35 8:2 /sub /target rw - ext4 /dev/sda2 rw\n";
        let result = ensure_mount_outside(
            Ok(mountinfo),
            Path::new("/home/ferun"),
            std::iter::once(Path::new("/target")),
            true,
        );
        assert!(
            matches!(result, Err(AuditError::NotOutsideTarget { .. })),
            "{result:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn default_audit_path_resolves_without_touching_hostile_state_dir() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        fs::create_dir(&target).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();

        // Run the environment probe only in a child process. Mutating the
        // process environment from a parallel test runner is not safe.
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["audit_child_probe", "--nocapture"])
            .env("FERUN_AUDIT_TEST_PROBE", "default-audit-resolves")
            .env("FERUN_STATE_DIR", &target)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "default audit probe failed:\nstdout: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o755,
            "FERUN_STATE_DIR must not be chmodded by default path resolution"
        );
        assert_eq!(
            fs::read_dir(&target).unwrap().count(),
            0,
            "default path resolution must not create files or directories"
        );
    }

    #[cfg(unix)]
    #[test]
    fn audit_child_probe() {
        let Some(probe) = std::env::var_os("FERUN_AUDIT_TEST_PROBE") else {
            return;
        };
        match probe.to_str() {
            Some("default-audit-resolves") => {
                let path = default_audit_path().expect("the test account has a home");
                assert!(path.is_absolute(), "{path:?}");
                assert_eq!(
                    path.file_name(),
                    Some(std::ffi::OsStr::new(crate::audit_state::AUDIT_FILE_NAME)),
                    "{path:?}"
                );
                if let Some(hostile) = std::env::var_os("FERUN_STATE_DIR") {
                    assert!(
                        !path.starts_with(Path::new(&hostile)),
                        "default path used inherited environment: {path:?}"
                    );
                }
            }
            Some("default-state-restrictive-umask") => {
                let home =
                    PathBuf::from(std::env::var_os("FERUN_AUDIT_TEST_HOME").expect("probe home"));
                // mkdirat(0o700) becomes 0500 under this umask. The old
                // post-mkdir fchmod would silently widen it back to 0700;
                // the fixed writer must refuse instead.
                unsafe {
                    libc::umask(0o200);
                }
                let result = open_default_in_account_home(&home, &[]);
                assert!(
                    result.is_err(),
                    "a created state component with mode 0500 must be refused, got {result:?}"
                );
            }
            Some("fifo-refuses") => {
                let path =
                    PathBuf::from(std::env::var_os("FERUN_AUDIT_TEST_PATH").expect("probe path"));
                let result = AuditLog::open(&path, &[]);
                assert!(
                    matches!(result, Err(AuditError::Insecure { .. })),
                    "FIFO must be refused as insecure, got {result:?}"
                );
            }
            other => panic!("unknown audit probe {other:?}"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn writes_private_append_only_lines() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        {
            let mut log = AuditLog::open(&path, &[]).unwrap();
            log.write(&AuditRecord::new(
                "gc",
                AuditAction::EvictIncremental,
                AuditStatus::Ok,
                PathBuf::from("/x"),
                1,
            ))
            .unwrap();
            log.write(&AuditRecord::new(
                "gc",
                AuditAction::EvictIncremental,
                AuditStatus::Failed,
                PathBuf::from("/y"),
                2,
            ))
            .unwrap();
        }
        let meta = fs::metadata(&path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2);
        for line in text.lines() {
            let value: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(value["schema"], AUDIT_SCHEMA);
        }
        // Re-opening appends rather than truncating.
        let mut log = AuditLog::open(&path, &[]).unwrap();
        log.write(&AuditRecord::new(
            "gc",
            AuditAction::EvictIncremental,
            AuditStatus::Ok,
            PathBuf::from("/z"),
            3,
        ))
        .unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 3);
    }
}
