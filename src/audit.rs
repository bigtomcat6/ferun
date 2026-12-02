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
                "refusing audit log {}: it is inside a target directory",
                path.display()
            ),
        }
    }
}

impl std::error::Error for AuditError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl AuditLog {
    /// Open or append to a secure audit log.
    ///
    /// The caller must explicitly authorize this path. Its parent directory
    /// must already exist, must not be created or chmodded by this function,
    /// and must resolve outside every managed target directory. On Unix the
    /// path is resolved handle-relative without following symlinks in any
    /// ancestor or the final component. A preexisting rejected path is never
    /// written to, truncated, or otherwise mutated.
    ///
    /// An existing file must be a regular single-link file owned by the
    /// current effective user with no group/other permissions or extended ACL.
    /// A new file is created exclusively with mode 0600 and checked for
    /// inherited ACLs before use. Platforms without an equivalent
    /// trustworthy handle/ACL check refuse rather than fall back to pathname
    /// checks.
    pub fn open(path: &Path, target_dirs: &[PathBuf]) -> Result<Self, AuditError> {
        validate_raw_path(path)?;
        #[cfg(unix)]
        {
            open_unix(path, target_dirs)
        }
        #[cfg(not(unix))]
        {
            let _ = target_dirs;
            Err(AuditError::Insecure {
                path: path.to_path_buf(),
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

/// There is no implicit/default audit destination.
///
/// Earlier revisions chose a state directory from the environment and created
/// it with restricted permissions. That behaviour silently wrote into
/// attacker-influenced paths (for example a `FERUN_STATE_DIR` that resolved
/// inside a managed target) and mutated filesystem state before the caller
/// could refuse the operation. The settled policy requires an explicit,
/// user-authorized audit path whose parent already exists outside every
/// managed target. Callers must pass that path directly to [`AuditLog::open`].
pub fn default_audit_path() -> io::Result<PathBuf> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "implicit audit destinations are disabled; pass --audit explicitly",
    ))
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
fn open_unix(path: &Path, target_dirs: &[PathBuf]) -> Result<AuditLog, AuditError> {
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

    // Reject a lexically inside-target path before touching the filesystem.
    for target in target_dirs {
        let target_lexical = normalize_lexical(target);
        if normalized.starts_with(&target_lexical) {
            return Err(AuditError::NotOutsideTarget { path: normalized });
        }
    }

    // The parent must already exist. Canonicalize it so that ordinary platform
    // symlinks (for example macOS `/var -> /private/var`) are resolved once,
    // then reject any alias that canonicalizes to a managed target. Missing
    // parents fail here and are never created.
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
    // Snapshot the canonical parent's identity before opening it. Comparing the
    // opened descriptor against this snapshot detects a directory swapped into
    // the same canonical path after the canonicalization check.
    let expected_parent_meta =
        fs::metadata(&canonical_parent).map_err(|source| AuditError::Io {
            path: canonical_parent.clone(),
            source,
        })?;

    let mut target_ids = Vec::new();
    for target in target_dirs {
        let target_canonical =
            fs::canonicalize(target).unwrap_or_else(|_| normalize_lexical(target));
        if canonical_parent.starts_with(&target_canonical) {
            return Err(AuditError::NotOutsideTarget { path: normalized });
        }
        if let Ok(target_meta) = fs::metadata(&target_canonical) {
            target_ids.push((target_meta.dev(), target_meta.ino()));
        }
    }

    // If the final component already exists, reject a canonical equivalence
    // with a managed target even before opening it. Final symlinks are also
    // rejected by O_NOFOLLOW below.
    if let Ok(canonical_file) = fs::canonicalize(&normalized) {
        for target in target_dirs {
            let target_canonical =
                fs::canonicalize(target).unwrap_or_else(|_| normalize_lexical(target));
            if canonical_file.starts_with(&target_canonical) {
                return Err(AuditError::NotOutsideTarget { path: normalized });
            }
        }
    }

    // Open the canonical parent without following symlinks in any ancestor.
    // Each component is opened relative to the previous descriptor with
    // O_NOFOLLOW | O_DIRECTORY, so a symlink swapped into the prefix after the
    // canonicalization check is rejected before we reach the final component.
    let parent_fd = open_parent_no_follow(&canonical_parent).map_err(|source| AuditError::Io {
        path: canonical_parent.clone(),
        source,
    })?;

    let parent_meta = parent_fd.metadata().map_err(|source| AuditError::Io {
        path: canonical_parent.clone(),
        source,
    })?;
    if !parent_meta.is_dir() {
        return Err(AuditError::Insecure {
            path: normalized,
            reason: "audit parent is not a directory".to_owned(),
        });
    }
    if parent_meta.uid() != unsafe { libc::geteuid() } {
        return Err(AuditError::Insecure {
            path: normalized,
            reason: "audit parent is not owned by the current user".to_owned(),
        });
    }
    if parent_meta.mode() & 0o022 != 0 {
        return Err(AuditError::Insecure {
            path: normalized,
            reason: "audit parent is writable by group or other".to_owned(),
        });
    }
    if target_ids
        .iter()
        .any(|(dev, ino)| parent_meta.dev() == *dev && parent_meta.ino() == *ino)
    {
        return Err(AuditError::NotOutsideTarget { path: normalized });
    }
    // Ensure the opened descriptor is the same directory we canonicalized and
    // verified. This closes the gap between canonicalization and the
    // handle-relative open if a component is swapped for another directory.
    if expected_parent_meta.dev() != parent_meta.dev()
        || expected_parent_meta.ino() != parent_meta.ino()
    {
        return Err(AuditError::Insecure {
            path: normalized,
            reason: "audit parent changed while opening".to_owned(),
        });
    }

    let name_c = c_string(file_name).map_err(|_| AuditError::Insecure {
        path: normalized.clone(),
        reason: "audit filename contains a NUL byte".to_owned(),
    })?;

    // Inspect the final component without following it before opening. This
    // rejects FIFOs, devices, directories, symlinks, hardlinks, and unsafe
    // modes without ever blocking or touching the rejected object.
    let existing_stat = match stat_at(parent_fd.as_raw_fd(), &name_c) {
        Ok(stat) => stat,
        Err(source) => {
            return Err(AuditError::Io {
                path: normalized.clone(),
                source,
            });
        }
    };
    let mut created = false;
    let file = if let Some(existing_stat) = existing_stat {
        validate_existing_audit_stat(&normalized, &existing_stat)?;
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
                path: normalized.clone(),
                source: io::Error::last_os_error(),
            });
        }
        // SAFETY: openat returned a fresh descriptor uniquely owned here.
        let file = unsafe { File::from_raw_fd(existing_fd) };
        let meta = file.metadata().map_err(|source| AuditError::Io {
            path: normalized.clone(),
            source,
        })?;
        if meta.dev() != stat_dev(&existing_stat) || meta.ino() != stat_ino(&existing_stat) {
            return Err(AuditError::Insecure {
                path: normalized.clone(),
                reason: "audit file changed while opening".to_owned(),
            });
        }
        validate_existing_audit_file(&normalized, &meta)?;
        file
    } else {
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
                path: normalized.clone(),
                source: io::Error::last_os_error(),
            });
        }
        // SAFETY: created_fd is a freshly owned descriptor.
        let file = unsafe { File::from_raw_fd(created_fd) };
        created = true;
        // The open mode is filtered through the process umask. Force exactly
        // 0600 on the file we just created so the caller always gets the
        // documented private mode, without ever touching a preexisting file.
        if unsafe { libc::fchmod(created_fd, 0o600) } != 0 {
            let source = io::Error::last_os_error();
            remove_if_same(parent_fd.as_raw_fd(), &name_c, &file);
            return Err(AuditError::Io {
                path: normalized.clone(),
                source,
            });
        }
        let meta = file.metadata().map_err(|source| AuditError::Io {
            path: normalized.clone(),
            source,
        })?;
        if !meta.is_file() || meta.nlink() != 1 {
            // Something replaced the name between our exclusive create and the
            // metadata check. Remove only our exact inode and refuse.
            remove_if_same(parent_fd.as_raw_fd(), &name_c, &file);
            return Err(AuditError::Insecure {
                path: normalized.clone(),
                reason: "newly created audit entry is not a regular single-link file".to_owned(),
            });
        }
        if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
            remove_if_same(parent_fd.as_raw_fd(), &name_c, &file);
            return Err(AuditError::Insecure {
                path: normalized.clone(),
                reason: "newly created audit file has unexpected ownership or permissions"
                    .to_owned(),
            });
        }
        file
    };

    // Re-check both identities after opening the file. A concurrent rename of
    // the parent would otherwise let us write into a moved (possibly
    // inside-target) directory while holding a stale descriptor.
    let parent_after = parent_fd.metadata().map_err(|source| AuditError::Io {
        path: canonical_parent.clone(),
        source,
    })?;
    if parent_after.dev() != parent_meta.dev() || parent_after.ino() != parent_meta.ino() {
        if created {
            // Do not leave a new empty file behind when the parent race was
            // detected after creation. Remove only the exact inode we created.
            remove_if_same(parent_fd.as_raw_fd(), &name_c, &file);
        }
        return Err(AuditError::Insecure {
            path: normalized.clone(),
            reason: "audit parent changed during open".to_owned(),
        });
    }
    let file_after = file.metadata().map_err(|source| AuditError::Io {
        path: normalized.clone(),
        source,
    })?;
    let file_path_meta =
        stat_at(parent_fd.as_raw_fd(), &name_c).map_err(|source| AuditError::Io {
            path: normalized.clone(),
            source,
        })?;
    let Some(file_path_meta) = file_path_meta else {
        return Err(AuditError::Insecure {
            path: normalized.clone(),
            reason: "audit file disappeared during open".to_owned(),
        });
    };
    if stat_dev(&file_path_meta) != file_after.dev()
        || stat_ino(&file_path_meta) != file_after.ino()
    {
        return Err(AuditError::Insecure {
            path: normalized.clone(),
            reason: "audit file was replaced during open".to_owned(),
        });
    }
    if let Err(error) = validate_existing_audit_file(&normalized, &file_after).and_then(|()| {
        require_no_extended_acl(&file).map_err(|error| AuditError::Insecure {
            path: normalized.clone(),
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
        path: normalized,
    })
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
    #[test]
    fn default_audit_path_refuses_without_touching_state_dir() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        fs::create_dir(&target).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();

        // Run the environment probe only in a child process. Mutating the
        // process environment from a parallel test runner is not safe.
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["audit_child_probe", "--nocapture"])
            .env("FERUN_AUDIT_TEST_PROBE", "default-audit-refuses")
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
            "FERUN_STATE_DIR must not be chmodded before a refusal"
        );
        assert_eq!(
            fs::read_dir(&target).unwrap().count(),
            0,
            "default audit selection must not create files or directories"
        );
    }

    #[cfg(unix)]
    #[test]
    fn audit_child_probe() {
        let Some(probe) = std::env::var_os("FERUN_AUDIT_TEST_PROBE") else {
            return;
        };
        match probe.to_str() {
            Some("default-audit-refuses") => {
                let result = default_audit_path();
                assert!(
                    result.is_err(),
                    "there must be no implicit/default audit path, got {result:?}"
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
