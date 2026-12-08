//! Resolve user-supplied project/profile paths into Cargo target roots.
//!
//! The inventory layer works on real target roots. This module only maps the
//! CLI/config surface onto those roots: a project path finds `target/`, a
//! profile path ascends to its target, and Cargo's `build.target-dir` /
//! `build.build-dir` settings are honored read-only. It never creates, moves,
//! or writes anything.
//!
//! Filesystem safety is conservative. On Windows the volume is resolved from an
//! ordinary path's open handle (`GetVolumeInformationByHandleW`) instead of
//! treating a target/profile directory as a volume root, and locality is
//! confirmed with `GetVolumePathNameW`/`GetDriveTypeW` plus a handle-level
//! remote-protocol query. Reparse points and unverifiable paths are reported as
//! unknown, so no command may mutate there.
//!
//! The mutation resolver ([`resolve_for_apply`]) is deliberately narrower than
//! the read-only preview resolver. It accepts only direct, already-tagged Cargo
//! target roots, ignores inherited Cargo directory overrides, and rejects `..`
//! plus symlink/reparse components before normalizing. The sole alias allowance
//! is macOS's platform temp spelling (`/var` or `/tmp` mapping to
//! `/private/var` or `/private/tmp`), documented in the README.

use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

const CACHEDIR_TAG_NAME: &str = "CACHEDIR.TAG";
const CACHEDIR_SIGNATURE: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";
#[cfg(windows)]
const WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// One root that could not be mapped, kept for the unresolved report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootNote {
    pub path: PathBuf,
    pub reason: String,
}

/// Result of mapping user paths to target roots.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedRoots {
    pub targets: Vec<PathBuf>,
    pub unresolved: Vec<RootNote>,
}

/// A mutation root rejected before any plan or write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyRootError {
    pub path: PathBuf,
    pub reason: String,
}

impl fmt::Display for ApplyRootError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.as_os_str().is_empty() {
            write!(f, "{}", self.reason)
        } else {
            write!(f, "{}: {}", self.path.display(), self.reason)
        }
    }
}

impl std::error::Error for ApplyRootError {}

/// Resolve explicit preview roots without following symbolic links.
///
/// This is the read-only preview resolver. It may discover a project's
/// `target/`, honor Cargo configuration, add inherited Cargo directory
/// overrides, and recursively expose Cargo-tagged targets below an explicitly
/// supplied ancestor directory (a workspace root, a tree containing several
/// projects, or a configured root). Mutation must not use it; see
/// [`resolve_for_apply`].
///
/// Root selection is delegated to [`crate::inventory::discover_roots`], so the
/// same guarantees apply here: symlinks/reparse points, Git metadata, foreign
/// cache tags, tagless caches, and caches nested inside a discovered target are
/// not promoted to roots. That seam stops at candidate roots; the command's
/// single later [`crate::inventory::discover`] pass owns target classification
/// and incomplete/exclusion evidence. A directly supplied target or profile
/// path remains authoritative and is never expanded into its own nested caches.
///
/// This function deliberately does **not** collapse a target root nested inside
/// another root. Inventory now inspects actual coverage and may need to keep an
/// explicit nested root as a separate report-only/ambiguous target; dropping it
/// here would hide that evidence from the CLI and from lock-aware disposal.
#[must_use]
pub fn resolve(roots: &[PathBuf]) -> ResolvedRoots {
    resolve_with_discovery(roots, true)
}

/// Resolve the implicit/default preview scope without recursive discovery.
///
/// The documented `roots = ["."]` default is a read-only convenience that keeps
/// its historical top-level contract: it maps `./target` and Cargo-configured
/// directories, but a no-argument invocation must not silently turn into a deep
/// walk of the current working directory. Callers that know the roots were
/// supplied explicitly use [`resolve`] instead.
#[must_use]
pub fn resolve_default(roots: &[PathBuf]) -> ResolvedRoots {
    resolve_with_discovery(roots, false)
}

fn resolve_with_discovery(roots: &[PathBuf], discover_ancestors: bool) -> ResolvedRoots {
    let mut result = ResolvedRoots::default();
    for root in roots {
        let root = absolute_lexical(root);
        resolve_one(&root, discover_ancestors, &mut result);
    }
    result.targets.sort();
    result.targets.dedup();
    result.unresolved.sort_by(|a, b| a.path.cmp(&b.path));
    result.unresolved.dedup_by(|a, b| a.path == b.path);
    result
}

/// Resolve explicit target roots for a mutating `gc`/`dedupe --apply`.
///
/// Unlike [`resolve`], this function performs **no discovery**:
///
/// * every supplied path must itself be an existing, Cargo-tagged target root;
/// * project paths, profile paths, and tool-specific ancestors are not expanded;
/// * `.cargo/config*`, `CARGO_TARGET_DIR`, and `CARGO_BUILD_BUILD_DIR` are
///   ignored so an unrelated inherited directory cannot widen the plan;
/// * any `..` component is rejected before lexical normalization;
/// * symlink and Windows reparse components are rejected, except macOS's
///   platform `/var` and `/tmp` aliases, which are needed by the system temp
///   directory spelling and are documented in the README.
///
/// Every root is all-or-nothing: one invalid root refuses the whole apply so a
/// typo cannot silently mutate a different, smaller set of trees.
pub fn resolve_for_apply(roots: &[PathBuf]) -> Result<ResolvedRoots, ApplyRootError> {
    resolve_for_apply_with_env(roots, |_| None)
}

/// Internal seam for the mutation scope unit test.
///
/// The environment lookup is deliberately never consulted: mutation must not
/// inherit directory overrides. Keeping it as a parameter makes that contract
/// testable without mutating process-global environment variables.
fn resolve_for_apply_with_env(
    roots: &[PathBuf],
    _environment: impl Fn(&str) -> Option<PathBuf>,
) -> Result<ResolvedRoots, ApplyRootError> {
    if roots.is_empty() {
        return Err(ApplyRootError {
            path: PathBuf::new(),
            reason: "--apply requires at least one explicit Cargo target root".to_owned(),
        });
    }

    let mut result = ResolvedRoots::default();
    for root in roots {
        let root = check_apply_root_spelling(root)?;
        if !is_dir_no_symlink(&root) {
            return Err(ApplyRootError {
                path: root,
                reason: "is not an existing directory (or is a symlink/reparse point)".to_owned(),
            });
        }
        if !has_cargo_cache_signature(&root) {
            return Err(ApplyRootError {
                path: root,
                reason: "is not an already-tagged direct Cargo target root; --apply accepts \
                         only explicit target directories with Cargo's exact CACHEDIR.TAG signature"
                    .to_owned(),
            });
        }
        push_target(root, &mut result);
    }
    result.targets.sort();
    result.targets.dedup();
    Ok(result)
}

/// Reject mutation spellings that cannot be normalized safely.
fn check_apply_root_spelling(path: &Path) -> Result<PathBuf, ApplyRootError> {
    // Check the raw spelling before any `.`/`..` collapse. A lexical
    // normalization of `link/../target` can name a different tree than the
    // filesystem resolves, so `..` is never accepted for mutation.
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(ApplyRootError {
            path: path.to_path_buf(),
            reason: "contains a '..' component; spell the target root directly".to_owned(),
        });
    }

    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|source| ApplyRootError {
                path: path.to_path_buf(),
                reason: format!("cannot resolve against the current directory: {source}"),
            })?
            .join(path)
    };
    if absolute
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(ApplyRootError {
            path: absolute,
            reason: "contains a '..' component; spell the target root directly".to_owned(),
        });
    }
    // A drive-relative or otherwise non-absolute spelling (for example
    // `C:target` on Windows) cannot be checked component by component.
    if !absolute.is_absolute() {
        return Err(ApplyRootError {
            path: absolute,
            reason: "is not an absolute path after resolving against the current directory"
                .to_owned(),
        });
    }

    reject_link_components(&absolute)?;
    Ok(absolute_lexical(&absolute))
}

/// Check every existing prefix without normalizing across links.
fn reject_link_components(path: &Path) -> Result<(), ApplyRootError> {
    let mut prefix = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => {
                prefix.push(component.as_os_str());
                continue;
            }
            Component::CurDir => continue,
            Component::ParentDir => {
                return Err(ApplyRootError {
                    path: path.to_path_buf(),
                    reason: "contains a '..' component; spell the target root directly".to_owned(),
                });
            }
            Component::Normal(_) => prefix.push(component.as_os_str()),
        }

        match fs::symlink_metadata(&prefix) {
            Ok(metadata) if metadata.file_type().is_symlink() || is_reparse(&metadata) => {
                if is_platform_temp_alias(&prefix) {
                    continue;
                }
                return Err(ApplyRootError {
                    path: path.to_path_buf(),
                    reason: format!(
                        "crosses a symlink or reparse component at {}; --apply requires a real \
                         target directory",
                        prefix.display()
                    ),
                });
            }
            Ok(_) => {}
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(ApplyRootError {
                    path: path.to_path_buf(),
                    reason: format!(
                        "cannot inspect path component {}: {source}",
                        prefix.display()
                    ),
                });
            }
        }
    }
    Ok(())
}

fn has_cargo_cache_signature(root: &Path) -> bool {
    let tag = root.join(CACHEDIR_TAG_NAME);
    let metadata = match fs::symlink_metadata(&tag) {
        Ok(metadata) => metadata,
        Err(_) => return false,
    };
    if !metadata.is_file() || metadata.file_type().is_symlink() || is_reparse(&metadata) {
        return false;
    }
    let mut file = match fs::File::open(&tag) {
        Ok(file) => file,
        Err(_) => return false,
    };
    let mut buffer = [0_u8; CACHEDIR_SIGNATURE.len()];
    match file.read_exact(&mut buffer) {
        Ok(()) => buffer.as_slice() == CACHEDIR_SIGNATURE,
        Err(_) => false,
    }
}

/// macOS exposes `/var` and `/tmp` as documented platform aliases to
/// `/private/var` and `/private/tmp`. The system temp directory commonly uses
/// the `/var` spelling, so mutation accepts exactly those two aliases and
/// rejects every other symlink/reparse component.
fn is_platform_temp_alias(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        let expected = match path.to_str() {
            Some("/var") => ["private/var", "/private/var"],
            Some("/tmp") => ["private/tmp", "/private/tmp"],
            _ => return false,
        };
        fs::read_link(path)
            .map(|target| {
                expected
                    .iter()
                    .any(|candidate| target == Path::new(candidate))
            })
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

/// Windows reparse points are not guaranteed to be reported by `is_symlink`.
fn is_reparse(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes() & WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        let _ = metadata;
        false
    }
}

fn resolve_one(root: &Path, discover_ancestors: bool, result: &mut ResolvedRoots) {
    if let Some(target) = target_root_of(root) {
        push_target(target, result);
        return;
    }

    let mut found = Vec::new();
    let target = root.join("target");
    if is_dir_no_symlink(&target) {
        found.push(target);
    }

    if let Some(configured) = cargo_config_target_dir(root) {
        found.push(configured);
    }
    if let Some(build_dir) = cargo_config_build_dir(root) {
        found.push(build_dir);
    }
    if let Some(env_target) = env_path("CARGO_TARGET_DIR") {
        found.push(env_target);
    }
    if let Some(env_build) = env_path("CARGO_BUILD_BUILD_DIR") {
        found.push(env_build);
    }

    for candidate in found {
        let candidate = absolute_lexical(&candidate);
        if target_root_of(&candidate).is_some() {
            push_target(candidate, result);
        } else if is_dir_no_symlink(&candidate) {
            result.unresolved.push(RootNote {
                path: candidate,
                reason: "candidate Cargo target/build directory has no recognizable Cargo cache marker or profile lock".to_owned(),
            });
        }
    }

    // Direct target roots are boundaries: their own nested caches stay part of
    // the target, exactly as inventory classifies them. Only a plain upper
    // directory is searched, and only when the caller knows the path was
    // explicit rather than the implicit `.` convenience.
    if discover_ancestors && is_dir_no_symlink(root) {
        discover_targets_below(root, result);
    }

    if result
        .targets
        .iter()
        .any(|target| target.starts_with(root) || root.starts_with(target))
    {
        return;
    }
    let reason = if is_dir_no_symlink(root) {
        if discover_ancestors {
            "no Cargo target directory found for this root or below it"
        } else {
            "no Cargo target directory found for this root"
        }
    } else if fs::symlink_metadata(root).is_ok() {
        "root is not a directory or is a symlink"
    } else {
        "root does not exist"
    };
    result.unresolved.push(RootNote {
        path: root.to_path_buf(),
        reason: reason.to_owned(),
    });
}

/// Expose Cargo-tagged targets below one explicit upper directory through the
/// inventory root-only candidate seam.
///
/// The seam scans ancestor names and cache markers only; it does not enumerate
/// target artifacts. The caller's command still runs one authoritative
/// inventory over these candidates, so classification and incomplete evidence
/// stay with that single consumer. `inventory::discover_roots` returns the
/// supplied upper directory unchanged when it finds no tagged target, so that
/// retained spelling is filtered out here; the caller's existing unresolved
/// note explains it.
fn discover_targets_below(root: &Path, result: &mut ResolvedRoots) {
    let roots = [root.to_path_buf()];
    match crate::inventory::discover_roots(&roots, &[]) {
        Ok(candidates) => {
            for candidate in candidates {
                if candidate != root {
                    push_target(candidate, result);
                }
            }
        }
        Err(source) => {
            result.unresolved.push(RootNote {
                path: root.to_path_buf(),
                reason: format!("recursive target discovery failed: {source}"),
            });
        }
    }
}

fn push_target(target: PathBuf, result: &mut ResolvedRoots) {
    if !result.targets.contains(&target) {
        result.targets.push(target);
    }
}

/// If `path` is a target root or a profile directory inside one, return the
/// target root.
#[must_use]
pub fn target_root_of(path: &Path) -> Option<PathBuf> {
    if !is_dir_no_symlink(path) {
        return None;
    }
    if path.join("CACHEDIR.TAG").is_file() || has_profile_children(path) {
        return Some(path.to_path_buf());
    }
    if has_lock(path) {
        // A profile passed directly. Ascend at most four levels to a directory
        // that looks like the enclosing target. Never follow a symlink.
        let mut current = path.to_path_buf();
        for _ in 0..4 {
            let Some(parent) = current.parent() else {
                break;
            };
            current = parent.to_path_buf();
            if !is_dir_no_symlink(&current) {
                break;
            }
            if current.join("CACHEDIR.TAG").is_file() || has_profile_children(&current) {
                return Some(current);
            }
        }
    }
    None
}

fn has_profile_children(path: &Path) -> bool {
    let Ok(entries) = fs::read_dir(path) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let path = entry.path();
        entry
            .file_type()
            .map(|kind| kind.is_dir() && !kind.is_symlink() && has_lock(&path))
            .unwrap_or(false)
    })
}

fn has_lock(path: &Path) -> bool {
    [".cargo-lock", ".cargo-build-lock", ".cargo-artifact-lock"]
        .into_iter()
        .any(|name| {
            fs::symlink_metadata(path.join(name))
                .map(|meta| meta.is_file())
                .unwrap_or(false)
        })
}

fn is_dir_no_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|meta| meta.is_dir() && !meta.file_type().is_symlink())
        .unwrap_or(false)
}

fn cargo_config_target_dir(root: &Path) -> Option<PathBuf> {
    config_path(root, "target-dir")
}

fn cargo_config_build_dir(root: &Path) -> Option<PathBuf> {
    config_path(root, "build-dir")
}

fn config_path(root: &Path, key: &str) -> Option<PathBuf> {
    for name in [".cargo/config.toml", ".cargo/config"] {
        let path = root.join(name);
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(value) = text.parse::<toml::Value>() else {
            continue;
        };
        let Some(build) = value.get("build").and_then(toml::Value::as_table) else {
            continue;
        };
        let Some(value) = build.get(key) else {
            continue;
        };
        let raw = value.as_str().map(PathBuf::from).or_else(|| {
            value
                .get("path")
                .and_then(toml::Value::as_str)
                .map(PathBuf::from)
        });
        if let Some(raw) = raw {
            return Some(if raw.is_absolute() {
                raw
            } else {
                root.join(raw)
            });
        }
    }
    None
}

fn env_path(key: &str) -> Option<PathBuf> {
    let value = std::env::var_os(key)?;
    if value.is_empty() {
        return None;
    }
    let path = PathBuf::from(value);
    Some(if path.is_absolute() {
        path
    } else {
        std::env::current_dir().ok()?.join(path)
    })
}

fn absolute_lexical(path: &Path) -> PathBuf {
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
    out
}

/// Conservative local-filesystem check.
///
/// Unknown filesystem names are rejected: mutation is never allowed there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilesystemSafety {
    Local,
    Network,
    Unknown,
}

/// A filesystem-safety decision and the evidence behind it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FilesystemCheck {
    pub(crate) safety: FilesystemSafety,
    /// Why the path was not accepted. Present whenever `safety` is not
    /// [`FilesystemSafety::Local`], so callers can report the real cause
    /// instead of guessing.
    pub(crate) detail: Option<String>,
}

impl FilesystemCheck {
    fn local() -> Self {
        Self {
            safety: FilesystemSafety::Local,
            detail: None,
        }
    }

    fn network(detail: String) -> Self {
        Self {
            safety: FilesystemSafety::Network,
            detail: Some(detail),
        }
    }

    fn unknown(detail: String) -> Self {
        Self {
            safety: FilesystemSafety::Unknown,
            detail: Some(detail),
        }
    }
}

const NETWORK_FILESYSTEMS: &[&str] =
    &["nfs", "smb", "cifs", "afp", "webdav", "sshfs", "fuse", "9p"];
const LOCAL_FILESYSTEMS: &[&str] = &[
    "apfs",
    "hfs",
    "hfsx",
    "ufs",
    "ext2",
    "ext3",
    "ext4",
    "xfs",
    "btrfs",
    "zfs",
    "tmpfs",
    "overlay",
    "overlayfs",
    "ntfs",
    "refs",
    "exfat",
    "fat",
    "fat32",
];

#[must_use]
pub fn filesystem_safety(path: &Path) -> FilesystemSafety {
    filesystem_check(path).safety
}

/// Like [`filesystem_safety`] but preserves the inspection evidence.
#[must_use]
pub(crate) fn filesystem_check(path: &Path) -> FilesystemCheck {
    platform_filesystem_check(path)
}

fn classify_fs_name(name: &str) -> FilesystemCheck {
    let name = name.to_ascii_lowercase();
    if NETWORK_FILESYSTEMS
        .iter()
        .any(|needle| name.contains(needle))
    {
        FilesystemCheck::network(format!(
            "filesystem {name:?} is classified as network storage"
        ))
    } else if LOCAL_FILESYSTEMS.iter().any(|allowed| name == *allowed) {
        FilesystemCheck::local()
    } else {
        FilesystemCheck::unknown(format!(
            "filesystem {name:?} is not in the conservative local allowlist"
        ))
    }
}

#[cfg(not(windows))]
fn platform_filesystem_check(path: &Path) -> FilesystemCheck {
    match platform_fs_name(path) {
        Some(name) => classify_fs_name(&name),
        None => FilesystemCheck::unknown(format!(
            "cannot determine the filesystem type for {}",
            path.display()
        )),
    }
}

#[cfg(target_os = "macos")]
fn platform_fs_name(path: &Path) -> Option<String> {
    use std::ffi::CStr;
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c_path.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    Some(
        unsafe { CStr::from_ptr(stat.f_fstypename.as_ptr()) }
            .to_string_lossy()
            .into_owned(),
    )
}

#[cfg(target_os = "linux")]
fn platform_fs_name(path: &Path) -> Option<String> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c_path.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    let name = match stat.f_type as u64 {
        0x6969 => "nfs",
        0x517b => "smb",
        0xff534d42 => "cifs",
        0x65735546 => "fuse",
        0x01021997 => "9p",
        0xef53 => "ext4",
        0x58465342 => "xfs",
        0x9123683e => "btrfs",
        0x2fc12fc1 => "zfs",
        0x01021994 => "tmpfs",
        0x794c7630 => "overlay",
        _ => "unknown",
    };
    Some(name.to_owned())
}

#[cfg(windows)]
fn platform_filesystem_check(path: &Path) -> FilesystemCheck {
    match windows_filesystem_check(path) {
        Ok(check) => check,
        Err(error) => FilesystemCheck::unknown(format!(
            "cannot verify that {} is on a local filesystem: {error}",
            path.display()
        )),
    }
}

/// Resolve the volume from an open handle instead of treating `path` as a
/// volume root.
///
/// `GetVolumeInformationW` requires a root-directory path and fails with
/// `ERROR_DIR_NOT_ROOT` for ordinary Cargo target/profile directories. The
/// handle-based query works for any file or directory, including a mapped or
/// UNC network path. The final path component is opened with
/// `FILE_FLAG_OPEN_REPARSE_POINT` and rejected if it is a reparse point, and
/// locality must be confirmed by `GetVolumePathNameW` plus `GetDriveTypeW`.
/// Every unexpected or unverifiable case returns `Unknown`, never `Local`.
#[cfg(windows)]
fn windows_filesystem_check(path: &Path) -> std::io::Result<FilesystemCheck> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetDriveTypeW,
        SYNCHRONIZE,
    };

    const DRIVE_UNKNOWN: u32 = 0;
    const DRIVE_NO_ROOT_DIR: u32 = 1;
    const DRIVE_REMOTE: u32 = 4;

    let mut options = fs::OpenOptions::new();
    options
        .access_mode(FILE_READ_ATTRIBUTES | SYNCHRONIZE)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    let file = options.open(path)?;

    if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Ok(FilesystemCheck::unknown(format!(
            "{} is a reparse point; its link target's volume is not trusted",
            path.display()
        )));
    }

    let handle = file.as_raw_handle() as HANDLE;
    if windows_is_remote(handle)? {
        return Ok(FilesystemCheck::network(format!(
            "{} is on a remote filesystem (FILE_REMOTE_PROTOCOL_INFO)",
            path.display()
        )));
    }

    let filesystem = windows_fs_name(&file)?;
    let volume_root = windows_volume_root(path)?;
    // SAFETY: `volume_root` is NUL-terminated and starts with a non-empty path.
    let drive_type = unsafe { GetDriveTypeW(volume_root.as_ptr()) };
    match drive_type {
        DRIVE_REMOTE => {
            return Ok(FilesystemCheck::network(format!(
                "{} is on a remote drive (GetDriveTypeW returned DRIVE_REMOTE)",
                path.display()
            )));
        }
        DRIVE_UNKNOWN | DRIVE_NO_ROOT_DIR => {
            return Ok(FilesystemCheck::unknown(format!(
                "{} is on a drive whose locality cannot be verified (GetDriveTypeW returned {drive_type})",
                path.display()
            )));
        }
        _ => {}
    }
    Ok(classify_fs_name(&filesystem))
}

/// `true` only for the documented "this handle does not answer this class"
/// answers, i.e. a positively local file.
///
/// `ERROR_NOACCESS` is deliberately absent: it reports that the request buffer
/// itself was refused (typically because it was misaligned), so it proves
/// nothing about locality and must stay fail-closed.
#[cfg(windows)]
fn remote_protocol_means_local(code: u32) -> bool {
    matches!(
        code,
        windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER
            | windows_sys::Win32::Foundation::ERROR_INVALID_FUNCTION
            | windows_sys::Win32::Foundation::ERROR_NOT_SUPPORTED
            | windows_sys::Win32::Foundation::ERROR_CALL_NOT_IMPLEMENTED
    )
}

/// An 8-byte-aligned `FILE_REMOTE_PROTOCOL_INFO` request buffer.
///
/// `windows-sys` models the structure with 4-byte alignment, but the kernel's
/// probe for this information class requires an 8-byte-aligned user buffer.
/// A 4-aligned buffer is rejected with `ERROR_NOACCESS` (998) before any
/// information is returned. This wrapper raises the alignment without changing
/// the field layout or the size passed to `GetFileInformationByHandleEx`.
#[cfg(windows)]
#[repr(C, align(8))]
struct RemoteProtocolInfo(windows_sys::Win32::Storage::FileSystem::FILE_REMOTE_PROTOCOL_INFO);

#[cfg(windows)]
const _: () = {
    assert!(std::mem::align_of::<RemoteProtocolInfo>() >= 8);
    assert!(
        std::mem::align_of::<RemoteProtocolInfo>()
            >= std::mem::align_of::<
                windows_sys::Win32::Storage::FileSystem::FILE_REMOTE_PROTOCOL_INFO,
            >()
    );
    assert!(
        std::mem::size_of::<RemoteProtocolInfo>()
            >= std::mem::size_of::<
                windows_sys::Win32::Storage::FileSystem::FILE_REMOTE_PROTOCOL_INFO,
            >()
    );
};

#[cfg(windows)]
impl RemoteProtocolInfo {
    /// The documented request fields, with every reserved byte zeroed.
    ///
    /// `FILE_REMOTE_PROTOCOL_INFO` is an input/output parameter: the caller
    /// supplies `StructureVersion` (2 for Windows 8/Windows Server 2012 and
    /// later) and `StructureSize` (`sizeof` of the structure) before the call.
    fn request() -> Self {
        use windows_sys::Win32::Storage::FileSystem::FILE_REMOTE_PROTOCOL_INFO;
        Self(FILE_REMOTE_PROTOCOL_INFO {
            StructureVersion: 2,
            StructureSize: u16::try_from(std::mem::size_of::<FILE_REMOTE_PROTOCOL_INFO>())
                .expect("FILE_REMOTE_PROTOCOL_INFO fits in a USHORT"),
            ..FILE_REMOTE_PROTOCOL_INFO::default()
        })
    }
}

/// `true` only when the open handle positively reports a remote protocol.
///
/// Local files normally reject `FileRemoteProtocolInfo` with
/// `ERROR_INVALID_PARAMETER`; a few local filesystems report a different
/// unsupported error. `ERROR_NOACCESS` is not a documented "this class is not
/// supported here" answer, so it is treated as "cannot verify" and propagated
/// so the caller fails closed.
#[cfg(windows)]
fn windows_is_remote(handle: windows_sys::Win32::Foundation::HANDLE) -> std::io::Result<bool> {
    use std::ffi::c_void;
    use std::mem::size_of;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_REMOTE_PROTOCOL_INFO, FileRemoteProtocolInfo, GetFileInformationByHandleEx,
    };

    let mut info = RemoteProtocolInfo::request();
    // SAFETY: `info` is valid, 8-byte-aligned writable storage of at least the
    // requested class's size, and the handle remains owned by the caller. The
    // declared buffer size is the native structure size, matching
    // `StructureSize`.
    let result = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileRemoteProtocolInfo,
            (&raw mut info.0).cast::<c_void>(),
            u32::try_from(size_of::<FILE_REMOTE_PROTOCOL_INFO>())
                .expect("FILE_REMOTE_PROTOCOL_INFO fits in a DWORD"),
        )
    };
    if result != 0 {
        return Ok(info.0.Protocol != 0);
    }
    let source = std::io::Error::last_os_error();
    match source
        .raw_os_error()
        .and_then(|code| u32::try_from(code).ok())
    {
        Some(code) if remote_protocol_means_local(code) => Ok(false),
        _ => Err(source),
    }
}

#[cfg(windows)]
fn windows_fs_name(file: &fs::File) -> std::io::Result<String> {
    use std::os::windows::io::AsRawHandle;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationByHandleW;

    let mut fs_name = [0_u16; 64];
    // SAFETY: the optional volume-name/serial/component buffers are null with
    // zero/absent outputs, and `fs_name` is valid writable storage. The handle
    // remains owned by the caller.
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            file.as_raw_handle() as HANDLE,
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            null_mut(),
            fs_name.as_mut_ptr(),
            fs_name.len() as u32,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let len = fs_name
        .iter()
        .position(|code| *code == 0)
        .unwrap_or(fs_name.len());
    Ok(String::from_utf16_lossy(&fs_name[..len]))
}

#[cfg(windows)]
fn windows_volume_root(path: &Path) -> std::io::Result<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetVolumePathNameW;

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut root = vec![0_u16; 32_768];
    // SAFETY: `wide` is NUL-terminated and `root` is valid writable storage
    // for its stated length.
    let ok = unsafe { GetVolumePathNameW(wide.as_ptr(), root.as_mut_ptr(), root.len() as u32) };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let len = root
        .iter()
        .position(|code| *code == 0)
        .unwrap_or(root.len());
    root.truncate(len);
    if root.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "GetVolumePathNameW returned an empty volume root",
        ));
    }
    // GetDriveTypeW requires a NUL-terminated root path.
    root.push(0);
    Ok(root)
}

#[cfg(not(any(unix, windows)))]
fn platform_fs_name(_path: &Path) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    const TAG: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

    #[test]
    fn maps_project_to_target_and_profile_to_target() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        let profile = target.join("debug");
        fs::create_dir_all(&profile).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();

        let resolved = resolve(&[dir.path().to_path_buf()]);
        assert_eq!(resolved.targets, vec![target.clone()]);
        assert!(resolved.unresolved.is_empty());

        let resolved = resolve(&[profile]);
        assert_eq!(resolved.targets, vec![target]);
    }

    #[test]
    fn reports_missing_target_without_creating_anything() {
        let dir = TempDir::new().unwrap();
        let project = dir.path().join("project");
        fs::create_dir_all(&project).unwrap();
        let resolved = resolve(std::slice::from_ref(&project));
        assert!(resolved.targets.is_empty());
        assert_eq!(resolved.unresolved.len(), 1);
        assert!(!project.join("target").exists());
    }

    #[test]
    fn reads_cargo_target_dir_read_only() {
        let dir = TempDir::new().unwrap();
        let custom = dir.path().join("custom-target");
        let profile = custom.join("release");
        fs::create_dir_all(&profile).unwrap();
        fs::write(custom.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        let cargo = dir.path().join(".cargo");
        fs::create_dir_all(&cargo).unwrap();
        fs::write(
            cargo.join("config.toml"),
            "[build]\ntarget-dir = \"custom-target\"\n",
        )
        .unwrap();
        let resolved = resolve(&[dir.path().to_path_buf()]);
        assert_eq!(resolved.targets, vec![custom]);
    }

    #[test]
    fn local_filesystem_is_recognized_for_tempdir() {
        let dir = TempDir::new().unwrap();
        let check = filesystem_check(dir.path());
        assert_eq!(check.safety, FilesystemSafety::Local, "{check:?}");
        assert!(check.detail.is_none());
    }

    #[test]
    fn unsafe_filesystem_evidence_is_reported() {
        let network = classify_fs_name("nfs");
        assert_eq!(network.safety, FilesystemSafety::Network, "{network:?}");
        assert!(network.detail.unwrap_or_default().contains("network"));

        let unknown = classify_fs_name("ceph");
        assert_eq!(unknown.safety, FilesystemSafety::Unknown, "{unknown:?}");
        assert!(unknown.detail.unwrap_or_default().contains("allowlist"));

        let local = classify_fs_name("APFS");
        assert_eq!(local.safety, FilesystemSafety::Local, "{local:?}");
        assert!(local.detail.is_none());
    }

    #[test]
    fn missing_path_is_unknown_with_evidence() {
        let dir = TempDir::new().unwrap();
        let missing = dir.path().join("not-there");
        let check = filesystem_check(&missing);
        assert_eq!(check.safety, FilesystemSafety::Unknown, "{check:?}");
        assert!(check.detail.is_some(), "{check:?}");
    }

    #[cfg(windows)]
    #[test]
    fn windows_remote_protocol_rejects_noaccess_and_accepts_local_answers() {
        use windows_sys::Win32::Foundation::ERROR_NOACCESS;

        // ERROR_NOACCESS (998) is the kernel refusing the request buffer, not
        // a documented "this class is unsupported here" local answer. Before
        // the fix, both native ReFS and NTFS runners stopped here with 998.
        assert!(
            !remote_protocol_means_local(ERROR_NOACCESS),
            "ERROR_NOACCESS must stay fail-closed, never classify the path as local"
        );
        for code in [
            windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER,
            windows_sys::Win32::Foundation::ERROR_INVALID_FUNCTION,
            windows_sys::Win32::Foundation::ERROR_NOT_SUPPORTED,
            windows_sys::Win32::Foundation::ERROR_CALL_NOT_IMPLEMENTED,
        ] {
            assert!(
                remote_protocol_means_local(code),
                "{code} is a documented local answer"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_remote_protocol_request_sets_documented_fields() {
        let request = RemoteProtocolInfo::request();
        assert_eq!(
            request.0.StructureVersion, 2,
            "StructureVersion must be 2 for Windows 8 / Server 2012 and later"
        );
        assert_eq!(
            usize::from(request.0.StructureSize),
            std::mem::size_of::<windows_sys::Win32::Storage::FileSystem::FILE_REMOTE_PROTOCOL_INFO>(
            ),
            "StructureSize must equal sizeof(FILE_REMOTE_PROTOCOL_INFO)"
        );
        assert!(
            std::mem::align_of::<RemoteProtocolInfo>() >= 8,
            "FileRemoteProtocolInfo requires an 8-byte-aligned request buffer"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_local_probe_uses_handle_based_remote_protocol_query() {
        use std::os::windows::io::AsRawHandle;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("local-probe");
        fs::write(&path, b"local").unwrap();
        let file = fs::File::open(&path).unwrap();
        // The direct classifier must return Local with no error evidence; a
        // 998 here regressed every nested target into Unknown on NTFS and ReFS.
        let check = filesystem_check(&path);
        assert_eq!(check.safety, FilesystemSafety::Local, "{check:?}");
        assert!(check.detail.is_none(), "{check:?}");
        let remote =
            windows_is_remote(file.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE)
                .expect("local file must produce a verifiable locality answer");
        assert!(!remote, "a local file must not report a remote protocol");
    }

    #[cfg(windows)]
    #[test]
    fn windows_resolves_volume_for_nested_target_directories() {
        let dir = TempDir::new().unwrap();
        let project = dir.path().join("project");
        let target = project.join("target");
        let profile = target.join("debug");
        let deps = profile.join("deps");
        fs::create_dir_all(&deps).unwrap();
        fs::write(deps.join("artifact.rlib"), b"ferun").unwrap();

        // Regression: GetVolumeInformationW requires a volume root and fails
        // with ERROR_DIR_NOT_ROOT for these ordinary nested Cargo directories.
        // The handle-based probe must identify the real volume instead. This is
        // the gate du/gc/dedupe use through filesystem_safety.
        for path in [&target, &profile, &deps] {
            let check = filesystem_check(path);
            assert_eq!(check.safety, FilesystemSafety::Local, "{check:?}");
            assert!(check.detail.is_none(), "{check:?}");
        }
        let artifact = deps.join("artifact.rlib");
        assert_eq!(filesystem_safety(&artifact), FilesystemSafety::Local);
        // Directly exercise the handle-based volume query on a non-root file:
        // GetVolumeInformationW would fail with ERROR_DIR_NOT_ROOT here.
        let file = fs::File::open(&artifact).unwrap();
        let name = windows_fs_name(&file).expect("handle-based volume query");
        assert!(!name.is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn windows_rejects_reparse_points_fail_closed() {
        use std::os::windows::fs::symlink_dir;

        let dir = TempDir::new().unwrap();
        let target = dir.path().join("real");
        fs::create_dir_all(&target).unwrap();
        let link = dir.path().join("junction-like");
        match symlink_dir(&target, &link) {
            Ok(()) => {}
            // Creating a directory symlink needs Developer Mode or
            // SeCreateSymbolicLinkPrivilege. Skip when the host refuses it.
            Err(error)
                if error.kind() == std::io::ErrorKind::PermissionDenied
                    || matches!(error.raw_os_error(), Some(5 | 50 | 1314)) =>
            {
                eprintln!("skipping reparse probe: cannot create directory symlink: {error}");
                return;
            }
            Err(error) => panic!("create directory symlink: {error}"),
        }

        let check = filesystem_check(&link);
        assert_eq!(check.safety, FilesystemSafety::Unknown, "{check:?}");
        assert!(
            check
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("reparse point"),
            "{check:?}"
        );
    }

    #[test]
    fn explicit_nested_target_roots_survive_until_inventory_coverage() {
        let dir = TempDir::new().unwrap();
        let outer = dir.path().join("target");
        let outer_profile = outer.join("debug");
        fs::create_dir_all(outer_profile.join("deps")).unwrap();
        fs::write(outer.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(outer_profile.join(".cargo-lock"), b"").unwrap();
        fs::write(outer_profile.join("deps/outer-only.rlib"), b"outer").unwrap();

        // A nested Cargo target that the old resolver dropped before inventory
        // could analyze coverage. It has unique evidence, so inventory must
        // keep it as an explicit report-only/ambiguous target rather than
        // silently folding it into the outer root.
        let nested = outer_profile.join("nested-target");
        let nested_profile = nested.join("debug");
        fs::create_dir_all(nested_profile.join("deps")).unwrap();
        fs::write(nested.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(nested_profile.join(".cargo-lock"), b"").unwrap();
        fs::write(
            nested_profile.join("deps/nested-only.rlib"),
            b"nested-unique",
        )
        .unwrap();

        let resolved = resolve(&[outer.clone(), nested.clone()]);
        assert_eq!(resolved.targets, vec![outer.clone(), nested.clone()]);
        assert!(resolved.unresolved.is_empty());

        let inventory =
            crate::inventory::discover(&resolved.targets, &[]).expect("inventory both roots");
        assert_eq!(
            inventory.targets.len(),
            2,
            "inventory must analyze both explicit roots, not receive a pre-collapsed list"
        );
        assert!(
            inventory.targets.iter().any(|target| target.root == nested),
            "explicit nested target was dropped before inventory"
        );
    }

    #[test]
    fn lexical_aliases_are_normalized_without_dropping_distinct_nested_roots() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        let profile = target.join("debug");
        fs::create_dir_all(&profile).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();

        let alias = target.join(".").join("debug").join("..");
        let resolved = resolve(&[target.clone(), alias]);
        assert_eq!(resolved.targets, vec![target]);
        assert!(resolved.unresolved.is_empty());
    }

    fn tagged_target(dir: &Path, name: &str) -> PathBuf {
        let target = dir.join(name);
        let profile = target.join("debug");
        fs::create_dir_all(&profile).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        target
    }

    fn workspace_project(workspace: &Path, name: &str) -> PathBuf {
        let project = workspace.join(name);
        fs::create_dir_all(project.join("src")).unwrap();
        fs::write(
            project.join("Cargo.toml"),
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(project.join("src/lib.rs"), "").unwrap();
        project
    }

    #[test]
    fn explicit_ancestor_discovers_nested_targets_beyond_the_top_level_guess() {
        let dir = TempDir::new().unwrap();
        let workspace = dir.path().join("workspace");
        let top = tagged_target(&workspace, "target");
        let nested_project = workspace_project(&workspace, "crates/app");
        let nested = tagged_target(&nested_project, "target");
        let deep_project = workspace_project(&workspace, "tools/bench");
        let deep = tagged_target(&deep_project, "target");

        let resolved = resolve(std::slice::from_ref(&workspace));
        assert_eq!(
            resolved.targets,
            vec![nested.clone(), top.clone(), deep.clone()],
            "an explicit ancestor must expose every tagged target below it, not just the \
             guessed top-level target/: {resolved:#?}"
        );
        assert!(resolved.unresolved.is_empty(), "{resolved:#?}");

        // Every explicitly supplied root stays authoritative, and the
        // ancestor-discovered copy deduplicates against the direct spelling.
        let resolved = resolve(&[workspace, deep.clone(), nested.clone(), top.clone()]);
        assert_eq!(
            resolved.targets,
            vec![nested, top, deep],
            "explicit and discovered spellings must deduplicate: {resolved:#?}"
        );
        assert!(resolved.unresolved.is_empty(), "{resolved:#?}");
    }

    #[test]
    fn ancestor_resolution_stops_at_candidates_for_the_command_inventory() {
        let dir = TempDir::new().unwrap();
        let workspace = dir.path().join("workspace");
        let target = tagged_target(&workspace_project(&workspace, "app"), "target");
        fs::create_dir_all(target.join("debug/deps")).unwrap();
        fs::write(target.join("debug/deps/libapp.rlib"), b"app").unwrap();

        let before = crate::inventory::inspected_artifact_count();
        let resolved = resolve(std::slice::from_ref(&workspace));
        assert_eq!(resolved.targets, vec![target.clone()], "{resolved:#?}");
        assert_eq!(
            crate::inventory::inspected_artifact_count(),
            before,
            "preview resolution must stop at root candidates instead of statting every artifact"
        );

        // The single authoritative consumer still gets the exact target
        // inventory after resolution.
        let inventory =
            crate::inventory::discover(std::slice::from_ref(&target), &[]).expect("inventory");
        assert_eq!(inventory.targets.len(), 1, "{inventory:#?}");
        assert_eq!(
            crate::inventory::inspected_artifact_count(),
            before + 1,
            "the command must inspect the fixture artifact exactly once, after root resolution"
        );
    }

    #[test]
    fn implicit_default_scope_keeps_the_top_level_only_contract() {
        let dir = TempDir::new().unwrap();
        let workspace = dir.path().join("workspace");
        let top = tagged_target(&workspace, "target");
        let nested = tagged_target(&workspace_project(&workspace, "crates/app"), "target");

        // The config default `roots = ["."]` stays the documented top-level
        // convenience; it must not turn a no-argument run into a deep scan.
        let resolved = resolve_default(std::slice::from_ref(&workspace));
        assert_eq!(resolved.targets, vec![top.clone()], "{resolved:#?}");
        assert!(resolved.unresolved.is_empty(), "{resolved:#?}");
        assert!(
            !resolved.targets.contains(&nested),
            "implicit default scope must not recursively discover {nested:?}"
        );

        let resolved = resolve(std::slice::from_ref(&workspace));
        assert_eq!(
            resolved.targets,
            vec![nested, top],
            "explicit ancestor scope must discover both targets"
        );
    }

    #[test]
    fn ancestor_discovery_excludes_foreign_tagless_symlinked_and_nested_caches() {
        let dir = TempDir::new().unwrap();
        let workspace = dir.path().join("workspace");
        let valid = tagged_target(&workspace_project(&workspace, "app"), "target");

        // A foreign cache tag is a boundary, not a discovered Cargo root.
        let foreign = workspace.join("vendor/foreign-cache");
        fs::create_dir_all(foreign.join("debug")).unwrap();
        fs::write(
            foreign.join("CACHEDIR.TAG"),
            b"Signature: 00000000000000000000000000000000",
        )
        .unwrap();
        fs::write(foreign.join("debug/.cargo-lock"), b"").unwrap();

        // A tagless profile-shaped cache is unrecognized and stays out.
        let tagless = workspace.join("legacy/output");
        fs::create_dir_all(tagless.join("debug/deps")).unwrap();
        fs::write(tagless.join("debug/.cargo-lock"), b"").unwrap();
        fs::write(tagless.join("debug/deps/tagless.rlib"), b"tagless").unwrap();

        // A cache nested inside a discovered target must not become a root.
        let nested_cache = valid.join("private-cache");
        fs::create_dir_all(nested_cache.join("debug")).unwrap();
        fs::write(nested_cache.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(nested_cache.join("debug/.cargo-lock"), b"").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link_parent = workspace.join("linked");
            fs::create_dir_all(&link_parent).unwrap();
            symlink(&valid, link_parent.join("target")).unwrap();
        }

        let resolved = resolve(std::slice::from_ref(&workspace));
        assert_eq!(
            resolved.targets,
            vec![valid],
            "foreign, tagless, symlinked, or nested caches must not be exposed: {resolved:#?}"
        );
        assert!(resolved.unresolved.is_empty(), "{resolved:#?}");
    }

    #[test]
    fn ancestor_discovery_reports_a_root_with_no_cargo_target() {
        let dir = TempDir::new().unwrap();
        let empty = dir.path().join("empty-workspace");
        fs::create_dir_all(empty.join("crates/app/src")).unwrap();
        fs::write(
            empty.join("crates/app/Cargo.toml"),
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();

        let resolved = resolve(std::slice::from_ref(&empty));
        assert!(resolved.targets.is_empty(), "{resolved:#?}");
        assert_eq!(resolved.unresolved.len(), 1, "{resolved:#?}");
        assert_eq!(resolved.unresolved[0].path, empty);
        assert!(
            resolved.unresolved[0]
                .reason
                .contains("no Cargo target directory found"),
            "{resolved:#?}"
        );
        assert!(
            !empty.join("target").exists(),
            "resolution must never create a target"
        );
    }

    #[test]
    fn apply_accepts_only_direct_tagged_target_roots() {
        let dir = TempDir::new().unwrap();
        let target = tagged_target(dir.path(), "target");
        let resolved = resolve_for_apply(std::slice::from_ref(&target)).unwrap();
        assert_eq!(resolved.targets, vec![target.clone()]);
        assert!(resolved.unresolved.is_empty());

        // A project path is never expanded to its target/ child for mutation.
        let project = dir.path().join("project");
        fs::create_dir_all(project.join("target")).unwrap();
        let error = resolve_for_apply(std::slice::from_ref(&dir.path().to_path_buf())).unwrap_err();
        assert!(error.reason.contains("already-tagged"), "{error}");

        // A profile path is never expanded to its enclosing target.
        let profile = target.join("debug");
        let error = resolve_for_apply(&[profile]).unwrap_err();
        assert!(error.reason.contains("already-tagged"), "{error}");

        // A tagged directory missing from the path is refused rather than
        // discovered.
        let missing = dir.path().join("missing-target");
        let error = resolve_for_apply(&[missing]).unwrap_err();
        assert!(error.reason.contains("directory"), "{error}");
    }

    #[test]
    fn apply_rejects_parent_components_before_normalizing() {
        let dir = TempDir::new().unwrap();
        let first = tagged_target(dir.path(), "first-target");
        let second = tagged_target(dir.path(), "second-target");

        // Lexically this normalizes to the second target. Mutation must not
        // accept the spelling because a symlink at `first-target` could make
        // the filesystem resolve a different tree.
        let alias = first.join("..").join("second-target");
        let error = resolve_for_apply(&[alias]).unwrap_err();
        assert!(error.reason.contains(".."), "{error}");

        let profile_alias = second.join("debug").join("..");
        let error = resolve_for_apply(&[profile_alias]).unwrap_err();
        assert!(error.reason.contains(".."), "{error}");
    }

    #[test]
    fn apply_ignores_inherited_directory_overrides() {
        let dir = TempDir::new().unwrap();
        let explicit = tagged_target(dir.path(), "explicit-target");
        let inherited = tagged_target(dir.path(), "inherited-target");
        let consulted = std::cell::Cell::new(false);

        let resolved = resolve_for_apply_with_env(std::slice::from_ref(&explicit), |key| {
            if key == "CARGO_TARGET_DIR" || key == "CARGO_BUILD_BUILD_DIR" {
                consulted.set(true);
                Some(inherited.clone())
            } else {
                None
            }
        })
        .unwrap();

        assert!(
            !consulted.get(),
            "mutation must not consult inherited Cargo directory overrides"
        );
        assert_eq!(
            resolved.targets,
            vec![explicit],
            "only the explicitly authorized root may be in the mutation plan"
        );
    }

    #[cfg(unix)]
    #[test]
    fn apply_rejects_symlink_components_before_normalizing() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().unwrap();
        let target = tagged_target(dir.path(), "real-target");
        let link = dir.path().join("linked-target");
        symlink(&target, &link).unwrap();

        let error = resolve_for_apply(&[link]).unwrap_err();
        assert!(error.reason.contains("symlink"), "{error}");

        let parent = dir.path().join("real-parent");
        fs::create_dir_all(&parent).unwrap();
        let nested = parent.join("nested-target");
        fs::create_dir_all(nested.join("debug")).unwrap();
        fs::write(nested.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(nested.join("debug/.cargo-lock"), b"").unwrap();
        let parent_link = dir.path().join("linked-parent");
        symlink(&parent, &parent_link).unwrap();
        let error = resolve_for_apply(&[parent_link.join("nested-target")]).unwrap_err();
        assert!(error.reason.contains("symlink"), "{error}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn apply_accepts_macos_temp_alias_but_not_other_symlinks() {
        let dir = TempDir::new().unwrap();
        let target = tagged_target(dir.path(), "temp-target");
        let resolved = resolve_for_apply(std::slice::from_ref(&target)).unwrap();
        assert_eq!(resolved.targets, vec![target.clone()]);

        // This is the required platform temp spelling; any additional link
        // below it remains refused (covered by the Unix symlink test).
        assert!(
            fs::canonicalize(&target)
                .map(|canonical| canonical != target)
                .unwrap_or(false)
                || target.starts_with(std::env::temp_dir()),
            "macOS temp fixture should exercise the documented platform alias"
        );
    }
}
