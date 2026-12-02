//! Non-blocking exclusive Cargo profile locks.
//!
//! Ferun never creates, truncates, or follows a lock file. It takes an
//! exclusive `flock` on every lock file that already exists in a profile
//! directory, but only when the observed evidence names an unambiguous Cargo
//! layout that Cargo itself serializes:
//!
//! * **legacy**: `.cargo-lock` is already present and there is no
//!   `.cargo-build-lock`; `.cargo-artifact-lock` is also held when it exists.
//! * **co-located modern**: `.cargo-build-lock`, `.cargo-lock`, and
//!   `.cargo-artifact-lock` are **all** already present and are acquired in
//!   that order. A modern profile missing any one of these three is uncertain
//!   (for example a mixed 1.91+1.100 workspace or a check-only run that did
//!   not create the artifact gate) and is report-only rather than lockable.
//!
//! A `.cargo-build-lock` without `.cargo-lock` is the split/old Cargo 1.100
//! build-directory marker. It is ambiguous rather than lockable: an older
//! Cargo can create `.cargo-lock` in the same directory and build concurrently
//! while Ferun holds only the build lock. Ambiguous, missing, or suspicious
//! evidence is reported and the profile is skipped; Ferun never creates the
//! missing lock to make the profile appear safe.
//!
//! All required locks are acquired non-blocking and exclusively. Each opened
//! file is checked against the identity observed during read-only inspection
//! (and, on Unix, re-checked against its path), and the lock layout is
//! re-observed after acquisition. A lock that appears, disappears, is
//! replaced, or changes layout while Ferun is acquiring aborts the whole
//! profile.
//!
//! This covers normal concurrent Cargo compilation. It does **not** cover a
//! wholesale `cargo clean`, nor arbitrary readers spawned by `cargo run` /
//! `cargo test` after compilation. `--apply` therefore requires a quiescent
//! window for those actions; see the README.

#[cfg(any(unix, windows))]
use crate::hash::FileKey;
use crate::hash::FileStamp;
use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

/// Cargo lock files in modern acquisition order.
pub const LOCK_NAMES: [&str; 3] = [".cargo-build-lock", ".cargo-lock", ".cargo-artifact-lock"];

/// Why a profile could not be locked for mutation.
#[derive(Debug)]
pub enum LockError {
    Missing {
        profile: PathBuf,
    },
    /// The lock evidence is incomplete or names a split build directory or an
    /// old Cargo 1.100 marker. A legacy Cargo could still create
    /// `.cargo-lock` concurrently, or a modern profile may be check-only or
    /// mixed-generation, so the profile is report-only rather than
    /// mutation-safe.
    Ambiguous {
        profile: PathBuf,
        reason: String,
    },
    Busy {
        path: PathBuf,
    },
    Unsafe {
        path: PathBuf,
        reason: String,
    },
    Io {
        path: PathBuf,
        source: io::Error,
    },
}

impl std::fmt::Display for LockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing { profile } => write!(
                f,
                "no existing Cargo lock file in {}; refusing to create one",
                profile.display()
            ),
            Self::Ambiguous { profile, reason } => write!(
                f,
                "ambiguous Cargo lock evidence in {}: {reason}",
                profile.display()
            ),
            Self::Busy { path } => write!(f, "Cargo lock is busy: {}", path.display()),
            Self::Unsafe { path, reason } => {
                write!(f, "unsafe Cargo lock {}: {reason}", path.display())
            }
            Self::Io { path, source } => {
                write!(f, "cannot open Cargo lock {}: {source}", path.display())
            }
        }
    }
}

impl std::error::Error for LockError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Set of Cargo lock files present in a profile directory, with their
/// identities, in Cargo acquisition order. `None` means the file was not
/// present at inspection time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockPresence {
    pub build: Option<FileStamp>,
    pub target: Option<FileStamp>,
    pub artifact: Option<FileStamp>,
}

/// Presence and regular-file shape of each Cargo lock path, without opening
/// the file. Used after acquisition, when Windows' own exclusive handles make
/// a metadata re-open impossible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LockShape {
    build: bool,
    target: bool,
    artifact: bool,
}

/// Observe only presence and file type for every Cargo lock path.
fn lock_shape(profile: &Path) -> Result<LockShape, LockError> {
    Ok(LockShape {
        build: lock_path_present(&profile.join(".cargo-build-lock"))?,
        target: lock_path_present(&profile.join(".cargo-lock"))?,
        artifact: lock_path_present(&profile.join(".cargo-artifact-lock"))?,
    })
}

/// Whether a lock path names a regular, non-symlink file.
fn lock_path_present(path: &Path) -> Result<bool, LockError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(LockError::Unsafe {
            path: path.to_path_buf(),
            reason: "lock path is a symlink".to_owned(),
        }),
        Ok(meta) if !meta.is_file() => Err(LockError::Unsafe {
            path: path.to_path_buf(),
            reason: "lock path is not a regular file".to_owned(),
        }),
        Ok(_) => Ok(true),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(LockError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// The identity and metadata of a lock file, without following symlinks.
///
/// Unix reads metadata only. Windows needs a file open to learn the native
/// file ID; that is safe before Ferun's own exclusive handles are acquired.
fn present_stamp(path: &Path) -> Result<Option<FileStamp>, LockError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(LockError::Unsafe {
            path: path.to_path_buf(),
            reason: "lock path is a symlink".to_owned(),
        }),
        Ok(meta) if !meta.is_file() => Err(LockError::Unsafe {
            path: path.to_path_buf(),
            reason: "lock path is not a regular file".to_owned(),
        }),
        Ok(meta) => {
            let _ = &meta;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                Ok(Some(FileStamp {
                    key: FileKey {
                        volume: meta.dev(),
                        file_id: u128::from(meta.ino()),
                        size: meta.size(),
                        mtime_ns: i128::from(meta.mtime()) * 1_000_000_000
                            + i128::from(meta.mtime_nsec()),
                    },
                    allocated_bytes: meta.blocks().saturating_mul(512),
                    hard_links: meta.nlink(),
                    is_file: true,
                    is_symlink: false,
                }))
            }
            #[cfg(windows)]
            {
                // `hash::stamp` opens the file. An active Cargo build holds
                // the lock with exclusive sharing, so a sharing/lock violation
                // is contention, not a filesystem failure.
                match crate::hash::stamp(path) {
                    Ok(stamp) => Ok(Some(stamp)),
                    Err(source) if matches!(source.raw_os_error(), Some(32) | Some(33)) => {
                        Err(LockError::Busy {
                            path: path.to_path_buf(),
                        })
                    }
                    Err(source) => Err(LockError::Io {
                        path: path.to_path_buf(),
                        source,
                    }),
                }
            }
            #[cfg(not(any(unix, windows)))]
            {
                compile_error!("Ferun lock identity requires Unix or Windows metadata support");
            }
        }
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(LockError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Identity of a live lock file for cross-platform comparison.
#[cfg(any(unix, windows))]
fn handle_identity(path: &Path, file: &File) -> Result<FileKey, LockError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata().map_err(|source| LockError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(FileKey {
            volume: meta.dev(),
            file_id: u128::from(meta.ino()),
            size: meta.size(),
            mtime_ns: i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec()),
        })
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        let (volume, file_id, _) =
            crate::clone_backend::windows::identity(file).map_err(|source| LockError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        let meta = file.metadata().map_err(|source| LockError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(FileKey {
            volume,
            file_id,
            size: meta.file_size(),
            mtime_ns: i128::from(meta.last_write_time()),
        })
    }
}

/// Compare the open lock file against the path it names and reject a replaced,
/// removed, or moved lock file.
///
/// `expected` is the identity observed during read-only inspection. Unix can
/// also re-stat the path; Windows cannot re-open its own `share_mode(0)` path,
/// but that handle pins the file object and denies replacement, so the live
/// handle identity and a path-presence check are the available guarantees.
fn verify_handle(path: &Path, file: &File, expected: Option<&FileStamp>) -> Result<(), LockError> {
    let handle_key = handle_identity(path, file)?;
    if let Some(expected) = expected
        && handle_key != expected.key
    {
        return Err(LockError::Unsafe {
            path: path.to_path_buf(),
            reason: "lock file changed before it was acquired".to_owned(),
        });
    }
    #[cfg(unix)]
    {
        match present_stamp(path)? {
            Some(stamp) if stamp.key == handle_key => Ok(()),
            Some(_) => Err(LockError::Unsafe {
                path: path.to_path_buf(),
                reason: "lock file was replaced or moved while managing the lock".to_owned(),
            }),
            None => Err(LockError::Unsafe {
                path: path.to_path_buf(),
                reason: "lock file disappeared while managing the lock".to_owned(),
            }),
        }
    }
    #[cfg(not(unix))]
    {
        // The held Windows handle pins this file. Confirm the name still
        // resolves to a regular file; std's metadata query falls back to
        // directory enumeration when our own sharing mode blocks an open.
        if lock_path_present(path)? {
            Ok(())
        } else {
            Err(LockError::Unsafe {
                path: path.to_path_buf(),
                reason: "lock file disappeared while managing the lock".to_owned(),
            })
        }
    }
}

/// Names of the lock files a shape observed, in Cargo acquisition order.
impl LockShape {
    fn names(&self) -> impl Iterator<Item = &'static str> {
        [
            (self.build, ".cargo-build-lock"),
            (self.target, ".cargo-lock"),
            (self.artifact, ".cargo-artifact-lock"),
        ]
        .into_iter()
        .filter_map(|(present, name)| present.then_some(name))
    }
}

/// Format observed lock-file names for a diagnostic.
fn describe_lock_names(names: impl Iterator<Item = &'static str>) -> String {
    let names: Vec<&str> = names.collect();
    if names.is_empty() {
        "<none>".to_owned()
    } else {
        names.join(", ")
    }
}

/// A profile's observed Cargo lock evidence, before any lock is acquired.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockEvidence {
    kind: ProfileLockKind,
    required: Vec<PathBuf>,
    artifact: Option<PathBuf>,
    presence: LockPresence,
}

impl LockEvidence {
    #[must_use]
    pub fn kind(&self) -> ProfileLockKind {
        self.kind
    }

    /// Lock files Ferun must hold before mutating this profile, in order.
    #[must_use]
    pub fn required(&self) -> &[PathBuf] {
        &self.required
    }

    /// The optional artifact-directory lock, when Cargo left one here.
    #[must_use]
    pub fn artifact(&self) -> Option<&Path> {
        self.artifact.as_deref()
    }

    /// Identities observed during this inspection, for later comparison.
    #[must_use]
    pub fn presence(&self) -> LockPresence {
        self.presence
    }

    /// All lock paths, required first and artifact last.
    pub fn paths(&self) -> impl Iterator<Item = &Path> {
        self.required
            .iter()
            .map(PathBuf::as_path)
            .chain(self.artifact.as_deref())
    }

    /// The identity observed for one of this profile's lock paths.
    fn expected(&self, path: &Path) -> Option<FileStamp> {
        if self.required.iter().any(|required| required == path) {
            match path.file_name().and_then(|name| name.to_str()) {
                Some(".cargo-build-lock") => self.presence.build,
                Some(".cargo-lock") => self.presence.target,
                _ => None,
            }
        } else if self.artifact.as_deref() == Some(path) {
            self.presence.artifact
        } else {
            None
        }
    }

    fn shape(&self) -> LockShape {
        LockShape {
            build: self.presence.build.is_some(),
            target: self.presence.target.is_some(),
            artifact: self.presence.artifact.is_some(),
        }
    }

    fn describe(&self) -> String {
        let kind = match self.kind {
            ProfileLockKind::Legacy => "legacy",
            ProfileLockKind::ColocatedModern => "co-located modern",
        };
        format!("{kind} ({})", describe_lock_names(self.shape().names()))
    }
}

/// The Cargo lock generation observed in one profile directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileLockKind {
    /// One target directory using `.cargo-lock`.
    Legacy,
    /// Colocated build and target directories using `.cargo-build-lock`, then
    /// `.cargo-lock`, then `.cargo-artifact-lock`. All three must already
    /// exist for the profile to be mutation-safe.
    ColocatedModern,
}

/// A held set of locks for one profile directory.
#[derive(Debug)]
pub struct ProfileLock {
    profile: PathBuf,
    kind: ProfileLockKind,
    files: Vec<(PathBuf, File)>,
}

impl ProfileLock {
    #[must_use]
    pub fn profile(&self) -> &Path {
        &self.profile
    }

    /// The lock generation that was verified under these locks.
    #[must_use]
    pub fn kind(&self) -> ProfileLockKind {
        self.kind
    }

    pub fn paths(&self) -> impl Iterator<Item = &Path> {
        self.files.iter().map(|(path, _)| path.as_path())
    }
}

impl Drop for ProfileLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            for (_, file) in self.files.iter().rev() {
                use std::os::fd::AsRawFd;
                unsafe {
                    libc::flock(file.as_raw_fd(), libc::LOCK_UN);
                }
            }
        }
    }
}

/// Inspect a profile's lock evidence without creating or following any lock
/// and without acquiring any lock.
///
/// This is the read-only planning entry point. It rejects the same ambiguous
/// states [`lock_profile`] rejects, so a read-only caller can classify a
/// profile without duplicating the rule. On Windows it opens a present lock
/// read-only to learn its native file ID.
pub fn inspect(profile: &Path) -> Result<LockEvidence, LockError> {
    let build_path = profile.join(".cargo-build-lock");
    let target_path = profile.join(".cargo-lock");
    let artifact_path = profile.join(".cargo-artifact-lock");
    let build_presence = present_stamp(&build_path)?;
    let target_presence = present_stamp(&target_path)?;
    let artifact_presence = present_stamp(&artifact_path)?;

    let (kind, required, artifact) = match (
        build_presence.is_some(),
        target_presence.is_some(),
        artifact_presence.is_some(),
    ) {
        (true, false, _) => {
            // Cargo's split/old 1.100 build-dir marker. A legacy Cargo can
            // create and use `.cargo-lock` in the same directory concurrently
            // while Ferun holds only the build lock, so this is not lockable.
            return Err(LockError::Ambiguous {
                profile: profile.to_path_buf(),
                reason: ".cargo-build-lock is present without .cargo-lock; split build directory or old Cargo 1.100 marker is not safe to lock".to_owned(),
            });
        }
        (false, false, true) => {
            return Err(LockError::Unsafe {
                path: artifact_path,
                reason: "artifact lock exists without .cargo-lock or .cargo-build-lock; not a lockable Cargo profile".to_owned(),
            });
        }
        (false, false, false) => {
            return Err(LockError::Missing {
                profile: profile.to_path_buf(),
            });
        }
        (false, true, _) => {
            // Legacy profiles remain eligible under the existing positively
            // identified legacy rule. An existing artifact lock is still
            // honored when applicable; its absence does not make a legacy
            // profile uncertain.
            (
                ProfileLockKind::Legacy,
                vec![target_path],
                artifact_presence.is_some().then_some(artifact_path),
            )
        }
        (true, true, true) => (
            ProfileLockKind::ColocatedModern,
            vec![build_path.clone(), target_path.clone()],
            Some(artifact_path),
        ),
        (true, true, false) => {
            // A modern profile that has both older locks but no artifact gate
            // is uncertain rather than confirmed split: it may be a mixed
            // 1.91+1.100 workspace, a check-only run that did not create the
            // artifact lock, or another transitional state. Report-only.
            return Err(LockError::Ambiguous {
                profile: profile.to_path_buf(),
                reason: "modern profile is missing .cargo-artifact-lock; check-only or mixed-generation evidence is report-only"
                    .to_owned(),
            });
        }
    };

    Ok(LockEvidence {
        kind,
        required,
        artifact,
        presence: LockPresence {
            build: build_presence,
            target: target_presence,
            artifact: artifact_presence,
        },
    })
}

/// Lock one profile according to the lock evidence already present.
///
/// The profile is refused, not made lockable, when only a split/old Cargo
/// 1.100 `.cargo-build-lock` exists, when a required lock is missing, or when
/// any evidence is a symlink or other non-regular file. No lock is created.
pub fn lock_profile(profile: &Path) -> Result<ProfileLock, LockError> {
    let evidence = inspect(profile)?;
    let mut files = Vec::new();
    for path in evidence.paths() {
        let expected = evidence.expected(path);
        let file = open_lock(path)?;
        acquire(&file, path)?;
        // The path must still name the regular file just opened. If it was
        // replaced or removed, the held descriptor does not protect Cargo's
        // current lock file.
        verify_handle(path, &file, expected.as_ref())?;
        files.push((path.to_path_buf(), file));
    }
    // Recheck every held lock and re-observe the layout after all locks are
    // held. A modern build lock appearing during a legacy acquisition, a lock
    // being replaced, or an optional artifact lock appearing means this
    // acquisition no longer matches the evidence it was based on.
    for (path, file) in &files {
        let expected = evidence.expected(path);
        verify_handle(path, file, expected.as_ref())?;
    }
    let confirmed_shape = lock_shape(profile)?;
    if confirmed_shape != evidence.shape() {
        return Err(LockError::Ambiguous {
            profile: profile.to_path_buf(),
            reason: format!(
                "lock evidence changed while acquiring: planned {}, found {}",
                evidence.describe(),
                describe_lock_names(confirmed_shape.names())
            ),
        });
    }
    Ok(ProfileLock {
        profile: profile.to_path_buf(),
        kind: evidence.kind,
        files,
    })
}

/// Lock several profiles in deterministic path order.
///
/// All locks are acquired before any mutation. If one profile cannot be
/// locked, previously acquired locks are released and nothing is mutated.
pub fn lock_profiles(profiles: &[PathBuf]) -> Result<Vec<ProfileLock>, LockError> {
    let mut sorted = profiles.to_vec();
    sorted.sort();
    sorted.dedup();
    let mut locks = Vec::with_capacity(sorted.len());
    for profile in sorted {
        locks.push(lock_profile(&profile)?);
    }
    Ok(locks)
}

fn open_lock(path: &Path) -> Result<File, LockError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Deny other opens while this handle is held. Windows has no flock;
        // this is the closest non-blocking equivalent available to std.
        options.share_mode(0);
    }
    options.open(path).map_err(|source| {
        #[cfg(windows)]
        if matches!(source.raw_os_error(), Some(32) | Some(33)) {
            // ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION: Cargo or another
            // process holds this lock. Report contention, not an I/O failure.
            return LockError::Busy {
                path: path.to_path_buf(),
            };
        }
        LockError::Io {
            path: path.to_path_buf(),
            source,
        }
    })
}

#[cfg(unix)]
fn acquire(file: &File, path: &Path) -> Result<(), LockError> {
    use std::os::fd::AsRawFd;
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if matches!(
        err.raw_os_error(),
        Some(code) if code == libc::EWOULDBLOCK || code == libc::EAGAIN
    ) {
        return Err(LockError::Busy {
            path: path.to_path_buf(),
        });
    }
    Err(LockError::Io {
        path: path.to_path_buf(),
        source: err,
    })
}

#[cfg(windows)]
fn acquire(_file: &File, _path: &Path) -> Result<(), LockError> {
    // Opening with share_mode(0) already excludes other opens.
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn acquire(_file: &File, _path: &Path) -> Result<(), LockError> {
    Err(LockError::Unsafe {
        path: PathBuf::new(),
        reason: "platform locking is unsupported".to_owned(),
    })
}

/// Revalidate a regular, non-symlink path after a lock has been acquired.
pub fn revalidate_regular(path: &Path) -> io::Result<Option<crate::hash::FileStamp>> {
    let stamp = crate::hash::stamp(path)?;
    if stamp.regular() {
        Ok(Some(stamp))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn refuses_to_create_locks() {
        let dir = TempDir::new().unwrap();
        let err = lock_profile(dir.path()).unwrap_err();
        assert!(matches!(err, LockError::Missing { .. }));
        assert!(!dir.path().join(".cargo-lock").exists());
        assert!(!dir.path().join(".cargo-build-lock").exists());
        assert!(!dir.path().join(".cargo-artifact-lock").exists());
    }

    #[test]
    fn locks_existing_lock_file_and_reports_contention() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join(".cargo-lock");
        fs::write(&path, b"").unwrap();
        let first = lock_profile(dir.path()).unwrap();
        let err = lock_profile(dir.path()).unwrap_err();
        assert!(matches!(err, LockError::Busy { .. }));
        drop(first);
        lock_profile(dir.path()).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_locks() {
        let dir = TempDir::new().unwrap();
        let real = dir.path().join("real.lock");
        fs::write(&real, b"").unwrap();
        std::os::unix::fs::symlink(&real, dir.path().join(".cargo-lock")).unwrap();
        let err = lock_profile(dir.path()).unwrap_err();
        assert!(matches!(err, LockError::Unsafe { .. }));
    }

    fn names(lock: &ProfileLock) -> Vec<String> {
        names_from_paths(lock.paths())
    }

    fn names_from_paths<'a>(paths: impl Iterator<Item = &'a Path>) -> Vec<String> {
        paths
            .map(|path| {
                path.file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect()
    }

    #[test]
    fn split_build_dir_with_only_build_lock_is_ambiguous() {
        // Matches a real Cargo 1.100.1 `CARGO_BUILD_BUILD_DIR` profile: the
        // modern build directory has `.cargo-build-lock` and co-located build
        // units, but no `.cargo-lock`. An older Cargo can create `.cargo-lock`
        // in this same directory and build concurrently.
        let dir = TempDir::new().unwrap();
        let profile = dir.path().join("debug");
        fs::create_dir_all(profile.join("build/probe/0123456789abcdef")).unwrap();
        fs::create_dir_all(profile.join("incremental/probe-abc/s-xyz")).unwrap();
        fs::write(profile.join(".cargo-build-lock"), b"").unwrap();

        let err = lock_profile(&profile).unwrap_err();
        assert!(matches!(err, LockError::Ambiguous { .. }), "{err:?}");
        assert!(
            !profile.join(".cargo-lock").exists(),
            "an ambiguous split build-dir must not be given a lock Ferun created"
        );
    }

    #[test]
    fn split_build_dir_marker_with_artifact_lock_is_still_ambiguous() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join(".cargo-build-lock"), b"").unwrap();
        fs::write(dir.path().join(".cargo-artifact-lock"), b"").unwrap();

        let err = lock_profile(dir.path()).unwrap_err();
        assert!(matches!(err, LockError::Ambiguous { .. }), "{err:?}");
        assert!(!dir.path().join(".cargo-lock").exists());
    }

    #[test]
    fn modern_missing_artifact_lock_alongside_both_older_locks_is_report_only() {
        // Build + target locks present, but no artifact lock => ambiguous/report-only.
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join(".cargo-build-lock"), b"").unwrap();
        fs::write(dir.path().join(".cargo-lock"), b"").unwrap();

        let err = lock_profile(dir.path()).unwrap_err();
        assert!(matches!(err, LockError::Ambiguous { .. }), "{err:?}");
        assert!(!dir.path().join(".cargo-artifact-lock").exists());
    }

    #[test]
    fn artifact_lock_alone_is_not_a_lockable_profile() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join(".cargo-artifact-lock"), b"").unwrap();

        let err = lock_profile(dir.path()).unwrap_err();
        assert!(matches!(err, LockError::Unsafe { .. }), "{err:?}");
        assert!(!dir.path().join(".cargo-lock").exists());
        assert!(!dir.path().join(".cargo-build-lock").exists());
    }

    #[test]
    fn legacy_profile_locks_target_then_existing_artifact_lock() {
        // Matches a real Cargo <=1.99 target profile (verified with 1.91.1):
        // only `.cargo-lock`, no `.cargo-build-lock`.
        let dir = TempDir::new().unwrap();
        let profile = dir.path().join("debug");
        fs::create_dir_all(profile.join("deps")).unwrap();
        fs::create_dir_all(profile.join("build/probe-0123456789abcdef/out")).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();

        let lock = lock_profile(&profile).unwrap();
        assert_eq!(names(&lock), vec![".cargo-lock".to_owned()]);
        assert_eq!(lock.kind(), ProfileLockKind::Legacy);
        drop(lock);

        fs::write(profile.join(".cargo-artifact-lock"), b"").unwrap();
        let lock = lock_profile(&profile).unwrap();
        assert_eq!(
            names(&lock),
            vec![".cargo-lock".to_owned(), ".cargo-artifact-lock".to_owned()]
        );
    }

    #[test]
    fn evidence_reports_layout_and_presence_without_holding_locks() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join(".cargo-lock"), b"").unwrap();
        let evidence = inspect(dir.path()).unwrap();
        assert_eq!(evidence.kind(), ProfileLockKind::Legacy);
        assert_eq!(
            names_from_paths(evidence.paths()),
            vec![".cargo-lock".to_owned()]
        );
        assert!(evidence.presence().target.is_some());
        assert!(evidence.presence().build.is_none());

        // Modern evidence requires all three existing locks.
        fs::write(dir.path().join(".cargo-build-lock"), b"").unwrap();
        fs::write(dir.path().join(".cargo-artifact-lock"), b"").unwrap();
        let evidence = inspect(dir.path()).unwrap();
        assert_eq!(evidence.kind(), ProfileLockKind::ColocatedModern);
        assert_eq!(
            names_from_paths(evidence.paths()),
            vec![
                ".cargo-build-lock".to_owned(),
                ".cargo-lock".to_owned(),
                ".cargo-artifact-lock".to_owned(),
            ]
        );
        assert!(evidence.presence().build.is_some());
        assert!(evidence.presence().artifact.is_some());
    }

    #[test]
    fn present_lock_with_wrong_shape_is_rejected_without_creation() {
        let dir = TempDir::new().unwrap();
        fs::create_dir(dir.path().join(".cargo-lock")).unwrap();
        let err = lock_profile(dir.path()).unwrap_err();
        assert!(matches!(err, LockError::Unsafe { .. }), "{err:?}");
    }

    #[test]
    fn inspect_is_read_only_and_creates_nothing() {
        let dir = TempDir::new().unwrap();
        let profile = dir.path().join("debug");
        fs::create_dir_all(profile.join("deps")).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        let before = directory_names(dir.path());
        let evidence = inspect(&profile).unwrap();
        assert_eq!(evidence.kind(), ProfileLockKind::Legacy);
        assert_eq!(
            directory_names(dir.path()),
            before,
            "read-only lock inspection must not create, remove, or rename anything"
        );
    }

    fn directory_names(path: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(path)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[cfg(unix)]
    #[test]
    fn replacing_a_lock_changes_observed_identity() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join(".cargo-lock");
        fs::write(&path, b"").unwrap();
        let evidence = inspect(dir.path()).unwrap();
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"").unwrap();
        let changed = inspect(dir.path()).unwrap();
        assert_ne!(
            evidence.presence().target,
            changed.presence().target,
            "replacing a lock file must change its observed identity"
        );
        lock_profile(dir.path()).unwrap();
    }

    #[test]
    fn co_located_modern_locks_build_target_then_artifact_in_order() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join(".cargo-build-lock"), b"").unwrap();
        fs::write(dir.path().join(".cargo-lock"), b"").unwrap();
        fs::write(dir.path().join(".cargo-artifact-lock"), b"").unwrap();

        let lock = lock_profile(dir.path()).unwrap();
        assert_eq!(
            names(&lock),
            vec![
                ".cargo-build-lock".to_owned(),
                ".cargo-lock".to_owned(),
                ".cargo-artifact-lock".to_owned(),
            ],
            "co-located modern profiles must take the build lock before the target lock"
        );
    }

    #[test]
    fn co_located_modern_contention_on_either_required_lock_is_busy() {
        for held_name in [".cargo-build-lock", ".cargo-lock"] {
            let dir = TempDir::new().unwrap();
            for name in LOCK_NAMES {
                fs::write(dir.path().join(name), b"").unwrap();
            }
            let held_path = dir.path().join(held_name);
            let held = open_lock(&held_path).unwrap();
            acquire(&held, &held_path).unwrap();

            let err = lock_profile(dir.path()).unwrap_err();
            assert!(
                matches!(err, LockError::Busy { .. }),
                "holding {held_name} must make the co-located profile busy: {err:?}"
            );
            drop(held);
            lock_profile(dir.path()).unwrap();
        }
    }

    #[test]
    fn real_colocated_profile_with_both_cargo_generations_is_lockable() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        let profile = target.join("debug");
        fs::create_dir_all(profile.join("deps")).unwrap();
        fs::create_dir_all(profile.join("build/pkg/0123456789abcdef")).unwrap();
        fs::write(
            target.join("CACHEDIR.TAG"),
            b"Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        // A profile built by both a legacy Cargo (`.cargo-lock`) and a modern
        // co-located Cargo (`.cargo-build-lock`) is only mutation-safe when
        // the artifact gate also exists; without it the evidence is uncertain.
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        fs::write(profile.join(".cargo-build-lock"), b"").unwrap();
        fs::write(profile.join(".cargo-artifact-lock"), b"").unwrap();

        let lock = lock_profile(&profile).unwrap();
        assert_eq!(
            names(&lock),
            vec![
                ".cargo-build-lock".to_owned(),
                ".cargo-lock".to_owned(),
                ".cargo-artifact-lock".to_owned(),
            ]
        );
        assert!(profile.join("deps").is_dir());
        assert!(profile.join("build/pkg/0123456789abcdef").is_dir());
    }

    #[test]
    fn lock_profiles_releases_prior_locks_when_a_later_profile_is_ambiguous() {
        let dir = TempDir::new().unwrap();
        let legacy = dir.path().join("legacy");
        let split = dir.path().join("split");
        fs::create_dir_all(&legacy).unwrap();
        fs::create_dir_all(&split).unwrap();
        fs::write(legacy.join(".cargo-lock"), b"").unwrap();
        fs::write(split.join(".cargo-build-lock"), b"").unwrap();

        let err = lock_profiles(&[legacy.clone(), split]).unwrap_err();
        assert!(matches!(err, LockError::Ambiguous { .. }), "{err:?}");
        // The legacy profile's lock must have been released: a fresh
        // acquisition succeeds instead of reporting stale contention.
        let regained = lock_profile(&legacy).unwrap();
        assert_eq!(regained.kind(), ProfileLockKind::Legacy);
    }

    #[test]
    fn actual_cargo_target_profile_is_classifiable() {
        // `cargo test` itself produced this profile. Both supported Cargo
        // generations must classify without being blamed for a layout Ferun
        // invented: legacy has `.cargo-lock` only, modern co-located has all
        // three locks. A modern profile without the artifact gate is
        // intentionally report-only (check-only or mixed-generation evidence).
        let profile = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/debug");
        if fs::symlink_metadata(profile.join(".cargo-lock")).is_err() {
            return;
        }
        let modern = fs::symlink_metadata(profile.join(".cargo-build-lock")).is_ok();
        let artifact = fs::symlink_metadata(profile.join(".cargo-artifact-lock")).is_ok();
        let evidence = inspect(&profile);
        if modern && !artifact {
            assert!(
                matches!(evidence, Err(LockError::Ambiguous { .. })),
                "a modern profile without the artifact gate is report-only: {evidence:?}"
            );
            return;
        }
        let evidence = evidence.expect("a real Cargo profile must be classifiable");
        assert!(
            evidence
                .required()
                .iter()
                .any(|path| path.ends_with(".cargo-lock")),
            "every real Cargo profile must take its target lock"
        );
        let expected = if modern {
            ProfileLockKind::ColocatedModern
        } else {
            ProfileLockKind::Legacy
        };
        assert_eq!(evidence.kind(), expected);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_modern_and_artifact_locks() {
        for name in [".cargo-build-lock", ".cargo-artifact-lock"] {
            let dir = TempDir::new().unwrap();
            let real = dir.path().join("real.lock");
            fs::write(&real, b"").unwrap();
            fs::write(dir.path().join(".cargo-lock"), b"").unwrap();
            std::os::unix::fs::symlink(&real, dir.path().join(name)).unwrap();

            let err = lock_profile(dir.path()).unwrap_err();
            assert!(matches!(err, LockError::Unsafe { .. }), "{name}: {err:?}");
        }
    }
}
