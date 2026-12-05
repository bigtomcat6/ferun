//! Non-blocking exclusive Cargo profile locks.
//!
//! Ferun never creates, truncates, or follows a lock file. It takes an
//! exclusive `flock` on every lock file that already exists in a profile
//! directory, but only when the observed evidence names an unambiguous Cargo
//! lock protocol that Cargo itself serializes. The lock protocol is evidence
//! about serialization, not proof of the artifact layout:
//!
//! * **legacy protocol**: `.cargo-lock` is already present and there is no
//!   `.cargo-build-lock`; `.cargo-artifact-lock` is also held when it exists.
//! * **complete three-lock protocol**: `.cargo-build-lock`, `.cargo-lock`, and
//!   `.cargo-artifact-lock` are **all** already present and would be acquired
//!   in that order if mutation were authorized. In v0.1 this protocol is
//!   **report-only** for both modern and legacy artifact layouts: Cargo 1.99
//!   has been observed writing all three locks while reusing a colocated
//!   directory as a split `CARGO_BUILD_BUILD_DIR`, and a mixed 1.91+1.100
//!   workspace can also leave all three behind. Without reliable active
//!   co-location evidence the complete set is necessary for mutation safety
//!   but is not sufficient, so Ferun refuses rather than promotes by version,
//!   layout marker, or stale artifact. The legacy-only + legacy lock path
//!   remains the only positively recognized mutable protocol in v0.1.
//!
//! A partial three-lock set (build + target without the artifact gate, or a
//! lone `.cargo-build-lock`) is uncertain and is report-only rather than
//! lockable, because a check-only or mixed-generation run can leave it and no
//! lock combination then serializes every Cargo generation that may write the
//! profile. A `.cargo-build-lock` without `.cargo-lock` is the split/old Cargo
//! 1.100 build-directory marker: an older Cargo can create `.cargo-lock` in
//! the same directory and build concurrently while Ferun holds only the build
//! lock. Ambiguous, missing, partial, or suspicious evidence is reported and
//! the profile is skipped; Ferun never creates the missing lock to make the
//! profile appear safe.
//!
//! Apply acquires only the exact existing locks named by planning evidence, in
//! Cargo order, non-blocking and exclusively. Live evidence must still equal
//! the carried plan before any lock is opened. Each opened file is checked
//! against the identity observed during planning (and, on Unix, re-checked
//! against its path), and the whole set is re-observed after acquisition and
//! immediately before every write. A lock that appears, disappears, is
//! replaced, or changes protocol refuses the operation; there is no fallback
//! and no lock is created.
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
    /// old Cargo marker. A legacy Cargo could still create `.cargo-lock`
    /// concurrently, or the profile may be check-only or mixed-generation, so
    /// the profile is report-only rather than mutation-safe.
    Ambiguous {
        profile: PathBuf,
        reason: String,
    },
    Busy {
        path: PathBuf,
    },
    /// The evidence observed during planning no longer matches live evidence.
    /// Ferun refuses without falling back, acquiring a different set, or
    /// creating a lock.
    Changed {
        profile: PathBuf,
        reason: String,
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
            Self::Changed { profile, reason } => write!(
                f,
                "Cargo lock evidence changed in {}: {reason}",
                profile.display()
            ),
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

    /// Whether this evidence positively authorizes mutation in v0.1.
    ///
    /// Only the established legacy-only + legacy lock path qualifies. A
    /// complete three-lock set is recognized and acquirable as evidence, but
    /// it is report-only because reliable active build/target co-location is
    /// unproven. Callers must not promote it by artifact layout, Cargo
    /// version, lock marker, or stale artifact age.
    #[must_use]
    pub fn mutation_safe(&self) -> bool {
        self.kind == ProfileLockKind::Legacy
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
            ProfileLockKind::Complete => "complete three-lock",
        };
        format!("{kind} ({})", describe_lock_names(self.shape().names()))
    }
}

/// The Cargo lock protocol observed in one profile directory.
///
/// This classifies only lock evidence, not artifact layout. Inventory remains
/// the authority for `legacy` vs `modern` artifact trees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileLockKind {
    /// One target directory using `.cargo-lock`.
    Legacy,
    /// Complete three-lock protocol: `.cargo-build-lock`, then `.cargo-lock`,
    /// then `.cargo-artifact-lock`. All three must already exist to acquire
    /// this recognized set. v0.1 does not treat it as mutation-safe: Cargo
    /// 1.99 can write all three while keeping a legacy artifact tree or after
    /// reusing a colocated directory as a split build directory.
    Complete,
}

/// A held set of locks for one profile directory.
#[derive(Debug)]
pub struct ProfileLock {
    profile: PathBuf,
    kind: ProfileLockKind,
    evidence: LockEvidence,
    files: Vec<(PathBuf, File)>,
}

impl ProfileLock {
    #[must_use]
    pub fn profile(&self) -> &Path {
        &self.profile
    }

    /// The exact lock protocol that was verified under these locks.
    #[must_use]
    pub fn kind(&self) -> ProfileLockKind {
        self.kind
    }

    /// Exact planning evidence these handles were acquired from.
    ///
    /// The evidence carries the lock paths, protocol, and native identities
    /// observed before acquisition. A lock-first caller compares its carried
    /// planning evidence against this value before mutating.
    #[must_use]
    pub fn evidence(&self) -> &LockEvidence {
        &self.evidence
    }

    pub fn paths(&self) -> impl Iterator<Item = &Path> {
        self.files.iter().map(|(path, _)| path.as_path())
    }

    fn shape(&self) -> LockShape {
        LockShape {
            build: self
                .files
                .iter()
                .any(|(path, _)| path.ends_with(".cargo-build-lock")),
            target: self
                .files
                .iter()
                .any(|(path, _)| path.ends_with(".cargo-lock")),
            artifact: self
                .files
                .iter()
                .any(|(path, _)| path.ends_with(".cargo-artifact-lock")),
        }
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
        (true, true, true) => {
            // All three locks present. This covers both co-located modern
            // profiles and legacy-artifact-layout profiles built by Cargo
            // versions that write all three locks but keep the legacy
            // deps/.fingerprint tree. Cargo 1.99 can also retain all three
            // after reusing a colocated directory as a split build directory.
            // The complete protocol is necessary for acquisition order but is
            // not sufficient for v0.1 mutation safety; GC/dedupe classify it
            // report-only. Unknown/mixed/split/incomplete evidence is still
            // rejected by earlier arms.
            (
                ProfileLockKind::Complete,
                vec![build_path.clone(), target_path.clone()],
                Some(artifact_path),
            )
        }
        (true, true, false) => {
            // Both older locks without the artifact gate is uncertain rather
            // than confirmed split: it may be a check-only run that did not
            // create the artifact gate, a mixed 1.91+1.100 workspace, or
            // another transitional state. Report-only.
            return Err(LockError::Ambiguous {
                profile: profile.to_path_buf(),
                reason: "profile is missing .cargo-artifact-lock; check-only or mixed-generation evidence is report-only"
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

/// Lock one profile according to freshly inspected lock evidence.
///
/// This is a convenience for callers that have no separately carried planning
/// evidence. Apply paths must use [`lock_profiles_with`] so the acquisition is
/// bound to the exact evidence observed while planning.
pub fn lock_profile(profile: &Path) -> Result<ProfileLock, LockError> {
    let evidence = inspect(profile)?;
    lock_profile_with_evidence(profile, &evidence)
}

/// Lock exactly the complete three-lock protocol for one profile.
///
/// Ferun opens `.cargo-build-lock`, `.cargo-lock`, and
/// `.cargo-artifact-lock` non-blocking and exclusively in that fixed Cargo
/// order. Legacy, partial, ambiguous, missing, or replaced evidence refuses;
/// no lock is ever created and no fallback set is acquired. This is the
/// lock-first seam for ordinary scoped GC.
pub fn lock_complete_profile(profile: &Path) -> Result<ProfileLock, LockError> {
    let evidence = inspect(profile)?;
    lock_complete_profile_with_evidence(profile, &evidence)
}

/// Acquire exactly the carried complete three-lock evidence for one profile.
///
/// The live evidence must still equal `evidence` exactly; all three paths must
/// be present. Acquisition is non-blocking and uses Cargo's fixed order. A
/// non-complete protocol is [`LockError::Ambiguous`] rather than a fallback.
pub fn lock_complete_profile_with_evidence(
    profile: &Path,
    evidence: &LockEvidence,
) -> Result<ProfileLock, LockError> {
    if evidence.kind != ProfileLockKind::Complete {
        return Err(LockError::Ambiguous {
            profile: profile.to_path_buf(),
            reason: format!(
                "complete three-lock protocol required; found {}",
                evidence.describe()
            ),
        });
    }
    lock_profile_with_evidence(profile, evidence)
}

/// Acquire exactly the locks named by already carried planning evidence.
///
/// The live evidence must still equal the planned evidence exactly, and only
/// the planned existing paths are opened, in Cargo order. A lock that
/// appeared, disappeared, was replaced, or otherwise changed since planning
/// is [`LockError::Changed`]; Ferun does not fall back to a different set and
/// never creates a lock.
fn lock_profile_with_evidence(
    profile: &Path,
    evidence: &LockEvidence,
) -> Result<ProfileLock, LockError> {
    confirm_evidence(profile, evidence)?;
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
    // Recheck every held lock and re-observe the whole evidence after all
    // locks are held. A modern build lock appearing during a legacy
    // acquisition, a lock being replaced, or an optional artifact lock
    // appearing means this acquisition no longer matches the plan.
    for (path, file) in &files {
        let expected = evidence.expected(path);
        verify_handle(path, file, expected.as_ref())?;
    }
    let lock = ProfileLock {
        profile: profile.to_path_buf(),
        kind: evidence.kind,
        evidence: evidence.clone(),
        files,
    };
    // Post-acquisition reobservation must use metadata only: on Windows the
    // held exclusive handles deny Ferun's own re-open.
    confirm_held_evidence(&lock)?;
    Ok(lock)
}

/// Lock several profiles in deterministic path order from freshly inspected
/// evidence.
///
/// Apply paths should use [`lock_profiles_with`] instead so acquisition is
/// bound to the evidence observed while planning.
pub fn lock_profiles(profiles: &[PathBuf]) -> Result<Vec<ProfileLock>, LockError> {
    let mut sorted = profiles.to_vec();
    sorted.sort();
    sorted.dedup();
    let planned: Vec<(PathBuf, LockEvidence)> = sorted
        .into_iter()
        .map(|profile| {
            let evidence = inspect(&profile)?;
            Ok((profile, evidence))
        })
        .collect::<Result<_, LockError>>()?;
    lock_profiles_with(&planned)
}

/// Lock several profiles from the exact evidence carried from planning.
///
/// All planned evidence is rechecked before any lock is opened, and each
/// profile is then acquired with only its planned existing locks in Cargo
/// order. After all locks are held, every profile is re-inspected (native
/// identities where the platform permits a metadata read while holding) and
/// its held handles are revalidated, so a profile whose evidence changed while
/// a later profile was being acquired refuses the whole set. If one profile
/// cannot be locked, previously acquired locks are released and nothing is
/// mutated. A mismatch is a nonblocking refusal; Ferun never falls back to
/// another set or creates a missing lock.
pub fn lock_profiles_with(
    planned: &[(PathBuf, LockEvidence)],
) -> Result<Vec<ProfileLock>, LockError> {
    let mut sorted = planned.to_vec();
    sorted.sort_by(|left, right| left.0.cmp(&right.0));
    // Duplicate planning entries for one profile must agree exactly. Silent
    // deduplication of conflicting evidence would let acquisition choose one
    // plan arbitrarily, so a conflict refuses.
    for pair in sorted.windows(2) {
        if pair[0].0 == pair[1].0 && pair[0].1 != pair[1].1 {
            return Err(LockError::Changed {
                profile: pair[0].0.clone(),
                reason: "conflicting planning evidence for the same profile".to_owned(),
            });
        }
    }
    sorted.dedup_by(|left, right| left.0 == right.0);
    // Recheck every planned profile against live evidence before opening any
    // lock, so one stale plan cannot lead to a partial acquisition.
    for (profile, evidence) in &sorted {
        confirm_evidence(profile, evidence).map_err(|error| match error {
            LockError::Changed { reason, .. } => LockError::Changed {
                profile: profile.clone(),
                reason: format!("before acquisition: {reason}"),
            },
            other => other,
        })?;
    }
    let mut locks = Vec::with_capacity(sorted.len());
    for (profile, evidence) in &sorted {
        locks.push(lock_profile_with_evidence(profile, evidence)?);
    }
    // Re-observe every involved profile under the complete held set using
    // metadata only (Windows cannot re-open a lock it holds exclusively). A
    // lock appearing, disappearing, being replaced, or changing layout while
    // a later profile was acquired means the acquisition no longer matches
    // the evidence the plan was based on. Refuse before any mutation.
    revalidate_held_set(&locks)?;
    Ok(locks)
}

/// Recheck that live evidence still equals the carried plan exactly.
fn confirm_evidence(profile: &Path, evidence: &LockEvidence) -> Result<(), LockError> {
    let live = inspect(profile).map_err(|error| LockError::Changed {
        profile: profile.to_path_buf(),
        reason: format!(
            "planned {}, live inspection refused: {error}",
            evidence.describe()
        ),
    })?;
    if &live == evidence {
        Ok(())
    } else {
        Err(LockError::Changed {
            profile: profile.to_path_buf(),
            reason: format!("planned {}, found {}", evidence.describe(), live.describe()),
        })
    }
}

/// Revalidate every held profile lock against the evidence its plan carried.
///
/// Only metadata is read here; on Windows the held exclusive handles deny a
/// re-open. A lock that appeared, disappeared, was replaced, or changed
/// protocol refuses the held set.
fn revalidate_held_set(locks: &[ProfileLock]) -> Result<(), LockError> {
    for lock in locks {
        confirm_held_evidence(lock)?;
    }
    Ok(())
}

/// Revalidate one held profile against its carried planning evidence.
pub fn revalidate_held_set_before_write(locks: &[ProfileLock]) -> Result<(), LockError> {
    revalidate_held_set(locks)
}

fn confirm_held_evidence(lock: &ProfileLock) -> Result<(), LockError> {
    let confirmed = lock_shape(lock.profile())?;
    if confirmed != lock.shape() {
        return Err(LockError::Changed {
            profile: lock.profile().to_path_buf(),
            reason: format!(
                "planned {}, found {}",
                describe_lock_names(lock.shape().names()),
                describe_lock_names(confirmed.names())
            ),
        });
    }
    #[cfg(unix)]
    for path in lock.evidence.paths() {
        let expected = lock.evidence.expected(path);
        match present_stamp(path)? {
            Some(stamp)
                if expected.as_ref().is_some_and(|expected| {
                    stamp.key.volume == expected.key.volume
                        && stamp.key.file_id == expected.key.file_id
                }) => {}
            Some(_) => {
                return Err(LockError::Changed {
                    profile: lock.profile().to_path_buf(),
                    reason: "a planned lock file was replaced".to_owned(),
                });
            }
            None => {
                return Err(LockError::Changed {
                    profile: lock.profile().to_path_buf(),
                    reason: "a planned lock file disappeared".to_owned(),
                });
            }
        }
    }
    for (path, file) in &lock.files {
        verify_handle(path, file, lock.evidence.expected(path).as_ref())?;
    }
    Ok(())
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
    fn legacy_artifact_profile_with_all_three_locks_is_acquirable_but_v01_report_only() {
        // Real Cargo 1.98/1.99 on macOS APFS: legacy `deps`/`.fingerprint` artifact
        // tree with `.cargo-build-lock`, `.cargo-lock`, and
        // `.cargo-artifact-lock` all present. The complete protocol is
        // acquirable in Cargo order and does not imply a modern artifact
        // layout, but v0.1 callers must treat it as report-only because it is
        // not reliable active co-location evidence. This low-level API does
        // not itself promote or demote; the GC/dedupe gates do.
        let dir = TempDir::new().unwrap();
        let profile = dir.path().join("debug");
        fs::create_dir_all(profile.join("deps")).unwrap();
        fs::create_dir_all(profile.join(".fingerprint/probe-0123456789abcdef")).unwrap();
        fs::write(profile.join(".cargo-build-lock"), b"").unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        fs::write(profile.join(".cargo-artifact-lock"), b"").unwrap();

        let evidence = inspect(&profile).unwrap();
        assert_eq!(evidence.kind(), ProfileLockKind::Complete);
        assert!(profile.join("deps").is_dir());
        let lock = lock_profile(&profile).unwrap();
        assert_eq!(
            names(&lock),
            vec![
                ".cargo-build-lock".to_owned(),
                ".cargo-lock".to_owned(),
                ".cargo-artifact-lock".to_owned(),
            ],
            "the complete protocol must be acquired in build -> target -> artifact order"
        );
        assert_eq!(lock.kind(), ProfileLockKind::Complete);
        drop(lock);
        // Neither classification nor locking may create or remove a lock.
        for name in LOCK_NAMES {
            assert!(profile.join(name).is_file(), "{name} must still exist");
        }
    }

    #[test]
    fn only_legacy_protocol_is_mutation_safe_in_v01() {
        let dir = TempDir::new().unwrap();
        let profile = dir.path().join("debug");
        fs::create_dir_all(&profile).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        let legacy = inspect(&profile).unwrap();
        assert!(legacy.mutation_safe());

        fs::write(profile.join(".cargo-build-lock"), b"").unwrap();
        fs::write(profile.join(".cargo-artifact-lock"), b"").unwrap();
        let complete = inspect(&profile).unwrap();
        assert!(
            !complete.mutation_safe(),
            "a complete three-lock set must never be promoted to v0.1 mutation safety"
        );
    }

    #[test]
    fn complete_protocol_is_not_proof_of_colocation() {
        // The same complete lock set covers a modern artifact tree. Lock
        // evidence alone must not be read as layout evidence; callers use
        // inventory layout for that decision.
        let dir = TempDir::new().unwrap();
        let profile = dir.path().join("debug");
        fs::create_dir_all(profile.join("build/pkg/0123456789abcdef/fingerprint")).unwrap();
        for name in LOCK_NAMES {
            fs::write(profile.join(name), b"").unwrap();
        }
        let evidence = inspect(&profile).unwrap();
        assert_eq!(evidence.kind(), ProfileLockKind::Complete);
        assert!(!profile.join("deps").exists());
        assert!(!profile.join(".fingerprint").exists());
    }

    #[test]
    fn partial_and_split_protocols_stay_excluded_without_lock_creation() {
        // Each partial/split/contradictory combination must remain refused,
        // and Ferun must never create a missing lock to make it look safe.
        type Case<'a> = (&'a [&'a str], fn(&LockError) -> bool);
        let cases: Vec<Case<'_>> = vec![
            // build + target, no artifact gate
            (&[".cargo-build-lock", ".cargo-lock"], |error| {
                matches!(error, LockError::Ambiguous { .. })
            }),
            // build only: split/old 1.100 marker
            (&[".cargo-build-lock"], |error| {
                matches!(error, LockError::Ambiguous { .. })
            }),
            // build + artifact, no target: still missing `.cargo-lock`
            (&[".cargo-build-lock", ".cargo-artifact-lock"], |error| {
                matches!(error, LockError::Ambiguous { .. })
            }),
            // artifact only: not a lockable profile
            (&[".cargo-artifact-lock"], |error| {
                matches!(error, LockError::Unsafe { .. })
            }),
        ];
        for (present, expected) in cases {
            let dir = TempDir::new().unwrap();
            let profile = dir.path().join("debug");
            fs::create_dir_all(&profile).unwrap();
            for name in present {
                fs::write(profile.join(name), b"").unwrap();
            }
            let err = lock_profile(&profile).unwrap_err();
            assert!(expected(&err), "{present:?}: unexpected error {err:?}");
            for name in LOCK_NAMES {
                assert_eq!(
                    profile.join(name).is_file(),
                    present.contains(&name),
                    "{present:?}: lock {name} presence changed"
                );
            }
        }
    }

    #[test]
    fn lock_profiles_revalidates_the_complete_set_before_mutation() {
        // Two profiles, both legacy artifacts with the complete protocol.
        // While acquiring the second, the first is held; the set is then
        // re-observed. Both locks must be held simultaneously and neither
        // profile may gain a lock Ferun created.
        let dir = TempDir::new().unwrap();
        let first = dir.path().join("a/debug");
        let second = dir.path().join("b/debug");
        for profile in [&first, &second] {
            fs::create_dir_all(profile.join("deps")).unwrap();
            for name in LOCK_NAMES {
                fs::write(profile.join(name), b"").unwrap();
            }
        }
        let locks = lock_profiles(&[second.clone(), first.clone()]).unwrap();
        assert_eq!(locks.len(), 2);
        assert_eq!(locks[0].profile(), first.as_path());
        assert_eq!(locks[1].profile(), second.as_path());
        for lock in &locks {
            assert_eq!(lock.paths().count(), 3);
            assert_eq!(lock.kind(), ProfileLockKind::Complete);
        }
        // While both are held, a direct acquisition of either is busy.
        for profile in [&first, &second] {
            let err = lock_profile(profile).unwrap_err();
            assert!(matches!(err, LockError::Busy { .. }), "{err:?}");
        }
        drop(locks);
        for profile in [&first, &second] {
            lock_profile(profile).unwrap();
            for name in LOCK_NAMES {
                assert!(profile.join(name).is_file());
            }
        }
    }

    #[test]
    fn held_set_revalidation_detects_a_lock_that_appears_late() {
        // A profile legitimately locked under the legacy protocol must abort
        // the multi-profile set if a build lock appears while a later profile
        // is acquired. This preserves split/mixed rejection instead of
        // treating the first profile's evidence as frozen.
        let dir = TempDir::new().unwrap();
        let legacy = dir.path().join("legacy");
        fs::create_dir_all(&legacy).unwrap();
        fs::write(legacy.join(".cargo-lock"), b"").unwrap();
        let lock = lock_profile(&legacy).unwrap();
        fs::write(legacy.join(".cargo-build-lock"), b"").unwrap();

        let err = revalidate_held_set(std::slice::from_ref(&lock)).unwrap_err();
        assert!(matches!(err, LockError::Changed { .. }), "{err:?}");
        // The held `.cargo-lock` handle still pins the original target lock.
        assert!(legacy.join(".cargo-lock").is_file());
        assert!(
            legacy.join(".cargo-build-lock").is_file(),
            "revalidation must not remove a lock that appeared"
        );
        drop(lock);

        // Fresh inspection can still classify the now-complete evidence, but
        // v0.1 refuses to promote it to mutation safety: the complete set is
        // not proof of co-location. Re-inspection must not create a lock.
        fs::write(legacy.join(".cargo-artifact-lock"), b"").unwrap();
        let evidence = inspect(&legacy).unwrap();
        assert_eq!(evidence.kind(), ProfileLockKind::Complete);
        assert_eq!(evidence.paths().count(), 3);
    }

    #[cfg(unix)]
    #[test]
    fn carried_plan_refuses_replaced_lock_before_acquisition() {
        // Planning observed one native lock identity. If the path is replaced
        // before acquisition, lock_profiles_with must refuse instead of
        // re-inspecting the replacement and accepting it as the plan.
        let dir = TempDir::new().unwrap();
        let profile = dir.path().join("debug");
        fs::create_dir_all(&profile).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        let evidence = inspect(&profile).unwrap();
        fs::remove_file(profile.join(".cargo-lock")).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();

        let err = lock_profiles_with(&[(profile.clone(), evidence.clone())]).unwrap_err();
        assert!(matches!(err, LockError::Changed { .. }), "{err:?}");
        assert!(profile.join(".cargo-lock").is_file());
        assert!(!profile.join(".cargo-build-lock").exists());
        assert!(!profile.join(".cargo-artifact-lock").exists());
    }

    #[cfg(unix)]
    #[test]
    fn carried_plan_refuses_disappeared_lock_before_acquisition() {
        let dir = TempDir::new().unwrap();
        let profile = dir.path().join("debug");
        fs::create_dir_all(&profile).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        fs::write(profile.join(".cargo-artifact-lock"), b"").unwrap();
        let evidence = inspect(&profile).unwrap();
        fs::remove_file(profile.join(".cargo-lock")).unwrap();

        let err = lock_profiles_with(&[(profile.clone(), evidence)]).unwrap_err();
        assert!(matches!(err, LockError::Changed { .. }), "{err:?}");
        assert!(!profile.join(".cargo-lock").exists());
        assert!(profile.join(".cargo-artifact-lock").is_file());
    }

    #[test]
    fn carried_plan_refuses_a_late_lock_without_acquiring_it() {
        // The plan named only `.cargo-lock`. A `.cargo-build-lock` appearing
        // before acquisition makes the live evidence differ; Ferun refuses
        // and must not fall back to locking the new path or promoting the
        // resulting complete set.
        let dir = TempDir::new().unwrap();
        let profile = dir.path().join("debug");
        fs::create_dir_all(&profile).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        let evidence = inspect(&profile).unwrap();
        fs::write(profile.join(".cargo-build-lock"), b"").unwrap();

        let err = lock_profiles_with(&[(profile.clone(), evidence)]).unwrap_err();
        assert!(matches!(err, LockError::Changed { .. }), "{err:?}");
        // The late lock was not created by Ferun and remains unheld.
        let late = open_lock(&profile.join(".cargo-build-lock")).unwrap();
        acquire(&late, &profile.join(".cargo-build-lock")).unwrap();
    }

    #[test]
    fn carried_plan_acquires_only_planned_existing_locks_in_cargo_order() {
        let dir = TempDir::new().unwrap();
        let profile = dir.path().join("debug");
        fs::create_dir_all(profile.join("deps")).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        let evidence = inspect(&profile).unwrap();
        let locks = lock_profiles_with(&[(profile.clone(), evidence)]).unwrap();
        assert_eq!(locks.len(), 1);
        assert_eq!(names(&locks[0]), vec![".cargo-lock".to_owned()]);
        assert_eq!(locks[0].kind(), ProfileLockKind::Legacy);
        // No missing lock was invented to make the profile look complete.
        assert!(!profile.join(".cargo-build-lock").exists());
        assert!(!profile.join(".cargo-artifact-lock").exists());
        drop(locks);
        lock_profile(&profile).unwrap();
    }

    #[test]
    fn held_set_revalidation_detects_replaced_lock_identity() {
        #[cfg(unix)]
        {
            let dir = TempDir::new().unwrap();
            let profile = dir.path().join("debug");
            fs::create_dir_all(&profile).unwrap();
            fs::write(profile.join(".cargo-lock"), b"").unwrap();
            let lock = lock_profile(&profile).unwrap();
            fs::remove_file(profile.join(".cargo-lock")).unwrap();
            fs::write(profile.join(".cargo-lock"), b"").unwrap();

            let err = revalidate_held_set(std::slice::from_ref(&lock)).unwrap_err();
            assert!(matches!(err, LockError::Changed { .. }), "{err:?}");
        }
        #[cfg(not(unix))]
        {
            // Windows' held exclusive handle denies replacement; there is no
            // portable path operation to simulate a replaced lock here.
        }
    }

    #[cfg(unix)]
    #[test]
    fn held_set_revalidation_detects_a_lock_that_disappeared() {
        let dir = TempDir::new().unwrap();
        let profile = dir.path().join("debug");
        fs::create_dir_all(&profile).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        fs::write(profile.join(".cargo-artifact-lock"), b"").unwrap();
        let lock = lock_profile(&profile).unwrap();
        fs::remove_file(profile.join(".cargo-lock")).unwrap();

        let err = revalidate_held_set(std::slice::from_ref(&lock)).unwrap_err();
        assert!(matches!(err, LockError::Changed { .. }), "{err:?}");
        assert!(!profile.join(".cargo-lock").exists());
        assert!(profile.join(".cargo-artifact-lock").is_file());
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
        assert_eq!(evidence.kind(), ProfileLockKind::Complete);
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
            ProfileLockKind::Complete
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

    #[test]
    fn complete_profile_locking_requires_all_three_in_cargo_order() {
        let dir = TempDir::new().unwrap();
        let profile = dir.path().join("debug");
        fs::create_dir_all(&profile).unwrap();
        for name in LOCK_NAMES {
            fs::write(profile.join(name), b"").unwrap();
        }
        let evidence = inspect(&profile).unwrap();
        assert_eq!(evidence.kind(), ProfileLockKind::Complete);
        let lock = lock_complete_profile_with_evidence(&profile, &evidence).unwrap();
        assert_eq!(lock.evidence(), &evidence);
        assert_eq!(
            names(&lock),
            vec![
                ".cargo-build-lock".to_owned(),
                ".cargo-lock".to_owned(),
                ".cargo-artifact-lock".to_owned(),
            ]
        );
        drop(lock);

        fs::remove_file(profile.join(".cargo-artifact-lock")).unwrap();
        let partial = inspect(&profile).unwrap_err();
        assert!(
            matches!(partial, LockError::Ambiguous { .. }),
            "{partial:?}"
        );
        assert!(matches!(
            lock_complete_profile(&profile),
            Err(LockError::Ambiguous { .. })
        ));
        assert!(!profile.join(".cargo-artifact-lock").exists());

        fs::remove_file(profile.join(".cargo-build-lock")).unwrap();
        let legacy = inspect(&profile).unwrap();
        assert_eq!(legacy.kind(), ProfileLockKind::Legacy);
        assert!(matches!(
            lock_complete_profile_with_evidence(&profile, &legacy),
            Err(LockError::Ambiguous { .. })
        ));
        assert!(!profile.join(".cargo-build-lock").exists());
        assert!(!profile.join(".cargo-artifact-lock").exists());
    }
}
