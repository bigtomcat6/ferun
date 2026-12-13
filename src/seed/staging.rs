//! Common same-volume transaction staging for seed publication.
//!
//! This module is the filesystem half of seed reuse. It does **not** decide
//! whether an artifact may be reused; `proof` owns that classification. It
//! also does not provide a native clone implementation.
//! The caller supplies a [`StagingBackend`], and the platform-specific
//! `clonefile`/`FICLONE`/block-clone code is expected to arrive in a separate
//! backend module. This slice only sequences the transaction and enforces the
//! path, identity, cleanup, and publication rules every backend must obey.
//!
//! # Transaction shape
//!
//! Given a caller-attested [`SourceScope`], an absent destination root, and an
//! explicit list of approved relative artifacts with expected identities,
//! staging:
//!
//! 1. verifies every donor still has the expected identity and shares the
//!    destination volume;
//! 2. creates a private, unpredictable, `0700` staging directory as a sibling
//!    of the destination (so the eventual publish is on the same volume);
//! 3. requires the backend to prove that fresh directory is private, including
//!    inherited APFS extended ACLs, **before** any clone exists;
//! 4. asks the injected backend to clone each donor into that private tree,
//!    using only a verified native mechanism;
//! 5. verifies each clone is a new, regular, single-link inode on the same
//!    volume with the donor's size and modification time;
//! 6. verifies the staged inventory contains exactly the approved files and
//!    their ancestor directories, with no symlinks, reparse points, hard links,
//!    or unknown entries;
//! 7. runs the caller's [`TimestampSeam`] to assign release timestamps, refuses
//!    any artifact later than the returned [`Tick`], and then requires the real
//!    clock to be **strictly beyond** that tick immediately before publish;
//! 8. revalidates the source root, every donor, every staged inode, the
//!    staging root, the destination parent's identity ancestry, and destination
//!    absence; and
//! 9. asks the backend to publish the whole staged tree to the destination
//!    with an atomic no-replace primitive. The common layer never renames,
//!    creates, copies, or hard-links the destination itself, so a target that
//!    appears late is preserved rather than replaced.
//!
//! A failure before publish attempts identity-checked cleanup of only the exact
//! staged entries the transaction recorded. It never enumerates or recurses
//! through unknown entries, symlinks, reparse points, mounted/swapped
//! directories, or hard links; anything ambiguous is left and reported as
//! residue. A failed or interrupted clone therefore leaves the donor and any
//! destination untouched. Once a backend publish reports success, the common
//! layer never cleans up: a successful call is either a verified publication or
//! an explicit [`StageError::CommittedUnverified`] with the target left intact.
//!
//! # Path and identity policy
//!
//! Approved artifact paths are strictly relative, component-normal paths
//! beneath both roots. Absolute paths, `..`, `.`, empty components, control
//! characters, platform separators, Cargo lock files, CACHEDIR tags, Ferun
//! staging residue, and other volatile names are refused. Existing path
//! prefixes are checked with `lstat`; symlinks and Windows reparse points are
//! refused, with the sole documented exception of macOS's `/var` and `/tmp`
//! platform spellings needed by the system temporary directory.
//!
//! Identities are filesystem identities (`volume`, inode/file id, size, mtime)
//! captured without following the final path. This slice does not hash bytes:
//! the backend is responsible for cloning exact bytes, and the common layer
//! proves that the staged object is a new single-link inode with the expected
//! size and metadata rather than a hard link or replacement of the donor.
//! Callers that need byte-digest evidence carry it through the proof layer.
//!
//! Destination-ancestry checks compare directory identities, not lexical
//! prefixes, so case-insensitive aliases (`source` versus `SOURCE`), platform
//! aliases, and a parent replaced after planning cannot publish inside the
//! held donor.
//!
//! # Privacy proof
//!
//! `0700` alone is not accepted as privacy. The backend's
//! [`StagingBackend::prove_private_staging`] runs on the fresh staging
//! directory before the first clone. The provided default checks the real
//! directory identity, Unix owner and group/other mode bits, and rejects any
//! macOS extended ACL (APFS inherited ACLs are not masked by mode). A platform
//! that cannot inspect ACL state returns `Unsupported` and refuses; there is no
//! permissive fallback.
//!
//! # Timestamp seam
//!
//! This module never writes a file mtime and never invents a clock policy.
//! The caller supplies a [`TimestampSeam`] that runs after cloning and before
//! publication. The seam returns the latest tick it assigned; staging refuses
//! any artifact with a later mtime and then refuses to publish unless the real
//! clock is strictly beyond the tick. The default [`RefuseFutureMtimes`]
//! changes nothing and returns the current time: past mtimes survive, future
//! mtimes are refused rather than published before a later timestamp strategy
//! has assigned them.
//!
//! The destination hierarchy must be trusted against concurrent same-UID (or
//! privileged) mutations. In particular, mkdirat and fclonefileat do not return
//! a new fd, and unlinkat/renameat cannot be conditional on inode identity.
//! Handles prevent lookup redirection during mutation but cannot make those
//! name operations atomic with the adjacent identity checks.

#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::collections::BTreeMap;
use std::collections::BTreeSet;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::io;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(any(target_os = "macos", target_os = "linux"))]
use super::native_unix::{CheckedParent, ChildKind, ChildSnapshot};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use super::whole_target::CACHEDIR_TAG;

/// Reserved name prefix for private seed staging directories.
///
/// Interrupted transactions may leave a directory with this prefix beside the
/// destination parent. Cleanup code must still prove ownership and identity
/// before removing it; the prefix alone is not authority.
pub const STAGING_PREFIX: &str = ".ferun-seed-v1.";

/// Filesystem identity of a regular file, captured with `lstat`.
///
/// `file_id` is the inode number on Unix. On other targets it is a conservative
/// metadata-derived placeholder because the stable standard library does not
/// expose a complete Windows file id; the Windows native backend must replace
/// it when it lands. `hard_links` is only trustworthy on Unix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileIdentity {
    pub volume: u64,
    pub file_id: u128,
    pub size: u64,
    pub mtime_ns: i128,
    pub hard_links: u64,
}

impl FileIdentity {
    /// Whether both identities describe the same object, ignoring a changed
    /// mtime. Used after a timestamp seam may have adjusted times in place.
    #[must_use]
    pub fn same_object(&self, other: &Self) -> bool {
        self.volume == other.volume
            && self.file_id == other.file_id
            && self.size == other.size
            && self.hard_links == other.hard_links
    }

    /// Whether both identities describe the same object and snapshot.
    #[must_use]
    pub fn same_snapshot(&self, other: &Self) -> bool {
        self.same_object(other) && self.mtime_ns == other.mtime_ns
    }
}

/// Identity of a directory, captured without following the final path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirIdentity {
    pub volume: u64,
    pub file_id: u128,
}

/// Why a path did not yield a usable identity.
#[derive(Debug)]
pub enum IdentityError {
    Io(io::Error),
    SymlinkOrReparse,
    NotRegularFile,
    NotDirectory,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "{error}"),
            Self::SymlinkOrReparse => write!(f, "path is a symlink or reparse point"),
            Self::NotRegularFile => write!(f, "path is not a regular file"),
            Self::NotDirectory => write!(f, "path is not a directory"),
        }
    }
}

impl std::error::Error for IdentityError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for IdentityError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Capture a regular file's identity without following a final symlink or
/// reparse point.
pub fn identity_of(path: &Path) -> Result<FileIdentity, IdentityError> {
    let metadata = fs::symlink_metadata(path)?;
    let kind = metadata.file_type();
    if kind.is_symlink() || is_reparse(&metadata) {
        return Err(IdentityError::SymlinkOrReparse);
    }
    if !kind.is_file() {
        return Err(IdentityError::NotRegularFile);
    }
    Ok(file_identity_from(&metadata, path))
}

/// Capture a directory's identity without following a final symlink or reparse
/// point.
pub fn directory_identity_of(path: &Path) -> Result<DirIdentity, IdentityError> {
    let metadata = fs::symlink_metadata(path)?;
    let kind = metadata.file_type();
    if kind.is_symlink() || is_reparse(&metadata) {
        return Err(IdentityError::SymlinkOrReparse);
    }
    if !kind.is_dir() {
        return Err(IdentityError::NotDirectory);
    }
    Ok(directory_identity_from(&metadata, path))
}

#[cfg(unix)]
fn file_identity_from(metadata: &fs::Metadata, _path: &Path) -> FileIdentity {
    use std::os::unix::fs::MetadataExt;
    FileIdentity {
        volume: metadata.dev(),
        file_id: u128::from(metadata.ino()),
        size: metadata.len(),
        mtime_ns: modified_nanos(metadata),
        hard_links: metadata.nlink(),
    }
}

#[cfg(not(unix))]
fn file_identity_from(metadata: &fs::Metadata, _path: &Path) -> FileIdentity {
    FileIdentity {
        volume: volume_serial(metadata),
        file_id: fallback_file_id(metadata),
        size: metadata.len(),
        mtime_ns: modified_nanos(metadata),
        // The stable Windows API does not expose the link count. The Windows
        // native backend must verify single-link output itself.
        hard_links: 1,
    }
}

#[cfg(unix)]
fn directory_identity_from(metadata: &fs::Metadata, _path: &Path) -> DirIdentity {
    use std::os::unix::fs::MetadataExt;
    DirIdentity {
        volume: metadata.dev(),
        file_id: u128::from(metadata.ino()),
    }
}

#[cfg(not(unix))]
fn directory_identity_from(metadata: &fs::Metadata, _path: &Path) -> DirIdentity {
    DirIdentity {
        volume: volume_serial(metadata),
        file_id: fallback_file_id(metadata),
    }
}

/// Conservative non-Unix object id built from stable metadata.
///
/// The stable Windows API does not expose the file index, so this cannot be a
/// complete inode-equivalent. The creation time still detects an ordinary
/// replacement; the Windows native backend must supply exact file ids when the
/// dedicated backend lands.
#[cfg(all(not(unix), windows))]
fn fallback_file_id(metadata: &fs::Metadata) -> u128 {
    use std::os::windows::fs::MetadataExt;
    let creation = u128::from(metadata.creation_time());
    let size = u128::from(metadata.len());
    let attributes = u128::from(metadata.file_attributes());
    (creation << 64) ^ (size << 32) ^ attributes
}

#[cfg(all(not(unix), not(windows)))]
fn fallback_file_id(_metadata: &fs::Metadata) -> u128 {
    0
}

#[cfg(not(unix))]
fn volume_serial(_metadata: &fs::Metadata) -> u64 {
    // Stable std does not expose a Windows volume serial. The dedicated
    // Windows backend must perform the same-volume check with its exact file
    // identity; this common layer cannot claim it on Windows yet.
    0
}

fn modified_nanos(metadata: &fs::Metadata) -> i128 {
    // An unreadable mtime fails the future-tick gate. It must never look like
    // an old timestamp that may be released.
    metadata
        .modified()
        .map(system_time_nanos)
        .unwrap_or(i128::MAX)
}

/// Convert a filesystem time to signed Unix nanoseconds.
fn system_time_nanos(time: SystemTime) -> i128 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => i128::try_from(duration.as_nanos()).unwrap_or(i128::MAX),
        Err(error) => -i128::try_from(error.duration().as_nanos()).unwrap_or(i128::MAX),
    }
}

/// Windows reparse points are not guaranteed to be reported by `is_symlink`.
fn is_reparse(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes() & 0x0400 != 0
    }
    #[cfg(not(windows))]
    {
        let _ = metadata;
        false
    }
}

/// The latest timestamp the caller's timestamp strategy has assigned.
///
/// Staging never publishes an artifact with an mtime later than this tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Tick(i128);

impl Tick {
    #[must_use]
    pub const fn from_unix_nanos(nanos: i128) -> Self {
        Self(nanos)
    }

    #[must_use]
    pub fn from_system_time(time: SystemTime) -> Self {
        Self(system_time_nanos(time))
    }

    #[must_use]
    pub fn now() -> Self {
        Self::from_system_time(SystemTime::now())
    }

    #[must_use]
    pub const fn unix_nanos(self) -> i128 {
        self.0
    }
}

/// One verified clone awaiting the timestamp strategy and publication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedArtifact {
    /// Approved relative path; the same path is used beneath both roots.
    pub relative: PathBuf,
    /// Absolute path inside the private staging root.
    pub staged: PathBuf,
    /// Identity immediately after the clone, before the timestamp seam.
    pub identity: FileIdentity,
}

/// Assigns release timestamps before publication.
///
/// The seam runs once, after every clone has been verified and the staged
/// inventory is exact, and before the final publish revalidation. It may set
/// mtimes in place; it must not replace the staged inodes or change their sizes
/// or contents. It returns the latest tick it assigned. Staging then refuses to
/// publish any artifact whose resulting mtime is later than that tick.
pub trait TimestampSeam {
    fn assign(&self, staged: &[StagedArtifact]) -> io::Result<Tick>;
}

/// Default seam: preserve clone mtimes and refuse anything in the future.
///
/// This is intentionally not a clock policy. It is the honest behaviour when
/// no later timestamp strategy exists: a past mtime is left untouched, and a
/// future mtime is not released.
#[derive(Clone, Copy, Debug, Default)]
pub struct RefuseFutureMtimes;

impl TimestampSeam for RefuseFutureMtimes {
    fn assign(&self, _staged: &[StagedArtifact]) -> io::Result<Tick> {
        Ok(Tick::now())
    }
}

/// Injected native clone and atomic no-replace publication interface.
///
/// Implementations are platform backends. They must not be implemented in the
/// common layer and the common layer never supplies a fallback implementation.
pub trait StagingBackend {
    /// Clone `donor` to the not-yet-existing absolute path `staged`.
    ///
    /// Requirements:
    /// * `donor` must still match `expected` and must be a regular, non-symlink
    ///   file on a volume compatible with native cloning;
    /// * the clone must preserve bytes and metadata;
    /// * it must not copy bytes, create a hard link, or otherwise fall back when
    ///   the native mechanism is unavailable (return `Unsupported` instead);
    /// * it must create a new regular single-link inode and must not mutate the
    ///   donor;
    /// * it must create the clone relative to a no-follow opened descriptor
    ///   with `staged_parent`'s exact identity (the immediate parent of `staged`),
    ///   and return the verified new file's identity, not a path-based guess.
    fn clone_no_copy(
        &self,
        donor: &Path,
        expected: &FileIdentity,
        staged: &Path,
        staged_parent: DirIdentity,
    ) -> io::Result<FileIdentity>;

    /// Clone an entire directory tree into the absent `staged` path.
    ///
    /// The implementation must use a native copy-on-write directory clone that
    /// preserves the whole tree, extended attributes, ACLs, symlinks and
    /// timestamps. A byte-copy fallback is forbidden. The returned identity is
    /// the verified new root directory. The default refuses: platforms without
    /// a reviewed native directory clone must not seed.
    fn clone_tree_no_copy(
        &self,
        donor: &Path,
        expected: DirIdentity,
        staged: &Path,
        staged_parent: DirIdentity,
    ) -> io::Result<DirIdentity> {
        let _ = (donor, expected, staged, staged_parent);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native directory clone is not implemented by this staging backend",
        ))
    }

    /// Clone the whole-target `CACHEDIR.TAG` file, preserving its exact bytes
    /// and metadata (including extended ACLs on macOS), into the absent
    /// `staged` path. The default refuses: platforms without a reviewed native
    /// file clone must not seed.
    fn clone_tag_no_copy(
        &self,
        donor: &Path,
        expected: &FileIdentity,
        staged: &Path,
        staged_parent: DirIdentity,
    ) -> io::Result<FileIdentity> {
        let _ = (donor, expected, staged, staged_parent);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native tagged file clone is not implemented by this staging backend",
        ))
    }

    /// Clone an approved immediate file or directory of whole-target debug.
    /// Resolve its name under the checked parent and preserve source ACLs.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn clone_debug_child_no_copy(
        &self,
        donor: &CheckedParent,
        staged: &CheckedParent,
        name: &OsStr,
        file_id: u128,
    ) -> io::Result<()> {
        let _ = (donor, staged, name, file_id);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native whole-target debug clone is not implemented by this staging backend",
        ))
    }

    /// Atomically publish the whole private staging tree as `target`.
    ///
    /// Requirements:
    /// * `staged_identity` must still identify the private staging directory,
    ///   including the identity of the published directory afterwards;
    /// * `target` must be absent; the primitive must fail with `AlreadyExists`
    ///   if it appears;
    /// * the primitive must be an atomic no-replace native operation. A plain
    ///   rename that can replace an existing target, a byte copy, or a target
    ///   creation is forbidden, and must not be used as a fallback;
    /// * on failure, the target must be left untouched.
    fn publish_no_replace(
        &self,
        staged: &Path,
        staged_identity: DirIdentity,
        target: &Path,
    ) -> io::Result<()>;

    /// Anchored publication seam used by [`stage_seed`].
    ///
    /// The common layer has just verified `target_parent_identity` and that
    /// the destination parent ancestry does not contain the held source root.
    /// Implementations must anchor the target parent (for example by opening
    /// it and publishing relative to the descriptor) and fail if its identity
    /// no longer matches before the no-replace operation. Returning `Ok` means
    /// the target was published, not merely that a pathname was checked.
    ///
    /// The provided default rechecks the parent identity and delegates to
    /// [`Self::publish_no_replace`]. Native backends should override this with
    /// a truly descriptor-relative operation; the default narrows but cannot
    /// eliminate a pathname race using stable `std` alone.
    fn publish_no_replace_anchored(
        &self,
        staged: &Path,
        staged_identity: DirIdentity,
        target: &Path,
        target_parent: &Path,
        target_parent_identity: DirIdentity,
    ) -> io::Result<()> {
        let now = directory_identity_of(target_parent)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
        if now != target_parent_identity {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "target parent changed before anchored publish",
            ));
        }
        self.publish_no_replace(staged, staged_identity, target)
    }

    /// Publish a staged tree that is not a sibling of the destination.
    ///
    /// Both parents must be opened as descriptors and checked against the
    /// planned identities; the operation is the same native no-replace rename.
    /// The default refuses because it cannot bind both parents without a
    /// reviewed descriptor-relative implementation.
    #[allow(clippy::too_many_arguments)]
    fn publish_tree_no_replace(
        &self,
        staged: &Path,
        staged_identity: DirIdentity,
        staged_parent: &Path,
        staged_parent_identity: DirIdentity,
        target: &Path,
        target_parent: &Path,
        target_parent_identity: DirIdentity,
    ) -> io::Result<()> {
        let _ = (
            staged,
            staged_identity,
            staged_parent,
            staged_parent_identity,
            target,
            target_parent,
            target_parent_identity,
        );
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "descriptor-bound cross-parent publication is not implemented by this backend",
        ))
    }

    /// Prove the freshly created private staging directory is private before
    /// any clone is created.
    ///
    /// `Ok` is a security assertion, not a formality. Implementations must
    /// inspect the actual directory identity, owner, mode, and platform ACLs
    /// (including APFS inherited extended ACLs). Any inherited grant or
    /// uninspectable ACL must be refused.
    ///
    /// The provided default is conservative: Unix mode and owner checks plus a
    /// macOS extended-ACL inspection. Platforms whose ACL state cannot be
    /// inspected return `Unsupported`; there is deliberately no permissive
    /// default and no fallback to "0700 is enough".
    fn prove_private_staging(&self, staged: &Path, identity: DirIdentity) -> io::Result<()> {
        verify_private_staging_default(staged, identity)
    }
}

/// A caller-attested, held source scope.
///
/// Attestation records the real directory identity at construction. Every
/// staging attempt revalidates it before cloning and immediately before
/// publication, so a replaced root refuses instead of redirecting the
/// transaction.
#[derive(Clone, Debug)]
pub struct SourceScope {
    root: PathBuf,
    identity: DirIdentity,
}

impl SourceScope {
    /// Attest an absolute, non-symlinked directory as the source scope.
    pub fn attest(root: impl Into<PathBuf>) -> Result<Self, PlanError> {
        let root = absolute_lexical(&root.into())?;
        reject_link_components(&root)?;
        // Reject the root itself if it is a symlink or reparse point.
        match fs::symlink_metadata(&root) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || is_reparse(&meta) {
                    return Err(PlanError::NotDirectory { path: root });
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(PlanError::NotDirectory { path: root });
            }
            Err(error) => {
                return Err(PlanError::Io {
                    path: root,
                    source: error,
                });
            }
        }
        let identity = directory_identity_of(&root).map_err(|error| identity_plan(&root, error))?;
        Ok(Self { root, identity })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    #[must_use]
    pub fn identity(&self) -> DirIdentity {
        self.identity
    }
}

/// One explicitly approved source artifact.
///
/// The relative path is the same beneath the source and destination roots.
/// Path safety is checked by [`SeedPlan::new`]; the donor itself is checked
/// against `expected` during staging.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovedArtifact {
    relative: PathBuf,
    expected: FileIdentity,
}

impl ApprovedArtifact {
    #[must_use]
    pub fn new(relative: impl Into<PathBuf>, expected: FileIdentity) -> Self {
        Self {
            relative: relative.into(),
            expected,
        }
    }

    #[must_use]
    pub fn relative(&self) -> &Path {
        &self.relative
    }

    #[must_use]
    pub fn expected(&self) -> FileIdentity {
        self.expected
    }
}

/// A validated staging plan.
#[derive(Clone, Debug)]
pub struct SeedPlan {
    source: SourceScope,
    destination: PathBuf,
    destination_parent: PathBuf,
    destination_parent_identity: DirIdentity,
    artifacts: Vec<ApprovedArtifact>,
}

impl SeedPlan {
    /// Validate an explicit staging plan without writing anything.
    ///
    /// The destination must be an absolute, absent path under an existing,
    /// non-symlinked parent on the same volume as every expected identity.
    /// Artifacts must be a non-empty, safe, non-overlapping relative tree.
    pub fn new(
        source: SourceScope,
        destination: impl Into<PathBuf>,
        artifacts: Vec<ApprovedArtifact>,
    ) -> Result<Self, PlanError> {
        let destination = absolute_lexical(&destination.into())?;
        reject_link_components(&destination)?;
        if destination.starts_with(source.root())
            || destination_inside_source_by_identity(source.identity(), &destination)?
        {
            return Err(PlanError::DestinationInsideSource {
                source: source.root().to_path_buf(),
                destination,
            });
        }
        match fs::symlink_metadata(&destination) {
            Ok(_) => return Err(PlanError::DestinationExists { path: destination }),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(PlanError::Io {
                    path: destination,
                    source,
                });
            }
        }
        let Some(parent) = destination.parent().map(Path::to_path_buf) else {
            return Err(PlanError::MissingDestinationParent { path: destination });
        };
        reject_link_components(&parent)?;
        match fs::symlink_metadata(&parent) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(PlanError::MissingDestinationParent { path: parent });
            }
            Err(source) => {
                return Err(PlanError::Io {
                    path: parent,
                    source,
                });
            }
            Ok(_) => {}
        }
        let parent_identity =
            directory_identity_of(&parent).map_err(|error| identity_plan(&parent, error))?;

        if artifacts.is_empty() {
            return Err(PlanError::EmptyArtifacts);
        }
        let mut relatives = BTreeSet::new();
        let mut folded_paths = BTreeSet::new();
        for artifact in &artifacts {
            validate_relative(&artifact.relative)?;
            if artifact.expected.volume != parent_identity.volume {
                return Err(PlanError::CrossVolume {
                    path: source.root().join(&artifact.relative),
                    expected: artifact.expected.volume,
                    destination: parent_identity.volume,
                });
            }
            // Case-only differences are ambiguous on case-insensitive volumes.
            let folded = artifact.relative.to_string_lossy().to_ascii_lowercase();
            if !relatives.insert(artifact.relative.clone()) || !folded_paths.insert(folded) {
                return Err(PlanError::DuplicateArtifact {
                    path: artifact.relative.clone(),
                });
            }
        }
        for relative in &relatives {
            // A file cannot also be an ancestor directory of another file.
            // Walking ancestors is O(depth log n) instead of comparing every
            // pair, which matters for large Cargo target inventories.
            let mut ancestor = relative.parent();
            while let Some(parent) = ancestor {
                if relatives.contains(parent) {
                    return Err(PlanError::OverlappingArtifact {
                        path: relative.clone(),
                        overlaps: parent.to_path_buf(),
                    });
                }
                ancestor = parent.parent();
            }
        }
        Ok(Self {
            source,
            destination,
            destination_parent: parent,
            destination_parent_identity: parent_identity,
            artifacts,
        })
    }

    #[must_use]
    pub fn source(&self) -> &SourceScope {
        &self.source
    }

    #[must_use]
    pub fn destination(&self) -> &Path {
        &self.destination
    }

    #[must_use]
    pub fn artifacts(&self) -> &[ApprovedArtifact] {
        &self.artifacts
    }
}

/// A successful publication. The target now owns the staged tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Published {
    pub target: PathBuf,
}

/// One relative entry that a whole-target clone removes before publication.
///
/// The entry is expressed relative to the target root and must name a regular
/// file or a real directory in the donor. Symlinks, special files and paths
/// that would remove the root `CACHEDIR.TAG` are refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PruneEntry {
    relative: PathBuf,
    kind: PruneKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PruneKind {
    File,
    Directory,
}

impl PruneEntry {
    #[must_use]
    pub fn file(relative: impl Into<PathBuf>) -> Self {
        Self {
            relative: relative.into(),
            kind: PruneKind::File,
        }
    }

    #[must_use]
    pub fn directory(relative: impl Into<PathBuf>) -> Self {
        Self {
            relative: relative.into(),
            kind: PruneKind::Directory,
        }
    }

    #[must_use]
    pub fn relative(&self) -> &Path {
        &self.relative
    }

    #[must_use]
    pub fn kind(&self) -> PruneKind {
        self.kind
    }
}

/// A validated whole-target clone plan.
///
/// The plan names the held donor target, the absent destination target, the
/// exact relative local entries to prune after the native directory clone, and
/// the retained files whose mtimes the caller's [`TimestampSeam`] may adjust.
/// Registry and git units are never named here and are therefore preserved
/// verbatim by the clone.
#[derive(Clone, Debug)]
pub struct WholeTargetPlan {
    source: SourceScope,
    destination: PathBuf,
    destination_parent: PathBuf,
    destination_parent_identity: DirIdentity,
    prune: Vec<PruneEntry>,
    timestamp_files: Vec<PathBuf>,
    cachedir_tag: FileIdentity,
    /// Exact donor-minus-prune path set when the caller bound a donor snapshot.
    expected_retained: Option<BTreeSet<PathBuf>>,
    /// Caller-planned identity of the donor's exact `debug/` directory. When
    /// present, staging anchors the directory clone and revalidations to it.
    /// The whole-target seed only considers and clones this directory and the
    /// root `CACHEDIR.TAG`; all other donor root entries are ignored.
    debug_identity: Option<DirIdentity>,
    /// Exact target-relative profile entries excluded from the retained
    /// surface (recognized legacy layout and the whole `examples/` directory).
    /// Staging never descends into these entries when comparing the clone.
    profile_exclusions: BTreeSet<PathBuf>,
}

impl WholeTargetPlan {
    /// Validate a whole-target clone plan without writing anything.
    ///
    /// The destination must be an absolute, absent path under an existing,
    /// non-symlinked parent on the same volume as the donor. Every prune entry
    /// must be a safe relative path naming the expected regular-file or real
    /// directory kind in the donor; the target `CACHEDIR.TAG` must exist and
    /// match the destination volume.
    pub fn new(
        source: SourceScope,
        destination: impl Into<PathBuf>,
        prune: Vec<PruneEntry>,
        timestamp_files: Vec<PathBuf>,
    ) -> Result<Self, PlanError> {
        Self::new_with_parent_identity(source, destination, prune, timestamp_files, None)
    }

    /// Validate a whole-target clone plan against a caller-held parent
    /// identity.
    ///
    /// The caller must have captured `expected_parent_identity` before it ran
    /// any Cargo probe that could expose or substitute the recipient. Validation
    /// refuses if the parent no longer has that identity, and the plan retains
    /// the caller's identity rather than adopting a fresh lookup. This binds
    /// both staging revalidation and the anchored publication to the original
    /// recipient directory.
    pub fn new_with_parent_identity(
        source: SourceScope,
        destination: impl Into<PathBuf>,
        prune: Vec<PruneEntry>,
        timestamp_files: Vec<PathBuf>,
        expected_parent_identity: Option<DirIdentity>,
    ) -> Result<Self, PlanError> {
        let destination = absolute_lexical(&destination.into())?;
        reject_link_components(&destination)?;
        if destination.starts_with(source.root())
            || destination_inside_source_by_identity(source.identity(), &destination)?
        {
            return Err(PlanError::DestinationInsideSource {
                source: source.root().to_path_buf(),
                destination,
            });
        }
        match fs::symlink_metadata(&destination) {
            Ok(_) => return Err(PlanError::DestinationExists { path: destination }),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(PlanError::Io {
                    path: destination,
                    source,
                });
            }
        }
        let Some(parent) = destination.parent().map(Path::to_path_buf) else {
            return Err(PlanError::MissingDestinationParent { path: destination });
        };
        reject_link_components(&parent)?;
        match fs::symlink_metadata(&parent) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(PlanError::MissingDestinationParent { path: parent });
            }
            Err(source) => {
                return Err(PlanError::Io {
                    path: parent,
                    source,
                });
            }
            Ok(_) => {}
        }
        let parent_identity =
            directory_identity_of(&parent).map_err(|error| identity_plan(&parent, error))?;
        if let Some(expected) = expected_parent_identity
            && parent_identity != expected
        {
            return Err(PlanError::DestinationParentChanged { path: parent });
        }

        let tag_path = source.root().join("CACHEDIR.TAG");
        let cachedir_tag = inspect_cachedir_tag(&tag_path)?;
        if cachedir_tag.volume != parent_identity.volume {
            return Err(PlanError::CrossVolume {
                path: tag_path,
                expected: cachedir_tag.volume,
                destination: parent_identity.volume,
            });
        }

        let mut relatives = BTreeSet::new();
        let mut folded_paths = BTreeSet::new();
        for entry in &prune {
            validate_relative(&entry.relative)?;
            // The tag and Cargo ownership locks are never removable local
            // outputs. `validate_relative` already rejects their names, so a
            // forged plan cannot delete the preserved cache tag.
            if entry.relative == Path::new("CACHEDIR.TAG") {
                return Err(PlanError::UnsafeArtifact {
                    path: entry.relative.clone(),
                });
            }
            let folded = entry.relative.to_string_lossy().to_ascii_lowercase();
            if !relatives.insert(entry.relative.clone()) || !folded_paths.insert(folded) {
                return Err(PlanError::DuplicateArtifact {
                    path: entry.relative.clone(),
                });
            }
            let donor_path = source.root().join(&entry.relative);
            let metadata = fs::symlink_metadata(&donor_path).map_err(|error| PlanError::Io {
                path: donor_path.clone(),
                source: error,
            })?;
            if metadata.file_type().is_symlink() || is_reparse(&metadata) {
                return Err(PlanError::UnsafeArtifact {
                    path: entry.relative.clone(),
                });
            }
            let actual = if metadata.is_dir() {
                PruneKind::Directory
            } else if metadata.is_file() {
                PruneKind::File
            } else {
                return Err(PlanError::UnsafeArtifact {
                    path: entry.relative.clone(),
                });
            };
            if actual != entry.kind {
                return Err(PlanError::UnsafeArtifact {
                    path: entry.relative.clone(),
                });
            }
            if metadata.dev() != parent_identity.volume {
                return Err(PlanError::CrossVolume {
                    path: donor_path,
                    expected: metadata.dev(),
                    destination: parent_identity.volume,
                });
            }
        }
        for relative in &relatives {
            let mut ancestor = relative.parent();
            while let Some(parent) = ancestor {
                if relatives.contains(parent) {
                    return Err(PlanError::OverlappingArtifact {
                        path: relative.clone(),
                        overlaps: parent.to_path_buf(),
                    });
                }
                ancestor = parent.parent();
            }
        }

        let mut timestamps = BTreeSet::new();
        for relative in &timestamp_files {
            validate_relative(relative)?;
            if relatives.contains(relative)
                || relatives.iter().any(|prune| relative.starts_with(prune))
            {
                return Err(PlanError::UnsafeArtifact {
                    path: relative.clone(),
                });
            }
            let donor_path = source.root().join(relative);
            let metadata = fs::symlink_metadata(&donor_path).map_err(|error| PlanError::Io {
                path: donor_path.clone(),
                source: error,
            })?;
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(PlanError::UnsafeArtifact {
                    path: relative.clone(),
                });
            }
            if !timestamps.insert(relative.clone()) {
                return Err(PlanError::DuplicateArtifact {
                    path: relative.clone(),
                });
            }
        }

        Ok(Self {
            source,
            destination,
            destination_parent: parent,
            destination_parent_identity: parent_identity,
            prune,
            timestamp_files,
            cachedir_tag,
            expected_retained: None,
            debug_identity: None,
            profile_exclusions: BTreeSet::new(),
        })
    }

    /// Bind the clone to the exact retained path set captured at planning time.
    #[must_use]
    pub fn with_expected_retained(mut self, expected: BTreeSet<PathBuf>) -> Self {
        self.expected_retained = Some(expected);
        self
    }

    /// Bind the exact `debug/` directory identity planned by the caller.
    #[must_use]
    pub fn with_debug_identity(mut self, identity: DirIdentity) -> Self {
        self.debug_identity = Some(identity);
        self
    }

    /// Bind the exact target-relative profile entries excluded from the
    /// retained surface. Staging compares their root object only and never
    /// descends into their contents.
    #[must_use]
    pub fn with_profile_exclusions(mut self, exclusions: BTreeSet<PathBuf>) -> Self {
        self.profile_exclusions = exclusions;
        self
    }

    #[must_use]
    pub fn profile_exclusions(&self) -> &BTreeSet<PathBuf> {
        &self.profile_exclusions
    }

    #[must_use]
    pub fn debug_identity(&self) -> Option<DirIdentity> {
        self.debug_identity
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(super) fn bind_tree(self, tree: &TreeSnapshot) -> Self {
        let (dirs, files) = self.prune.iter().fold(
            (BTreeSet::new(), BTreeSet::new()),
            |(mut dirs, mut files), entry| {
                match entry.kind {
                    PruneKind::Directory => dirs.insert(entry.relative.clone()),
                    PruneKind::File => files.insert(entry.relative.clone()),
                };
                (dirs, files)
            },
        );
        let retained = tree
            .keys()
            .filter(|path| !is_whole_pruned(path, &dirs, &files))
            .cloned()
            .collect();
        self.with_expected_retained(retained)
    }

    #[must_use]
    pub fn expected_retained(&self) -> Option<&BTreeSet<PathBuf>> {
        self.expected_retained.as_ref()
    }

    #[must_use]
    pub fn source(&self) -> &SourceScope {
        &self.source
    }

    #[must_use]
    pub fn destination(&self) -> &Path {
        &self.destination
    }

    #[must_use]
    pub fn prune(&self) -> &[PruneEntry] {
        &self.prune
    }

    #[must_use]
    pub fn timestamp_files(&self) -> &[PathBuf] {
        &self.timestamp_files
    }

    #[must_use]
    pub fn cachedir_tag(&self) -> FileIdentity {
        self.cachedir_tag
    }
}

fn inspect_cachedir_tag(path: &Path) -> Result<FileIdentity, PlanError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| PlanError::Io {
        path: path.to_path_buf(),
        source: error,
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(PlanError::UnsafeArtifact {
            path: path.to_path_buf(),
        });
    }
    if metadata.nlink() != 1 {
        return Err(PlanError::UnsafeArtifact {
            path: path.to_path_buf(),
        });
    }
    if metadata.len() == 0 || metadata.len() > 64 * 1024 {
        return Err(PlanError::UnsafeArtifact {
            path: path.to_path_buf(),
        });
    }
    identity_of(path).map_err(|error| PlanError::Io {
        path: path.to_path_buf(),
        source: io::Error::new(io::ErrorKind::InvalidData, error.to_string()),
    })
}

/// Result of identity-checked private staging cleanup.
///
/// `residue` lists paths this cleanup deliberately did not remove because they
/// were missing, replaced, symlinked, mounted elsewhere, hard-linked, non-empty,
/// or otherwise ambiguous. Cleanup never enumerates or recurses through
/// unknown entries, so residue is reported rather than chased.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CleanupReport {
    pub removed: Vec<PathBuf>,
    pub residue: Vec<PathBuf>,
    pub notes: Vec<String>,
}

impl CleanupReport {
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.residue.is_empty() && self.notes.is_empty()
    }

    fn note(&mut self, path: &Path, why: impl Into<String>) {
        self.residue.push(path.to_path_buf());
        self.notes
            .push(format!("{}: {}", path.display(), why.into()));
    }
}

/// Plan validation failures, all detected before any staging write.
#[derive(Debug)]
pub enum PlanError {
    NotAbsolute {
        path: PathBuf,
    },
    ParentComponent {
        path: PathBuf,
    },
    SymlinkComponent {
        path: PathBuf,
        component: PathBuf,
    },
    NotDirectory {
        path: PathBuf,
    },
    DestinationExists {
        path: PathBuf,
    },
    DestinationInsideSource {
        source: PathBuf,
        destination: PathBuf,
    },
    DestinationParentChanged {
        path: PathBuf,
    },
    MissingDestinationParent {
        path: PathBuf,
    },
    EmptyArtifacts,
    UnsafeArtifact {
        path: PathBuf,
    },
    DuplicateArtifact {
        path: PathBuf,
    },
    OverlappingArtifact {
        path: PathBuf,
        overlaps: PathBuf,
    },
    CrossVolume {
        path: PathBuf,
        expected: u64,
        destination: u64,
    },
    Io {
        path: PathBuf,
        source: io::Error,
    },
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAbsolute { path } => {
                write!(f, "staging path is not absolute: {path:?}")
            }
            Self::ParentComponent { path } => {
                write!(f, "staging path contains '..': {path:?}")
            }
            Self::SymlinkComponent { path, component } => {
                write!(
                    f,
                    "staging path {path:?} crosses a symlink or reparse point at {component:?}"
                )
            }
            Self::NotDirectory { path } => {
                write!(f, "staging path is not a real directory: {path:?}")
            }
            Self::DestinationExists { path } => {
                write!(f, "staging destination already exists: {path:?}")
            }
            Self::DestinationInsideSource {
                source,
                destination,
            } => {
                write!(
                    f,
                    "staging destination {destination:?} is inside the held source scope {source:?}"
                )
            }
            Self::DestinationParentChanged { path } => {
                write!(
                    f,
                    "destination parent {path:?} no longer has the caller-held identity"
                )
            }
            Self::MissingDestinationParent { path } => {
                write!(f, "staging destination parent is missing: {path:?}")
            }
            Self::EmptyArtifacts => write!(f, "no approved artifacts were supplied"),
            Self::UnsafeArtifact { path } => {
                write!(f, "artifact path is not safe for staging: {path:?}")
            }
            Self::DuplicateArtifact { path } => {
                write!(f, "artifact path appears more than once: {path:?}")
            }
            Self::OverlappingArtifact { path, overlaps } => {
                write!(
                    f,
                    "artifact {path:?} overlaps another artifact path {overlaps:?}"
                )
            }
            Self::CrossVolume {
                path,
                expected,
                destination,
            } => {
                write!(
                    f,
                    "artifact {path:?} is on volume {expected}, not the destination volume {destination}"
                )
            }
            Self::Io { path, source } => write!(f, "cannot inspect {path:?}: {source}"),
        }
    }
}

impl std::error::Error for PlanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Why a staging transaction refused to continue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    TargetPresent,
    DestinationParentChanged,
    DestinationInsideSource,
    SourceRootChanged,
    DonorChanged,
    NotRegularFile,
    NotDirectory,
    SymlinkOrReparse,
    HardLinked,
    DifferentVolume,
    SameFileIdentity,
    SizeMismatch,
    MtimeMismatch,
    StagedFileChanged,
    UnexpectedEntry,
    MissingEntry,
    StagingRootReplaced,
    StagingNameExhausted,
    FinalRevalidationFailed {
        reason: String,
    },
    FutureMtime {
        staged_mtime_ns: i128,
        tick_ns: i128,
    },
    TickNotReached {
        tick_ns: i128,
        now_ns: i128,
    },
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TargetPresent => write!(f, "destination already exists"),
            Self::DestinationParentChanged => {
                write!(f, "destination parent no longer has the planned identity")
            }
            Self::DestinationInsideSource => {
                write!(f, "destination resolves inside the held source scope")
            }
            Self::SourceRootChanged => write!(f, "source scope root changed"),
            Self::DonorChanged => write!(f, "donor changed from its expected identity"),
            Self::NotRegularFile => write!(f, "path is not a regular file"),
            Self::NotDirectory => write!(f, "path is not a directory"),
            Self::SymlinkOrReparse => write!(f, "path is a symlink or reparse point"),
            Self::HardLinked => {
                write!(f, "path is hard-linked; staging never publishes hard links")
            }
            Self::DifferentVolume => write!(f, "artifact is not on the staging volume"),
            Self::SameFileIdentity => {
                write!(f, "staged clone shares the donor's file identity")
            }
            Self::SizeMismatch => write!(f, "staged clone size differs from the donor"),
            Self::MtimeMismatch => write!(f, "staged clone mtime differs from the donor"),
            Self::StagedFileChanged => write!(f, "staged file changed before publication"),
            Self::UnexpectedEntry => write!(f, "staging tree contains an unapproved entry"),
            Self::MissingEntry => write!(f, "approved artifact is missing from the staging tree"),
            Self::StagingRootReplaced => write!(f, "private staging root was replaced"),
            Self::StagingNameExhausted => {
                write!(f, "could not allocate a unique staging directory name")
            }
            Self::FinalRevalidationFailed { reason } => write!(
                f,
                "final recipient/Git/graph/source revalidation failed: {reason}"
            ),
            Self::FutureMtime {
                staged_mtime_ns,
                tick_ns,
            } => {
                write!(
                    f,
                    "staged mtime {staged_mtime_ns} is later than the latest assigned tick {tick_ns}"
                )
            }
            Self::TickNotReached { tick_ns, now_ns } => {
                write!(
                    f,
                    "latest assigned tick {tick_ns} has not been reached by the current clock {now_ns}"
                )
            }
        }
    }
}

/// A refused or failed staging transaction.
#[derive(Debug)]
pub enum StageError {
    Refused {
        path: PathBuf,
        reason: Refusal,
    },
    Io {
        operation: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    Clone {
        path: PathBuf,
        source: io::Error,
    },
    /// The native backend reported failure. Per the [`StagingBackend`]
    /// contract the destination was not replaced; this is distinct from
    /// [`Self::CommittedUnverified`].
    PublishNotCommitted {
        path: PathBuf,
        source: io::Error,
    },
    /// The backend reported success, so the destination may already be
    /// committed, but the published identity could not be verified. The
    /// destination is left exactly as found; no cleanup runs against it.
    CommittedUnverified {
        target: PathBuf,
        reason: String,
    },
    /// The backend could not prove that the fresh staging directory is private.
    Privacy {
        path: PathBuf,
        source: io::Error,
    },
    Timestamps(io::Error),
    /// The transaction failed and private staging residue remains because a
    /// safe identity-checked cleanup could not complete. The wrapped error is
    /// the original failure.
    Cleanup {
        stage: Box<StageError>,
        report: CleanupReport,
    },
}

impl fmt::Display for StageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused { path, reason } => write!(f, "refusing {path:?}: {reason}"),
            Self::Io {
                operation,
                path,
                source,
            } => {
                write!(f, "{operation} {path:?}: {source}")
            }
            Self::Clone { path, source } => write!(f, "clone to {path:?} failed: {source}"),
            Self::PublishNotCommitted { path, source } => {
                write!(f, "publish to {path:?} was not committed: {source}")
            }
            Self::CommittedUnverified { target, reason } => write!(
                f,
                "publication committed to {target:?} but could not be verified: {reason}; \
                 private staging was not cleaned"
            ),
            Self::Privacy { path, source } => {
                write!(f, "private staging proof failed for {path:?}: {source}")
            }
            Self::Timestamps(source) => write!(f, "timestamp assignment failed: {source}"),
            Self::Cleanup { stage, report } => {
                write!(f, "{stage}; private staging residue remains")?;
                for note in &report.notes {
                    write!(f, "; {note}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for StageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Clone { source, .. } => Some(source),
            Self::PublishNotCommitted { source, .. } => Some(source),
            Self::Timestamps(source) => Some(source),
            Self::Privacy { source, .. } => Some(source),
            Self::Cleanup { stage, .. } => Some(stage.as_ref()),
            Self::Refused { .. } | Self::CommittedUnverified { .. } => None,
        }
    }
}

/// Stage and publish an approved seed tree.
///
/// All paths written by this function are inside the private staging root
/// except the final backend no-replace publication of that root to the
/// approved destination. Before publication, a failure attempts
/// identity-checked cleanup of only the exact staged entries recorded so far.
/// Cleanup residue is reported through [`StageError::Cleanup`]; neither the
/// donor nor the destination is modified. After a backend reports a commit,
/// cleanup does not run, even if post-commit verification is inconclusive.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn stage_seed(
    plan: &SeedPlan,
    backend: &dyn StagingBackend,
    timestamps: &dyn TimestampSeam,
) -> Result<Published, StageError> {
    stage_seed_with_check(plan, backend, timestamps, &NoPublicationCheck)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(super) fn stage_seed_with_check(
    plan: &SeedPlan,
    backend: &dyn StagingBackend,
    timestamps: &dyn TimestampSeam,
    check: &dyn PublicationCheck,
) -> Result<Published, StageError> {
    let mut guard = StagingGuard::default();
    match stage_seed_inner(plan, backend, timestamps, check, &mut guard) {
        Ok(published) => {
            guard.disarm();
            Ok(published)
        }
        Err(stage) => {
            if guard.armed {
                let report = discard_staged(&guard.tree);
                guard.disarm();
                if report.is_clean() {
                    Err(stage)
                } else {
                    Err(StageError::Cleanup {
                        stage: Box::new(stage),
                        report,
                    })
                }
            } else {
                // A commit was reported. Never chase the target.
                Err(stage)
            }
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn stage_seed(
    plan: &SeedPlan,
    _backend: &dyn StagingBackend,
    _timestamps: &dyn TimestampSeam,
) -> Result<Published, StageError> {
    Err(StageError::Io {
        operation: "open staging parent",
        path: plan.destination_parent.clone(),
        source: io::Error::new(
            io::ErrorKind::Unsupported,
            "checked staging directory operations unavailable",
        ),
    })
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn stage_seed_inner(
    plan: &SeedPlan,
    backend: &dyn StagingBackend,
    timestamps: &dyn TimestampSeam,
    check: &dyn PublicationCheck,
    guard: &mut StagingGuard,
) -> Result<Published, StageError> {
    // The attested roots must still be the objects the plan named, and no
    // existing path prefix may have become a symlink/reparse point.
    ensure_link_free(plan.source.root())?;
    let source_now = directory_identity_of(plan.source.root())
        .map_err(|error| identity_stage("inspect source scope", plan.source.root(), error))?;
    if source_now != plan.source.identity() {
        return Err(refused(plan.source.root(), Refusal::SourceRootChanged));
    }
    ensure_link_free(&plan.destination_parent)?;
    let parent_now = directory_identity_of(&plan.destination_parent).map_err(|error| {
        identity_stage(
            "inspect destination parent",
            &plan.destination_parent,
            error,
        )
    })?;
    if parent_now != plan.destination_parent_identity {
        return Err(refused(
            &plan.destination_parent,
            Refusal::DestinationParentChanged,
        ));
    }
    ensure_destination_outside_source(plan)?;
    ensure_target_absent(&plan.destination)?;

    // Verify donors before creating any staging path.
    for artifact in plan.artifacts() {
        let donor = plan.source.root().join(&artifact.relative);
        ensure_link_free(&donor)?;
        let donor_now =
            identity_of(&donor).map_err(|error| identity_stage("inspect donor", &donor, error))?;
        if !donor_now.same_snapshot(&artifact.expected) {
            return Err(refused(&donor, Refusal::DonorChanged));
        }
        if donor_now.volume != parent_now.volume {
            return Err(refused(&donor, Refusal::DifferentVolume));
        }
    }

    let parent =
        CheckedParent::open_path(&plan.destination_parent, parent_now).map_err(|source| {
            staging_io(
                "open checked staging parent",
                &plan.destination_parent,
                source,
            )
        })?;
    parent
        .verify_same_mount(&parent)
        .map_err(|source| staging_io("identify staging mount", &plan.destination_parent, source))?;
    guard.tree.parent = Some(parent);
    let (staging_root, staging_identity) = create_private_root(&mut guard.tree)?;

    // The backend must prove the fresh directory is private before the first
    // clone is created. The provided default inspects Unix mode/owner and
    // macOS extended ACLs; there is no permissive fallback.
    backend
        .prove_private_staging(&staging_root, staging_identity)
        .map_err(|source| StageError::Privacy {
            path: staging_root.clone(),
            source,
        })?;

    let mut staged: Vec<StagedArtifact> = Vec::with_capacity(plan.artifacts().len());

    for artifact in plan.artifacts() {
        let donor = plan.source.root().join(&artifact.relative);
        let staged_path = staging_root.join(&artifact.relative);
        let parent = create_artifact_parents(&artifact.relative, &mut guard.tree)?;

        ensure_link_free(&donor)?;
        let donor_before =
            identity_of(&donor).map_err(|error| identity_stage("inspect donor", &donor, error))?;
        if !donor_before.same_snapshot(&artifact.expected) {
            return Err(refused(&donor, Refusal::DonorChanged));
        }

        let cloned = backend
            .clone_no_copy(&donor, &artifact.expected, &staged_path, parent.identity())
            .map_err(|source| StageError::Clone {
                path: staged_path.clone(),
                source,
            })?;

        verify_staged_clone(&donor_before, &cloned, &staged_path)?;
        guard.tree.files.insert(artifact.relative.clone(), cloned);
        let staged_now = identity_of(&staged_path)
            .map_err(|error| identity_stage("inspect staged clone", &staged_path, error))?;
        if !cloned.same_snapshot(&staged_now) {
            return Err(refused(&staged_path, Refusal::StagedFileChanged));
        }

        let donor_after = identity_of(&donor)
            .map_err(|error| identity_stage("revalidate donor", &donor, error))?;
        if !donor_after.same_snapshot(&artifact.expected) {
            return Err(refused(&donor, Refusal::DonorChanged));
        }
        staged.push(StagedArtifact {
            relative: artifact.relative.clone(),
            staged: staged_path,
            identity: cloned,
        });
    }

    verify_inventory(&staging_root, staging_identity, &guard.tree)?;

    let tick = timestamps.assign(&staged).map_err(StageError::Timestamps)?;

    // Revalidation after the timestamp seam, immediately before publication.
    let source_now = directory_identity_of(plan.source.root())
        .map_err(|error| identity_stage("revalidate source scope", plan.source.root(), error))?;
    if source_now != plan.source.identity() {
        return Err(refused(plan.source.root(), Refusal::SourceRootChanged));
    }
    ensure_destination_outside_source(plan)?;
    for artifact in plan.artifacts() {
        let donor = plan.source.root().join(&artifact.relative);
        ensure_link_free(&donor)?;
        let donor_now = identity_of(&donor)
            .map_err(|error| identity_stage("revalidate donor", &donor, error))?;
        if !donor_now.same_snapshot(&artifact.expected) {
            return Err(refused(&donor, Refusal::DonorChanged));
        }
    }
    // Adopt only the same physical objects after the seam: a changed inode,
    // size, or link count is never adopted for cleanup. Once adopted, the
    // final mtime is recorded so a later tick refusal can still clean up the
    // exact object without leaving avoidable residue.
    for artifact in &mut staged {
        let now = identity_of(&artifact.staged)
            .map_err(|error| identity_stage("revalidate staged clone", &artifact.staged, error))?;
        if !artifact.identity.same_object(&now) {
            return Err(refused(&artifact.staged, Refusal::StagedFileChanged));
        }
        if now.hard_links != 1 {
            return Err(refused(&artifact.staged, Refusal::HardLinked));
        }
        guard.tree.files.insert(artifact.relative.clone(), now);
        artifact.identity = now;
    }
    for artifact in &staged {
        if artifact.identity.mtime_ns > tick.unix_nanos() {
            return Err(refused(
                &artifact.staged,
                Refusal::FutureMtime {
                    staged_mtime_ns: artifact.identity.mtime_ns,
                    tick_ns: tick.unix_nanos(),
                },
            ));
        }
    }
    verify_inventory(&staging_root, staging_identity, &guard.tree)?;

    let parent_now = directory_identity_of(&plan.destination_parent).map_err(|error| {
        identity_stage(
            "revalidate destination parent",
            &plan.destination_parent,
            error,
        )
    })?;
    if parent_now != plan.destination_parent_identity {
        return Err(refused(
            &plan.destination_parent,
            Refusal::DestinationParentChanged,
        ));
    }
    ensure_destination_outside_source(plan)?;
    ensure_target_absent(&plan.destination)?;
    ensure_link_free(plan.source.root())?;
    ensure_link_free(&plan.destination_parent)?;
    ensure_link_free(&staging_root)?;
    let staging_now = directory_identity_of(&staging_root)
        .map_err(|error| identity_stage("revalidate staging root", &staging_root, error))?;
    if staging_now != staging_identity {
        return Err(refused(&staging_root, Refusal::StagingRootReplaced));
    }
    revalidate_publication(check, &guard.tree, &plan.destination)?;
    ensure_target_absent(&plan.destination)?;
    verify_inventory(&staging_root, staging_identity, &guard.tree)?;

    // Last donor check: publication releases the cloned bytes, so a donor that
    // moved after the previous check must still refuse the transaction.
    for artifact in plan.artifacts() {
        let donor = plan.source.root().join(&artifact.relative);
        let donor_now = identity_of(&donor)
            .map_err(|error| identity_stage("revalidate donor before publish", &donor, error))?;
        if !donor_now.same_snapshot(&artifact.expected) {
            return Err(refused(&donor, Refusal::DonorChanged));
        }
    }

    // The latest assigned tick must already be in the past on the real clock.
    // Merely having every artifact at or below a future tick is not enough to
    // release it.
    let now = Tick::now();
    if now.unix_nanos() <= tick.unix_nanos() {
        return Err(refused(
            &plan.destination,
            Refusal::TickNotReached {
                tick_ns: tick.unix_nanos(),
                now_ns: now.unix_nanos(),
            },
        ));
    }

    match backend.publish_no_replace_anchored(
        &staging_root,
        staging_identity,
        &plan.destination,
        &plan.destination_parent,
        parent_now,
    ) {
        Ok(()) => {
            // From this point the backend has reported a commit. Never run
            // private-tree cleanup; it must not chase the target.
            guard.disarm();
            match directory_identity_of(&plan.destination) {
                Ok(target_now) if target_now == staging_identity => Ok(Published {
                    target: plan.destination.clone(),
                }),
                Ok(_) => Err(StageError::CommittedUnverified {
                    target: plan.destination.clone(),
                    reason: "published target does not have the staged directory identity".into(),
                }),
                Err(error) => Err(StageError::CommittedUnverified {
                    target: plan.destination.clone(),
                    reason: error.to_string(),
                }),
            }
        }
        Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {
            Err(refused(&plan.destination, Refusal::TargetPresent))
        }
        Err(source) => Err(StageError::PublishNotCommitted {
            path: plan.destination.clone(),
            source,
        }),
    }
}

/// Caller-supplied final revalidation immediately before publication.
///
/// The callback runs after the clone, prune, timestamp seam, and every internal
/// staging revalidation, while the destination target is still absent. The
/// supplied [`CheckedParent`] is the checked descriptor for the destination
/// parent, so a callback can bind its checks to the exact directory staging is
/// about to publish into. The second descriptor identifies the single private
/// staging root created by this transaction. Returning an error leaves the
/// target absent and discards the private staging tree.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub trait PublicationCheck {
    fn revalidate(
        &self,
        destination_parent: &CheckedParent,
        staging_root: &CheckedParent,
    ) -> Result<(), String>;
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn revalidate_publication(
    check: &dyn PublicationCheck,
    tree: &StagedTree,
    destination: &Path,
) -> Result<(), StageError> {
    let parent = tree.parent.as_ref().expect("checked destination parent");
    let root = tree
        .open_root(parent)
        .map_err(|source| staging_io("open checked private staging root", destination, source))?;
    check
        .revalidate(parent, &root)
        .map_err(|reason| refused(destination, Refusal::FinalRevalidationFailed { reason }))
}

/// A no-op final check retained for callers that have no extra binding.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[derive(Clone, Copy, Debug, Default)]
pub struct NoPublicationCheck;

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl PublicationCheck for NoPublicationCheck {
    fn revalidate(
        &self,
        _destination_parent: &CheckedParent,
        _staging_root: &CheckedParent,
    ) -> Result<(), String> {
        Ok(())
    }
}

/// Stage a whole donor target as one native directory clone, prune the
/// caller-proven local entries, run the timestamp seam, and publish atomically.
///
/// The clone is created in an absent child of a fresh private `0700` staging
/// directory beside the destination. Registry and git units are not named in
/// the plan and are therefore preserved byte-for-byte, xattr-for-xattr and
/// mtime-for-mtime. A prune entry is removed only after its cloned object has
/// been verified against the donor's kind and every retained entry has been
/// compared with the donor tree. Publication uses the backend's native
/// no-replace primitive; there is no rename-replace or byte-copy fallback.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn stage_whole_target(
    plan: &WholeTargetPlan,
    backend: &dyn StagingBackend,
    timestamps: &dyn TimestampSeam,
) -> Result<Published, StageError> {
    stage_whole_target_with_check(plan, backend, timestamps, &NoPublicationCheck)
}

/// Stage with a caller-supplied final check just before publication.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn stage_whole_target_with_check(
    plan: &WholeTargetPlan,
    backend: &dyn StagingBackend,
    timestamps: &dyn TimestampSeam,
    check: &dyn PublicationCheck,
) -> Result<Published, StageError> {
    let mut guard = WholeStageGuard {
        tree: StagedTree::default(),
        staging_parent: None,
        staging_identity: None,
        clone_path: None,
        clone_identity: None,
        armed: true,
    };
    match stage_whole_target_inner(plan, backend, timestamps, check, &mut guard) {
        Ok(published) => {
            guard.armed = false;
            Ok(published)
        }
        Err(stage) => {
            if guard.armed {
                let report = discard_whole_staging(&guard);
                guard.armed = false;
                if report.is_clean() {
                    Err(stage)
                } else {
                    Err(StageError::Cleanup {
                        stage: Box::new(stage),
                        report,
                    })
                }
            } else {
                Err(stage)
            }
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn stage_whole_target(
    plan: &WholeTargetPlan,
    _backend: &dyn StagingBackend,
    _timestamps: &dyn TimestampSeam,
) -> Result<Published, StageError> {
    Err(StageError::Io {
        operation: "open staging parent",
        path: plan.destination_parent.clone(),
        source: io::Error::new(
            io::ErrorKind::Unsupported,
            "checked staging directory operations unavailable",
        ),
    })
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
const WHOLE_TREE_STAGE_NAME: &str = "tree";

#[cfg(any(target_os = "macos", target_os = "linux"))]
struct WholeStageGuard {
    tree: StagedTree,
    staging_parent: Option<PathBuf>,
    staging_identity: Option<DirIdentity>,
    clone_path: Option<PathBuf>,
    clone_identity: Option<DirIdentity>,
    armed: bool,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl Drop for WholeStageGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = discard_whole_staging(self);
        }
    }
}

/// Remove the private staging parent and its cloned child after a failure.
///
/// Unlike [`discard_staged`], this tree was created entirely by one native
/// directory clone under a fresh `0700` staging parent, not entry-by-entry, so
/// there is no recorded per-file inventory. Removal is still limited to the
/// exact staging parent and clone paths established by this transaction. Both
/// are re-identified immediately before removal; a symlinked, replaced or
/// unexpectedly typed path is reported as residue and never followed.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn discard_whole_staging(guard: &WholeStageGuard) -> CleanupReport {
    let mut report = CleanupReport::default();
    if let Some(path) = &guard.tree.unrecorded {
        report.note(
            path,
            "could not establish identity after mkdir; not removed",
        );
    }
    let Some(parent) = guard.tree.parent.as_ref() else {
        if let Some(path) = &guard.staging_parent {
            report.note(
                path,
                "private staging parent has no checked destination parent",
            );
        }
        return report;
    };
    let (Some(staging_path), Some(staging_identity)) =
        (&guard.staging_parent, &guard.staging_identity)
    else {
        if let Some(path) = &guard.clone_path {
            report.note(path, "clone path has no recorded private staging parent");
        }
        return report;
    };
    let Some(staging_name) = staging_path.file_name() else {
        report.note(staging_path, "private staging parent has no name");
        return report;
    };
    let staging = match parent.open_child(staging_name, Some(*staging_identity)) {
        Ok(staging) => staging,
        Err(error) => {
            report.note(
                staging_path,
                format!("private staging parent cannot be revalidated: {error}"),
            );
            return report;
        }
    };

    if let Some(clone_path) = &guard.clone_path {
        let Some(clone_name) = clone_path.file_name() else {
            report.note(clone_path, "cloned tree has no name");
            return report;
        };
        match staging.child_snapshot(clone_name) {
            Ok(snapshot) => {
                if snapshot.kind == ChildKind::Directory
                    && let Some(expected) = guard.clone_identity
                    && let Err(error) = staging.open_child(clone_name, Some(expected))
                {
                    report.note(
                        clone_path,
                        format!("cloned tree identity cannot be revalidated: {error}"),
                    );
                    return report;
                }
                if snapshot.kind == ChildKind::Other {
                    report.note(clone_path, "cloned tree is an unexpected entry type");
                    return report;
                }
                if let Err(error) = staging.remove_tree_entry(clone_name) {
                    report.note(
                        clone_path,
                        format!("remove cloned tree failed; residue remains: {error}"),
                    );
                    return report;
                }
                report.removed.push(clone_path.clone());
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                report.note(
                    clone_path,
                    format!("cloned tree cannot be inspected: {error}"),
                );
                return report;
            }
        }
    }

    match parent.rmdir(staging_name, *staging_identity) {
        Ok(()) => report.removed.push(staging_path.clone()),
        Err(error) => report.note(
            staging_path,
            format!("remove private staging parent failed: {error}"),
        ),
    }
    report
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn committed_unverified_with_cleanup(
    guard: &WholeStageGuard,
    target: &Path,
    reason: String,
) -> StageError {
    let stage = StageError::CommittedUnverified {
        target: target.to_path_buf(),
        reason,
    };
    let report = discard_whole_staging(guard);
    if report.is_clean() {
        stage
    } else {
        StageError::Cleanup {
            stage: Box::new(stage),
            report,
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn stage_whole_target_inner(
    plan: &WholeTargetPlan,
    backend: &dyn StagingBackend,
    timestamps: &dyn TimestampSeam,
    check: &dyn PublicationCheck,
    guard: &mut WholeStageGuard,
) -> Result<Published, StageError> {
    ensure_link_free(plan.source.root())?;
    let source_now = directory_identity_of(plan.source.root())
        .map_err(|error| identity_stage("inspect source scope", plan.source.root(), error))?;
    if source_now != plan.source.identity() {
        return Err(refused(plan.source.root(), Refusal::SourceRootChanged));
    }
    ensure_link_free(&plan.destination_parent)?;
    let parent_now = directory_identity_of(&plan.destination_parent).map_err(|error| {
        identity_stage(
            "inspect destination parent",
            &plan.destination_parent,
            error,
        )
    })?;
    if parent_now != plan.destination_parent_identity {
        return Err(refused(
            &plan.destination_parent,
            Refusal::DestinationParentChanged,
        ));
    }
    ensure_whole_destination_outside_source(plan)?;
    ensure_target_absent(&plan.destination)?;
    verify_donor_cachedir_tag(plan)?;

    let parent =
        CheckedParent::open_path(&plan.destination_parent, parent_now).map_err(|source| {
            staging_io(
                "open checked staging parent",
                &plan.destination_parent,
                source,
            )
        })?;
    parent
        .verify_same_mount(&parent)
        .map_err(|source| staging_io("identify staging mount", &plan.destination_parent, source))?;
    guard.tree.parent = Some(parent);
    let (staging_parent, staging_identity) = create_private_root(&mut guard.tree)?;
    guard.staging_parent = Some(staging_parent.clone());
    guard.staging_identity = Some(staging_identity);

    backend
        .prove_private_staging(&staging_parent, staging_identity)
        .map_err(|source| StageError::Privacy {
            path: staging_parent.clone(),
            source,
        })?;

    // Scoped clone: the seed clones ONLY the exact donor `debug/` directory
    // and the root `CACHEDIR.TAG` into a freshly created recipient target
    // root. The donor target root itself is never cloned recursively, so
    // release/custom/triple/doc/flycheck/tmp/.rustc_info.json/.DS_Store at
    // root/unknown/link subtrees are never entered, copied, or verified.
    let clone_path = staging_parent.join(WHOLE_TREE_STAGE_NAME);
    guard.clone_path = Some(clone_path.clone());
    let staging = CheckedParent::open(&staging_parent, staging_identity, "private staging root")
        .map_err(|source| staging_io("open private staging root", &staging_parent, source))?;
    staging
        .mkdir(OsStr::new(WHOLE_TREE_STAGE_NAME))
        .map_err(|source| staging_io("create staged target root", &clone_path, source))?;
    let clone_root = staging
        .open_child(OsStr::new(WHOLE_TREE_STAGE_NAME), None)
        .map_err(|source| staging_io("open staged target root", &clone_path, source))?;
    let clone_identity = clone_root.identity();
    guard.clone_identity = Some(clone_identity);

    let debug_identity = match plan.debug_identity() {
        Some(identity) => identity,
        None => directory_identity_of(&plan.source.root().join("debug")).map_err(|error| {
            identity_stage(
                "inspect donor debug directory",
                &plan.source.root().join("debug"),
                error,
            )
        })?,
    };
    let donor_root = CheckedParent::open(plan.source.root(), plan.source.identity(), "donor tree")
        .map_err(|source| staging_io("open donor tree", plan.source.root(), source))?;
    let donor_debug = donor_root
        .open_child(OsStr::new("debug"), Some(debug_identity))
        .map_err(|source| {
            staging_io(
                "open donor debug",
                &plan.source.root().join("debug"),
                source,
            )
        })?;
    let debug_clone_path = clone_path.join("debug");
    #[cfg(target_os = "macos")]
    let debug_acl = donor_debug
        .extended_acl()
        .map_err(|source| staging_io("inspect donor debug ACL", donor_debug.path(), source))?;
    let debug_clone_identity =
        clone_debug_scoped(backend, &donor_debug, &clone_root, &debug_clone_path)?;

    verify_donor_cachedir_tag(plan)?;
    let tag_clone_path = clone_path.join(CACHEDIR_TAG);
    let _tag_clone_identity = backend
        .clone_tag_no_copy(
            &plan.source.root().join("CACHEDIR.TAG"),
            &plan.cachedir_tag,
            &tag_clone_path,
            clone_identity,
        )
        .map_err(|source| StageError::Clone {
            path: tag_clone_path.clone(),
            source,
        })?;

    let prune_dirs: BTreeSet<PathBuf> = plan
        .prune()
        .iter()
        .filter(|entry| entry.kind == PruneKind::Directory)
        .map(|entry| entry.relative.clone())
        .collect();
    let prune_files: BTreeSet<PathBuf> = plan
        .prune()
        .iter()
        .filter(|entry| entry.kind == PruneKind::File)
        .map(|entry| entry.relative.clone())
        .collect();
    let staged_debug = clone_root
        .open_child(OsStr::new("debug"), Some(debug_clone_identity))
        .map_err(|source| staging_io("open cloned debug", &debug_clone_path, source))?;
    // Compare only the scoped debug subtree with the donor before pruning.
    // Hard-linked entries are allowed; mount checks happen on every descent.
    compare_whole_tree(
        &donor_debug,
        &staged_debug,
        Path::new("debug"),
        &BTreeSet::new(),
        &BTreeSet::new(),
        plan.profile_exclusions(),
        true,
    )?;
    verify_cloned_cachedir_tag(plan, &clone_path)?;

    // Prune only the exact plan entries through checked parent descriptors.
    for entry in plan.prune() {
        remove_relative_tree_entry(&clone_root, entry)?;
    }
    compare_whole_tree(
        &donor_debug,
        &staged_debug,
        Path::new("debug"),
        &prune_dirs,
        &prune_files,
        plan.profile_exclusions(),
        true,
    )?;
    if let Some(expected) = plan.expected_retained() {
        verify_whole_retained_paths(&clone_root, expected)?;
    }

    let tick = assign_whole_tree_timestamps(plan, &clone_path, timestamps)?;
    let staged_snapshot = snapshot_tree(&clone_root)?;

    // Revalidate the scoped donor surface (root object identity, exact debug
    // directory identity and CACHEDIR.TAG), the destination, private staging
    // and staged clone immediately before the atomic no-replace publication.
    // Root entry additions or deletions outside the scoped surface (release,
    // custom, triples, doc, tmp, .DS_Store, unknown links, ...) are not
    // inspected and never invalidate the seed.
    let source_now = directory_identity_of(plan.source.root())
        .map_err(|error| identity_stage("revalidate source scope", plan.source.root(), error))?;
    if source_now != plan.source.identity() {
        return Err(refused(plan.source.root(), Refusal::SourceRootChanged));
    }
    let donor_debug_now =
        directory_identity_of(&plan.source.root().join("debug")).map_err(|error| {
            identity_stage(
                "revalidate donor debug",
                &plan.source.root().join("debug"),
                error,
            )
        })?;
    if donor_debug_now != debug_identity {
        return Err(refused(
            &plan.source.root().join("debug"),
            Refusal::DonorChanged,
        ));
    }
    verify_donor_cachedir_tag(plan)?;
    ensure_whole_destination_outside_source(plan)?;
    ensure_target_absent(&plan.destination)?;
    ensure_link_free(plan.source.root())?;
    ensure_link_free(&plan.destination_parent)?;
    ensure_link_free(&staging_parent)?;
    let parent_now = directory_identity_of(&plan.destination_parent).map_err(|error| {
        identity_stage(
            "revalidate destination parent",
            &plan.destination_parent,
            error,
        )
    })?;
    if parent_now != plan.destination_parent_identity {
        return Err(refused(
            &plan.destination_parent,
            Refusal::DestinationParentChanged,
        ));
    }
    let staging_now = directory_identity_of(&staging_parent)
        .map_err(|error| identity_stage("revalidate staging parent", &staging_parent, error))?;
    if staging_now != staging_identity {
        return Err(refused(&staging_parent, Refusal::StagingRootReplaced));
    }
    let clone_now = directory_identity_of(&clone_path)
        .map_err(|error| identity_stage("revalidate cloned tree", &clone_path, error))?;
    if clone_now != clone_identity {
        return Err(refused(&clone_path, Refusal::StagingRootReplaced));
    }
    clone_root
        .open_child(OsStr::new("debug"), Some(debug_clone_identity))
        .map_err(|source| staging_io("revalidate cloned debug", &debug_clone_path, source))?;
    // Caller-held recipient/Git/graph/config/source-selection binding. The
    // checked descriptor is the exact destination parent staging will publish
    // into; a failure here leaves the target absent and discards staging.
    revalidate_publication(check, &guard.tree, &plan.destination)?;
    #[cfg(target_os = "macos")]
    for (parent, reason) in [
        (&donor_debug, Refusal::DonorChanged),
        (&staged_debug, Refusal::StagedFileChanged),
    ] {
        let acl = parent
            .extended_acl()
            .map_err(|source| staging_io("revalidate debug ACL", parent.path(), source))?;
        if acl != debug_acl {
            return Err(refused(parent.path(), reason));
        }
    }
    if let Some(expected) = plan.expected_retained() {
        verify_whole_retained_paths(&clone_root, expected)?;
    }
    if snapshot_tree(&clone_root)? != staged_snapshot {
        return Err(refused(&clone_path, Refusal::StagedFileChanged));
    }
    // The callback must not leave destination state behind; preserve the
    // no-replace guarantee by rechecking absence after it runs.
    ensure_target_absent(&plan.destination)?;
    let now = Tick::now();
    if now.unix_nanos() <= tick.unix_nanos() {
        return Err(refused(
            &plan.destination,
            Refusal::TickNotReached {
                tick_ns: tick.unix_nanos(),
                now_ns: now.unix_nanos(),
            },
        ));
    }

    match backend.publish_tree_no_replace(
        &clone_path,
        clone_identity,
        &staging_parent,
        staging_identity,
        &plan.destination,
        &plan.destination_parent,
        parent_now,
    ) {
        Ok(()) => {
            // A commit was reported. Never chase or clean the target.
            guard.armed = false;
            let target_name = plan
                .destination
                .file_name()
                .expect("destination target has a name");
            let target_now = guard
                .tree
                .parent
                .as_ref()
                .expect("checked destination parent")
                .open_child(target_name, Some(clone_identity));
            let target_now = match target_now {
                Ok(target_now) => target_now,
                Err(error) => {
                    return Err(committed_unverified_with_cleanup(
                        guard,
                        &plan.destination,
                        format!("published target cannot be revalidated: {error}"),
                    ));
                }
            };
            if target_now.identity() != clone_identity {
                return Err(committed_unverified_with_cleanup(
                    guard,
                    &plan.destination,
                    "published target does not have the cloned tree identity".to_owned(),
                ));
            }
            // The clone child was renamed away; only the empty private parent
            // may remain. Remove it through the already-checked destination
            // parent descriptor and report any residue.
            let staging_name = staging_parent
                .file_name()
                .expect("private staging parent has a name");
            let residue = guard
                .tree
                .parent
                .as_ref()
                .expect("checked destination parent")
                .rmdir(staging_name, staging_identity);
            if let Err(error) = residue {
                return Err(committed_unverified_with_cleanup(
                    guard,
                    &plan.destination,
                    format!("private staging parent remains after publish: {error}"),
                ));
            }
            Ok(Published {
                target: plan.destination.clone(),
            })
        }
        Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {
            Err(refused(&plan.destination, Refusal::TargetPresent))
        }
        Err(source) => Err(StageError::PublishNotCommitted {
            path: plan.destination.clone(),
            source,
        }),
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn verify_donor_cachedir_tag(plan: &WholeTargetPlan) -> Result<(), StageError> {
    let path = plan.source.root().join("CACHEDIR.TAG");
    ensure_link_free(&path)?;
    let identity = identity_of(&path)
        .map_err(|error| identity_stage("inspect donor cache tag", &path, error))?;
    if !identity.same_snapshot(&plan.cachedir_tag) || identity.hard_links != 1 {
        return Err(refused(&path, Refusal::DonorChanged));
    }
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn verify_cloned_cachedir_tag(plan: &WholeTargetPlan, clone_root: &Path) -> Result<(), StageError> {
    let path = clone_root.join("CACHEDIR.TAG");
    let identity = identity_of(&path)
        .map_err(|error| identity_stage("inspect cloned cache tag", &path, error))?;
    // A native clone is a new inode, so the donor file id must differ while the
    // snapshot fields that Cargo would observe must match exactly.
    if identity.volume != plan.cachedir_tag.volume
        || identity.size != plan.cachedir_tag.size
        || identity.mtime_ns != plan.cachedir_tag.mtime_ns
        || identity.file_id == plan.cachedir_tag.file_id
        || identity.hard_links != 1
    {
        return Err(refused(&path, Refusal::StagedFileChanged));
    }
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn is_whole_pruned(
    relative: &Path,
    prune_dirs: &BTreeSet<PathBuf>,
    prune_files: &BTreeSet<PathBuf>,
) -> bool {
    if prune_files.contains(relative) {
        return true;
    }
    let mut ancestor = Some(relative);
    while let Some(path) = ancestor {
        if prune_dirs.contains(path) {
            return true;
        }
        ancestor = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty());
    }
    false
}

/// Verify the post-prune clone contains exactly the retained path set captured
/// before the clone. Any added or missing entry is unexplained residual state.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn verify_whole_retained_paths(
    root: &CheckedParent,
    expected: &BTreeSet<PathBuf>,
) -> Result<(), StageError> {
    let actual: BTreeSet<_> = snapshot_tree(root)?.into_keys().collect();
    if let Some(extra) = actual.difference(expected).next() {
        return Err(refused(&root.path().join(extra), Refusal::UnexpectedEntry));
    }
    if let Some(missing) = expected.difference(&actual).next() {
        return Err(refused(
            &root.path().join(missing),
            Refusal::UnexpectedEntry,
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(super) type TreeSnapshot = BTreeMap<PathBuf, ChildSnapshot>;

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(super) fn snapshot_tree(root: &CheckedParent) -> Result<TreeSnapshot, StageError> {
    let mut entries = BTreeMap::new();
    collect_tree_snapshot(root, Path::new(""), &mut entries)?;
    Ok(entries)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn collect_tree_snapshot(
    parent: &CheckedParent,
    relative: &Path,
    actual: &mut TreeSnapshot,
) -> Result<(), StageError> {
    for name in parent
        .list_names()
        .map_err(|source| staging_io("read retained tree", parent.path(), source))?
    {
        let child = relative.join(&name);
        let snapshot = parent.child_snapshot(&name).map_err(|source| {
            staging_io("inspect retained entry", &parent.path().join(&name), source)
        })?;
        if snapshot.kind == ChildKind::Directory {
            let child_parent = parent
                .open_child(
                    &name,
                    Some(DirIdentity {
                        volume: snapshot.volume,
                        file_id: snapshot.file_id,
                    }),
                )
                .map_err(|source| {
                    staging_io(
                        "open retained directory",
                        &parent.path().join(&name),
                        source,
                    )
                })?;
            collect_tree_snapshot(&child_parent, &child, actual)?;
        }
        actual.insert(child, snapshot);
    }
    Ok(())
}

/// Compare every retained donor entry with the cloned entry.
///
/// Files must have identical size, mtime, mode and owner. Directories and files
/// must be distinct donor/clone objects. Symlinks are compared by their link
/// text and are never followed. No other entry kinds are allowed.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn compare_whole_tree(
    donor: &CheckedParent,
    clone: &CheckedParent,
    relative: &Path,
    prune_dirs: &BTreeSet<PathBuf>,
    prune_files: &BTreeSet<PathBuf>,
    profile_exclusions: &BTreeSet<PathBuf>,
    debug_root: bool,
) -> Result<(), StageError> {
    let donor_entries = if debug_root {
        scoped_debug_entries(donor)?
    } else {
        donor
            .list_entries()
            .map_err(|source| staging_io("read donor tree", donor.path(), source))?
    };
    let clone_entries = clone
        .list_entries()
        .map_err(|source| staging_io("read cloned tree", clone.path(), source))?;

    let mut expected_clone = Vec::new();
    for (name, inode) in &donor_entries {
        let child_relative = relative.join(name);
        if is_whole_pruned(&child_relative, prune_dirs, prune_files) {
            continue;
        }
        expected_clone.push(name);
        let clone_index = clone_entries
            .binary_search_by(|(candidate, _)| candidate.cmp(name))
            .map_err(|_| refused(&clone.path().join(name), Refusal::UnexpectedEntry))?;
        let donor_snapshot = enumerated_child_snapshot(donor, name, *inode)?;
        let clone_snapshot = enumerated_child_snapshot(clone, name, clone_entries[clone_index].1)?;
        if donor_snapshot.kind != clone_snapshot.kind {
            return Err(refused(&clone.path().join(name), Refusal::UnexpectedEntry));
        }
        match donor_snapshot.kind {
            ChildKind::Symlink => {
                let donor_target = donor.child_link_text(name).map_err(|source| {
                    staging_io("read donor symlink", &donor.path().join(name), source)
                })?;
                let clone_target = clone.child_link_text(name).map_err(|source| {
                    staging_io("read cloned symlink", &clone.path().join(name), source)
                })?;
                if donor_target != clone_target || donor_snapshot.file_id == clone_snapshot.file_id
                {
                    return Err(refused(
                        &clone.path().join(name),
                        Refusal::StagedFileChanged,
                    ));
                }
            }
            ChildKind::Directory => {
                if profile_exclusions.contains(&child_relative) {
                    // The whole entry is pruned after the initial comparison.
                    // Its contents are outside the retained surface and are
                    // never walked here.
                    continue;
                }
                let donor_child = donor
                    .open_child(name, Some(child_dir_identity(donor_snapshot)))
                    .map_err(|source| {
                        staging_io("open donor directory", &donor.path().join(name), source)
                    })?;
                let clone_child = clone
                    .open_child(name, Some(child_dir_identity(clone_snapshot)))
                    .map_err(|source| {
                        staging_io("open cloned directory", &clone.path().join(name), source)
                    })?;
                if donor_child.identity().file_id == clone_child.identity().file_id {
                    return Err(refused(clone_child.path(), Refusal::StagedFileChanged));
                }
                compare_whole_tree(
                    &donor_child,
                    &clone_child,
                    &child_relative,
                    prune_dirs,
                    prune_files,
                    profile_exclusions,
                    false,
                )?;
            }
            ChildKind::File => {
                if donor_snapshot.volume != clone_snapshot.volume
                    || donor_snapshot.file_id == clone_snapshot.file_id
                    || donor_snapshot.size != clone_snapshot.size
                    || donor_snapshot.mtime_ns != clone_snapshot.mtime_ns
                    || donor_snapshot.mode != clone_snapshot.mode
                    || donor_snapshot.uid != clone_snapshot.uid
                    || donor_snapshot.gid != clone_snapshot.gid
                {
                    return Err(refused(
                        &clone.path().join(name),
                        Refusal::StagedFileChanged,
                    ));
                }
            }
            ChildKind::Other => {
                return Err(refused(&clone.path().join(name), Refusal::UnexpectedEntry));
            }
        }
    }

    if !clone_entries
        .iter()
        .map(|(name, _)| name)
        .eq(expected_clone)
    {
        return Err(refused(clone.path(), Refusal::UnexpectedEntry));
    }
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
const FINDER_METADATA_NAME: &[u8] = b".DS_Store";

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn scoped_debug_entries(parent: &CheckedParent) -> Result<Vec<(OsString, u128)>, StageError> {
    let entries = parent
        .list_entries()
        .map_err(|source| staging_io("read scoped debug tree", parent.path(), source))?;
    filter_scoped_debug_entries(parent, entries)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn filter_scoped_debug_entries(
    parent: &CheckedParent,
    mut entries: Vec<(OsString, u128)>,
) -> Result<Vec<(OsString, u128)>, StageError> {
    entries.retain(|(name, _)| name.as_bytes() != FINDER_METADATA_NAME);
    #[cfg(target_os = "macos")]
    if let Some((name, _)) = entries
        .iter()
        .find(|(name, _)| may_alias_finder_name(name.as_bytes()))
        && !parent.case_sensitive()
    {
        // The dirent inode cannot detect a case-only rename of the same object.
        // Refuse before even a no-follow stat could resolve the ignored name.
        return Err(staging_io(
            "inspect scoped debug entry",
            &parent.path().join(name),
            io::Error::new(
                io::ErrorKind::InvalidData,
                "ambiguous alias of exact debug/.DS_Store",
            ),
        ));
    }
    Ok(entries)
}

#[cfg(target_os = "macos")]
fn may_alias_finder_name(name: &[u8]) -> bool {
    if name.iter().all(|byte| byte.is_ascii_graphic()) {
        return name.eq_ignore_ascii_case(FINDER_METADATA_NAME);
    }
    // Do not guess at Unicode folding or ignorable characters. The printable
    // ASCII bytes of a potential APFS alias must still occur in order.
    let mut exact = FINDER_METADATA_NAME.iter();
    name.iter()
        .filter(|byte| byte.is_ascii_graphic())
        .all(|byte| exact.any(|candidate| byte.eq_ignore_ascii_case(candidate)))
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn enumerated_child_snapshot(
    parent: &CheckedParent,
    name: &OsStr,
    file_id: u128,
) -> Result<ChildSnapshot, StageError> {
    let snapshot = parent.child_snapshot(name).map_err(|source| {
        staging_io(
            "inspect enumerated entry",
            &parent.path().join(name),
            source,
        )
    })?;
    if snapshot.file_id != file_id {
        return Err(refused(&parent.path().join(name), Refusal::DonorChanged));
    }
    Ok(snapshot)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn child_dir_identity(snapshot: ChildSnapshot) -> DirIdentity {
    DirIdentity {
        volume: snapshot.volume,
        file_id: snapshot.file_id,
    }
}

/// Clone the donor's `debug/` directory one approved immediate child at a time.
/// The exact `debug/.DS_Store` bytes are skipped before any stat, traversal, or
/// clone. Potential aliases are refused if lookup is case-insensitive.
/// Immediate files and directories are cloned natively with ACLs; symlinks are
/// created with their link text. The staged `debug` directory itself is fresh.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn clone_debug_scoped(
    backend: &dyn StagingBackend,
    donor_debug: &CheckedParent,
    clone_root: &CheckedParent,
    debug_clone_path: &Path,
) -> Result<DirIdentity, StageError> {
    clone_root
        .mkdir(OsStr::new("debug"))
        .map_err(|source| staging_io("create staged debug", debug_clone_path, source))?;
    let staged_debug = clone_root
        .open_child(OsStr::new("debug"), None)
        .map_err(|source| staging_io("open staged debug", debug_clone_path, source))?;
    let staged_debug_identity = staged_debug.identity();

    let donor_snapshot = donor_debug
        .self_snapshot()
        .map_err(|source| staging_io("inspect donor debug", donor_debug.path(), source))?;
    for (name, inode) in scoped_debug_entries(donor_debug)? {
        let snapshot = enumerated_child_snapshot(donor_debug, &name, inode)?;
        let donor_child_path = donor_debug.path().join(&name);
        let staged_child_path = debug_clone_path.join(&name);
        match snapshot.kind {
            ChildKind::Directory | ChildKind::File => {
                backend
                    .clone_debug_child_no_copy(donor_debug, &staged_debug, &name, inode)
                    .map_err(|source| StageError::Clone {
                        path: staged_child_path.clone(),
                        source,
                    })?;
            }
            ChildKind::Symlink => {
                let target = donor_debug.child_link_text(&name).map_err(|source| {
                    staging_io("read donor debug symlink", &donor_child_path, source)
                })?;
                staged_debug
                    .create_symlink(&name, &target)
                    .map_err(|source| {
                        staging_io("create staged debug symlink", &staged_child_path, source)
                    })?;
            }
            ChildKind::Other => {
                return Err(refused(&staged_child_path, Refusal::UnexpectedEntry));
            }
        }
        if enumerated_child_snapshot(donor_debug, &name, inode)? != snapshot {
            return Err(refused(&donor_child_path, Refusal::DonorChanged));
        }
    }

    staged_debug
        .set_directory_metadata(&donor_snapshot)
        .map_err(|source| staging_io("restore staged debug metadata", debug_clone_path, source))?;
    #[cfg(target_os = "macos")]
    staged_debug
        .copy_extended_acl_from(donor_debug)
        .map_err(|source| staging_io("restore staged debug ACL", debug_clone_path, source))?;
    Ok(staged_debug_identity)
}

/// Scoped snapshot of the donor `debug/` directory. The exact top-level
/// `.DS_Store` bytes are skipped before stat or traversal, and ambiguous
/// case-fold aliases are refused before lookup.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(super) fn scoped_debug_snapshot(
    root: &CheckedParent,
    excluded: &BTreeSet<PathBuf>,
) -> Result<TreeSnapshot, StageError> {
    let mut entries = BTreeMap::new();
    collect_scoped_debug_tree(root, Path::new(""), &mut entries, true, excluded)?;
    Ok(entries)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn collect_scoped_debug_tree(
    parent: &CheckedParent,
    relative: &Path,
    entries: &mut TreeSnapshot,
    top_level: bool,
    excluded: &BTreeSet<PathBuf>,
) -> Result<(), StageError> {
    let names = if top_level {
        scoped_debug_entries(parent)?
    } else {
        parent
            .list_entries()
            .map_err(|source| staging_io("read scoped debug tree", parent.path(), source))?
    };
    for (name, inode) in names {
        let snapshot = enumerated_child_snapshot(parent, &name, inode)?;
        let child = relative.join(&name);
        entries.insert(child.clone(), snapshot);
        let target_relative = Path::new("debug").join(&child);
        if snapshot.kind == ChildKind::Directory && !excluded.contains(&target_relative) {
            let child_parent = parent
                .open_child(&name, Some(child_dir_identity(snapshot)))
                .map_err(|source| {
                    staging_io(
                        "open scoped debug directory",
                        &parent.path().join(&name),
                        source,
                    )
                })?;
            collect_scoped_debug_tree(&child_parent, &child, entries, false, excluded)?;
        }
    }
    Ok(())
}

/// Remove one planned relative entry from the clone through checked parents.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn remove_relative_tree_entry(
    clone_root: &CheckedParent,
    entry: &PruneEntry,
) -> Result<(), StageError> {
    let mut components: Vec<&std::ffi::OsStr> = Vec::new();
    for component in entry.relative().components() {
        let std::path::Component::Normal(part) = component else {
            return Err(refused(entry.relative(), Refusal::UnexpectedEntry));
        };
        components.push(part);
    }
    let (name, parents) = components
        .split_last()
        .ok_or_else(|| refused(entry.relative(), Refusal::UnexpectedEntry))?;
    let mut parent = CheckedParent::open(clone_root.path(), clone_root.identity(), "prune root")
        .map_err(|source| staging_io("open prune root", clone_root.path(), source))?;
    for component in parents {
        parent = parent
            .open_child(component, None)
            .map_err(|source| staging_io("open prune parent", parent.path(), source))?;
    }
    let snapshot = parent
        .child_snapshot(name)
        .map_err(|source| staging_io("inspect prune entry", &parent.path().join(name), source))?;
    let expected = match entry.kind() {
        PruneKind::File => ChildKind::File,
        PruneKind::Directory => ChildKind::Directory,
    };
    if snapshot.kind != expected {
        return Err(refused(&parent.path().join(name), Refusal::UnexpectedEntry));
    }
    parent
        .remove_tree_entry(name)
        .map_err(|source| staging_io("remove pruned entry", &parent.path().join(name), source))
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn assign_whole_tree_timestamps(
    plan: &WholeTargetPlan,
    clone_root: &Path,
    timestamps: &dyn TimestampSeam,
) -> Result<Tick, StageError> {
    let mut staged = Vec::with_capacity(plan.timestamp_files().len());
    for relative in plan.timestamp_files() {
        let path = clone_root.join(relative);
        ensure_link_free(&path)?;
        let identity = identity_of(&path)
            .map_err(|error| identity_stage("inspect timestamp file", &path, error))?;
        staged.push(StagedArtifact {
            relative: relative.clone(),
            staged: path,
            identity,
        });
    }
    let tick = timestamps.assign(&staged).map_err(StageError::Timestamps)?;
    for artifact in &staged {
        let now = identity_of(&artifact.staged).map_err(|error| {
            identity_stage("revalidate timestamp file", &artifact.staged, error)
        })?;
        if !artifact.identity.same_object(&now) {
            return Err(refused(&artifact.staged, Refusal::StagedFileChanged));
        }
        if now.mtime_ns > tick.unix_nanos() {
            return Err(refused(
                &artifact.staged,
                Refusal::FutureMtime {
                    staged_mtime_ns: now.mtime_ns,
                    tick_ns: tick.unix_nanos(),
                },
            ));
        }
    }
    Ok(tick)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn ensure_whole_destination_outside_source(plan: &WholeTargetPlan) -> Result<(), StageError> {
    // Canonicalise only for identity comparison. This resolves the documented
    // macOS `/var` and `/tmp` platform aliases so their real ancestors are
    // inspected; every other symlink was already refused above.
    let ancestry = fs::canonicalize(&plan.destination_parent).map_err(|source| StageError::Io {
        operation: "resolve destination ancestry",
        path: plan.destination_parent.clone(),
        source,
    })?;
    for path in ancestry.ancestors() {
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_symlink() || is_reparse(&metadata) => {
                return Err(refused(path, Refusal::SymlinkOrReparse));
            }
            Ok(metadata) if metadata.is_dir() => {
                let identity = directory_identity_from(&metadata, path);
                if identity == plan.source.identity() {
                    return Err(refused(&plan.destination, Refusal::DestinationInsideSource));
                }
            }
            Ok(_) => return Err(refused(path, Refusal::NotDirectory)),
            Err(source) => {
                return Err(StageError::Io {
                    operation: "inspect destination ancestry",
                    path: path.to_path_buf(),
                    source,
                });
            }
        }
    }
    Ok(())
}

fn refused(path: &Path, reason: Refusal) -> StageError {
    StageError::Refused {
        path: path.to_path_buf(),
        reason,
    }
}

fn identity_stage(operation: &'static str, path: &Path, error: IdentityError) -> StageError {
    match error {
        IdentityError::Io(source) => StageError::Io {
            operation,
            path: path.to_path_buf(),
            source,
        },
        IdentityError::SymlinkOrReparse => refused(path, Refusal::SymlinkOrReparse),
        IdentityError::NotRegularFile => refused(path, Refusal::NotRegularFile),
        IdentityError::NotDirectory => refused(path, Refusal::NotDirectory),
    }
}

fn identity_plan(path: &Path, error: IdentityError) -> PlanError {
    match error {
        IdentityError::Io(source) => PlanError::Io {
            path: path.to_path_buf(),
            source,
        },
        IdentityError::SymlinkOrReparse | IdentityError::NotDirectory => PlanError::NotDirectory {
            path: path.to_path_buf(),
        },
        IdentityError::NotRegularFile => PlanError::NotDirectory {
            path: path.to_path_buf(),
        },
    }
}

/// Refuse a destination whose existing parent ancestry resolves to the held
/// source directory by identity, not merely by lexical spelling.
///
/// This catches case-insensitive aliases such as `source` versus `SOURCE`,
/// platform path aliases, and a parent replaced after planning. The check runs
/// both before cloning and immediately before publish.
fn ensure_destination_outside_source(plan: &SeedPlan) -> Result<(), StageError> {
    // Canonicalise only for identity comparison. This resolves the documented
    // macOS `/var` and `/tmp` platform aliases so their real ancestors are
    // inspected; every other symlink was already refused above. Operations
    // continue to use the original spelling.
    let ancestry = fs::canonicalize(&plan.destination_parent).map_err(|source| StageError::Io {
        operation: "resolve destination ancestry",
        path: plan.destination_parent.clone(),
        source,
    })?;
    for path in ancestry.ancestors() {
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_symlink() || is_reparse(&metadata) => {
                return Err(refused(path, Refusal::SymlinkOrReparse));
            }
            Ok(metadata) if metadata.is_dir() => {
                let identity = directory_identity_from(&metadata, path);
                if identity == plan.source.identity() {
                    return Err(refused(&plan.destination, Refusal::DestinationInsideSource));
                }
            }
            Ok(_) => return Err(refused(path, Refusal::NotDirectory)),
            Err(source) => {
                return Err(StageError::Io {
                    operation: "inspect destination ancestry",
                    path: path.to_path_buf(),
                    source,
                });
            }
        }
    }
    Ok(())
}

fn destination_inside_source_by_identity(
    source_identity: DirIdentity,
    destination: &Path,
) -> Result<bool, PlanError> {
    let Some(parent) = destination.parent() else {
        return Ok(false);
    };
    let ancestry = match fs::canonicalize(parent) {
        Ok(path) => path,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(source) => {
            return Err(PlanError::Io {
                path: parent.to_path_buf(),
                source,
            });
        }
    };
    for path in ancestry.ancestors() {
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_symlink() || is_reparse(&metadata) => {
                return Err(PlanError::SymlinkComponent {
                    path: destination.to_path_buf(),
                    component: path.to_path_buf(),
                });
            }
            Ok(metadata) if metadata.is_dir() => {
                let identity = directory_identity_from(&metadata, path);
                if identity == source_identity {
                    return Ok(true);
                }
            }
            Ok(_) => {
                return Err(PlanError::NotDirectory {
                    path: path.to_path_buf(),
                });
            }
            Err(source) => {
                return Err(PlanError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }
    }
    Ok(false)
}

fn ensure_target_absent(path: &Path) -> Result<(), StageError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(refused(path, Refusal::TargetPresent)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(StageError::Io {
            operation: "inspect destination",
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Reject a path whose existing prefixes, including the final component, are
/// symlinks or reparse points. Missing suffixes are allowed; the caller checks
/// the final object with an identity read.
fn ensure_link_free(path: &Path) -> Result<(), StageError> {
    let mut prefix = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => {
                prefix.push(component.as_os_str());
                continue;
            }
            Component::CurDir => continue,
            Component::ParentDir => {
                return Err(refused(path, Refusal::UnexpectedEntry));
            }
            Component::Normal(_) => prefix.push(component.as_os_str()),
        }
        match fs::symlink_metadata(&prefix) {
            Ok(metadata) if metadata.file_type().is_symlink() || is_reparse(&metadata) => {
                if is_platform_temp_alias(&prefix) {
                    continue;
                }
                return Err(refused(&prefix, Refusal::SymlinkOrReparse));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => break,
            Err(source) => {
                return Err(StageError::Io {
                    operation: "inspect path component",
                    path: prefix,
                    source,
                });
            }
        }
    }
    Ok(())
}

fn verify_staged_clone(
    donor: &FileIdentity,
    staged: &FileIdentity,
    staged_path: &Path,
) -> Result<(), StageError> {
    if staged.volume != donor.volume {
        return Err(refused(staged_path, Refusal::DifferentVolume));
    }
    if staged.hard_links != 1 {
        return Err(refused(staged_path, Refusal::HardLinked));
    }
    if staged.file_id == donor.file_id {
        return Err(refused(staged_path, Refusal::SameFileIdentity));
    }
    if staged.size != donor.size {
        return Err(refused(staged_path, Refusal::SizeMismatch));
    }
    if staged.mtime_ns != donor.mtime_ns {
        return Err(refused(staged_path, Refusal::MtimeMismatch));
    }
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn create_artifact_parents(
    relative: &Path,
    tree: &mut StagedTree,
) -> Result<CheckedParent, StageError> {
    let mut parent = tree
        .open_root(tree.parent.as_ref().expect("checked staging parent"))
        .map_err(|source| {
            staging_io("open staging root", &tree.root.as_ref().unwrap().0, source)
        })?;
    let mut relative_current = PathBuf::new();
    for component in relative.parent().unwrap_or(Path::new("")).components() {
        let Component::Normal(part) = component else {
            return Err(refused(relative, Refusal::UnexpectedEntry));
        };
        relative_current.push(part);
        let path = parent.path().join(part);
        parent = if let Some(&expected) = tree.dirs.get(&relative_current) {
            parent
                .open_child(part, Some(expected))
                .map_err(|source| staging_io("open recorded staging directory", &path, source))?
        } else {
            parent
                .mkdir(part)
                .map_err(|source| staging_io("create staging directory", &path, source))?;
            let child = record_new_directory(&parent, &path, &mut tree.unrecorded)?;
            tree.dirs.insert(relative_current.clone(), child.identity());
            child
        };
    }
    Ok(parent)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn staging_io(operation: &'static str, path: &Path, source: io::Error) -> StageError {
    StageError::Io {
        operation,
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn record_new_directory(
    parent: &CheckedParent,
    path: &Path,
    unrecorded: &mut Option<PathBuf>,
) -> Result<CheckedParent, StageError> {
    parent
        .open_child(path.file_name().unwrap(), None)
        .map_err(|source| {
            *unrecorded = Some(path.to_path_buf());
            staging_io("record staging directory", path, source)
        })
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn create_private_root(tree: &mut StagedTree) -> Result<(PathBuf, DirIdentity), StageError> {
    let parent = tree.parent.as_ref().expect("checked staging parent");
    static NEXT_NAME: AtomicU64 = AtomicU64::new(0);
    for _ in 0..64 {
        let sequence = NEXT_NAME.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let name = format!(
            "{STAGING_PREFIX}{}.{}.{}",
            std::process::id(),
            nanos,
            sequence
        );
        let name = std::ffi::OsStr::new(&name);
        let path = parent.path().join(name);
        match parent.mkdir(name) {
            Ok(()) => {
                let root = record_new_directory(parent, &path, &mut tree.unrecorded)?;
                let recorded = (path, root.identity());
                tree.root = Some(recorded.clone());
                return Ok(recorded);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(StageError::Io {
                    operation: "create private staging root",
                    path,
                    source,
                });
            }
        }
    }
    Err(refused(parent.path(), Refusal::StagingNameExhausted))
}

/// Conservative common privacy proof used by [`StagingBackend::prove_private_staging`].
///
/// This intentionally refuses rather than guessing on platforms where ACL
/// state cannot be inspected. On Unix it requires a real directory with no
/// group/other permission bits and the caller's effective uid as owner. On
/// macOS it additionally rejects **any** extended ACL entry, because APFS
/// ACLs are not masked by mode bits and may be inherited from the parent.
fn verify_private_staging_default(staged: &Path, expected: DirIdentity) -> io::Result<()> {
    let now = directory_identity_of(staged)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    if now != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "staging root changed before privacy proof",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let metadata = fs::symlink_metadata(staged)?;
        if metadata.file_type().is_symlink() || is_reparse(&metadata) || !metadata.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "staging root is not a real directory",
            ));
        }
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "staging root is accessible outside its owner",
            ));
        }
        // SAFETY: geteuid has no arguments and no failure mode.
        let effective_uid = unsafe { geteuid() };
        if metadata.uid() != effective_uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "staging root is not owned by the effective user",
            ));
        }
    }
    #[cfg(target_os = "macos")]
    {
        check_extended_acl(staged)?;
    }
    // On non-macOS Unix, POSIX ACL named entries are masked by the 0700
    // group/other bits checked above. macOS extended ACLs are not, so they are
    // inspected explicitly.
    #[cfg(unix)]
    {
        Ok(())
    }
    #[cfg(not(unix))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "staging privacy/ACL inspection is not integrated on this platform",
        ))
    }
}

#[cfg(unix)]
unsafe extern "C" {
    fn geteuid() -> u32;
}

/// Refuse any macOS extended ACL on the fresh staging directory.
///
/// `acl_get_link_np` returns null with `ENOENT` for a path that has no extended
/// ACL; null with any other error is treated as uninspectable and refused. Any
/// non-empty ACL is refused even if it appears owner-only, because the common
/// layer deliberately does not model APFS grant semantics.
#[cfg(target_os = "macos")]
fn check_extended_acl(path: &Path) -> io::Result<()> {
    use std::ffi::{CString, c_char, c_int, c_void};
    use std::os::unix::ffi::OsStrExt;

    unsafe extern "C" {
        fn acl_get_link_np(path: *const c_char, acl_type: c_int) -> *mut c_void;
        fn acl_free(object: *mut c_void) -> c_int;
    }
    const ACL_TYPE_EXTENDED: c_int = 0x0000_0100;

    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in staging path"))?;
    // SAFETY: c_path is a valid NUL-terminated path for the duration of the
    // call; the returned ACL is owned by the caller and freed below.
    let acl = unsafe { acl_get_link_np(c_path.as_ptr(), ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(2) {
            // ENOENT means the existing path has no extended ACL object.
            return Ok(());
        }
        return Err(io::Error::other(format!(
            "cannot inspect staging extended ACL: {error}"
        )));
    }
    // Any non-null extended ACL is refused. macOS returns ENOENT for a path
    // with no extended ACL, so a non-null object means there is ACL state we
    // do not model; treating it as private would be a permissive default.
    // SAFETY: acl came from acl_get_link_np and is not used afterwards.
    unsafe {
        acl_free(acl);
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "staging directory has an extended ACL",
    ))
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn verify_inventory(
    staging_root: &Path,
    expected_root: DirIdentity,
    tree: &StagedTree,
) -> Result<(), StageError> {
    let root_now = directory_identity_of(staging_root)
        .map_err(|error| identity_stage("verify inventory root", staging_root, error))?;
    if root_now != expected_root {
        return Err(refused(staging_root, Refusal::StagingRootReplaced));
    }
    let mut files = BTreeSet::new();
    walk_inventory(staging_root, staging_root, tree, &mut files)?;

    for relative in tree.files.keys() {
        if !files.contains(relative) {
            return Err(refused(&staging_root.join(relative), Refusal::MissingEntry));
        }
    }
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn walk_inventory(
    root: &Path,
    directory: &Path,
    tree: &StagedTree,
    files: &mut BTreeSet<PathBuf>,
) -> Result<(), StageError> {
    let entries = fs::read_dir(directory).map_err(|source| StageError::Io {
        operation: "read staging directory",
        path: directory.to_path_buf(),
        source,
    })?;
    let mut entries = entries
        .collect::<Result<Vec<_>, _>>()
        .map_err(|source| StageError::Io {
            operation: "read staging directory entry",
            path: directory.to_path_buf(),
            source,
        })?;
    entries.sort_by_key(std::fs::DirEntry::file_name);

    for entry in entries {
        let path = entry.path();
        let relative = path
            .strip_prefix(root)
            .map(Path::to_path_buf)
            .map_err(|_| refused(&path, Refusal::UnexpectedEntry))?;
        let metadata = fs::symlink_metadata(&path).map_err(|source| StageError::Io {
            operation: "inspect staging entry",
            path: path.clone(),
            source,
        })?;
        let kind = metadata.file_type();
        if kind.is_symlink() || is_reparse(&metadata) {
            return Err(refused(&path, Refusal::SymlinkOrReparse));
        }
        if kind.is_dir() {
            if tree.dirs.get(&relative) != Some(&directory_identity_from(&metadata, &path)) {
                return Err(refused(&path, Refusal::UnexpectedEntry));
            }
            walk_inventory(root, &path, tree, files)?;
        } else if kind.is_file() {
            let expected = tree
                .files
                .get(&relative)
                .ok_or_else(|| refused(&path, Refusal::UnexpectedEntry))?;
            let actual = file_identity_from(&metadata, &path);
            if actual.hard_links != 1 {
                return Err(refused(&path, Refusal::HardLinked));
            }
            if !actual.same_snapshot(expected) {
                return Err(refused(&path, Refusal::StagedFileChanged));
            }
            files.insert(relative);
        } else {
            return Err(refused(&path, Refusal::UnexpectedEntry));
        }
    }
    Ok(())
}

/// Exact private staging entries recorded as the transaction creates them.
///
/// Cleanup is limited to this inventory. It never enumerates an unknown tree,
/// recurses into a directory it did not record, or removes an entry whose
/// identity is missing or changed.
#[derive(Default)]
#[cfg(any(target_os = "macos", target_os = "linux"))]
struct StagedTree {
    parent: Option<CheckedParent>,
    root: Option<(PathBuf, DirIdentity)>,
    unrecorded: Option<PathBuf>,
    /// Directory identities keyed by path relative to the staging root.
    dirs: BTreeMap<PathBuf, DirIdentity>,
    /// File identities keyed by path relative to the staging root.
    files: BTreeMap<PathBuf, FileIdentity>,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl StagedTree {
    fn open_root(&self, parent: &CheckedParent) -> io::Result<CheckedParent> {
        let (root, identity) = self.root.as_ref().expect("recorded staging root");
        parent.open_child(root.file_name().unwrap(), Some(*identity))
    }

    fn open_entry_parent(
        &self,
        anchor: &CheckedParent,
        relative: &Path,
    ) -> io::Result<CheckedParent> {
        let mut parent = self.open_root(anchor)?;
        let mut current = PathBuf::new();
        for component in relative.parent().unwrap_or(Path::new("")).components() {
            current.push(component);
            let &expected = self
                .dirs
                .get(&current)
                .ok_or_else(|| io::Error::other("ancestor directory was not recorded"))?;
            parent = parent.open_child(component.as_os_str(), Some(expected))?;
        }
        Ok(parent)
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
struct StagingGuard {
    tree: StagedTree,
    armed: bool,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl Default for StagingGuard {
    fn default() -> Self {
        Self {
            tree: StagedTree::default(),
            armed: true,
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl StagingGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl Drop for StagingGuard {
    fn drop(&mut self) {
        if self.armed {
            // Panic-safety net. Normal transactional failures run the explicit
            // cleanup so the residue can be reported in the returned error.
            let _ = discard_staged(&self.tree);
        }
    }
}

/// Remove only recorded private staging entries whose identities still match.
///
/// The algorithm is deliberately not recursive over the filesystem:
///
/// * files are unlinked only under checked directory descriptors when their
///   exact identities, single link count, and mounts still match;
/// * directories are removed deepest-first only at exact recorded paths whose
///   identity and volume still match;
/// * the root is removed last only if it still has the recorded identity;
/// * symlinks, reparse points, hard links, different volumes, changed inodes,
///   and non-empty directories (including unknown or immutable entries) are
///   reported as residue and never followed, entered, or replaced.
///
/// There is no fallback to `remove_dir_all` and no attempt to guess ownership
/// from a name prefix.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn discard_staged(tree: &StagedTree) -> CleanupReport {
    let mut report = CleanupReport::default();
    if let Some(path) = &tree.unrecorded {
        report.note(
            path,
            "could not establish identity after mkdir; not removed",
        );
    }
    let Some((root, expected_root)) = tree.root.as_ref() else {
        return report;
    };
    let recorded_parent = tree.parent.as_ref().expect("recorded staging parent");
    let parent = match CheckedParent::open_path(recorded_parent.path(), recorded_parent.identity())
        .and_then(|parent| {
            parent.verify_same_mount(recorded_parent)?;
            tree.open_root(&parent)?;
            Ok(parent)
        }) {
        Ok(parent) => parent,
        Err(error) => {
            report.note(
                root,
                format!("cannot verify staging ancestry for cleanup: {error}"),
            );
            return report;
        }
    };

    for (relative, expected) in &tree.files {
        let path = root.join(relative);
        match tree
            .open_entry_parent(&parent, relative)
            .and_then(|parent| parent.unlink_file(relative.file_name().unwrap(), *expected))
        {
            Ok(()) => report.removed.push(path),
            Err(error) => report.note(&path, format!("unlink failed: {error}")),
        }
    }

    let mut directories: Vec<(&PathBuf, &DirIdentity)> = tree.dirs.iter().collect();
    directories.sort_by_key(|(relative, _)| std::cmp::Reverse(relative.components().count()));
    for (relative, expected) in directories {
        let path = root.join(relative);
        match tree
            .open_entry_parent(&parent, relative)
            .and_then(|parent| parent.rmdir(relative.file_name().unwrap(), *expected))
        {
            Ok(()) => report.removed.push(path),
            Err(error) => report.note(&path, format!("rmdir failed (residue): {error}")),
        }
    }

    match parent.rmdir(root.file_name().unwrap(), *expected_root) {
        Ok(()) => report.removed.push(root.clone()),
        Err(error) => report.note(root, format!("root rmdir failed (residue): {error}")),
    }
    report
}

fn absolute_lexical(path: &Path) -> Result<PathBuf, PlanError> {
    if path.as_os_str().is_empty() || !path.is_absolute() {
        return Err(PlanError::NotAbsolute {
            path: path.to_path_buf(),
        });
    }
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(PlanError::ParentComponent {
                    path: path.to_path_buf(),
                });
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    if !normalized.is_absolute() {
        return Err(PlanError::NotAbsolute {
            path: path.to_path_buf(),
        });
    }
    Ok(normalized)
}

fn reject_link_components(path: &Path) -> Result<(), PlanError> {
    let mut prefix = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => {
                prefix.push(component.as_os_str());
                continue;
            }
            Component::CurDir => continue,
            Component::ParentDir => {
                return Err(PlanError::ParentComponent {
                    path: path.to_path_buf(),
                });
            }
            Component::Normal(_) => prefix.push(component.as_os_str()),
        }
        match fs::symlink_metadata(&prefix) {
            Ok(metadata) if metadata.file_type().is_symlink() || is_reparse(&metadata) => {
                if is_platform_temp_alias(&prefix) {
                    continue;
                }
                return Err(PlanError::SymlinkComponent {
                    path: path.to_path_buf(),
                    component: prefix,
                });
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => break,
            Err(source) => {
                return Err(PlanError::Io {
                    path: prefix,
                    source,
                });
            }
        }
    }
    Ok(())
}

/// macOS exposes `/var` and `/tmp` as documented aliases to `/private/var` and
/// `/private/tmp`. The system temporary directory commonly uses `/var`, so
/// exactly those two aliases are accepted; every other link component is
/// refused.
pub(super) fn is_platform_temp_alias(path: &Path) -> bool {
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

fn validate_relative(path: &Path) -> Result<(), PlanError> {
    if path.as_os_str().is_empty() {
        return Err(PlanError::UnsafeArtifact {
            path: path.to_path_buf(),
        });
    }
    // `Path::components` hides `.` and repeated separators. Approved paths
    // must be unambiguous in their raw spelling as well.
    let Some(text) = path.to_str() else {
        return Err(PlanError::UnsafeArtifact {
            path: path.to_path_buf(),
        });
    };
    if text.contains('\\')
        || text.starts_with('/')
        || text.ends_with('/')
        || text.contains("//")
        || text
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(PlanError::UnsafeArtifact {
            path: path.to_path_buf(),
        });
    }
    let mut normal = false;
    for component in path.components() {
        let Component::Normal(part) = component else {
            return Err(PlanError::UnsafeArtifact {
                path: path.to_path_buf(),
            });
        };
        normal = true;
        if forbidden_component(part) {
            return Err(PlanError::UnsafeArtifact {
                path: path.to_path_buf(),
            });
        }
    }
    if !normal {
        return Err(PlanError::UnsafeArtifact {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

fn forbidden_component(part: &std::ffi::OsStr) -> bool {
    let Some(name) = part.to_str() else {
        return true;
    };
    if name.is_empty()
        || name.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
        || name.contains('\\')
        || name.contains(':')
    {
        return true;
    }
    if matches!(
        name,
        "CACHEDIR.TAG" | ".DS_Store" | ".cargo-lock" | ".cargo-build-lock" | ".cargo-artifact-lock"
    ) {
        return true;
    }
    if name.to_ascii_lowercase().ends_with(".lock") {
        return true;
    }
    name.contains(".ferun-clone-v1") || name.starts_with(STAGING_PREFIX)
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::fs::{FileTimes, OpenOptions};
    use std::rc::Rc;
    use std::time::Duration;

    #[cfg(target_os = "macos")]
    use super::super::native_unix::NativeUnixBackend;

    struct Fixture {
        root: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0);
            let root = std::env::temp_dir().join(format!(
                "ferun-staging-test-{}-{sequence}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&root).unwrap();
            Self { root }
        }

        fn source(&self) -> PathBuf {
            let path = self.root.join("source");
            fs::create_dir_all(&path).unwrap();
            path
        }

        fn out(&self) -> PathBuf {
            let path = self.root.join("out");
            fs::create_dir_all(&path).unwrap();
            path
        }

        fn write(&self, relative: &str, contents: &[u8]) -> PathBuf {
            let path = self.source().join(relative);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&path, contents).unwrap();
            path
        }

        fn destination(&self) -> PathBuf {
            self.out().join("target")
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    /// Test-only native clone probe.
    ///
    /// On macOS this calls `clonefile(2)` so the common transaction is
    /// exercised against a real reflink and its real metadata preservation. On
    /// filesystems or targets without a clone primitive it falls back to a
    /// fixture copy only to keep this unit suite portable. This is **not** a
    /// production backend and does not make any production CoW claim; the
    /// dedicated platform backend is a later module.
    struct FixtureBackend;

    #[cfg(target_os = "macos")]
    unsafe extern "C" {
        fn clonefile(
            source: *const std::ffi::c_char,
            destination: *const std::ffi::c_char,
            flags: u32,
        ) -> std::ffi::c_int;
    }

    impl StagingBackend for FixtureBackend {
        fn clone_no_copy(
            &self,
            donor: &Path,
            expected: &FileIdentity,
            staged: &Path,
            _parent: DirIdentity,
        ) -> io::Result<FileIdentity> {
            let current = identity_of(donor).map_err(identity_io)?;
            if !current.same_snapshot(expected) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "donor changed before the fixture clone",
                ));
            }
            #[cfg(target_os = "macos")]
            {
                use std::ffi::CString;
                use std::os::unix::ffi::OsStrExt;

                let source = CString::new(donor.as_os_str().as_bytes())
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in donor"))?;
                let destination = CString::new(staged.as_os_str().as_bytes())
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in staged"))?;
                // SAFETY: both pointers are valid NUL-terminated paths for the
                // duration of the call and no alias is used after it.
                let result = unsafe { clonefile(source.as_ptr(), destination.as_ptr(), 0) };
                if result == 0 {
                    return identity_of(staged).map_err(identity_io);
                }
                let error = io::Error::last_os_error();
                // A same-volume test fixture should always clone. Falling
                // back for ENOTSUP keeps the common-layer suite portable on
                // filesystems without a native clone; never mask EXDEV, which
                // would hide a same-volume contract violation.
                if error.raw_os_error() != Some(45) {
                    return Err(error);
                }
            }
            fs::copy(donor, staged)?;
            let donor_metadata = fs::metadata(donor)?;
            let modified = donor_metadata.modified()?;
            let file = OpenOptions::new().write(true).open(staged)?;
            file.set_times(FileTimes::new().set_modified(modified))?;
            identity_of(staged).map_err(identity_io)
        }

        fn publish_no_replace(
            &self,
            staged: &Path,
            _staged_identity: DirIdentity,
            target: &Path,
        ) -> io::Result<()> {
            match fs::symlink_metadata(target) {
                Ok(_) => Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "fixture no-replace primitive refused an existing target",
                )),
                Err(error) if error.kind() == io::ErrorKind::NotFound => fs::rename(staged, target),
                Err(error) => Err(error),
            }
        }
    }

    struct FnBackend<C, P> {
        clone: C,
        publish: P,
    }

    impl<C, P> StagingBackend for FnBackend<C, P>
    where
        C: Fn(&Path, &FileIdentity, &Path) -> io::Result<FileIdentity>,
        P: Fn(&Path, DirIdentity, &Path) -> io::Result<()>,
    {
        fn clone_no_copy(
            &self,
            donor: &Path,
            expected: &FileIdentity,
            staged: &Path,
            _parent: DirIdentity,
        ) -> io::Result<FileIdentity> {
            (self.clone)(donor, expected, staged)
        }

        fn publish_no_replace(
            &self,
            staged: &Path,
            identity: DirIdentity,
            target: &Path,
        ) -> io::Result<()> {
            (self.publish)(staged, identity, target)
        }
    }

    struct FnSeam<F>(F);

    impl<F> TimestampSeam for FnSeam<F>
    where
        F: Fn(&[StagedArtifact]) -> io::Result<Tick>,
    {
        fn assign(&self, staged: &[StagedArtifact]) -> io::Result<Tick> {
            (self.0)(staged)
        }
    }

    fn identity_io(error: IdentityError) -> io::Error {
        match error {
            IdentityError::Io(error) => error,
            other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
        }
    }

    fn build_plan(fixture: &Fixture, relatives: &[&str]) -> (SeedPlan, PathBuf, PathBuf) {
        let source = fixture.source();
        let mut artifacts = Vec::new();
        for relative in relatives {
            let path = fixture.write(relative, format!("bytes:{relative}").as_bytes());
            artifacts.push(ApprovedArtifact::new(relative, identity_of(&path).unwrap()));
        }
        let destination = fixture.destination();
        let plan = SeedPlan::new(
            SourceScope::attest(&source).unwrap(),
            destination.clone(),
            artifacts,
        )
        .unwrap();
        (plan, source, destination)
    }

    fn donor_identities(plan: &SeedPlan) -> Vec<FileIdentity> {
        plan.artifacts()
            .iter()
            .map(|artifact| identity_of(&plan.source().root().join(artifact.relative())).unwrap())
            .collect()
    }

    fn assert_no_staging_residue(parent: &Path) {
        for entry in fs::read_dir(parent).unwrap() {
            let name = entry.unwrap().file_name();
            assert!(
                !name.to_string_lossy().starts_with(STAGING_PREFIX),
                "staging residue left behind: {name:?}"
            );
        }
    }

    fn set_mtime(path: &Path, time: SystemTime) {
        let file = OpenOptions::new().write(true).open(path).unwrap();
        file.set_modified(time).unwrap();
    }

    fn refusal(error: &StageError) -> &Refusal {
        match error {
            StageError::Refused { reason, .. } => reason,
            StageError::Cleanup { stage, .. } => match stage.as_ref() {
                StageError::Refused { reason, .. } => reason,
                other => panic!("expected refusal, got cleanup wrapping {other:?}"),
            },
            other => panic!("expected refusal, got {other:?}"),
        }
    }

    fn staging_residue_present(parent: &Path) -> bool {
        fs::read_dir(parent).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(STAGING_PREFIX)
        })
    }

    // ------------------------------------------------------------------
    // plan and path safety
    // ------------------------------------------------------------------

    struct UninspectablePrivacyBackend;

    impl StagingBackend for UninspectablePrivacyBackend {
        fn clone_no_copy(
            &self,
            _donor: &Path,
            _expected: &FileIdentity,
            _staged: &Path,
            _parent: DirIdentity,
        ) -> io::Result<FileIdentity> {
            panic!("clone must not run before privacy proof")
        }

        fn publish_no_replace(
            &self,
            _staged: &Path,
            _staged_identity: DirIdentity,
            _target: &Path,
        ) -> io::Result<()> {
            panic!("publish must not run before privacy proof")
        }

        fn prove_private_staging(&self, _staged: &Path, _identity: DirIdentity) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "injected uninspectable ACL state",
            ))
        }
    }

    #[test]
    fn uninspectable_staging_privacy_is_refused_before_clone() {
        let fixture = Fixture::new();
        let (plan, _source, destination) = build_plan(&fixture, &["artifact"]);
        let donors = donor_identities(&plan);
        let error =
            stage_seed(&plan, &UninspectablePrivacyBackend, &RefuseFutureMtimes).unwrap_err();
        assert!(matches!(error, StageError::Privacy { .. }), "{error:?}");
        assert_eq!(donor_identities(&plan), donors);
        assert!(!destination.exists());
        assert_no_staging_residue(destination.parent().unwrap());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn inherited_apfs_acl_is_refused_before_any_clone() {
        let fixture = Fixture::new();
        let source = fixture.source();
        let expected = identity_of(&fixture.write("artifact", b"bytes")).unwrap();
        let destination_parent = fixture.out();
        let status = std::process::Command::new("/bin/chmod")
            .arg("+a")
            .arg("everyone allow read,file_inherit,directory_inherit")
            .arg(&destination_parent)
            .status()
            .unwrap();
        assert!(
            status.success(),
            "could not install fixture ACL: {status:?}"
        );
        let destination = destination_parent.join("target");
        let plan = SeedPlan::new(
            SourceScope::attest(&source).unwrap(),
            destination.clone(),
            vec![ApprovedArtifact::new("artifact", expected)],
        )
        .unwrap();
        let cloned = Rc::new(Cell::new(false));

        let backend = FnBackend {
            clone: {
                let cloned = Rc::clone(&cloned);
                move |donor: &Path, expected: &FileIdentity, staged: &Path| {
                    cloned.set(true);
                    fixture_clone(donor, expected, staged)
                }
            },
            publish: |_staged: &Path, _identity: DirIdentity, _target: &Path| {
                panic!("publish must not run after a privacy refusal")
            },
        };

        let error = stage_seed(&plan, &backend, &RefuseFutureMtimes).unwrap_err();
        match &error {
            StageError::Privacy { source, .. } => {
                assert!(
                    source.to_string().contains("ACL"),
                    "expected ACL refusal, got {source}"
                );
            }
            other => panic!("expected privacy refusal, got {other:?}"),
        }
        assert!(!cloned.get(), "privacy must be proven before cloning");
        assert!(!destination.exists());
        assert_no_staging_residue(destination.parent().unwrap());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn platform_alias_destination_inside_source_is_refused() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let name = format!(
            "ferun-staging-alias-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let real_root = PathBuf::from("/private/tmp").join(name);
        let _ = fs::remove_dir_all(&real_root);
        fs::create_dir_all(real_root.join("source")).unwrap();
        let artifact = real_root.join("source/artifact");
        fs::write(&artifact, b"bytes").unwrap();
        let expected = identity_of(&artifact).unwrap();
        let aliased_source = PathBuf::from("/tmp").join(real_root.file_name().unwrap());
        let destination = aliased_source.join("source/target");
        let result = SeedPlan::new(
            SourceScope::attest(real_root.join("source")).unwrap(),
            destination,
            vec![ApprovedArtifact::new("artifact", expected)],
        );
        let _ = fs::remove_dir_all(&real_root);
        let error = result.unwrap_err();
        assert!(
            matches!(error, PlanError::DestinationInsideSource { .. }),
            "{error:?}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn case_insensitive_destination_alias_inside_source_is_refused() {
        let fixture = Fixture::new();
        let source = fixture.source();
        let expected = identity_of(&fixture.write("artifact", b"bytes")).unwrap();
        let alias = fixture.root.join("SOURCE");
        if !alias.is_dir() {
            // Case-sensitive filesystem: there is no case alias to exercise.
            return;
        }
        let destination = alias.join("target");
        let error = SeedPlan::new(
            SourceScope::attest(&source).unwrap(),
            destination,
            vec![ApprovedArtifact::new("artifact", expected)],
        )
        .unwrap_err();
        assert!(
            matches!(error, PlanError::DestinationInsideSource { .. }),
            "{error:?}"
        );
    }

    #[test]
    fn publishes_the_exact_approved_tree_and_leaves_the_donor_alone() {
        let fixture = Fixture::new();
        let (plan, source, destination) = build_plan(
            &fixture,
            &["deps/libx.rlib", "deps/libx.rmeta", "fingerprint/libx/hash"],
        );
        let donors = donor_identities(&plan);

        let published = stage_seed(&plan, &FixtureBackend, &RefuseFutureMtimes).unwrap();

        assert_eq!(published.target, destination);
        for artifact in plan.artifacts() {
            let donor = source.join(artifact.relative());
            let target = destination.join(artifact.relative());
            assert_eq!(fs::read(&donor).unwrap(), fs::read(&target).unwrap());
            assert_eq!(
                identity_of(&donor).unwrap(),
                donors[artifact_index(&plan, artifact)]
            );
            let target_identity = identity_of(&target).unwrap();
            assert_ne!(
                target_identity.file_id,
                donors[artifact_index(&plan, artifact)].file_id
            );
            assert_eq!(
                target_identity.mtime_ns,
                donors[artifact_index(&plan, artifact)].mtime_ns
            );
        }
        assert_no_staging_residue(destination.parent().unwrap());
    }

    fn artifact_index(plan: &SeedPlan, artifact: &ApprovedArtifact) -> usize {
        plan.artifacts()
            .iter()
            .position(|candidate| candidate.relative() == artifact.relative())
            .unwrap()
    }

    #[test]
    fn refuses_unsafe_relative_artifact_spellings() {
        let fixture = Fixture::new();
        let source = fixture.source();
        let expected_path = fixture.write("ok", b"ok");
        let expected = identity_of(&expected_path).unwrap();
        let destination = fixture.destination();
        let scope = SourceScope::attest(&source).unwrap();

        for bad in [
            "../escape",
            "/absolute/path",
            "a/./b",
            "a/../b",
            "deps/.cargo-lock",
            "deps/thing.lock",
            "CACHEDIR.TAG",
            ".DS_Store",
            ".ferun-seed-v1.old",
            "a\\b",
            "a:b",
        ] {
            let error = SeedPlan::new(
                scope.clone(),
                destination.clone(),
                vec![ApprovedArtifact::new(bad, expected)],
            )
            .unwrap_err();
            assert!(
                matches!(error, PlanError::UnsafeArtifact { .. }),
                "{bad:?} produced {error:?}"
            );
        }
    }

    #[test]
    fn refuses_empty_duplicate_overlapping_cross_volume_and_missing_parent() {
        let fixture = Fixture::new();
        let source = fixture.source();
        let expected_path = fixture.write("ok", b"ok");
        let expected = identity_of(&expected_path).unwrap();
        let destination = fixture.destination();
        let scope = SourceScope::attest(&source).unwrap();

        assert!(matches!(
            SeedPlan::new(scope.clone(), destination.clone(), Vec::new()),
            Err(PlanError::EmptyArtifacts)
        ));
        assert!(matches!(
            SeedPlan::new(
                scope.clone(),
                destination.clone(),
                vec![
                    ApprovedArtifact::new("same", expected),
                    ApprovedArtifact::new("same", expected)
                ]
            ),
            Err(PlanError::DuplicateArtifact { .. })
        ));
        assert!(matches!(
            SeedPlan::new(
                scope.clone(),
                destination.clone(),
                vec![
                    ApprovedArtifact::new("Case", expected),
                    ApprovedArtifact::new("case", expected)
                ]
            ),
            Err(PlanError::DuplicateArtifact { .. })
        ));
        assert!(matches!(
            SeedPlan::new(
                scope.clone(),
                destination.clone(),
                vec![
                    ApprovedArtifact::new("a", expected),
                    ApprovedArtifact::new("a/b", expected)
                ]
            ),
            Err(PlanError::OverlappingArtifact { .. })
        ));

        let mut wrong_volume = expected;
        wrong_volume.volume = wrong_volume.volume.wrapping_add(1);
        assert!(matches!(
            SeedPlan::new(
                scope.clone(),
                destination.clone(),
                vec![ApprovedArtifact::new("ok", wrong_volume)]
            ),
            Err(PlanError::CrossVolume { .. })
        ));

        let deep = fixture.out().join("missing").join("target");
        assert!(matches!(
            SeedPlan::new(scope, deep, vec![ApprovedArtifact::new("ok", expected)]),
            Err(PlanError::MissingDestinationParent { .. })
        ));
    }

    #[test]
    fn refuses_relative_source_roots_and_non_directories() {
        assert!(matches!(
            SourceScope::attest("relative"),
            Err(PlanError::NotAbsolute { .. })
        ));

        let fixture = Fixture::new();
        let file = fixture.write("not-a-directory", b"x");
        assert!(matches!(
            SourceScope::attest(&file),
            Err(PlanError::NotDirectory { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_source_roots_and_destination_components() {
        use std::os::unix::fs::symlink;

        let fixture = Fixture::new();
        let real = fixture.root.join("real-source");
        fs::create_dir_all(&real).unwrap();
        fs::write(real.join("artifact"), b"bytes").unwrap();
        let link = fixture.root.join("source-link");
        symlink(&real, &link).unwrap();
        assert!(matches!(
            SourceScope::attest(&link),
            Err(PlanError::NotDirectory { .. } | PlanError::SymlinkComponent { .. })
        ));

        let source = fixture.source();
        let expected = identity_of(&fixture.write("ok", b"ok")).unwrap();
        let real_out = fixture.root.join("real-out");
        fs::create_dir_all(&real_out).unwrap();
        let linked_parent = fixture.root.join("out-link");
        symlink(&real_out, &linked_parent).unwrap();
        let destination = linked_parent.join("target");
        let error = SeedPlan::new(
            SourceScope::attest(&source).unwrap(),
            destination,
            vec![ApprovedArtifact::new("ok", expected)],
        )
        .unwrap_err();
        assert!(
            matches!(error, PlanError::SymlinkComponent { .. }),
            "{error:?}"
        );
    }

    #[test]
    fn refuses_existing_destination_and_destination_inside_source() {
        let fixture = Fixture::new();
        let source = fixture.source();
        let expected = identity_of(&fixture.write("ok", b"ok")).unwrap();
        let destination = fixture.destination();
        fs::write(&destination, b"sentinel").unwrap();
        assert!(matches!(
            SeedPlan::new(
                SourceScope::attest(&source).unwrap(),
                destination.clone(),
                vec![ApprovedArtifact::new("ok", expected)]
            ),
            Err(PlanError::DestinationExists { .. })
        ));
        assert_eq!(fs::read(&destination).unwrap(), b"sentinel");

        let inside = source.join("child");
        assert!(matches!(
            SeedPlan::new(
                SourceScope::attest(&source).unwrap(),
                inside,
                vec![ApprovedArtifact::new("ok", expected)]
            ),
            Err(PlanError::DestinationInsideSource { .. })
        ));
    }

    // ------------------------------------------------------------------
    // transaction behaviour
    // ------------------------------------------------------------------

    #[test]
    fn clone_failure_preserves_donor_and_leaves_the_destination_absent() {
        let fixture = Fixture::new();
        let (plan, _source, destination) = build_plan(&fixture, &["a", "b", "c"]);
        let donors = donor_identities(&plan);
        let calls = Rc::new(Cell::new(0_usize));

        let backend = FnBackend {
            clone: {
                let calls = Rc::clone(&calls);
                move |donor: &Path, expected: &FileIdentity, staged: &Path| {
                    let call = calls.get();
                    calls.set(call + 1);
                    if call == 1 {
                        Err(io::Error::other("injected clone interruption"))
                    } else {
                        fixture_clone(donor, expected, staged)
                    }
                }
            },
            publish: |_staged: &Path, _identity: DirIdentity, _target: &Path| {
                panic!("publish must not run after a clone failure")
            },
        };

        let error = stage_seed(&plan, &backend, &RefuseFutureMtimes).unwrap_err();
        assert!(matches!(error, StageError::Clone { .. }), "{error:?}");
        assert_eq!(donor_identities(&plan), donors);
        assert!(!destination.exists());
        assert_no_staging_residue(destination.parent().unwrap());
    }

    #[test]
    fn mkdir_does_not_write_into_a_replaced_staging_root() {
        let fixture = Fixture::new();
        let (plan, _, destination) = build_plan(&fixture, &["a", "nested/b"]);
        let displaced = fixture.root.join("displaced");
        let replaced = std::cell::RefCell::new(PathBuf::new());
        let backend = FnBackend {
            clone: |donor: &Path, expected: &FileIdentity, staged: &Path| {
                if staged.ends_with("b") {
                    return Err(io::Error::other("second clone must not be reached"));
                }
                let identity = fixture_clone(donor, expected, staged)?;
                let root = staged.parent().unwrap();
                fs::rename(root, &displaced)?;
                fs::create_dir(root)?;
                fs::rename(displaced.join("a"), staged)?;
                *replaced.borrow_mut() = root.to_path_buf();
                Ok(identity)
            },
            publish: |_staged: &Path, _identity: DirIdentity, _target: &Path| unreachable!(),
        };
        let error = stage_seed(&plan, &backend, &RefuseFutureMtimes).unwrap_err();
        assert!(matches!(error, StageError::Cleanup { .. }), "{error}");
        assert!(!replaced.borrow().join("nested").exists());
        assert!(!destination.exists());
    }

    #[cfg(unix)]
    #[test]
    fn rollback_does_not_follow_a_swapped_destination_ancestor() {
        use std::os::unix::fs::symlink;

        let fixture = Fixture::new();
        let (plan, _, _) = build_plan(&fixture, &["deps/a"]);
        let ancestor = fixture.root.join("ancestor");
        let moved = fixture.root.join("moved");
        fs::create_dir_all(ancestor.join("out")).unwrap();
        let plan = SeedPlan::new(
            plan.source().clone(),
            ancestor.join("out/target"),
            plan.artifacts().to_vec(),
        )
        .unwrap();
        let recorded = std::cell::RefCell::new(PathBuf::new());
        let seam = FnSeam(|staged: &[StagedArtifact]| {
            *recorded.borrow_mut() = moved.join(staged[0].staged.strip_prefix(&ancestor).unwrap());
            fs::rename(&ancestor, &moved)?;
            symlink(&moved, &ancestor)?;
            Err(io::Error::other("timestamp assignment interrupted"))
        });
        let error = stage_seed(&plan, &FixtureBackend, &seam).unwrap_err();
        assert!(matches!(error, StageError::Cleanup { .. }), "{error}");
        assert_eq!(
            fs::read(recorded.borrow().as_path()).unwrap(),
            b"bytes:deps/a"
        );
        assert!(!plan.destination().exists());
    }

    #[test]
    fn an_unsupported_native_clone_is_not_replaced_by_a_copy() {
        let fixture = Fixture::new();
        let (plan, _source, destination) = build_plan(&fixture, &["artifact"]);
        let donors = donor_identities(&plan);

        let backend = FnBackend {
            clone: |_donor: &Path, _expected: &FileIdentity, _staged: &Path| {
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "injected unavailable native clone",
                ))
            },
            publish: |_staged: &Path, _identity: DirIdentity, _target: &Path| {
                panic!("publish must not run when the native clone is unavailable")
            },
        };

        let error = stage_seed(&plan, &backend, &RefuseFutureMtimes).unwrap_err();
        assert!(matches!(error, StageError::Clone { .. }), "{error:?}");
        assert_eq!(donor_identities(&plan), donors);
        assert!(!destination.exists());
        assert_no_staging_residue(destination.parent().unwrap());
    }

    #[test]
    fn hard_link_fallback_is_refused_and_reported_as_residue() {
        let fixture = Fixture::new();
        let (plan, _source, destination) = build_plan(&fixture, &["artifact"]);
        let donors = donor_identities(&plan);

        let backend = FnBackend {
            clone: |donor: &Path, _expected: &FileIdentity, staged: &Path| {
                fs::hard_link(donor, staged)?;
                identity_of(staged).map_err(identity_io)
            },
            publish: |_staged: &Path, _identity: DirIdentity, _target: &Path| Ok(()),
        };

        let error = stage_seed(&plan, &backend, &RefuseFutureMtimes).unwrap_err();
        assert_eq!(refusal(&error), &Refusal::HardLinked);
        assert!(matches!(error, StageError::Cleanup { .. }), "{error:?}");
        let donor = identity_of(&donors_path(&plan, "artifact")).unwrap();
        assert_eq!(donor.volume, donors[0].volume);
        assert_eq!(donor.file_id, donors[0].file_id);
        assert_eq!(donor.size, donors[0].size);
        assert_eq!(donor.mtime_ns, donors[0].mtime_ns);
        // The ambiguous hard link is left as reported residue, so the donor
        // link count is temporarily 2 until the fixture is discarded.
        assert_eq!(donor.hard_links, 2);
        assert_eq!(
            fs::read(donors_path(&plan, "artifact")).unwrap(),
            b"bytes:artifact"
        );
        assert!(!destination.exists());
        assert!(staging_residue_present(destination.parent().unwrap()));
    }

    fn donors_path(plan: &SeedPlan, relative: &str) -> PathBuf {
        plan.source().root().join(relative)
    }

    #[test]
    fn an_extra_staging_entry_is_refused() {
        let fixture = Fixture::new();
        let (plan, _source, destination) = build_plan(&fixture, &["artifact"]);
        let donors = donor_identities(&plan);

        let backend = FnBackend {
            clone: |donor: &Path, expected: &FileIdentity, staged: &Path| {
                let identity = fixture_clone(donor, expected, staged)?;
                let root = staged.parent().unwrap();
                fs::write(root.join("unknown"), b"not approved")?;
                Ok(identity)
            },
            publish: |_staged: &Path, _identity: DirIdentity, _target: &Path| Ok(()),
        };

        let error = stage_seed(&plan, &backend, &RefuseFutureMtimes).unwrap_err();
        assert_eq!(refusal(&error), &Refusal::UnexpectedEntry);
        assert!(matches!(error, StageError::Cleanup { .. }), "{error:?}");
        assert_eq!(donor_identities(&plan), donors);
        assert!(!destination.exists());
        assert!(staging_residue_present(destination.parent().unwrap()));
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_artifact_parents_are_never_followed() {
        use std::os::unix::fs::symlink;

        let fixture = Fixture::new();
        let real_dir = fixture.root.join("real-artifacts");
        fs::create_dir_all(&real_dir).unwrap();
        let real = real_dir.join("artifact");
        fs::write(&real, b"real bytes").unwrap();
        let source = fixture.source();
        symlink(&real_dir, source.join("deps")).unwrap();
        let expected = identity_of(&real).unwrap();
        let destination = fixture.destination();
        let plan = SeedPlan::new(
            SourceScope::attest(&source).unwrap(),
            destination.clone(),
            vec![ApprovedArtifact::new("deps/artifact", expected)],
        )
        .unwrap();

        let error = stage_seed(&plan, &FixtureBackend, &RefuseFutureMtimes).unwrap_err();
        assert_eq!(refusal(&error), &Refusal::SymlinkOrReparse);
        assert_eq!(fs::read(&real).unwrap(), b"real bytes");
        assert!(!destination.exists());
        assert_no_staging_residue(destination.parent().unwrap());
    }

    #[test]
    fn symlink_donors_are_refused() {
        let fixture = Fixture::new();
        let real = fixture.write("real", b"real bytes");
        let expected = identity_of(&real).unwrap();
        let source = fixture.source();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, source.join("link")).unwrap();
        #[cfg(not(unix))]
        return;

        let destination = fixture.destination();
        let plan = SeedPlan::new(
            SourceScope::attest(&source).unwrap(),
            destination.clone(),
            vec![ApprovedArtifact::new("link", expected)],
        )
        .unwrap();
        let error = stage_seed(&plan, &FixtureBackend, &RefuseFutureMtimes).unwrap_err();
        assert_eq!(refusal(&error), &Refusal::SymlinkOrReparse);
        assert_eq!(fs::read(&real).unwrap(), b"real bytes");
        assert!(!destination.exists());
        assert_no_staging_residue(destination.parent().unwrap());
    }

    #[test]
    fn a_replaced_source_scope_is_refused() {
        let fixture = Fixture::new();
        let (plan, source, destination) = build_plan(&fixture, &["artifact"]);
        let moved = fixture.root.join("moved-source");
        fs::rename(&source, &moved).unwrap();
        fs::create_dir(&source).unwrap();

        let error = stage_seed(&plan, &FixtureBackend, &RefuseFutureMtimes).unwrap_err();
        assert_eq!(refusal(&error), &Refusal::SourceRootChanged);
        assert_eq!(fs::read(moved.join("artifact")).unwrap(), b"bytes:artifact");
        assert!(!destination.exists());
        assert_no_staging_residue(destination.parent().unwrap());
    }

    #[test]
    fn a_destination_that_appears_before_staging_is_preserved() {
        let fixture = Fixture::new();
        let (plan, _source, destination) = build_plan(&fixture, &["artifact"]);
        let donors = donor_identities(&plan);
        fs::create_dir(&destination).unwrap();
        fs::write(destination.join("sentinel"), b"keep me").unwrap();

        let error = stage_seed(&plan, &FixtureBackend, &RefuseFutureMtimes).unwrap_err();
        assert_eq!(refusal(&error), &Refusal::TargetPresent);
        assert_eq!(donor_identities(&plan), donors);
        assert_eq!(fs::read(destination.join("sentinel")).unwrap(), b"keep me");
        assert_no_staging_residue(destination.parent().unwrap());
    }

    #[test]
    fn a_late_destination_is_preserved() {
        let fixture = Fixture::new();
        let (plan, _source, destination) = build_plan(&fixture, &["artifact"]);
        let donors = donor_identities(&plan);
        let late = destination.clone();

        let seam = FnSeam(move |_staged: &[StagedArtifact]| {
            fs::create_dir(&late)?;
            fs::write(late.join("late-sentinel"), b"keep me")?;
            Ok(Tick::now())
        });

        let error = stage_seed(&plan, &FixtureBackend, &seam).unwrap_err();
        assert_eq!(refusal(&error), &Refusal::TargetPresent);
        assert_eq!(donor_identities(&plan), donors);
        assert_eq!(
            fs::read(destination.join("late-sentinel")).unwrap(),
            b"keep me"
        );
        assert_no_staging_residue(destination.parent().unwrap());
    }

    #[test]
    fn a_failed_publish_is_reported_as_not_committed() {
        let fixture = Fixture::new();
        let (plan, _source, destination) = build_plan(&fixture, &["artifact"]);
        let donors = donor_identities(&plan);

        let backend = FnBackend {
            clone: fixture_clone,
            publish: |_staged: &Path, _identity: DirIdentity, _target: &Path| {
                Err(io::Error::other("injected publish failure"))
            },
        };

        let error = stage_seed(&plan, &backend, &RefuseFutureMtimes).unwrap_err();
        assert!(
            matches!(error, StageError::PublishNotCommitted { .. }),
            "{error:?}"
        );
        assert_eq!(donor_identities(&plan), donors);
        assert!(!destination.exists());
        assert_no_staging_residue(destination.parent().unwrap());
    }

    #[test]
    fn a_publish_race_is_not_replaced_by_the_common_layer() {
        let fixture = Fixture::new();
        let (plan, _source, destination) = build_plan(&fixture, &["artifact"]);
        let donors = donor_identities(&plan);
        let late = destination.clone();

        let backend = FnBackend {
            clone: fixture_clone,
            publish: move |_staged: &Path, _identity: DirIdentity, _target: &Path| {
                fs::create_dir(&late)?;
                fs::write(late.join("late-sentinel"), b"keep me")?;
                Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "injected publish race",
                ))
            },
        };

        let error = stage_seed(&plan, &backend, &RefuseFutureMtimes).unwrap_err();
        assert_eq!(refusal(&error), &Refusal::TargetPresent);
        assert_eq!(donor_identities(&plan), donors);
        assert_eq!(
            fs::read(destination.join("late-sentinel")).unwrap(),
            b"keep me"
        );
        assert_no_staging_residue(destination.parent().unwrap());
    }

    fn fixture_clone(
        donor: &Path,
        expected: &FileIdentity,
        staged: &Path,
    ) -> io::Result<FileIdentity> {
        FixtureBackend.clone_no_copy(
            donor,
            expected,
            staged,
            directory_identity_of(staged.parent().unwrap()).map_err(identity_io)?,
        )
    }

    #[test]
    fn a_fake_publication_is_committed_but_unverified_and_leaves_the_target() {
        let fixture = Fixture::new();
        let (plan, _source, destination) = build_plan(&fixture, &["artifact"]);
        let donors = donor_identities(&plan);

        let backend = FnBackend {
            clone: fixture_clone,
            publish: |_staged: &Path, _identity: DirIdentity, target: &Path| {
                // A copy/create stand-in for publication, not a no-replace
                // move of the staged directory.
                fs::create_dir(target)?;
                fs::write(target.join("artifact"), b"copied bytes")?;
                Ok(())
            },
        };

        let error = stage_seed(&plan, &backend, &RefuseFutureMtimes).unwrap_err();
        assert!(
            matches!(error, StageError::CommittedUnverified { .. }),
            "{error:?}"
        );
        assert_eq!(donor_identities(&plan), donors);
        assert_eq!(
            fs::read(destination.join("artifact")).unwrap(),
            b"copied bytes"
        );
        // A successful backend call may have committed: the common layer does
        // not run cleanup, so it cannot chase or delete the target.
        assert!(staging_residue_present(destination.parent().unwrap()));
    }

    #[test]
    fn revalidates_donors_after_the_timestamp_seam() {
        let fixture = Fixture::new();
        let (plan, source, _destination) = build_plan(&fixture, &["artifact"]);
        let donor = source.join("artifact");

        let seam = FnSeam(move |_staged: &[StagedArtifact]| {
            fs::write(&donor, b"changed by seam")?;
            Ok(Tick::now())
        });

        let error = stage_seed(&plan, &FixtureBackend, &seam).unwrap_err();
        assert_eq!(refusal(&error), &Refusal::DonorChanged);
        assert!(!plan.destination().exists());
        assert_no_staging_residue(plan.destination().parent().unwrap());
    }

    #[test]
    fn rejects_a_staged_inode_replaced_by_the_seam() {
        let fixture = Fixture::new();
        let (plan, _source, _destination) = build_plan(&fixture, &["artifact"]);
        let replacement = fixture.root.join("replacement");
        fs::write(&replacement, b"replacement bytes").unwrap();

        let seam = FnSeam(move |staged: &[StagedArtifact]| {
            fs::rename(&replacement, &staged[0].staged)?;
            Ok(Tick::now())
        });

        let error = stage_seed(&plan, &FixtureBackend, &seam).unwrap_err();
        assert_eq!(refusal(&error), &Refusal::StagedFileChanged);
        assert!(matches!(error, StageError::Cleanup { .. }), "{error:?}");
        assert!(!plan.destination().exists());
        assert!(staging_residue_present(
            plan.destination().parent().unwrap()
        ));
    }

    #[test]
    fn refuses_future_mtimes_until_the_latest_tick_covers_them() {
        let fixture = Fixture::new();
        let source = fixture.source();
        let path = fixture.write("artifact", b"future bytes");
        let future = SystemTime::now() + Duration::from_secs(60 * 60);
        set_mtime(&path, future);
        let expected = identity_of(&path).unwrap();
        let destination = fixture.destination();
        let plan = SeedPlan::new(
            SourceScope::attest(&source).unwrap(),
            destination.clone(),
            vec![ApprovedArtifact::new("artifact", expected)],
        )
        .unwrap();
        let donor_before = identity_of(&path).unwrap();

        let error = stage_seed(&plan, &FixtureBackend, &RefuseFutureMtimes).unwrap_err();
        assert!(matches!(refusal(&error), Refusal::FutureMtime { .. }));
        assert_eq!(identity_of(&path).unwrap(), donor_before);
        assert!(!destination.exists());
        assert_no_staging_residue(destination.parent().unwrap());

        let safe = SystemTime::now() - Duration::from_secs(60);
        let seam = FnSeam(move |staged: &[StagedArtifact]| {
            for artifact in staged {
                let file = OpenOptions::new().write(true).open(&artifact.staged)?;
                file.set_modified(safe)?;
            }
            Ok(Tick::from_system_time(safe))
        });
        stage_seed(&plan, &FixtureBackend, &seam).unwrap();
        let published = identity_of(&destination.join("artifact")).unwrap();
        assert_eq!(published.mtime_ns, system_time_nanos(safe));
        assert_eq!(identity_of(&path).unwrap(), donor_before);
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_never_follows_a_symlink_in_staging() {
        use std::os::unix::fs::symlink;

        let fixture = Fixture::new();
        let (plan, _source, destination) = build_plan(&fixture, &["artifact"]);
        let outside = fixture.root.join("outside");
        fs::write(&outside, b"outside bytes").unwrap();
        let link_target = outside.clone();
        let seam = FnSeam(move |staged: &[StagedArtifact]| {
            fs::remove_file(&staged[0].staged)?;
            symlink(&link_target, &staged[0].staged)?;
            Ok(Tick::now())
        });

        let error = stage_seed(&plan, &FixtureBackend, &seam).unwrap_err();
        assert_eq!(refusal(&error), &Refusal::SymlinkOrReparse);
        assert!(matches!(error, StageError::Cleanup { .. }), "{error:?}");
        assert_eq!(fs::read(&outside).unwrap(), b"outside bytes");
        assert!(!destination.exists());
        assert!(staging_residue_present(destination.parent().unwrap()));
    }

    #[test]
    fn an_artifact_beyond_the_tick_is_refused_and_the_same_object_is_cleaned() {
        let fixture = Fixture::new();
        let (plan, source, destination) = build_plan(&fixture, &["artifact"]);
        let donor_before = identity_of(&source.join("artifact")).unwrap();
        let assigned = SystemTime::now() + Duration::from_secs(30);
        let artifact_time = assigned + Duration::from_secs(30);
        let seam = FnSeam(move |staged: &[StagedArtifact]| {
            for artifact in staged {
                let file = OpenOptions::new().write(true).open(&artifact.staged)?;
                file.set_modified(artifact_time)?;
            }
            Ok(Tick::from_system_time(assigned))
        });

        let error = stage_seed(&plan, &FixtureBackend, &seam).unwrap_err();
        assert!(
            matches!(refusal(&error), Refusal::FutureMtime { .. }),
            "{error:?}"
        );
        assert_eq!(identity_of(&source.join("artifact")).unwrap(), donor_before);
        assert!(!destination.exists());
        assert_no_staging_residue(destination.parent().unwrap());
    }

    #[test]
    fn a_future_tick_is_refused_even_when_artifacts_match_it() {
        let fixture = Fixture::new();
        let (plan, source, destination) = build_plan(&fixture, &["artifact"]);
        let donor_before = identity_of(&source.join("artifact")).unwrap();
        let future = SystemTime::now() + Duration::from_secs(30);
        let seam = FnSeam(move |staged: &[StagedArtifact]| {
            for artifact in staged {
                let file = OpenOptions::new().write(true).open(&artifact.staged)?;
                file.set_modified(future)?;
            }
            Ok(Tick::from_system_time(future))
        });

        let error = stage_seed(&plan, &FixtureBackend, &seam).unwrap_err();
        assert!(
            matches!(refusal(&error), Refusal::TickNotReached { .. }),
            "{error:?}"
        );
        assert_eq!(identity_of(&source.join("artifact")).unwrap(), donor_before);
        assert!(!destination.exists());
        assert_no_staging_residue(destination.parent().unwrap());
    }

    #[test]
    fn creates_a_private_staging_root_and_removes_it_on_success() {
        let fixture = Fixture::new();
        let (plan, _source, destination) = build_plan(&fixture, &["artifact"]);
        let seen_root = Rc::new(Cell::new(false));
        let seen = Rc::clone(&seen_root);

        let seam = FnSeam(move |staged: &[StagedArtifact]| {
            let root = staged[0].staged.parent().unwrap();
            let name = root.file_name().unwrap().to_string_lossy().to_string();
            assert!(name.starts_with(STAGING_PREFIX), "{name}");
            let metadata = fs::symlink_metadata(root).unwrap();
            assert!(metadata.is_dir());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(metadata.permissions().mode() & 0o077, 0);
            }
            seen.set(true);
            Ok(Tick::now())
        });

        stage_seed(&plan, &FixtureBackend, &seam).unwrap();
        assert!(seen_root.get());
        assert!(!destination.join(STAGING_PREFIX).exists());
        assert_no_staging_residue(destination.parent().unwrap());
    }

    #[test]
    fn unknown_files_are_never_created_outside_the_staging_root_or_target() {
        let fixture = Fixture::new();
        let (plan, source, destination) = build_plan(&fixture, &["artifact"]);
        let mut source_before = fs::read_dir(&source)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        source_before.sort();

        stage_seed(&plan, &FixtureBackend, &RefuseFutureMtimes).unwrap();

        let mut source_after = fs::read_dir(&source)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        source_after.sort();
        assert_eq!(source_before, source_after);
        let mut parent_after = fs::read_dir(destination.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        parent_after.sort();
        assert_eq!(parent_after, vec![std::ffi::OsString::from("target")]);
        assert!(destination.join("artifact").is_file());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn immutable_staged_file_blocks_cleanup_and_is_reported_as_residue() {
        let fixture = Fixture::new();
        let (plan, _source, destination) = build_plan(&fixture, &["artifact", "second"]);
        let calls = Rc::new(Cell::new(0_usize));
        let staged_path = Rc::new(std::cell::RefCell::new(PathBuf::new()));

        let backend = FnBackend {
            clone: {
                let calls = Rc::clone(&calls);
                let staged_path = Rc::clone(&staged_path);
                move |donor: &Path, expected: &FileIdentity, staged: &Path| {
                    let call = calls.get();
                    calls.set(call + 1);
                    if call == 1 {
                        return Err(io::Error::other("injected interruption before clone"));
                    }
                    let identity = fixture_clone(donor, expected, staged)?;
                    *staged_path.borrow_mut() = staged.to_path_buf();
                    let status = std::process::Command::new("/usr/bin/chflags")
                        .arg("uchg")
                        .arg(staged)
                        .status()?;
                    if !status.success() {
                        return Err(io::Error::other("could not set uchg on fixture"));
                    }
                    Ok(identity)
                }
            },
            publish: |_staged: &Path, _identity: DirIdentity, _target: &Path| {
                panic!("publish must not run after a clone failure")
            },
        };

        let error = stage_seed(&plan, &backend, &RefuseFutureMtimes).unwrap_err();
        let report = match &error {
            StageError::Cleanup { report, .. } => report,
            other => panic!("expected cleanup residue, got {other:?}"),
        };
        assert!(!report.residue.is_empty(), "{report:?}");
        assert!(
            report
                .residue
                .iter()
                .any(|path| path == &*staged_path.borrow()),
            "{report:?}"
        );
        assert!(!destination.exists());
        assert!(staging_residue_present(destination.parent().unwrap()));

        // Clear the immutable flag so the disposable fixture can be removed.
        let status = std::process::Command::new("/usr/bin/chflags")
            .arg("nouchg")
            .arg(staged_path.borrow().as_path())
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn whole_target_expected_retained_set_is_exact() {
        let temp = tempfile::TempDir::new().unwrap();
        let root_path = temp.path().join("clone");
        fs::create_dir_all(root_path.join("d")).unwrap();
        fs::write(root_path.join("a"), b"a").unwrap();
        fs::write(root_path.join("d/f"), b"f").unwrap();
        let root = CheckedParent::open(
            &root_path,
            directory_identity_of(&root_path).unwrap(),
            "test tree",
        )
        .unwrap();
        let expected =
            BTreeSet::from([PathBuf::from("a"), PathBuf::from("d"), PathBuf::from("d/f")]);
        verify_whole_retained_paths(&root, &expected).unwrap();

        fs::write(root_path.join("extra"), b"extra").unwrap();
        assert!(matches!(
            verify_whole_retained_paths(&root, &expected),
            Err(StageError::Refused {
                reason: Refusal::UnexpectedEntry,
                ..
            })
        ));
        fs::remove_file(root_path.join("extra")).unwrap();

        let mut missing = expected.clone();
        missing.insert(PathBuf::from("missing"));
        assert!(matches!(
            verify_whole_retained_paths(&root, &missing),
            Err(StageError::Refused {
                reason: Refusal::UnexpectedEntry,
                ..
            })
        ));
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn whole_target_post_prune_verification_detects_retained_entry() {
        let temp = tempfile::TempDir::new().unwrap();
        let open_tree = |name| {
            let path = temp.path().join(name);
            fs::create_dir_all(path.join("local")).unwrap();
            CheckedParent::open(&path, directory_identity_of(&path).unwrap(), "test tree").unwrap()
        };
        let donor = open_tree("donor");
        let clone = open_tree("clone");
        let none = BTreeSet::new();
        let root = Path::new("");
        compare_whole_tree(&donor, &clone, root, &none, &none, &none, false).unwrap();
        // Simulate a prune that left the entry behind, reusing both root tokens.
        let prune = BTreeSet::from([PathBuf::from("local")]);
        assert!(matches!(
            compare_whole_tree(&donor, &clone, root, &prune, &none, &none, false),
            Err(StageError::Refused {
                reason: Refusal::UnexpectedEntry,
                ..
            })
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn whole_target_refuses_unplanned_entry_added_during_final_check() {
        struct AddEntry;
        impl PublicationCheck for AddEntry {
            fn revalidate(&self, _: &CheckedParent, root: &CheckedParent) -> Result<(), String> {
                fs::write(
                    root.path().join(WHOLE_TREE_STAGE_NAME).join("unexpected"),
                    b"extra",
                )
                .map_err(|err| err.to_string())
            }
        }
        let fixture = Fixture::new();
        let source = fixture.source();
        let destination = fixture.destination();
        fs::create_dir_all(source.join("target/debug")).unwrap();
        fs::write(source.join("target/CACHEDIR.TAG"), b"fixture").unwrap();
        let plan = WholeTargetPlan::new(
            SourceScope::attest(source.join("target")).unwrap(),
            &destination,
            vec![],
            vec![],
        )
        .unwrap()
        .with_expected_retained(BTreeSet::from([
            PathBuf::from("debug"),
            PathBuf::from("CACHEDIR.TAG"),
        ]));
        let error = stage_whole_target_with_check(
            &plan,
            &NativeUnixBackend::new(),
            &RefuseFutureMtimes,
            &AddEntry,
        )
        .unwrap_err();
        assert!(error.to_string().contains("unexpected"), "{error:?}");
        assert!(!destination.exists());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn whole_target_seed_ignores_out_of_scope_donor_root_mutation_during_staging() {
        // The seed must not revalidate or reject donor root entries outside
        // the exact `debug/` + `CACHEDIR.TAG` surface. Mutating such a root
        // entry while staging is running therefore must not fail the seed.
        struct MutateOutsideRoot<'a> {
            donor_target: &'a Path,
        }
        impl PublicationCheck for MutateOutsideRoot<'_> {
            fn revalidate(&self, _: &CheckedParent, _: &CheckedParent) -> Result<(), String> {
                fs::create_dir_all(self.donor_target.join("release")).map_err(|e| e.to_string())?;
                fs::write(self.donor_target.join("release/late-rlib"), b"late")
                    .map_err(|e| e.to_string())?;
                fs::write(self.donor_target.join("tmp-late-file"), b"late")
                    .map_err(|e| e.to_string())?;
                Ok(())
            }
        }
        let fixture = Fixture::new();
        let source = fixture.source();
        let donor_target = source.join("target");
        fs::create_dir_all(donor_target.join("debug/build/regpkg/fedcba9876543210")).unwrap();
        fs::write(
            donor_target.join("debug/build/regpkg/fedcba9876543210/reg.o"),
            b"registry",
        )
        .unwrap();
        fs::write(donor_target.join("CACHEDIR.TAG"), b"fixture").unwrap();
        let plan = WholeTargetPlan::new(
            SourceScope::attest(&donor_target).unwrap(),
            fixture.destination(),
            vec![],
            vec![],
        )
        .unwrap()
        .with_expected_retained(BTreeSet::from([
            PathBuf::from("debug"),
            PathBuf::from("debug/build"),
            PathBuf::from("debug/build/regpkg"),
            PathBuf::from("debug/build/regpkg/fedcba9876543210"),
            PathBuf::from("debug/build/regpkg/fedcba9876543210/reg.o"),
            PathBuf::from("CACHEDIR.TAG"),
        ]));
        let check = MutateOutsideRoot {
            donor_target: &donor_target,
        };
        let published = stage_whole_target_with_check(
            &plan,
            &NativeUnixBackend::new(),
            &RefuseFutureMtimes,
            &check,
        )
        .expect("out-of-scope donor root mutations during staging must not fail the seed");
        assert!(published.target.join("debug").is_dir());
        assert!(
            !published.target.join("release").exists(),
            "donor release entries must never be cloned"
        );
        assert!(
            donor_target.join("release/late-rlib").is_file(),
            "the fixture mutation must have occurred"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn whole_target_clone_preserves_external_units_tag_symlink_and_prunes_local() {
        let fixture = Fixture::new();
        let source = fixture.source();
        let destination = fixture.destination();
        let donor_target = source.join("target");
        fs::create_dir_all(donor_target.join("debug/build/localpkg/0123456789abcdef/out")).unwrap();
        fs::create_dir_all(donor_target.join("debug/build/regpkg/fedcba9876543210/out")).unwrap();
        fs::create_dir_all(donor_target.join("debug/incremental/localpkg-abc123/session")).unwrap();
        fs::write(
            donor_target.join("debug/incremental/localpkg-abc123/session/dep-graph.bin"),
            b"incremental",
        )
        .unwrap();
        fs::write(
            donor_target.join("debug/build/localpkg/0123456789abcdef/out/local.o"),
            b"local",
        )
        .unwrap();
        fs::write(
            donor_target.join("debug/build/localpkg/0123456789abcdef/out/hard-a"),
            b"hardlink",
        )
        .unwrap();
        fs::hard_link(
            donor_target.join("debug/build/localpkg/0123456789abcdef/out/hard-a"),
            donor_target.join("debug/build/localpkg/0123456789abcdef/out/hard-b"),
        )
        .unwrap();
        let outside = fixture.root.join("outside-sentinel");
        fs::write(&outside, b"untouched").unwrap();
        std::os::unix::fs::symlink(
            &outside,
            donor_target.join("debug/build/localpkg/0123456789abcdef/out/escape"),
        )
        .unwrap();
        fs::write(
            donor_target.join("debug/build/regpkg/fedcba9876543210/out/reg.o"),
            b"registry",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "reg.o",
            donor_target.join("debug/build/regpkg/fedcba9876543210/out/reg-link"),
        )
        .unwrap();
        fs::write(
            donor_target.join("CACHEDIR.TAG"),
            b"Signature: 8a477f597d28d172\n",
        )
        .unwrap();
        set_test_xattr(
            &donor_target.join("CACHEDIR.TAG"),
            "user.ferun.staging",
            b"tag",
        );
        fs::write(
            donor_target.join("debug/libregpkg.rlib"),
            b"registry-uplift",
        )
        .unwrap();
        std::os::unix::fs::symlink("debug/build/regpkg", donor_target.join("link")).unwrap();
        std::os::unix::fs::symlink("libregpkg.rlib", donor_target.join("debug/direct-link"))
            .unwrap();
        fs::write(donor_target.join("debug/.DS_Store"), b"excluded").unwrap();
        let tag_before = fs::symlink_metadata(donor_target.join("CACHEDIR.TAG")).unwrap();
        let donor_identity = directory_identity_of(&donor_target).unwrap();

        let source_scope = SourceScope::attest(donor_target.clone()).unwrap();
        let plan = WholeTargetPlan::new(
            source_scope,
            destination.clone(),
            vec![
                PruneEntry::directory("debug/build/localpkg/0123456789abcdef"),
                PruneEntry::directory("debug/incremental/localpkg-abc123"),
            ],
            Vec::new(),
        )
        .unwrap();
        let published = stage_whole_target(&plan, &NativeUnixBackend::new(), &RefuseFutureMtimes)
            .expect("whole target clone publishes");

        assert_eq!(published.target, destination);
        assert!(
            !destination
                .join("debug/build/localpkg/0123456789abcdef")
                .exists()
        );
        assert_eq!(
            fs::read(destination.join("debug/build/regpkg/fedcba9876543210/out/reg.o")).unwrap(),
            b"registry"
        );
        assert!(
            !destination
                .join("debug/incremental/localpkg-abc123")
                .exists()
        );
        assert_eq!(
            fs::read(&outside).unwrap(),
            b"untouched",
            "pruning a symlink must not follow or remove its target"
        );
        assert_eq!(
            fs::read(destination.join("CACHEDIR.TAG")).unwrap(),
            b"Signature: 8a477f597d28d172\n"
        );
        assert_eq!(
            test_xattr(&destination.join("CACHEDIR.TAG"), "user.ferun.staging"),
            Some(b"tag".to_vec())
        );
        let tag_after = fs::symlink_metadata(destination.join("CACHEDIR.TAG")).unwrap();
        assert_eq!(
            tag_after.modified().unwrap(),
            tag_before.modified().unwrap()
        );
        let direct_link = destination.join("debug/direct-link");
        assert!(
            direct_link
                .symlink_metadata()
                .unwrap()
                .file_type()
                .is_symlink(),
            "immediate debug symlinks are cloned by link text"
        );
        assert_eq!(
            fs::read_link(&direct_link).unwrap(),
            Path::new("libregpkg.rlib")
        );
        let link = destination.join("link");
        assert!(
            !link.exists() && link.symlink_metadata().is_err(),
            "donor root entries other than debug and CACHEDIR.TAG are never cloned"
        );
        assert!(
            !destination.join(".DS_Store").exists(),
            "donor root .DS_Store must not be cloned"
        );
        assert!(
            !destination.join("debug/.DS_Store").exists(),
            "donor debug/.DS_Store must not be cloned"
        );
        assert!(
            !destination.join("debug").join(".DS_Store").exists(),
            "staged debug must exclude the exact debug/.DS_Store entry"
        );
        // The donor root symlink and its contents are unchanged.
        let donor_link = donor_target.join("link");
        assert!(
            donor_link
                .symlink_metadata()
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            fs::read_link(&donor_link).unwrap(),
            Path::new("debug/build/regpkg")
        );
        // The donor root and its contents are unchanged.
        assert_eq!(
            directory_identity_of(&donor_target).unwrap(),
            donor_identity
        );
        assert!(donor_target.join("debug/build/localpkg").is_dir());
        assert_eq!(
            fs::read(donor_target.join("CACHEDIR.TAG")).unwrap(),
            b"Signature: 8a477f597d28d172\n"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn whole_target_skips_exact_ds_store_subtree_but_refuses_ambiguous_alias() {
        // Exact bytes debug/.DS_Store are skipped before traversal, even when it
        // is a directory with children; no stat/open/clone touches it.
        let fixture = Fixture::new();
        let source = fixture.source();
        let donor_target = source.join("target");
        fs::create_dir_all(donor_target.join("debug/.DS_Store/child")).unwrap();
        fs::write(
            donor_target.join("debug/.DS_Store/child/leak"),
            b"must not leak",
        )
        .unwrap();
        fs::write(donor_target.join("debug/kept.o"), b"kept").unwrap();
        fs::write(donor_target.join("CACHEDIR.TAG"), b"fixture").unwrap();
        let plan = WholeTargetPlan::new(
            SourceScope::attest(&donor_target).unwrap(),
            fixture.destination(),
            vec![],
            vec![],
        )
        .unwrap();
        let published = stage_whole_target(&plan, &NativeUnixBackend::new(), &RefuseFutureMtimes)
            .expect("exact debug/.DS_Store subtree is skipped");
        assert!(
            !published.target.join("debug/.DS_Store").exists(),
            "exact debug/.DS_Store subtree must not be cloned"
        );
        assert_eq!(
            fs::read(published.target.join("debug/kept.o")).unwrap(),
            b"kept"
        );

        // A `.ds_store` spelling is cloned only if it cannot alias `.DS_Store`.
        let lower_fixture = Fixture::new();
        let lower_source = lower_fixture.source();
        let lower_target = lower_source.join("target");
        fs::create_dir_all(lower_target.join("debug")).unwrap();
        fs::write(lower_target.join("debug/.ds_store"), b"lower").unwrap();
        fs::write(lower_target.join("CACHEDIR.TAG"), b"fixture").unwrap();
        let plan = WholeTargetPlan::new(
            SourceScope::attest(&lower_target).unwrap(),
            lower_fixture.destination(),
            vec![],
            vec![],
        )
        .unwrap();
        let result = stage_whole_target(&plan, &NativeUnixBackend::new(), &RefuseFutureMtimes);
        if lower_target.join("debug/.DS_Store").exists() {
            let error = result.unwrap_err();
            assert!(error.to_string().contains("ambiguous"), "{error}");
            assert!(!lower_fixture.destination().exists());
            return;
        }
        let published = result.expect("lowercase .ds_store is scoped normally");
        assert_eq!(
            fs::read(published.target.join("debug/.ds_store")).unwrap(),
            b"lower",
            "a lowercase spelling is not the exact excluded bytes"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn whole_target_rejects_stale_debug_dirents_before_clone() {
        let fixture = Fixture::new();
        let debug = fixture.source();
        let parent =
            CheckedParent::open(&debug, directory_identity_of(&debug).unwrap(), "test debug")
                .unwrap();
        let lower = debug.join(".ds_store");
        fs::write(&lower, b"finder metadata").unwrap();
        let exact = debug.join(".DS_Store");
        let aliases = exact.exists();
        let names = parent.list_entries().unwrap();
        fs::rename(lower, &exact).unwrap();
        if aliases {
            let error = filter_scoped_debug_entries(&parent, names).unwrap_err();
            assert!(error.to_string().contains("ambiguous"), "{error}");
        }
        assert!(scoped_debug_entries(&parent).unwrap().is_empty());

        let retained = debug.join("kept.o");
        fs::write(&retained, b"original").unwrap();
        let (name, inode) = scoped_debug_entries(&parent).unwrap().pop().unwrap();
        fs::rename(&retained, debug.join("moved.o")).unwrap();
        fs::write(&retained, b"replacement").unwrap();
        assert!(matches!(
            enumerated_child_snapshot(&parent, &name, inode),
            Err(StageError::Refused {
                reason: Refusal::DonorChanged,
                ..
            })
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn whole_target_recreates_standalone_symlink_without_setting_its_times() {
        let fixture = Fixture::new();
        let donor_target = fixture.source().join("target");
        let debug = donor_target.join("debug");
        fs::create_dir_all(&debug).unwrap();
        fs::write(donor_target.join("CACHEDIR.TAG"), b"fixture").unwrap();
        let external = fixture.out().join("untouched");
        fs::write(&external, b"untouched").unwrap();
        let external_before = identity_of(&external).unwrap();
        let donor_link = debug.join("link");
        std::os::unix::fs::symlink(&external, &donor_link).unwrap();
        assert!(
            std::process::Command::new("/usr/bin/touch")
                .args(["-h", "-t", "200001010000"])
                .arg(&donor_link)
                .status()
                .unwrap()
                .success()
        );
        let donor_link_mtime = fs::symlink_metadata(&donor_link)
            .unwrap()
            .modified()
            .unwrap();
        let plan = WholeTargetPlan::new(
            SourceScope::attest(&donor_target).unwrap(),
            fixture.destination(),
            vec![],
            vec![],
        )
        .unwrap();
        let published =
            stage_whole_target(&plan, &NativeUnixBackend::new(), &RefuseFutureMtimes).unwrap();
        let staged_link = published.target.join("debug/link");
        assert_eq!(fs::read_link(&staged_link).unwrap(), external);
        assert_ne!(
            fs::symlink_metadata(staged_link)
                .unwrap()
                .modified()
                .unwrap(),
            donor_link_mtime
        );
        assert_eq!(
            fs::symlink_metadata(donor_link)
                .unwrap()
                .modified()
                .unwrap(),
            donor_link_mtime
        );
        assert_eq!(identity_of(&external).unwrap(), external_before);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn whole_target_preserves_debug_and_immediate_file_and_tag_acls() {
        let fixture = Fixture::new();
        let source = fixture.source();
        let donor_target = source.join("target");
        fs::create_dir_all(donor_target.join("debug")).unwrap();
        fs::write(donor_target.join("debug/kept.o"), b"kept").unwrap();
        fs::write(donor_target.join("CACHEDIR.TAG"), b"fixture tag").unwrap();
        let entries = [
            ("debug", "everyone allow list"),
            ("debug/kept.o", "everyone allow read"),
            ("CACHEDIR.TAG", "everyone allow read"),
        ];
        for (relative, ace) in entries {
            let status = std::process::Command::new("/bin/chmod")
                .args(["+a", ace])
                .arg(donor_target.join(relative))
                .status()
                .unwrap();
            assert!(status.success(), "install ACL on {relative}: {status:?}");
        }
        let plan = WholeTargetPlan::new(
            SourceScope::attest(&donor_target).unwrap(),
            fixture.destination(),
            vec![],
            vec![],
        )
        .unwrap();
        let published = stage_whole_target(&plan, &NativeUnixBackend::new(), &RefuseFutureMtimes)
            .expect("whole-target directory and files with extended ACLs are preserved");
        for (relative, ace) in entries {
            let output = std::process::Command::new("/bin/ls")
                .arg("-led")
                .arg(published.target.join(relative))
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&output.stdout);
            assert!(
                text.contains(ace),
                "cloned {relative} lost its ACL:\n{text}"
            );
        }
    }

    fn set_test_xattr(path: &Path, name: &str, value: &[u8]) {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        let c_name = CString::new(name).unwrap();
        let result = unsafe {
            libc::setxattr(
                c_path.as_ptr(),
                c_name.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
                0,
            )
        };
        assert_eq!(
            result,
            0,
            "setxattr {}: {}",
            path.display(),
            io::Error::last_os_error()
        );
    }

    fn test_xattr(path: &Path, name: &str) -> Option<Vec<u8>> {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        let c_name = CString::new(name).unwrap();
        let size = unsafe {
            libc::getxattr(
                c_path.as_ptr(),
                c_name.as_ptr(),
                std::ptr::null_mut(),
                0,
                0,
                0,
            )
        };
        if size < 0 {
            return None;
        }
        let mut value = vec![0_u8; size as usize];
        let read = unsafe {
            libc::getxattr(
                c_path.as_ptr(),
                c_name.as_ptr(),
                value.as_mut_ptr().cast(),
                value.len(),
                0,
                0,
            )
        };
        assert_eq!(read, size);
        Some(value)
    }
}
