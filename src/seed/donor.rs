//! Read-only selection of sibling donor build spaces for seed replay.
//!
//! This slice answers a narrow planning question: among the build spaces that
//! belong to the same physical Git repository, which one is the best *candidate*
//! to inspect for seedable units? It does not decide that any artifact may be
//! reused, and it does not clone, stage, publish, install, or write anything.
//! The proof and staging layers still have to validate every unit and every
//! byte before a caller may act.
//!
//! # Candidate requirements
//!
//! A donor is comparable only when all of the following are positively true:
//!
//! * Its worktree is registered in the requester's `git worktree list` output.
//! * Its `.git` pointer, physical admin directory, common directory, and
//!   registration back-reference are consistent with that listing. A swapped
//!   `.git` file or a stale registration is rejected before its listed HEAD is
//!   used.
//! * Its Git common directory has the same physical identity as the requester's
//!   common directory. Path spellings, symlink aliases, and worktree names are
//!   never compared as strings for this decision.
//! * Its caller-supplied trusted `rustc -vV` evidence is byte-for-byte equal to
//!   the requester's evidence. The parser normalises line endings and checks the
//!   trusted output shape; it never runs `rustc` or discovers a toolchain.
//! * Its caller-observed Cargo layout is one of the two recognized layouts
//!   ([`CargoLayout::Legacy`] or [`CargoLayout::Modern`]) and equals the
//!   requester's recognized layout. Unknown, empty, and mixed layouts are
//!   skipped as ambiguous.
//! * Its build directory exists, is a distinct physical directory, and is on
//!   the same volume as the requester's build directory (or, when that target
//!   is absent, its publication parent).
//! * Its worktree is physically distinct from the requester's worktree and from
//!   every other candidate's worktree. Duplicate observations are treated as
//!   aliases and skipped rather than guessed between.
//! * The caller observed at least one build write. The newest observed build
//!   write is used only as an ordering tie-breaker, never as freshness proof or
//!   as permission to reuse bytes.
//!
//! The requester's own build directory may be absent because seeding is useful
//! precisely before a first build. In that case the nearest existing directory
//! that would contain the target supplies the publication-parent identity and
//! volume; the target itself is never created or modified by this module. The
//! caller's recognized expected layout is used for the comparison.
//!
//! Physical identity is currently available on Unix. Other targets, including
//! Windows, fail closed with no selection until a native handle backend can
//! provide stable volume serial and file-index values.
//!
//! # Ordering assumption
//!
//! Comparable donors are sorted by:
//!
//! 1. shortest commit distance, measured as
//!    `git rev-list --count <requester-head>...<donor-head>` (the number of
//!    commits in the symmetric difference of the two currently registered
//!    worktree heads);
//! 2. most recent caller-observed build write;
//! 3. deterministic candidate ID, build-directory path, worktree path, and head.
//!
//! The commit distance is an ordering preference, not proof that the build
//! inputs match. Uncommitted changes are not represented. The timestamp is not
//! used to permit reuse, and a candidate selected here still has to pass the
//! complete proof and staging contracts.
//!
//! # Trust boundary
//!
//! [`TrustedGit`] accepts only an explicitly supplied absolute Git executable.
//! It removes all inherited `GIT_*` routing, object, hook, and config variables,
//! disables global/system config, disables replace objects and optional locks,
//! disables lazy fetching and every transport, and invokes only the read-only
//! `worktree list --porcelain -z` and `rev-list --count` commands. Missing
//! objects therefore make the distance unavailable instead of starting a fetch
//! or writing objects. The caller is still responsible for choosing a trusted
//! executable and for supplying the already-trusted worktree context.
//! The module never scans for or executes a compiler, a toolchain manager, a
//! Cargo configuration, or a shell.
//!
//! This file is intentionally not declared from `lib.rs` or a seed entrypoint
//! yet. It is standalone and std-only, exercised with:
//!
//! ```text
//! rustc --edition=2024 --test src/seed/donor.rs
//! ```

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

/// Maximum size of `.git` pointer and `commondir` control files we will read.
const MAX_GIT_CONTROL_FILE_BYTES: u64 = 64 * 1024;

/// Maximum captured output from a trusted Git helper invocation.
const MAX_GIT_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

#[cfg(windows)]
const NULL_DEVICE: &str = "NUL";
#[cfg(not(windows))]
const NULL_DEVICE: &str = "/dev/null";

// ---------------------------------------------------------------------------
// Physical identity
// ---------------------------------------------------------------------------

/// Native object identity: volume plus inode/file index.
///
/// This is deliberately opaque. Identity comes from the filesystem metadata of
/// the path, not from a lexical path comparison. Callers must not fabricate one
/// from strings or assume it is portable across machines. The identity is
/// available on Unix; other targets fail closed until a native handle backend
/// supplies stable file identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PhysicalId {
    volume: u64,
    file: u128,
}

impl PhysicalId {
    /// Read the physical identity of an existing directory.
    ///
    /// Symbolic links are followed by `metadata`; the returned identity is the
    /// object that would actually be read. Callers that forbid aliases must
    /// compare this identity with every other path they consider equivalent.
    pub fn of_directory(path: &Path) -> io::Result<Self> {
        let metadata = fs::metadata(path)?;
        if !metadata.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "physical directory identity requires a directory",
            ));
        }
        Self::from_metadata(&metadata)
    }

    /// Read the physical identity of an existing regular file.
    pub fn of_file(path: &Path) -> io::Result<Self> {
        let metadata = fs::metadata(path)?;
        if !metadata.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "physical file identity requires a regular file",
            ));
        }
        Self::from_metadata(&metadata)
    }

    /// The volume component of the identity.
    #[must_use]
    pub fn volume(self) -> u64 {
        self.volume
    }

    /// Two identities name the same physical object on the same volume.
    #[must_use]
    pub fn same_object(self, other: Self) -> bool {
        self == other
    }

    #[cfg(unix)]
    fn from_metadata(metadata: &fs::Metadata) -> io::Result<Self> {
        Ok(Self {
            volume: metadata.dev(),
            file: u128::from(metadata.ino()),
        })
    }

    #[cfg(not(unix))]
    fn from_metadata(_metadata: &fs::Metadata) -> io::Result<Self> {
        // Stable std does not expose a complete Windows file index or volume
        // serial. Selection must fail closed rather than compare placeholder
        // identities; a native handle backend can replace this stub.
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "physical identity requires a native handle backend on this platform",
        ))
    }
}

// ---------------------------------------------------------------------------
// Trusted rustc -vV evidence
// ---------------------------------------------------------------------------

/// Errors while validating the shape of trusted `rustc -vV` output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToolchainError {
    Empty,
    MalformedFirstLine,
    MalformedLine { line: usize },
    MissingValue { line: usize },
    DuplicateField { line: usize },
    MissingField(&'static str),
    UnexpectedBinary,
    InvalidCommitHash,
    InteriorNul,
}

impl fmt::Display for ToolchainError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => formatter.write_str("rustc -vV evidence is empty"),
            Self::MalformedFirstLine => {
                formatter.write_str("rustc -vV evidence has no valid `rustc ...` first line")
            }
            Self::MalformedLine { line } => {
                write!(formatter, "rustc -vV evidence line {line} is malformed")
            }
            Self::MissingValue { line } => {
                write!(
                    formatter,
                    "rustc -vV evidence line {line} has an empty value"
                )
            }
            Self::DuplicateField { line } => {
                write!(formatter, "rustc -vV evidence line {line} repeats a field")
            }
            Self::MissingField(field) => {
                write!(
                    formatter,
                    "rustc -vV evidence is missing the `{field}` field"
                )
            }
            Self::UnexpectedBinary => {
                formatter.write_str("rustc -vV evidence does not identify `binary: rustc`")
            }
            Self::InvalidCommitHash => {
                formatter.write_str("rustc -vV evidence has an invalid commit hash")
            }
            Self::InteriorNul => formatter.write_str("rustc -vV evidence contains a NUL byte"),
        }
    }
}

impl std::error::Error for ToolchainError {}

/// Caller-attested, validated `rustc -vV` evidence.
///
/// Construction checks the diagnostic shape but cannot prove that the text came
/// from a trusted compiler; that attestation belongs to the caller. Equality is
/// over the full normalised text, so two compilers with the same release but
/// different commits, hosts, or LLVM versions do not compare equal.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TrustedRustcVv(String);

impl TrustedRustcVv {
    /// Validate and canonicalise trusted `rustc -vV` output.
    ///
    /// A single trailing line ending is removed, CRLF is folded to LF, and line
    /// content is otherwise preserved. Required fields are checked and duplicates
    /// are rejected so a partial or spliced report cannot masquerade as a
    /// complete toolchain identity.
    pub fn parse(output: &str) -> Result<Self, ToolchainError> {
        if output.contains('\0') {
            return Err(ToolchainError::InteriorNul);
        }
        let normalized = output.replace("\r\n", "\n").replace('\r', "\n");
        let normalized = normalized.trim_end_matches('\n');
        if normalized.trim().is_empty() {
            return Err(ToolchainError::Empty);
        }

        let mut lines = normalized.split('\n');
        let first = lines.next().ok_or(ToolchainError::Empty)?;
        let Some(version) = first.strip_prefix("rustc ") else {
            return Err(ToolchainError::MalformedFirstLine);
        };
        if version.trim().is_empty() {
            return Err(ToolchainError::MalformedFirstLine);
        }

        let mut fields = BTreeMap::new();
        let mut seen = BTreeSet::new();
        for (offset, line) in lines.enumerate() {
            let line_number = offset + 2;
            let (key, raw_value) = line
                .split_once(':')
                .ok_or(ToolchainError::MalformedLine { line: line_number })?;
            if key.is_empty() {
                return Err(ToolchainError::MalformedLine { line: line_number });
            }
            let Some(value) = raw_value.strip_prefix(' ') else {
                return Err(ToolchainError::MalformedLine { line: line_number });
            };
            if value.is_empty() {
                return Err(ToolchainError::MissingValue { line: line_number });
            }
            let key = key.to_owned();
            if !seen.insert(key.clone()) {
                return Err(ToolchainError::DuplicateField { line: line_number });
            }
            fields.insert(key, value.to_owned());
        }

        for field in ["binary", "commit-hash", "commit-date", "host", "release"] {
            if !fields.contains_key(field) {
                return Err(ToolchainError::MissingField(field));
            }
        }
        if fields.get("binary").map(String::as_str) != Some("rustc") {
            return Err(ToolchainError::UnexpectedBinary);
        }
        let commit_hash = fields
            .get("commit-hash")
            .expect("required field checked above");
        if !matches!(commit_hash.len(), 40 | 64)
            || !commit_hash.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(ToolchainError::InvalidCommitHash);
        }

        Ok(Self(normalized.to_owned()))
    }

    /// The canonical full evidence that participates in equality.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TrustedRustcVv {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

// ---------------------------------------------------------------------------
// Cargo layout
// ---------------------------------------------------------------------------

/// Caller-observed Cargo artifact layout family.
///
/// Only `Legacy` and `Modern` are recognized for donor comparison. `Mixed`,
/// `Empty`, and `Unknown` are retained so callers can report why a candidate was
/// rejected without turning an uncertain observation into evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CargoLayout {
    /// Traditional `deps`, `.fingerprint`, and `build/<package>-<hash>`.
    Legacy,
    /// Modern co-located `build/<package>/<hash>` layout.
    Modern,
    /// Both families were observed in the same target.
    Mixed,
    /// A recognizable root with no populated profile yet.
    Empty,
    /// The observation could not classify the tree.
    Unknown,
}

impl CargoLayout {
    /// Whether this layout is one of the positively recognized families.
    #[must_use]
    pub fn is_recognized(self) -> bool {
        matches!(self, Self::Legacy | Self::Modern)
    }
}

impl fmt::Display for CargoLayout {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Legacy => "legacy",
            Self::Modern => "modern",
            Self::Mixed => "mixed",
            Self::Empty => "empty",
            Self::Unknown => "unknown",
        })
    }
}

// ---------------------------------------------------------------------------
// Commit IDs and trusted Git
// ---------------------------------------------------------------------------

/// Errors while parsing a Git object ID supplied by trusted Git output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitIdError {
    InvalidLength,
    InvalidHex,
}

impl fmt::Display for CommitIdError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => {
                formatter.write_str("a Git commit ID must be 40 or 64 hex digits")
            }
            Self::InvalidHex => formatter.write_str("a Git commit ID must contain only hex digits"),
        }
    }
}

impl std::error::Error for CommitIdError {}

/// A validated full commit object ID from trusted Git output.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CommitId(String);

impl CommitId {
    /// Parse a 40- or 64-digit hexadecimal object ID.
    ///
    /// Uppercase input is normalised to lowercase so the same object cannot
    /// acquire multiple deterministic spellings in the selection order.
    pub fn parse(text: &str) -> Result<Self, CommitIdError> {
        if !matches!(text.len(), 40 | 64) {
            return Err(CommitIdError::InvalidLength);
        }
        if !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(CommitIdError::InvalidHex);
        }
        Ok(Self(text.to_ascii_lowercase()))
    }

    /// The canonical lowercase spelling.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CommitId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A worktree reported by trusted `git worktree list --porcelain -z`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredWorktree {
    /// Worktree root as reported by Git.
    pub root: PathBuf,
    /// Currently registered HEAD for that worktree.
    pub head: CommitId,
}

/// Errors from the trusted Git helper.
#[derive(Debug)]
pub enum GitError {
    RelativeExecutable,
    ExecutableNotFile,
    Executable(io::Error),
    UnsupportedPath,
    Spawn(io::Error),
    Status { code: Option<i32>, stderr: String },
    OutputTooLarge,
    NonUtf8Output,
    MalformedOutput(&'static str),
}

impl fmt::Display for GitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RelativeExecutable => {
                formatter.write_str("the trusted Git executable path must be absolute")
            }
            Self::ExecutableNotFile => {
                formatter.write_str("the trusted Git executable is not a regular file")
            }
            Self::Executable(error) => write!(formatter, "cannot inspect trusted Git: {error}"),
            Self::UnsupportedPath => {
                formatter.write_str("trusted Git requires an absolute, non-parent path")
            }
            Self::Spawn(error) => write!(formatter, "cannot start trusted Git: {error}"),
            Self::Status { code, stderr } => {
                write!(
                    formatter,
                    "trusted Git exited with status {}: {stderr}",
                    code.map_or_else(|| "signal".to_owned(), |code| code.to_string())
                )
            }
            Self::OutputTooLarge => formatter.write_str("trusted Git output exceeded the limit"),
            Self::NonUtf8Output => formatter.write_str("trusted Git output was not UTF-8"),
            Self::MalformedOutput(reason) => {
                write!(formatter, "trusted Git output was malformed: {reason}")
            }
        }
    }
}

impl std::error::Error for GitError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Executable(error) | Self::Spawn(error) => Some(error),
            _ => None,
        }
    }
}

/// A restricted, read-only Git command helper.
///
/// The executable is supplied explicitly and must be absolute. Only the two
/// read-only operations below are exposed; no caller-controlled Git subcommand,
/// ref expression, or configuration argument can pass through this seam.
#[derive(Clone, Debug)]
pub struct TrustedGit {
    executable: PathBuf,
}

impl TrustedGit {
    /// Bind an explicitly trusted, absolute Git executable.
    pub fn new(executable: impl Into<PathBuf>) -> Result<Self, GitError> {
        let executable = executable.into();
        if !executable.is_absolute() {
            return Err(GitError::RelativeExecutable);
        }
        let metadata = fs::metadata(&executable).map_err(GitError::Executable)?;
        if !metadata.is_file() {
            return Err(GitError::ExecutableNotFile);
        }
        Ok(Self { executable })
    }

    /// The trusted executable path.
    #[must_use]
    pub fn executable(&self) -> &Path {
        &self.executable
    }

    /// List registered worktrees with their current heads.
    pub fn worktrees(&self, at: &Path) -> Result<Vec<RegisteredWorktree>, GitError> {
        let output = self.run(at, &["worktree", "list", "--porcelain", "-z"])?;
        parse_worktrees(&output)
    }

    /// Count commits in the symmetric difference of two full object IDs.
    ///
    /// This is the ordering distance used by [`select_donor`]. Both inputs are
    /// validated full IDs from trusted worktree output.
    pub fn commit_distance(
        &self,
        at: &Path,
        left: &CommitId,
        right: &CommitId,
    ) -> Result<u64, GitError> {
        let range = format!("{}...{}", left.as_str(), right.as_str());
        let output = self.run(at, &["rev-list", "--count", &range])?;
        let text = std::str::from_utf8(&output).map_err(|_| GitError::NonUtf8Output)?;
        text.trim()
            .parse::<u64>()
            .map_err(|_| GitError::MalformedOutput("rev-list --count did not return an integer"))
    }

    fn run(&self, at: &Path, arguments: &[&str]) -> Result<Vec<u8>, GitError> {
        if !absolute_plain(at) {
            return Err(GitError::UnsupportedPath);
        }

        let mut command = Command::new(&self.executable);
        command
            .arg("-C")
            .arg(at)
            .arg("-c")
            .arg("core.hooksPath=")
            .arg("-c")
            .arg("core.fsmonitor=false")
            .arg("-c")
            .arg("gc.auto=0")
            .arg("-c")
            .arg("maintenance.auto=false")
            .arg("-c")
            .arg("protocol.allow=never")
            .arg("-c")
            .arg("protocol.file.allow=never")
            .arg("-c")
            .arg("protocol.git.allow=never")
            .arg("-c")
            .arg("protocol.ssh.allow=never")
            .arg("-c")
            .arg("protocol.http.allow=never")
            .arg("-c")
            .arg("protocol.https.allow=never")
            .arg("-c")
            .arg("protocol.ftp.allow=never")
            .arg("-c")
            .arg("protocol.ftps.allow=never")
            .arg("-c")
            .arg("protocol.ext.allow=never")
            .arg("-c")
            .arg("fetch.recurseSubmodules=false")
            .arg("-c")
            .arg("fetch.writeCommitGraph=false")
            .args(arguments);
        sanitize_git_environment(&mut command);

        let output = command.output().map_err(GitError::Spawn)?;
        if !output.status.success() {
            let mut stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            if stderr.len() > 4096 {
                stderr.truncate(4096);
                stderr.push_str("...");
            }
            return Err(GitError::Status {
                code: output.status.code(),
                stderr,
            });
        }
        if output.stdout.len() > MAX_GIT_OUTPUT_BYTES {
            return Err(GitError::OutputTooLarge);
        }
        Ok(output.stdout)
    }
}

// ---------------------------------------------------------------------------
// Selection
// ---------------------------------------------------------------------------

/// The requester's trusted context and caller-observed build facts.
#[derive(Clone, Copy, Debug)]
pub struct DonorRequest<'a> {
    /// Restricted Git helper bound to an explicitly trusted executable.
    pub git: &'a TrustedGit,
    /// Requester worktree root. Must be a registered worktree root.
    pub worktree_root: &'a Path,
    /// Requester build directory (for example a Cargo `target` directory).
    ///
    /// The directory itself may be absent; selection validates the nearest
    /// existing publication parent instead of creating the directory.
    pub build_dir: &'a Path,
    /// Requester's trusted full `rustc -vV` evidence.
    pub toolchain: &'a TrustedRustcVv,
    /// Requester's recognized Cargo layout.
    pub layout: CargoLayout,
}

/// One caller-observed sibling build space.
///
/// The build facts are evidence supplied by the collector. This module checks
/// filesystem identity and Git registration, but it never scans a target tree or
/// executes a discovered compiler.
#[derive(Clone, Debug)]
pub struct DonorCandidate {
    /// Stable caller-supplied identifier used for deterministic tie-breaking.
    pub id: String,
    /// Worktree root associated with this build space.
    pub worktree_root: PathBuf,
    /// Build directory to inspect as a donor.
    pub build_dir: PathBuf,
    /// Trusted full `rustc -vV` evidence recorded for the build space.
    pub toolchain: TrustedRustcVv,
    /// Caller-observed Cargo layout.
    pub layout: CargoLayout,
    /// Most recent observed build write, or `None` when no build was observed.
    pub last_build_write: Option<SystemTime>,
}

/// Why a candidate was not comparable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SkipReason {
    UnsupportedPath,
    MissingBuildDirectory,
    UnreadableBuildDirectory,
    BuildDirectoryIsWorktree,
    NotBuilt,
    UnknownLayout,
    AmbiguousLayout,
    LayoutMismatch,
    ToolchainMismatch,
    SameWorktree,
    SameDirectory,
    MissingWorktree,
    UnreadableWorktree,
    UnknownWorktree,
    AmbiguousWorktree,
    UnknownCommonDir,
    GitRegistrationMismatch,
    DifferentRepository,
    DifferentVolume,
    AliasWorktree,
    AliasDirectory,
    CommitDistanceUnavailable,
}

impl fmt::Display for SkipReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::UnsupportedPath => "path is not an absolute, non-parent path",
            Self::MissingBuildDirectory => "build directory does not exist",
            Self::UnreadableBuildDirectory => "build directory cannot be inspected",
            Self::BuildDirectoryIsWorktree => "build directory is the worktree root",
            Self::NotBuilt => "no build write was observed",
            Self::UnknownLayout => "Cargo layout is unknown",
            Self::AmbiguousLayout => "Cargo layout is empty or mixed",
            Self::LayoutMismatch => "Cargo layout differs from the requester",
            Self::ToolchainMismatch => "trusted rustc -vV evidence differs",
            Self::SameWorktree => "candidate is the requester worktree",
            Self::SameDirectory => {
                "candidate is the requester build directory or its publication parent"
            }
            Self::MissingWorktree => "worktree root does not exist",
            Self::UnreadableWorktree => "worktree root cannot be inspected",
            Self::UnknownWorktree => "worktree is not registered in the requester repository",
            Self::AmbiguousWorktree => "worktree registration is ambiguous",
            Self::UnknownCommonDir => "Git common directory could not be resolved",
            Self::GitRegistrationMismatch => {
                "Git worktree registration does not match its physical Git directory"
            }
            Self::DifferentRepository => "Git common directory is physically different",
            Self::DifferentVolume => "build directory is on a different volume",
            Self::AliasWorktree => "another candidate names the same physical worktree",
            Self::AliasDirectory => "another candidate names the same physical build directory",
            Self::CommitDistanceUnavailable => "commit distance could not be measured",
        })
    }
}

/// A candidate rejected by the selection policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkippedCandidate {
    pub id: String,
    pub build_dir: PathBuf,
    pub reason: SkipReason,
}

/// A selected donor candidate plus the facts used to order it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedDonor {
    pub id: String,
    pub build_dir: PathBuf,
    pub worktree_root: PathBuf,
    pub common_dir: PathBuf,
    pub head: CommitId,
    pub commit_distance: u64,
    pub last_build_write: SystemTime,
}

/// Result of donor selection.
///
/// `donor == None` is a positive result: every supplied candidate was either
/// absent or rejected for one of the reported reasons. It is not an instruction
/// to write, clone, or reuse anything.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DonorSelection {
    pub donor: Option<SelectedDonor>,
    pub skipped: Vec<SkippedCandidate>,
}

/// Errors that prevent forming a selection at all.
#[derive(Debug)]
pub enum SelectionError {
    UnsupportedRequesterPath,
    UnrecognizedRequesterLayout(CargoLayout),
    RequesterBuildDirectory(io::Error),
    RequesterWorktree(io::Error),
    RequesterCommonDir(io::Error),
    RequesterCommonDirUnknown,
    RequesterGitContext(io::Error),
    RequesterGitRegistrationMismatch,
    RequesterWorktreeNotRegistered,
    RequesterWorktreeAmbiguous,
    Git(GitError),
}

impl fmt::Display for SelectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedRequesterPath => formatter
                .write_str("requester paths must be absolute and free of parent components"),
            Self::UnrecognizedRequesterLayout(layout) => {
                write!(
                    formatter,
                    "requester Cargo layout is not recognized: {layout}"
                )
            }
            Self::RequesterBuildDirectory(error) => {
                write!(
                    formatter,
                    "cannot inspect requester build directory or publication parent: {error}"
                )
            }
            Self::RequesterWorktree(error) => {
                write!(formatter, "cannot inspect requester worktree: {error}")
            }
            Self::RequesterCommonDir(error) => {
                write!(
                    formatter,
                    "cannot resolve requester Git common directory: {error}"
                )
            }
            Self::RequesterCommonDirUnknown => {
                formatter.write_str("requester Git common directory could not be resolved")
            }
            Self::RequesterGitContext(error) => {
                write!(
                    formatter,
                    "cannot verify requester Git worktree registration: {error}"
                )
            }
            Self::RequesterGitRegistrationMismatch => formatter.write_str(
                "requester worktree registration does not match its physical Git directory",
            ),
            Self::RequesterWorktreeNotRegistered => {
                formatter.write_str("requester worktree is not registered in trusted Git output")
            }
            Self::RequesterWorktreeAmbiguous => {
                formatter.write_str("requester worktree resolves to more than one registration")
            }
            Self::Git(error) => write!(formatter, "trusted Git failed: {error}"),
        }
    }
}

impl std::error::Error for SelectionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::RequesterBuildDirectory(error)
            | Self::RequesterWorktree(error)
            | Self::RequesterCommonDir(error)
            | Self::RequesterGitContext(error) => Some(error),
            Self::Git(error) => Some(error),
            _ => None,
        }
    }
}

impl From<GitError> for SelectionError {
    fn from(error: GitError) -> Self {
        Self::Git(error)
    }
}

/// Select the best comparable donor, or positively report that none exists.
pub fn select_donor(
    request: &DonorRequest<'_>,
    candidates: &[DonorCandidate],
) -> Result<DonorSelection, SelectionError> {
    if !absolute_plain(request.worktree_root) || !absolute_plain(request.build_dir) {
        return Err(SelectionError::UnsupportedRequesterPath);
    }
    if !request.layout.is_recognized() {
        return Err(SelectionError::UnrecognizedRequesterLayout(request.layout));
    }

    // The requester may not have built anything yet. Validate the nearest
    // existing directory that would contain the target instead of requiring (or
    // creating) the target itself.
    let requester_build_id =
        publication_anchor(request.build_dir).map_err(SelectionError::RequesterBuildDirectory)?;
    let requester_worktree_id = PhysicalId::of_directory(request.worktree_root)
        .map_err(SelectionError::RequesterWorktree)?;
    let requester_context = match resolve_git_context(request.worktree_root) {
        Ok(Some(context)) => context,
        Ok(None) => return Err(SelectionError::RequesterCommonDirUnknown),
        Err(error) => return Err(SelectionError::RequesterGitContext(error)),
    };
    let requester_common_id = requester_context.common_dir_id;

    let worktrees = request
        .git
        .worktrees(request.worktree_root)
        .map_err(SelectionError::Git)?;
    let mut registered = Vec::with_capacity(worktrees.len());
    for worktree in worktrees {
        if !absolute_plain(&worktree.root) {
            // Resolve listed paths only against their own absolute spelling, not
            // against the process working directory.
            continue;
        }
        let Ok(id) = PhysicalId::of_directory(&worktree.root) else {
            // A prunable or otherwise unreadable registration cannot identify a
            // physical worktree and is not usable as evidence for a candidate.
            continue;
        };
        let Ok(Some(context)) = resolve_git_context(&worktree.root) else {
            // A registration whose .git, admin directory, or back-reference is
            // inconsistent is stale and its listed HEAD must not be used.
            continue;
        };
        registered.push(KnownWorktree {
            head: worktree.head,
            id,
            git_dir_id: context.git_dir_id,
            common_dir_id: context.common_dir_id,
        });
    }

    let requester_matches: Vec<&KnownWorktree> = registered
        .iter()
        .filter(|worktree| worktree.id == requester_worktree_id)
        .collect();
    let requester_head = match requester_matches.as_slice() {
        [] => return Err(SelectionError::RequesterWorktreeNotRegistered),
        [worktree]
            if worktree.git_dir_id == requester_context.git_dir_id
                && worktree.common_dir_id == requester_context.common_dir_id =>
        {
            worktree.head.clone()
        }
        [_] => return Err(SelectionError::RequesterGitRegistrationMismatch),
        _ => return Err(SelectionError::RequesterWorktreeAmbiguous),
    };

    // Detect aliases across every supplied observation, including candidates
    // that will later fail another check. Count each absolute, inspectable field
    // independently so a malformed sibling cannot hide a duplicate identity.
    let mut all_worktree_counts: BTreeMap<PhysicalId, usize> = BTreeMap::new();
    let mut all_build_dir_counts: BTreeMap<PhysicalId, usize> = BTreeMap::new();
    for candidate in candidates {
        if absolute_plain(&candidate.worktree_root)
            && let Ok(identity) = PhysicalId::of_directory(&candidate.worktree_root)
        {
            *all_worktree_counts.entry(identity).or_insert(0) += 1;
        }
        if absolute_plain(&candidate.build_dir)
            && let Ok(identity) = PhysicalId::of_directory(&candidate.build_dir)
        {
            *all_build_dir_counts.entry(identity).or_insert(0) += 1;
        }
    }

    let mut skipped = Vec::new();
    let mut comparable = Vec::new();
    for candidate in candidates {
        match examine_candidate(
            candidate,
            request.layout,
            request.toolchain,
            requester_build_id,
            requester_worktree_id,
            requester_common_id,
            &registered,
        ) {
            Ok(observation) => comparable.push(observation),
            Err(reason) => skipped.push(SkippedCandidate {
                id: candidate.id.clone(),
                build_dir: candidate.build_dir.clone(),
                reason,
            }),
        }
    }

    let mut measured = Vec::new();
    for observation in comparable {
        let reason = if all_worktree_counts
            .get(&observation.worktree_id)
            .copied()
            .unwrap_or(0)
            > 1
        {
            Some(SkipReason::AliasWorktree)
        } else if all_build_dir_counts
            .get(&observation.build_dir_id)
            .copied()
            .unwrap_or(0)
            > 1
        {
            Some(SkipReason::AliasDirectory)
        } else {
            None
        };
        if let Some(reason) = reason {
            skipped.push(SkippedCandidate {
                id: observation.candidate_id,
                build_dir: observation.build_dir,
                reason,
            });
            continue;
        }

        let distance =
            request
                .git
                .commit_distance(request.worktree_root, &requester_head, &observation.head);
        match distance {
            Ok(distance) => measured.push(MeasuredDonor {
                observation,
                distance,
            }),
            Err(_) => skipped.push(SkippedCandidate {
                id: observation.candidate_id,
                build_dir: observation.build_dir,
                reason: SkipReason::CommitDistanceUnavailable,
            }),
        }
    }

    measured.sort_by(compare_donors);
    let donor = measured.into_iter().next().map(|selected| SelectedDonor {
        id: selected.observation.candidate_id,
        build_dir: selected.observation.build_dir,
        worktree_root: selected.observation.worktree_root,
        common_dir: selected.observation.common_dir,
        head: selected.observation.head,
        commit_distance: selected.distance,
        last_build_write: selected.observation.last_build_write,
    });

    Ok(DonorSelection { donor, skipped })
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct KnownWorktree {
    head: CommitId,
    id: PhysicalId,
    git_dir_id: PhysicalId,
    common_dir_id: PhysicalId,
}

#[derive(Clone, Debug)]
struct GitContext {
    common_dir: PathBuf,
    git_dir_id: PhysicalId,
    common_dir_id: PhysicalId,
}

#[derive(Clone, Debug)]
struct CandidateObservation {
    candidate_id: String,
    build_dir: PathBuf,
    worktree_root: PathBuf,
    common_dir: PathBuf,
    head: CommitId,
    last_build_write: SystemTime,
    worktree_id: PhysicalId,
    build_dir_id: PhysicalId,
}

#[derive(Debug)]
struct MeasuredDonor {
    observation: CandidateObservation,
    distance: u64,
}

#[allow(clippy::too_many_arguments)]
fn examine_candidate(
    candidate: &DonorCandidate,
    requester_layout: CargoLayout,
    requester_toolchain: &TrustedRustcVv,
    requester_build_id: PhysicalId,
    requester_worktree_id: PhysicalId,
    requester_common_id: PhysicalId,
    registered: &[KnownWorktree],
) -> Result<CandidateObservation, SkipReason> {
    if !absolute_plain(&candidate.build_dir) || !absolute_plain(&candidate.worktree_root) {
        return Err(SkipReason::UnsupportedPath);
    }

    let build_dir_id = match PhysicalId::of_directory(&candidate.build_dir) {
        Ok(identity) => identity,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(SkipReason::MissingBuildDirectory);
        }
        Err(_) => return Err(SkipReason::UnreadableBuildDirectory),
    };
    let Some(last_build_write) = candidate.last_build_write else {
        return Err(SkipReason::NotBuilt);
    };
    if candidate.layout == CargoLayout::Unknown {
        return Err(SkipReason::UnknownLayout);
    }
    if !candidate.layout.is_recognized() {
        return Err(SkipReason::AmbiguousLayout);
    }
    if candidate.layout != requester_layout {
        return Err(SkipReason::LayoutMismatch);
    }
    if candidate.toolchain != *requester_toolchain {
        return Err(SkipReason::ToolchainMismatch);
    }
    if build_dir_id == requester_build_id {
        return Err(SkipReason::SameDirectory);
    }
    if build_dir_id.volume() != requester_build_id.volume() {
        return Err(SkipReason::DifferentVolume);
    }

    let worktree_id = match PhysicalId::of_directory(&candidate.worktree_root) {
        Ok(identity) => identity,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(SkipReason::MissingWorktree);
        }
        Err(_) => return Err(SkipReason::UnreadableWorktree),
    };
    if worktree_id == requester_worktree_id {
        return Err(SkipReason::SameWorktree);
    }
    if worktree_id == build_dir_id {
        return Err(SkipReason::BuildDirectoryIsWorktree);
    }

    let context = match resolve_git_context(&candidate.worktree_root) {
        Ok(Some(context)) => context,
        Ok(None) => return Err(SkipReason::UnknownCommonDir),
        Err(_) => return Err(SkipReason::GitRegistrationMismatch),
    };
    if context.common_dir_id != requester_common_id {
        return Err(SkipReason::DifferentRepository);
    }

    let matches: Vec<&KnownWorktree> = registered
        .iter()
        .filter(|worktree| worktree.id == worktree_id)
        .collect();
    let head = match matches.as_slice() {
        [] => return Err(SkipReason::UnknownWorktree),
        [worktree]
            if worktree.git_dir_id == context.git_dir_id
                && worktree.common_dir_id == context.common_dir_id =>
        {
            worktree.head.clone()
        }
        [_] => return Err(SkipReason::GitRegistrationMismatch),
        _ => return Err(SkipReason::AmbiguousWorktree),
    };
    let common_dir = context.common_dir;

    Ok(CandidateObservation {
        candidate_id: candidate.id.clone(),
        build_dir: candidate.build_dir.clone(),
        worktree_root: candidate.worktree_root.clone(),
        common_dir,
        head,
        last_build_write,
        worktree_id,
        build_dir_id,
    })
}

fn compare_donors(left: &MeasuredDonor, right: &MeasuredDonor) -> Ordering {
    left.distance
        .cmp(&right.distance)
        .then_with(|| {
            right
                .observation
                .last_build_write
                .cmp(&left.observation.last_build_write)
        })
        .then_with(|| {
            left.observation
                .candidate_id
                .cmp(&right.observation.candidate_id)
        })
        .then_with(|| left.observation.build_dir.cmp(&right.observation.build_dir))
        .then_with(|| {
            left.observation
                .worktree_root
                .cmp(&right.observation.worktree_root)
        })
        .then_with(|| left.observation.head.cmp(&right.observation.head))
}

fn absolute_plain(path: &Path) -> bool {
    path.is_absolute()
        && !path
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
}

/// Identity of the build directory or, when it does not exist yet, its existing
/// intended publication parent.
///
/// The helper never creates or modifies the path.
fn publication_anchor(build_dir: &Path) -> io::Result<PhysicalId> {
    match PhysicalId::of_directory(build_dir) {
        Ok(identity) => Ok(identity),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let parent = build_dir.parent().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "requester build directory has no publication parent",
                )
            })?;
            PhysicalId::of_directory(parent).map_err(|error| {
                if error.kind() == io::ErrorKind::NotFound {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "requester publication parent does not exist",
                    )
                } else {
                    error
                }
            })
        }
        Err(error) => Err(error),
    }
}

fn resolve_git_context(worktree_root: &Path) -> io::Result<Option<GitContext>> {
    let dot_git = worktree_root.join(".git");
    let metadata = match fs::symlink_metadata(&dot_git) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if metadata.file_type().is_symlink() || is_reparse(&metadata) {
        return Err(invalid_git_control(
            "the worktree .git is a symlink or reparse point",
        ));
    }

    let (git_dir, linked) = if metadata.is_dir() {
        (canonical_directory(&dot_git)?, false)
    } else if metadata.is_file() {
        let pointer = read_git_pointer(&dot_git, worktree_root)?;
        (canonical_directory(&pointer)?, true)
    } else {
        return Err(invalid_git_control(
            "the worktree .git is neither a directory nor a pointer file",
        ));
    };

    let common_dir = match read_common_dir(&git_dir)? {
        Some(path) => canonical_directory(&path)?,
        None => git_dir.clone(),
    };
    let git_dir_id = PhysicalId::of_directory(&git_dir)?;
    let common_dir_id = PhysicalId::of_directory(&common_dir)?;

    if linked {
        if common_dir_id == git_dir_id {
            return Err(invalid_git_control(
                "a linked worktree has no separate common directory",
            ));
        }
        let worktrees_root = common_dir.join("worktrees");
        let worktrees_id = PhysicalId::of_directory(&worktrees_root)?;
        let admin_parent = git_dir.parent().ok_or_else(|| {
            invalid_git_control("a linked worktree admin directory has no parent")
        })?;
        let admin_parent_id = PhysicalId::of_directory(admin_parent)?;
        if admin_parent_id != worktrees_id {
            return Err(invalid_git_control(
                "a linked worktree admin directory is not under <common>/worktrees",
            ));
        }
        verify_worktree_back_reference(worktree_root, &dot_git, &git_dir)?;
    } else if common_dir_id != git_dir_id {
        return Err(invalid_git_control(
            "a main worktree .git directory has an unexpected commondir",
        ));
    }

    Ok(Some(GitContext {
        common_dir,
        git_dir_id,
        common_dir_id,
    }))
}

fn canonical_directory(path: &Path) -> io::Result<PathBuf> {
    let canonical = fs::canonicalize(path)?;
    let metadata = fs::metadata(&canonical)?;
    if !metadata.is_dir() {
        return Err(invalid_git_control("a Git control path is not a directory"));
    }
    Ok(canonical)
}

fn read_git_pointer(dot_git: &Path, worktree_root: &Path) -> io::Result<PathBuf> {
    let text = read_control_file(dot_git)?;
    let first = text
        .lines()
        .next()
        .ok_or_else(|| invalid_git_control(".git pointer is empty"))?;
    let Some(raw) = first.trim_end().strip_prefix("gitdir:") else {
        return Err(invalid_git_control(".git pointer has no gitdir prefix"));
    };
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(invalid_git_control(".git pointer is empty"));
    }
    let pointer = PathBuf::from(raw);
    Ok(if pointer.is_absolute() {
        pointer
    } else {
        worktree_root.join(pointer)
    })
}

fn verify_worktree_back_reference(
    worktree_root: &Path,
    dot_git: &Path,
    git_dir: &Path,
) -> io::Result<()> {
    let back_reference = git_dir.join("gitdir");
    let metadata = fs::symlink_metadata(&back_reference)?;
    if metadata.file_type().is_symlink() || is_reparse(&metadata) {
        return Err(invalid_git_control(
            "the worktree admin gitdir is a symlink or reparse point",
        ));
    }
    if !metadata.is_file() {
        return Err(invalid_git_control(
            "the worktree admin gitdir is not a regular file",
        ));
    }
    let text = read_control_file(&back_reference)?;
    let first = text
        .lines()
        .next()
        .ok_or_else(|| invalid_git_control("the worktree admin gitdir is empty"))?;
    let raw = first.trim();
    if raw.is_empty() {
        return Err(invalid_git_control("the worktree admin gitdir is empty"));
    }
    let declared = PathBuf::from(raw);
    let declared = if declared.is_absolute() {
        declared
    } else {
        git_dir.join(declared)
    };
    let declared = fs::canonicalize(declared)?;
    let declared_id = PhysicalId::of_file(&declared)?;
    let actual_id = PhysicalId::of_file(dot_git)?;
    if declared_id != actual_id {
        return Err(invalid_git_control(
            "the worktree registration back-reference does not match this .git file",
        ));
    }
    let declared_parent = declared
        .parent()
        .ok_or_else(|| invalid_git_control("the worktree back-reference has no parent"))?;
    if PhysicalId::of_directory(declared_parent)? != PhysicalId::of_directory(worktree_root)? {
        return Err(invalid_git_control(
            "the worktree registration back-reference names a different worktree",
        ));
    }
    Ok(())
}

fn invalid_git_control(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn read_common_dir(git_dir: &Path) -> io::Result<Option<PathBuf>> {
    let path = git_dir.join("commondir");
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if metadata.file_type().is_symlink() || is_reparse(&metadata) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "commondir is a symlink or reparse point",
        ));
    }
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "commondir is not a regular file",
        ));
    }
    let text = read_control_file(&path)?;
    let raw = text.trim();
    if raw.is_empty() {
        return Ok(Some(git_dir.to_path_buf()));
    }
    let common = PathBuf::from(raw);
    if common.is_absolute() {
        Ok(Some(common))
    } else {
        Ok(Some(git_dir.join(common)))
    }
}

fn read_control_file(path: &Path) -> io::Result<String> {
    let metadata = fs::metadata(path)?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Git control path is not a regular file",
        ));
    }
    if metadata.len() > MAX_GIT_CONTROL_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Git control file is too large",
        ));
    }
    let bytes = fs::read(path)?;
    if bytes.len() as u64 > MAX_GIT_CONTROL_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Git control file is too large",
        ));
    }
    String::from_utf8(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Git control file is not UTF-8"))
}

#[cfg(windows)]
fn is_reparse(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse(_metadata: &fs::Metadata) -> bool {
    false
}

fn parse_worktrees(bytes: &[u8]) -> Result<Vec<RegisteredWorktree>, GitError> {
    struct Parsed {
        root: PathBuf,
        head: Option<CommitId>,
        bare: bool,
        prunable: bool,
    }

    let mut worktrees = Vec::new();
    let mut current: Option<Parsed> = None;
    for field in bytes.split(|byte| *byte == 0) {
        if field.is_empty() {
            if let Some(parsed) = current.take()
                && !parsed.bare
                && !parsed.prunable
            {
                let head = parsed.head.ok_or(GitError::MalformedOutput(
                    "a registered worktree is missing its HEAD",
                ))?;
                worktrees.push(RegisteredWorktree {
                    root: parsed.root,
                    head,
                });
            }
            continue;
        }
        let field = std::str::from_utf8(field).map_err(|_| GitError::NonUtf8Output)?;
        if let Some(raw_path) = field.strip_prefix("worktree ") {
            if current.is_some() {
                return Err(GitError::MalformedOutput(
                    "a worktree record was not terminated by an empty field",
                ));
            }
            if raw_path.is_empty() {
                return Err(GitError::MalformedOutput("a worktree record has no path"));
            }
            current = Some(Parsed {
                root: PathBuf::from(raw_path),
                head: None,
                bare: false,
                prunable: false,
            });
        } else if let Some(raw_head) = field.strip_prefix("HEAD ") {
            let parsed = current.as_mut().ok_or(GitError::MalformedOutput(
                "HEAD appeared before a worktree path",
            ))?;
            if parsed.head.is_some() {
                return Err(GitError::MalformedOutput(
                    "a worktree record has more than one HEAD",
                ));
            }
            parsed.head = Some(CommitId::parse(raw_head).map_err(|_| {
                GitError::MalformedOutput("a worktree HEAD is not a full object ID")
            })?);
        } else if field.starts_with("branch ") || field == "detached" {
            // Branch names are informational; the full HEAD is the identity used
            // for distance and is already validated above.
        } else if field == "bare" {
            if let Some(parsed) = current.as_mut() {
                parsed.bare = true;
            }
        } else if field == "prunable" || field.starts_with("prunable ") {
            if let Some(parsed) = current.as_mut() {
                parsed.prunable = true;
            }
        } else if field == "locked" || field.starts_with("locked ") {
            // Lock metadata does not change the physical worktree identity.
        } else {
            return Err(GitError::MalformedOutput(
                "an unknown worktree-list field was returned",
            ));
        }
    }
    if current.is_some() {
        return Err(GitError::MalformedOutput(
            "the worktree-list output ended without a record terminator",
        ));
    }
    Ok(worktrees)
}

fn sanitize_git_environment(command: &mut Command) {
    for (key, _) in std::env::vars_os() {
        if key
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("GIT_")
        {
            command.env_remove(key);
        }
    }
    command.env("GIT_OPTIONAL_LOCKS", "0");
    command.env("GIT_TERMINAL_PROMPT", "0");
    // GIT_ALLOW_PROTOCOL overrides per-protocol repository configuration and an
    // empty value allows no transport at all. GIT_NO_LAZY_FETCH keeps a
    // partially-cloned repository from starting a fetch for missing objects.
    command.env("GIT_ALLOW_PROTOCOL", "");
    command.env("GIT_NO_LAZY_FETCH", "1");
    command.env("GIT_CONFIG_NOSYSTEM", "1");
    command.env("GIT_CONFIG_GLOBAL", NULL_DEVICE);
    command.env("GIT_CONFIG_SYSTEM", NULL_DEVICE);
    command.env("GIT_ATTR_NOSYSTEM", "1");
    command.env("GIT_NO_REPLACE_OBJECTS", "1");
    command.env("GIT_PAGER", "cat");
    command.env("GIT_EDITOR", ":");
    command.env("LC_ALL", "C");
    command.env("LANG", "C");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::fs;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, UNIX_EPOCH};

    const VV: &str = "rustc 1.91.1 (ed61e7d7e 2025-11-07)\n\
                      binary: rustc\n\
                      commit-hash: ed61e7d7e242494fb7057f2657300d9e77bb4fcb\n\
                      commit-date: 2025-11-07\n\
                      host: aarch64-apple-darwin\n\
                      release: 1.91.1\n\
                      LLVM version: 21.1.2\n";

    static NEXT_SANDBOX: AtomicU64 = AtomicU64::new(0);

    struct Sandbox {
        root: PathBuf,
    }

    impl Sandbox {
        fn new(label: &str) -> Self {
            let unique = NEXT_SANDBOX.fetch_add(1, Ordering::Relaxed);
            let mut root = env::temp_dir();
            root.push(format!(
                "ferun-donor-test-{}-{unique}-{label}",
                std::process::id()
            ));
            fs::create_dir_all(&root).expect("create sandbox");
            let root = fs::canonicalize(&root).expect("canonical sandbox");
            Self { root }
        }

        fn path(&self, relative: &str) -> PathBuf {
            self.root.join(relative)
        }
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn find_git() -> PathBuf {
        let names: &[&str] = if cfg!(windows) {
            &["git.exe", "git"]
        } else {
            &["git"]
        };
        if let Some(paths) = env::var_os("PATH") {
            for directory in env::split_paths(&paths) {
                for name in names {
                    let candidate = directory.join(name);
                    if candidate.is_file() {
                        return fs::canonicalize(&candidate).unwrap_or(candidate);
                    }
                }
            }
        }
        let fallback = if cfg!(windows) {
            PathBuf::from(r"C:\Program Files\Git\cmd\git.exe")
        } else {
            PathBuf::from("/usr/bin/git")
        };
        assert!(fallback.is_file(), "test requires a Git executable");
        fallback
    }

    fn run_git(cwd: &Path, arguments: &[&str]) -> Vec<u8> {
        let mut command = Command::new(find_git());
        command
            .arg("-C")
            .arg(cwd)
            .arg("-c")
            .arg("core.hooksPath=")
            .arg("-c")
            .arg("core.fsmonitor=false")
            .arg("-c")
            .arg("gc.auto=0")
            .args(arguments);
        for (key, _) in env::vars_os() {
            if key
                .to_string_lossy()
                .to_ascii_uppercase()
                .starts_with("GIT_")
            {
                command.env_remove(key);
            }
        }
        command.env("GIT_CONFIG_NOSYSTEM", "1");
        command.env("GIT_CONFIG_GLOBAL", NULL_DEVICE);
        command.env("GIT_OPTIONAL_LOCKS", "0");
        let output = command.output().expect("run test Git");
        assert!(
            output.status.success(),
            "test Git {:?} failed: {}",
            arguments,
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    }

    fn init_repo(root: &Path) {
        fs::create_dir_all(root).expect("create repository");
        run_git(root, &["init", "-q"]);
        run_git(root, &["config", "user.name", "Ferun Donor Test"]);
        run_git(
            root,
            &["config", "user.email", "ferun-donor@example.invalid"],
        );
        run_git(root, &["config", "commit.gpgsign", "false"]);
        fs::write(root.join("base.txt"), "base").expect("write base");
        run_git(root, &["add", "base.txt"]);
        run_git(root, &["commit", "-q", "-m", "base"]);
    }

    fn commit(root: &Path, name: &str, contents: &str) {
        fs::write(root.join(name), contents).expect("write commit file");
        run_git(root, &["add", name]);
        run_git(root, &["commit", "-q", "-m", contents]);
    }

    fn add_worktree(repo: &Path, path: &Path, branch: &str) {
        let path = path.to_str().expect("UTF-8 test path");
        run_git(repo, &["worktree", "add", "-q", "-b", branch, path, "HEAD"]);
    }

    fn make_build_dir(worktree: &Path) -> PathBuf {
        let build = worktree.join("target");
        fs::create_dir_all(build.join("debug/deps")).expect("create build tree");
        fs::write(build.join("debug/deps/libfixture.rlib"), b"fixture")
            .expect("write fixture artifact");
        build
    }

    fn toolchain() -> TrustedRustcVv {
        TrustedRustcVv::parse(VV).expect("valid test rustc -vV")
    }

    fn toolchain_with_host(host: &str) -> TrustedRustcVv {
        let changed = VV.replace("host: aarch64-apple-darwin", &format!("host: {host}"));
        TrustedRustcVv::parse(&changed).expect("valid changed rustc -vV")
    }

    fn timestamp(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn candidate(
        id: &str,
        worktree_root: &Path,
        build_dir: &Path,
        toolchain: TrustedRustcVv,
        layout: CargoLayout,
        last_build_write: Option<SystemTime>,
    ) -> DonorCandidate {
        DonorCandidate {
            id: id.to_owned(),
            worktree_root: worktree_root.to_path_buf(),
            build_dir: build_dir.to_path_buf(),
            toolchain,
            layout,
            last_build_write,
        }
    }

    fn request<'a>(
        git: &'a TrustedGit,
        worktree_root: &'a Path,
        build_dir: &'a Path,
        toolchain: &'a TrustedRustcVv,
    ) -> DonorRequest<'a> {
        DonorRequest {
            git,
            worktree_root,
            build_dir,
            toolchain,
            layout: CargoLayout::Legacy,
        }
    }

    fn oid(byte: char) -> String {
        std::iter::repeat_n(byte, 40).collect()
    }

    fn common_dir_for(worktree_root: &Path) -> PathBuf {
        resolve_git_context(worktree_root)
            .expect("resolve test Git context")
            .expect("test Git context")
            .common_dir
    }

    #[test]
    fn toolchain_parser_requires_full_trusted_shape() {
        let valid = TrustedRustcVv::parse(VV).expect("valid rustc -vV");
        assert!(valid.as_str().starts_with("rustc 1.91.1"));
        assert!(TrustedRustcVv::parse("").is_err());
        assert!(TrustedRustcVv::parse("rustc only\n").is_err());
        assert!(TrustedRustcVv::parse(&VV.replace("binary: rustc\n", "")).is_err());
        assert!(TrustedRustcVv::parse(&VV.replace("binary: rustc", "binary: cargo")).is_err());
        assert!(
            TrustedRustcVv::parse(&VV.replace(
                "LLVM version: 21.1.2",
                "LLVM version: 21.1.2\nhost: duplicate"
            ))
            .is_err()
        );
        assert!(
            TrustedRustcVv::parse(&VV.replace(
                "commit-hash: ed61e7d7e242494fb7057f2657300d9e77bb4fcb",
                "commit-hash: not-a-hash"
            ))
            .is_err()
        );
        let crlf = VV.replace('\n', "\r\n");
        assert_eq!(TrustedRustcVv::parse(&crlf).unwrap(), valid);
        assert_ne!(valid, toolchain_with_host("x86_64-unknown-linux-gnu"));
    }

    #[test]
    fn commit_id_parser_is_strict_and_canonical() {
        let parsed = CommitId::parse(&oid('a').to_ascii_uppercase()).unwrap();
        assert_eq!(parsed.as_str(), oid('a'));
        assert!(CommitId::parse("abc").is_err());
        assert!(CommitId::parse(&std::iter::repeat_n('g', 40).collect::<String>()).is_err());
    }

    #[test]
    fn physical_id_distinguishes_volume_and_object() {
        let first = PhysicalId { volume: 1, file: 7 };
        let same = PhysicalId { volume: 1, file: 7 };
        let other_object = PhysicalId { volume: 1, file: 8 };
        let other_volume = PhysicalId { volume: 2, file: 7 };
        assert!(first.same_object(same));
        assert!(!first.same_object(other_object));
        assert!(!first.same_object(other_volume));
    }

    #[test]
    fn worktree_parser_reads_z_separated_records() {
        let first = oid('a');
        let second = oid('b');
        let output = format!(
            "worktree /tmp/one\0HEAD {first}\0branch refs/heads/main\0\0\
             worktree /tmp/two\0HEAD {second}\0detached\0\0"
        );
        let parsed = parse_worktrees(output.as_bytes()).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].root, PathBuf::from("/tmp/one"));
        assert_eq!(parsed[0].head.as_str(), first);
        assert_eq!(parsed[1].root, PathBuf::from("/tmp/two"));
        assert_eq!(parsed[1].head.as_str(), second);
        assert!(parse_worktrees(b"worktree /tmp/one\0branch main\0\0").is_err());
    }

    #[test]
    fn real_worktrees_share_physical_common_dir() {
        let sandbox = Sandbox::new("common");
        let repo = sandbox.path("repo");
        init_repo(&repo);
        let near = sandbox.path("near");
        let far = sandbox.path("far");
        add_worktree(&repo, &near, "near");
        add_worktree(&repo, &far, "far");

        let main_common = common_dir_for(&repo);
        let near_common = common_dir_for(&near);
        let far_common = common_dir_for(&far);
        let main_id = PhysicalId::of_directory(&main_common).unwrap();
        let near_id = PhysicalId::of_directory(&near_common).unwrap();
        let far_id = PhysicalId::of_directory(&far_common).unwrap();
        assert_eq!(main_id, near_id);
        assert_eq!(main_id, far_id);

        #[cfg(unix)]
        {
            let alias = sandbox.path("repo-alias");
            std::os::unix::fs::symlink(&repo, &alias).unwrap();
            let alias_common = common_dir_for(&alias);
            assert_eq!(
                PhysicalId::of_directory(&alias_common).unwrap(),
                main_id,
                "common-dir identity must not be a path-string comparison"
            );
        }
    }

    #[test]
    fn selects_shortest_commit_distance() {
        let sandbox = Sandbox::new("distance");
        let repo = sandbox.path("repo");
        init_repo(&repo);
        let near = sandbox.path("wt-near");
        add_worktree(&repo, &near, "near");
        commit(&near, "near.txt", "near");

        let far = sandbox.path("wt-far");
        add_worktree(&repo, &far, "far");
        commit(&far, "far-1.txt", "far one");
        commit(&far, "far-2.txt", "far two");

        let git = TrustedGit::new(find_git()).unwrap();
        let main_build = make_build_dir(&repo);
        let near_build = make_build_dir(&near);
        let far_build = make_build_dir(&far);
        let toolchain = toolchain();
        let request = request(&git, &repo, &main_build, &toolchain);
        let selection = select_donor(
            &request,
            &[
                candidate(
                    "far",
                    &far,
                    &far_build,
                    toolchain.clone(),
                    CargoLayout::Legacy,
                    Some(timestamp(200)),
                ),
                candidate(
                    "near",
                    &near,
                    &near_build,
                    toolchain.clone(),
                    CargoLayout::Legacy,
                    Some(timestamp(100)),
                ),
            ],
        )
        .unwrap();

        let donor = selection.donor.as_ref().expect("nearest built donor");
        assert_eq!(donor.id, "near");
        assert_eq!(donor.commit_distance, 1);
        assert!(selection.skipped.is_empty(), "{selection:#?}");
    }

    #[test]
    fn equal_distance_prefers_newest_build_write_then_id() {
        let sandbox = Sandbox::new("tie");
        let repo = sandbox.path("repo");
        init_repo(&repo);
        let alpha = sandbox.path("wt-alpha");
        let beta = sandbox.path("wt-beta");
        add_worktree(&repo, &alpha, "alpha");
        add_worktree(&repo, &beta, "beta");
        commit(&alpha, "alpha.txt", "alpha");
        commit(&beta, "beta.txt", "beta");

        let git = TrustedGit::new(find_git()).unwrap();
        let main_build = make_build_dir(&repo);
        let alpha_build = make_build_dir(&alpha);
        let beta_build = make_build_dir(&beta);
        let toolchain = toolchain();
        let request = request(&git, &repo, &main_build, &toolchain);

        let newer = select_donor(
            &request,
            &[
                candidate(
                    "alpha",
                    &alpha,
                    &alpha_build,
                    toolchain.clone(),
                    CargoLayout::Legacy,
                    Some(timestamp(100)),
                ),
                candidate(
                    "beta",
                    &beta,
                    &beta_build,
                    toolchain.clone(),
                    CargoLayout::Legacy,
                    Some(timestamp(200)),
                ),
            ],
        )
        .unwrap();
        assert_eq!(newer.donor.expect("newer donor").id, "beta");

        let deterministic = select_donor(
            &request,
            &[
                candidate(
                    "beta",
                    &beta,
                    &beta_build,
                    toolchain.clone(),
                    CargoLayout::Legacy,
                    Some(timestamp(100)),
                ),
                candidate(
                    "alpha",
                    &alpha,
                    &alpha_build,
                    toolchain.clone(),
                    CargoLayout::Legacy,
                    Some(timestamp(100)),
                ),
            ],
        )
        .unwrap();
        assert_eq!(deterministic.donor.expect("ID tie-break").id, "alpha");
    }

    #[test]
    fn invalid_toolchain_and_layout_fall_back_to_a_farther_valid_donor() {
        let sandbox = Sandbox::new("fallback");
        let repo = sandbox.path("repo");
        init_repo(&repo);
        let nearest = sandbox.path("wt-nearest");
        let middle = sandbox.path("wt-middle");
        let farthest = sandbox.path("wt-farthest");
        add_worktree(&repo, &nearest, "nearest");
        add_worktree(&repo, &middle, "middle");
        add_worktree(&repo, &farthest, "farthest");
        commit(&nearest, "nearest.txt", "nearest");
        commit(&middle, "middle-1.txt", "middle one");
        commit(&middle, "middle-2.txt", "middle two");
        commit(&farthest, "farthest-1.txt", "farthest one");
        commit(&farthest, "farthest-2.txt", "farthest two");
        commit(&farthest, "farthest-3.txt", "farthest three");

        let git = TrustedGit::new(find_git()).unwrap();
        let main_build = make_build_dir(&repo);
        let nearest_build = make_build_dir(&nearest);
        let middle_build = make_build_dir(&middle);
        let farthest_build = make_build_dir(&farthest);
        let toolchain = toolchain();
        let request = request(&git, &repo, &main_build, &toolchain);
        let selection = select_donor(
            &request,
            &[
                candidate(
                    "nearest",
                    &nearest,
                    &nearest_build,
                    toolchain_with_host("x86_64-unknown-linux-gnu"),
                    CargoLayout::Legacy,
                    Some(timestamp(300)),
                ),
                candidate(
                    "middle",
                    &middle,
                    &middle_build,
                    toolchain.clone(),
                    CargoLayout::Mixed,
                    Some(timestamp(200)),
                ),
                candidate(
                    "farthest",
                    &farthest,
                    &farthest_build,
                    toolchain.clone(),
                    CargoLayout::Legacy,
                    Some(timestamp(100)),
                ),
            ],
        )
        .unwrap();

        assert_eq!(selection.donor.expect("fallback donor").id, "farthest");
        assert_eq!(selection.skipped.len(), 2);
        assert_eq!(selection.skipped[0].reason, SkipReason::ToolchainMismatch);
        assert_eq!(selection.skipped[1].reason, SkipReason::AmbiguousLayout);
    }

    #[test]
    fn unbuilt_candidate_falls_back_and_all_invalid_yields_no_donor() {
        let sandbox = Sandbox::new("unbuilt");
        let repo = sandbox.path("repo");
        init_repo(&repo);
        let near = sandbox.path("wt-near");
        add_worktree(&repo, &near, "near");
        let far = sandbox.path("wt-far");
        add_worktree(&repo, &far, "far");
        commit(&far, "far.txt", "far");

        let git = TrustedGit::new(find_git()).unwrap();
        let main_build = make_build_dir(&repo);
        let near_build = make_build_dir(&near);
        let far_build = make_build_dir(&far);
        let toolchain = toolchain();
        let request = request(&git, &repo, &main_build, &toolchain);

        let selection = select_donor(
            &request,
            &[candidate(
                "near-independent",
                &near,
                &near_build,
                toolchain.clone(),
                CargoLayout::Legacy,
                None,
            )],
        )
        .unwrap();
        assert!(selection.donor.is_none());
        assert_eq!(selection.skipped[0].reason, SkipReason::NotBuilt);

        let fallback = select_donor(
            &request,
            &[
                candidate(
                    "near-independent",
                    &near,
                    &near_build,
                    toolchain.clone(),
                    CargoLayout::Legacy,
                    None,
                ),
                candidate(
                    "far",
                    &far,
                    &far_build,
                    toolchain.clone(),
                    CargoLayout::Legacy,
                    Some(timestamp(100)),
                ),
            ],
        )
        .unwrap();
        assert_eq!(fallback.donor.expect("valid fallback").id, "far");
    }

    #[test]
    fn same_worktree_same_directory_and_aliases_are_skipped() {
        let sandbox = Sandbox::new("identity");
        let repo = sandbox.path("repo");
        init_repo(&repo);
        let near = sandbox.path("wt-near");
        add_worktree(&repo, &near, "near");
        commit(&near, "near.txt", "near");

        let git = TrustedGit::new(find_git()).unwrap();
        let main_build = make_build_dir(&repo);
        let near_build = make_build_dir(&near);
        let other_build = repo.join("other-target");
        fs::create_dir_all(&other_build).unwrap();
        let near_other_build = near.join("other-target");
        fs::create_dir_all(&near_other_build).unwrap();
        let toolchain = toolchain();
        let request = request(&git, &repo, &main_build, &toolchain);

        let same_worktree = select_donor(
            &request,
            &[candidate(
                "same-worktree",
                &repo,
                &other_build,
                toolchain.clone(),
                CargoLayout::Legacy,
                Some(timestamp(100)),
            )],
        )
        .unwrap();
        assert!(same_worktree.donor.is_none());
        assert_eq!(same_worktree.skipped[0].reason, SkipReason::SameWorktree);

        let same_directory = select_donor(
            &request,
            &[candidate(
                "same-directory",
                &near,
                &main_build,
                toolchain.clone(),
                CargoLayout::Legacy,
                Some(timestamp(100)),
            )],
        )
        .unwrap();
        assert!(same_directory.donor.is_none());
        assert_eq!(same_directory.skipped[0].reason, SkipReason::SameDirectory);

        let alias_worktrees = select_donor(
            &request,
            &[
                candidate(
                    "alias-a",
                    &near,
                    &near_build,
                    toolchain.clone(),
                    CargoLayout::Legacy,
                    Some(timestamp(100)),
                ),
                candidate(
                    "alias-b",
                    &near,
                    &near_other_build,
                    toolchain.clone(),
                    CargoLayout::Legacy,
                    Some(timestamp(100)),
                ),
            ],
        )
        .unwrap();
        assert!(alias_worktrees.donor.is_none());
        assert_eq!(alias_worktrees.skipped.len(), 2);
        assert!(
            alias_worktrees
                .skipped
                .iter()
                .all(|skipped| skipped.reason == SkipReason::AliasWorktree)
        );

        let missing_worktree = sandbox.path("not-a-worktree");
        let missing_worktree_build = repo.join("another-target");
        fs::create_dir_all(&missing_worktree_build).unwrap();
        let unregistered = select_donor(
            &request,
            &[candidate(
                "unregistered",
                &missing_worktree,
                &missing_worktree_build,
                toolchain.clone(),
                CargoLayout::Legacy,
                Some(timestamp(100)),
            )],
        )
        .unwrap();
        assert!(unregistered.donor.is_none());
        assert_eq!(unregistered.skipped[0].reason, SkipReason::MissingWorktree);

        let empty = select_donor(&request, &[]).unwrap();
        assert!(empty.donor.is_none());
        assert!(empty.skipped.is_empty());
    }

    #[test]
    fn absent_requester_target_uses_existing_publication_parent() {
        let sandbox = Sandbox::new("absent-target");
        let repo = sandbox.path("repo");
        init_repo(&repo);
        let requester = sandbox.path("wt-requester");
        let donor = sandbox.path("wt-donor");
        add_worktree(&repo, &requester, "requester");
        add_worktree(&repo, &donor, "donor");
        commit(&donor, "donor.txt", "donor");

        let git = TrustedGit::new(find_git()).unwrap();
        let requester_build = requester.join("target");
        let donor_build = make_build_dir(&donor);
        assert!(!requester_build.exists());
        let toolchain = toolchain();
        let request = request(&git, &requester, &requester_build, &toolchain);
        let selection = select_donor(
            &request,
            &[candidate(
                "donor",
                &donor,
                &donor_build,
                toolchain.clone(),
                CargoLayout::Legacy,
                Some(timestamp(100)),
            )],
        )
        .expect("requester target may be absent");

        assert_eq!(selection.donor.expect("donor").id, "donor");
        assert!(
            !requester_build.exists(),
            "selection must not create the requester target"
        );

        let parent_identity = select_donor(
            &request,
            &[candidate(
                "publication-parent",
                &donor,
                &requester,
                toolchain.clone(),
                CargoLayout::Legacy,
                Some(timestamp(100)),
            )],
        )
        .unwrap();
        assert!(parent_identity.donor.is_none());
        assert_eq!(parent_identity.skipped[0].reason, SkipReason::SameDirectory);
    }

    #[test]
    fn swapped_git_pointer_and_fake_admin_are_rejected() {
        let sandbox = Sandbox::new("swapped-git");
        let repo = sandbox.path("repo");
        init_repo(&repo);
        let requester = sandbox.path("wt-requester");
        let donor = sandbox.path("wt-donor");
        add_worktree(&repo, &requester, "requester");
        add_worktree(&repo, &donor, "donor");
        commit(&donor, "donor.txt", "donor");

        let git = TrustedGit::new(find_git()).unwrap();
        let requester_build = make_build_dir(&requester);
        let donor_build = make_build_dir(&donor);
        let toolchain = toolchain();
        let request = request(&git, &requester, &requester_build, &toolchain);
        let candidates = [candidate(
            "donor",
            &donor,
            &donor_build,
            toolchain.clone(),
            CargoLayout::Legacy,
            Some(timestamp(100)),
        )];

        let requester_pointer = fs::read_to_string(requester.join(".git")).unwrap();
        let donor_pointer = fs::read_to_string(donor.join(".git")).unwrap();
        fs::write(requester.join(".git"), &donor_pointer).unwrap();
        let error = select_donor(&request, &candidates)
            .expect_err("a requester .git pointer swapped to another worktree must be rejected");
        assert!(
            matches!(error, SelectionError::RequesterGitContext(_)),
            "{error:?}"
        );
        fs::write(requester.join(".git"), &requester_pointer).unwrap();

        fs::write(donor.join(".git"), &requester_pointer).unwrap();
        let selection = select_donor(&request, &candidates).unwrap();
        assert!(selection.donor.is_none());
        assert_eq!(selection.skipped.len(), 1);
        assert_eq!(
            selection.skipped[0].reason,
            SkipReason::GitRegistrationMismatch
        );
        fs::write(donor.join(".git"), &donor_pointer).unwrap();

        let common = common_dir_for(&repo);
        let fake_admin = sandbox.path("fake-admin");
        fs::create_dir_all(&fake_admin).unwrap();
        fs::write(
            fake_admin.join("commondir"),
            common.to_str().expect("UTF-8 common dir"),
        )
        .unwrap();
        fs::write(
            fake_admin.join("gitdir"),
            donor.join(".git").to_str().expect("UTF-8 git file"),
        )
        .unwrap();
        fs::write(
            donor.join(".git"),
            format!("gitdir: {}\n", fake_admin.display()),
        )
        .unwrap();
        let selection = select_donor(&request, &candidates).unwrap();
        assert!(
            selection.donor.is_none(),
            "an admin directory outside <common>/worktrees must be rejected"
        );
        assert_eq!(
            selection.skipped[0].reason,
            SkipReason::GitRegistrationMismatch
        );
    }

    #[test]
    fn malformed_sibling_field_does_not_hide_alias_rejection() {
        let sandbox = Sandbox::new("alias-malformed-sibling");
        let repo = sandbox.path("repo");
        init_repo(&repo);
        let near = sandbox.path("wt-near");
        add_worktree(&repo, &near, "near");
        commit(&near, "near.txt", "near");

        let git = TrustedGit::new(find_git()).unwrap();
        let main_build = make_build_dir(&repo);
        let near_build = make_build_dir(&near);
        let toolchain = toolchain();
        let request = request(&git, &repo, &main_build, &toolchain);

        let alias_worktree = select_donor(
            &request,
            &[
                candidate(
                    "valid-observation",
                    &near,
                    &near_build,
                    toolchain.clone(),
                    CargoLayout::Legacy,
                    Some(timestamp(100)),
                ),
                candidate(
                    "relative-build-observation",
                    &near,
                    Path::new("relative-target"),
                    toolchain.clone(),
                    CargoLayout::Legacy,
                    Some(timestamp(100)),
                ),
            ],
        )
        .unwrap();
        assert!(
            alias_worktree.donor.is_none(),
            "the valid observation must not escape its worktree alias"
        );
        let reason_for = |selection: &DonorSelection, id: &str| {
            selection
                .skipped
                .iter()
                .find(|skipped| skipped.id == id)
                .expect("skipped observation")
                .reason
        };
        assert_eq!(
            reason_for(&alias_worktree, "valid-observation"),
            SkipReason::AliasWorktree
        );
        assert_eq!(
            reason_for(&alias_worktree, "relative-build-observation"),
            SkipReason::UnsupportedPath
        );

        let alias_directory = select_donor(
            &request,
            &[
                candidate(
                    "valid-build-observation",
                    &near,
                    &near_build,
                    toolchain.clone(),
                    CargoLayout::Legacy,
                    Some(timestamp(100)),
                ),
                candidate(
                    "relative-worktree-observation",
                    Path::new("relative-worktree"),
                    &near_build,
                    toolchain.clone(),
                    CargoLayout::Legacy,
                    Some(timestamp(100)),
                ),
            ],
        )
        .unwrap();
        assert!(
            alias_directory.donor.is_none(),
            "the valid observation must not escape its build-directory alias"
        );
        assert_eq!(
            reason_for(&alias_directory, "valid-build-observation"),
            SkipReason::AliasDirectory
        );
        assert_eq!(
            reason_for(&alias_directory, "relative-worktree-observation"),
            SkipReason::UnsupportedPath
        );
    }

    #[test]
    fn missing_commit_object_yields_distance_unavailable() {
        let sandbox = Sandbox::new("missing-object");
        let repo = sandbox.path("repo");
        init_repo(&repo);
        let donor = sandbox.path("wt-donor");
        add_worktree(&repo, &donor, "donor");
        commit(&donor, "donor.txt", "donor");

        let git = TrustedGit::new(find_git()).unwrap();
        let main_build = make_build_dir(&repo);
        let donor_build = make_build_dir(&donor);
        let toolchain = toolchain();
        let request = request(&git, &repo, &main_build, &toolchain);

        let head = String::from_utf8(run_git(&donor, &["rev-parse", "HEAD"])).unwrap();
        let head = head.trim();
        let object = repo.join(".git/objects").join(&head[..2]).join(&head[2..]);
        fs::remove_file(&object).expect("remove donor head object");

        let selection = select_donor(
            &request,
            &[candidate(
                "donor",
                &donor,
                &donor_build,
                toolchain.clone(),
                CargoLayout::Legacy,
                Some(timestamp(100)),
            )],
        )
        .unwrap();
        assert!(selection.donor.is_none());
        assert_eq!(
            selection.skipped[0].reason,
            SkipReason::CommitDistanceUnavailable
        );
    }

    #[cfg(unix)]
    #[test]
    fn missing_objects_cannot_trigger_lazy_fetch_or_object_writes() {
        let sandbox = Sandbox::new("lazy-fetch");
        let source = sandbox.path("source");
        init_repo(&source);
        commit(&source, "second.txt", "second");
        let head = String::from_utf8(run_git(&source, &["rev-parse", "HEAD"])).unwrap();
        let parent = String::from_utf8(run_git(&source, &["rev-parse", "HEAD^"])).unwrap();

        let partial = sandbox.path("partial");
        let url = format!("file://{}", source.display());
        run_git(
            &sandbox.root,
            &[
                "clone",
                "-q",
                "--no-local",
                "--filter=blob:none",
                &url,
                partial.to_str().expect("UTF-8 clone path"),
            ],
        );

        let sentinel_log = sandbox.path("sentinel.log");
        let sentinel = sandbox.path("sentinel-helper");
        fs::write(
            &sentinel,
            format!(
                "#!/bin/sh\necho contacted >> '{}'\nexit 1\n",
                sentinel_log.display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&sentinel, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let remote = format!("ext::{}", sentinel.display());
        run_git(&partial, &["config", "remote.origin.url", &remote]);
        run_git(&partial, &["config", "protocol.ext.allow", "always"]);

        let objects = partial.join(".git/objects");
        let pack = objects.join("pack");
        if let Ok(entries) = fs::read_dir(&pack) {
            for entry in entries {
                fs::remove_file(entry.expect("pack entry").path()).unwrap();
            }
        }
        assert_eq!(object_file_count(&objects), 0);

        let git = TrustedGit::new(find_git()).unwrap();
        let distance = git.commit_distance(
            &partial,
            &CommitId::parse(parent.trim()).unwrap(),
            &CommitId::parse(head.trim()).unwrap(),
        );
        assert!(distance.is_err(), "missing objects must not be fetched");
        assert!(
            !sentinel_log.exists(),
            "trusted Git must not contact any transport"
        );
        assert_eq!(
            object_file_count(&objects),
            0,
            "trusted Git must not write objects"
        );
    }

    #[cfg(unix)]
    fn object_file_count(root: &Path) -> usize {
        let mut count = 0;
        let Ok(entries) = fs::read_dir(root) else {
            return count;
        };
        for entry in entries {
            let entry = entry.expect("object directory entry");
            let metadata = fs::symlink_metadata(entry.path()).expect("object metadata");
            if metadata.is_dir() {
                count += object_file_count(&entry.path());
            } else {
                count += 1;
            }
        }
        count
    }

    #[cfg(unix)]
    #[test]
    fn alias_build_directory_and_relative_paths_are_skipped() {
        let sandbox = Sandbox::new("alias-directory");
        let repo = sandbox.path("repo");
        init_repo(&repo);
        let near = sandbox.path("wt-near");
        add_worktree(&repo, &near, "near");
        commit(&near, "near.txt", "near");
        let far = sandbox.path("wt-far");
        add_worktree(&repo, &far, "far");
        commit(&far, "far.txt", "far");

        let git = TrustedGit::new(find_git()).unwrap();
        let main_build = make_build_dir(&repo);
        let near_build = make_build_dir(&near);
        let far_build = far.join("target");
        std::os::unix::fs::symlink(&near_build, &far_build).expect("symlink alias build dir");
        let toolchain = toolchain();
        let request = request(&git, &repo, &main_build, &toolchain);

        let selection = select_donor(
            &request,
            &[
                candidate(
                    "near",
                    &near,
                    &near_build,
                    toolchain.clone(),
                    CargoLayout::Legacy,
                    Some(timestamp(100)),
                ),
                candidate(
                    "far",
                    &far,
                    &far_build,
                    toolchain.clone(),
                    CargoLayout::Legacy,
                    Some(timestamp(100)),
                ),
            ],
        )
        .unwrap();
        assert!(selection.donor.is_none());
        assert_eq!(selection.skipped.len(), 2);
        assert!(
            selection
                .skipped
                .iter()
                .all(|skipped| skipped.reason == SkipReason::AliasDirectory)
        );

        let relative = select_donor(
            &request,
            &[candidate(
                "relative",
                &near,
                Path::new("relative-target"),
                toolchain.clone(),
                CargoLayout::Legacy,
                Some(timestamp(100)),
            )],
        )
        .unwrap();
        assert!(relative.donor.is_none());
        assert_eq!(relative.skipped[0].reason, SkipReason::UnsupportedPath);
    }
}
