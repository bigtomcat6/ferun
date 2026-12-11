//! Cargo workspace scope proof.
//!
//! This module runs exactly one caller-selected Cargo binary with
//! `metadata --no-deps --offline --locked --format-version 1` from a
//! caller-selected trusted workspace working directory. It parses
//! `target_directory` and `build_directory` and proves that both name the
//! *same physical directory* as the discovered target root by native
//! directory identity.
//!
//! # Security boundary
//!
//! This release accepts only a **trusted observed default producer
//! invocation**:
//!
//! * The caller supplies an absolute Cargo executable. The module never
//!   searches `PATH`, never infers a toolchain, and refuses rustup settings.
//! * The caller supplies an absolute working directory. Cargo performs its
//!   default manifest discovery from that directory.
//! * The module observes the current process environment and replays it
//!   exactly for `--version` and `metadata`, including `CARGO_HOME` and
//!   `HOME`. It does not strip ambient Cargo settings and then reconstruct a
//!   different invocation. Seed alone pins its separately verified tools in
//!   the replay, without changing the ambient observation.
//! * Non-empty `CARGO_TARGET_DIR`, `CARGO_BUILD_BUILD_DIR`, or
//!   `CARGO_BUILD_TARGET_DIR` directory overrides are refused before Cargo is
//!   executed. Explicit `--manifest-path`, `--config`, `--target-dir`, and
//!   `--build-dir` producer arguments are refused before execution.
//! * A Cargo-configured split build directory (for example a
//!   `$CARGO_HOME/config.toml` `build.build-dir` setting) remains visible to
//!   metadata and is refused by the co-location check. It is not hidden by
//!   environment sanitisation.
//!
//! A returned [`ScopeProof`] is the only positive evidence. Every
//! [`ScopeError`] is a report-only refusal: split, missing, unknown,
//! contradictory, symlinked, or reused directories never become writable.
//! Lock files are not consulted; stale local `.cargo-lock`,
//! `.cargo-build-lock`, or `.cargo-artifact-lock` files do not attest
//! co-location.
//!
//! # Cargo version admission
//!
//! The proof admits only the exact stable Cargo releases listed by
//! [`crate::cargo_version::SUPPORTED_STABLE_CARGO_VERSIONS`]. The version
//! observed from `cargo --version` is parsed exactly and compared by string
//! equality; there is no range match and no prerelease/beta admission. A
//! refused proof ([`ScopeError::UnsupportedCargoVersion`]) names the supported
//! list and the observed identity. The supported list is the same authority the
//! seed, GC, dedupe, and build-space gates use, so a producer Cargo that one
//! command refuses cannot pass another.
//!
//! # Binding and revalidation
//!
//! The proof binds the exact environment, executable stamp and version,
//! working-directory identity, workspace root identity, workspace/config file
//! stamps, target-root identity, and both reported directory identities. A
//! missing `build_directory` field is always refused; there is no
//! version-gated permissive fallback.
//!
//! [`ScopeProof::revalidate_scope_only`] re-runs the exact same invocation and
//! verifies every binding before returning a [`ScopeRevalidation`]. It is
//! deliberately **not mutation approval**. A future core must additionally
//! acquire and continuously hold the actual Cargo profile locks for the same
//! target and profile before any write, and must check the returned profile
//! identity against the lock's profile.
//!
//! # Platform limits
//!
//! Unix uses native `dev`/`ino` identity and a no-follow regular-file stamp.
//! Windows default proof fails closed because this module does not have a
//! stable handle-based file ID here. A Windows integration must inject the
//! existing handle-based identity seam through the crate-private
//! [`prove_with_sources`] and [`ScopeProof::revalidate_with_sources`] hooks;
//! otherwise Windows remains report-only.
//!
//! The caller must supply a trusted workspace and trusted Cargo configuration.
//! This module proves directory scope, not that arbitrary project code or
//! Cargo configuration has no side effects. It does not claim that running
//! Cargo is pure on an untrusted workspace.

// The Windows default public path intentionally fails closed, so the
// crate-private source-injection seam is not reachable from the public entry
// points there. Keep the seam compiled without dead-code noise.
#![cfg_attr(windows, allow(dead_code))]

use serde::Deserialize;
use std::collections::BTreeMap;
#[cfg(target_os = "macos")]
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::SystemTime;

/// Cargo metadata format version understood by this module.
const METADATA_VERSION: u64 = 1;

/// Maximum stderr bytes copied into a structured error.
const MAX_STDERR_BYTES: usize = 8 * 1024;

/// Exact `cargo metadata` arguments. No producer arguments are replayed; the
/// producer invocation only determines environment, cwd, and manifest
/// discovery, and non-default overrides are refused before execution.
const METADATA_ARGS: [&str; 6] = [
    "metadata",
    "--no-deps",
    "--offline",
    "--locked",
    "--format-version",
    "1",
];

/// Environment variables that explicitly redirect Cargo artifact directories.
/// They are refused rather than stripped or reconstructed in this release.
const DIRECTORY_OVERRIDE_ENV: [&str; 3] = [
    "CARGO_TARGET_DIR",
    "CARGO_BUILD_BUILD_DIR",
    "CARGO_BUILD_TARGET_DIR",
];

/// Rustup selection/location settings are refused so a proxy cannot silently
/// select a different toolchain between proof and revalidation.
const RUSTUP_SETTING_ENV: [&str; 2] = ["RUSTUP_TOOLCHAIN", "RUSTUP_HOME"];

/// Environment keys outside the `CARGO_`/`RUSTUP_` prefix that still affect
/// Cargo's configuration discovery or home directory selection.
const RELEVANT_ENV_EXACT: [&str; 5] = [
    "HOME",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "XDG_CONFIG_HOME",
];

/// Native directory identity: volume and file-id.
///
/// On Unix `volume` is the device number and `file_id` is the inode. The pair
/// matches the volume/file-id part of the crate's existing stat seam. Windows
/// default identity fails closed; integrations supply the existing
/// handle-based seam.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DirectoryIdentity {
    pub volume: u64,
    pub file_id: u128,
}

impl DirectoryIdentity {
    /// Obtain the native identity of a real directory without following a
    /// final symlink or Windows reparse point.
    ///
    /// Trailing separators are removed before the no-follow stat. On Windows
    /// this default returns `Unsupported`; use the crate-private identity
    /// sources instead.
    pub fn of_dir(path: &Path) -> io::Result<Self> {
        let path = normalize_stat_path(path);
        let meta = fs::symlink_metadata(&path)?;
        require_directory_metadata(&meta)?;
        native_directory_identity(&meta)
    }

    /// Check whether the real directory at `path` still has this identity.
    pub fn still_matches(&self, path: &Path) -> io::Result<bool> {
        match Self::of_dir(path) {
            Ok(current) => Ok(current == *self),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }
}

/// Stable regular-file stamp: native identity plus size and modification time.
///
/// This is used for the Cargo executable and for every Cargo/workspace config
/// input bound by a proof. It is never a content hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileStamp {
    pub volume: u64,
    pub file_id: u128,
    pub size: u64,
    pub mtime_ns: i128,
}

impl FileStamp {
    /// The native identity portion of this stamp.
    #[must_use]
    pub fn identity(&self) -> DirectoryIdentity {
        DirectoryIdentity {
            volume: self.volume,
            file_id: self.file_id,
        }
    }

    /// Stamp a real regular file without following a final symlink or reparse
    /// point. Trailing separators are removed before the no-follow stat.
    ///
    /// On Windows this default returns `Unsupported`; use the crate-private
    /// identity sources instead.
    pub fn of_file(path: &Path) -> io::Result<Self> {
        let path = normalize_stat_path(path);
        let meta = fs::symlink_metadata(&path)?;
        require_regular_file_metadata(&meta)?;
        native_file_stamp(&meta)
    }
}

#[cfg(unix)]
fn native_directory_identity(meta: &fs::Metadata) -> io::Result<DirectoryIdentity> {
    use std::os::unix::fs::MetadataExt;
    Ok(DirectoryIdentity {
        volume: meta.dev(),
        file_id: u128::from(meta.ino()),
    })
}

#[cfg(windows)]
fn native_directory_identity(_meta: &fs::Metadata) -> io::Result<DirectoryIdentity> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Windows native directory identity requires the existing handle-based seam",
    ))
}

#[cfg(not(any(unix, windows)))]
fn native_directory_identity(_meta: &fs::Metadata) -> io::Result<DirectoryIdentity> {
    compile_error!("Ferun requires Unix or Windows for directory identity");
}

#[cfg(unix)]
fn native_file_stamp(meta: &fs::Metadata) -> io::Result<FileStamp> {
    use std::os::unix::fs::MetadataExt;
    Ok(FileStamp {
        volume: meta.dev(),
        file_id: u128::from(meta.ino()),
        size: meta.size(),
        mtime_ns: i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec()),
    })
}

#[cfg(windows)]
fn native_file_stamp(_meta: &fs::Metadata) -> io::Result<FileStamp> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Windows stable file identity requires the existing handle-based seam",
    ))
}

#[cfg(not(any(unix, windows)))]
fn native_file_stamp(_meta: &fs::Metadata) -> io::Result<FileStamp> {
    compile_error!("Ferun requires Unix or Windows for file identity");
}

/// Remove trailing separators and `.` components without following symlinks.
fn normalize_stat_path(path: &Path) -> PathBuf {
    path.components()
        .filter(|component| !matches!(component, Component::CurDir))
        .collect()
}

fn require_directory_metadata(meta: &fs::Metadata) -> io::Result<()> {
    if meta.file_type().is_symlink() || is_reparse(meta) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is a symlink or reparse point",
        ));
    }
    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a directory",
        ));
    }
    Ok(())
}

fn require_regular_file_metadata(meta: &fs::Metadata) -> io::Result<()> {
    if meta.file_type().is_symlink() || is_reparse(meta) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is a symlink or reparse point",
        ));
    }
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a regular file",
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn is_reparse(meta: &fs::Metadata) -> bool {
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    use std::os::windows::fs::MetadataExt;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse(_meta: &fs::Metadata) -> bool {
    false
}

/// Exact environment observed for a producer invocation.
///
/// The full map is replayed for Cargo. Revalidation compares the relevant
/// subset only, so unrelated variables do not destabilise a proof.
#[derive(Clone, PartialEq, Eq)]
pub struct EnvironmentSnapshot {
    vars: BTreeMap<OsString, OsString>,
}

impl EnvironmentSnapshot {
    /// Observe the current process environment exactly.
    #[must_use]
    pub fn observe() -> Self {
        Self {
            vars: std::env::vars_os().collect(),
        }
    }

    /// Construct an exact snapshot from pairs, rejecting duplicate keys.
    #[cfg(test)]
    pub(crate) fn from_pairs<I, K, V>(pairs: I) -> Result<Self, ScopeError>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<OsString>,
        V: Into<OsString>,
    {
        let mut vars = BTreeMap::new();
        for (key, value) in pairs {
            let key = key.into();
            if vars.insert(key.clone(), value.into()).is_some() {
                return Err(ScopeError::DuplicateEnvironment {
                    key: key.to_string_lossy().into_owned(),
                });
            }
        }
        Ok(Self { vars })
    }

    /// Replace one key in a test/integration snapshot.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with(mut self, key: impl Into<OsString>, value: impl Into<OsString>) -> Self {
        self.vars.insert(key.into(), value.into());
        self
    }

    /// Remove one key from a test/integration snapshot.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn without(mut self, key: impl AsRef<OsStr>) -> Self {
        self.vars.remove(key.as_ref());
        self
    }

    /// One environment value.
    #[must_use]
    pub fn get(&self, key: impl AsRef<OsStr>) -> Option<&OsStr> {
        self.vars.get(key.as_ref()).map(OsString::as_os_str)
    }

    /// Iterate over the exact replayed environment.
    pub fn iter(&self) -> impl Iterator<Item = (&OsStr, &OsStr)> {
        self.vars
            .iter()
            .map(|(key, value)| (key.as_os_str(), value.as_os_str()))
    }

    /// Relevant keys with exact presence/value. Keys are uppercased so Windows'
    /// case-insensitive environment behaves consistently.
    fn relevant_subset(&self) -> BTreeMap<String, Option<OsString>> {
        let mut relevant = BTreeMap::new();
        for (key, value) in &self.vars {
            let upper = key.to_string_lossy().to_ascii_uppercase();
            if is_relevant_environment_key(&upper) {
                relevant.insert(upper, Some(value.clone()));
            }
        }
        relevant
    }

    fn digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        for (key, value) in self.relevant_subset() {
            hasher.update(key.as_bytes());
            hasher.update(&[0]);
            match value {
                Some(value) => {
                    hasher.update(&[1]);
                    hasher.update(value.as_encoded_bytes());
                }
                None => {
                    hasher.update(&[0]);
                }
            }
            hasher.update(&[0xff]);
        }
        *hasher.finalize().as_bytes()
    }
}

impl fmt::Debug for EnvironmentSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let keys: Vec<&OsStr> = self.vars.keys().map(OsString::as_os_str).collect();
        f.debug_struct("EnvironmentSnapshot")
            .field("keys", &keys)
            .finish()
    }
}

fn is_relevant_environment_key(upper: &str) -> bool {
    RELEVANT_ENV_EXACT.contains(&upper)
        || upper.starts_with("CARGO_")
        || upper.starts_with("RUSTUP_")
}

/// A caller-selected, trusted observed producer invocation.
///
/// The public constructor observes the current ambient environment exactly.
/// The crate-private exact constructor exists so integration tests and the
/// future core can carry a previously observed snapshot without mutating
/// process-global environment state.
#[derive(Clone)]
pub struct CargoInvocation {
    program: PathBuf,
    cwd: PathBuf,
    args: Vec<OsString>,
    environment: EnvironmentSnapshot,
    seed_probe_environment: Option<EnvironmentSnapshot>,
    metadata_filter_platforms: Vec<OsString>,
    observed_from_ambient: bool,
}

impl CargoInvocation {
    /// Observe a default producer invocation with the current environment.
    ///
    /// No producer arguments are accepted here; this represents default
    /// manifest discovery from `cwd`.
    pub fn observe(
        program: impl Into<PathBuf>,
        cwd: impl Into<PathBuf>,
    ) -> Result<Self, ScopeError> {
        Self::build(
            program.into(),
            cwd.into(),
            Vec::new(),
            EnvironmentSnapshot::observe(),
            true,
        )
    }

    /// Exact observed invocation for tests and future core integration.
    #[cfg(test)]
    pub(crate) fn from_exact(
        program: impl Into<PathBuf>,
        cwd: impl Into<PathBuf>,
        args: Vec<OsString>,
        environment: EnvironmentSnapshot,
    ) -> Result<Self, ScopeError> {
        Self::build(program.into(), cwd.into(), args, environment, false)
    }

    fn build(
        program: PathBuf,
        cwd: PathBuf,
        args: Vec<OsString>,
        environment: EnvironmentSnapshot,
        observed_from_ambient: bool,
    ) -> Result<Self, ScopeError> {
        let program = validate_invocation_path("program", &program)?;
        let cwd = validate_invocation_path("cwd", &cwd)?;
        validate_environment(&environment)?;
        validate_producer_args(&args)?;
        Ok(Self {
            program,
            cwd,
            args,
            environment,
            seed_probe_environment: None,
            metadata_filter_platforms: Vec::new(),
            observed_from_ambient,
        })
    }

    /// Absolute Cargo executable path.
    #[must_use]
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// Absolute effective working directory.
    #[must_use]
    pub fn cwd(&self) -> &Path {
        &self.cwd
    }

    /// Producer arguments carried by the observation. This release refuses
    /// manifest/config/directory-override arguments, so this is usually empty.
    #[must_use]
    pub fn args(&self) -> &[OsString] {
        &self.args
    }

    /// Original observed environment, before any seed-only pins.
    #[must_use]
    pub fn environment(&self) -> &EnvironmentSnapshot {
        &self.environment
    }

    /// Seed has validated these executable paths and refused conflicting
    /// selectors. Keep the original observation for ambient revalidation.
    #[cfg(target_os = "macos")]
    pub(crate) fn with_seed_probe_tools(mut self, rustc: &Path, rustdoc: Option<&Path>) -> Self {
        let mut replay = self.environment.clone();
        replay.vars.insert("RUSTC".into(), rustc.as_os_str().into());
        if let Some(rustdoc) = rustdoc {
            replay
                .vars
                .insert("RUSTDOC".into(), rustdoc.as_os_str().into());
        }
        replay
            .vars
            .insert("CARGO_CACHE_RUSTC_INFO".into(), "0".into());
        self.seed_probe_environment = Some(replay);
        self
    }

    pub(crate) fn probe_environment(&self) -> &EnvironmentSnapshot {
        self.seed_probe_environment
            .as_ref()
            .unwrap_or(&self.environment)
    }

    /// Pin the repeatable `--filter-platform` set used by every metadata call.
    ///
    /// Seed derives these from its verified rustc and the donor target. Other
    /// callers keep an empty set, preserving their existing metadata arguments.
    #[cfg(target_os = "macos")]
    pub(crate) fn with_metadata_filter_platforms(
        mut self,
        platforms: impl IntoIterator<Item = String>,
    ) -> Self {
        self.metadata_filter_platforms = platforms.into_iter().map(OsString::from).collect();
        self
    }

    /// Exact metadata arguments with the pinned platform filters appended.
    pub(crate) fn metadata_args(&self, base: &[&str]) -> Vec<OsString> {
        let mut args = base.iter().map(OsString::from).collect::<Vec<_>>();
        for platform in &self.metadata_filter_platforms {
            args.push(OsString::from("--filter-platform"));
            args.push(platform.clone());
        }
        args
    }

    /// Whether this invocation was observed from the current ambient process.
    #[must_use]
    pub fn observed_from_ambient(&self) -> bool {
        self.observed_from_ambient
    }
}

/// Accept only Cargo's own `cargo <semver> ...` identity line and preserve its
/// exact trimmed spelling for later equality checks.
fn parse_cargo_version(stdout: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(stdout);
    let text = text.trim();
    text.starts_with("cargo ").then(|| text.to_owned())
}

/// The exact `cargo --version` identity token from real Cargo stdout, or
/// `None` when `stdout` is not Cargo's own identity line. This is the same
/// authority the seed gate uses.
fn cargo_identity_token(stdout: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(stdout).ok()?;
    text.trim()
        .strip_prefix("cargo ")?
        .split_whitespace()
        .next()
        .filter(|token| !token.is_empty())
}

/// Extract the exact host triple from `rustc -vV` output. The first
/// non-empty `host:` value is authoritative; a missing or empty value is not
/// guessed from the build target or platform.
#[cfg(target_os = "macos")]
fn parse_rustc_host(version: &str) -> Option<String> {
    version
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .map(str::trim)
        .filter(|host| !host.is_empty())
        .map(str::to_owned)
}

/// Discover the host triple and the built-in cross-target directories that
/// actually exist immediately under the canonical donor target root.
///
/// The caller must pass the exact rustc selected for the Cargo invocation. The
/// host is always first and the remaining triples are a stable sorted,
/// deduplicated intersection with `rustc --print target-list`. A directory is
/// considered only when it is an immediate real directory: symlinks, files and
/// custom target JSON spellings not reported by rustc are ignored rather than
/// guessed.
#[cfg(target_os = "macos")]
pub(crate) fn metadata_filter_platforms(
    rustc: &Path,
    environment: &EnvironmentSnapshot,
    target_root: &Path,
) -> Result<Vec<String>, String> {
    let version = run_rustc(rustc, environment, &["-vV"])?;
    if !version.starts_with("rustc ") {
        return Err(format!(
            "rustc {} -vV did not identify rustc: {}",
            rustc.display(),
            truncate(&version, 1024)
        ));
    }
    let host = parse_rustc_host(&version).ok_or_else(|| {
        format!(
            "rustc {} -vV did not report a host target triple; observed output:\n{}",
            rustc.display(),
            truncate(&version, 1024)
        )
    })?;
    let target_list = run_rustc(rustc, environment, &["--print", "target-list"])?;
    let builtins: BTreeSet<&str> = target_list
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if !builtins.contains(host.as_str()) {
        return Err(format!(
            "rustc {} reported host {host} outside its built-in target list",
            rustc.display()
        ));
    }

    let entries = match fs::read_dir(target_root) {
        Ok(entries) => entries,
        // Tests and callers that have not built a donor yet still get the
        // required host filter. Production seeds already proved the donor
        // target exists before this call.
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(vec![host]);
        }
        Err(error) => {
            return Err(format!(
                "cannot read donor target root {} for supported target directories: {error}",
                target_root.display()
            ));
        }
    };
    let mut triples = BTreeSet::new();
    for entry in entries {
        let entry = entry.map_err(|error| {
            format!(
                "cannot read an entry in donor target root {}: {error}",
                target_root.display()
            )
        })?;
        let file_type = entry.file_type().map_err(|error| {
            format!(
                "cannot inspect donor target entry {}: {error}",
                entry.path().display()
            )
        })?;
        // `DirEntry::file_type` does not follow symlinks. This deliberately
        // excludes symlinked platform directories.
        if !file_type.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if name != host && builtins.contains(name.as_str()) {
            triples.insert(name);
        }
    }

    let mut platforms = vec![host];
    platforms.extend(triples);
    Ok(platforms)
}

/// The Cargo home inferable from an invocation's environment.
///
/// `None` means the path is unavailable to diagnostics, not that Cargo has no
/// home directory.
pub(crate) fn effective_cargo_home(
    environment: &EnvironmentSnapshot,
    cwd: &Path,
) -> Option<PathBuf> {
    effective_cargo_home_from(|key| environment.get(key).map(OsStr::to_os_string), cwd)
}

/// Shared Cargo-compatible home resolution for metadata diagnostics and the
/// installed hook child.
///
/// An empty `CARGO_HOME` is ignored. A relative value is joined to the process
/// working directory. The default uses `USERPROFILE` on Windows and `HOME`
/// elsewhere. Without a nonempty `USERPROFILE`, Cargo queries the Windows
/// profile API; this environment-only diagnostic returns `None` rather than
/// guessing from `HOMEDRIVE`/`HOMEPATH`. Known path spelling is preserved.
pub(crate) fn effective_cargo_home_from(
    mut get: impl FnMut(&str) -> Option<OsString>,
    cwd: &Path,
) -> Option<PathBuf> {
    if let Some(value) = get("CARGO_HOME").filter(|value| !value.is_empty()) {
        let path = PathBuf::from(value);
        return Some(if path.is_absolute() {
            path
        } else {
            cwd.join(path)
        });
    }

    #[cfg(windows)]
    let home = get("USERPROFILE")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    #[cfg(not(windows))]
    let home = get("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);

    let home = home?;
    let home = if home.is_absolute() {
        home
    } else {
        cwd.join(home)
    };
    Some(home.join(".cargo"))
}

#[cfg(target_os = "macos")]
fn run_rustc(
    rustc: &Path,
    environment: &EnvironmentSnapshot,
    args: &[&str],
) -> Result<String, String> {
    let mut command = Command::new(rustc);
    command
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command.env_clear();
    for (key, value) in environment.iter() {
        command.env(key, value);
    }
    let output = command.output().map_err(|error| {
        format!(
            "cannot run rustc {} {}: {error}",
            rustc.display(),
            args.join(" ")
        )
    })?;
    if !output.status.success() {
        return Err(format!(
            "rustc {} {} failed ({}): {}",
            rustc.display(),
            args.join(" "),
            output.status,
            truncate(&String::from_utf8_lossy(&output.stderr), MAX_STDERR_BYTES)
        ));
    }
    String::from_utf8(output.stdout).map_err(|error| {
        format!(
            "rustc {} {} output is not UTF-8: {error}",
            rustc.display(),
            args.join(" ")
        )
    })
}

impl fmt::Debug for CargoInvocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let keys: Vec<&OsStr> = self
            .environment
            .vars
            .keys()
            .map(OsString::as_os_str)
            .collect();
        f.debug_struct("CargoInvocation")
            .field("program", &self.program)
            .field("cwd", &self.cwd)
            .field("args", &self.args)
            .field("env_keys", &keys)
            .field("observed_from_ambient", &self.observed_from_ambient)
            .finish()
    }
}

/// Request for a scope proof.
#[derive(Clone, Debug)]
pub struct ScopeRequest<'a> {
    /// Discovered Cargo target root. The caller is responsible for trusting it
    /// and for verifying it is a direct, already-tagged Cargo target. This
    /// module revalidates that it is a real directory and binds its identity.
    pub target_root: &'a Path,
    /// Exact producer invocation.
    pub invocation: &'a CargoInvocation,
}

/// Public proof entry point.
///
/// On Windows the default path fails closed because stable handle-based file
/// identity is not available here. Use the crate-private source hooks from a
/// Windows integration that has the existing seam.
pub fn prove(request: &ScopeRequest<'_>) -> Result<ScopeProof, ScopeError> {
    #[cfg(windows)]
    {
        let _ = request;
        Err(ScopeError::UnsupportedPlatform {
            reason: "Windows default scope proof fails closed; inject the existing handle-based identity seam"
                .into(),
        })
    }
    #[cfg(not(windows))]
    {
        prove_with_sources(request, default_directory_identity, default_file_stamp)
    }
}

/// Proof with caller-supplied native identity sources.
///
/// This is the crate-private seam for the existing Unix/Windows stat
/// implementation. The source must return real native identities and stable
/// file stamps; this module still performs all no-follow and binding checks.
pub(crate) fn prove_with_sources<D, F>(
    request: &ScopeRequest<'_>,
    directory_identity: D,
    file_stamp: F,
) -> Result<ScopeProof, ScopeError>
where
    D: Fn(&Path) -> io::Result<DirectoryIdentity>,
    F: Fn(&Path) -> io::Result<FileStamp>,
{
    let invocation = request.invocation;
    let target_root = validate_existing_directory(request.target_root)?;
    let target_root_identity = map_io(directory_identity(&target_root))?;
    let cwd = validate_existing_directory(&invocation.cwd)?;
    let cwd_identity = map_io(directory_identity(&cwd))?;
    validate_executable(&invocation.program)?;
    verify_observed_environment(invocation)?;

    let pre_config = config_inputs(&cwd, &invocation.environment, None, &file_stamp)?;
    let (facts, program_stamp, program_version) =
        run_metadata_checked(invocation, &file_stamp, None)?;
    let verified = verify_facts_with_sources(
        &facts,
        &target_root,
        target_root_identity,
        &directory_identity,
    )?;

    let pre_config_after = config_inputs(&cwd, &invocation.environment, None, &file_stamp)?;
    if pre_config != pre_config_after {
        return Err(ScopeError::ConfigChanged {
            reason: "Cargo/workspace configuration changed during metadata".into(),
        });
    }
    let config_inputs = config_inputs(
        &cwd,
        &invocation.environment,
        Some(&verified.workspace_root),
        &file_stamp,
    )?;
    for input in &pre_config {
        if !config_inputs
            .iter()
            .any(|candidate| candidate.path == input.path && candidate.stamp == input.stamp)
        {
            return Err(ScopeError::ConfigChanged {
                reason: format!(
                    "Cargo configuration changed during metadata: {}",
                    input.path.display()
                ),
            });
        }
    }

    // Re-observe the directories after execution; a replacement or redirect
    // during the metadata call refuses the proof.
    let target_after = validate_existing_directory(&target_root)?;
    if map_io(directory_identity(&target_after))? != target_root_identity {
        return Err(ScopeError::RevalidationFailed {
            reason: "target root identity changed during metadata".into(),
        });
    }
    let cwd_after = validate_existing_directory(&cwd)?;
    if map_io(directory_identity(&cwd_after))? != cwd_identity {
        return Err(ScopeError::RevalidationFailed {
            reason: "working directory identity changed during metadata".into(),
        });
    }

    Ok(ScopeProof {
        target_root,
        target_root_identity,
        target_directory: verified.target_directory,
        target_directory_identity: verified.target_directory_identity,
        build_directory: verified.build_directory,
        build_directory_identity: verified.build_directory_identity,
        workspace_root: verified.workspace_root,
        workspace_root_identity: verified.workspace_root_identity,
        cwd_identity,
        invocation: invocation.clone(),
        program_stamp,
        program_version,
        config_inputs,
        metadata_version: facts.version,
        observed_at: SystemTime::now(),
    })
}

fn default_directory_identity(path: &Path) -> io::Result<DirectoryIdentity> {
    DirectoryIdentity::of_dir(path)
}

fn default_file_stamp(path: &Path) -> io::Result<FileStamp> {
    FileStamp::of_file(path)
}

fn map_io<T>(result: io::Result<T>) -> Result<T, ScopeError> {
    result.map_err(ScopeError::Io)
}

/// Positive proof. The proof is binding evidence only; it is not mutation
/// approval. See [`ScopeProof::revalidate_scope_only`].
#[derive(Clone, Debug)]
#[must_use = "a scope proof is binding evidence; revalidate it and hold the actual Cargo locks before a write"]
pub struct ScopeProof {
    target_root: PathBuf,
    target_root_identity: DirectoryIdentity,
    target_directory: PathBuf,
    target_directory_identity: DirectoryIdentity,
    build_directory: PathBuf,
    build_directory_identity: DirectoryIdentity,
    workspace_root: PathBuf,
    workspace_root_identity: DirectoryIdentity,
    cwd_identity: DirectoryIdentity,
    invocation: CargoInvocation,
    program_stamp: FileStamp,
    program_version: String,
    config_inputs: Vec<ConfigInput>,
    metadata_version: u64,
    observed_at: SystemTime,
}

impl ScopeProof {
    /// Discovered target root, normalized without trailing separators.
    #[must_use]
    pub fn target_root(&self) -> &Path {
        &self.target_root
    }

    /// `target_directory` reported by Cargo metadata.
    #[must_use]
    pub fn target_directory(&self) -> &Path {
        &self.target_directory
    }

    /// `build_directory` reported by Cargo metadata.
    #[must_use]
    pub fn build_directory(&self) -> &Path {
        &self.build_directory
    }

    /// Workspace root reported by Cargo metadata.
    #[must_use]
    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    /// Native identity of the discovered target root.
    #[must_use]
    pub fn target_root_identity(&self) -> DirectoryIdentity {
        self.target_root_identity
    }

    /// Native identity of `target_directory`.
    #[must_use]
    pub fn target_directory_identity(&self) -> DirectoryIdentity {
        self.target_directory_identity
    }

    /// Native identity of `build_directory`.
    #[must_use]
    pub fn build_directory_identity(&self) -> DirectoryIdentity {
        self.build_directory_identity
    }

    /// Exact invocation used to obtain this proof.
    #[must_use]
    pub fn invocation(&self) -> &CargoInvocation {
        &self.invocation
    }

    /// Metadata format version (always `1`).
    #[must_use]
    pub fn metadata_version(&self) -> u64 {
        self.metadata_version
    }

    /// Time this proof was observed.
    #[must_use]
    pub fn observed_at(&self) -> SystemTime {
        self.observed_at
    }

    /// Immutable binding inputs for future core/lock integration.
    #[must_use]
    pub fn binding(&self) -> ScopeBinding {
        ScopeBinding {
            target_root: self.target_root.clone(),
            target_directory: self.target_directory.clone(),
            build_directory: self.build_directory.clone(),
            workspace_root: self.workspace_root.clone(),
            cwd: self.invocation.cwd.clone(),
            target_root_identity: self.target_root_identity,
            target_directory_identity: self.target_directory_identity,
            build_directory_identity: self.build_directory_identity,
            workspace_root_identity: self.workspace_root_identity,
            executable: self.program_stamp,
            environment_digest: self.invocation.environment.digest(),
            config_digest: config_digest(&self.config_inputs),
            metadata_version: self.metadata_version,
        }
    }

    /// Re-run the exact observed invocation and scope checks for one profile.
    ///
    /// This is **scope-only** evidence, not mutation approval. A future core
    /// must acquire and continuously hold the actual Cargo profile locks for
    /// `profile_root` and the same target, then compare the returned profile
    /// identity to the held lock before any write.
    pub fn revalidate_scope_only(
        &self,
        profile_root: &Path,
    ) -> Result<ScopeRevalidation, ScopeError> {
        #[cfg(windows)]
        {
            let _ = profile_root;
            Err(ScopeError::UnsupportedPlatform {
                reason: "Windows default scope revalidation fails closed; inject the existing handle-based identity seam"
                    .into(),
            })
        }
        #[cfg(not(windows))]
        {
            self.revalidate_with_sources(
                profile_root,
                default_directory_identity,
                default_file_stamp,
            )
        }
    }

    /// Crate-private revalidation with supplied native identity sources.
    pub(crate) fn revalidate_with_sources<D, F>(
        &self,
        profile_root: &Path,
        directory_identity: D,
        file_stamp: F,
    ) -> Result<ScopeRevalidation, ScopeError>
    where
        D: Fn(&Path) -> io::Result<DirectoryIdentity>,
        F: Fn(&Path) -> io::Result<FileStamp>,
    {
        let profile_root = validate_existing_directory(profile_root)?;
        if profile_root == self.target_root || !profile_is_under(&profile_root, &self.target_root) {
            return Err(ScopeError::ProfileOutsideTarget {
                profile: profile_root,
                target_root: self.target_root.clone(),
            });
        }
        let profile_identity = map_io(directory_identity(&profile_root))?;

        // Relevant ambient settings must still equal the observed snapshot.
        verify_observed_environment(&self.invocation)?;

        let cwd = validate_existing_directory(&self.invocation.cwd)?;
        if map_io(directory_identity(&cwd))? != self.cwd_identity {
            return Err(ScopeError::RevalidationFailed {
                reason: "working directory identity changed".into(),
            });
        }
        let target_root = validate_existing_directory(&self.target_root)?;
        if map_io(directory_identity(&target_root))? != self.target_root_identity {
            return Err(ScopeError::RevalidationFailed {
                reason: "target root identity changed".into(),
            });
        }
        let workspace_root = validate_existing_directory(&self.workspace_root)?;
        if map_io(directory_identity(&workspace_root))? != self.workspace_root_identity {
            return Err(ScopeError::RevalidationFailed {
                reason: "workspace root identity changed".into(),
            });
        }

        let config_before = config_inputs(
            &self.invocation.cwd,
            &self.invocation.environment,
            Some(&self.workspace_root),
            &file_stamp,
        )?;
        if config_before != self.config_inputs {
            return Err(ScopeError::ConfigChanged {
                reason: "Cargo/workspace configuration changed before revalidation".into(),
            });
        }

        let (facts, _, _) = run_metadata_checked(
            &self.invocation,
            &file_stamp,
            Some(ExecutableExpectation {
                stamp: self.program_stamp,
                version: Some(&self.program_version),
            }),
        )?;
        let verified = verify_facts_with_sources(
            &facts,
            &self.target_root,
            self.target_root_identity,
            &directory_identity,
        )?;

        if verified.target_directory != self.target_directory {
            return Err(ScopeError::RevalidationFailed {
                reason: "target_directory path changed".into(),
            });
        }
        if verified.target_directory_identity != self.target_directory_identity {
            return Err(ScopeError::RevalidationFailed {
                reason: "target_directory identity changed".into(),
            });
        }
        if verified.build_directory != self.build_directory {
            return Err(ScopeError::RevalidationFailed {
                reason: "build_directory path changed".into(),
            });
        }
        if verified.build_directory_identity != self.build_directory_identity {
            return Err(ScopeError::RevalidationFailed {
                reason: "build_directory identity changed".into(),
            });
        }
        if verified.workspace_root != self.workspace_root {
            return Err(ScopeError::RevalidationFailed {
                reason: "workspace root path changed".into(),
            });
        }
        if verified.workspace_root_identity != self.workspace_root_identity {
            return Err(ScopeError::RevalidationFailed {
                reason: "workspace root identity changed".into(),
            });
        }
        if facts.version != self.metadata_version {
            return Err(ScopeError::RevalidationFailed {
                reason: "metadata format version changed".into(),
            });
        }

        let config_after = config_inputs(
            &self.invocation.cwd,
            &self.invocation.environment,
            Some(&self.workspace_root),
            &file_stamp,
        )?;
        if config_after != self.config_inputs {
            return Err(ScopeError::ConfigChanged {
                reason: "Cargo/workspace configuration changed during revalidation".into(),
            });
        }

        // Re-observe the directories after execution.
        let cwd_after = validate_existing_directory(&self.invocation.cwd)?;
        if map_io(directory_identity(&cwd_after))? != self.cwd_identity {
            return Err(ScopeError::RevalidationFailed {
                reason: "working directory identity changed during revalidation".into(),
            });
        }
        let target_after = validate_existing_directory(&self.target_root)?;
        if map_io(directory_identity(&target_after))? != self.target_root_identity {
            return Err(ScopeError::RevalidationFailed {
                reason: "target root identity changed during revalidation".into(),
            });
        }

        Ok(ScopeRevalidation {
            binding: self.binding(),
            profile_root,
            profile_identity,
            observed_at: SystemTime::now(),
        })
    }

    /// Revalidate only the non-Cargo inputs bound by this proof.
    ///
    /// This is the lock-first integration seam: a caller that obtained the
    /// proof while already holding the exact Cargo profile locks can recheck
    /// the environment snapshot, executable stamp, working/target/workspace
    /// directory identities, and Cargo/workspace configuration without running
    /// a second `cargo metadata`. A second invocation could self-lock against
    /// the held profile and is deliberately not part of this path. The initial
    /// metadata proof must still have been obtained under those held locks;
    /// this method never replaces it and is not mutation approval by itself.
    pub(crate) fn revalidate_static_binding(&self) -> Result<(), ScopeError> {
        #[cfg(windows)]
        {
            Err(ScopeError::UnsupportedPlatform {
                reason: "Windows default static scope revalidation fails closed; inject the existing handle-based identity seam"
                    .into(),
            })
        }
        #[cfg(not(windows))]
        {
            self.revalidate_static_with_sources(default_directory_identity, default_file_stamp)
        }
    }

    /// Crate-private static revalidation with supplied native identity sources.
    ///
    /// No Cargo process is executed. The caller is responsible for holding the
    /// exact profile locks that the original proof was observed under.
    pub(crate) fn revalidate_static_with_sources<D, F>(
        &self,
        directory_identity: D,
        file_stamp: F,
    ) -> Result<(), ScopeError>
    where
        D: Fn(&Path) -> io::Result<DirectoryIdentity>,
        F: Fn(&Path) -> io::Result<FileStamp>,
    {
        // Relevant ambient settings must still equal the observed snapshot.
        verify_observed_environment(&self.invocation)?;

        let cwd = validate_existing_directory(&self.invocation.cwd)?;
        if map_io(directory_identity(&cwd))? != self.cwd_identity {
            return Err(ScopeError::RevalidationFailed {
                reason: "working directory identity changed".into(),
            });
        }
        let target_root = validate_existing_directory(&self.target_root)?;
        if map_io(directory_identity(&target_root))? != self.target_root_identity {
            return Err(ScopeError::RevalidationFailed {
                reason: "target root identity changed".into(),
            });
        }
        let workspace_root = validate_existing_directory(&self.workspace_root)?;
        if map_io(directory_identity(&workspace_root))? != self.workspace_root_identity {
            return Err(ScopeError::RevalidationFailed {
                reason: "workspace root identity changed".into(),
            });
        }

        validate_executable(&self.invocation.program)?;
        if map_io(file_stamp(&self.invocation.program))? != self.program_stamp {
            return Err(ScopeError::ExecutableChanged {
                reason: "Cargo executable identity/stamp changed".into(),
            });
        }

        for (reported, expected) in [
            (&self.target_directory, self.target_directory_identity),
            (&self.build_directory, self.build_directory_identity),
        ] {
            let reported = validate_existing_directory(reported.as_path())?;
            if map_io(directory_identity(&reported))? != expected {
                return Err(ScopeError::RevalidationFailed {
                    reason: format!(
                        "reported Cargo directory {} identity changed",
                        reported.display()
                    ),
                });
            }
        }

        let config_before = config_inputs(
            &self.invocation.cwd,
            &self.invocation.environment,
            Some(&self.workspace_root),
            &file_stamp,
        )?;
        if config_before != self.config_inputs {
            return Err(ScopeError::ConfigChanged {
                reason: "Cargo/workspace configuration changed before static revalidation".into(),
            });
        }
        let config_after = config_inputs(
            &self.invocation.cwd,
            &self.invocation.environment,
            Some(&self.workspace_root),
            &file_stamp,
        )?;
        if config_after != self.config_inputs {
            return Err(ScopeError::ConfigChanged {
                reason: "Cargo/workspace configuration changed during static revalidation".into(),
            });
        }

        // Re-observe the directories after the metadata-free checks so a
        // replacement during config stamping cannot pass this binding.
        let cwd_after = validate_existing_directory(&self.invocation.cwd)?;
        if map_io(directory_identity(&cwd_after))? != self.cwd_identity {
            return Err(ScopeError::RevalidationFailed {
                reason: "working directory identity changed during static revalidation".into(),
            });
        }
        let target_after = validate_existing_directory(&self.target_root)?;
        if map_io(directory_identity(&target_after))? != self.target_root_identity {
            return Err(ScopeError::RevalidationFailed {
                reason: "target root identity changed during static revalidation".into(),
            });
        }
        let workspace_after = validate_existing_directory(&self.workspace_root)?;
        if map_io(directory_identity(&workspace_after))? != self.workspace_root_identity {
            return Err(ScopeError::RevalidationFailed {
                reason: "workspace root identity changed during static revalidation".into(),
            });
        }
        Ok(())
    }

    /// Exact environment replayed for this proof.
    #[must_use]
    pub(crate) fn environment(&self) -> &EnvironmentSnapshot {
        self.invocation.environment()
    }

    /// Every bound Cargo/workspace configuration input and its exact bytes.
    ///
    /// Only a pre-existing regular file that is still byte-identical to its
    /// bound stamp can appear here; an absent input is skipped. A changed input
    /// fails before this is called.
    pub(crate) fn config_bytes(&self) -> io::Result<Vec<(&Path, Vec<u8>)>> {
        let mut bytes = Vec::new();
        for input in &self.config_inputs {
            let Some(stamp) = input.stamp else {
                continue;
            };
            let data = fs::read(&input.path)?;
            if FileStamp::of_file(&input.path)? != stamp {
                return Err(io::Error::other(format!(
                    "bound input {} changed",
                    input.path.display()
                )));
            }
            bytes.push((input.path.as_path(), data));
        }
        Ok(bytes)
    }

    /// Prove the live binding is exactly the metadata proof.
    ///
    /// Cargo itself would overwrite a changed `build.build-dir` from live
    /// configuration and a changed `[env]` value unless `force = false`; the
    /// proof never bound either, so a changed digest after metadata is refused
    /// here instead of being used as compiler evidence.
    pub(crate) fn ahead_of(&self) -> Result<(), ScopeError> {
        self.revalidate_static_binding()
    }
}

/// Immutable binding inputs exposed for future core/lock integration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeBinding {
    target_root: PathBuf,
    target_directory: PathBuf,
    build_directory: PathBuf,
    workspace_root: PathBuf,
    cwd: PathBuf,
    target_root_identity: DirectoryIdentity,
    target_directory_identity: DirectoryIdentity,
    build_directory_identity: DirectoryIdentity,
    workspace_root_identity: DirectoryIdentity,
    executable: FileStamp,
    environment_digest: [u8; 32],
    config_digest: [u8; 32],
    metadata_version: u64,
}

impl ScopeBinding {
    #[must_use]
    pub fn target_root(&self) -> &Path {
        &self.target_root
    }

    #[must_use]
    pub fn target_directory(&self) -> &Path {
        &self.target_directory
    }

    #[must_use]
    pub fn build_directory(&self) -> &Path {
        &self.build_directory
    }

    #[must_use]
    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    #[must_use]
    pub fn cwd(&self) -> &Path {
        &self.cwd
    }

    #[must_use]
    pub fn target_root_identity(&self) -> DirectoryIdentity {
        self.target_root_identity
    }

    #[must_use]
    pub fn target_directory_identity(&self) -> DirectoryIdentity {
        self.target_directory_identity
    }

    #[must_use]
    pub fn build_directory_identity(&self) -> DirectoryIdentity {
        self.build_directory_identity
    }

    #[must_use]
    pub fn workspace_root_identity(&self) -> DirectoryIdentity {
        self.workspace_root_identity
    }

    /// Stable executable stamp bound by the proof.
    #[must_use]
    pub fn executable(&self) -> FileStamp {
        self.executable
    }

    /// Digest of the relevant environment snapshot.
    #[must_use]
    pub fn environment_digest(&self) -> [u8; 32] {
        self.environment_digest
    }

    /// Digest of the bound Cargo/workspace config inputs.
    #[must_use]
    pub fn config_digest(&self) -> [u8; 32] {
        self.config_digest
    }

    #[must_use]
    pub fn metadata_version(&self) -> u64 {
        self.metadata_version
    }
}

/// Scope-only revalidation result. **Not mutation approval.**
///
/// The future core must hold the actual Cargo profile locks for
/// [`Self::profile_root`] and the same target, and must compare
/// [`Self::profile_identity`] to the held lock's profile.
#[derive(Clone, Debug)]
#[must_use = "scope revalidation is not mutation approval; hold the actual Cargo profile locks before a write"]
pub struct ScopeRevalidation {
    binding: ScopeBinding,
    profile_root: PathBuf,
    profile_identity: DirectoryIdentity,
    observed_at: SystemTime,
}

impl ScopeRevalidation {
    #[must_use]
    pub fn binding(&self) -> &ScopeBinding {
        &self.binding
    }

    #[must_use]
    pub fn profile_root(&self) -> &Path {
        &self.profile_root
    }

    #[must_use]
    pub fn profile_identity(&self) -> DirectoryIdentity {
        self.profile_identity
    }

    #[must_use]
    pub fn observed_at(&self) -> SystemTime {
        self.observed_at
    }
}

/// Structured report-only refusal.
#[derive(Debug)]
pub enum ScopeError {
    InvalidRequest {
        reason: String,
    },
    InvalidEnvironment {
        reason: String,
    },
    UnsupportedOverride {
        key: String,
    },
    UnsupportedInvocation {
        arg: String,
    },
    UnsupportedRustupSetting {
        key: String,
    },
    UnsupportedPlatform {
        reason: String,
    },
    DuplicateEnvironment {
        key: String,
    },
    CargoUnavailable {
        program: PathBuf,
        reason: String,
    },
    /// The Cargo binary identified itself with a version outside the exact
    /// stable supported list. Beta/prerelease and unknown stable releases are
    /// refused before metadata runs.
    UnsupportedCargoVersion {
        program: PathBuf,
        observed: String,
        supported: String,
    },
    CargoFailed {
        status: Option<std::process::ExitStatus>,
        stderr: String,
    },
    MalformedMetadata {
        reason: String,
    },
    MissingTargetDirectory,
    MissingBuildDirectory,
    RelativeDirectory {
        path: PathBuf,
    },
    NotDirectory {
        path: PathBuf,
    },
    SymlinkedDirectory {
        path: PathBuf,
    },
    SymlinkedConfig {
        path: PathBuf,
    },
    NotConfigFile {
        path: PathBuf,
    },
    ConfigUnavailable {
        reason: String,
    },
    /// Cargo configuration uses an `include` directive. A hidden included
    /// file could redefine `build.build-dir` after the proof, so this release
    /// refuses rather than claiming to bind an unobserved include graph.
    UnsupportedConfigInclude {
        path: PathBuf,
    },
    ConfigChanged {
        reason: String,
    },
    EnvironmentChanged {
        reason: String,
    },
    ExecutableChanged {
        reason: String,
    },
    CrossRoot {
        target_root: PathBuf,
        reported: PathBuf,
    },
    NotColocated {
        target_root: PathBuf,
        target_directory: PathBuf,
        build_directory: PathBuf,
    },
    ProfileOutsideTarget {
        profile: PathBuf,
        target_root: PathBuf,
    },
    RevalidationFailed {
        reason: String,
    },
    Io(io::Error),
}

impl ScopeError {
    /// Stable short reason code for reports and audits.
    #[must_use]
    pub fn reason_code(&self) -> &'static str {
        match self {
            Self::InvalidRequest { .. } => "invalid-request",
            Self::InvalidEnvironment { .. } => "invalid-environment",
            Self::UnsupportedOverride { .. } => "unsupported-directory-override",
            Self::UnsupportedInvocation { .. } => "unsupported-producer-argument",
            Self::UnsupportedRustupSetting { .. } => "unsupported-rustup-setting",
            Self::UnsupportedPlatform { .. } => "unsupported-platform-identity",
            Self::DuplicateEnvironment { .. } => "duplicate-environment-key",
            Self::CargoUnavailable { .. } => "cargo-unavailable",
            Self::UnsupportedCargoVersion { .. } => "unsupported-cargo-version",
            Self::CargoFailed { .. } => "cargo-metadata-failed",
            Self::MalformedMetadata { .. } => "malformed-metadata",
            Self::MissingTargetDirectory => "missing-target-directory",
            Self::MissingBuildDirectory => "missing-build-directory",
            Self::RelativeDirectory { .. } => "relative-or-unnormalized-directory",
            Self::NotDirectory { .. } => "not-a-directory",
            Self::SymlinkedDirectory { .. } => "symlinked-directory",
            Self::SymlinkedConfig { .. } => "symlinked-config",
            Self::NotConfigFile { .. } => "not-a-config-file",
            Self::ConfigUnavailable { .. } => "config-unavailable",
            Self::UnsupportedConfigInclude { .. } => "unsupported-config-include",
            Self::ConfigChanged { .. } => "config-changed",
            Self::EnvironmentChanged { .. } => "environment-changed",
            Self::ExecutableChanged { .. } => "executable-changed",
            Self::CrossRoot { .. } => "cross-root",
            Self::NotColocated { .. } => "not-colocated",
            Self::ProfileOutsideTarget { .. } => "profile-outside-target",
            Self::RevalidationFailed { .. } => "revalidation-failed",
            Self::Io(_) => "io-error",
        }
    }
}

impl fmt::Display for ScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest { reason } => write!(f, "invalid scope request: {reason}"),
            Self::InvalidEnvironment { reason } => write!(f, "invalid environment: {reason}"),
            Self::UnsupportedOverride { key } => write!(
                f,
                "explicit directory override {key} is not supported by this release"
            ),
            Self::UnsupportedInvocation { arg } => write!(
                f,
                "producer argument {arg} is not supported by the default-invocation scope proof"
            ),
            Self::UnsupportedRustupSetting { key } => {
                write!(
                    f,
                    "rustup setting {key} is not supported by the scope proof"
                )
            }
            Self::UnsupportedPlatform { reason } => write!(f, "unsupported platform: {reason}"),
            Self::DuplicateEnvironment { key } => {
                write!(f, "duplicate environment key: {key}")
            }
            Self::CargoUnavailable { program, reason } => {
                write!(
                    f,
                    "Cargo binary {} unavailable: {reason}",
                    program.display()
                )
            }
            Self::UnsupportedCargoVersion {
                program,
                observed,
                supported,
            } => write!(
                f,
                "Cargo binary {} is not a supported stable release: observed cargo {observed}; \
                 supported exact stable versions: {supported}",
                program.display()
            ),
            Self::CargoFailed { status, stderr } => {
                let status = status
                    .map(|status| status.to_string())
                    .unwrap_or_else(|| "no exit status".into());
                write!(f, "cargo metadata failed ({status}):\n{stderr}")
            }
            Self::MalformedMetadata { reason } => write!(f, "malformed metadata: {reason}"),
            Self::MissingTargetDirectory => write!(f, "missing target_directory in metadata"),
            Self::MissingBuildDirectory => write!(f, "missing build_directory in metadata"),
            Self::RelativeDirectory { path } => write!(
                f,
                "directory is relative or contains '..': {}",
                path.display()
            ),
            Self::NotDirectory { path } => {
                write!(f, "path is not a directory: {}", path.display())
            }
            Self::SymlinkedDirectory { path } => {
                write!(f, "path is a symlink or reparse point: {}", path.display())
            }
            Self::SymlinkedConfig { path } => {
                write!(
                    f,
                    "config file is a symlink or reparse point: {}",
                    path.display()
                )
            }
            Self::NotConfigFile { path } => {
                write!(f, "config path is not a regular file: {}", path.display())
            }
            Self::ConfigUnavailable { reason } => {
                write!(f, "Cargo configuration cannot be bound: {reason}")
            }
            Self::UnsupportedConfigInclude { path } => write!(
                f,
                "Cargo configuration include is not supported by the scope proof: {}",
                path.display()
            ),
            Self::ConfigChanged { reason } => write!(f, "Cargo/workspace config changed: {reason}"),
            Self::EnvironmentChanged { reason } => {
                write!(f, "relevant environment changed: {reason}")
            }
            Self::ExecutableChanged { reason } => {
                write!(f, "Cargo executable changed: {reason}")
            }
            Self::CrossRoot {
                target_root,
                reported,
            } => write!(
                f,
                "reported directory {} is on a different filesystem volume from target root {}",
                reported.display(),
                target_root.display()
            ),
            Self::NotColocated {
                target_root,
                target_directory,
                build_directory,
            } => write!(
                f,
                "target root {} is not co-located: target_directory={}, build_directory={}",
                target_root.display(),
                target_directory.display(),
                build_directory.display()
            ),
            Self::ProfileOutsideTarget {
                profile,
                target_root,
            } => write!(
                f,
                "profile {} is not inside target root {}",
                profile.display(),
                target_root.display()
            ),
            Self::RevalidationFailed { reason } => write!(f, "revalidation failed: {reason}"),
            Self::Io(error) => write!(f, "I/O error: {error}"),
        }
    }
}

impl std::error::Error for ScopeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for ScopeError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MetadataFacts {
    version: u64,
    workspace_root: PathBuf,
    target_directory: Option<PathBuf>,
    build_directory: Option<PathBuf>,
}

/// Metadata fields with Serde struct deserialization. Serde's struct
/// deserializer rejects duplicate known fields, so a duplicated
/// `build_directory` key cannot be silently last-wins.
#[derive(Deserialize)]
struct MetadataDocument {
    version: u64,
    workspace_root: PathBuf,
    #[serde(default)]
    target_directory: Option<PathBuf>,
    #[serde(default)]
    build_directory: Option<PathBuf>,
}

fn parse_metadata(stdout: &[u8]) -> Result<MetadataFacts, ScopeError> {
    // Serde structs also accept positional arrays; Cargo metadata must be an object.
    if stdout.trim_ascii_start().first() != Some(&b'{') {
        return Err(ScopeError::MalformedMetadata {
            reason: "expected a top-level JSON object".into(),
        });
    }
    let document: MetadataDocument =
        serde_json::from_slice(stdout).map_err(|error| ScopeError::MalformedMetadata {
            reason: error.to_string(),
        })?;
    if document.version != METADATA_VERSION {
        return Err(ScopeError::MalformedMetadata {
            reason: format!("unsupported metadata version {}", document.version),
        });
    }
    Ok(MetadataFacts {
        version: document.version,
        workspace_root: document.workspace_root,
        target_directory: document.target_directory,
        build_directory: document.build_directory,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct VerifiedScope {
    target_directory: PathBuf,
    target_directory_identity: DirectoryIdentity,
    build_directory: PathBuf,
    build_directory_identity: DirectoryIdentity,
    workspace_root: PathBuf,
    workspace_root_identity: DirectoryIdentity,
}

fn verify_facts_with_sources<D>(
    facts: &MetadataFacts,
    target_root: &Path,
    target_root_identity: DirectoryIdentity,
    directory_identity: &D,
) -> Result<VerifiedScope, ScopeError>
where
    D: Fn(&Path) -> io::Result<DirectoryIdentity>,
{
    let target_directory = facts
        .target_directory
        .as_deref()
        .ok_or(ScopeError::MissingTargetDirectory)?;
    let target_directory = validate_existing_directory(target_directory)?;
    let target_directory_identity = map_io(directory_identity(&target_directory))?;

    let build_directory = facts
        .build_directory
        .as_deref()
        .ok_or(ScopeError::MissingBuildDirectory)?;
    let build_directory = validate_existing_directory(build_directory)?;
    let build_directory_identity = map_io(directory_identity(&build_directory))?;

    let workspace_root = validate_existing_directory(&facts.workspace_root)?;
    let workspace_root_identity = map_io(directory_identity(&workspace_root))?;

    if target_directory_identity.volume != target_root_identity.volume {
        return Err(ScopeError::CrossRoot {
            target_root: target_root.to_path_buf(),
            reported: target_directory,
        });
    }
    if build_directory_identity.volume != target_root_identity.volume {
        return Err(ScopeError::CrossRoot {
            target_root: target_root.to_path_buf(),
            reported: build_directory,
        });
    }
    if target_directory_identity != target_root_identity
        || build_directory_identity != target_root_identity
    {
        return Err(ScopeError::NotColocated {
            target_root: target_root.to_path_buf(),
            target_directory,
            build_directory,
        });
    }

    Ok(VerifiedScope {
        target_directory,
        target_directory_identity,
        build_directory,
        build_directory_identity,
        workspace_root,
        workspace_root_identity,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ConfigInput {
    path: PathBuf,
    stamp: Option<FileStamp>,
}

fn config_digest(inputs: &[ConfigInput]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    for input in inputs {
        hasher.update(input.path.as_os_str().as_encoded_bytes());
        hasher.update(&[0]);
        match input.stamp {
            Some(stamp) => {
                hasher.update(&[1]);
                hasher.update(&stamp.volume.to_le_bytes());
                hasher.update(&stamp.file_id.to_le_bytes());
                hasher.update(&stamp.size.to_le_bytes());
                hasher.update(&stamp.mtime_ns.to_le_bytes());
            }
            None => {
                hasher.update(&[0]);
            }
        }
        hasher.update(&[0xff]);
    }
    *hasher.finalize().as_bytes()
}

fn config_inputs<F>(
    cwd: &Path,
    environment: &EnvironmentSnapshot,
    workspace_root: Option<&Path>,
    file_stamp: &F,
) -> Result<Vec<ConfigInput>, ScopeError>
where
    F: Fn(&Path) -> io::Result<FileStamp>,
{
    let config_paths = cargo_config_candidates(cwd, environment)?;
    let mut paths = config_paths.clone();
    if let Some(workspace_root) = workspace_root {
        for name in [
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            "rust-toolchain",
        ] {
            paths.push(workspace_root.join(name));
        }
    }
    paths.sort();
    paths.dedup();

    // An `include` can inject a new `build.build-dir` through a file that is
    // not in the stamped set. Reject it in every discovered Cargo config path
    // before metadata runs and again during static revalidation. This parses
    // the actual TOML config syntax rather than searching text. The check runs
    // after stamping so the parsed bytes are no older than the bound stamps;
    // a same-UID writer can still race parse/stamp/metadata, which the proof
    // does not claim to make atomic.
    let mut inputs = Vec::with_capacity(paths.len());
    for path in paths {
        let path = normalize_scope_path("config path", &path)?;
        let stamp = config_stamp(&path, file_stamp)?;
        inputs.push(ConfigInput { path, stamp });
    }
    reject_config_includes(&config_paths)?;
    Ok(inputs)
}

/// Cargo config candidates Cargo itself would consider: cargo-home files and
/// `.cargo/config[.toml]` at every ancestor of the observed working directory.
fn cargo_config_candidates(
    cwd: &Path,
    environment: &EnvironmentSnapshot,
) -> Result<Vec<PathBuf>, ScopeError> {
    let cargo_home = cargo_home(environment)?;
    let mut paths = Vec::new();
    for name in ["config.toml", "config"] {
        paths.push(cargo_home.join(name));
    }
    for ancestor in cwd.ancestors() {
        for name in [".cargo/config.toml", ".cargo/config"] {
            paths.push(ancestor.join(name));
        }
    }
    paths.sort();
    paths.dedup();
    Ok(paths)
}

/// Conservatively refuse Cargo's `include` directive in any discovered config
/// file. Cargo configs are TOML; parse the top-level table and reject an exact
/// `include` key. Text that merely contains the word `include` is accepted.
fn reject_config_includes(paths: &[PathBuf]) -> Result<(), ScopeError> {
    for path in paths {
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(ScopeError::Io(error)),
        };
        // `config_stamp` performs the canonical symlink/non-file rejection.
        if meta.file_type().is_symlink() || is_reparse(&meta) || !meta.is_file() {
            continue;
        }
        reject_untrusted_symlink_ancestors(path)?;
        let text = fs::read_to_string(path).map_err(|error| ScopeError::ConfigUnavailable {
            reason: format!(
                "cannot read Cargo config {} as UTF-8 TOML: {error}",
                path.display()
            ),
        })?;
        let value: toml::Value =
            toml::from_str(&text).map_err(|error| ScopeError::ConfigUnavailable {
                reason: format!(
                    "cannot parse Cargo config {} as TOML: {error}",
                    path.display()
                ),
            })?;
        let Some(table) = value.as_table() else {
            return Err(ScopeError::ConfigUnavailable {
                reason: format!("Cargo config {} is not a TOML table", path.display()),
            });
        };
        if table.contains_key("include") {
            return Err(ScopeError::UnsupportedConfigInclude {
                path: path.to_path_buf(),
            });
        }
    }
    Ok(())
}

fn config_stamp<F>(path: &Path, file_stamp: &F) -> Result<Option<FileStamp>, ScopeError>
where
    F: Fn(&Path) -> io::Result<FileStamp>,
{
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(ScopeError::Io(error)),
    };
    if meta.file_type().is_symlink() || is_reparse(&meta) {
        return Err(ScopeError::SymlinkedConfig {
            path: path.to_path_buf(),
        });
    }
    if !meta.is_file() {
        return Err(ScopeError::NotConfigFile {
            path: path.to_path_buf(),
        });
    }
    reject_untrusted_symlink_ancestors(path)?;
    Ok(Some(map_io(file_stamp(path))?))
}

fn cargo_home(environment: &EnvironmentSnapshot) -> Result<PathBuf, ScopeError> {
    if let Some(value) = environment.get("CARGO_HOME") {
        if value.is_empty() {
            return Err(ScopeError::InvalidEnvironment {
                reason: "CARGO_HOME is empty".into(),
            });
        }
        return validate_environment_path("CARGO_HOME", Path::new(value));
    }

    #[cfg(unix)]
    {
        if let Some(home) = environment.get("HOME") {
            if home.is_empty() {
                return Err(ScopeError::ConfigUnavailable {
                    reason: "HOME is empty and CARGO_HOME is unset".into(),
                });
            }
            let home = validate_environment_path("HOME", Path::new(home))?;
            return normalize_scope_path("CARGO_HOME", &home.join(".cargo"));
        }
    }

    #[cfg(windows)]
    {
        if let Some(profile) = environment.get("USERPROFILE") {
            if profile.is_empty() {
                return Err(ScopeError::ConfigUnavailable {
                    reason: "USERPROFILE is empty and CARGO_HOME is unset".into(),
                });
            }
            let profile = validate_environment_path("USERPROFILE", Path::new(profile))?;
            return normalize_scope_path("CARGO_HOME", &profile.join(".cargo"));
        }
        if let (Some(drive), Some(path)) =
            (environment.get("HOMEDRIVE"), environment.get("HOMEPATH"))
        {
            if drive.is_empty() || path.is_empty() {
                return Err(ScopeError::ConfigUnavailable {
                    reason: "HOMEDRIVE/HOMEPATH are empty and CARGO_HOME is unset".into(),
                });
            }
            let mut home = OsString::from(drive);
            home.push(path);
            let home = validate_environment_path("HOMEDRIVE/HOMEPATH", Path::new(&home))?;
            return normalize_scope_path("CARGO_HOME", &home.join(".cargo"));
        }
    }

    Err(ScopeError::ConfigUnavailable {
        reason: "cannot determine Cargo home; set an absolute CARGO_HOME".into(),
    })
}

fn validate_environment(environment: &EnvironmentSnapshot) -> Result<(), ScopeError> {
    for key in DIRECTORY_OVERRIDE_ENV {
        if let Some(value) = environment.get(key)
            && !value.is_empty()
        {
            return Err(ScopeError::UnsupportedOverride {
                key: key.to_owned(),
            });
        }
    }
    if let Some(value) = environment.get("CARGO_HOME") {
        if value.is_empty() {
            return Err(ScopeError::InvalidEnvironment {
                reason: "CARGO_HOME is empty".into(),
            });
        }
        validate_environment_path("CARGO_HOME", Path::new(value))?;
    }
    for key in RUSTUP_SETTING_ENV {
        if let Some(value) = environment.get(key)
            && !value.is_empty()
        {
            return Err(ScopeError::UnsupportedRustupSetting {
                key: key.to_owned(),
            });
        }
    }
    Ok(())
}

fn validate_environment_path(role: &str, path: &Path) -> Result<PathBuf, ScopeError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(ScopeError::InvalidEnvironment {
            reason: format!(
                "{role} must be an absolute normalized path: {}",
                path.display()
            ),
        });
    }
    normalize_scope_path(role, path)
}

fn validate_producer_args(args: &[OsString]) -> Result<(), ScopeError> {
    for arg in args {
        let text = arg.to_string_lossy();
        let unsupported = text == "--manifest-path"
            || text.starts_with("--manifest-path=")
            || text == "--config"
            || text.starts_with("--config=")
            || text == "--target-dir"
            || text.starts_with("--target-dir=")
            || text == "--build-dir"
            || text.starts_with("--build-dir=")
            || text.starts_with("-Zbuild-dir");
        if unsupported {
            return Err(ScopeError::UnsupportedInvocation {
                arg: text.into_owned(),
            });
        }
    }
    Ok(())
}

fn validate_invocation_path(role: &str, path: &Path) -> Result<PathBuf, ScopeError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(ScopeError::InvalidRequest {
            reason: format!(
                "{role} must be an absolute normalized path: {}",
                path.display()
            ),
        });
    }
    normalize_scope_path(role, path)
}

fn normalize_scope_path(role: &str, path: &Path) -> Result<PathBuf, ScopeError> {
    if !path.is_absolute() {
        return Err(ScopeError::RelativeDirectory {
            path: path.to_path_buf(),
        });
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(ScopeError::RelativeDirectory {
            path: path.to_path_buf(),
        });
    }
    let normalized: PathBuf = path
        .components()
        .filter(|component| !matches!(component, Component::CurDir))
        .collect();
    if normalized.as_os_str().is_empty() {
        return Err(ScopeError::RelativeDirectory {
            path: path.to_path_buf(),
        });
    }
    let _ = role;
    Ok(normalized)
}

fn validate_existing_directory(path: &Path) -> Result<PathBuf, ScopeError> {
    let path = normalize_scope_path("directory", path)?;
    let meta = fs::symlink_metadata(&path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            ScopeError::NotDirectory { path: path.clone() }
        } else {
            ScopeError::Io(error)
        }
    })?;
    if meta.file_type().is_symlink() || is_reparse(&meta) {
        return Err(ScopeError::SymlinkedDirectory { path });
    }
    if !meta.is_dir() {
        return Err(ScopeError::NotDirectory { path });
    }
    reject_untrusted_symlink_ancestors(&path)?;
    Ok(path)
}

fn validate_executable(path: &Path) -> Result<PathBuf, ScopeError> {
    let path = normalize_scope_path("program", path)?;
    let meta = fs::symlink_metadata(&path).map_err(|error| ScopeError::CargoUnavailable {
        program: path.clone(),
        reason: format!("cannot stat: {error}"),
    })?;
    if meta.file_type().is_symlink() || is_reparse(&meta) {
        return Err(ScopeError::CargoUnavailable {
            program: path,
            reason: "program is a symlink or reparse point".into(),
        });
    }
    if !meta.is_file() {
        return Err(ScopeError::CargoUnavailable {
            program: path,
            reason: "program is not a regular file".into(),
        });
    }
    Ok(path)
}

fn reject_untrusted_symlink_ancestors(path: &Path) -> Result<(), ScopeError> {
    let mut trusted = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        trusted.push(cwd);
    }
    trusted.push(std::env::temp_dir());

    for ancestor in path.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        let meta = match fs::symlink_metadata(ancestor) {
            Ok(meta) => meta,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(ScopeError::Io(error)),
        };
        if (meta.file_type().is_symlink() || is_reparse(&meta))
            && !trusted.iter().any(|base| base.starts_with(ancestor))
        {
            return Err(ScopeError::SymlinkedDirectory {
                path: ancestor.to_path_buf(),
            });
        }
    }
    Ok(())
}

fn profile_is_under(profile: &Path, target_root: &Path) -> bool {
    if profile.starts_with(target_root) {
        return true;
    }
    match (fs::canonicalize(profile), fs::canonicalize(target_root)) {
        (Ok(profile), Ok(target_root)) => {
            profile != target_root && profile.starts_with(target_root)
        }
        _ => false,
    }
}

struct ExecutableExpectation<'a> {
    stamp: FileStamp,
    version: Option<&'a str>,
}

fn verify_observed_environment(invocation: &CargoInvocation) -> Result<(), ScopeError> {
    if !invocation.observed_from_ambient {
        return Ok(());
    }
    let current = EnvironmentSnapshot::observe();
    validate_environment(&current).map_err(|error| ScopeError::EnvironmentChanged {
        reason: error.to_string(),
    })?;
    if current.relevant_subset() != invocation.environment.relevant_subset()
        || (invocation.seed_probe_environment.is_some()
            && [
                "RUSTC",
                "RUSTDOC",
                "RUSTC_WRAPPER",
                "RUSTC_WORKSPACE_WRAPPER",
                "PATH",
            ]
            .iter()
            .any(|key| current.get(key) != invocation.environment.get(key)))
    {
        return Err(ScopeError::EnvironmentChanged {
            reason: "relevant ambient Cargo/rustup/home environment changed".into(),
        });
    }
    Ok(())
}

fn run_metadata_checked<F>(
    invocation: &CargoInvocation,
    file_stamp: &F,
    expected: Option<ExecutableExpectation<'_>>,
) -> Result<(MetadataFacts, FileStamp, String), ScopeError>
where
    F: Fn(&Path) -> io::Result<FileStamp>,
{
    // Reject a replaced/symlinked executable on every run, including
    // revalidation, before any native stamp source can follow it.
    validate_executable(&invocation.program)?;
    let stamp_before = map_io(file_stamp(&invocation.program))?;
    if let Some(expected) = &expected
        && stamp_before != expected.stamp
    {
        return Err(ScopeError::ExecutableChanged {
            reason: "Cargo executable identity/stamp changed".into(),
        });
    }

    let version_output = run_command(invocation, &[OsString::from("--version")])?;
    let stamp_after_version = map_io(file_stamp(&invocation.program))?;
    if stamp_after_version != stamp_before {
        return Err(ScopeError::ExecutableChanged {
            reason: "Cargo executable changed during --version".into(),
        });
    }
    if !version_output.status.success() {
        return Err(ScopeError::CargoUnavailable {
            program: invocation.program.clone(),
            reason: "--version exited unsuccessfully".into(),
        });
    }
    let Some(version_text) = parse_cargo_version(&version_output.stdout) else {
        return Err(ScopeError::CargoUnavailable {
            program: invocation.program.clone(),
            reason: format!(
                "--version did not identify Cargo: {}",
                truncate(&String::from_utf8_lossy(&version_output.stdout), 512)
            ),
        });
    };
    let observed = cargo_identity_token(&version_output.stdout).map(str::to_owned);
    if !observed
        .as_deref()
        .is_some_and(crate::cargo_version::is_supported_cargo_version)
    {
        return Err(ScopeError::UnsupportedCargoVersion {
            program: invocation.program.clone(),
            observed: observed.unwrap_or_else(|| "<unidentified>".to_owned()),
            supported: crate::cargo_version::supported_cargo_versions(),
        });
    }
    if let Some(expected) = &expected
        && let Some(version) = expected.version
        && version_text != version
    {
        return Err(ScopeError::ExecutableChanged {
            reason: "Cargo version changed".into(),
        });
    }

    let metadata_args = invocation.metadata_args(&METADATA_ARGS);
    let metadata_output = run_command(invocation, &metadata_args)?;
    let stamp_after_metadata = map_io(file_stamp(&invocation.program))?;
    if stamp_after_metadata != stamp_before {
        return Err(ScopeError::ExecutableChanged {
            reason: "Cargo executable changed during metadata".into(),
        });
    }
    if !metadata_output.status.success() {
        let mut stderr = truncate(
            &String::from_utf8_lossy(&metadata_output.stderr),
            MAX_STDERR_BYTES,
        );
        match effective_cargo_home(invocation.probe_environment(), &invocation.cwd) {
            Some(home) => {
                stderr.push_str(&format!("\neffective CARGO_HOME: {}", home.display()));
            }
            None => stderr.push_str("\neffective CARGO_HOME: unavailable"),
        }
        return Err(ScopeError::CargoFailed {
            status: Some(metadata_output.status),
            stderr,
        });
    }
    let facts = parse_metadata(&metadata_output.stdout)?;
    Ok((facts, stamp_before, version_text))
}

fn run_command(invocation: &CargoInvocation, args: &[OsString]) -> Result<Output, ScopeError> {
    let mut command = Command::new(&invocation.program);
    command
        .current_dir(&invocation.cwd)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command.env_clear();
    for (key, value) in invocation.probe_environment().iter() {
        command.env(key, value);
    }
    command
        .output()
        .map_err(|error| ScopeError::CargoUnavailable {
            program: invocation.program.clone(),
            reason: format!("spawn failed: {error}"),
        })
}

fn truncate(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_owned();
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}... <truncated>", &text[..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::fs;
    use tempfile::TempDir;

    const TAG: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";
    const HOSTED_METADATA: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/hosted-output/macos-26.6.1/cargo-metadata.json"
    ));
    #[cfg(target_os = "macos")]
    const HOSTED_RUSTC_VV: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/hosted-output/macos-26.6.1/rustc-vV.txt"
    ));
    const HOSTED_CARGO_VERSION: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/hosted-output/macos-26.6.1/cargo-version.txt"
    ));

    fn cargo_for_tests() -> Option<PathBuf> {
        let mut explicit = Vec::new();
        for key in ["FERUN_TEST_CARGO", "FERUN_FIXTURE_MODERN_CARGO", "CARGO"] {
            if let Some(path) = env::var_os(key) {
                explicit.push(PathBuf::from(path));
            }
        }
        let mut candidates = Vec::new();
        if let Some(path) = env::var_os("PATH") {
            candidates.extend(
                env::split_paths(&path)
                    .map(|directory| directory.join("cargo"))
                    .filter(|candidate| candidate.is_file()),
            );
        }
        let home = env::var_os("RUSTUP_HOME")
            .map(PathBuf::from)
            .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".rustup")))?;
        let entries = fs::read_dir(home.join("toolchains")).ok()?;
        for entry in entries.flatten() {
            let cargo =
                entry
                    .path()
                    .join("bin")
                    .join(if cfg!(windows) { "cargo.exe" } else { "cargo" });
            if cargo.is_file() {
                candidates.push(cargo);
            }
        }
        candidates.sort();
        candidates.dedup();
        explicit.extend(candidates);
        explicit.dedup();
        explicit.into_iter().find(|candidate| {
            if !candidate.is_absolute() || !candidate.is_file() {
                return false;
            }
            let Ok(output) = Command::new(candidate).arg("--version").output() else {
                return false;
            };
            output.status.success()
                && crate::cargo_version::cargo_identity_version(&output.stdout)
                    .as_deref()
                    .is_some_and(crate::cargo_version::is_supported_cargo_version)
        })
    }

    fn clean_env() -> EnvironmentSnapshot {
        let mut environment = EnvironmentSnapshot::observe();
        for key in DIRECTORY_OVERRIDE_ENV {
            environment = environment.without(key);
        }
        for key in RUSTUP_SETTING_ENV {
            environment = environment.without(key);
        }
        environment
    }

    fn write_workspace(root: &Path) -> PathBuf {
        let ws = root.join("ws");
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"scope-probe\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(ws.join("src/main.rs"), "fn main() {}\n").unwrap();
        fs::write(ws.join("Cargo.lock"), "[workspace]\n").unwrap();
        ws
    }

    fn make_target(ws: &Path) -> PathBuf {
        let target = ws.join("target");
        fs::create_dir_all(target.join("debug/build/scope-probe/0123456789abcdef/out")).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), TAG).unwrap();
        for name in [".cargo-build-lock", ".cargo-lock", ".cargo-artifact-lock"] {
            fs::write(target.join("debug").join(name), b"").unwrap();
        }
        target
    }

    fn facts(ws: &Path, target: &Path, build: Option<&Path>) -> MetadataFacts {
        MetadataFacts {
            version: 1,
            workspace_root: ws.to_path_buf(),
            target_directory: Some(target.to_path_buf()),
            build_directory: build.map(Path::to_path_buf),
        }
    }

    fn invocation_for(cargo: &Path, ws: &Path) -> CargoInvocation {
        CargoInvocation::from_exact(cargo, ws, Vec::new(), clean_env()).unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn static_revalidation_checks_config_and_identity_without_running_cargo() {
        let dir = TempDir::new().unwrap();
        let ws = write_workspace(dir.path());
        let target = make_target(&ws);
        let program = std::env::current_exe().unwrap();
        let environment = clean_env();
        let invocation =
            CargoInvocation::from_exact(&program, &ws, Vec::new(), environment).unwrap();
        let workspace_identity = DirectoryIdentity::of_dir(&ws).unwrap();
        let target_identity = DirectoryIdentity::of_dir(&target).unwrap();
        let config_inputs = config_inputs(
            &ws,
            invocation.environment(),
            Some(&ws),
            &default_file_stamp,
        )
        .unwrap();
        let proof = ScopeProof {
            target_root: target.clone(),
            target_root_identity: target_identity,
            target_directory: target.clone(),
            target_directory_identity: target_identity,
            build_directory: target.clone(),
            build_directory_identity: target_identity,
            workspace_root: ws.clone(),
            workspace_root_identity: workspace_identity,
            cwd_identity: workspace_identity,
            invocation,
            program_stamp: FileStamp::of_file(&program).unwrap(),
            program_version: "cargo 1.100.1 (test)".to_owned(),
            config_inputs,
            metadata_version: 1,
            observed_at: SystemTime::now(),
        };
        proof.revalidate_static_binding().unwrap();

        fs::create_dir_all(ws.join(".cargo")).unwrap();
        fs::write(ws.join(".cargo/config.toml"), "[build]\n").unwrap();
        let error = proof.revalidate_static_binding().unwrap_err();
        assert!(
            matches!(error, ScopeError::ConfigChanged { .. }),
            "{error:?}"
        );
    }

    fn isolated_config_env(cargo_home: &Path, home: &Path) -> EnvironmentSnapshot {
        clean_env()
            .with("CARGO_HOME", cargo_home)
            .with("HOME", home)
    }

    /// Exercise include rejection at the parser seam so discovery and the
    /// actual TOML table check run on every host, then prove the full scope
    /// path still refuses: the include on Unix, the unavailable native stable
    /// identity on Windows. Neither path may accept the configuration.
    fn assert_include_config_refused(
        ws: &Path,
        environment: &EnvironmentSnapshot,
        config_path: &Path,
    ) {
        let candidates = cargo_config_candidates(ws, environment).unwrap();
        assert!(
            candidates.iter().any(|candidate| candidate == config_path),
            "config discovery missed {}: {candidates:?}",
            config_path.display()
        );
        let error = reject_config_includes(&candidates).unwrap_err();
        match error {
            ScopeError::UnsupportedConfigInclude { path } => assert_eq!(path, config_path),
            error => panic!(
                "include parser must refuse {}: {error:?}",
                config_path.display()
            ),
        }
        match config_inputs(ws, environment, None, &default_file_stamp) {
            Err(ScopeError::UnsupportedConfigInclude { path }) => assert_eq!(path, config_path),
            Err(ScopeError::Io(error))
                if cfg!(windows) && error.kind() == io::ErrorKind::Unsupported => {}
            result => panic!(
                "scope must still refuse config include at {}: {result:?}",
                config_path.display()
            ),
        }
    }

    #[test]
    fn config_include_is_refused_in_workspace_and_cargo_home_configs() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("ws");
        let cargo_home = dir.path().join("cargo-home");
        let home = dir.path().join("home");
        fs::create_dir_all(ws.join(".cargo")).unwrap();
        fs::create_dir_all(&cargo_home).unwrap();
        fs::create_dir_all(&home).unwrap();
        let environment = isolated_config_env(&cargo_home, &home);

        let workspace_toml = ws.join(".cargo/config.toml");
        fs::write(&workspace_toml, "include = [\"hidden.toml\"]\n").unwrap();
        assert_include_config_refused(&ws, &environment, &workspace_toml);

        fs::remove_file(&workspace_toml).unwrap();
        let workspace_config = ws.join(".cargo/config");
        fs::write(&workspace_config, "include = [\"hidden.toml\"]\n").unwrap();
        assert_include_config_refused(&ws, &environment, &workspace_config);

        fs::remove_file(&workspace_config).unwrap();
        let cargo_home_toml = cargo_home.join("config.toml");
        fs::write(&cargo_home_toml, "include = [\"hidden.toml\"]\n").unwrap();
        assert_include_config_refused(&ws, &environment, &cargo_home_toml);

        fs::remove_file(&cargo_home_toml).unwrap();
        let cargo_home_config = cargo_home.join("config");
        fs::write(&cargo_home_config, "include = [\"./hidden\"]\n").unwrap();
        assert_include_config_refused(&ws, &environment, &cargo_home_config);
    }

    #[test]
    fn config_include_word_in_a_value_is_not_a_directive() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("ws");
        let cargo_home = dir.path().join("cargo-home");
        let home = dir.path().join("home");
        fs::create_dir_all(ws.join(".cargo")).unwrap();
        fs::create_dir_all(&cargo_home).unwrap();
        fs::create_dir_all(&home).unwrap();
        let config_path = ws.join(".cargo/config.toml");
        fs::write(
            &config_path,
            "[build]\nrustflags = [\"--cfg\", \"include\"]\n",
        )
        .unwrap();
        let environment = isolated_config_env(&cargo_home, &home);
        let candidates = cargo_config_candidates(&ws, &environment).unwrap();
        assert!(
            candidates.iter().any(|candidate| candidate == &config_path),
            "config discovery missed {}: {candidates:?}",
            config_path.display()
        );
        reject_config_includes(&candidates).unwrap();
        match config_inputs(&ws, &environment, None, &default_file_stamp) {
            Ok(_) => {}
            Err(ScopeError::Io(error))
                if cfg!(windows) && error.kind() == io::ErrorKind::Unsupported => {}
            result => panic!(
                "non-directive config must not be rejected at {}: {result:?}",
                config_path.display()
            ),
        }
    }

    #[test]
    fn parses_required_metadata_fields() {
        let facts = parse_metadata(
            br#"
            {
                "version": 1,
                "workspace_root": "/ws",
                "target_directory": "/ws/target",
                "build_directory": "/ws/target",
                "packages": [],
                "resolve": {}
            }"#,
        )
        .unwrap();
        assert_eq!(facts.version, 1);
        assert_eq!(facts.workspace_root, PathBuf::from("/ws"));
        assert_eq!(facts.target_directory, Some(PathBuf::from("/ws/target")));
        assert_eq!(facts.build_directory, Some(PathBuf::from("/ws/target")));
    }

    #[test]
    fn parses_actual_hosted_cargo_metadata_sample() {
        let facts = parse_metadata(HOSTED_METADATA).unwrap_or_else(|error| {
            panic!(
                "actual hosted cargo metadata failed to parse: {error}\nobserved bytes:\n{}",
                String::from_utf8_lossy(HOSTED_METADATA)
            )
        });
        assert_eq!(facts.version, 1);
        assert_eq!(
            facts.workspace_root,
            PathBuf::from("/Users/runner/work/_temp/scenario-one/ferun/apfs/leptos/wt-0")
        );
        assert_eq!(
            facts.target_directory,
            Some(PathBuf::from(
                "/Users/runner/work/_temp/scenario-one/ferun/apfs/leptos/wt-0/target"
            ))
        );
        assert_eq!(
            facts.build_directory,
            Some(PathBuf::from(
                "/Users/runner/work/_temp/scenario-one/ferun/apfs/leptos/wt-0/target"
            ))
        );
    }

    #[test]
    fn cargo_version_parser_accepts_actual_hosted_output() {
        assert_eq!(
            parse_cargo_version(HOSTED_CARGO_VERSION.as_bytes()).as_deref(),
            Some("cargo 1.100.1 (3acc79c0c 2026-11-05)"),
            "observed cargo --version output: {HOSTED_CARGO_VERSION:?}"
        );
        assert_eq!(parse_cargo_version(b"not-cargo\n"), None);
        assert_eq!(parse_cargo_version(b"cargo\n"), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn rustc_host_parser_accepts_actual_hosted_output() {
        assert_eq!(
            parse_rustc_host(HOSTED_RUSTC_VV).as_deref(),
            Some("x86_64-apple-darwin"),
            "observed rustc -vV output:\n{HOSTED_RUSTC_VV}"
        );
        assert_eq!(parse_rustc_host("rustc 1.100.1\n"), None);
        assert_eq!(
            parse_rustc_host("host:   x86_64-unknown-linux-gnu  \n"),
            Some("x86_64-unknown-linux-gnu".to_owned())
        );
    }

    /// Render a direct-version refusal exactly as `run_metadata_checked`
    /// produces it for an observed `cargo --version` token.
    fn version_refusal(observed: &str) -> ScopeError {
        if crate::cargo_version::is_supported_cargo_version(observed) {
            panic!("{observed} is in the supported stable list");
        }
        ScopeError::UnsupportedCargoVersion {
            program: PathBuf::from("/trusted/bin/cargo"),
            observed: observed.to_owned(),
            supported: crate::cargo_version::supported_cargo_versions(),
        }
    }

    #[test]
    fn scope_proof_refuses_every_version_outside_the_exact_stable_list() {
        let supported = crate::cargo_version::SUPPORTED_STABLE_CARGO_VERSIONS;
        assert!(
            supported.contains(&"1.100.1"),
            "the 1.100.1 baseline must stay in the exact stable list"
        );
        for supported_version in supported {
            assert!(
                crate::cargo_version::is_supported_cargo_version(supported_version),
                "{supported_version} must be admitted"
            );
        }
        // A beta spelling is never a supported stable release, regardless of
        // how close its numeric core is to a listed version.
        for refused in [
            "1.99.0",
            "1.100.0",
            "1.100.1-beta.1",
            "1.101.1",
            "9.9.9-beta.5",
            "1.102.0",
        ] {
            assert!(
                !crate::cargo_version::is_supported_cargo_version(refused),
                "{refused} must not be admitted by the exact stable list"
            );
            let error = version_refusal(refused);
            assert_eq!(error.reason_code(), "unsupported-cargo-version");
            let rendered = error.to_string();
            assert!(
                rendered.contains(&format!("observed cargo {refused}")),
                "observed version must be named: {rendered}"
            );
            assert!(
                rendered.contains(&crate::cargo_version::supported_cargo_versions()),
                "supported list must be named: {rendered}"
            );
        }
        assert_eq!(
            crate::cargo_version::cargo_identity_version(
                b"cargo 1.101.0-beta.5 (111443f3d 2026-11-05)\n"
            )
            .as_deref(),
            Some("1.101.0-beta.5")
        );
        assert_eq!(
            crate::cargo_version::cargo_identity_version(b"not-cargo\n"),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn scope_proof_refuses_a_beta_cargo_before_running_metadata() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let ws = write_workspace(dir.path());
        let target = make_target(&ws);
        // A fake Cargo that identifies itself as a Rust 1.101 beta. If the
        // proof ran `metadata` it would create both marker files; the version
        // gate must refuse before that.
        let program = dir.path().join("cargo");
        fs::write(
            &program,
            "#!/bin/sh\ncase \"$1\" in\n  --version) printf 'cargo 9.9.9-beta.5 (111443f3d 2026-11-05)\\n';;\n  *) exit 3;;\nesac\n",
        )
        .unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        let invocation =
            CargoInvocation::from_exact(&program, &ws, Vec::new(), clean_env()).unwrap();
        let error = prove(&ScopeRequest {
            target_root: &target,
            invocation: &invocation,
        })
        .expect_err("a beta Cargo must not produce a scope proof");
        let ScopeError::UnsupportedCargoVersion {
            observed,
            supported,
            ..
        } = &error
        else {
            panic!("expected a version refusal, got {error:?}");
        };
        assert_eq!(observed, "9.9.9-beta.5");
        assert_eq!(supported, &crate::cargo_version::supported_cargo_versions());
        assert!(
            !ws.join("metadata.metadata-ran").exists(),
            "metadata must not run for a refused Cargo version"
        );
    }

    #[test]
    fn rejects_top_level_metadata_array() {
        let error =
            parse_metadata(b" \t\r\n[1,\"/ws\",\"/ws/target\",\"/ws/target\"]").unwrap_err();
        assert!(matches!(error, ScopeError::MalformedMetadata { .. }));
    }

    #[test]
    fn parser_handles_unicode_paths() {
        let facts = parse_metadata(
            br#"{"version":1,"workspace_root":"/ws","target_directory":"/tmp/caf\u00e9","build_directory":"/tmp/caf\u00e9"}"#,
        )
        .unwrap();
        assert_eq!(facts.target_directory, Some(PathBuf::from("/tmp/café")));
    }

    #[test]
    fn rejects_duplicate_build_directory_key() {
        let error = parse_metadata(
            br#"{"version":1,"workspace_root":"/ws","target_directory":"/t","build_directory":"/t","build_directory":"/t"}"#,
        )
        .unwrap_err();
        assert!(
            matches!(error, ScopeError::MalformedMetadata { .. }),
            "{error:?}"
        );
    }

    #[test]
    fn rejects_duplicate_target_directory_key() {
        let error = parse_metadata(
            br#"{"version":1,"workspace_root":"/ws","target_directory":"/t","target_directory":"/t","build_directory":"/t"}"#,
        )
        .unwrap_err();
        assert!(
            matches!(error, ScopeError::MalformedMetadata { .. }),
            "{error:?}"
        );
    }

    #[test]
    fn rejects_duplicate_workspace_root_and_version() {
        for json in [
            br#"{"version":1,"workspace_root":"/ws","workspace_root":"/ws","target_directory":"/t","build_directory":"/t"}"#
                as &[u8],
            br#"{"version":1,"version":1,"workspace_root":"/ws","target_directory":"/t","build_directory":"/t"}"#
                as &[u8],
        ] {
            assert!(matches!(
                parse_metadata(json),
                Err(ScopeError::MalformedMetadata { .. })
            ));
        }
    }

    #[test]
    fn rejects_invalid_json_and_versions() {
        assert!(matches!(
            parse_metadata(b"not json"),
            Err(ScopeError::MalformedMetadata { .. })
        ));
        assert!(matches!(
            parse_metadata(
                br#"{"version":2,"workspace_root":"/ws","target_directory":"/t","build_directory":"/t"}"#
            ),
            Err(ScopeError::MalformedMetadata { .. })
        ));
    }

    #[test]
    fn missing_target_and_build_are_structured() {
        let missing_target =
            parse_metadata(br#"{"version":1,"workspace_root":"/ws","build_directory":"/t"}"#)
                .unwrap();
        assert!(missing_target.target_directory.is_none());

        let missing_build =
            parse_metadata(br#"{"version":1,"workspace_root":"/ws","target_directory":"/t"}"#)
                .unwrap();
        assert!(missing_build.build_directory.is_none());
        let null_build = parse_metadata(
            br#"{"version":1,"workspace_root":"/ws","target_directory":"/t","build_directory":null}"#,
        )
        .unwrap();
        assert!(null_build.build_directory.is_none());
    }

    #[test]
    fn directory_overrides_are_refused_before_exec() {
        for key in DIRECTORY_OVERRIDE_ENV {
            let environment = clean_env().with(key, "/tmp/override");
            let cwd = std::env::temp_dir().join("scope-cwd");
            let program = cwd.join("cargo");
            let error =
                CargoInvocation::from_exact(program, cwd, Vec::new(), environment).unwrap_err();
            assert!(
                matches!(error, ScopeError::UnsupportedOverride { .. }),
                "{key}: {error:?}"
            );
        }
    }

    #[test]
    fn manifest_config_and_directory_arguments_are_refused_before_exec() {
        for arg in [
            "--manifest-path=/tmp/Cargo.toml",
            "--manifest-path",
            "--config=build.build-dir=/tmp",
            "--config",
            "--target-dir=/tmp",
            "--build-dir=/tmp",
            "-Zbuild-dir=/tmp",
        ] {
            let cwd = std::env::temp_dir().join("scope-cwd");
            let program = cwd.join("cargo");
            let error =
                CargoInvocation::from_exact(program, cwd, vec![OsString::from(arg)], clean_env())
                    .unwrap_err();
            assert!(
                matches!(error, ScopeError::UnsupportedInvocation { .. }),
                "{arg}: {error:?}"
            );
        }
    }

    #[test]
    fn rustup_settings_and_relative_cargo_home_are_refused() {
        let cwd = std::env::temp_dir().join("scope-cwd");
        let program = cwd.join("cargo");
        for key in RUSTUP_SETTING_ENV {
            let environment = clean_env().with(key, "/tmp/rustup");
            let error =
                CargoInvocation::from_exact(&program, &cwd, Vec::new(), environment).unwrap_err();
            assert!(
                matches!(error, ScopeError::UnsupportedRustupSetting { .. }),
                "{key}: {error:?}"
            );
        }
        let environment = clean_env().with("CARGO_HOME", "relative-home");
        let error =
            CargoInvocation::from_exact(&program, &cwd, Vec::new(), environment).unwrap_err();
        assert!(
            matches!(error, ScopeError::InvalidEnvironment { .. }),
            "{error:?}"
        );
    }

    #[test]
    fn duplicate_environment_key_is_refused() {
        let error = EnvironmentSnapshot::from_pairs([
            (OsString::from("HOME"), OsString::from("/a")),
            (OsString::from("HOME"), OsString::from("/b")),
        ])
        .unwrap_err();
        assert!(
            matches!(error, ScopeError::DuplicateEnvironment { .. }),
            "{error:?}"
        );
    }

    #[test]
    fn relevant_environment_digest_changes_only_for_relevant_keys() {
        let base = EnvironmentSnapshot::from_pairs([
            (OsString::from("HOME"), OsString::from("/home/a")),
            (OsString::from("TERM"), OsString::from("xterm")),
            (OsString::from("CARGO_HOME"), OsString::from("/cargo/a")),
        ])
        .unwrap();
        let unrelated = base.clone().with("TERM", "dumb");
        assert_eq!(base.digest(), unrelated.digest());
        let relevant = base.clone().with("CARGO_HOME", "/cargo/b");
        assert_ne!(base.digest(), relevant.digest());
    }

    #[test]
    fn trailing_separator_does_not_bypass_symlink_rejection() {
        let tmp = TempDir::new().unwrap();
        let real = tmp.path().join("real");
        fs::create_dir_all(&real).unwrap();
        #[cfg(unix)]
        {
            let alias = tmp.path().join("alias");
            std::os::unix::fs::symlink(&real, &alias).unwrap();
            for spelling in [
                alias.clone(),
                PathBuf::from(format!("{}/", alias.display())),
            ] {
                let error = validate_existing_directory(&spelling).unwrap_err();
                assert!(
                    matches!(error, ScopeError::SymlinkedDirectory { .. }),
                    "{spelling:?}: {error:?}"
                );
            }
        }
        for spelling in [real.clone(), PathBuf::from(format!("{}/", real.display()))] {
            assert_eq!(validate_existing_directory(&spelling).unwrap(), real);
        }
    }

    #[cfg(unix)]
    #[test]
    fn trailing_separator_bypasses_are_closed_for_target_root() {
        let tmp = TempDir::new().unwrap();
        let ws = write_workspace(tmp.path());
        let target = make_target(&ws);
        #[cfg(unix)]
        {
            let alias = tmp.path().join("target-alias");
            std::os::unix::fs::symlink(&target, &alias).unwrap();
            let spelling = PathBuf::from(format!("{}/", alias.display()));
            let invocation =
                CargoInvocation::from_exact(tmp.path().join("cargo"), &ws, Vec::new(), clean_env())
                    .unwrap();
            let error = prove_with_sources(
                &ScopeRequest {
                    target_root: &spelling,
                    invocation: &invocation,
                },
                DirectoryIdentity::of_dir,
                FileStamp::of_file,
            )
            .unwrap_err();
            assert!(
                matches!(error, ScopeError::SymlinkedDirectory { .. }),
                "{error:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn structural_scope_checks_refuse_missing_split_reused_and_cross_root() {
        let tmp = TempDir::new().unwrap();
        let ws = write_workspace(tmp.path());
        let target = make_target(&ws);
        let other = tmp.path().join("other");
        fs::create_dir_all(&other).unwrap();
        let target_id = DirectoryIdentity {
            volume: 1,
            file_id: 10,
        };

        // Missing build_directory is report-only refusal.
        let missing = facts(&ws, &target, None);
        let error =
            verify_facts_with_sources(&missing, &target, target_id, &DirectoryIdentity::of_dir)
                .unwrap_err();
        assert!(matches!(error, ScopeError::MissingBuildDirectory));

        // Split identity.
        let split = facts(&ws, &target, Some(&other));
        let error = verify_facts_with_sources(&split, &target, target_id, &|path: &Path| {
            if path == other {
                Ok(DirectoryIdentity {
                    volume: 1,
                    file_id: 99,
                })
            } else {
                Ok(target_id)
            }
        })
        .unwrap_err();
        assert!(
            matches!(error, ScopeError::NotColocated { .. }),
            "{error:?}"
        );

        // Cross-volume.
        let error = verify_facts_with_sources(&split, &target, target_id, &|path: &Path| {
            if path == other {
                Ok(DirectoryIdentity {
                    volume: 2,
                    file_id: 20,
                })
            } else {
                Ok(target_id)
            }
        })
        .unwrap_err();
        assert!(matches!(error, ScopeError::CrossRoot { .. }), "{error:?}");
    }

    #[cfg(unix)]
    #[test]
    fn reported_directory_symlink_is_refused() {
        let tmp = TempDir::new().unwrap();
        let ws = write_workspace(tmp.path());
        let target = make_target(&ws);
        #[cfg(unix)]
        {
            let alias = tmp.path().join("reported-alias");
            std::os::unix::fs::symlink(&target, &alias).unwrap();
            let facts = facts(&ws, &alias, Some(&alias));
            let error = verify_facts_with_sources(
                &facts,
                &target,
                DirectoryIdentity::of_dir(&target).unwrap(),
                &DirectoryIdentity::of_dir,
            )
            .unwrap_err();
            assert!(
                matches!(error, ScopeError::SymlinkedDirectory { .. }),
                "{error:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn non_directory_and_relative_are_refused() {
        let tmp = TempDir::new().unwrap();
        let ws = write_workspace(tmp.path());
        let target = make_target(&ws);
        let file = ws.join("not-a-dir");
        fs::write(&file, b"x").unwrap();
        let file_facts = facts(&ws, &file, Some(&target));
        let error = verify_facts_with_sources(
            &file_facts,
            &target,
            DirectoryIdentity::of_dir(&target).unwrap(),
            &DirectoryIdentity::of_dir,
        )
        .unwrap_err();
        assert!(
            matches!(error, ScopeError::NotDirectory { .. }),
            "{error:?}"
        );

        let relative = MetadataFacts {
            version: 1,
            workspace_root: ws.clone(),
            target_directory: Some(PathBuf::from("target")),
            build_directory: Some(target.clone()),
        };
        let error = verify_facts_with_sources(
            &relative,
            &target,
            DirectoryIdentity::of_dir(&target).unwrap(),
            &DirectoryIdentity::of_dir,
        )
        .unwrap_err();
        assert!(
            matches!(error, ScopeError::RelativeDirectory { .. }),
            "{error:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn non_cargo_and_symlinked_executable_are_refused() {
        #[cfg(unix)]
        {
            let tmp = TempDir::new().unwrap();
            let invocation =
                CargoInvocation::from_exact("/bin/echo", tmp.path(), Vec::new(), clean_env())
                    .unwrap();
            let error = prove_with_sources(
                &ScopeRequest {
                    target_root: tmp.path(),
                    invocation: &invocation,
                },
                DirectoryIdentity::of_dir,
                FileStamp::of_file,
            )
            .unwrap_err();
            // The target root is validated first (it is a dir), then the
            // executable identifies as echo and is refused.
            assert!(
                matches!(error, ScopeError::CargoUnavailable { .. }),
                "{error:?}"
            );

            let link = tmp.path().join("cargo-link");
            std::os::unix::fs::symlink("/bin/echo", &link).unwrap();
            let invocation =
                CargoInvocation::from_exact(&link, tmp.path(), Vec::new(), clean_env()).unwrap();
            let error = prove_with_sources(
                &ScopeRequest {
                    target_root: tmp.path(),
                    invocation: &invocation,
                },
                DirectoryIdentity::of_dir,
                FileStamp::of_file,
            )
            .unwrap_err();
            assert!(
                matches!(error, ScopeError::CargoUnavailable { .. }),
                "{error:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn real_normal_colocated_same_dir_is_proven() {
        let Some(cargo) = cargo_for_tests() else {
            eprintln!("skipping: no Cargo 1.100.1");
            return;
        };
        let tmp = TempDir::new().unwrap();
        let ws = write_workspace(tmp.path());
        let target = make_target(&ws);
        let invocation = invocation_for(&cargo, &ws);
        let proof = prove(&ScopeRequest {
            target_root: &target,
            invocation: &invocation,
        })
        .unwrap_or_else(|error| panic!("prove failed: {error}"));
        assert_eq!(
            fs::canonicalize(proof.target_root()).unwrap(),
            fs::canonicalize(proof.target_directory()).unwrap()
        );
        assert_eq!(
            fs::canonicalize(proof.target_root()).unwrap(),
            fs::canonicalize(proof.build_directory()).unwrap()
        );
        assert_eq!(
            proof.target_root_identity(),
            DirectoryIdentity::of_dir(&target).unwrap()
        );
        assert_eq!(
            proof.target_directory_identity(),
            proof.target_root_identity()
        );
        assert_eq!(
            proof.build_directory_identity(),
            proof.target_root_identity()
        );
        assert_eq!(proof.metadata_version(), 1);
        assert_eq!(proof.binding().target_root(), target);
    }

    #[cfg(unix)]
    #[test]
    fn real_alternate_home_split_config_is_refused() {
        let Some(cargo) = cargo_for_tests() else {
            eprintln!("skipping: no Cargo 1.100.1");
            return;
        };
        let tmp = TempDir::new().unwrap();
        let ws = write_workspace(tmp.path());
        let target = make_target(&ws);
        let split = tmp.path().join("split");
        fs::create_dir_all(&split).unwrap();
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();
        fs::write(
            home.join("config.toml"),
            format!("[build]\nbuild-dir = \"{}\"\n", split.display()),
        )
        .unwrap();
        let invocation = CargoInvocation::from_exact(
            cargo,
            &ws,
            Vec::new(),
            clean_env().with("CARGO_HOME", &home),
        )
        .unwrap();
        let error = prove(&ScopeRequest {
            target_root: &target,
            invocation: &invocation,
        })
        .unwrap_err();
        assert!(
            matches!(error, ScopeError::NotColocated { .. }),
            "{error:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn real_proof_does_not_alter_workspace_or_create_lockfile() {
        let Some(cargo) = cargo_for_tests() else {
            eprintln!("skipping: no Cargo 1.100.1");
            return;
        };
        let tmp = TempDir::new().unwrap();
        let ws = write_workspace(tmp.path());
        let target = make_target(&ws);
        let invocation = invocation_for(&cargo, &ws);
        let mut before = Vec::new();
        walk_paths(&ws, &mut before);
        before.sort();
        let lock_before = fs::read(ws.join("Cargo.lock")).unwrap();
        let manifest_before = fs::read(ws.join("Cargo.toml")).unwrap();
        let _ = prove(&ScopeRequest {
            target_root: &target,
            invocation: &invocation,
        })
        .unwrap();
        let mut after = Vec::new();
        walk_paths(&ws, &mut after);
        after.sort();
        assert_eq!(before, after);
        assert_eq!(fs::read(ws.join("Cargo.lock")).unwrap(), lock_before);
        assert_eq!(fs::read(ws.join("Cargo.toml")).unwrap(), manifest_before);

        fs::remove_file(ws.join("Cargo.lock")).unwrap();
        let invocation = invocation_for(&cargo, &ws);
        let _ = prove(&ScopeRequest {
            target_root: &target,
            invocation: &invocation,
        })
        .unwrap();
        assert!(!ws.join("Cargo.lock").exists());
    }

    fn walk_paths(root: &Path, out: &mut Vec<PathBuf>) {
        out.push(root.to_path_buf());
        if let Ok(entries) = fs::read_dir(root) {
            for entry in entries.flatten() {
                walk_paths(&entry.path(), out);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn real_changed_binary_at_same_path_is_refused_by_revalidation() {
        let Some(cargo) = cargo_for_tests() else {
            eprintln!("skipping: no Cargo 1.100.1");
            return;
        };
        let tmp = TempDir::new().unwrap();
        let ws = write_workspace(tmp.path());
        let target = make_target(&ws);
        let profile = target.join("debug");
        let program = tmp
            .path()
            .join(if cfg!(windows) { "cargo.exe" } else { "cargo" });
        fs::copy(&cargo, &program).unwrap();
        let invocation = invocation_for(&program, &ws);
        let proof = prove(&ScopeRequest {
            target_root: &target,
            invocation: &invocation,
        })
        .unwrap();

        fs::remove_file(&program).unwrap();
        fs::copy(&cargo, &program).unwrap();
        let error = proof.revalidate_scope_only(&profile).unwrap_err();
        assert!(
            matches!(error, ScopeError::ExecutableChanged { .. }),
            "{error:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn real_changed_workspace_config_is_refused_by_revalidation() {
        let Some(cargo) = cargo_for_tests() else {
            eprintln!("skipping: no Cargo 1.100.1");
            return;
        };
        let tmp = TempDir::new().unwrap();
        let ws = write_workspace(tmp.path());
        let target = make_target(&ws);
        let profile = target.join("debug");
        let invocation = invocation_for(&cargo, &ws);
        let proof = prove(&ScopeRequest {
            target_root: &target,
            invocation: &invocation,
        })
        .unwrap();

        fs::create_dir_all(ws.join(".cargo")).unwrap();
        fs::write(ws.join(".cargo/config.toml"), "[build]\n").unwrap();
        let error = proof.revalidate_scope_only(&profile).unwrap_err();
        assert!(
            matches!(error, ScopeError::ConfigChanged { .. }),
            "{error:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn real_revalidation_returns_profile_binding_and_requires_profile_inside_target() {
        let Some(cargo) = cargo_for_tests() else {
            eprintln!("skipping: no Cargo 1.100.1");
            return;
        };
        let tmp = TempDir::new().unwrap();
        let ws = write_workspace(tmp.path());
        let target = make_target(&ws);
        let profile = target.join("debug");
        let invocation = invocation_for(&cargo, &ws);
        let proof = prove(&ScopeRequest {
            target_root: &target,
            invocation: &invocation,
        })
        .unwrap();
        let revalidation = proof.revalidate_scope_only(&profile).unwrap();
        assert_eq!(revalidation.profile_root(), profile);
        assert_eq!(
            revalidation.profile_identity(),
            DirectoryIdentity::of_dir(&profile).unwrap()
        );
        assert_eq!(revalidation.binding(), &proof.binding());

        let outside = tmp.path().join("outside-profile");
        fs::create_dir_all(&outside).unwrap();
        let error = proof.revalidate_scope_only(&outside).unwrap_err();
        assert!(
            matches!(error, ScopeError::ProfileOutsideTarget { .. }),
            "{error:?}"
        );
    }

    #[test]
    fn reason_codes_are_stable() {
        assert_eq!(
            ScopeError::MissingBuildDirectory.reason_code(),
            "missing-build-directory"
        );
        assert_eq!(
            ScopeError::UnsupportedOverride {
                key: "CARGO_BUILD_BUILD_DIR".into()
            }
            .reason_code(),
            "unsupported-directory-override"
        );
        assert_eq!(
            ScopeError::EnvironmentChanged { reason: "x".into() }.reason_code(),
            "environment-changed"
        );
        assert_eq!(
            ScopeError::ExecutableChanged { reason: "x".into() }.reason_code(),
            "executable-changed"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn seed_metadata_filter_platforms_are_repeated_in_declared_order() {
        let tmp = TempDir::new().unwrap();
        let invocation =
            CargoInvocation::from_exact("/bin/echo", tmp.path(), Vec::new(), clean_env())
                .unwrap()
                .with_metadata_filter_platforms(vec![
                    "aarch64-apple-darwin".to_owned(),
                    "x86_64-unknown-linux-gnu".to_owned(),
                ]);
        let args = invocation.metadata_args(&METADATA_ARGS);
        let expected: Vec<OsString> = [
            "metadata",
            "--no-deps",
            "--offline",
            "--locked",
            "--format-version",
            "1",
            "--filter-platform",
            "aarch64-apple-darwin",
            "--filter-platform",
            "x86_64-unknown-linux-gnu",
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        assert_eq!(args, expected);
    }

    #[cfg(windows)]
    #[test]
    fn windows_effective_cargo_home_is_unknown_without_nonempty_userprofile() {
        for profile in [None, Some("")] {
            let home = effective_cargo_home_from(
                |key| match key {
                    "USERPROFILE" => profile.map(OsString::from),
                    "HOMEDRIVE" => Some(OsString::from("H:")),
                    "HOMEPATH" => Some(OsString::from(r"\redirected-home")),
                    _ => None,
                },
                Path::new(r"C:\workspace"),
            );
            assert_eq!(home, None, "USERPROFILE={profile:?}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_default_proof_fails_closed() {
        let tmp = TempDir::new().unwrap();
        let request = ScopeRequest {
            target_root: tmp.path(),
            invocation: &CargoInvocation::from_exact(
                tmp.path().join("cargo.exe"),
                tmp.path(),
                Vec::new(),
                clean_env(),
            )
            .unwrap(),
        };
        assert!(matches!(
            prove(&request),
            Err(ScopeError::UnsupportedPlatform { .. })
        ));
        assert!(DirectoryIdentity::of_dir(tmp.path()).is_err());
        assert!(FileStamp::of_file(&tmp.path().join("cargo.exe")).is_err());
    }
}
