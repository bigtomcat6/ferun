//! Production `ferun seed` backend.
//!
//! # Seed
//!
//! The planned user-facing command is:
//!
//! ```text
//! ferun seed DEST --donor SOURCE --cargo ABSOLUTE_REAL_CARGO [--reuse-members]
//! ```
//!
//! It seeds an absent `<DEST>/target` from a donor worktree of the same Git
//! repository on the same volume. The donor target must be the real default
//! Cargo target directory of the observed Cargo binary. The donor and
//! destination commits need not match; instead the backend requires locked
//! current donor and recipient metadata with an equivalent dependency graph
//! (worktree path prefixes aside) and compatible Cargo/rustc/config inputs.
//! Every admitted local unit is still checked by the reviewed member rules:
//! complete whole-package file sets, bytes, `.d` sources, encoded environment,
//! and the observed closure. Only an ordinary default library or explicit
//! `rlib` with its exact `.rlib`/`.rmeta` outputs is reusable, plus an exact
//! proc-macro target as a compilation-time-only exception; linked binaries,
//! test/bench/example harnesses, cdylibs, dylibs, staticlibs, and mixed or
//! unknown shapes are omitted. Changed or unknown local inputs are omitted.
//!
//! Every seed clones the donor target with one native same-volume
//! copy-on-write directory clone. With `--reuse-members` it keeps the local
//! units the member planner admits and prunes the rest. Local member reuse is
//! off by default: without `--reuse-members` every local unit is pruned and
//! only registry/git units are preserved. The legacy `--no-local-reuse`
//! spelling still names the default. Registry and git units are opaque
//! terminals preserved verbatim: bytes, extended attributes, ACLs, symlinks
//! and timestamps survive.
//!
//! A successful seed always writes one JSON object to stdout with real
//! `admitted`, `excluded`, `cold_locals` and `external_units` counts, the
//! explicit `whole_target_clone` marker, and preserved `CACHEDIR.TAG`
//! evidence. It never claims Cargo will consider the result fresh; the
//! recipient Cargo invocation is the freshness measurement. When no local
//! unit is admitted but known registry/git units exist, the opaque whole-target
//! clone is still published, all local units are reported cold, and no local
//! freshness is claimed. When no publishable unit exists at all, the seed
//! writes a structured refusal, creates no target, and exits nonzero.
//!
//! # Scope and probe settings
//!
//! The backend refuses ambient `CARGO_TARGET_DIR`, `CARGO_BUILD_BUILD_DIR`,
//! `CARGO_BUILD_TARGET_DIR`, `RUSTUP_TOOLCHAIN`, and `RUSTUP_HOME` through the
//! existing `CargoInvocation::observe` contract. Before any Cargo probe it also
//! binds the real Cargo executable, a verified absolute rustc (or the exact
//! real sibling of the Cargo toolchain), and rejects nonempty process rustc
//! wrappers, relative `RUSTC`/`RUSTDOC` overrides, path config includes, and
//! config `build.rustc`/wrapper selections that could execute a different
//! program. When `--cargo` names a rustup proxy (a symlink or hardlink to
//! `rustup`), the proxy is resolved once with `rustup which` in the donor
//! worktree, so a `rust-toolchain`/`rust-toolchain.toml` override selects the
//! exact concrete Cargo and its sibling rustc/rustdoc for both worktrees
//! instead of the ambient default. The child `rustup` run has
//! `RUSTUP_AUTO_INSTALL=0`; `RUSTUP_TOOLCHAIN` and `RUSTUP_HOME` remain
//! refused. The sole exception is one `build.rustc-wrapper` selected by the
//! actual user Cargo-home `config.toml` (`$HOME/.cargo/config.toml`): that path
//! must be the same real file with the same FileStamp identity when a worktree
//! ancestor rediscovers it, every path component must be real and
//! owner-controlled without group/other write, its extended ACL may contain
//! only deny entries (the default `group:everyone deny delete` HOME ACL is
//! accepted), and the wrapper must be an absolute single-link executable. The
//! effective
//! `CARGO_HOME` only identifies Cargo's provenance/caches; it never grants this
//! trust, and repository, copied, legacy and aliased configs are still refused.
//!
//! An alternate, even strictly owner-controlled, effective `CARGO_HOME` outside
//! both worktrees is unsupported as a wrapper trust source: trust is bound to
//! the actual user Cargo home, not to `CARGO_HOME`. Cargo still reads that
//! config as provenance, but a `build.rustc-wrapper` selected only there is
//! refused with the exact config path. Treating it as user config would let a
//! caller-supplied environment redirect the trust anchor; supporting it would
//! need an explicit, separately reviewed trust declaration.
//!
//! Metadata probes use the observed `CARGO_HOME` so a shared, already-populated
//! offline registry remains available for pinned Leptos builds and branch
//! `Cargo` configuration. That shared home may receive normal Cargo cache
//! bookkeeping; this backend does not claim it is read-only. A `CARGO_HOME`
//! that canonically overlaps either real worktree or either target (in either
//! direction, including aliases) is refused before any probe. The separate
//! package-inventory listing remains isolated in its own empty scratch
//! `CARGO_HOME`. Every seed probe replays the observed environment with the
//! verified tool paths pinned and `CARGO_CACHE_RUSTC_INFO=0`.

use super::member_trial::{self, MemberReport};
use super::native_unix::{CheckedParent, NativeUnixBackend};
use super::rustup_proxy;
use super::staging::{DirIdentity, PublicationCheck, Published, RefuseFutureMtimes, StageError};
use super::whole_target::{self, PreservedTag, WholeTargetMode, WholeTargetPlanOut};
use crate::cargo_scope::{
    self, CargoInvocation, EnvironmentSnapshot, FileStamp, ScopeProof, ScopeRequest,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

/// Stable production seed report schema.
pub const SEED_REPORT_SCHEMA: &str = "ferun.seed/v1";

/// Arguments for the production `ferun seed` command.
///
/// The integrator constructs this from the planned CLI
/// `ferun seed DEST --donor SOURCE --cargo ABSOLUTE_REAL_CARGO
/// [--reuse-members]`; `local_reuse` is true only for the explicit opt-in.
#[derive(Debug, Clone)]
pub struct SeedOptions {
    pub destination_worktree: PathBuf,
    pub donor_worktree: PathBuf,
    pub cargo: PathBuf,
    pub local_reuse: bool,
}

/// Seed evidence, including a structured non-published refusal.
#[derive(Debug, Serialize)]
pub struct SeedTrialReport {
    pub schema: &'static str,
    pub complete: bool,
    /// Job-visible outcome for a seed that did not publish.
    ///
    /// Successful cold and member seeds omit this field so their established
    /// evidence schema is unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<&'static str>,
    /// Stable reason code accompanying [`Self::status`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    pub mode: &'static str,
    pub destination_worktree: PathBuf,
    pub donor_worktree: PathBuf,
    pub donor_target_root: PathBuf,
    /// Real destination target only after publication.
    ///
    /// A refused member seed omits this field: the path was never created and
    /// must not be reported as published state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub published_target: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact_relative: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub donor_artifact: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_artifact: Option<PathBuf>,
    pub bytes: u64,
    pub donor_volume: u64,
    pub donor_file_id: u128,
    pub clone_volume: u64,
    pub clone_file_id: u128,
    pub clone_hard_links: u64,
    pub head_commit: String,
    /// Recipient commit observed at planning time. It may differ from the donor
    /// commit; equivalent metadata and checked source bytes are the gate.
    pub destination_head_commit: String,
    pub inert_dep_info_only: bool,
    pub fingerprint_transferred: bool,
    pub incremental_transferred: bool,
    pub loadable_artifact_transferred: bool,
    pub freshness_transferred: bool,
    /// Number of reusable member units admitted by this seed.
    ///
    /// The basic opt-out is always `0`. The default member arm reports its real
    /// admitted count here.
    pub admitted: usize,
    /// Number of member candidates considered but not admitted.
    pub excluded: usize,
    /// Local whole units the recipient must still compile.
    ///
    /// This is the same set counted by `excluded`; the explicit name keeps the
    /// zero-admitted opaque-clone outcome honest: cold locals are not reused.
    pub cold_locals: usize,
    /// Known registry/git whole units preserved verbatim by the clone.
    pub external_units: usize,
    /// Exclusion reason counts. `sum(reasons.values()) == excluded`.
    pub reasons: BTreeMap<String, usize>,
    /// True only when the published target is one native whole-target clone.
    ///
    /// False on every refusal and on the legacy artifact-only path.
    pub whole_target_clone: bool,
    /// Preserved donor `CACHEDIR.TAG` evidence for the whole-target clone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preserved_cachedir_tag: Option<PreservedTag>,
    /// Real member-plan details and staged paths. Absent in basic mode and on a
    /// refusal that published nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member: Option<MemberSeedEvidence>,
}

/// Production alias for the stable seed report.
pub type SeedReport = SeedTrialReport;

/// Member-arm evidence: the reviewed planner report plus the published target.
#[derive(Debug, Serialize)]
pub struct MemberSeedEvidence {
    pub published_target: PathBuf,
    pub report: MemberReport,
}

/// Seed failure. `Usage` is a request error; everything else is a fail-closed
/// refusal or a propagated staging failure.
#[derive(Debug)]
pub enum TrialError {
    Usage(String),
    Refused(String),
    Plan(member_trial::PlanError),
    Stage(StageError),
}

impl TrialError {
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Usage(_) => 2,
            Self::Refused(_) | Self::Plan(_) | Self::Stage(_) => 1,
        }
    }
}

impl std::fmt::Display for TrialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Usage(reason) => write!(f, "seed usage: {reason}"),
            Self::Refused(reason) => write!(f, "seed refused: {reason}"),
            Self::Plan(error) => write!(f, "seed plan failed: {error}"),
            Self::Stage(error) => write!(f, "seed failed: {error}"),
        }
    }
}

impl std::error::Error for TrialError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Plan(error) => Some(error),
            Self::Stage(error) => Some(error),
            _ => None,
        }
    }
}

impl From<member_trial::PlanError> for TrialError {
    fn from(value: member_trial::PlanError) -> Self {
        Self::Plan(value)
    }
}

impl From<StageError> for TrialError {
    fn from(value: StageError) -> Self {
        Self::Stage(value)
    }
}

/// Execute the production seed surface.
///
/// It refuses unless the worktrees share a Git common directory, the donor
/// target and destination are on one volume, locked donor and recipient Cargo
/// metadata have equivalent dependency selections/graphs, and Cargo/rustc
/// config inputs match. The member planner still omits every changed or unknown
/// local unit.
pub fn run_seed_command(options: &SeedOptions) -> Result<SeedTrialReport, TrialError> {
    run_seed_engine(SeedRunRequest {
        donor_worktree: &options.donor_worktree,
        destination_worktree: &options.destination_worktree,
        cargo: &options.cargo,
        local_reuse: options.local_reuse,
        schema: SEED_REPORT_SCHEMA,
    })
}

struct SeedRunRequest<'a> {
    donor_worktree: &'a Path,
    destination_worktree: &'a Path,
    cargo: &'a Path,
    local_reuse: bool,
    schema: &'static str,
}

/// Inputs bound before the first Cargo probe and revalidated just before
/// publication.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ProbeInputs {
    donor: BTreeMap<String, Vec<u8>>,
    destination: BTreeMap<String, Vec<u8>>,
    cargo_home: BTreeMap<String, Vec<u8>>,
    user_config: UserConfigTrust,
    rustc: PathBuf,
    rustc_stamp: FileStamp,
    /// Host plus the built-in target directories present in the donor target.
    metadata_platforms: Vec<String>,
    rustdoc: Option<PathBuf>,
    rustdoc_stamp: Option<FileStamp>,
    /// Exact `--cargo` spelling used to resolve a rustup proxy, if any.
    cargo_argument: PathBuf,
    /// Concrete rustup selection, when `--cargo` was a rustup proxy.
    selection: Option<rustup_proxy::Selection>,
}

/// The original recipient state and pre-probe inputs used by the final check.
struct SeedFinalContext<'a> {
    donor: &'a Path,
    destination: &'a Path,
    donor_metadata: &'a [u8],
    recipient_git: &'a WorktreeHead,
    recipient_identity: DirIdentity,
    probe_inputs: &'a ProbeInputs,
    proof: &'a ScopeProof,
    scratch: &'a PackageInventoryScratch,
    rustup_scratch: &'a RustupResolutionScratch,
    metadata: &'a member_trial::CargoMetadata,
    donor_layout: &'a whole_target::DonorLayout,
}

struct FinalPublicationCheck<'a> {
    context: &'a SeedFinalContext<'a>,
    expected_member_selection: Option<Value>,
}

impl PublicationCheck for FinalPublicationCheck<'_> {
    fn revalidate(
        &self,
        destination_parent: &CheckedParent,
        staging_root: &CheckedParent,
    ) -> Result<(), String> {
        enforce_final_binding(
            self.context,
            self.expected_member_selection.as_ref(),
            destination_parent,
            staging_root,
        )
    }
}

/// Environment variables that can cause Cargo/rustc to execute a wrapper or a
/// caller-selected compiler instead of the bound toolchain.
const FORBIDDEN_EXECUTABLE_ENV: [&str; 7] = [
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC",
    "CARGO_BUILD_RUSTDOC",
    "CARGO_BUILD_RUSTDOC_WRAPPER",
];

const MAX_PROBE_INPUT_BYTES: u64 = 8 * 1024 * 1024;

/// One validated rustc wrapper selected by the actual user Cargo-home
/// `config.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct TrustedWrapper {
    /// Absolute normalized path evaluated component by component. Cargo reads
    /// this exact spelling; it is not rewritten to a resolved alias.
    path: PathBuf,
    stamp: FileStamp,
}

/// The actual user's Cargo-home `config.toml` after the strict trust walk.
#[derive(Clone, Debug, PartialEq, Eq)]
struct TrustedUserConfig {
    /// Absolute normalized `$HOME/.cargo/config.toml`. Every component is a
    /// real directory and the leaf is a single-link regular file.
    path: PathBuf,
    stamp: FileStamp,
    wrapper: Option<TrustedWrapper>,
}

/// Trust state for the actual user Cargo home.
///
/// Only the conventional user config, when it is also effective globally,
/// can select a wrapper. An alternate Cargo home alone cannot distinguish a
/// user-selected wrapper from a copied config.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct UserConfigTrust {
    trusted: Option<TrustedUserConfig>,
    rejected: Option<RejectedUserConfig>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RejectedUserConfig {
    /// Normalized real path used to recognize the same file when a worktree
    /// ancestor rediscovers `$HOME/.cargo/config.toml`.
    path: PathBuf,
    reason: String,
}

impl UserConfigTrust {
    /// An ancestor-only `$HOME/.cargo` is not the effective global Cargo home.
    fn discover(environment: &EnvironmentSnapshot, effective: Option<&EffectiveCargoHome>) -> Self {
        let Some(home) = environment.get("HOME") else {
            return Self::default();
        };
        if home.is_empty() {
            return Self::default();
        }
        let home = Path::new(home);
        // A malformed HOME is reported by the existing Cargo-home resolution
        // when it matters. It never grants wrapper trust.
        if !home.is_absolute() || has_relative_components(home) {
            return Self::default();
        }
        let config = home.join(".cargo").join("config.toml");
        if !effective.is_some_and(|effective| effective.original.join("config.toml") == config) {
            return Self::default();
        }
        match fs::symlink_metadata(&config) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Self::default(),
            Err(_) => {
                // Validation below reports the exact uninspectable path.
            }
        }
        let match_path = trust_match_path(&config);
        match validate_trusted_user_config(&config) {
            // Trust exists only to license `build.rustc-wrapper`. A config
            // without one keeps the pre-existing treatment and never makes an
            // unrelated seed depend on the user config's metadata.
            Ok(trusted) if trusted.wrapper.is_none() => Self::default(),
            Ok(trusted) => Self {
                trusted: Some(trusted),
                rejected: None,
            },
            Err(reason) => Self {
                trusted: None,
                rejected: Some(RejectedUserConfig {
                    path: match_path,
                    reason,
                }),
            },
        }
    }

    /// The trusted config candidate only at the exact validated path. Callers
    /// must still check its stamp before licensing or deduplicating it.
    fn trusted_for(&self, path: &Path) -> Option<&TrustedUserConfig> {
        let trusted = self.trusted.as_ref()?;
        (path == trusted.path).then_some(trusted)
    }

    /// The exact discovery refusal for the same real file, including a
    /// worktree-ancestor rediscovery of `$HOME/.cargo/config.toml`.
    fn rejection_for(&self, path: &Path) -> Option<&str> {
        let rejected = self.rejected.as_ref()?;
        (trust_match_path(path) == rejected.path).then_some(rejected.reason.as_str())
    }

    fn wrapper(&self) -> Option<&TrustedWrapper> {
        self.trusted.as_ref()?.wrapper.as_ref()
    }

    fn trusted_config(&self) -> Option<&TrustedUserConfig> {
        self.trusted.as_ref()
    }

    /// A home that happens to live inside a seed worktree or target makes the
    /// config repository-selected rather than user-selected.
    fn reject_repository_selected(&mut self, roots: &[(&str, &Path)]) {
        let Some(trusted) = self.trusted.take() else {
            return;
        };
        for (role, root) in roots {
            if trusted.path.starts_with(root) {
                self.rejected = Some(RejectedUserConfig {
                    path: trusted.path.clone(),
                    reason: format!(
                        "user Cargo-home config {} is inside {role} {}",
                        trusted.path.display(),
                        root.display()
                    ),
                });
                return;
            }
        }
        self.trusted = Some(trusted);
    }
}

#[derive(Clone, Copy)]
enum TrustedLeaf {
    Directory,
    File,
    ExecutableFile,
}

fn trust_match_path(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| {
        path.components()
            .filter(|component| !matches!(component, Component::CurDir))
            .collect()
    })
}

/// Require every component below `/` to be a real, owner-controlled object.
fn validate_trusted_components(role: &str, path: &Path, leaf: TrustedLeaf) -> Result<(), String> {
    if !path.is_absolute() || has_relative_components(path) {
        return Err(format!(
            "{role} {} must be an absolute normalized path",
            path.display()
        ));
    }
    let mut components = path.components().peekable();
    let mut current = PathBuf::from("/");
    let mut saw_component = false;
    while let Some(component) = components.next() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => {
                saw_component = true;
                current.push(name);
                let metadata = fs::symlink_metadata(&current).map_err(|error| {
                    format!(
                        "{role} {} component {} cannot be inspected: {error}",
                        path.display(),
                        current.display()
                    )
                })?;
                if metadata.file_type().is_symlink() {
                    return Err(format!(
                        "{role} {} has a symlink component {}",
                        path.display(),
                        current.display()
                    ));
                }
                let last = components.peek().is_none();
                if last {
                    match leaf {
                        TrustedLeaf::Directory => {
                            check_trusted_directory(role, path, &current, &metadata)?;
                        }
                        TrustedLeaf::File | TrustedLeaf::ExecutableFile => {
                            check_trusted_file(
                                role,
                                path,
                                &current,
                                &metadata,
                                matches!(leaf, TrustedLeaf::ExecutableFile),
                            )?;
                        }
                    }
                } else {
                    check_trusted_directory(role, path, &current, &metadata)?;
                }
            }
            _ => {
                return Err(format!(
                    "{role} {} must be an absolute normalized path",
                    path.display()
                ));
            }
        }
    }
    if !saw_component {
        return Err(format!("{role} {} has no path components", path.display()));
    }
    Ok(())
}

fn check_trusted_directory(
    role: &str,
    full: &Path,
    component: &Path,
    metadata: &fs::Metadata,
) -> Result<(), String> {
    if !metadata.is_dir() {
        return Err(untrusted_component(
            role,
            full,
            component,
            "is not a directory",
        ));
    }
    if metadata.uid() != unsafe { libc::geteuid() } && metadata.uid() != 0 {
        return Err(untrusted_component(
            role,
            full,
            component,
            "is not owned by the effective user or root",
        ));
    }
    if metadata.mode() & 0o022 != 0 {
        return Err(untrusted_component(
            role,
            full,
            component,
            "is writable by group or others",
        ));
    }
    check_trusted_acl(role, full, component)
}

fn check_trusted_file(
    role: &str,
    full: &Path,
    leaf: &Path,
    metadata: &fs::Metadata,
    executable: bool,
) -> Result<(), String> {
    if !metadata.is_file() {
        return Err(untrusted_component(
            role,
            full,
            leaf,
            "is not a regular file",
        ));
    }
    if metadata.nlink() != 1 {
        return Err(untrusted_component(
            role,
            full,
            leaf,
            "is hard-linked to another path",
        ));
    }
    if metadata.uid() != unsafe { libc::geteuid() } && metadata.uid() != 0 {
        return Err(untrusted_component(
            role,
            full,
            leaf,
            "is not owned by the effective user or root",
        ));
    }
    if metadata.mode() & 0o022 != 0 {
        return Err(untrusted_component(
            role,
            full,
            leaf,
            "is writable by group or others",
        ));
    }
    if executable && metadata.mode() & 0o111 == 0 {
        return Err(untrusted_component(role, full, leaf, "is not executable"));
    }
    check_trusted_acl(role, full, leaf)
}

fn untrusted_component(role: &str, full: &Path, component: &Path, reason: &str) -> String {
    if component == full {
        format!("{role} {} {reason}", full.display())
    } else {
        format!(
            "{role} {} component {} {reason}",
            full.display(),
            component.display()
        )
    }
}

/// Require every extended ACL entry on a wrapper path component to be a deny
/// entry by calling the exact maintenance/install trust walk
/// (`install::check_acl`). macOS sets `group:everyone deny delete` on ordinary
/// home directories, so an all-deny ACL must not reject a real user Cargo
/// home. Any allow entry is refused, and an ACL that cannot be inspected is
/// refused rather than treated as absent.
#[cfg(target_os = "macos")]
fn check_trusted_acl(role: &str, full: &Path, component: &Path) -> Result<(), String> {
    crate::install::check_acl(component).map_err(|error| {
        untrusted_component(
            role,
            full,
            component,
            &format!("extended ACL is not entirely deny-only: {error}"),
        )
    })
}

#[cfg(not(target_os = "macos"))]
fn check_trusted_acl(_role: &str, _full: &Path, _component: &Path) -> Result<(), String> {
    // POSIX ACL grants are masked by the group/other mode bits checked above.
    Ok(())
}

fn validate_trusted_user_config(path: &Path) -> Result<TrustedUserConfig, String> {
    validate_trusted_components("user Cargo-home config", path, TrustedLeaf::File)?;
    let before = FileStamp::of_file(path).map_err(|error| {
        format!(
            "user Cargo-home config {} cannot be stamped: {error}",
            path.display()
        )
    })?;
    let bytes = read_trusted_config(path)?;
    let after = FileStamp::of_file(path).map_err(|error| {
        format!(
            "user Cargo-home config {} cannot be restamped: {error}",
            path.display()
        )
    })?;
    if before != after {
        return Err(format!(
            "user Cargo-home config {} changed while it was validated",
            path.display()
        ));
    }
    let text = std::str::from_utf8(&bytes).map_err(|error| {
        format!(
            "user Cargo-home config {} is not UTF-8 TOML: {error}",
            path.display()
        )
    })?;
    let value: toml::Value = toml::from_str(text).map_err(|error| {
        format!(
            "user Cargo-home config {} cannot be parsed as TOML: {error}",
            path.display()
        )
    })?;
    let wrapper = value
        .get("build")
        .and_then(toml::Value::as_table)
        .and_then(|build| build.get("rustc-wrapper"))
        .map(|value| {
            let raw = value.as_str().ok_or_else(|| {
                format!(
                    "user Cargo-home config {} build.rustc-wrapper must be a string path",
                    path.display()
                )
            })?;
            validate_trusted_wrapper(raw)
        })
        .transpose()?;
    Ok(TrustedUserConfig {
        path: path.to_path_buf(),
        stamp: after,
        wrapper,
    })
}

fn read_trusted_config(path: &Path) -> Result<Vec<u8>, String> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        format!(
            "user Cargo-home config {} cannot be inspected: {error}",
            path.display()
        )
    })?;
    if metadata.len() > MAX_PROBE_INPUT_BYTES {
        return Err(format!(
            "user Cargo-home config {} is too large",
            path.display()
        ));
    }
    fs::read(path).map_err(|error| {
        format!(
            "user Cargo-home config {} cannot be read: {error}",
            path.display()
        )
    })
}

fn validate_trusted_wrapper(raw: &str) -> Result<TrustedWrapper, String> {
    let path = Path::new(raw);
    validate_trusted_components("build.rustc-wrapper", path, TrustedLeaf::ExecutableFile)?;
    let stamp = FileStamp::of_file(path).map_err(|error| {
        format!(
            "build.rustc-wrapper {} cannot be stamped: {error}",
            path.display()
        )
    })?;
    Ok(TrustedWrapper {
        path: path.to_path_buf(),
        stamp,
    })
}

fn revalidate_trusted_config_path(path: &Path, trusted: &TrustedUserConfig) -> Result<(), String> {
    validate_trusted_components("user Cargo-home config", path, TrustedLeaf::File)?;
    let stamp = FileStamp::of_file(path).map_err(|error| {
        format!(
            "user Cargo-home config {} cannot be restamped: {error}",
            path.display()
        )
    })?;
    if stamp != trusted.stamp {
        return Err(format!(
            "user Cargo-home config {} changed after validation",
            path.display()
        ));
    }
    Ok(())
}

fn revalidate_user_config_trust(trust: &UserConfigTrust) -> Result<(), String> {
    let Some(trusted) = &trust.trusted else {
        return Ok(());
    };
    revalidate_trusted_config_path(&trusted.path, trusted)?;
    if let Some(wrapper) = &trusted.wrapper {
        let current = validate_trusted_wrapper(wrapper.path.to_str().ok_or_else(|| {
            format!(
                "build.rustc-wrapper {} is not valid UTF-8",
                wrapper.path.display()
            )
        })?)?;
        if current != *wrapper {
            return Err(format!(
                "build.rustc-wrapper {} changed after validation",
                wrapper.path.display()
            ));
        }
    }
    Ok(())
}

/// Observe the producer invocation without executing Cargo, then bind every
/// executable and config input that could run before the first probe.
#[allow(clippy::too_many_arguments)]
fn validate_probe_inputs(
    invocation: &CargoInvocation,
    selection: Option<&rustup_proxy::Selection>,
    cargo_argument: &Path,
    donor: &Path,
    destination: &Path,
    donor_target: &Path,
    destination_target: &Path,
) -> Result<ProbeInputs, TrialError> {
    let (rustc, rustdoc) =
        select_probe_tools(invocation.program(), invocation.environment(), selection)?;
    finish_probe_inputs(
        invocation,
        (rustc, rustdoc),
        selection.cloned(),
        cargo_argument.to_path_buf(),
        donor,
        destination,
        donor_target,
        destination_target,
    )
}

/// Select RUSTC and RUSTDOC independently. An explicit override is always
/// re-resolved from the original environment spelling, so a retargeted symlink
/// cannot be hidden behind a previously canonicalized probe value.
fn select_probe_tools(
    cargo: &Path,
    environment: &EnvironmentSnapshot,
    selection: Option<&rustup_proxy::Selection>,
) -> Result<(PathBuf, Option<PathBuf>), TrialError> {
    let rustc = match environment.get("RUSTC") {
        Some(value) => {
            if value.is_empty() {
                return Err(TrialError::Refused("RUSTC is set but empty".to_owned()));
            }
            canonical_probe_executable("RUSTC", Path::new(value))?
        }
        None => match selection {
            Some(selection) => selection
                .rustc
                .as_ref()
                .ok_or_else(|| TrialError::Refused("no implicit rustup rustc selected".to_owned()))?
                .path
                .clone(),
            None => select_rustc_sibling(cargo)?,
        },
    };
    let rustdoc = match environment.get("RUSTDOC") {
        Some(value) => {
            if value.is_empty() {
                return Err(TrialError::Refused("RUSTDOC is set but empty".to_owned()));
            }
            Some(canonical_probe_executable("RUSTDOC", Path::new(value))?)
        }
        None => match selection {
            Some(selection) => selection.rustdoc.as_ref().map(|tool| tool.path.clone()),
            None => select_rustdoc_sibling(cargo)?,
        },
    };
    Ok((rustc, rustdoc))
}

#[allow(clippy::too_many_arguments)]
fn finish_probe_inputs(
    invocation: &CargoInvocation,
    (rustc, rustdoc): (PathBuf, Option<PathBuf>),
    selection: Option<rustup_proxy::Selection>,
    cargo_argument: PathBuf,
    donor: &Path,
    destination: &Path,
    donor_target: &Path,
    destination_target: &Path,
) -> Result<ProbeInputs, TrialError> {
    let environment = invocation.environment();
    let cargo_home = preflight_probe_environment(
        environment,
        donor,
        destination,
        donor_target,
        destination_target,
    )?;
    let mut user_config = UserConfigTrust::discover(environment, cargo_home.as_ref());
    user_config.reject_repository_selected(&[
        ("the donor worktree", donor),
        ("the destination worktree", destination),
        ("the donor target", donor_target),
        ("the destination target", destination_target),
    ]);

    let cargo_home_inputs = capture_cargo_home_probe_inputs(cargo_home.as_ref(), &user_config)?;
    let donor = capture_worktree_probe_inputs("donor", donor, &user_config)?;
    let destination = capture_worktree_probe_inputs("destination", destination, &user_config)?;

    if let Some(selection) = &selection {
        selection.revalidate_tools().map_err(TrialError::Refused)?;
    }
    let rustc_stamp = FileStamp::of_file(&rustc).map_err(|error| {
        TrialError::Refused(format!(
            "cannot stamp verified rustc {}: {error}",
            rustc.display()
        ))
    })?;
    let metadata_platforms =
        crate::cargo_scope::metadata_filter_platforms(&rustc, environment, donor_target)
            .map_err(TrialError::Refused)?;
    let rustc_stamp_after = FileStamp::of_file(&rustc).map_err(|error| {
        TrialError::Refused(format!(
            "cannot restamp verified rustc {}: {error}",
            rustc.display()
        ))
    })?;
    if rustc_stamp_after != rustc_stamp {
        return Err(TrialError::Refused(format!(
            "rustc {} changed while its version was verified",
            rustc.display()
        )));
    }
    let rustdoc_stamp = match &rustdoc {
        Some(rustdoc) => Some(FileStamp::of_file(rustdoc).map_err(|error| {
            TrialError::Refused(format!(
                "cannot stamp verified rustdoc {}: {error}",
                rustdoc.display()
            ))
        })?),
        None => None,
    };
    // The trusted user config and wrapper were validated before the rustc
    // probes above. Re-walk them once more so the first Cargo execution in
    // `prove_scope` sees exactly the identity this function validated.
    revalidate_user_config_trust(&user_config).map_err(TrialError::Refused)?;
    if let Some(selection) = &selection {
        selection.revalidate_tools().map_err(TrialError::Refused)?;
    }

    Ok(ProbeInputs {
        donor,
        destination,
        cargo_home: cargo_home_inputs,
        user_config,
        rustc,
        rustc_stamp,
        metadata_platforms,
        rustdoc,
        rustdoc_stamp,
        cargo_argument,
        selection,
    })
}

/// Validate every process input that could execute a program and reject an
/// observed CARGO_HOME that overlaps the worktrees or targets. This runs before
/// any rustup resolver child, so a rejected environment cannot reach rustup.
fn preflight_probe_environment(
    environment: &EnvironmentSnapshot,
    donor: &Path,
    destination: &Path,
    donor_target: &Path,
    destination_target: &Path,
) -> Result<Option<EffectiveCargoHome>, TrialError> {
    validate_executable_environment(environment)?;
    let cargo_home = cargo_home_path(environment)?;
    if let Some(cargo_home) = &cargo_home {
        for (role, path) in [
            ("donor worktree", donor),
            ("destination worktree", destination),
            ("donor target", donor_target),
            ("destination target", destination_target),
        ] {
            reject_cargo_home_overlap(role, path, &cargo_home.canonical)?;
        }
    }
    Ok(cargo_home)
}

fn validate_executable_environment(environment: &EnvironmentSnapshot) -> Result<(), TrialError> {
    for key in FORBIDDEN_EXECUTABLE_ENV {
        if environment.get(key).is_some_and(|value| !value.is_empty()) {
            return Err(TrialError::Refused(format!(
                "{key} must be unset for a seed probe; wrappers and executable overrides are not \
                 bound by this release"
            )));
        }
    }
    Ok(())
}

fn select_rustc_sibling(cargo: &Path) -> Result<PathBuf, TrialError> {
    let sibling = cargo
        .parent()
        .ok_or_else(|| {
            TrialError::Refused(format!(
                "Cargo {} has no toolchain sibling directory",
                cargo.display()
            ))
        })?
        .join("rustc");
    canonical_probe_executable("toolchain sibling rustc", &sibling)
}

fn select_rustdoc_sibling(cargo: &Path) -> Result<Option<PathBuf>, TrialError> {
    let sibling = cargo
        .parent()
        .ok_or_else(|| {
            TrialError::Refused(format!(
                "Cargo {} has no toolchain sibling directory",
                cargo.display()
            ))
        })?
        .join("rustdoc");
    match fs::canonicalize(&sibling) {
        Ok(path) => canonical_probe_executable("toolchain sibling rustdoc", &path).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(TrialError::Refused(format!(
            "cannot resolve toolchain sibling rustdoc {}: {error}",
            sibling.display()
        ))),
    }
}

fn canonical_probe_executable(role: &str, path: &Path) -> Result<PathBuf, TrialError> {
    if !path.is_absolute() || has_relative_components(path) {
        return Err(TrialError::Refused(format!(
            "{role} must be an absolute normalized executable path, got {}",
            path.display()
        )));
    }
    let canonical = fs::canonicalize(path).map_err(|error| {
        TrialError::Refused(format!("cannot resolve {role} {}: {error}", path.display()))
    })?;
    let metadata = fs::symlink_metadata(&canonical).map_err(|error| {
        TrialError::Refused(format!(
            "cannot inspect {role} {}: {error}",
            canonical.display()
        ))
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(TrialError::Refused(format!(
            "{role} {} is not a regular resolved file",
            canonical.display()
        )));
    }
    if metadata.mode() & 0o111 == 0 {
        return Err(TrialError::Refused(format!(
            "{role} {} is not executable",
            canonical.display()
        )));
    }
    Ok(canonical)
}

/// The effective Cargo home as Cargo reads it and its canonical identity.
///
/// The original spelling is kept because Cargo reads `$CARGO_HOME/config.toml`
/// through it. Canonicalization is only for identity/overlap comparisons and
/// must never erase an alias before trust is decided.
#[derive(Clone, Debug, PartialEq, Eq)]
struct EffectiveCargoHome {
    original: PathBuf,
    canonical: PathBuf,
}

fn cargo_home_path(
    environment: &EnvironmentSnapshot,
) -> Result<Option<EffectiveCargoHome>, TrialError> {
    if let Some(value) = environment.get("CARGO_HOME") {
        if value.is_empty() {
            return Err(TrialError::Refused(
                "CARGO_HOME is set but empty".to_owned(),
            ));
        }
        let path = Path::new(value);
        if !path.is_absolute() || has_relative_components(path) {
            return Err(TrialError::Refused(format!(
                "CARGO_HOME must be an absolute normalized directory, got {}",
                path.display()
            )));
        }
        let canonical = canonical_optional_directory("CARGO_HOME", path)?;
        return Ok(Some(EffectiveCargoHome {
            original: path.to_path_buf(),
            canonical,
        }));
    }
    if let Some(home) = environment.get("HOME") {
        if home.is_empty() {
            return Ok(None);
        }
        let home = Path::new(home);
        if !home.is_absolute() || has_relative_components(home) {
            return Err(TrialError::Refused(format!(
                "HOME must be an absolute normalized directory, got {}",
                home.display()
            )));
        }
        let original = home.join(".cargo");
        let canonical = canonical_optional_directory("CARGO_HOME", &original)?;
        return Ok(Some(EffectiveCargoHome {
            original,
            canonical,
        }));
    }
    Ok(None)
}

/// Validate the exact effective `CARGO_HOME` spelling Cargo will read.
///
/// Licensing a wrapper requires an existing, strictly trusted Cargo home.
fn validate_effective_cargo_home(home: &EffectiveCargoHome) -> Result<(), TrialError> {
    validate_trusted_components(
        "effective CARGO_HOME",
        &home.original,
        TrustedLeaf::Directory,
    )
    .map_err(TrialError::Refused)?;
    let canonical = fs::canonicalize(&home.original).map_err(|error| {
        TrialError::Refused(format!(
            "cannot resolve effective CARGO_HOME {}: {error}",
            home.original.display()
        ))
    })?;
    if canonical != home.canonical {
        return Err(TrialError::Refused(format!(
            "effective CARGO_HOME {} changed while it was validated",
            home.original.display()
        )));
    }
    Ok(())
}

fn canonical_optional_directory(role: &str, path: &Path) -> Result<PathBuf, TrialError> {
    match fs::canonicalize(path) {
        Ok(canonical) => {
            let metadata = fs::symlink_metadata(&canonical).map_err(|error| {
                TrialError::Refused(format!(
                    "cannot inspect {role} {}: {error}",
                    canonical.display()
                ))
            })?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(TrialError::Refused(format!(
                    "{role} {} is not a real directory",
                    canonical.display()
                )));
            }
            Ok(canonical)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let parent = path.parent().ok_or_else(|| {
                TrialError::Refused(format!("{role} {} has no parent", path.display()))
            })?;
            let name = path.file_name().ok_or_else(|| {
                TrialError::Refused(format!("{role} {} has no file name", path.display()))
            })?;
            // Absence is safe only once every component of the original
            // parent spelling is trusted, even when no wrapper was discovered.
            // Conservatively require the immediate parent to exist.
            validate_trusted_components(role, parent, TrustedLeaf::Directory)
                .map_err(TrialError::Refused)?;
            // A trailing slash would make lstat follow a dangling leaf link.
            match fs::symlink_metadata(parent.join(name)) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Ok(_) => {
                    return Err(TrialError::Refused(format!(
                        "{role} {} is not absent (possibly a dangling symlink)",
                        path.display()
                    )));
                }
                Err(error) => {
                    return Err(TrialError::Refused(format!(
                        "cannot inspect {role} {}: {error}",
                        path.display()
                    )));
                }
            }
            let canonical_parent = fs::canonicalize(parent).map_err(|error| {
                TrialError::Refused(format!(
                    "cannot resolve {role} parent {}: {error}",
                    parent.display()
                ))
            })?;
            Ok(canonical_parent.join(name))
        }
        Err(error) => Err(TrialError::Refused(format!(
            "cannot resolve {role} {}: {error}",
            path.display()
        ))),
    }
}

fn reject_cargo_home_overlap(role: &str, path: &Path, cargo_home: &Path) -> Result<(), TrialError> {
    let path_identity = super::staging::directory_identity_of(path).ok();
    let home_identity = super::staging::directory_identity_of(cargo_home).ok();
    let lexical = path.starts_with(cargo_home) || cargo_home.starts_with(path);
    let native = match (path_identity, home_identity) {
        (Some(left), Some(right)) => left == right,
        _ => false,
    };
    if lexical || native {
        return Err(TrialError::Refused(format!(
            "CARGO_HOME {} overlaps {role} {}; Cargo cache bookkeeping must not write into a \
             seeded worktree or target",
            cargo_home.display(),
            path.display()
        )));
    }
    Ok(())
}

fn capture_worktree_probe_inputs(
    role: &str,
    worktree: &Path,
    user_config: &UserConfigTrust,
) -> Result<BTreeMap<String, Vec<u8>>, TrialError> {
    let manifest = worktree.join("Cargo.toml");
    let metadata = fs::symlink_metadata(&manifest).map_err(|error| {
        TrialError::Refused(format!(
            "cannot inspect {role} manifest {}: {error}",
            manifest.display()
        ))
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(TrialError::Refused(format!(
            "{role} manifest {} is not a regular non-symlink file",
            manifest.display()
        )));
    }
    let mut signature = build_input_signature(worktree, user_config)?;
    for name in ["Cargo.toml", "Cargo.lock"] {
        let path = worktree.join(name);
        if let Some(bytes) = read_probe_input(&path, role)? {
            signature.insert(format!("worktree/{name}"), bytes);
        }
    }
    for ancestor in worktree.ancestors() {
        for name in [".cargo/config.toml", ".cargo/config"] {
            let path = ancestor.join(name);
            if let Some(bytes) = read_probe_input(&path, role)? {
                validate_probe_config(&path, &bytes, user_config)?;
            }
        }
    }
    Ok(signature)
}

fn capture_cargo_home_probe_inputs(
    home: Option<&EffectiveCargoHome>,
    user_config: &UserConfigTrust,
) -> Result<BTreeMap<String, Vec<u8>>, TrialError> {
    let mut signature = BTreeMap::new();
    if let Some(home) = home {
        if user_config.wrapper().is_some() {
            validate_effective_cargo_home(home)?;
        }
        for name in ["config.toml", "config"] {
            let path = home.original.join(name);
            if let Some(bytes) = read_probe_input(&path, "CARGO_HOME")? {
                validate_probe_config(&path, &bytes, user_config)?;
                signature.insert(format!("cargo_home/{name}"), bytes);
            }
        }
    }
    if let Some(trusted) = user_config.trusted_config() {
        // Cargo prefers the legacy name. In its presence the TOML file
        // cannot license a wrapper or be deduplicated as a global input.
        if signature.contains_key("cargo_home/config") {
            return Err(TrialError::Refused(format!(
                "trusted user Cargo-home config {} is shadowed by legacy config",
                trusted.path.display()
            )));
        }
        if !signature.contains_key("cargo_home/config.toml")
            || !home.is_some_and(|home| home.original.join("config.toml") == trusted.path)
        {
            return Err(TrialError::Refused(format!(
                "trusted user Cargo-home config {} is not an effective global Cargo config",
                trusted.path.display()
            )));
        }
        revalidate_trusted_config_path(&trusted.path, trusted).map_err(TrialError::Refused)?;
    }
    Ok(signature)
}

fn read_probe_input(path: &Path, role: &str) -> Result<Option<Vec<u8>>, TrialError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(TrialError::Refused(format!(
                "cannot inspect {role} probe input {}: {error}",
                path.display()
            )));
        }
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(TrialError::Refused(format!(
            "{role} probe input {} is not a regular non-symlink file",
            path.display()
        )));
    }
    if metadata.len() > MAX_PROBE_INPUT_BYTES {
        return Err(TrialError::Refused(format!(
            "{role} probe input {} is too large",
            path.display()
        )));
    }
    fs::read(path).map(Some).map_err(|error| {
        TrialError::Refused(format!(
            "cannot read {role} probe input {}: {error}",
            path.display()
        ))
    })
}

/// Refuse config syntax that can select another executable. `include` could
/// inject such a setting through an unstamped file, and `build.rustc`/
/// wrappers would replace the toolchain this seed verified.
///
/// The sole exception is `build.rustc-wrapper` in the actual user Cargo-home
/// `config.toml`. That config must be rediscovered as the same real file with
/// the same FileStamp identity; repository, legacy, included, copied and
/// aliased configs keep the unconditional refusal.
fn validate_probe_config(
    path: &Path,
    bytes: &[u8],
    user_config: &UserConfigTrust,
) -> Result<(), TrialError> {
    let text = std::str::from_utf8(bytes).map_err(|error| {
        TrialError::Refused(format!(
            "Cargo config {} is not UTF-8 TOML: {error}",
            path.display()
        ))
    })?;
    let value: toml::Value = toml::from_str(text).map_err(|error| {
        TrialError::Refused(format!(
            "cannot parse Cargo config {}: {error}",
            path.display()
        ))
    })?;
    let Some(table) = value.as_table() else {
        return Err(TrialError::Refused(format!(
            "Cargo config {} is not a TOML table",
            path.display()
        )));
    };
    if table.contains_key("include") {
        return Err(TrialError::Refused(format!(
            "Cargo config {} uses include; an included file could select a different executable",
            path.display()
        )));
    }
    if let Some(build) = table.get("build").and_then(toml::Value::as_table) {
        for key in [
            "rustc",
            "rustdoc",
            "rustc-workspace-wrapper",
            "rustdoc-wrapper",
        ] {
            if build.contains_key(key) {
                return Err(TrialError::Refused(format!(
                    "Cargo config {} selects build.{key}; no path config may choose a program \
                     before seed validation",
                    path.display()
                )));
            }
        }
        if let Some(value) = build.get("rustc-wrapper") {
            let raw = value.as_str().ok_or_else(|| {
                TrialError::Refused(format!(
                    "Cargo config {} build.rustc-wrapper must be a string path",
                    path.display()
                ))
            })?;
            validate_rustc_wrapper_config(path, raw, user_config)?;
        }
    }
    if let Some(env) = table.get("env").and_then(toml::Value::as_table) {
        // A trusted user wrapper is executed by Cargo with the config-injected
        // environment. Every other config is untrusted: it may not inject any
        // environment value (not only a fixed executable-name subset) into the
        // wrapper's process. The trusted user config itself keeps the existing
        // selector restrictions below.
        if user_config.wrapper().is_some()
            && user_config.trusted_for(path).is_none()
            && let Some(key) = env.keys().next()
        {
            return Err(TrialError::Refused(format!(
                "Cargo config {} sets [env] {key} while build.rustc-wrapper is active from the \
                 trusted user Cargo-home config; a non-user config may not inject environment \
                 values into the wrapper process",
                path.display()
            )));
        }
        for key in FORBIDDEN_EXECUTABLE_ENV
            .iter()
            .copied()
            .chain(["RUSTC", "RUSTDOC"])
        {
            if env.contains_key(key) {
                return Err(TrialError::Refused(format!(
                    "Cargo config {} sets executable override {key}",
                    path.display()
                )));
            }
        }
    }
    Ok(())
}

fn validate_rustc_wrapper_config(
    path: &Path,
    raw: &str,
    user_config: &UserConfigTrust,
) -> Result<(), TrialError> {
    let Some(trusted) = user_config.trusted_for(path) else {
        if let Some(reason) = user_config.rejection_for(path) {
            return Err(TrialError::Refused(format!(
                "Cargo config {} selects build.rustc-wrapper, but the actual user Cargo-home \
                 config is not trusted: {reason}; no path config may choose a program before \
                 seed validation",
                path.display()
            )));
        }
        return Err(TrialError::Refused(format!(
            "Cargo config {} selects build.rustc-wrapper outside the trusted user Cargo-home \
             config.toml; repository, copied, legacy, aliased and alternate-CARGO_HOME configs may \
             not choose a program before seed validation (trust is bound to $HOME/.cargo/\
             config.toml, not to CARGO_HOME)",
            path.display()
        )));
    };

    // Re-walk the exact config path rather than adopting a later lookup, and
    // require the FileStamp identity captured when trust was established.
    revalidate_trusted_config_path(path, trusted).map_err(|reason| {
        TrialError::Refused(format!(
            "Cargo config {} became untrusted before seed validation: {reason}",
            path.display()
        ))
    })?;

    let wrapper = validate_trusted_wrapper(raw).map_err(|reason| {
        TrialError::Refused(format!(
            "Cargo config {} selects an untrusted build.rustc-wrapper: {reason}",
            path.display()
        ))
    })?;
    if trusted.wrapper.as_ref() != Some(&wrapper) {
        return Err(TrialError::Refused(format!(
            "Cargo config {} build.rustc-wrapper changed after the user Cargo-home config was \
             validated",
            path.display()
        )));
    }
    Ok(())
}

/// Re-check the pre-probe config bytes and toolchain stamps at the publication
/// boundary without adopting a fresh identity.
fn revalidate_probe_inputs(context: &SeedFinalContext<'_>) -> Result<(), String> {
    context
        .proof
        .revalidate_static_binding()
        .map_err(|error| format!("original Cargo scope binding changed: {error}"))?;
    let invocation = context.proof.invocation();
    let environment = invocation.environment();
    // Re-resolve from each worktree's actual cwd and the original environment.
    // Directory overrides and pinned rustup executable stamps must not change
    // between validation and publication, and explicit RUSTC/RUSTDOC paths are
    // canonicalized again from their original spellings so a retargeted symlink
    // cannot bypass the check.
    let donor_selection = rustup_proxy::resolve_selection(
        &context.probe_inputs.cargo_argument,
        context.donor,
        environment,
        &context.rustup_scratch.cargo_home,
    )
    .map_err(|error| format!("donor rustup selection changed: {error}"))?;
    let destination_selection = rustup_proxy::resolve_selection(
        &context.probe_inputs.cargo_argument,
        context.destination,
        environment,
        &context.rustup_scratch.cargo_home,
    )
    .map_err(|error| format!("recipient rustup selection changed: {error}"))?;
    if donor_selection != destination_selection || donor_selection != context.probe_inputs.selection
    {
        return Err(format!(
            "rustup toolchain selection changed before publication: donor {:?}, recipient {:?},              expected {:?}",
            donor_selection, destination_selection, context.probe_inputs.selection
        ));
    }
    let (rustc, rustdoc) =
        select_probe_tools(invocation.program(), environment, donor_selection.as_ref())
            .map_err(|error| error.to_string())?;
    if rustc != context.probe_inputs.rustc || rustdoc != context.probe_inputs.rustdoc {
        return Err("observed compiler selection changed before publication".to_owned());
    }
    let user_config = &context.probe_inputs.user_config;
    revalidate_user_config_trust(user_config)?;
    let effective_cargo_home = cargo_home_path(environment).map_err(|error| error.to_string())?;
    let current_cargo_home =
        capture_cargo_home_probe_inputs(effective_cargo_home.as_ref(), user_config)
            .map_err(|error| error.to_string())?;
    let current_donor = capture_worktree_probe_inputs("donor", context.donor, user_config)
        .map_err(|error| error.to_string())?;
    let current_destination =
        capture_worktree_probe_inputs("destination", context.destination, user_config)
            .map_err(|error| error.to_string())?;
    if current_donor != context.probe_inputs.donor
        || current_destination != context.probe_inputs.destination
        || current_cargo_home != context.probe_inputs.cargo_home
    {
        return Err("Cargo config/manifest inputs changed before publication".to_owned());
    }
    revalidate_compiler_stamps(context.probe_inputs)
}

fn revalidate_compiler_stamps(probe_inputs: &ProbeInputs) -> Result<(), String> {
    let rustc_stamp = FileStamp::of_file(&probe_inputs.rustc)
        .map_err(|error| format!("cannot restamp rustc: {error}"))?;
    if rustc_stamp != probe_inputs.rustc_stamp {
        return Err("verified rustc identity/stamp changed before publication".to_owned());
    }
    if let (Some(rustdoc), Some(stamp)) = (&probe_inputs.rustdoc, probe_inputs.rustdoc_stamp) {
        let current = FileStamp::of_file(rustdoc)
            .map_err(|error| format!("cannot restamp rustdoc: {error}"))?;
        if current != stamp {
            return Err("verified rustdoc identity/stamp changed before publication".to_owned());
        }
    }
    if let Some(wrapper) = probe_inputs.user_config.wrapper() {
        let current = FileStamp::of_file(&wrapper.path).map_err(|error| {
            format!(
                "cannot restamp verified build.rustc-wrapper {}: {error}",
                wrapper.path.display()
            )
        })?;
        if current != wrapper.stamp {
            return Err(format!(
                "verified build.rustc-wrapper {} identity/stamp changed before publication",
                wrapper.path.display()
            ));
        }
    }
    Ok(())
}

fn enforce_final_binding(
    context: &SeedFinalContext<'_>,
    expected_member_selection: Option<&Value>,
    destination_parent: &CheckedParent,
    staging_root: &CheckedParent,
) -> Result<(), String> {
    if destination_parent.identity() != context.recipient_identity {
        return Err(
            "destination parent descriptor is not the original recipient directory".to_owned(),
        );
    }
    let current_git = read_worktree_head(context.destination).map_err(|error| error.to_string())?;
    if current_git.git_dir != context.recipient_git.git_dir
        || current_git.common_dir != context.recipient_git.common_dir
        || current_git.backref != context.recipient_git.backref
        || current_git.head != context.recipient_git.head
    {
        return Err(
            "recipient Git worktree/backref or recorded HEAD changed before publication".to_owned(),
        );
    }
    let current_identity = super::staging::directory_identity_of(context.destination)
        .map_err(|error| format!("cannot recheck recipient directory identity: {error}"))?;
    if current_identity != context.recipient_identity {
        return Err("original recipient directory identity changed before publication".to_owned());
    }
    revalidate_probe_inputs(context)?;

    // Re-run the locked offline graph in the isolated scratch target so a
    // recipient Cargo.toml/lock/config substitution or a changed donor graph
    // is detected without creating the destination target.
    let donor_graph = run_full_metadata_with_target_dir(
        context.proof.invocation(),
        context.donor,
        &context.scratch.target,
    )
    .map_err(|error| error.to_string())?;
    let recipient_graph = run_full_metadata_with_target_dir(
        context.proof.invocation(),
        context.destination,
        &context.scratch.target,
    )
    .map_err(|error| error.to_string())?;
    verify_equivalent_metadata(
        context.donor_metadata,
        &donor_graph,
        context.donor,
        context.donor,
    )
    .map_err(|error| error.to_string())?;
    verify_equivalent_metadata(
        &donor_graph,
        &recipient_graph,
        context.donor,
        context.destination,
    )
    .map_err(|error| error.to_string())?;

    if let Some(expected) = expected_member_selection {
        let inventory = list_seed_inventory(
            context.proof.invocation(),
            context.donor,
            context.destination,
            context.metadata,
            context.scratch,
            Some(staging_root),
        )
        .map_err(|error| error.to_string())?;
        let replanned = member_trial::plan_existing_cache(
            context.donor,
            context.destination,
            "debug",
            context.metadata,
            &inventory,
        )
        .map_err(|error| error.to_string())?;
        let current = member_selection_evidence(&replanned.report());
        if &current != expected {
            return Err(
                "admitted source selection changed between planning and publication".to_owned(),
            );
        }
    }

    revalidate_probe_inputs(context)?;
    context
        .donor_layout
        .revalidate(&context.metadata.target_directory)?;
    // Final identity check closes the path-read window used by the Git and
    // graph checks above.
    let current_identity = super::staging::directory_identity_of(context.destination)
        .map_err(|error| format!("cannot recheck recipient directory identity: {error}"))?;
    if current_identity != context.recipient_identity {
        return Err("original recipient directory identity changed before publication".to_owned());
    }
    Ok(())
}

/// The part of the member report that proves which local source units were
/// admitted. Timestamps are intentionally excluded because a replan computes a
/// fresh clock bound.
fn member_selection_evidence(report: &MemberReport) -> Value {
    serde_json::json!({
        "admitted": report.admitted,
        "excluded": report.excluded,
        "reason_counts": report.reason_counts,
        "artifact_count": report.artifact_count,
        "bytes": report.bytes,
    })
}

fn run_seed_engine(request: SeedRunRequest<'_>) -> Result<SeedTrialReport, TrialError> {
    let donor = canonical_worktree_arg("donor worktree", request.donor_worktree)?;
    let destination = canonical_worktree_arg("destination worktree", request.destination_worktree)?;
    if donor == destination {
        return Err(TrialError::Refused(
            "donor and destination worktrees must be distinct".to_owned(),
        ));
    }
    if donor.starts_with(&destination) || destination.starts_with(&donor) {
        return Err(TrialError::Refused(
            "donor and destination worktrees must not contain one another".to_owned(),
        ));
    }

    let donor_git = read_worktree_head(&donor)?;
    let destination_git = read_worktree_head(&destination)?;
    if donor_git.common_dir != destination_git.common_dir {
        return Err(TrialError::Refused(format!(
            "donor worktree {} and destination worktree {} are not in the same Git repository",
            donor.display(),
            destination.display()
        )));
    }

    let donor_target = canonical_existing_dir("donor target", &donor.join("target"))?;
    let destination_target = destination.join("target");
    require_absent_target(&destination_target)?;
    ensure_same_device(
        "donor target",
        &donor_target,
        "destination worktree",
        &destination,
    )?;

    // Capture the original recipient directory identity before any Cargo
    // probe. The staging plan and the final publication check both bind to this
    // identity instead of a later path lookup.
    let recipient_identity =
        super::staging::directory_identity_of(&destination).map_err(|error| {
            TrialError::Refused(format!(
                "cannot identify recipient directory {}: {error}",
                destination.display()
            ))
        })?;

    let parent = destination.parent().ok_or_else(|| {
        TrialError::Refused(format!(
            "destination worktree {} has no parent directory",
            destination.display()
        ))
    })?;
    let scratch_parent = canonical_existing_dir("destination worktree parent", parent)?;

    let cargo_argument = require_absolute_cargo(request.cargo)?;
    let bootstrap = observe_invocation(&cargo_argument, &donor)?;
    // Reject an invalid or overlapping environment before any resolver child
    // can run. rustup 1.29 startup cleanup mutates `$CARGO_HOME/bin`, so this
    // ordering is part of the no-user-side-effects contract.
    preflight_probe_environment(
        bootstrap.environment(),
        &donor,
        &destination,
        &donor_target,
        &destination_target,
    )?;
    let rustup_scratch = RustupResolutionScratch::create(&scratch_parent)?;
    let donor_selection = rustup_proxy::resolve_selection(
        &cargo_argument,
        &donor,
        bootstrap.environment(),
        &rustup_scratch.cargo_home,
    )
    .map_err(TrialError::Refused)?;
    let destination_selection = rustup_proxy::resolve_selection(
        &cargo_argument,
        &destination,
        bootstrap.environment(),
        &rustup_scratch.cargo_home,
    )
    .map_err(TrialError::Refused)?;
    if donor_selection != destination_selection {
        return Err(TrialError::Refused(format!(
            "donor and recipient rustup toolchain selections differ: donor {:?}, recipient {:?};              a directory override may not redirect only one side of a seed",
            donor_selection, destination_selection
        )));
    }
    let selection = donor_selection;
    let cargo = match &selection {
        Some(selection) => selection.cargo.path.clone(),
        None => canonical_cargo(&cargo_argument)?,
    };
    let invocation = if cargo_argument == cargo {
        bootstrap
    } else {
        observe_invocation(&cargo, &donor)?
    };
    let probe_inputs = validate_probe_inputs(
        &invocation,
        selection.as_ref(),
        &cargo_argument,
        &donor,
        &destination,
        &donor_target,
        &destination_target,
    )?;
    let invocation = invocation
        .with_seed_probe_tools(&probe_inputs.rustc, probe_inputs.rustdoc.as_deref())
        .with_metadata_filter_platforms(probe_inputs.metadata_platforms.iter().cloned());
    // Gate the modern whole-unit layout before metadata probes can mask an old
    // Cargo with a different (also unsupported) metadata shape. The exact
    // version diagnostic is the stable refusal users and regressions rely on.
    let probe_environment: Vec<_> = invocation
        .probe_environment()
        .iter()
        .map(|(key, value)| (key.to_os_string(), value.to_os_string()))
        .collect();
    member_trial::require_pinned_cargo(
        invocation.program(),
        &donor,
        &probe_environment,
        &rustup_scratch.cargo_home,
    )
    .map_err(TrialError::Plan)?;
    let proof = prove_scope(&invocation, &donor_target)?;
    ensure_workspace_is(&proof, &donor)?;
    if !proof.invocation().args().is_empty() {
        return Err(TrialError::Refused(
            "the whole-target seed requires a default producer invocation; observed producer \
             arguments cannot be replayed for full cargo metadata"
                .to_owned(),
        ));
    }

    let donor_metadata_bytes = run_full_metadata(proof.invocation(), &donor)?;
    let metadata = member_trial::parse_cargo_metadata(&donor_metadata_bytes)?;
    verify_member_metadata(
        &donor_metadata_bytes,
        &metadata,
        &proof,
        &donor,
        &donor_target,
    )?;

    let recipient_metadata_bytes = run_full_metadata(proof.invocation(), &destination)?;
    verify_recipient_metadata(&recipient_metadata_bytes, &destination, &destination_target)?;
    require_absent_target(&destination_target).map_err(|error| {
        TrialError::Refused(format!(
            "recipient metadata probe left destination target state behind: {error}"
        ))
    })?;
    verify_equivalent_metadata(
        &donor_metadata_bytes,
        &recipient_metadata_bytes,
        &donor,
        &destination,
    )?;
    verify_compatible_build_inputs(&donor, &destination, &probe_inputs.user_config)?;

    let scratch = PackageInventoryScratch::create(&scratch_parent)?;
    let donor_layout = whole_target::inspect_target(&donor_target)?;
    let final_context = SeedFinalContext {
        donor: &donor,
        destination: &destination,
        donor_metadata: &donor_metadata_bytes,
        recipient_git: &destination_git,
        recipient_identity,
        probe_inputs: &probe_inputs,
        proof: &proof,
        scratch: &scratch,
        rustup_scratch: &rustup_scratch,
        metadata: &metadata,
        donor_layout: &donor_layout,
    };

    let mut report = if request.local_reuse {
        seed_members(
            &donor,
            &destination,
            &donor_target,
            &metadata,
            &proof,
            &scratch,
            &final_context,
            request.schema,
        )?
    } else {
        seed_basic(
            &donor,
            &destination,
            &donor_target,
            &metadata,
            &final_context,
            request.schema,
        )?
    };
    report.head_commit = donor_git.head;
    report.destination_head_commit = destination_git.head;
    Ok(report)
}

fn require_absent_target(target: &Path) -> Result<(), TrialError> {
    match fs::symlink_metadata(target) {
        Ok(_) => Err(TrialError::Refused(format!(
            "destination target {} already exists; a seed destination must be absent",
            target.display()
        ))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(TrialError::Refused(format!(
            "cannot inspect destination target {}: {error}",
            target.display()
        ))),
    }
}

fn ensure_same_device(
    left_role: &str,
    left: &Path,
    right_role: &str,
    right: &Path,
) -> Result<(), TrialError> {
    let left_metadata = fs::symlink_metadata(left).map_err(|error| {
        TrialError::Refused(format!(
            "cannot inspect {left_role} {}: {error}",
            left.display()
        ))
    })?;
    let right_metadata = fs::symlink_metadata(right).map_err(|error| {
        TrialError::Refused(format!(
            "cannot inspect {right_role} {}: {error}",
            right.display()
        ))
    })?;
    if left_metadata.dev() != right_metadata.dev() {
        return Err(TrialError::Refused(format!(
            "{left_role} {} is on volume {}, but {right_role} {} is on volume {}; a native \
             copy-on-write seed requires one volume",
            left.display(),
            left_metadata.dev(),
            right.display(),
            right_metadata.dev()
        )));
    }
    Ok(())
}

/// Plan the basic arm: whole-target clone, drop every local unit, publish.
fn seed_basic(
    donor: &Path,
    destination: &Path,
    donor_target: &Path,
    metadata: &member_trial::CargoMetadata,
    final_context: &SeedFinalContext<'_>,
    schema: &'static str,
) -> Result<SeedTrialReport, TrialError> {
    let outcome = whole_target::plan_basic(
        donor,
        destination,
        metadata,
        final_context.recipient_identity,
    )?;
    if outcome.external_units == 0 {
        return Ok(basic_seed_refusal(&outcome, schema));
    }
    revalidate_scope(final_context, donor_target)?;
    let check = FinalPublicationCheck {
        context: final_context,
        expected_member_selection: None,
    };
    let published = publish_whole_target(&outcome, &RefuseFutureMtimes, &check)?;
    Ok(whole_target_report(&outcome, published, schema))
}

/// Structured refusal for a basic/no-local-reuse seed with no retained
/// external unit. It creates no target and claims no whole-target clone.
fn basic_seed_refusal(outcome: &WholeTargetPlanOut, schema: &'static str) -> SeedTrialReport {
    SeedTrialReport {
        schema,
        complete: false,
        status: Some("refused"),
        reason: Some("no-publishable-units"),
        mode: "basic",
        destination_worktree: outcome.destination_worktree.clone(),
        donor_worktree: outcome.donor_worktree.clone(),
        donor_target_root: outcome.plan.source().root().to_path_buf(),
        published_target: None,
        artifact_relative: None,
        donor_artifact: None,
        destination_artifact: None,
        bytes: 0,
        donor_volume: 0,
        donor_file_id: 0,
        clone_volume: 0,
        clone_file_id: 0,
        clone_hard_links: 0,
        head_commit: String::new(),
        destination_head_commit: String::new(),
        inert_dep_info_only: false,
        fingerprint_transferred: false,
        incremental_transferred: false,
        loadable_artifact_transferred: false,
        freshness_transferred: false,
        admitted: outcome.admitted,
        excluded: outcome.excluded,
        cold_locals: outcome.excluded,
        external_units: outcome.external_units,
        reasons: outcome.reasons.clone(),
        whole_target_clone: false,
        preserved_cachedir_tag: None,
        member: None,
    }
}

/// A private `CARGO_HOME` for rustup resolver children only.
///
/// rustup 1.29 startup cleanup can remove `$CARGO_HOME/bin/rustup-init`. The
/// resolver must never receive the observed user Cargo home, so every `which`
/// child gets this empty directory under the destination parent. It is removed
/// on drop and never stores registry, credentials, or toolchain state.
struct RustupResolutionScratch {
    root: PathBuf,
    cargo_home: PathBuf,
}

impl RustupResolutionScratch {
    fn create(parent: &Path) -> Result<Self, TrialError> {
        let parent_metadata = fs::symlink_metadata(parent).map_err(|error| {
            TrialError::Refused(format!(
                "cannot inspect rustup resolution scratch boundary {}: {error}",
                parent.display()
            ))
        })?;
        if parent_metadata.file_type().is_symlink() || !parent_metadata.is_dir() {
            return Err(TrialError::Refused(format!(
                "rustup resolution scratch boundary {} is not a real directory",
                parent.display()
            )));
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let root = parent.join(format!(
            "ferun-rustup-resolution-{}-{nanos}",
            std::process::id()
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .map_err(|error| {
                TrialError::Refused(format!(
                    "cannot create rustup resolution scratch root {}: {error}",
                    root.display()
                ))
            })?;
        let cargo_home = root.join("cargo-home");
        if let Err(error) = fs::DirBuilder::new().mode(0o700).create(&cargo_home) {
            let _ = fs::remove_dir_all(&root);
            return Err(TrialError::Refused(format!(
                "cannot create rustup resolution CARGO_HOME {}: {error}",
                cargo_home.display()
            )));
        }
        Ok(Self { root, cargo_home })
    }
}

impl Drop for RustupResolutionScratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// A private scratch root for read-only Cargo package listings.
///
/// The listing borrows Cargo's pinned `package --list` selection. Cargo's own
/// listing never resolves the registry or rewrites lock files when run with
/// `--exclude-lockfile`; combined with `--offline` and an empty isolated
/// `CARGO_HOME` inside the caller-verified scratch boundary, it cannot touch
/// the real `CARGO_HOME`, the global `.package-cache`, or the `.global-cache`
/// tracker, and it never leaves owned scratch bytes behind.
struct PackageInventoryScratch {
    /// `CARGO_TARGET_DIR` sink; holds only Cargo-created target files.
    target: PathBuf,
    /// `CARGO_HOME`; kept empty (no config, credentials, registry, or caches).
    cargo_home: PathBuf,
}

impl PackageInventoryScratch {
    /// Create a private `0700` scratch tree under one verified boundary.
    ///
    /// The production caller passes the canonical parent of the destination
    /// worktree, which is outside both worktrees and adjacent to the verified
    /// publish parent. No data is written outside this one unique, owned
    /// directory, which is removed on drop.
    fn create(parent: &Path) -> Result<Self, TrialError> {
        let parent_metadata = fs::symlink_metadata(parent).map_err(|error| {
            TrialError::Refused(format!(
                "cannot inspect package inventory scratch boundary {}: {error}",
                parent.display()
            ))
        })?;
        if parent_metadata.file_type().is_symlink() || !parent_metadata.is_dir() {
            return Err(TrialError::Refused(format!(
                "package inventory scratch boundary {} is not a real directory",
                parent.display()
            )));
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let root = parent.join(format!(
            "ferun-package-inventory-{}-{nanos}",
            std::process::id()
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .map_err(|error| {
                TrialError::Refused(format!(
                    "cannot create package inventory scratch root {}: {error}",
                    root.display()
                ))
            })?;
        for name in ["target", "cargo-home"] {
            if let Err(error) = fs::DirBuilder::new().mode(0o700).create(root.join(name)) {
                let _ = fs::remove_dir_all(&root);
                return Err(TrialError::Refused(format!(
                    "cannot create package inventory scratch directory {}/{}: {error}",
                    root.display(),
                    name
                )));
            }
        }
        Ok(Self {
            target: root.join("target"),
            cargo_home: root.join("cargo-home"),
        })
    }
}

impl Drop for PackageInventoryScratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(
            self.target
                .parent()
                .expect("package inventory scratch root has a parent"),
        );
    }
}

/// Clone a pure-modern donor or stage just the admitted local files of a mixed donor.
#[allow(clippy::too_many_arguments)]
fn seed_members(
    donor: &Path,
    destination: &Path,
    donor_target: &Path,
    metadata: &member_trial::CargoMetadata,
    proof: &ScopeProof,
    scratch: &PackageInventoryScratch,
    final_context: &SeedFinalContext<'_>,
    schema: &'static str,
) -> Result<SeedTrialReport, TrialError> {
    let inventory = list_seed_inventory(
        proof.invocation(),
        donor,
        destination,
        metadata,
        scratch,
        None,
    )?;
    let member_plan =
        member_trial::plan_existing_cache(donor, destination, "debug", metadata, &inventory)?;
    let external_units = member_plan
        .units
        .iter()
        .filter(|unit| unit.origin != member_trial::PackageOrigin::LocalPath)
        .count();
    let mixed = final_context.donor_layout.kind == member_trial::ProfileKind::Mixed;
    if mixed {
        let origins = member_trial::package_origins(metadata);
        if member_plan.units.iter().any(|unit| {
            origins.get(&unit.package) != Some(&Some(member_trial::PackageOrigin::LocalPath))
        }) {
            return Err(TrialError::Refused(
                "mixed donors support only modern units of proven local path packages".to_owned(),
            ));
        }
    }
    if let Some(report) = member_seed_refusal(
        donor,
        destination,
        donor_target,
        &member_plan,
        external_units,
        schema,
    ) {
        return Ok(report);
    }
    let check = FinalPublicationCheck {
        context: final_context,
        expected_member_selection: Some(member_selection_evidence(&member_plan.report())),
    };
    if mixed {
        let plan = member_plan
            .plan
            .as_ref()
            .expect("publishable local member plan");
        revalidate_scope(final_context, donor_target)?;
        let published = super::staging::stage_seed_with_check(
            plan,
            &NativeUnixBackend::new(),
            &member_plan.timestamps,
            &check,
        )
        .map_err(TrialError::Stage)?;
        let mut report =
            member_seed_summary(donor, destination, donor_target, &member_plan, 0, schema);
        report.complete = true;
        report.published_target = Some(published.target.clone());
        report.fingerprint_transferred = true;
        report.loadable_artifact_transferred = true;
        report.member = Some(MemberSeedEvidence {
            published_target: published.target,
            report: member_plan.report(),
        });
        return Ok(report);
    }
    let outcome = whole_target::plan_members(
        donor,
        destination,
        metadata,
        &member_plan,
        final_context.recipient_identity,
    )?;
    revalidate_scope(final_context, donor_target)?;
    let timestamps: &dyn super::staging::TimestampSeam =
        if outcome.plan.timestamp_files().is_empty() {
            &RefuseFutureMtimes
        } else {
            &member_plan.timestamps
        };
    let published = publish_whole_target(&outcome, timestamps, &check)?;
    let mut report = whole_target_report(&outcome, published, schema);
    report.member = Some(MemberSeedEvidence {
        published_target: report.published_target.clone().expect("published target"),
        report: member_plan.report(),
    });
    Ok(report)
}

fn list_seed_inventory(
    invocation: &CargoInvocation,
    donor: &Path,
    destination: &Path,
    metadata: &member_trial::CargoMetadata,
    scratch: &PackageInventoryScratch,
    staging_root: Option<&CheckedParent>,
) -> Result<member_trial::PackageInventory, member_trial::PlanError> {
    let environment: Vec<_> = invocation
        .probe_environment()
        .iter()
        .map(|(key, value)| (key.to_os_string(), value.to_os_string()))
        .collect();
    member_trial::list_package_inventory_with_staging(
        invocation.program(),
        donor,
        destination,
        metadata,
        &environment,
        &scratch.target,
        &scratch.cargo_home,
        staging_root,
    )
}

/// Re-run the exact scope proof immediately before the write.
fn revalidate_scope(context: &SeedFinalContext<'_>, donor_target: &Path) -> Result<(), TrialError> {
    revalidate_probe_inputs(context).map_err(TrialError::Refused)?;
    let profile_root = donor_target.join("debug");
    let revalidation = context
        .proof
        .revalidate_scope_only(&profile_root)
        .map_err(|error| {
            TrialError::Refused(format!("Cargo scope revalidation refused: {error}"))
        })?;
    revalidate_compiler_stamps(context.probe_inputs).map_err(TrialError::Refused)?;
    verify_revalidated_binding(revalidation.binding(), context.metadata, donor_target)
}

/// Re-check the revalidated proof paths against the full metadata document.
fn verify_revalidated_binding(
    binding: &crate::cargo_scope::ScopeBinding,
    metadata: &member_trial::CargoMetadata,
    donor_target: &Path,
) -> Result<(), TrialError> {
    let workspace = canonical_existing_dir("revalidated workspace root", binding.workspace_root())?;
    let target =
        canonical_existing_dir("revalidated target directory", binding.target_directory())?;
    let build = canonical_existing_dir("revalidated build directory", binding.build_directory())?;
    let metadata_workspace =
        canonical_existing_dir("metadata workspace root", &metadata.workspace_root)?;
    let metadata_target =
        canonical_existing_dir("metadata target directory", &metadata.target_directory)?;
    if workspace != metadata_workspace
        || target != metadata_target
        || target != donor_target
        || build != target
    {
        return Err(TrialError::Refused(
            "revalidated Cargo co-location no longer matches the whole-target metadata and donor target"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Stage a whole-target plan through the reviewed staging transaction.
fn publish_whole_target(
    outcome: &WholeTargetPlanOut,
    timestamps: &dyn super::staging::TimestampSeam,
    check: &FinalPublicationCheck<'_>,
) -> Result<Published, TrialError> {
    let plan = outcome
        .plan
        .clone()
        .bind_tree(&check.context.donor_layout.tree);
    let published = super::staging::stage_whole_target_with_check(
        &plan,
        &NativeUnixBackend::new(),
        timestamps,
        check,
    )
    .map_err(TrialError::Stage)?;
    Ok(published)
}

/// Build the stable seed report for a successful whole-target publication.
fn whole_target_report(
    outcome: &WholeTargetPlanOut,
    published: Published,
    schema: &'static str,
) -> SeedTrialReport {
    SeedTrialReport {
        schema,
        complete: true,
        status: None,
        reason: None,
        mode: match outcome.mode {
            WholeTargetMode::Basic => "basic",
            WholeTargetMode::Members => "members",
        },
        destination_worktree: outcome.destination_worktree.clone(),
        donor_worktree: outcome.donor_worktree.clone(),
        donor_target_root: outcome.plan.source().root().to_path_buf(),
        published_target: Some(published.target.clone()),
        artifact_relative: None,
        donor_artifact: None,
        destination_artifact: None,
        bytes: 0,
        donor_volume: 0,
        donor_file_id: 0,
        clone_volume: 0,
        clone_file_id: 0,
        clone_hard_links: 0,
        head_commit: String::new(),
        destination_head_commit: String::new(),
        inert_dep_info_only: false,
        // Only local whole units that survived pruning carry a reusable local
        // fingerprint. A cold-locals or basic clone must not claim one.
        fingerprint_transferred: outcome.admitted > 0,
        incremental_transferred: false,
        loadable_artifact_transferred: outcome.admitted > 0 || outcome.external_units > 0,
        freshness_transferred: false,
        admitted: outcome.admitted,
        excluded: outcome.excluded,
        cold_locals: outcome.excluded,
        external_units: outcome.external_units,
        reasons: outcome.reasons.clone(),
        whole_target_clone: true,
        preserved_cachedir_tag: Some(outcome.tag.clone()),
        member: None,
    }
}

/// Refuse only when nothing safe can be published.
///
/// With zero admitted local units but at least one known registry/git unit,
/// the caller still publishes the opaque whole-target clone and reports every
/// local unit cold. The refusal report carries the planner's real counts and
/// reason map, no publication, and no freshness claim.
fn member_seed_refusal(
    donor: &Path,
    destination: &Path,
    donor_target: &Path,
    member_plan: &member_trial::MemberPlan,
    external_units: usize,
    schema: &'static str,
) -> Option<SeedTrialReport> {
    // Admission counts only local units; inventory also contains opaque externals.
    let reason = if member_plan.admitted.is_empty() {
        if external_units == 0 {
            "no-publishable-units"
        } else {
            return None;
        }
    } else if member_plan.plan.is_none() {
        "no-publishable-member-plan"
    } else {
        return None;
    };
    let mut report = member_seed_summary(
        donor,
        destination,
        donor_target,
        member_plan,
        external_units,
        schema,
    );
    report.status = Some("refused");
    report.reason = Some(reason);
    Some(report)
}

fn member_seed_summary(
    donor: &Path,
    destination: &Path,
    donor_target: &Path,
    member_plan: &member_trial::MemberPlan,
    external_units: usize,
    schema: &'static str,
) -> SeedTrialReport {
    SeedTrialReport {
        schema,
        complete: false,
        status: None,
        reason: None,
        mode: "members",
        destination_worktree: destination.to_path_buf(),
        donor_worktree: donor.to_path_buf(),
        donor_target_root: donor_target.to_path_buf(),
        published_target: None,
        artifact_relative: None,
        donor_artifact: None,
        destination_artifact: None,
        bytes: 0,
        donor_volume: 0,
        donor_file_id: 0,
        clone_volume: 0,
        clone_file_id: 0,
        clone_hard_links: 0,
        head_commit: String::new(),
        destination_head_commit: String::new(),
        inert_dep_info_only: false,
        fingerprint_transferred: false,
        incremental_transferred: false,
        loadable_artifact_transferred: false,
        freshness_transferred: false,
        admitted: member_plan.admitted_count(),
        excluded: member_plan.excluded_count(),
        cold_locals: member_plan.excluded_count(),
        external_units,
        reasons: member_plan.reason_map(),
        whole_target_clone: false,
        preserved_cachedir_tag: None,
        member: None,
    }
}

/// Run the full `cargo metadata` variant with the same pins as scope metadata.
///
/// The member planner needs dependency packages, so this deliberately omits
/// `--no-deps`. `--offline` and `--locked` keep the observation from resolving,
/// downloading, or rewriting anything.
fn run_full_metadata(invocation: &CargoInvocation, cwd: &Path) -> Result<Vec<u8>, TrialError> {
    run_full_metadata_command(invocation, cwd, None)
}

/// Re-run full metadata with `CARGO_TARGET_DIR` pinned to an isolated scratch
/// target. The final publication check uses this so graph revalidation cannot
/// create the real destination target.
fn run_full_metadata_with_target_dir(
    invocation: &CargoInvocation,
    cwd: &Path,
    target_dir: &Path,
) -> Result<Vec<u8>, TrialError> {
    run_full_metadata_command(invocation, cwd, Some(target_dir))
}

fn run_full_metadata_command(
    invocation: &CargoInvocation,
    cwd: &Path,
    target_dir: Option<&Path>,
) -> Result<Vec<u8>, TrialError> {
    let metadata_args =
        invocation.metadata_args(&["metadata", "--offline", "--locked", "--format-version", "1"]);
    let mut command = Command::new(invocation.program());
    command
        .current_dir(cwd)
        .args(&metadata_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command.env_clear();
    for (key, value) in invocation.probe_environment().iter() {
        command.env(key, value);
    }
    if let Some(target_dir) = target_dir {
        command.env("CARGO_TARGET_DIR", target_dir);
    }
    let output = command.output().map_err(|error| {
        TrialError::Refused(format!(
            "cannot run full cargo metadata in {} with the observed invocation: {error}",
            cwd.display()
        ))
    })?;
    if !output.status.success() {
        let mut stderr = truncate_text(&output.stderr, 8 * 1024);
        match crate::cargo_scope::effective_cargo_home(invocation.probe_environment(), cwd) {
            Some(home) => stderr.push_str(&format!("\neffective CARGO_HOME: {}", home.display())),
            None => stderr.push_str("\neffective CARGO_HOME: unavailable"),
        }
        return Err(TrialError::Refused(format!(
            "full cargo metadata in {} failed ({}): {}",
            cwd.display(),
            output.status,
            stderr
        )));
    }
    Ok(output.stdout)
}

/// Validate the locked, current recipient metadata's binding paths.
fn verify_recipient_metadata(
    raw: &[u8],
    destination: &Path,
    destination_target: &Path,
) -> Result<(), TrialError> {
    let document: MetadataLocations = serde_json::from_slice(raw).map_err(|error| {
        TrialError::Refused(format!(
            "recipient cargo metadata cannot be re-read for its directory paths: {error}"
        ))
    })?;
    if document.version != 1 {
        return Err(TrialError::Refused(format!(
            "recipient cargo metadata version {} is not supported",
            document.version
        )));
    }
    let workspace = canonical_existing_dir(
        "recipient metadata workspace root",
        &document.workspace_root,
    )?;
    if workspace != destination {
        return Err(TrialError::Refused(format!(
            "recipient cargo metadata workspace root {} is not the destination worktree {}",
            workspace.display(),
            destination.display()
        )));
    }
    if document.target_directory != destination_target {
        let reported = canonical_absent_path(
            "recipient metadata target directory",
            &document.target_directory,
        )?;
        if reported != destination_target {
            return Err(TrialError::Refused(format!(
                "recipient cargo metadata target directory {} is not the absent destination target {}",
                reported.display(),
                destination_target.display()
            )));
        }
    }
    let build_directory = document.build_directory.as_deref().ok_or_else(|| {
        TrialError::Refused("recipient cargo metadata has no build_directory".to_owned())
    })?;
    if build_directory != destination_target {
        let reported =
            canonical_absent_path("recipient metadata build directory", build_directory)?;
        if reported != destination_target {
            return Err(TrialError::Refused(format!(
                "recipient cargo metadata build directory {} is not the destination target {}",
                reported.display(),
                destination_target.display()
            )));
        }
    }
    Ok(())
}

/// Canonicalize the existing parent of a path that is itself expected absent.
fn canonical_absent_path(role: &str, path: &Path) -> Result<PathBuf, TrialError> {
    if !path.is_absolute() || has_relative_components(path) {
        return Err(TrialError::Refused(format!(
            "{role} must be an absolute normalized path, got {}",
            path.display()
        )));
    }
    let parent = path
        .parent()
        .ok_or_else(|| TrialError::Refused(format!("{role} {} has no parent", path.display())))?;
    let name = path.file_name().ok_or_else(|| {
        TrialError::Refused(format!("{role} {} has no file name", path.display()))
    })?;
    let parent = fs::canonicalize(parent).map_err(|error| {
        TrialError::Refused(format!(
            "cannot resolve {role} parent {}: {error}",
            parent.display()
        ))
    })?;
    Ok(parent.join(name))
}

/// Require the donor and recipient metadata documents to agree on every
/// build-relevant selection after normalizing each worktree's own path prefix.
///
/// Package IDs, workspace membership, dependency declarations, resolved
/// dependency edges/features and target layouts are all compared. The two
/// commits may differ; only the normalized graph must match. Any mismatch is a
/// refusal, never a guess about which candidate units were impacted.
fn verify_equivalent_metadata(
    donor_raw: &[u8],
    recipient_raw: &[u8],
    donor: &Path,
    destination: &Path,
) -> Result<(), TrialError> {
    let donor_document = parse_metadata_document(donor_raw, "donor")?;
    let recipient_document = parse_metadata_document(recipient_raw, "recipient")?;
    let canonical_donor = canonical_metadata_document(&donor_document, donor)?;
    let canonical_recipient = canonical_metadata_document(&recipient_document, destination)?;
    if canonical_donor != canonical_recipient {
        let detail = first_json_difference(&canonical_donor, &canonical_recipient, "$")
            .unwrap_or_else(|| "metadata documents differ".to_owned());
        return Err(TrialError::Refused(format!(
            "donor and recipient Cargo metadata selections/graphs differ: {detail}"
        )));
    }
    Ok(())
}

fn parse_metadata_document(raw: &[u8], role: &str) -> Result<Value, TrialError> {
    serde_json::from_slice(raw).map_err(|error| {
        TrialError::Refused(format!(
            "{role} cargo metadata document is not usable JSON: {error}"
        ))
    })
}

fn canonical_metadata_document(document: &Value, worktree: &Path) -> Result<Value, TrialError> {
    let mut canonical = document.clone();
    let object = canonical.as_object_mut().ok_or_else(|| {
        TrialError::Refused("cargo metadata document is not a JSON object".to_owned())
    })?;
    // Checked separately for each side; these binding paths are not graph data.
    object.remove("workspace_root");
    object.remove("target_directory");
    object.remove("build_directory");
    object.remove("version");

    let mut package_keys = BTreeMap::new();
    if let Some(packages) = object.get_mut("packages").and_then(Value::as_array_mut) {
        for package in packages {
            let id = package
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    TrialError::Refused(
                        "cargo metadata package has no string id; refusing to compare graphs"
                            .to_owned(),
                    )
                })?
                .to_owned();
            let key = canonical_package_key(package, worktree)?;
            if let Some(package) = package.as_object_mut() {
                package.remove("id");
                package.insert("ferun_package_key".to_owned(), Value::String(key.clone()));
            }
            package_keys.insert(id, key);
        }
    }
    if package_keys.values().collect::<BTreeSet<_>>().len() != package_keys.len() {
        return Err(TrialError::Refused(
            "cargo metadata has two packages with the same canonical identity; refusing to compare"
                .to_owned(),
        ));
    }

    for field in ["workspace_members", "workspace_default_members"] {
        if let Some(members) = object.get_mut(field) {
            rewrite_id_array(members, &package_keys, field)?;
        }
    }
    if let Some(resolve) = object.get_mut("resolve") {
        rewrite_resolve_ids(resolve, &package_keys)?;
    }

    normalize_worktree_paths(&mut canonical, worktree);
    sort_json_arrays(&mut canonical);
    Ok(canonical)
}

fn canonical_package_key(package: &Value, worktree: &Path) -> Result<String, TrialError> {
    let name = package
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| TrialError::Refused("cargo metadata package has no name".to_owned()))?;
    let version = package
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let source = package
        .get("source")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let manifest = package
        .get("manifest_path")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            TrialError::Refused(format!(
                "cargo metadata package {name} has no manifest_path"
            ))
        })?;
    Ok(format!(
        "{name}|{version}|{source}|{}",
        normalize_worktree_path_string(manifest, worktree)
    ))
}

fn normalize_worktree_path_string(raw: &str, worktree: &Path) -> String {
    let path = Path::new(raw);
    // Cargo may report an alias spelling (for example `/var` vs
    // `/private/var`) that differs from the canonical worktree argument.
    // Canonicalize only strings that actually name existing absolute paths;
    // URL-like package IDs and absent external paths fall through unchanged.
    let canonical = if path.is_absolute() {
        fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
    } else {
        path.to_path_buf()
    };
    match canonical.strip_prefix(worktree) {
        Ok(relative) if relative.as_os_str().is_empty() => "<worktree>".to_owned(),
        Ok(relative) => format!("<worktree>/{}", relative.to_string_lossy()),
        Err(_) => raw.to_owned(),
    }
}

fn rewrite_id_array(
    value: &mut Value,
    package_keys: &BTreeMap<String, String>,
    field: &str,
) -> Result<(), TrialError> {
    let Some(array) = value.as_array_mut() else {
        return Err(TrialError::Refused(format!(
            "cargo metadata {field} is not an array"
        )));
    };
    for member in array {
        let id = member.as_str().ok_or_else(|| {
            TrialError::Refused(format!("cargo metadata {field} contains a non-string id"))
        })?;
        let key = package_keys.get(id).ok_or_else(|| {
            TrialError::Refused(format!(
                "cargo metadata {field} names unresolved package id {id}"
            ))
        })?;
        *member = Value::String(key.clone());
    }
    Ok(())
}

fn rewrite_resolve_ids(
    resolve: &mut Value,
    package_keys: &BTreeMap<String, String>,
) -> Result<(), TrialError> {
    let Some(resolve) = resolve.as_object_mut() else {
        return Err(TrialError::Refused(
            "cargo metadata resolve is not an object".to_owned(),
        ));
    };
    if let Some(root) = resolve.get_mut("root")
        && !root.is_null()
    {
        let id = root.as_str().ok_or_else(|| {
            TrialError::Refused("cargo metadata resolve.root is not a string".to_owned())
        })?;
        let key = package_keys.get(id).ok_or_else(|| {
            TrialError::Refused(format!(
                "cargo metadata resolve.root names unresolved package id {id}"
            ))
        })?;
        *root = Value::String(key.clone());
    }
    let Some(nodes) = resolve.get_mut("nodes").and_then(Value::as_array_mut) else {
        return Ok(());
    };
    for node in nodes {
        let Some(node) = node.as_object_mut() else {
            return Err(TrialError::Refused(
                "cargo metadata resolve node is not an object".to_owned(),
            ));
        };
        if let Some(id) = node.get_mut("id") {
            let raw = id.as_str().ok_or_else(|| {
                TrialError::Refused("cargo metadata resolve node id is not a string".to_owned())
            })?;
            let key = package_keys.get(raw).ok_or_else(|| {
                TrialError::Refused(format!(
                    "cargo metadata resolve node names unresolved package id {raw}"
                ))
            })?;
            *id = Value::String(key.clone());
        }
        if let Some(dependencies) = node.get_mut("dependencies") {
            rewrite_id_array(dependencies, package_keys, "resolve node dependencies")?;
        }
        if let Some(deps) = node.get_mut("deps").and_then(Value::as_array_mut) {
            for dep in deps {
                let Some(dep) = dep.as_object_mut() else {
                    return Err(TrialError::Refused(
                        "cargo metadata resolve dep is not an object".to_owned(),
                    ));
                };
                if let Some(pkg) = dep.get_mut("pkg") {
                    let raw = pkg.as_str().ok_or_else(|| {
                        TrialError::Refused(
                            "cargo metadata resolve dep pkg is not a string".to_owned(),
                        )
                    })?;
                    let key = package_keys.get(raw).ok_or_else(|| {
                        TrialError::Refused(format!(
                            "cargo metadata resolve dep names unresolved package id {raw}"
                        ))
                    })?;
                    *pkg = Value::String(key.clone());
                }
            }
        }
    }
    Ok(())
}

fn normalize_worktree_paths(value: &mut Value, worktree: &Path) {
    match value {
        Value::String(text) => {
            let normalized = normalize_worktree_path_string(text, worktree);
            if normalized != *text {
                *text = normalized;
            }
        }
        Value::Array(values) => {
            for value in values {
                normalize_worktree_paths(value, worktree);
            }
        }
        Value::Object(map) => {
            for (key, value) in map {
                if key != "ferun_package_key" {
                    normalize_worktree_paths(value, worktree);
                }
            }
        }
        _ => {}
    }
}

fn sort_json_arrays(value: &mut Value) {
    match value {
        Value::Array(values) => {
            for value in values.iter_mut() {
                sort_json_arrays(value);
            }
            values.sort_by_key(|value| serde_json::to_string(value).unwrap_or_default());
        }
        Value::Object(map) => {
            for value in map.values_mut() {
                sort_json_arrays(value);
            }
        }
        _ => {}
    }
}

fn first_json_difference(left: &Value, right: &Value, path: &str) -> Option<String> {
    match (left, right) {
        (Value::Object(left), Value::Object(right)) => {
            for (key, value) in left {
                match right.get(key) {
                    Some(other) => {
                        if let Some(difference) =
                            first_json_difference(value, other, &format!("{path}.{key}"))
                        {
                            return Some(difference);
                        }
                    }
                    None => return Some(format!("{path}.{key} is absent on the recipient side")),
                }
            }
            for key in right.keys() {
                if !left.contains_key(key) {
                    return Some(format!("{path}.{key} is absent on the donor side"));
                }
            }
            None
        }
        (Value::Array(left), Value::Array(right)) => {
            if left.len() != right.len() {
                return Some(format!(
                    "{path} has {} donor entries but {} recipient entries",
                    left.len(),
                    right.len()
                ));
            }
            for (index, (left, right)) in left.iter().zip(right).enumerate() {
                if let Some(difference) =
                    first_json_difference(left, right, &format!("{path}[{index}]"))
                {
                    return Some(difference);
                }
            }
            None
        }
        _ if left != right => {
            if left.is_object() || right.is_object() || left.is_array() || right.is_array() {
                Some(format!("{path} differs"))
            } else {
                Some(format!("{path} differs: donor={left} recipient={right}"))
            }
        }
        _ => None,
    }
}

/// Compare the build-affecting config and toolchain inputs Cargo discovers.
///
/// The donor and recipient worktrees may live at different paths, so inputs
/// are keyed by their position relative to each worktree (the worktree itself
/// or an ancestor depth). An absent file is distinct from an empty one.
fn verify_compatible_build_inputs(
    donor: &Path,
    destination: &Path,
    user_config: &UserConfigTrust,
) -> Result<(), TrialError> {
    let donor_inputs = build_input_signature(donor, user_config)?;
    let recipient_inputs = build_input_signature(destination, user_config)?;
    if donor_inputs != recipient_inputs {
        let mut detail = Vec::new();
        for key in donor_inputs
            .keys()
            .chain(recipient_inputs.keys())
            .collect::<BTreeSet<_>>()
        {
            let donor_value = donor_inputs.get(key);
            let recipient_value = recipient_inputs.get(key);
            if donor_value != recipient_value {
                detail.push(format!(
                    "{key}: donor={:?} recipient={:?}",
                    donor_value.is_some(),
                    recipient_value.is_some()
                ));
            }
        }
        return Err(TrialError::Refused(format!(
            "donor and recipient Cargo/rustc configuration inputs differ: {}",
            detail.join(", ")
        )));
    }
    Ok(())
}

fn build_input_signature(
    worktree: &Path,
    user_config: &UserConfigTrust,
) -> Result<BTreeMap<String, Vec<u8>>, TrialError> {
    const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
    let mut signature = BTreeMap::new();
    let mut saw_trusted_global = false;
    for (depth, ancestor) in worktree.ancestors().enumerate() {
        let prefix = if depth == 0 {
            "worktree".to_owned()
        } else {
            format!("ancestor/{depth}")
        };
        for name in [
            ".cargo/config.toml",
            ".cargo/config",
            "rust-toolchain.toml",
            "rust-toolchain",
        ] {
            let path = ancestor.join(name);
            match fs::symlink_metadata(&path) {
                Ok(metadata) => {
                    if metadata.file_type().is_symlink() || !metadata.is_file() {
                        return Err(TrialError::Refused(format!(
                            "Cargo/rustc configuration input {} is not a regular non-symlink file",
                            path.display()
                        )));
                    }
                    if metadata.len() > MAX_CONFIG_BYTES {
                        return Err(TrialError::Refused(format!(
                            "Cargo/rustc configuration input {} is too large",
                            path.display()
                        )));
                    }
                    // The effective global file is bound once, separately from
                    // the worktrees. Only skip its exact path and identity.
                    if name == ".cargo/config.toml"
                        && let Some(trusted) = user_config.trusted_for(&path)
                    {
                        revalidate_trusted_config_path(&path, trusted)
                            .map_err(TrialError::Refused)?;
                        saw_trusted_global = true;
                        continue;
                    }
                    // Cargo keeps an ancestor occurrence at that position,
                    // rather than loading it last. Keep any precedence edge.
                    if saw_trusted_global && name.starts_with(".cargo/") {
                        signature.insert(format!("trusted-global-before/{prefix}/{name}"), vec![]);
                    }
                    let bytes = fs::read(&path).map_err(|error| {
                        TrialError::Refused(format!(
                            "cannot read Cargo/rustc configuration input {}: {error}",
                            path.display()
                        ))
                    })?;
                    signature.insert(format!("{prefix}/{name}"), bytes);
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(TrialError::Refused(format!(
                        "cannot inspect Cargo/rustc configuration input {}: {error}",
                        path.display()
                    )));
                }
            }
        }
    }
    Ok(signature)
}

#[derive(Deserialize)]
struct MetadataLocations {
    version: u64,
    workspace_root: PathBuf,
    target_directory: PathBuf,
    #[serde(default)]
    build_directory: Option<PathBuf>,
}

/// Require the full metadata paths to be the same real directories as the proof.
fn verify_member_metadata(
    raw: &[u8],
    metadata: &member_trial::CargoMetadata,
    proof: &ScopeProof,
    donor: &Path,
    donor_target: &Path,
) -> Result<(), TrialError> {
    let document: MetadataLocations = serde_json::from_slice(raw).map_err(|error| {
        TrialError::Refused(format!(
            "full cargo metadata document cannot be re-read for its directory paths: {error}"
        ))
    })?;
    if document.version != 1 {
        return Err(TrialError::Refused(format!(
            "full cargo metadata version {} is not supported",
            document.version
        )));
    }
    let build_directory = document.build_directory.as_deref().ok_or_else(|| {
        TrialError::Refused("full cargo metadata has no build_directory".to_owned())
    })?;
    let reported_workspace =
        canonical_existing_dir("cargo metadata workspace root", &document.workspace_root)?;
    let reported_target = canonical_existing_dir(
        "cargo metadata target directory",
        &document.target_directory,
    )?;
    let reported_build = canonical_existing_dir("cargo metadata build directory", build_directory)?;
    let proof_workspace = canonical_existing_dir("proof workspace root", proof.workspace_root())?;
    let proof_target = canonical_existing_dir("proof target directory", proof.target_directory())?;
    let proof_build = canonical_existing_dir("proof build directory", proof.build_directory())?;

    if reported_workspace != proof_workspace || reported_workspace != donor {
        return Err(TrialError::Refused(format!(
            "cargo metadata workspace root {} does not match the proved donor workspace {}",
            reported_workspace.display(),
            proof_workspace.display()
        )));
    }
    if reported_target != proof_target || reported_target != donor_target {
        return Err(TrialError::Refused(format!(
            "cargo metadata target directory {} does not match the proved donor target {}",
            reported_target.display(),
            proof_target.display()
        )));
    }
    if reported_build != proof_build {
        return Err(TrialError::Refused(format!(
            "cargo metadata build directory {} does not match the proved build directory {}",
            reported_build.display(),
            proof_build.display()
        )));
    }

    let parsed_workspace =
        canonical_existing_dir("parsed metadata workspace root", &metadata.workspace_root)?;
    let parsed_target = canonical_existing_dir(
        "parsed metadata target directory",
        &metadata.target_directory,
    )?;
    if parsed_workspace != reported_workspace || parsed_target != reported_target {
        return Err(TrialError::Refused(
            "parsed cargo metadata paths differ from the re-read metadata document".to_owned(),
        ));
    }
    Ok(())
}

fn truncate_text(bytes: &[u8], limit: usize) -> String {
    let text = String::from_utf8_lossy(bytes);
    if text.len() <= limit {
        return text.into_owned();
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}... <truncated>", &text[..end])
}

fn observe_invocation(cargo: &Path, cwd: &Path) -> Result<CargoInvocation, TrialError> {
    CargoInvocation::observe(cargo, cwd).map_err(|error| {
        TrialError::Refused(format!(
            "Cargo invocation refused: {error}. RUSTUP_HOME, RUSTUP_TOOLCHAIN, \
             CARGO_TARGET_DIR, CARGO_BUILD_BUILD_DIR, and CARGO_BUILD_TARGET_DIR must be \
             unset; CargoInvocation::observe refuses them by design"
        ))
    })
}

fn prove_scope(invocation: &CargoInvocation, target: &Path) -> Result<ScopeProof, TrialError> {
    cargo_scope::prove(&ScopeRequest {
        target_root: target,
        invocation,
    })
    .map_err(|error| TrialError::Refused(format!("Cargo scope proof refused: {error}")))
}

fn ensure_workspace_is(proof: &ScopeProof, worktree: &Path) -> Result<(), TrialError> {
    let reported = fs::canonicalize(proof.workspace_root()).map_err(|error| {
        TrialError::Refused(format!(
            "cannot canonicalize Cargo workspace root {}: {error}",
            proof.workspace_root().display()
        ))
    })?;
    if reported != worktree {
        return Err(TrialError::Refused(format!(
            "Cargo workspace root {} is not the trusted worktree {}",
            reported.display(),
            worktree.display()
        )));
    }
    Ok(())
}

/// Require only the lexical `--cargo` shape before any probe. A rustup proxy
/// (a symlink or hard link to `rustup`) is resolved later; every other spelling
/// must still be an absolute real Cargo that `canonical_cargo` accepts.
fn require_absolute_cargo(path: &Path) -> Result<PathBuf, TrialError> {
    if !path.is_absolute() || has_relative_components(path) {
        return Err(TrialError::Usage(format!(
            "--cargo must be an absolute normalized path, got {}",
            path.display()
        )));
    }
    Ok(path.to_path_buf())
}

fn canonical_cargo(path: &Path) -> Result<PathBuf, TrialError> {
    if !path.is_absolute() || has_relative_components(path) {
        return Err(TrialError::Usage(format!(
            "--cargo must be an absolute normalized path, got {}",
            path.display()
        )));
    }
    let canonical = fs::canonicalize(path).map_err(|error| {
        TrialError::Refused(format!("cannot resolve Cargo {}: {error}", path.display()))
    })?;
    let metadata = fs::symlink_metadata(&canonical).map_err(|error| {
        TrialError::Refused(format!(
            "cannot stat Cargo {}: {error}",
            canonical.display()
        ))
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(TrialError::Refused(format!(
            "Cargo {} is not a regular resolved file",
            canonical.display()
        )));
    }
    if metadata.mode() & 0o111 == 0 {
        return Err(TrialError::Refused(format!(
            "Cargo {} is not executable",
            canonical.display()
        )));
    }
    Ok(canonical)
}

fn canonical_existing_dir(role: &str, path: &Path) -> Result<PathBuf, TrialError> {
    if !path.is_absolute() {
        return Err(TrialError::Usage(format!(
            "{role} must be an absolute path, got {}",
            path.display()
        )));
    }
    let canonical = fs::canonicalize(path).map_err(|error| {
        TrialError::Refused(format!("cannot resolve {role} {}: {error}", path.display()))
    })?;
    let metadata = fs::symlink_metadata(&canonical).map_err(|error| {
        TrialError::Refused(format!(
            "cannot inspect {role} {}: {error}",
            canonical.display()
        ))
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(TrialError::Refused(format!(
            "{role} {} is not a real directory",
            canonical.display()
        )));
    }
    Ok(canonical)
}

/// Canonicalize an explicit worktree argument, accepting a relative spelling.
///
/// Relative worktree arguments are anchored at the process working directory
/// only to obtain an absolute path; the trust check is still the canonical
/// real-directory/no-final-symlink result. Cargo itself remains an absolute
/// resolved-file requirement.
fn canonical_worktree_arg(role: &str, path: &Path) -> Result<PathBuf, TrialError> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::path::absolute(path).map_err(|error| {
            TrialError::Usage(format!(
                "cannot make {role} argument {} absolute: {error}",
                path.display()
            ))
        })?
    };
    canonical_existing_dir(role, &absolute)
}

fn has_relative_components(path: &Path) -> bool {
    path.components()
        .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
}

struct WorktreeHead {
    git_dir: PathBuf,
    common_dir: PathBuf,
    backref: Option<PathBuf>,
    head: String,
}

fn read_worktree_head(worktree: &Path) -> Result<WorktreeHead, TrialError> {
    let dot_git = worktree.join(".git");
    let metadata = fs::symlink_metadata(&dot_git).map_err(|error| {
        TrialError::Refused(format!(
            "{} is not a Git worktree: cannot inspect {}: {error}",
            worktree.display(),
            dot_git.display()
        ))
    })?;
    let linked_worktree = metadata.is_file();
    let git_dir = if metadata.is_dir() {
        dot_git.clone()
    } else if linked_worktree {
        let text = fs::read_to_string(&dot_git).map_err(|error| {
            TrialError::Refused(format!("cannot read {}: {error}", dot_git.display()))
        })?;
        let value = text
            .lines()
            .next()
            .and_then(|line| line.strip_prefix("gitdir: "))
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                TrialError::Refused(format!(
                    "{} does not contain a valid gitdir pointer",
                    dot_git.display()
                ))
            })?;
        let pointer = Path::new(value);
        if pointer.is_absolute() {
            pointer.to_path_buf()
        } else {
            worktree.join(pointer)
        }
    } else {
        return Err(TrialError::Refused(format!(
            "{} is not a directory or Git pointer file",
            dot_git.display()
        )));
    };
    let git_dir = canonical_existing_dir("Git directory", &git_dir)?;
    let common_dir = match fs::read_to_string(git_dir.join("commondir")) {
        Ok(text) => {
            let value = text.trim();
            if value.is_empty() {
                return Err(TrialError::Refused(format!(
                    "{} contains an empty commondir pointer",
                    git_dir.join("commondir").display()
                )));
            }
            let pointer = Path::new(value);
            let common = if pointer.is_absolute() {
                pointer.to_path_buf()
            } else {
                git_dir.join(pointer)
            };
            canonical_existing_dir("Git common directory", &common)?
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => git_dir.clone(),
        Err(error) => {
            return Err(TrialError::Refused(format!(
                "cannot read {}: {error}",
                git_dir.join("commondir").display()
            )));
        }
    };
    let head_text = fs::read_to_string(git_dir.join("HEAD")).map_err(|error| {
        TrialError::Refused(format!(
            "cannot read {}: {error}",
            git_dir.join("HEAD").display()
        ))
    })?;
    let head = resolve_head(&git_dir, &common_dir, head_text.trim())?;
    let backref = match fs::read_to_string(git_dir.join("gitdir")) {
        Ok(text) => {
            let value = text.trim();
            if value.is_empty() {
                return Err(TrialError::Refused(format!(
                    "{} contains an empty gitdir backref",
                    git_dir.join("gitdir").display()
                )));
            }
            let pointer = Path::new(value);
            let resolved = if pointer.is_absolute() {
                pointer.to_path_buf()
            } else {
                git_dir.join(pointer)
            };
            let resolved = fs::canonicalize(&resolved).map_err(|error| {
                TrialError::Refused(format!(
                    "cannot resolve Git worktree backref {}: {error}",
                    resolved.display()
                ))
            })?;
            let expected = fs::canonicalize(&dot_git).map_err(|error| {
                TrialError::Refused(format!(
                    "cannot resolve worktree Git pointer {}: {error}",
                    dot_git.display()
                ))
            })?;
            if !linked_worktree || resolved != expected {
                return Err(TrialError::Refused(format!(
                    "Git worktree backref {} does not name this worktree's {}",
                    resolved.display(),
                    expected.display()
                )));
            }
            Some(resolved)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(TrialError::Refused(format!(
                "cannot read {}: {error}",
                git_dir.join("gitdir").display()
            )));
        }
    };
    Ok(WorktreeHead {
        git_dir,
        common_dir,
        backref,
        head,
    })
}

fn resolve_head(git_dir: &Path, common_dir: &Path, head: &str) -> Result<String, TrialError> {
    let head = if let Some(reference) = head.strip_prefix("ref: ") {
        resolve_reference(git_dir, common_dir, reference.trim())?
    } else {
        head.to_owned()
    };
    if !(head.len() == 40 || head.len() == 64) || !head.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(TrialError::Refused(format!(
            "Git HEAD does not name a full commit: {head:?}"
        )));
    }
    Ok(head.to_ascii_lowercase())
}

fn resolve_reference(
    git_dir: &Path,
    common_dir: &Path,
    reference: &str,
) -> Result<String, TrialError> {
    if reference.is_empty() || reference.contains("..") {
        return Err(TrialError::Refused(format!(
            "Git HEAD names an unsafe reference {reference:?}"
        )));
    }
    for base in [git_dir, common_dir] {
        if let Ok(text) = fs::read_to_string(base.join(reference)) {
            let value = text.trim();
            if !value.is_empty() {
                return Ok(value.to_owned());
            }
        }
    }
    let packed = fs::read_to_string(common_dir.join("packed-refs")).map_err(|error| {
        TrialError::Refused(format!("cannot resolve Git reference {reference}: {error}"))
    })?;
    for line in packed.lines() {
        if line.starts_with('#') || line.starts_with('^') {
            continue;
        }
        if let Some((commit, name)) = line.split_once(' ')
            && name == reference
        {
            return Ok(commit.to_owned());
        }
    }
    Err(TrialError::Refused(format!(
        "Git reference {reference} is not present"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const HOSTED_METADATA: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/hosted-output/macos-26.6.1/cargo-metadata.json"
    ));

    #[test]
    fn metadata_document_parser_accepts_actual_hosted_metadata() {
        let document = parse_metadata_document(HOSTED_METADATA, "hosted")
            .unwrap_or_else(|error| {
                panic!(
                    "actual hosted cargo metadata document failed to parse: {error}\nobserved bytes:\n{}",
                    String::from_utf8_lossy(HOSTED_METADATA)
                )
            });
        assert_eq!(document["version"], 1);
        assert_eq!(document["packages"].as_array().unwrap().len(), 3);
        assert_eq!(document["workspace_members"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn seed_probes_use_verified_absolute_tools_when_caller_leaves_them_unset() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let donor = root.join("donor");
        let recipient = root.join("recipient");
        let target = donor.join("target");
        let profile = target.join("debug");
        fs::create_dir_all(&profile).unwrap();
        fs::create_dir(target.join("fixture-cross")).unwrap();
        fs::create_dir(target.join("custom-json-target")).unwrap();
        std::os::unix::fs::symlink("fixture-cross", target.join("fixture-link")).unwrap();
        fs::create_dir(&recipient).unwrap();
        for worktree in [&donor, &recipient] {
            fs::write(worktree.join("Cargo.toml"), "[workspace]\n").unwrap();
        }
        for (name, contents) in [
            (
                "rustc",
                r#"#!/bin/sh
case "$1" in
  -vV) printf 'rustc fixture\nhost: fixture-host\n';;
  --print) printf 'fixture-host\nfixture-cross\nfixture-link\nfixture-unused\n';;
  *) exit 30;;
esac
"#,
            ),
            ("rustdoc", "#!/bin/sh\nexit 0\n"),
            (
                "cargo",
                r#"#!/bin/sh
test "$RUSTC" = "${0%/*}/rustc" || exit 31
test "$RUSTDOC" = "${0%/*}/rustdoc" || exit 32
test "$CARGO_CACHE_RUSTC_INFO" = 0 || exit 33
case "$1" in
  --version) printf 'cargo 1.100.1 fixture\n';;
  metadata)
    shift
    filter_host=0
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --filter-platform)
          case "$2" in
            fixture-host) filter_host=1;;
            *) exit 36;;
          esac
          shift
          ;;
      esac
      shift
    done
    [ "$filter_host" = 1 ] || exit 35
    printf '{"version":1,"workspace_root":"%s","target_directory":"%s","build_directory":"%s"}\n' "$PWD" "${CARGO_TARGET_DIR:-$PWD/target}" "${CARGO_TARGET_DIR:-$PWD/target}";;
  package) printf 'Cargo.toml\n';;
  *) exit 34;;
esac
"#,
            ),
        ] {
            let path = root.join(name);
            fs::write(&path, contents).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let home = root.join("user-home");
        let cargo_home = home.join(".cargo");
        let wrapper = cargo_home.join("bin/wrapper");
        fs::create_dir_all(wrapper.parent().unwrap()).unwrap();
        fs::write(&wrapper, "#!/bin/sh\nexec \"$@\"\n").unwrap();
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(
            cargo_home.join("config.toml"),
            format!(
                "[build]\nrustc-wrapper = \"{}\"\n",
                wrapper.to_str().unwrap()
            ),
        )
        .unwrap();
        let observed = EnvironmentSnapshot::from_pairs([
            ("PATH", "/nonexistent"),
            ("HOME", home.to_str().unwrap()),
            ("CARGO_HOME", cargo_home.to_str().unwrap()),
            ("CARGO_CACHE_RUSTC_INFO", "1"),
        ])
        .unwrap();
        let invocation =
            CargoInvocation::from_exact(root.join("cargo"), &donor, vec![], observed.clone())
                .unwrap();
        let inputs = validate_probe_inputs(
            &invocation,
            None,
            invocation.program(),
            &donor,
            &recipient,
            &target,
            &recipient.join("target"),
        )
        .unwrap();
        assert_eq!(
            inputs
                .user_config
                .wrapper()
                .map(|wrapper| wrapper.path.clone()),
            Some(wrapper.clone()),
            "{:?}",
            inputs.user_config
        );
        revalidate_user_config_trust(&inputs.user_config).unwrap();
        let invocation = invocation
            .with_seed_probe_tools(&inputs.rustc, inputs.rustdoc.as_deref())
            .with_metadata_filter_platforms(inputs.metadata_platforms.iter().cloned());
        assert_eq!(invocation.environment(), &observed);
        assert_eq!(
            inputs.metadata_platforms,
            vec!["fixture-host".to_owned()],
            "the seed must filter metadata to the host only and never enumerate \
             out-of-scope donor root target directories"
        );
        let proof = prove_scope(&invocation, &target).unwrap();
        let _ = proof.revalidate_scope_only(&profile).unwrap();
        run_full_metadata(proof.invocation(), &donor).unwrap();
        let scratch = PackageInventoryScratch::create(&root).unwrap();
        run_full_metadata_with_target_dir(proof.invocation(), &recipient, &scratch.target).unwrap();
        let metadata = member_trial::CargoMetadata {
            workspace_root: donor.clone(),
            target_directory: target,
            workspace_members: vec![],
            packages: vec![member_trial::MetadataPackage {
                name: "fixture".to_owned(),
                manifest_path: donor.join("Cargo.toml"),
                ..Default::default()
            }],
        };
        let inventory = list_seed_inventory(
            proof.invocation(),
            &donor,
            &recipient,
            &metadata,
            &scratch,
            None,
        )
        .unwrap();
        assert!(
            inventory.entries["fixture"].recipient.is_ok(),
            "{inventory:?}"
        );
        fs::write(root.join("rustc"), "replacement").unwrap();
        assert!(revalidate_compiler_stamps(&inputs).is_err());
    }

    #[test]
    fn zero_admitted_locals_with_external_units_publish_a_cold_opaque_clone() {
        let dir = TempDir::new().unwrap();
        let donor = dir.path().join("donor");
        let destination = dir.path().join("destination");
        fs::create_dir_all(&donor).unwrap();
        fs::create_dir_all(&destination).unwrap();
        let donor_target = donor.join("target");
        let mut metadata = member_trial::CargoMetadata {
            workspace_root: donor.clone(),
            target_directory: donor_target.clone(),
            workspace_members: Vec::new(),
            packages: Vec::new(),
        };
        for (package, source) in [
            ("local", None),
            ("registry", Some("registry+fixture")),
            ("git", Some("git+fixture")),
        ] {
            let unit = donor_target.join(format!("debug/build/{package}/0123456789abcdef"));
            fs::create_dir_all(&unit).unwrap();
            if source.is_some() {
                std::os::unix::fs::symlink("opaque-link", unit.join("unread-by-planner")).unwrap();
            }
            metadata.packages.push(member_trial::MetadataPackage {
                id: package.to_owned(),
                name: package.to_owned(),
                manifest_path: donor.join("Cargo.toml"),
                source: source.map(str::to_owned),
                version: None,
                authors: Vec::new(),
                description: None,
                homepage: None,
                repository: None,
                license: None,
                license_file: None,
                readme: None,
                rust_version: None,
                targets: Vec::new(),
                links: None,
            });
        }
        fs::write(donor_target.join(whole_target::CACHEDIR_TAG), b"fixture").unwrap();
        let member_plan = member_trial::plan_existing_cache(
            &donor,
            &destination,
            "debug",
            &metadata,
            &member_trial::PackageInventory::new(),
        )
        .unwrap();

        // Two known registry/git units are safe opaque terminals even though
        // the only local unit is unverified. No refusal: the caller publishes
        // the clone and reports the local unit cold.
        assert!(
            member_seed_refusal(
                &donor,
                &destination,
                &donor_target,
                &member_plan,
                2,
                SEED_REPORT_SCHEMA
            )
            .is_none()
        );

        // With no publishable unit at all, the structured refusal still
        // creates no target and carries the real cold-local count.
        let report = member_seed_refusal(
            &donor,
            &destination,
            &donor_target,
            &member_plan,
            0,
            SEED_REPORT_SCHEMA,
        )
        .expect("zero admitted locals and zero external units must be refused");

        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["schema"], SEED_REPORT_SCHEMA);
        assert_eq!(json["complete"], false);
        assert_eq!(json["status"], "refused");
        assert_eq!(json["reason"], "no-publishable-units");
        assert_eq!(json["admitted"], 0);
        assert_eq!(json["excluded"], 1);
        assert_eq!(json["cold_locals"], 1);
        assert_eq!(json["external_units"], 0);
        assert_eq!(json["reasons"], serde_json::json!({"unverified": 1}));
        assert!(json.get("published_target").is_none());
        assert!(json.get("member").is_none());
        assert_eq!(json["freshness_transferred"], false);
        assert_eq!(json["fingerprint_transferred"], false);
        assert_eq!(json["incremental_transferred"], false);
        assert_eq!(json["loadable_artifact_transferred"], false);
        assert_eq!(json["whole_target_clone"], false);
        assert!(json.get("preserved_cachedir_tag").is_none());

        let basic = whole_target::plan_basic(
            &donor,
            &destination,
            &metadata,
            crate::seed::staging::directory_identity_of(&destination).unwrap(),
        )
        .unwrap();
        assert_eq!(basic.admitted, 0);
        assert_eq!(basic.excluded, 1);
        assert_eq!(basic.external_units, 2);
        assert_eq!(basic.plan.prune().len(), 1);
        assert_eq!(
            basic.plan.prune()[0].relative(),
            Path::new("debug/build/local/0123456789abcdef")
        );
        assert!(!destination.join("target").exists());
    }

    #[test]
    fn canonical_metadata_accepts_worktree_prefix_differences_with_equal_graphs() {
        let dir = TempDir::new().unwrap();
        let donor = dir.path().join("donor");
        let recipient = dir.path().join("recipient");
        fs::create_dir_all(&donor).unwrap();
        fs::create_dir_all(&recipient).unwrap();
        let donor = fs::canonicalize(&donor).unwrap();
        let recipient = fs::canonicalize(&recipient).unwrap();

        let donor_doc = fixture_metadata_json(&donor, "registry+fixture");
        let recipient_doc = fixture_metadata_json(&recipient, "registry+fixture");
        let canonical_donor = canonical_metadata_document(&donor_doc, &donor).unwrap();
        let canonical_recipient = canonical_metadata_document(&recipient_doc, &recipient).unwrap();
        assert_eq!(canonical_donor, canonical_recipient);
    }

    #[test]
    fn canonical_metadata_refuses_a_changed_dependency_selection() {
        let dir = TempDir::new().unwrap();
        let donor = dir.path().join("donor");
        let recipient = dir.path().join("recipient");
        fs::create_dir_all(&donor).unwrap();
        fs::create_dir_all(&recipient).unwrap();
        let donor = fs::canonicalize(&donor).unwrap();
        let recipient = fs::canonicalize(&recipient).unwrap();

        let donor_doc = fixture_metadata_json(&donor, "registry+fixture");
        let recipient_doc = fixture_metadata_json(&recipient, "git+fixture");
        let canonical_donor = canonical_metadata_document(&donor_doc, &donor).unwrap();
        let canonical_recipient = canonical_metadata_document(&recipient_doc, &recipient).unwrap();
        assert_ne!(canonical_donor, canonical_recipient);
    }

    #[test]
    fn build_input_compatibility_refuses_different_worktree_cargo_config() {
        let dir = TempDir::new().unwrap();
        let donor = dir.path().join("donor");
        let recipient = dir.path().join("recipient");
        fs::create_dir_all(donor.join(".cargo")).unwrap();
        fs::create_dir_all(recipient.join(".cargo")).unwrap();
        fs::write(donor.join(".cargo/config.toml"), b"[build]\nrustflags=[]\n").unwrap();
        fs::write(
            recipient.join(".cargo/config.toml"),
            b"[build]\nrustflags=[\"-Copt-level=0\"]\n",
        )
        .unwrap();
        let trust = UserConfigTrust::default();
        let error = verify_compatible_build_inputs(&donor, &recipient, &trust).unwrap_err();
        assert!(
            error.to_string().contains("configuration inputs differ"),
            "{error}"
        );

        fs::write(
            recipient.join(".cargo/config.toml"),
            b"[build]\nrustflags=[]\n",
        )
        .unwrap();
        verify_compatible_build_inputs(&donor, &recipient, &trust).unwrap();
    }

    #[test]
    fn basic_no_local_reuse_without_external_units_refuses_and_creates_no_target() {
        let dir = TempDir::new().unwrap();
        let donor = dir.path().join("donor");
        let destination = dir.path().join("destination");
        fs::create_dir_all(&donor).unwrap();
        fs::create_dir_all(&destination).unwrap();
        let donor_target = donor.join("target");
        let local = donor_target.join("debug/build/local/0123456789abcdef");
        fs::create_dir_all(&local).unwrap();
        fs::write(
            donor_target.join(whole_target::CACHEDIR_TAG),
            b"Signature: fixture\n",
        )
        .unwrap();
        let metadata = member_trial::CargoMetadata {
            workspace_root: donor.clone(),
            target_directory: donor_target.clone(),
            workspace_members: Vec::new(),
            packages: vec![member_trial::MetadataPackage {
                id: "local".to_owned(),
                name: "local".to_owned(),
                manifest_path: donor.join("Cargo.toml"),
                source: None,
                version: None,
                authors: Vec::new(),
                description: None,
                homepage: None,
                repository: None,
                license: None,
                license_file: None,
                readme: None,
                rust_version: None,
                targets: Vec::new(),
                links: None,
            }],
        };
        let recipient_identity = crate::seed::staging::directory_identity_of(&destination).unwrap();
        let outcome =
            whole_target::plan_basic(&donor, &destination, &metadata, recipient_identity).unwrap();
        assert_eq!(outcome.external_units, 0);
        let report = basic_seed_refusal(&outcome, SEED_REPORT_SCHEMA);
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["status"], "refused");
        assert_eq!(json["reason"], "no-publishable-units");
        assert_eq!(json["mode"], "basic");
        assert_eq!(json["whole_target_clone"], false);
        assert!(json.get("published_target").is_none());
        assert!(!destination.join("target").exists());
    }

    #[test]
    fn plan_refuses_a_substituted_captured_recipient_parent_identity() {
        let dir = TempDir::new().unwrap();
        let donor_target = dir.path().join("donor-target");
        let destination = dir.path().join("destination");
        let other = dir.path().join("other");
        for path in [&donor_target, &destination, &other] {
            fs::create_dir_all(path).unwrap();
        }
        fs::write(
            donor_target.join(whole_target::CACHEDIR_TAG),
            b"Signature: fixture\n",
        )
        .unwrap();
        let source = crate::seed::staging::SourceScope::attest(&donor_target).unwrap();
        let wrong_identity = crate::seed::staging::directory_identity_of(&other).unwrap();
        let error = crate::seed::staging::WholeTargetPlan::new_with_parent_identity(
            source,
            destination.join("target"),
            Vec::new(),
            Vec::new(),
            Some(wrong_identity),
        )
        .unwrap_err();
        assert!(
            matches!(
                error,
                crate::seed::staging::PlanError::DestinationParentChanged { .. }
            ),
            "{error:?}"
        );
        assert!(!destination.join("target").exists());
    }

    #[test]
    fn cargo_home_overlap_is_refused_through_an_alias() {
        let dir = TempDir::new().unwrap();
        let worktree = dir.path().join("worktree");
        fs::create_dir_all(worktree.join("cargo-home")).unwrap();
        let worktree = fs::canonicalize(&worktree).unwrap();
        let real_home = worktree.join("cargo-home");
        fs::create_dir_all(&real_home).unwrap();
        let alias = dir.path().join("cargo-home-alias");
        std::os::unix::fs::symlink(&real_home, &alias).unwrap();
        let environment =
            EnvironmentSnapshot::from_pairs([("CARGO_HOME", alias.to_str().unwrap())]).unwrap();
        let resolved = cargo_home_path(&environment).unwrap().unwrap();
        assert_eq!(
            resolved.original, alias,
            "the original alias spelling must be preserved"
        );
        assert_eq!(
            resolved.canonical,
            fs::canonicalize(&real_home).unwrap(),
            "the alias must resolve for overlap checks"
        );
        let error =
            reject_cargo_home_overlap("destination worktree", &worktree, &resolved.canonical)
                .unwrap_err();
        assert!(error.to_string().contains("overlaps"), "{error}");
    }

    #[test]
    fn path_config_cannot_select_an_executable_before_validation() {
        let trust = UserConfigTrust::default();
        for config in [
            "include = [\"hidden.toml\"]\n",
            "[build]\nrustc = \"relative-rustc\"\n",
            "[build]\nrustc-wrapper = \"/tmp/wrapper\"\n",
            "[env]\nRUSTC_WRAPPER = \"/tmp/wrapper\"\n",
            "[env]\nRUSTC = { value = \"relative\", force = true, relative = true }\n",
            "[env]\nRUSTDOC = { value = \"relative\", force = true, relative = true }\n",
        ] {
            let error =
                validate_probe_config(Path::new("/tmp/config.toml"), config.as_bytes(), &trust)
                    .unwrap_err();
            assert!(
                error.to_string().contains("config") || error.to_string().contains("executable"),
                "{error}"
            );
        }
        validate_probe_config(
            Path::new("/tmp/config.toml"),
            b"[build]\nrustflags = [\"-Copt-level=0\"]\n",
            &trust,
        )
        .unwrap();
    }

    struct UserConfigFixture {
        _temp: TempDir,
        home: PathBuf,
        cargo_home: PathBuf,
        config: PathBuf,
        wrapper: PathBuf,
    }

    impl UserConfigFixture {
        fn new() -> Self {
            use std::os::unix::fs::PermissionsExt;

            let temp = TempDir::new().unwrap();
            let root = temp.path().canonicalize().unwrap();
            let home = root.join("home");
            let cargo_home = home.join(".cargo");
            let bin = cargo_home.join("bin");
            fs::create_dir_all(&bin).unwrap();
            let wrapper = bin.join("wrapper");
            fs::write(&wrapper, "#!/bin/sh\nexec \"$@\"\n").unwrap();
            fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
            let config = cargo_home.join("config.toml");
            fs::write(
                &config,
                format!(
                    "[build]\nrustc-wrapper = \"{}\"\n",
                    wrapper.to_str().unwrap()
                ),
            )
            .unwrap();
            Self {
                _temp: temp,
                home,
                cargo_home,
                config,
                wrapper,
            }
        }

        fn environment(&self) -> EnvironmentSnapshot {
            EnvironmentSnapshot::from_pairs([
                ("HOME", self.home.to_str().unwrap()),
                ("CARGO_HOME", self.cargo_home.to_str().unwrap()),
                ("PATH", "/nonexistent"),
            ])
            .unwrap()
        }

        fn trust(&self) -> UserConfigTrust {
            discover_user_config(&self.environment())
        }
    }

    /// Removes an all-deny fixture ACL on drop when a test assertion panics
    /// before the explicit cleanup. The guard exists before `chmod +a` runs.
    struct DenyAclFixture {
        path: PathBuf,
        armed: bool,
    }

    impl DenyAclFixture {
        fn install(path: &Path) -> Self {
            let guard = Self {
                path: path.to_path_buf(),
                armed: true,
            };
            let status = std::process::Command::new("/bin/chmod")
                .args(["+a", "group:everyone deny delete"])
                .arg(path)
                .status()
                .expect("run chmod +a for the deny-only fixture ACL");
            assert!(
                status.success(),
                "install deny-only fixture ACL on {}: {status:?}",
                path.display()
            );
            guard
        }

        fn clear(&mut self) {
            let status = std::process::Command::new("/bin/chmod")
                .arg("-N")
                .arg(&self.path)
                .status()
                .expect("run chmod -N for the deny-only fixture ACL");
            assert!(
                status.success(),
                "remove deny-only fixture ACL from {}: {status:?}",
                self.path.display()
            );
            self.armed = false;
        }
    }

    impl Drop for DenyAclFixture {
        fn drop(&mut self) {
            if self.armed {
                let _ = std::process::Command::new("/bin/chmod")
                    .arg("-N")
                    .arg(&self.path)
                    .status();
            }
        }
    }

    fn discover_user_config(environment: &EnvironmentSnapshot) -> UserConfigTrust {
        let effective = cargo_home_path(environment).unwrap();
        UserConfigTrust::discover(environment, effective.as_ref())
    }

    #[test]
    fn user_cargo_home_config_allows_only_its_own_direct_exec_wrapper() {
        let fixture = UserConfigFixture::new();
        let trust = fixture.trust();
        assert_eq!(
            trust.wrapper().map(|wrapper| wrapper.path.clone()),
            Some(fixture.wrapper.clone()),
            "{trust:?}"
        );
        let bytes = fs::read(&fixture.config).unwrap();
        validate_probe_config(&fixture.config, &bytes, &trust).unwrap();
        let effective = cargo_home_path(&fixture.environment()).unwrap();
        assert_eq!(
            capture_cargo_home_probe_inputs(effective.as_ref(), &trust)
                .unwrap()
                .get("cargo_home/config.toml"),
            Some(&bytes)
        );

        // The same actual file rediscovered at `$HOME/.cargo/config.toml` from a
        // worktree beneath home is one trusted input, not a repository config.
        let worktree = fixture.home.join("project/donor");
        fs::create_dir_all(&worktree).unwrap();
        fs::write(worktree.join("Cargo.toml"), "[workspace]\n").unwrap();
        let probe = capture_worktree_probe_inputs("donor", &worktree, &trust).unwrap();
        assert!(
            !probe.contains_key("ancestor/2/.cargo/config.toml"),
            "rediscovered global config should not be duplicated in {probe:?}"
        );

        // A repository config, even with identical bytes, is not the user config.
        let repository = fixture.home.join("project/donor/.cargo");
        fs::create_dir_all(&repository).unwrap();
        let repository_config = repository.join("config.toml");
        fs::copy(&fixture.config, &repository_config).unwrap();
        let repository_bytes = fs::read(&repository_config).unwrap();
        let error =
            validate_probe_config(&repository_config, &repository_bytes, &trust).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("outside the trusted user Cargo-home"),
            "{error}"
        );
        assert!(
            error
                .to_string()
                .contains(repository_config.to_str().unwrap()),
            "{error}"
        );

        // A hard link has the same inode but a different real path; it must not
        // inherit the user config's authority either.
        fs::remove_file(&repository_config).unwrap();
        fs::hard_link(&fixture.config, &repository_config).unwrap();
        let error =
            validate_probe_config(&repository_config, &repository_bytes, &trust).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("outside the trusted user Cargo-home"),
            "{error}"
        );
    }

    #[test]
    fn effective_cargo_home_alone_does_not_trust_a_copied_wrapper_config() {
        let fixture = UserConfigFixture::new();
        let scratch = fixture.home.join("scratch-cargo-home");
        fs::create_dir(&scratch).unwrap();
        let copied = scratch.join("config.toml");
        fs::copy(&fixture.config, &copied).unwrap();
        let environment = EnvironmentSnapshot::from_pairs([
            ("HOME", fixture.home.to_str().unwrap()),
            ("CARGO_HOME", scratch.to_str().unwrap()),
            ("PATH", "/nonexistent"),
        ])
        .unwrap();
        let effective = cargo_home_path(&environment).unwrap();
        let trust = UserConfigTrust::discover(&environment, effective.as_ref());
        assert!(
            trust.trusted.is_none(),
            "neither a copied global config nor an ancestor-only config gains trust: {trust:?}"
        );
        let error = capture_cargo_home_probe_inputs(effective.as_ref(), &trust).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("outside the trusted user Cargo-home"),
            "a copied effective CARGO_HOME config inherited trust: {error}"
        );
        assert!(
            error.to_string().contains(copied.to_str().unwrap()),
            "{error}"
        );
    }

    #[test]
    fn user_cargo_home_config_rejects_group_writable_wrapper_component() {
        use std::os::unix::fs::PermissionsExt;

        for directory in [false, true] {
            let fixture = UserConfigFixture::new();
            let target = if directory {
                fixture.wrapper.parent().unwrap().to_path_buf()
            } else {
                fixture.wrapper.clone()
            };
            fs::set_permissions(&target, fs::Permissions::from_mode(0o775)).unwrap();
            let trust = fixture.trust();
            assert!(trust.trusted.is_none(), "{trust:?}");
            assert!(
                trust.rejected.as_ref().is_some_and(|rejected| rejected
                    .reason
                    .contains("writable by group or others")
                    && rejected.reason.contains(target.to_str().unwrap())),
                "expected exact group-write refusal for {}, got {trust:?}",
                target.display()
            );
            let error =
                validate_probe_config(&fixture.config, &fs::read(&fixture.config).unwrap(), &trust)
                    .unwrap_err();
            assert!(
                error.to_string().contains("writable by group or others"),
                "{error}"
            );
        }
    }

    #[test]
    fn user_cargo_home_config_rejects_a_symlinked_wrapper() {
        use std::os::unix::fs::PermissionsExt;

        let fixture = UserConfigFixture::new();
        let real = fixture.home.join("real-wrapper");
        fs::write(&real, "#!/bin/sh\nexec \"$@\"\n").unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_file(&fixture.wrapper).unwrap();
        std::os::unix::fs::symlink(&real, &fixture.wrapper).unwrap();
        let trust = fixture.trust();
        assert!(trust.trusted.is_none(), "{trust:?}");
        assert!(
            trust.rejected.as_ref().is_some_and(|rejected| {
                rejected.reason.contains("symlink") && rejected.reason.contains("wrapper")
            }),
            "{trust:?}"
        );
    }

    #[test]
    fn user_cargo_home_config_rejects_a_granting_acl() {
        let fixture = UserConfigFixture::new();
        let status = std::process::Command::new("/bin/chmod")
            .arg("+a")
            .arg("everyone allow read")
            .arg(&fixture.wrapper)
            .status()
            .unwrap();
        assert!(status.success(), "install fixture ACL: {status:?}");
        let trust = fixture.trust();
        assert!(trust.trusted.is_none(), "{trust:?}");
        assert!(
            trust
                .rejected
                .as_ref()
                .is_some_and(|rejected| rejected.reason.contains("ACL")),
            "{trust:?}"
        );
    }

    #[test]
    fn user_cargo_home_config_accepts_a_deny_only_acl() {
        let fixture = UserConfigFixture::new();
        // The default macOS HOME shape: an all-deny ACL on the directory
        // itself, not merely on the wrapper leaf.
        let mut acl = DenyAclFixture::install(&fixture.home);
        let trust = fixture.trust();
        assert_eq!(
            trust.wrapper().map(|wrapper| wrapper.path.clone()),
            Some(fixture.wrapper.clone()),
            "the default deny-only HOME ACL must not reject a trusted wrapper: {trust:?}"
        );
        assert!(trust.rejected.is_none(), "{trust:?}");
        acl.clear();
    }

    #[test]
    fn effective_cargo_home_alias_is_refused_before_cargo() {
        let fixture = UserConfigFixture::new();
        let alias = fixture.home.join("cargo-home-alias");
        std::os::unix::fs::symlink(&fixture.cargo_home, &alias).unwrap();
        let environment = EnvironmentSnapshot::from_pairs([
            ("HOME", fixture.home.to_str().unwrap()),
            ("CARGO_HOME", alias.to_str().unwrap()),
            ("PATH", "/nonexistent"),
        ])
        .unwrap();
        let home = cargo_home_path(&environment).unwrap().unwrap();
        assert_eq!(home.original, alias);
        assert_eq!(
            home.canonical,
            fs::canonicalize(&fixture.cargo_home).unwrap()
        );
        let error = validate_effective_cargo_home(&home).unwrap_err();
        assert!(
            error.to_string().contains(alias.to_str().unwrap()),
            "the refusal must name the original alias spelling: {error}"
        );
        assert!(error.to_string().contains("symlink component"), "{error}");

        let missing = fixture.home.join("not-created-cargo-home");
        let environment = EnvironmentSnapshot::from_pairs([
            ("HOME", fixture.home.to_str().unwrap()),
            ("CARGO_HOME", missing.to_str().unwrap()),
        ])
        .unwrap();
        assert_eq!(
            cargo_home_path(&environment).unwrap().unwrap().original,
            missing
        );
        assert!(
            !missing.exists(),
            "provenance validation must not create the directory"
        );
    }

    #[test]
    fn missing_cargo_home_checks_its_original_parent_without_a_wrapper() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let real = root.join("real");
        fs::create_dir(&real).unwrap();
        let alias = root.join("alias");
        symlink(&real, &alias).unwrap();
        let resolve = |key: &str, path: &Path| {
            let environment =
                EnvironmentSnapshot::from_pairs([(key, path.to_str().unwrap())]).unwrap();
            cargo_home_path(&environment)
        };
        assert_eq!(
            resolve("CARGO_HOME", &real.join("missing"))
                .unwrap()
                .unwrap()
                .original,
            real.join("missing")
        );

        for (key, path) in [("CARGO_HOME", alias.join("missing")), ("HOME", alias)] {
            let error = resolve(key, &path).unwrap_err().to_string();
            assert!(error.contains("symlink component"), "{error}");
        }
        let dangling = root.join("dangling");
        symlink(real.join("missing"), &dangling).unwrap();
        let error = resolve("CARGO_HOME", &dangling.join(""))
            .unwrap_err()
            .to_string();
        assert!(error.contains("dangling symlink"), "{error}");

        fs::set_permissions(&real, fs::Permissions::from_mode(0o775)).unwrap();
        let error = resolve("CARGO_HOME", &real.join("missing"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("writable by group or others"), "{error}");
        fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();

        let mut acl = DenyAclFixture::install(&real);
        let resolved = resolve("CARGO_HOME", &real.join("missing"))
            .unwrap()
            .unwrap();
        assert_eq!(
            resolved.original,
            real.join("missing"),
            "the denied parent must remain trusted"
        );
        assert!(!real.join("missing").exists());
        acl.clear();
    }

    #[test]
    fn alternate_cargo_home_does_not_promote_a_home_ancestor_config() {
        let fixture = UserConfigFixture::new();
        let inside = fixture.home.join("inside");
        let root = fixture.home.parent().unwrap();
        let outside = root.join("outside");
        let alternate = root.join("alternate");
        for path in [&inside, &outside, &alternate] {
            fs::create_dir(path).unwrap();
            fs::write(path.join("Cargo.toml"), "[workspace]\n").unwrap();
        }
        let environment = EnvironmentSnapshot::from_pairs([
            ("HOME", fixture.home.to_str().unwrap()),
            ("CARGO_HOME", alternate.to_str().unwrap()),
        ])
        .unwrap();
        let trust = discover_user_config(&environment);
        capture_worktree_probe_inputs("outside", &outside, &trust).unwrap();
        let error = capture_worktree_probe_inputs("inside", &inside, &trust)
            .unwrap_err()
            .to_string();
        assert!(error.contains("build.rustc-wrapper"), "{error}");
        assert!(error.contains(fixture.config.to_str().unwrap()), "{error}");

        // Without a wrapper the HOME file is still a build input, but only
        // for the worktree beneath HOME, in either donor/recipient order.
        fs::write(
            &fixture.config,
            "[build]\nrustflags = [\"-Copt-level=0\"]\n",
        )
        .unwrap();
        let trust = discover_user_config(&environment);
        for (donor, recipient) in [(&inside, &outside), (&outside, &inside)] {
            let error = verify_compatible_build_inputs(donor, recipient, &trust)
                .unwrap_err()
                .to_string();
            assert!(error.contains("ancestor/1/.cargo/config.toml"), "{error}");
        }
    }

    #[test]
    fn compatibility_deduplicates_global_user_config_across_root_positions() {
        let fixture = UserConfigFixture::new();
        let inside = fixture.home.join("project/donor");
        fs::create_dir_all(&inside).unwrap();
        fs::write(inside.join("Cargo.toml"), "[workspace]\n").unwrap();
        let outside_temp = TempDir::new().unwrap();
        let outside = outside_temp
            .path()
            .canonicalize()
            .unwrap()
            .join("destination");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("Cargo.toml"), "[workspace]\n").unwrap();
        let trust = fixture.trust();
        let effective = cargo_home_path(&fixture.environment()).unwrap();
        capture_cargo_home_probe_inputs(effective.as_ref(), &trust).unwrap();
        // The ancestor lookup sees `$HOME/.cargo/config.toml` only for the
        // inside worktree. The effective trusted config is one global input
        // and must not make the positions look different.
        verify_compatible_build_inputs(&inside, &outside, &trust).unwrap();

        // A repository config is still a per-worktree input and still differs.
        fs::create_dir_all(inside.join(".cargo")).unwrap();
        fs::write(
            inside.join(".cargo/config.toml"),
            b"[build]\nrustflags = [\"-Copt-level=0\"]\n",
        )
        .unwrap();
        let error = verify_compatible_build_inputs(&inside, &outside, &trust).unwrap_err();
        assert!(
            error.to_string().contains("configuration inputs differ"),
            "{error}"
        );
    }

    #[test]
    fn deduplication_requires_the_bound_global_config_identity() {
        let fixture = UserConfigFixture::new();
        let effective = cargo_home_path(&fixture.environment()).unwrap();
        let trust = fixture.trust();
        capture_cargo_home_probe_inputs(effective.as_ref(), &trust).unwrap();

        let legacy = fixture.cargo_home.join("config");
        fs::write(&legacy, "[build]\nrustflags = []\n").unwrap();
        let error = capture_cargo_home_probe_inputs(effective.as_ref(), &trust)
            .unwrap_err()
            .to_string();
        assert!(error.contains("shadowed by legacy config"), "{error}");
        fs::remove_file(legacy).unwrap();

        let replacement = fixture.cargo_home.join("replacement");
        fs::copy(&fixture.config, &replacement).unwrap();
        fs::rename(replacement, &fixture.config).unwrap();
        let worktree = fixture.home.join("checkout");
        let error = build_input_signature(&worktree, &trust)
            .unwrap_err()
            .to_string();
        assert!(error.contains("changed after validation"), "{error}");
    }

    #[test]
    fn repository_env_override_is_refused_before_any_program_spawns() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let fixture = UserConfigFixture::new();
        let donor = root.join("donor");
        let recipient = root.join("recipient");
        let target = donor.join("target");
        fs::create_dir_all(target.join("debug")).unwrap();
        fs::create_dir(&recipient).unwrap();
        for worktree in [&donor, &recipient] {
            fs::write(worktree.join("Cargo.toml"), "[workspace]\n").unwrap();
        }
        fs::create_dir_all(donor.join(".cargo")).unwrap();
        let repository_config = donor.join(".cargo/config.toml");
        fs::write(
            &repository_config,
            b"[env]\nPATH = \"/repository-selected\"\n",
        )
        .unwrap();
        let mut markers = Vec::new();
        for name in ["rustc", "rustdoc", "cargo"] {
            let marker = root.join(format!("{name}-spawned"));
            let path = root.join(name);
            fs::write(
                &path,
                format!("#!/bin/sh\ntouch {}\nexit 40\n", marker.display()),
            )
            .unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            markers.push(marker);
        }
        let observed = EnvironmentSnapshot::from_pairs([
            ("PATH", "/nonexistent"),
            ("HOME", fixture.home.to_str().unwrap()),
            ("CARGO_HOME", fixture.cargo_home.to_str().unwrap()),
            ("CARGO_CACHE_RUSTC_INFO", "1"),
        ])
        .unwrap();
        let invocation =
            CargoInvocation::from_exact(root.join("cargo"), &donor, vec![], observed).unwrap();
        let error = validate_probe_inputs(
            &invocation,
            None,
            invocation.program(),
            &donor,
            &recipient,
            &target,
            &recipient.join("target"),
        )
        .unwrap_err();
        let text = error.to_string();
        assert!(
            text.contains(repository_config.to_str().unwrap()),
            "the refusal must name the exact repository config: {text}"
        );
        assert!(
            text.contains("[env] PATH")
                && text.contains("non-user config may not inject environment values"),
            "the refusal must name the [env] PATH reason: {text}"
        );
        for marker in markers {
            assert!(
                !marker.exists(),
                "a refused repository [env] must not spawn {}",
                marker.display()
            );
        }
    }

    #[test]
    fn user_cargo_home_config_keeps_legacy_include_and_env_rejections() {
        let fixture = UserConfigFixture::new();
        let trust = fixture.trust();
        let legacy = fixture.cargo_home.join("config");
        fs::copy(&fixture.config, &legacy).unwrap();
        let error =
            validate_probe_config(&legacy, &fs::read(&legacy).unwrap(), &trust).unwrap_err();
        assert!(error.to_string().contains("legacy"), "{error}");

        for extra in [
            "rustc = \"/tmp/rustc\"\n",
            "rustdoc = \"/tmp/rustdoc\"\n",
            "rustc-workspace-wrapper = \"/tmp/wrapper\"\n",
            "rustdoc-wrapper = \"/tmp/wrapper\"\n",
        ] {
            let bytes = format!(
                "[build]\nrustc-wrapper = \"{}\"\n{extra}",
                fixture.wrapper.to_str().unwrap()
            );
            let error =
                validate_probe_config(&fixture.config, bytes.as_bytes(), &trust).unwrap_err();
            assert!(
                error.to_string().contains("selects build."),
                "unexpected result for {extra:?}: {error}"
            );
        }
        for bytes in [
            format!(
                "include = [\"hidden.toml\"]\n[build]\nrustc-wrapper = \"{}\"\n",
                fixture.wrapper.to_str().unwrap()
            ),
            format!(
                "[build]\nrustc-wrapper = \"{}\"\n[env]\nRUSTC_WRAPPER = \"/tmp/wrapper\"\n",
                fixture.wrapper.to_str().unwrap()
            ),
            format!(
                "[build]\nrustc-wrapper = \"{}\"\n[env]\nRUSTC = {{ value = \"relative\", force = true, relative = true }}\n",
                fixture.wrapper.to_str().unwrap()
            ),
        ] {
            let error =
                validate_probe_config(&fixture.config, bytes.as_bytes(), &trust).unwrap_err();
            assert!(
                error.to_string().contains("include") || error.to_string().contains("override"),
                "unexpected result for {bytes:?}: {error}"
            );
        }
    }

    #[test]
    fn user_cargo_home_config_inside_a_worktree_is_repository_selected() {
        let fixture = UserConfigFixture::new();
        let mut trust = fixture.trust();
        trust.reject_repository_selected(&[("the donor worktree", &fixture.home)]);
        let error =
            validate_probe_config(&fixture.config, &fs::read(&fixture.config).unwrap(), &trust)
                .unwrap_err();
        assert!(
            error.to_string().contains("inside the donor worktree"),
            "{error}"
        );
    }

    #[test]
    fn user_cargo_home_wrapper_is_revalidated_after_validation() {
        use std::os::unix::fs::PermissionsExt;

        let fixture = UserConfigFixture::new();
        let trust = fixture.trust();
        revalidate_user_config_trust(&trust).unwrap();
        fs::set_permissions(&fixture.wrapper, fs::Permissions::from_mode(0o775)).unwrap();
        let error = revalidate_user_config_trust(&trust).unwrap_err();
        assert!(error.contains("writable by group or others"), "{error}");
        assert!(error.contains(fixture.wrapper.to_str().unwrap()), "{error}");
    }

    fn fixture_metadata_json(worktree: &Path, dependency_source: &str) -> Value {
        let dependency_id = format!("{dependency_source}#dep@0.1.0");
        serde_json::json!({
            "version": 1,
            "workspace_root": worktree,
            "target_directory": worktree.join("target"),
            "build_directory": worktree.join("target"),
            "workspace_members": [format!("path+file://{}#app@0.1.0", worktree.display())],
            "packages": [
                {
                    "id": format!("path+file://{}#app@0.1.0", worktree.display()),
                    "name": "app",
                    "version": "0.1.0",
                    "source": null,
                    "manifest_path": worktree.join("Cargo.toml"),
                    "targets": [{"name": "app", "kind": ["lib"], "src_path": worktree.join("src/lib.rs")}],
                    "dependencies": [
                        {"name": "dep", "source": dependency_source, "req": "^0.1"}
                    ]
                },
                {
                    "id": dependency_id,
                    "name": "dep",
                    "version": "0.1.0",
                    "source": dependency_source,
                    "manifest_path": "/cargo/registry/dep/Cargo.toml",
                    "targets": [{"name": "dep", "kind": ["lib"], "src_path": "/cargo/registry/dep/src/lib.rs"}],
                    "dependencies": []
                }
            ],
            "resolve": {
                "root": format!("path+file://{}#app@0.1.0", worktree.display()),
                "nodes": [
                    {
                        "id": format!("path+file://{}#app@0.1.0", worktree.display()),
                        "dependencies": [dependency_id],
                        "deps": [{"name": "dep", "pkg": dependency_id, "dep_kinds": [{"kind": null, "target": null}]}],
                        "features": []
                    },
                    {
                        "id": dependency_id,
                        "dependencies": [],
                        "deps": [],
                        "features": []
                    }
                ]
            }
        })
    }

    fn probe_tool(path: &Path) -> rustup_proxy::ResolvedTool {
        rustup_proxy::ResolvedTool {
            path: path.to_path_buf(),
            stamp: FileStamp::of_file(path).unwrap(),
        }
    }

    #[test]
    fn explicit_rustc_and_rustdoc_are_independent_and_retargeted_symlinks_are_reobserved() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let cargo = root.join("concrete/bin/cargo");
        let sibling_rustc = root.join("concrete/bin/rustc");
        let sibling_rustdoc = root.join("concrete/bin/rustdoc");
        let selection_rustc = root.join("selected/bin/rustc");
        let selection_rustdoc = root.join("selected/bin/rustdoc");
        for path in [
            &cargo,
            &sibling_rustc,
            &sibling_rustdoc,
            &selection_rustc,
            &selection_rustdoc,
        ] {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "#!/bin/sh\nexit 0\n").unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        // The selection's rustup stamp is part of Selection equality but this
        // test does not execute it.
        let selected_rustup = root.join("selected/bin/rustup");
        fs::write(&selected_rustup, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&selected_rustup, fs::Permissions::from_mode(0o755)).unwrap();
        let selection = rustup_proxy::Selection {
            rustup: probe_tool(&selected_rustup),
            settings_stamp: FileStamp::of_file(&selected_rustup).unwrap(),
            cargo: probe_tool(&cargo),
            rustc: Some(probe_tool(&selection_rustc)),
            rustdoc: Some(probe_tool(&selection_rustdoc)),
        };
        let base =
            EnvironmentSnapshot::from_pairs([("PATH".to_owned(), "/nonexistent".to_owned())])
                .unwrap();

        let rustc_only = base.clone().with("RUSTC", selection_rustc.as_os_str());
        let (rustc, rustdoc) = select_probe_tools(&cargo, &rustc_only, Some(&selection)).unwrap();
        assert_eq!(rustc, selection_rustc);
        assert_eq!(rustdoc, Some(selection_rustdoc.clone()));

        let rustdoc_only = base.clone().with("RUSTDOC", selection_rustdoc.as_os_str());
        let (rustc, rustdoc) = select_probe_tools(&cargo, &rustdoc_only, Some(&selection)).unwrap();
        assert_eq!(rustc, selection_rustc);
        assert_eq!(rustdoc, Some(selection_rustdoc.clone()));

        let explicit = base
            .clone()
            .with("RUSTC", selection_rustc.as_os_str())
            .with("RUSTDOC", selection_rustdoc.as_os_str());
        let (rustc, rustdoc) = select_probe_tools(&cargo, &explicit, Some(&selection)).unwrap();
        assert_eq!(rustc, selection_rustc);
        assert_eq!(rustdoc, Some(selection_rustdoc));

        // A symlink spelling that is retargeted between validation and
        // revalidation must be observed again from the original environment.
        let first = root.join("first-rustc");
        let second = root.join("second-rustc");
        for path in [&first, &second] {
            fs::write(path, "#!/bin/sh\nexit 0\n").unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let link = root.join("linked-rustc");
        std::os::unix::fs::symlink(&first, &link).unwrap();
        let linked = base.with("RUSTC", link.as_os_str());
        let (initial, _) = select_probe_tools(&cargo, &linked, None).unwrap();
        assert_eq!(initial, first);
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&second, &link).unwrap();
        let (retargeted, _) = select_probe_tools(&cargo, &linked, None).unwrap();
        assert_eq!(retargeted, second);
        assert_ne!(
            initial, retargeted,
            "retargeted symlink must produce a new canonical compiler"
        );
    }
}
