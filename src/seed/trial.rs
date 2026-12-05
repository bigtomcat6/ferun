//! Explicit hosted seed/GC trial commands for the pinned macOS APFS scenario.
//!
//! # Trial boundary
//!
//! Nothing in this module is a production default. It is compiled only with
//! the opt-in `hosted-trial` feature and every entry point additionally
//! requires `FERUN_HOSTED_TRIAL=1` at run time. The caller must provide an
//! absolute, host-allocated APFS trial root that contains every managed
//! worktree and target. The default CLI has no `seed` command and no
//! `--trial-*` flags.
//!
//! # Seed
//!
//! `ferun seed <destination-worktree> --donor <donor-worktree> --cargo <cargo>
//! --trial-root <root> [--reuse-members]` seeds an absent
//! `<destination-worktree>/target` from a donor that is a worktree of the same
//! Git repository at the same commit, on the same volume as the trial root.
//! The donor target must be the real default Cargo target directory of the
//! observed Cargo binary.
//!
//! Without `--reuse-members`, the basic arm clones the donor's entire
//! `target` with one native APFS directory clone, then drops every local path
//! package's whole unit, including packages outside workspace membership.
//! Registry and git units are preserved verbatim: bytes, extended attributes,
//! ACLs, symlinks and timestamps survive. The `CACHEDIR.TAG` is cloned and its
//! digest is reported as preserved evidence.
//!
//! With `--reuse-members`, the same whole-target clone is pruned to only the
//! local whole units the reviewed member planner admits under the existing
//! mtime/byte/path-bound/env/package-inventory/closure rules. Local
//! proc-macro packages are no longer vetoed; build scripts and native links
//! remain rejected. Registry and git units are never filtered or
//! timestamp-adjusted; they are opaque dependency terminals whose freshness is
//! measured by the recipient Cargo invocation. The arm still reports its real
//! admitted/excluded local units, staged paths, bytes and reason counts and
//! sets `whole_target_clone = true`.
//!
//! On success the seed command always writes one JSON object to stdout with
//! `admitted`, `excluded`, and `reasons` counts for local path units (with
//! `sum(reasons.values()) == excluded`), the explicit `whole_target_clone`
//! marker, and the preserved `CACHEDIR.TAG` evidence. It never claims that
//! Cargo will consider the result fresh: the recipient Cargo invocation is the
//! freshness measurement. If the member planner admits no publishable local
//! unit, the command still writes one JSON object with the real counts and
//! reasons plus `status = "refused"` and a stable `reason`, creates no target,
//! claims no freshness, and exits nonzero.
//!
//! # GC
//!
//! `ferun gc <workspace>/target --apply --audit <file>
//! --trial-worktree <workspace> --trial-cargo <cargo>
//! --trial-root <root>` reuses the established `CargoInvocation::observe` +
//! `prove` path and the internal scope-admitted GC. The observed Cargo must
//! report the supplied target as both its target and build directory, and the
//! workspace must be the Cargo workspace root. The trial uses an explicit
//! configuration with `idle_days = 0` so complete incremental caches of any
//! age are eligible; all other GC safety rules are unchanged. The audit
//! destination is validated by the existing CLI preflight, must be outside
//! managed targets, and its canonical existing parent must be the verified
//! trial root or a directory inside it on the same APFS device. No audit state
//! is created before that check.
//!
//! The Cargo scope module deliberately refuses ambient `CARGO_TARGET_DIR`,
//! `CARGO_BUILD_BUILD_DIR`, `CARGO_BUILD_TARGET_DIR`, `RUSTUP_TOOLCHAIN`, and
//! `RUSTUP_HOME`. The caller must run the trial with those variables unset;
//! this module does not strip and reconstruct a different invocation. The
//! caller must also set `CARGO_CACHE_RUSTC_INFO=0` in the actual observed
//! environment. Cargo metadata otherwise updates the donor target's
//! `.rustc_info.json`; the trial refuses before the scope probe rather than
//! injecting a separate metadata-only environment.

use super::member_trial::{self, MemberReport};
use super::native_unix::NativeUnixBackend;
use super::staging::{Published, RefuseFutureMtimes, StageError};
use super::whole_target::{self, PreservedTag, WholeTargetMode, WholeTargetPlanOut};
use crate::cargo_scope::{self, CargoInvocation, ScopeProof, ScopeRequest};
use crate::config::{Config, HARD_MIN_FILE_SIZE};
use crate::gc::{self, GcError, GcOptions, ScopedGcPreconditions};
use crate::report::CommandReport;
use crate::roots;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs;
use std::io;
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

/// Run-time guard that must be exactly `1`.
pub const ENV_GUARD: &str = "FERUN_HOSTED_TRIAL";
/// The observed caller environment must disable Cargo's rustc-info cache.
///
/// Cargo documents that `CARGO_CACHE_RUSTC_INFO=0` stops caching compiler
/// version information; Cargo 1.100.1 reports the same "rustc info cache
/// disabled" path. Without it, even `cargo metadata` may update the target
/// root's `.rustc_info.json`.
pub const CARGO_CACHE_RUSTC_INFO_ENV: &str = "CARGO_CACHE_RUSTC_INFO";
/// Stable seed-trial report schema.
pub const SEED_REPORT_SCHEMA: &str = "ferun.trial.seed/v1";

/// Arguments for the explicit seed trial.
#[derive(Debug, Clone)]
pub struct SeedTrialOptions {
    pub destination_worktree: PathBuf,
    pub donor_worktree: PathBuf,
    pub cargo: PathBuf,
    pub trial_root: PathBuf,
    pub reuse_members: bool,
}

/// Arguments for the explicit scope-admitted GC trial.
#[derive(Debug, Clone)]
pub struct GcTrialOptions {
    pub target: PathBuf,
    pub worktree: PathBuf,
    pub cargo: PathBuf,
    pub trial_root: PathBuf,
    pub audit: PathBuf,
}

/// Seed-trial evidence, including a structured non-published refusal.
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
    pub inert_dep_info_only: bool,
    pub fingerprint_transferred: bool,
    pub incremental_transferred: bool,
    pub loadable_artifact_transferred: bool,
    pub freshness_transferred: bool,
    /// Number of reusable member units admitted by this seed.
    ///
    /// The cold `.d` arm is always `0`: the uplifted dep-info is inert for
    /// Cargo freshness and is not a member. The member arm reports its real
    /// admitted count here.
    pub admitted: usize,
    /// Number of member candidates considered but not admitted.
    pub excluded: usize,
    /// Exclusion reason counts. `sum(reasons.values()) == excluded`.
    pub reasons: BTreeMap<String, usize>,
    /// True only when the published target is one native whole-target clone.
    ///
    /// The experiment harness consumes this marker; it is false on every
    /// refusal and on the legacy artifact-only path.
    pub whole_target_clone: bool,
    /// Preserved donor `CACHEDIR.TAG` evidence for the whole-target clone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preserved_cachedir_tag: Option<PreservedTag>,
    /// Real member-plan details and staged paths. Absent on the cold `.d` arm
    /// and on a refusal that published nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member: Option<MemberSeedEvidence>,
}

/// Member-arm evidence: the reviewed planner report plus the published target.
#[derive(Debug, Serialize)]
pub struct MemberSeedEvidence {
    pub published_target: PathBuf,
    pub report: MemberReport,
}

/// Trial failure. `Guard` and `Usage` are request errors; everything else is a
/// fail-closed refusal or a propagated staging/GC failure.
#[derive(Debug)]
pub enum TrialError {
    Guard(String),
    Usage(String),
    Refused(String),
    Plan(member_trial::PlanError),
    Stage(StageError),
    Gc(GcError),
}

impl TrialError {
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Guard(_) | Self::Usage(_) => 2,
            Self::Refused(_) | Self::Plan(_) | Self::Stage(_) | Self::Gc(_) => 1,
        }
    }
}

impl std::fmt::Display for TrialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Guard(reason) => write!(f, "hosted trial guard: {reason}"),
            Self::Usage(reason) => write!(f, "hosted trial usage: {reason}"),
            Self::Refused(reason) => write!(f, "hosted trial refused: {reason}"),
            Self::Plan(error) => write!(f, "hosted member seed plan failed: {error}"),
            Self::Stage(error) => write!(f, "hosted seed failed: {error}"),
            Self::Gc(error) => write!(f, "hosted gc failed: {error}"),
        }
    }
}

impl std::error::Error for TrialError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Plan(error) => Some(error),
            Self::Stage(error) => Some(error),
            Self::Gc(error) => Some(error),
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

impl From<GcError> for TrialError {
    fn from(value: GcError) -> Self {
        Self::Gc(value)
    }
}

/// Refuse unless the explicit hosted-trial guard is set exactly to `1`.
pub fn require_guard() -> Result<(), TrialError> {
    match std::env::var_os(ENV_GUARD) {
        Some(value) if value == OsStr::new("1") => Ok(()),
        Some(value) => Err(TrialError::Guard(format!(
            "{ENV_GUARD} must be the exact value 1, got {value:?}"
        ))),
        None => Err(TrialError::Guard(format!(
            "{ENV_GUARD}=1 is required; the trial surface is never a default"
        ))),
    }
}

/// Execute the explicit seed trial.
///
/// The hosted trial clones the donor's entire `target` with one native APFS
/// directory clone, then prunes only proven local path-package units and their
/// uplift aliases/incremental side state. Registry and git units are preserved
/// verbatim; their freshness is deferred to the recipient Cargo invocation.
///
/// A member arm whose planner has no publishable plan returns an incomplete
/// report with `status = "refused"` and no publication; callers must honor
/// [`SeedTrialReport::complete`] and exit nonzero.
pub fn run_seed(options: &SeedTrialOptions) -> Result<SeedTrialReport, TrialError> {
    require_guard()?;
    let trial = open_trial_root(&options.trial_root)?;
    let donor = canonical_existing_dir("donor worktree", &options.donor_worktree)?;
    let destination =
        canonical_existing_dir("destination worktree", &options.destination_worktree)?;
    ensure_under_trial(&trial, "donor worktree", &donor)?;
    ensure_under_trial(&trial, "destination worktree", &destination)?;
    ensure_same_volume(&trial, "donor worktree", &donor)?;
    ensure_same_volume(&trial, "destination worktree", &destination)?;
    if donor == destination {
        return Err(TrialError::Refused(
            "donor and destination worktrees must be distinct".to_owned(),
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
    if donor_git.head != destination_git.head {
        return Err(TrialError::Refused(format!(
            "donor and destination commits differ: {} != {}",
            donor_git.head, destination_git.head
        )));
    }

    let cargo = canonical_cargo(&options.cargo)?;
    let donor_target = donor.join("target");
    let donor_target = canonical_existing_dir("donor target", &donor_target)?;
    let destination_target = destination.join("target");
    match fs::symlink_metadata(&destination_target) {
        Ok(_) => {
            return Err(TrialError::Refused(format!(
                "destination target {} already exists; a seed destination must be absent",
                destination_target.display()
            )));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(TrialError::Refused(format!(
                "cannot inspect destination target {}: {error}",
                destination_target.display()
            )));
        }
    }

    let proof = observe_scope(&cargo, &donor, &donor_target)?;
    ensure_workspace_is(&proof, &donor)?;

    if !proof.invocation().args().is_empty() {
        return Err(TrialError::Refused(
            "the whole-target seed requires a default producer invocation; observed producer \
             arguments cannot be replayed for full cargo metadata"
                .to_owned(),
        ));
    }
    let metadata_bytes = run_full_metadata(proof.invocation())?;
    let metadata = member_trial::parse_cargo_metadata(&metadata_bytes)?;
    verify_member_metadata(&metadata_bytes, &metadata, &proof, &donor, &donor_target)?;

    if options.reuse_members {
        return seed_members(
            &donor,
            &destination,
            &donor_target,
            &metadata,
            &proof,
            &trial.path,
        )
        .map(|mut report| {
            report.head_commit = donor_git.head.clone();
            report
        });
    }
    seed_basic(&donor, &destination, &donor_target, &metadata, &proof).map(|mut report| {
        report.head_commit = donor_git.head.clone();
        report
    })
}

/// Plan the basic arm: whole-target clone, drop every local unit, publish.
fn seed_basic(
    donor: &Path,
    destination: &Path,
    donor_target: &Path,
    metadata: &member_trial::CargoMetadata,
    proof: &ScopeProof,
) -> Result<SeedTrialReport, TrialError> {
    let outcome = whole_target::plan_basic(donor, destination, metadata)?;
    revalidate_scope(proof, donor_target, metadata)?;
    let published = publish_whole_target(&outcome, &RefuseFutureMtimes)?;
    Ok(whole_target_report(&outcome, published))
}

/// Reusable temporary scratch root for read-only Cargo package listings.
///
/// The listing borrows Cargo's pinned `package --list` selection. Cargo's own
/// listing never resolves the registry or rewrites lock files when run with
/// `--exclude-lockfile`; combined with `--offline` and an empty isolated
/// `CARGO_HOME` inside the verified trial root, it cannot touch the real
/// `CARGO_HOME`, the global `.package-cache`, or the `.global-cache` tracker,
/// and it never leaves owned scratch bytes behind.
struct PackageInventoryScratch {
    /// `CARGO_TARGET_DIR` sink; holds only Cargo-created target files.
    target: PathBuf,
    /// `CARGO_HOME`; kept empty (no config, credentials, registry, or caches).
    cargo_home: PathBuf,
}

impl PackageInventoryScratch {
    fn create(parent: &Path) -> Result<Self, TrialError> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let root = parent.join(format!(
            "ferun-package-inventory-{}-{nanos}",
            std::process::id()
        ));
        if root.exists() {
            return Err(TrialError::Refused(format!(
                "package inventory scratch root {} already exists",
                root.display()
            )));
        }
        fs::create_dir_all(&root).map_err(|error| {
            TrialError::Refused(format!(
                "cannot create package inventory scratch root {}: {error}",
                root.display()
            ))
        })?;
        fs::create_dir_all(root.join("target")).map_err(|error| {
            TrialError::Refused(format!(
                "cannot create package inventory scratch target {}: {error}",
                root.join("target").display()
            ))
        })?;
        fs::create_dir_all(root.join("cargo-home")).map_err(|error| {
            TrialError::Refused(format!(
                "cannot create package inventory scratch CARGO_HOME {}: {error}",
                root.join("cargo-home").display()
            ))
        })?;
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

/// Plan the members arm: whole-target clone, drop rejected local units only.
fn seed_members(
    donor: &Path,
    destination: &Path,
    donor_target: &Path,
    metadata: &member_trial::CargoMetadata,
    proof: &ScopeProof,
    trial_root: &Path,
) -> Result<SeedTrialReport, TrialError> {
    let scratch = PackageInventoryScratch::create(trial_root)?;
    let environment: Vec<(OsString, OsString)> = proof
        .invocation()
        .environment()
        .iter()
        .map(|(key, value)| (key.to_os_string(), value.to_os_string()))
        .collect();
    let inventory = member_trial::list_package_inventory(
        proof.invocation().program(),
        donor,
        destination,
        metadata,
        &environment,
        &scratch.target,
        &scratch.cargo_home,
    )?;
    let member_plan =
        member_trial::plan_existing_cache(donor, destination, "debug", metadata, &inventory)?;
    if let Some(report) = member_seed_refusal(donor, destination, donor_target, &member_plan) {
        return Ok(report);
    }
    let outcome = whole_target::plan_members(donor, destination, metadata, &member_plan)?;
    revalidate_scope(proof, donor_target, metadata)?;
    let timestamps: &dyn super::staging::TimestampSeam =
        if outcome.plan.timestamp_files().is_empty() {
            &RefuseFutureMtimes
        } else {
            &member_plan.timestamps
        };
    let published = publish_whole_target(&outcome, timestamps)?;
    let mut report = whole_target_report(&outcome, published);
    report.member = Some(MemberSeedEvidence {
        published_target: report.published_target.clone().expect("published target"),
        report: member_plan.report(),
    });
    Ok(report)
}

/// Re-run the exact scope proof immediately before the write.
fn revalidate_scope(
    proof: &ScopeProof,
    donor_target: &Path,
    metadata: &member_trial::CargoMetadata,
) -> Result<(), TrialError> {
    let profile_root = donor_target.join("debug");
    let revalidation = proof
        .revalidate_scope_only(&profile_root)
        .map_err(|error| {
            TrialError::Refused(format!("Cargo scope revalidation refused: {error}"))
        })?;
    verify_revalidated_binding(revalidation.binding(), metadata, donor_target)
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
) -> Result<Published, TrialError> {
    let published =
        super::staging::stage_whole_target(&outcome.plan, &NativeUnixBackend::new(), timestamps)
            .map_err(TrialError::Stage)?;
    Ok(published)
}

/// Build the stable seed report for a successful whole-target publication.
fn whole_target_report(outcome: &WholeTargetPlanOut, published: Published) -> SeedTrialReport {
    SeedTrialReport {
        schema: SEED_REPORT_SCHEMA,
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
        inert_dep_info_only: false,
        fingerprint_transferred: true,
        incremental_transferred: false,
        loadable_artifact_transferred: true,
        freshness_transferred: false,
        admitted: outcome.admitted,
        excluded: outcome.excluded,
        reasons: outcome.reasons.clone(),
        whole_target_clone: true,
        preserved_cachedir_tag: Some(outcome.tag.clone()),
        member: None,
    }
}

/// Describe a member plan that admitted no publishable file.
///
/// The report carries the planner's real admitted/excluded counts and reason
/// map, an explicit refusal status, and no publication or freshness claim.
/// `run_seed` returns it before revalidation or staging, so no destination
/// target state is created.
fn member_seed_refusal(
    donor: &Path,
    destination: &Path,
    donor_target: &Path,
    member_plan: &member_trial::MemberPlan,
) -> Option<SeedTrialReport> {
    // Admission counts only local units; inventory also contains opaque externals.
    let reason = if member_plan.admitted.is_empty() {
        "no-admitted-members"
    } else if member_plan.plan.is_none() {
        "no-publishable-member-plan"
    } else {
        return None;
    };
    Some(SeedTrialReport {
        schema: SEED_REPORT_SCHEMA,
        complete: false,
        status: Some("refused"),
        reason: Some(reason),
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
        inert_dep_info_only: false,
        fingerprint_transferred: false,
        incremental_transferred: false,
        loadable_artifact_transferred: false,
        freshness_transferred: false,
        admitted: member_plan.admitted_count(),
        excluded: member_plan.excluded_count(),
        reasons: member_plan.reason_map(),
        whole_target_clone: false,
        preserved_cachedir_tag: None,
        member: None,
    })
}

/// Run the full `cargo metadata` variant on the exact observed invocation.
///
/// The member planner needs dependency packages, so this deliberately omits
/// `--no-deps`. `--offline` and `--locked` keep the read-only observation from
/// resolving or rewriting anything.
fn run_full_metadata(invocation: &CargoInvocation) -> Result<Vec<u8>, TrialError> {
    let mut command = Command::new(invocation.program());
    command
        .current_dir(invocation.cwd())
        .args(["metadata", "--offline", "--locked", "--format-version", "1"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command.env_clear();
    for (key, value) in invocation.environment().iter() {
        command.env(key, value);
    }
    let output = command.output().map_err(|error| {
        TrialError::Refused(format!(
            "cannot run full cargo metadata with the observed invocation: {error}"
        ))
    })?;
    if !output.status.success() {
        return Err(TrialError::Refused(format!(
            "full cargo metadata failed ({}): {}",
            output.status,
            truncate_text(&output.stderr, 8 * 1024)
        )));
    }
    Ok(output.stdout)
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

pub fn run_gc(options: &GcTrialOptions) -> Result<CommandReport, TrialError> {
    require_guard()?;
    let trial = open_trial_root(&options.trial_root)?;
    let worktree = canonical_existing_dir("trial worktree", &options.worktree)?;
    ensure_under_trial(&trial, "trial worktree", &worktree)?;
    ensure_same_volume(&trial, "trial worktree", &worktree)?;
    // Refuse a non-worktree early; the Cargo proof below binds the actual
    // workspace root and co-location.
    let _ = read_worktree_head(&worktree)?;

    let target = canonical_existing_dir("target root", &options.target)?;
    ensure_under_trial(&trial, "target root", &target)?;
    ensure_same_volume(&trial, "target root", &target)?;
    if target != worktree.join("target") {
        return Err(TrialError::Refused(format!(
            "trial target {} must be the worktree's direct target {}",
            target.display(),
            worktree.join("target").display()
        )));
    }

    let resolved = roots::resolve_for_apply(std::slice::from_ref(&target))
        .map_err(|error| TrialError::Refused(error.to_string()))?;
    if resolved.targets.len() != 1 || resolved.targets[0] != target {
        return Err(TrialError::Refused(
            "explicit apply root resolution did not preserve the trial target".to_owned(),
        ));
    }

    let audit = canonical_audit_path(&options.audit)?;
    let audit = crate::cli::validate_audit_destination(&audit, &resolved.targets)
        .map_err(TrialError::Refused)?;
    // Keep the explicit audit inside the verified APFS trial volume. The check
    // precedes Cargo observation, any audit open, and every GC mutation.
    ensure_audit_parent_in_trial(&trial, &audit)?;

    let cargo = canonical_cargo(&options.cargo)?;
    let proof = observe_scope(&cargo, &worktree, &target)?;
    ensure_workspace_is(&proof, &worktree)?;

    let config = Config {
        roots: resolved.targets.clone(),
        excludes: Vec::new(),
        idle_days: 0,
        stale_days: 3_650,
        min_file_size: HARD_MIN_FILE_SIZE,
        audit: Some(audit.clone()),
    };
    let gc_options = GcOptions {
        apply: true,
        audit: Some(audit),
    };
    // The explicit FERUN_HOSTED_TRIAL=1 guard is the caller attestation that
    // the host-allocated sandbox has no external readers, cargo clean, or
    // cache cleaner during the apply window, and that its paths/ACLs protect
    // the target. These are the two assumptions the scope proof cannot verify.
    let preconditions = ScopedGcPreconditions {
        protected_paths_and_acl: true,
        no_external_readers_or_cleaners: true,
    };
    Ok(gc::run_scoped(
        &resolved,
        &config,
        &gc_options,
        &proof,
        preconditions,
    )?)
}

fn observe_scope(cargo: &Path, cwd: &Path, target: &Path) -> Result<ScopeProof, TrialError> {
    let invocation = CargoInvocation::observe(cargo, cwd).map_err(|error| {
        TrialError::Refused(format!(
            "Cargo invocation refused: {error}. The hosted trial requires RUSTUP_HOME, \
             RUSTUP_TOOLCHAIN, CARGO_TARGET_DIR, CARGO_BUILD_BUILD_DIR, and \
             CARGO_BUILD_TARGET_DIR to be unset; CargoInvocation::observe refuses them by design"
        ))
    })?;
    // Cargo metadata updates the target root's .rustc_info.json unless the
    // caller disables that cache. The check runs on the exact observed
    // environment before the proof's metadata probe, so metadata cannot mutate
    // the donor target merely because a separate context was synthesized.
    require_rustc_info_cache_disabled(invocation.environment())?;
    cargo_scope::prove(&ScopeRequest {
        target_root: target,
        invocation: &invocation,
    })
    .map_err(|error| TrialError::Refused(format!("Cargo scope proof refused: {error}")))
}

/// Require the actual observed environment to disable Cargo's rustc-info cache.
fn require_rustc_info_cache_disabled(
    environment: &crate::cargo_scope::EnvironmentSnapshot,
) -> Result<(), TrialError> {
    match environment.get(CARGO_CACHE_RUSTC_INFO_ENV) {
        Some(value) if value == OsStr::new("0") => Ok(()),
        Some(value) => Err(TrialError::Refused(format!(
            "{CARGO_CACHE_RUSTC_INFO_ENV} must be exactly 0 in the caller environment; got \
             {value:?}. The hosted trial observes and replays this environment for cargo \
             metadata, and a cache-enabled run may update the donor target's .rustc_info.json"
        ))),
        None => Err(TrialError::Refused(format!(
            "{CARGO_CACHE_RUSTC_INFO_ENV}=0 is required in the caller environment: cargo \
             metadata otherwise may update the donor target's .rustc_info.json. Set it before \
             invoking the hosted seed/gc trial"
        ))),
    }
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

fn canonical_audit_path(path: &Path) -> Result<PathBuf, TrialError> {
    if !path.is_absolute() || has_relative_components(path) {
        return Err(TrialError::Usage(format!(
            "--audit must be an absolute normalized path, got {}",
            path.display()
        )));
    }
    Ok(path.to_path_buf())
}

/// Require the audit's canonical existing parent to live on the verified trial
/// volume.
///
/// The CLI's destination preflight already rejects a missing parent, a symlink
/// destination, and anything inside a managed target. This additional trial
/// check keeps the append-only audit itself from being created outside the
/// host-allocated APFS root and ensures the final handle will be on the same
/// device as the trial. It never creates, opens, or truncates the audit file.
fn ensure_audit_parent_in_trial(trial: &TrialRoot, audit: &Path) -> Result<(), TrialError> {
    let parent = audit.parent().ok_or_else(|| {
        TrialError::Refused(format!(
            "audit file {} has no parent directory",
            audit.display()
        ))
    })?;
    let canonical_parent = fs::canonicalize(parent).map_err(|error| {
        TrialError::Refused(format!(
            "cannot resolve audit parent {}: {error}",
            parent.display()
        ))
    })?;
    let metadata = fs::symlink_metadata(&canonical_parent).map_err(|error| {
        TrialError::Refused(format!(
            "cannot inspect audit parent {}: {error}",
            canonical_parent.display()
        ))
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(TrialError::Refused(format!(
            "audit parent {} is not a real directory",
            canonical_parent.display()
        )));
    }
    if canonical_parent != trial.path && !canonical_parent.starts_with(&trial.path) {
        return Err(TrialError::Refused(format!(
            "audit parent {} is outside the verified trial root {}",
            canonical_parent.display(),
            trial.path.display()
        )));
    }
    if metadata.dev() != trial.device {
        return Err(TrialError::Refused(format!(
            "audit parent {} is on volume {}, not the trial volume {}",
            canonical_parent.display(),
            metadata.dev(),
            trial.device
        )));
    }
    Ok(())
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

fn has_relative_components(path: &Path) -> bool {
    path.components()
        .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
}

#[derive(Debug)]
struct TrialRoot {
    path: PathBuf,
    device: u64,
}

fn open_trial_root(raw: &Path) -> Result<TrialRoot, TrialError> {
    if !raw.is_absolute() || has_relative_components(raw) {
        return Err(TrialError::Usage(format!(
            "--trial-root must be an absolute normalized path, got {}",
            raw.display()
        )));
    }
    let path = fs::canonicalize(raw).map_err(|error| {
        TrialError::Refused(format!(
            "cannot resolve trial root {}: {error}",
            raw.display()
        ))
    })?;
    let metadata = fs::symlink_metadata(&path).map_err(|error| {
        TrialError::Refused(format!(
            "cannot inspect trial root {}: {error}",
            path.display()
        ))
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(TrialError::Refused(format!(
            "trial root {} is not a real directory",
            path.display()
        )));
    }
    if path == Path::new("/") || path.starts_with("/System/Volumes") {
        return Err(TrialError::Refused(format!(
            "{} is a system volume; the hosted trial requires a host-allocated trial root",
            path.display()
        )));
    }
    ensure_native_local_filesystem(&path)?;
    Ok(TrialRoot {
        path,
        device: metadata.dev(),
    })
}

fn ensure_under_trial(trial: &TrialRoot, role: &str, path: &Path) -> Result<(), TrialError> {
    if path == trial.path || path.starts_with(&trial.path) {
        Ok(())
    } else {
        Err(TrialError::Refused(format!(
            "{role} {} is outside trial root {}",
            path.display(),
            trial.path.display()
        )))
    }
}

fn ensure_same_volume(trial: &TrialRoot, role: &str, path: &Path) -> Result<(), TrialError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        TrialError::Refused(format!("cannot inspect {role} {}: {error}", path.display()))
    })?;
    if metadata.dev() != trial.device {
        return Err(TrialError::Refused(format!(
            "{role} {} is on volume {}, not the trial volume {}",
            path.display(),
            metadata.dev(),
            trial.device
        )));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn ensure_native_local_filesystem(path: &Path) -> Result<(), TrialError> {
    let name = filesystem_name(path)?;
    if name.eq_ignore_ascii_case("apfs") {
        Ok(())
    } else {
        Err(TrialError::Refused(format!(
            "trial root {} must be APFS, found {name}",
            path.display()
        )))
    }
}

#[cfg(target_os = "linux")]
fn ensure_native_local_filesystem(path: &Path) -> Result<(), TrialError> {
    const XFS_SUPER_MAGIC: i64 = 0x5846_5342;
    const BTRFS_SUPER_MAGIC: i64 = 0x9123_683e;
    const EXT4_SUPER_MAGIC: i64 = 0xef53;
    const TMPFS_MAGIC: i64 = 0x0102_1994;
    let fs_type = filesystem_type(path)?;
    if matches!(
        fs_type,
        XFS_SUPER_MAGIC | BTRFS_SUPER_MAGIC | EXT4_SUPER_MAGIC | TMPFS_MAGIC
    ) {
        Ok(())
    } else {
        Err(TrialError::Refused(format!(
            "trial root {} is not a recognized local filesystem (type {fs_type:#x})",
            path.display()
        )))
    }
}

#[cfg(target_os = "macos")]
fn filesystem_name(path: &Path) -> Result<String, TrialError> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| TrialError::Usage(format!("path contains NUL: {}", path.display())))?;
    let mut buf = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the path is a NUL-terminated C string and buf is writable.
    if unsafe { libc::statfs(c_path.as_ptr(), buf.as_mut_ptr()) } != 0 {
        return Err(TrialError::Refused(format!(
            "statfs {} failed: {}",
            path.display(),
            io::Error::last_os_error()
        )));
    }
    // SAFETY: statfs succeeded and initialized buf.
    let buf = unsafe { buf.assume_init() };
    // SAFETY: the fixed f_fstypename array is NUL-terminated by the kernel.
    let name = unsafe { CStr::from_ptr(buf.f_fstypename.as_ptr()) };
    Ok(name.to_string_lossy().into_owned())
}

#[cfg(target_os = "linux")]
fn filesystem_type(path: &Path) -> Result<i64, TrialError> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| TrialError::Usage(format!("path contains NUL: {}", path.display())))?;
    let mut buf = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the path is a NUL-terminated C string and buf is writable.
    if unsafe { libc::statfs(c_path.as_ptr(), buf.as_mut_ptr()) } != 0 {
        return Err(TrialError::Refused(format!(
            "statfs {} failed: {}",
            path.display(),
            io::Error::last_os_error()
        )));
    }
    // SAFETY: statfs succeeded and initialized buf.
    let buf = unsafe { buf.assume_init() };
    Ok(buf.f_type as i64)
}

struct WorktreeHead {
    common_dir: PathBuf,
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
    let git_dir = if metadata.is_dir() {
        dot_git
    } else if metadata.is_file() {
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
    Ok(WorktreeHead { common_dir, head })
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

    #[test]
    fn trial_root_refuses_filesystem_root() {
        let error = open_trial_root(Path::new("/")).unwrap_err();
        assert!(error.to_string().contains("system volume"), "{error}");
    }

    #[test]
    fn audit_parent_must_be_inside_trial_root_and_same_device() {
        let dir = TempDir::new().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let metadata = fs::metadata(&root).unwrap();
        let trial = TrialRoot {
            path: root.clone(),
            device: metadata.dev(),
        };

        ensure_audit_parent_in_trial(&trial, &root.join("audit.jsonl")).unwrap();
        let logs = root.join("logs");
        fs::create_dir(&logs).unwrap();
        ensure_audit_parent_in_trial(&trial, &logs.join("audit.jsonl")).unwrap();

        let outside_dir = TempDir::new().unwrap();
        let outside = fs::canonicalize(outside_dir.path()).unwrap();
        let error = ensure_audit_parent_in_trial(&trial, &outside.join("audit.jsonl")).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("outside the verified trial root"),
            "{error}"
        );

        let missing = root.join("missing/audit.jsonl");
        let error = ensure_audit_parent_in_trial(&trial, &missing).unwrap_err();
        assert!(
            error.to_string().contains("cannot resolve audit parent"),
            "{error}"
        );

        let wrong_device = TrialRoot {
            path: root.clone(),
            device: metadata.dev() ^ 1,
        };
        let error =
            ensure_audit_parent_in_trial(&wrong_device, &root.join("audit.jsonl")).unwrap_err();
        assert!(
            error.to_string().contains("not the trial volume"),
            "{error}"
        );
        assert!(!root.join("audit.jsonl").exists());
        assert!(!outside.join("audit.jsonl").exists());
    }

    #[test]
    fn rustc_info_cache_must_be_disabled_in_the_observed_environment() {
        use crate::cargo_scope::EnvironmentSnapshot;

        let disabled =
            EnvironmentSnapshot::from_pairs([(CARGO_CACHE_RUSTC_INFO_ENV, "0")]).unwrap();
        require_rustc_info_cache_disabled(&disabled).unwrap();

        let missing = EnvironmentSnapshot::from_pairs(Vec::<(&str, &str)>::new()).unwrap();
        let error = require_rustc_info_cache_disabled(&missing).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("CARGO_CACHE_RUSTC_INFO=0 is required"),
            "{error}"
        );

        let wrong = EnvironmentSnapshot::from_pairs([(CARGO_CACHE_RUSTC_INFO_ENV, "1")]).unwrap();
        let error = require_rustc_info_cache_disabled(&wrong).unwrap_err();
        assert!(error.to_string().contains("must be exactly 0"), "{error}");
    }

    #[test]
    fn zero_admitted_member_plan_emits_structured_refusal_without_publication() {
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
        let report = member_seed_refusal(&donor, &destination, &donor_target, &member_plan)
            .expect("an inventory with zero admitted locals must be refused");

        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["schema"], SEED_REPORT_SCHEMA);
        assert_eq!(json["complete"], false);
        assert_eq!(json["status"], "refused");
        assert_eq!(json["reason"], "no-admitted-members");
        assert_eq!(json["admitted"], 0);
        assert_eq!(json["excluded"], 1);
        assert_eq!(json["reasons"], serde_json::json!({"unverified": 1}));
        assert!(json.get("published_target").is_none());
        assert!(json.get("member").is_none());
        assert_eq!(json["freshness_transferred"], false);
        assert_eq!(json["fingerprint_transferred"], false);
        assert_eq!(json["incremental_transferred"], false);
        assert_eq!(json["loadable_artifact_transferred"], false);
        assert_eq!(json["whole_target_clone"], false);
        assert!(json.get("preserved_cachedir_tag").is_none());

        let basic = whole_target::plan_basic(&donor, &destination, &metadata).unwrap();
        assert_eq!(basic.admitted, 0);
        assert_eq!(basic.plan.prune().len(), 1);
        assert_eq!(
            basic.plan.prune()[0].relative(),
            Path::new("debug/build/local/0123456789abcdef")
        );
        assert!(!destination.join("target").exists());
    }
}
