//! Bounded reuse of existing Cargo 1.100.1 *modern whole units*.
//!
//! This module is the member-worker half of the explicit hosted seed trial. It
//! plans which already-built units from one donor `target` may be copied into a
//! sibling recipient whose `target` is still absent, then hands the resulting
//! [`SeedPlan`] and one uniform timestamp offset to the reviewed
//! [`super::staging::stage_seed`] transaction. It never runs a production seed,
//! never edits the donor, and never writes the recipient directly.
//!
//! # What is reused
//!
//! Only Cargo 1.100.1's co-located modern layout is accepted:
//!
//! ```text
//! <target>/<profile>/build/<package>/<16-hex>/{fingerprint,out,run,...}
//! ```
//!
//! A unit is the complete `build/<package>/<hash>` directory plus the uplifted
//! rlib or binary that Cargo checked and that is not itself a unit directory.
//! The plan includes every regular file of an admitted **local path** unit,
//! including `fingerprint/invoked.timestamp`, `fingerprint/dep-*`,
//! `fingerprint/output-*`, object files, rmeta/rlib and the uplifted output.
//! Registry and git units are opaque terminal dependency endpoints: their
//! files, build scripts, proc-macros, native inputs and symlinks are not
//! filtered or inventoried as local work, and their freshness is deferred to
//! the recipient Cargo invocation. They are preserved verbatim by the
//! whole-target clone.
//!
//! The per-file plan deliberately does not copy `target` locks, `CACHEDIR.TAG`,
//! incremental sessions, legacy `deps/` or `.fingerprint/` trees, symlinks,
//! aliases, or Ferun dedupe/quarantine state.
//!
//! # Why an existing target is enough here, and what it does not prove
//!
//! The normal proof contract in the standalone `super::proof` slice requires build-time
//! provenance. This bounded trial intentionally relaxes that one requirement:
//! the caller is inside a trusted, isolated, same-commit sibling-worktree
//! trial, and the only question is whether Cargo will consider the donor's
//! already-produced unit fresh in the recipient. The evidence used is therefore
//! current filesystem evidence:
//!
//! * the raw rustc `.d` records under the unit's `out/` directory;
//! * Cargo's internal `fingerprint/dep-*` encoded dep-info marker;
//! * `fingerprint/invoked.timestamp` and the fingerprint JSON dependency edges;
//! * the donor and recipient source bytes.
//!
//! This is **not** a claim that mtimes authenticate an arbitrary donor. A
//! backdated source or a fabricated target can satisfy an mtime ordering. The
//! module is only safe because the caller (the hosted trial wrapper) has already
//! proved that donor and recipient are sibling worktrees of the same Git
//! repository at the same commit and that the trial is isolated. That same-commit
//! fact is what makes byte comparison of donor and recipient sources meaningful.
//! Do not lift this planner into a general-purpose cache without adding the
//! full build-time provenance contract.
//!
//! # Path-locality rules
//!
//! Raw rustc `.d` paths and Cargo's internal dep-info paths are different
//! coordinate spaces and are never treated as interchangeable:
//!
//! * relative paths in a raw `.d` file are workspace-root relative (Cargo runs
//!   rustc from the workspace root);
//! * type 0 paths in `fingerprint/dep-*` are package-root relative;
//! * type 1 paths there are target/build-root relative (an absolute path is
//!   already absolute);
//! * type 2 paths there are workspace-root relative.
//!
//! The resolved raw source set must exactly equal the resolved internal
//! dep-info source set. A mismatch is `unverified`, not a best-effort guess.
//! Every source must stay inside a package root named by `cargo metadata` or the
//! workspace; generated build-script/native inputs are rejected.
//!
//! # Environment inputs
//!
//! Every `# env-dep:` entry found in the raw `.d` records of a candidate unit is
//! inspected. The four Cargo-synthesized path names
//! (`OUT_DIR`, `CARGO_MANIFEST_DIR`, `CARGO_MANIFEST_PATH`, `CARGO`) and the
//! `CARGO_BIN_EXE_*` prefix are rejected, as are values containing the donor
//! worktree or donor target. Unknown names are rejected instead of assumed
//! invariant. Package build scripts, proc-macro packages, packages with native
//! `links`, `RerunIfChanged`/`RerunIfEnvChanged` fingerprints and generated
//! source inputs are likewise rejected, and every transitive consumer of a
//! rejected unit is rejected with `unresolved-dependency`.
//!
//! # Dependency closure
//!
//! Edges come from the `deps` array in the unit's fingerprint JSON, matched to
//! the exact 16-hex fingerprint hashes of donor units. Filenames, directory
//! names, crate names and metadata package names never create an edge. Missing
//! hashes, duplicate hashes and cycles fail closed. Excluding a unit excludes
//! its complete reverse dependency closure before the plan is formed.
//!
//! # Timestamp seam
//!
//! One common offset is applied to every file of every admitted unit and its
//! uplifted output. The offset is the smallest non-negative value that makes
//! the earliest admitted file strictly later than the newest recipient source
//! referenced by an admitted unit. Because every admitted file receives the same
//! offset, the donor's internal mtime order (dependencies before consumers,
//! sources before dep markers and outputs) is preserved. The resulting maximum
//! mtime must be strictly earlier than the planning clock; the seam refuses to
//! publish a future mtime. Cargo's own staging gate then refuses to publish
//! unless the real clock has advanced past the returned tick.
//!
//! A distinct trap is not solved by this module: if the *recipient* source
//! content changed but its mtime stayed older than the donor output, mtime alone
//! would call it fresh. That is why every donor source is byte-compared with the
//! corresponding recipient source and a mismatch is `changed-source`.
//!
//! # API contract with the hosted trial
//!
//! The integrator is expected to:
//!
//! 1. prove the donor and recipient are same-repository, same-commit, same-volume
//!    sibling worktrees under a trusted trial root;
//! 2. obtain `cargo metadata --offline --locked --format-version 1` in the donor
//!    workspace (not `--no-deps`, so non-workspace path packages are present);
//! 3. call [`plan_existing_cache`];
//! 4. call [`stage_member_seed`] (or pass `plan.timestamps` to `stage_seed`).
//!
//! The report fields are stable: [`MemberPlan::admitted`],
//! [`MemberPlan::excluded`] and [`MemberPlan::reasons`], with reason labels
//! `env-path`, `build-script`, `stale-source`, `changed-source`,
//! `unresolved-dependency`, plus the narrower `env-unknown`, `proc-macro`,
//! `native-input`, `unsupported-target` and `unverified`.
//!
//! # Current scope
//!
//! macOS/Linux only, matching the compilation gate on the parent `seed` module.
//! The end-to-end tests exercise real Cargo 1.100.1 fixtures on APFS; the pure
//! parser/classifier tests run on every platform where this module compiles.

use super::native_unix::NativeUnixBackend;
use super::staging::{
    ApprovedArtifact, IdentityError, SeedPlan, StageError, StagedArtifact, Tick, TimestampSeam,
    identity_of, stage_seed,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, FileTimes, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Cargo version whose modern whole-unit layout this module was written for.
pub const MODERN_CARGO_VERSION: &str = "1.100.1";

/// Stable reason labels used by the report.
pub const REASON_ENV_PATH: &str = "env-path";
/// An environment input that is not in the small Cargo-synthesized allowlist.
pub const REASON_ENV_UNKNOWN: &str = "env-unknown";
/// A build-script unit, or a unit whose package has a build script.
pub const REASON_BUILD_SCRIPT: &str = "build-script";
/// A proc-macro unit, or any of its consumers.
pub const REASON_PROC_MACRO: &str = "proc-macro";
/// A native/linker/static-archive input the proof model cannot enumerate.
pub const REASON_NATIVE_INPUT: &str = "native-input";
/// Donor source is newer than the unit's output/dep-info anchor.
pub const REASON_STALE_SOURCE: &str = "stale-source";
/// Donor and recipient source bytes differ, or the recipient source is missing.
pub const REASON_CHANGED_SOURCE: &str = "changed-source";
/// A dependency edge could not be observed, mapped, or its unit was rejected.
pub const REASON_UNRESOLVED_DEPENDENCY: &str = "unresolved-dependency";
/// A target class this bounded trial does not plan (test/bench/example/check).
pub const REASON_UNSUPPORTED_TARGET: &str = "unsupported-target";
/// Parsing, path, identity or inventory evidence was incomplete.
pub const REASON_UNVERIFIED: &str = "unverified";

/// Cargo-synthesized path-valued env names rejected outright. These values are
/// absolute paths tied to the package or build directory and cannot be carried
/// across worktrees.
const PATH_ENV_NAMES: [&str; 4] = [
    "OUT_DIR",
    "CARGO_MANIFEST_DIR",
    "CARGO_MANIFEST_PATH",
    "CARGO",
];

/// Cargo-synthesized path-valued prefix rejected outright.
const PATH_ENV_PREFIXES: [&str; 1] = ["CARGO_BIN_EXE_"];

/// Non-path Cargo metadata env names. Values are still checked for absolute
/// paths and for the donor worktree string before being accepted.
const SAFE_METADATA_ENV_PREFIX: &str = "CARGO_PKG_";
const SAFE_METADATA_ENV_NAMES: [&str; 2] = ["CARGO_CRATE_NAME", "CARGO_BIN_NAME"];

/// Maximum raw `.d` size a single unit may contribute to evidence.
const MAX_RAW_DEP_INFO_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum encoded dep-info size accepted from one fingerprint directory.
const MAX_ENCODED_DEP_INFO_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum fingerprint JSON size accepted from one unit.
const MAX_FINGERPRINT_JSON_BYTES: u64 = 1024 * 1024;

// ---------------------------------------------------------------------------
// Public report and plan types
// ---------------------------------------------------------------------------

/// Minimal `cargo metadata --format-version 1` document.
///
/// Only the fields needed to identify package roots, local path packages,
/// build scripts and proc-macro targets are decoded. Unknown fields are
/// ignored by serde so the same parser works across compatible Cargo versions.
#[derive(Clone, Debug, Deserialize)]
pub struct CargoMetadata {
    pub workspace_root: PathBuf,
    pub target_directory: PathBuf,
    #[serde(default)]
    pub workspace_members: Vec<String>,
    #[serde(default)]
    pub packages: Vec<MetadataPackage>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct MetadataPackage {
    #[serde(default)]
    pub id: String,
    pub name: String,
    pub manifest_path: PathBuf,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub targets: Vec<MetadataTarget>,
    #[serde(default)]
    pub links: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct MetadataTarget {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub kind: Vec<String>,
}

/// Parse a `cargo metadata` JSON document.
pub fn parse_cargo_metadata(bytes: &[u8]) -> Result<CargoMetadata, PlanError> {
    serde_json::from_slice(bytes).map_err(|error| {
        PlanError::new(
            "metadata",
            format!("cargo metadata JSON is not usable: {error}"),
        )
    })
}

/// How the package that owns a unit is obtained.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PackageOrigin {
    /// A registry package (`source` names a registry).
    Registry,
    /// A Git package.
    Git,
    /// A local path package, including a path package outside the workspace.
    LocalPath,
    /// A source spelling this bounded trial does not classify.
    Other,
}

impl PackageOrigin {
    pub(crate) fn from_source(source: Option<&str>) -> Self {
        match source {
            None => Self::LocalPath,
            Some(value) if value.starts_with("registry+") => Self::Registry,
            Some(value) if value.starts_with("git+") => Self::Git,
            Some(_) => Self::Other,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Registry => "registry",
            Self::Git => "git",
            Self::LocalPath => "local-path",
            Self::Other => "other",
        }
    }
}

/// One admitted modern whole unit.
#[derive(Clone, Debug, Serialize)]
pub struct AdmittedMember {
    pub package: String,
    pub unit_hash: String,
    pub origin: &'static str,
    /// Number of regular files copied for this unit, including the uplift.
    pub files: usize,
    /// Sum of donor file sizes (logical bytes; CoW clones may share extents).
    pub bytes: u64,
}

/// Provenance of one modern unit, used by the whole-target clone arm.
///
/// Paths are relative to the donor target root. The whole-target planner needs
/// the owning package, its origin, its unit directory, any uplifted aliases and
/// the Cargo target name so it can prune only proven local outputs. It never
/// applies the member admission filters to registry or git units.
#[derive(Clone, Debug)]
pub(crate) struct UnitFacts {
    pub package: String,
    pub hash: String,
    pub origin: PackageOrigin,
    pub directory: PathBuf,
    pub uplift: Vec<PathBuf>,
}

/// One rejected unit. Consumers rejected because of it are `unresolved-dependency`.
#[derive(Clone, Debug, Serialize)]
pub struct ExcludedMember {
    pub package: String,
    pub unit_hash: String,
    pub reason: &'static str,
    pub detail: String,
}

/// A fixed timestamp offset applied to every staged file.
///
/// This is the `TimestampSeam` handed to `stage_seed`. It is intentionally
/// independent of `SystemTime::now()` at assignment time: the offset and its
/// maximum were planned against donor/recipient evidence and the planning clock.
#[derive(Clone, Copy, Debug)]
pub struct UniformOffset {
    offset_ns: i128,
    planned_max_mtime_ns: i128,
}

impl UniformOffset {
    #[must_use]
    pub fn offset_ns(self) -> i128 {
        self.offset_ns
    }

    #[must_use]
    pub fn planned_max_mtime_ns(self) -> i128 {
        self.planned_max_mtime_ns
    }
}

/// The complete member planning result.
///
/// `plan` is `None` when every candidate was rejected. In that case the caller
/// reports `admitted_count == 0` and must not claim a fresh member seed.
#[derive(Debug)]
pub struct MemberPlan {
    pub plan: Option<SeedPlan>,
    pub timestamps: UniformOffset,
    pub admitted: Vec<AdmittedMember>,
    pub excluded: Vec<ExcludedMember>,
    pub reasons: Vec<String>,
    pub offset_ns: i128,
    /// Number of files in `plan`, or zero.
    pub artifact_count: usize,
    /// Logical bytes in `plan`, or zero.
    pub bytes: u64,
    /// Provenance of every modern unit observed in the donor, including units
    /// the member rules rejected. The whole-target arm uses this to prune only
    /// proven local units and preserve every registry/git unit verbatim.
    pub(crate) units: Vec<UnitFacts>,
}

/// A stable, serializable view of the member plan counts for the hosted report.
#[derive(Debug, Serialize)]
pub struct MemberReport {
    pub admitted: Vec<AdmittedMember>,
    pub admitted_count: usize,
    pub excluded: Vec<ExcludedMember>,
    pub excluded_count: usize,
    /// Stable exclusion labels and counts. `sum == excluded_count`.
    pub reason_counts: BTreeMap<&'static str, usize>,
    pub reasons: Vec<String>,
    pub offset_ns: i128,
    pub artifact_count: usize,
    pub bytes: u64,
}

impl MemberPlan {
    #[must_use]
    pub fn admitted_count(&self) -> usize {
        self.admitted.len()
    }

    #[must_use]
    pub fn excluded_count(&self) -> usize {
        self.excluded.len()
    }

    /// Exclusion reason counts, stable across runs. `sum(values) == excluded`.
    #[must_use]
    pub fn reason_counts(&self) -> BTreeMap<&'static str, usize> {
        let mut counts = BTreeMap::new();
        for member in &self.excluded {
            *counts.entry(member.reason).or_insert(0) += 1;
        }
        counts
    }

    /// Exclusion reason counts as owned strings for the hosted JSON report.
    #[must_use]
    pub fn reason_map(&self) -> BTreeMap<String, usize> {
        self.reason_counts()
            .into_iter()
            .map(|(reason, count)| (reason.to_owned(), count))
            .collect()
    }

    /// Clone the report fields for `serde` serialization by the hosted adapter.
    #[must_use]
    pub fn report(&self) -> MemberReport {
        let mut reason_counts = BTreeMap::new();
        for member in &self.excluded {
            *reason_counts.entry(member.reason).or_insert(0) += 1;
        }
        MemberReport {
            admitted: self.admitted.clone(),
            admitted_count: self.admitted.len(),
            excluded: self.excluded.clone(),
            excluded_count: self.excluded.len(),
            reason_counts,
            reasons: self.reasons.clone(),
            offset_ns: self.offset_ns,
            artifact_count: self.artifact_count,
            bytes: self.bytes,
        }
    }
}

/// A fail-closed planning error. None of these may be converted into a seeded
/// plan; the caller reports the error and performs no seed.
#[derive(Debug)]
pub struct PlanError {
    kind: &'static str,
    detail: String,
}

impl PlanError {
    pub(crate) fn new(kind: &'static str, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }

    #[must_use]
    pub fn kind(&self) -> &'static str {
        self.kind
    }
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "member seed plan refused ({}): {}",
            self.kind, self.detail
        )
    }
}

impl std::error::Error for PlanError {}

impl From<io::Error> for PlanError {
    fn from(error: io::Error) -> Self {
        Self::new("io", error.to_string())
    }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/// Plan reuse from the donor's existing `target` into the recipient's absent
/// `target`.
///
/// `donor_worktree` and `recipient_worktree` must be the canonical sibling
/// worktree roots already proved by the hosted trial to be the same repository
/// at the same commit. This function re-checks the filesystem shape it can see
/// (distinct roots, donor target present, recipient target absent, metadata
/// matching the donor) but deliberately does not repeat the Git proof.
///
/// `profile` is the Cargo profile directory name, normally `debug`.
///
/// The caller must supply `cargo_metadata` from the donor workspace. Running
/// metadata is outside this module so the hosted adapter keeps control of the
/// exact Cargo invocation and its environment.
pub fn plan_existing_cache(
    donor_worktree: &Path,
    recipient_worktree: &Path,
    profile: &str,
    cargo_metadata: &CargoMetadata,
) -> Result<MemberPlan, PlanError> {
    validate_profile(profile)?;
    let donor_worktree = canonical_real_dir("donor worktree", donor_worktree)?;
    let recipient_worktree = canonical_real_dir("recipient worktree", recipient_worktree)?;
    if donor_worktree == recipient_worktree {
        return Err(PlanError::new(
            "usage",
            "donor and recipient worktrees must be distinct",
        ));
    }
    if donor_worktree.starts_with(&recipient_worktree)
        || recipient_worktree.starts_with(&donor_worktree)
    {
        return Err(PlanError::new(
            "usage",
            "donor and recipient worktrees must not contain one another",
        ));
    }

    let donor_target = donor_worktree.join("target");
    let donor_target = canonical_real_dir("donor target", &donor_target)?;
    let recipient_target = recipient_worktree.join("target");
    require_absent(&recipient_target, "recipient target")?;

    let workspace_root =
        canonical_real_dir("metadata workspace root", &cargo_metadata.workspace_root)?;
    if workspace_root != donor_worktree {
        return Err(PlanError::new(
            "metadata",
            format!(
                "cargo metadata workspace root {} is not the donor worktree",
                workspace_root.display()
            ),
        ));
    }
    let metadata_target = canonical_real_dir(
        "metadata target directory",
        &cargo_metadata.target_directory,
    )?;
    if metadata_target != donor_target {
        return Err(PlanError::new(
            "metadata",
            format!(
                "cargo metadata target directory {} is not the donor target",
                metadata_target.display()
            ),
        ));
    }

    let profile_root = donor_target.join(profile);
    let profile_root = canonical_real_dir("donor profile", &profile_root)?;
    reject_legacy_layout(&profile_root)?;

    let package_table = package_table(cargo_metadata)?;
    let origins = package_origins(cargo_metadata);
    let context = ScanContext {
        profile_root: &profile_root,
        donor_target: &donor_target,
        workspace_root: &workspace_root,
        donor_worktree: &donor_worktree,
        recipient_worktree: &recipient_worktree,
        packages: &package_table,
        origins: &origins,
    };
    let mut units = scan_units(&context)?;
    for unit in &mut units {
        if let Some(Some(origin)) = origins.get(&unit.package) {
            unit.origin = *origin;
            if *origin != PackageOrigin::LocalPath {
                unit.failure = None;
            }
        }
    }
    let unit_facts = units
        .iter()
        .map(|unit| {
            let uplift = unit
                .uplift
                .iter()
                .map(|path| {
                    path.strip_prefix(&donor_target)
                        .map(Path::to_path_buf)
                        .map_err(|_| {
                            PlanError::new(
                                "path",
                                format!(
                                    "uplift {} escapes the donor target {}",
                                    path.display(),
                                    donor_target.display()
                                ),
                            )
                        })
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(UnitFacts {
                package: unit.package.clone(),
                hash: unit.hash.clone(),
                origin: unit.origin,
                directory: PathBuf::from(profile)
                    .join("build")
                    .join(&unit.package)
                    .join(&unit.hash),
                uplift,
            })
        })
        .collect::<Result<Vec<_>, PlanError>>()?;

    // Establish the observed edge set before classification. A unit whose own
    // fingerprint hash is unreadable cannot be a dependency target; a unit whose
    // dependency hash is missing cannot prove its closure.
    let mut by_own_hash: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (index, unit) in units.iter().enumerate() {
        if let Some(hash) = unit.own_hash {
            by_own_hash.entry(hash).or_default().push(index);
        }
    }
    let mut edges: Vec<Vec<usize>> = vec![Vec::new(); units.len()];
    let mut edge_error: Vec<Option<String>> = vec![None; units.len()];
    for (hash, indices) in &by_own_hash {
        if indices.len() > 1 {
            for index in indices {
                edge_error[*index] = Some(format!(
                    "fingerprint hash {hash:016x} is shared by several donor units"
                ));
            }
        }
    }
    for (index, unit) in units.iter().enumerate() {
        for dependency_hash in &unit.dep_hashes {
            match by_own_hash.get(dependency_hash).map(Vec::as_slice) {
                Some([dependency]) => {
                    if *dependency == index {
                        edge_error[index] = Some("unit lists itself as a dependency".to_owned());
                    } else {
                        edges[index].push(*dependency);
                    }
                }
                Some(_) => {
                    edge_error[index] = Some(format!(
                        "fingerprint hash {dependency_hash:016x} is shared by several units"
                    ));
                }
                None => {
                    edge_error[index] = Some(format!(
                        "fingerprint hash {dependency_hash:016x} has no donor unit"
                    ));
                }
            }
            if edge_error[index].is_some() {
                break;
            }
        }
    }
    for cycle in dependency_cycles(&edges) {
        for index in cycle {
            edge_error[index] =
                Some("dependency cycle in the observed fingerprint graph".to_owned());
        }
    }

    let mut excluded: BTreeMap<usize, ExcludedMember> = BTreeMap::new();
    for (index, unit) in units.iter().enumerate() {
        if unit.origin != PackageOrigin::LocalPath {
            continue;
        }
        if let Some(detail) = &edge_error[index] {
            excluded.insert(
                index,
                ExcludedMember {
                    package: unit.package.clone(),
                    unit_hash: unit.hash.clone(),
                    reason: REASON_UNRESOLVED_DEPENDENCY,
                    detail: detail.clone(),
                },
            );
        } else if let Some((reason, detail)) = unit.classification_failure(&package_table) {
            excluded.insert(
                index,
                ExcludedMember {
                    package: unit.package.clone(),
                    unit_hash: unit.hash.clone(),
                    reason,
                    detail,
                },
            );
        }
    }

    // Propagate every exclusion along the reverse observed edges to a fixpoint.
    // The detail names the first rejected dependency by a deterministic order so
    // the report is stable across runs.
    propagate_rejections(&units, &edges, &mut excluded);

    // A donor target may contain several hashes of the same package. A stale
    // unit can still claim the one uplifted output path, so associate each
    // uplift with the unit whose internal output it actually matches; reject
    // every ambiguous loser instead of publishing a duplicate path.
    resolve_uplift_conflicts(&units, &mut excluded);
    propagate_rejections(&units, &edges, &mut excluded);

    // Dependency ordering is part of Cargo's freshness check: a dependency's
    // invocation anchor must not be later than its consumer's. A violation means
    // the donor target would already rebuild the consumer, so those consumers
    // are not admissible even though all source mtimes look ordered.
    loop {
        let mut changed = false;
        for (index, unit) in units.iter().enumerate() {
            if excluded.contains_key(&index) || unit.origin != PackageOrigin::LocalPath {
                continue;
            }
            for dependency in &edges[index] {
                if excluded.contains_key(dependency)
                    || units[*dependency].origin != PackageOrigin::LocalPath
                {
                    continue;
                }
                if let (Some(unit_anchor), Some(dependency_anchor)) =
                    (unit.invoked_mtime, units[*dependency].invoked_mtime)
                    && dependency_anchor > unit_anchor
                {
                    excluded.insert(
                        index,
                        ExcludedMember {
                            package: unit.package.clone(),
                            unit_hash: unit.hash.clone(),
                            reason: REASON_STALE_SOURCE,
                            detail: format!(
                                "dependency {}/{} invocation anchor is newer than this unit",
                                units[*dependency].package, units[*dependency].hash
                            ),
                        },
                    );
                    changed = true;
                    break;
                }
            }
        }
        if !changed {
            break;
        }
        propagate_rejections(&units, &edges, &mut excluded);
    }

    // Collect the exact artifact set. Every path is relative to the donor target
    // because the reviewed source scope is the target root.
    let mut artifact_paths: BTreeSet<PathBuf> = BTreeSet::new();
    let mut admitted = Vec::new();
    for (index, unit) in units.iter().enumerate() {
        if excluded.contains_key(&index) || unit.origin != PackageOrigin::LocalPath {
            continue;
        }
        let mut files = unit.files.clone();
        files.extend(unit.uplift.iter().cloned());
        let mut files = files
            .into_iter()
            .map(|path| {
                path.strip_prefix(&donor_target)
                    .map(Path::to_path_buf)
                    .map_err(|_| {
                        PlanError::new(
                            "path",
                            format!("unit file {} escapes the donor target", path.display()),
                        )
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        files.sort();
        files.dedup();
        let mut bytes = 0_u64;
        for relative in &files {
            if !artifact_paths.insert(relative.clone()) {
                return Err(PlanError::new(
                    "path",
                    format!("two admitted roles claim the same artifact {relative:?}"),
                ));
            }
            let metadata = fs::symlink_metadata(donor_target.join(relative)).map_err(|error| {
                PlanError::new(
                    "io",
                    format!("cannot stat admitted file {}: {error}", relative.display()),
                )
            })?;
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(PlanError::new(
                    "path",
                    format!("admitted file {} is not a regular file", relative.display()),
                ));
            }
            bytes = bytes.saturating_add(metadata.len());
        }
        admitted.push(AdmittedMember {
            package: unit.package.clone(),
            unit_hash: unit.hash.clone(),
            origin: unit.origin.as_str(),
            files: files.len(),
            bytes,
        });
    }
    admitted.sort_by(|left, right| {
        left.package
            .cmp(&right.package)
            .then_with(|| left.unit_hash.cmp(&right.unit_hash))
    });
    let excluded_report: Vec<ExcludedMember> = {
        let mut excluded_report: Vec<ExcludedMember> = excluded.values().cloned().collect();
        excluded_report.sort_by(|left, right| {
            left.package
                .cmp(&right.package)
                .then_with(|| left.unit_hash.cmp(&right.unit_hash))
                .then_with(|| left.reason.cmp(right.reason))
        });
        excluded_report
    };

    if artifact_paths.is_empty() {
        let excluded_total = excluded_report.len();
        return Ok(MemberPlan {
            plan: None,
            timestamps: UniformOffset {
                offset_ns: 0,
                planned_max_mtime_ns: 0,
            },
            admitted,
            reasons: summary_reasons(0, excluded_total, 0, 0, &excluded_report),
            excluded: excluded_report,
            offset_ns: 0,
            artifact_count: 0,
            bytes: 0,
            units: unit_facts.clone(),
        });
    }

    // Offset planning. Sources are mapped to the recipient before their mtimes
    // participate: registry/git sources and shared path sources have the same
    // absolute path; sources under the donor worktree map to the sibling path.
    let mut source_max: Option<i128> = None;
    let mut file_min: Option<i128> = None;
    let mut file_max: Option<i128> = None;
    for (index, unit) in units.iter().enumerate() {
        if excluded.contains_key(&index) || unit.origin != PackageOrigin::LocalPath {
            continue;
        }
        for source in &unit.sources {
            let recipient_source =
                recipient_source_path(&donor_worktree, &recipient_worktree, &donor_target, source)?;
            let metadata = fs::symlink_metadata(&recipient_source).map_err(|error| {
                PlanError::new(
                    "changed-source",
                    format!(
                        "recipient source {} is unavailable: {error}",
                        recipient_source.display()
                    ),
                )
            })?;
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(PlanError::new(
                    "changed-source",
                    format!(
                        "recipient source {} is not a regular file",
                        recipient_source.display()
                    ),
                ));
            }
            let mtime = mtime_ns(&metadata)?;
            source_max = Some(source_max.map_or(mtime, |value| value.max(mtime)));
        }
        for path in unit.files.iter().chain(unit.uplift.iter()) {
            let metadata = fs::symlink_metadata(path).map_err(|error| {
                PlanError::new(
                    "io",
                    format!("cannot stat admitted file {}: {error}", path.display()),
                )
            })?;
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(PlanError::new(
                    "path",
                    format!("admitted file {} is not a regular file", path.display()),
                ));
            }
            let mtime = mtime_ns(&metadata)?;
            file_min = Some(file_min.map_or(mtime, |value| value.min(mtime)));
            file_max = Some(file_max.map_or(mtime, |value| value.max(mtime)));
        }
    }
    let source_max = source_max.ok_or_else(|| {
        PlanError::new(
            "stale-source",
            "admitted units have no observed source files",
        )
    })?;
    let file_min =
        file_min.ok_or_else(|| PlanError::new("unverified", "admitted units have no files"))?;
    let file_max = file_max.expect("file_min implies file_max");
    let (offset, planned_max) = plan_offset(source_max, file_min, file_max, now_ns())?;

    let source_scope =
        super::staging::SourceScope::attest(donor_target.clone()).map_err(|error| {
            PlanError::new("path", format!("donor target cannot be attested: {error}"))
        })?;
    let artifacts = artifact_paths
        .iter()
        .map(|relative| {
            let absolute = donor_target.join(relative);
            let identity = identity_of(&absolute).map_err(|error| {
                PlanError::new(
                    "identity",
                    format!("cannot identify {}: {error}", relative.display()),
                )
            })?;
            Ok(ApprovedArtifact::new(relative.clone(), identity))
        })
        .collect::<Result<Vec<_>, PlanError>>()?;
    let plan = SeedPlan::new(source_scope, recipient_target.clone(), artifacts)
        .map_err(|error| PlanError::new("plan", format!("staging plan refused: {error}")))?;

    let admitted_count = admitted.len();
    let excluded_total = excluded_report.len();
    let admitted_files = plan.artifacts().len();
    let bytes = admitted.iter().map(|member| member.bytes).sum::<u64>();
    let reasons = summary_reasons(
        admitted_count,
        excluded_total,
        offset,
        admitted_files,
        &excluded_report,
    );
    Ok(MemberPlan {
        plan: Some(plan),
        timestamps: UniformOffset {
            offset_ns: offset,
            planned_max_mtime_ns: planned_max,
        },
        admitted,
        excluded: excluded_report,
        reasons,
        offset_ns: offset,
        artifact_count: admitted_files,
        bytes,
        units: unit_facts,
    })
}

/// Stage the planned member tree through the reviewed staging transaction.
///
/// The destination is the recipient target carried by the plan. A plan with no
/// admitted members is refused rather than silently publishing an empty target.
pub fn stage_member_seed(plan: &MemberPlan) -> Result<super::staging::Published, StageError> {
    let Some(seed_plan) = &plan.plan else {
        return Err(StageError::Io {
            operation: "stage member seed",
            path: PathBuf::new(),
            source: io::Error::new(
                io::ErrorKind::InvalidInput,
                "no admitted modern whole units: refusing an empty member seed",
            ),
        });
    };
    stage_seed(seed_plan, &NativeUnixBackend::new(), &plan.timestamps)
}

/// Inventory every modern unit's package provenance without applying the
/// member admission rules.
///
/// This is the basic whole-target arm's scanner: it still uses locked Cargo
/// metadata and the same modern-layout parser, but it refuses an absent,
/// ambiguous or unknown package origin instead of guessing whether a unit is
/// local or external. Registry and git units are returned with their origin so
/// the caller preserves them verbatim.
pub(crate) fn scan_unit_facts(
    donor_worktree: &Path,
    recipient_worktree: &Path,
    profile: &str,
    cargo_metadata: &CargoMetadata,
) -> Result<Vec<UnitFacts>, PlanError> {
    validate_profile(profile)?;
    let donor_worktree = canonical_real_dir("donor worktree", donor_worktree)?;
    let recipient_worktree = canonical_real_dir("recipient worktree", recipient_worktree)?;
    if donor_worktree == recipient_worktree {
        return Err(PlanError::new(
            "usage",
            "donor and recipient worktrees must be distinct",
        ));
    }
    if donor_worktree.starts_with(&recipient_worktree)
        || recipient_worktree.starts_with(&donor_worktree)
    {
        return Err(PlanError::new(
            "usage",
            "donor and recipient worktrees must not contain one another",
        ));
    }
    let donor_target = canonical_real_dir("donor target", &donor_worktree.join("target"))?;
    let workspace_root =
        canonical_real_dir("metadata workspace root", &cargo_metadata.workspace_root)?;
    if workspace_root != donor_worktree {
        return Err(PlanError::new(
            "metadata",
            format!(
                "cargo metadata workspace root {} is not the donor worktree",
                workspace_root.display()
            ),
        ));
    }
    let metadata_target = canonical_real_dir(
        "metadata target directory",
        &cargo_metadata.target_directory,
    )?;
    if metadata_target != donor_target {
        return Err(PlanError::new(
            "metadata",
            format!(
                "cargo metadata target directory {} is not the donor target",
                metadata_target.display()
            ),
        ));
    }
    let profile_root = canonical_real_dir("donor profile", &donor_target.join(profile))?;
    reject_legacy_layout(&profile_root)?;

    let packages = package_table(cargo_metadata)?;
    let origins = package_origins(cargo_metadata);
    let context = ScanContext {
        profile_root: &profile_root,
        donor_target: &donor_target,
        workspace_root: &workspace_root,
        donor_worktree: &donor_worktree,
        recipient_worktree: &recipient_worktree,
        packages: &packages,
        origins: &origins,
    };
    let units = scan_units(&context)?;
    let mut facts = Vec::with_capacity(units.len());
    for unit in units {
        let Some(Some(origin)) = origins.get(&unit.package) else {
            return Err(PlanError::new(
                "metadata",
                format!(
                    "modern unit package {:?} is absent or has ambiguous local/external ownership; \
                     refusing to guess",
                    unit.package
                ),
            ));
        };
        let uplift = unit
            .uplift
            .iter()
            .map(|path| {
                path.strip_prefix(&donor_target)
                    .map(Path::to_path_buf)
                    .map_err(|_| {
                        PlanError::new(
                            "path",
                            format!("uplift {} escapes the donor target", path.display()),
                        )
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        facts.push(UnitFacts {
            package: unit.package.clone(),
            hash: unit.hash.clone(),
            origin: *origin,
            directory: PathBuf::from(profile)
                .join("build")
                .join(&unit.package)
                .join(&unit.hash),
            uplift,
        });
    }
    Ok(facts)
}

fn propagate_rejections(
    units: &[UnitDraft],
    edges: &[Vec<usize>],
    excluded: &mut BTreeMap<usize, ExcludedMember>,
) {
    loop {
        let mut changed = false;
        for (index, _unit) in units.iter().enumerate() {
            if excluded.contains_key(&index) || units[index].origin != PackageOrigin::LocalPath {
                continue;
            }
            let Some(first) = edges[index]
                .iter()
                .filter(|dependency| units[**dependency].origin == PackageOrigin::LocalPath)
                .filter_map(|dependency| excluded.get(dependency))
                .min_by(|left, right| {
                    left.package
                        .cmp(&right.package)
                        .then_with(|| left.unit_hash.cmp(&right.unit_hash))
                })
            else {
                continue;
            };
            let unit = &units[index];
            excluded.insert(
                index,
                ExcludedMember {
                    package: unit.package.clone(),
                    unit_hash: unit.hash.clone(),
                    reason: REASON_UNRESOLVED_DEPENDENCY,
                    detail: format!(
                        "consumer of rejected unit {}/{} ({}): {}",
                        first.package, first.unit_hash, first.reason, first.detail
                    ),
                },
            );
            changed = true;
        }
        if !changed {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

fn validate_profile(profile: &str) -> Result<(), PlanError> {
    if profile.is_empty()
        || profile == "."
        || profile == ".."
        || profile.contains('/')
        || profile.contains('\\')
        || profile.contains('\0')
    {
        return Err(PlanError::new(
            "usage",
            format!("profile {profile:?} is not a single directory name"),
        ));
    }
    Ok(())
}

pub(crate) fn canonical_real_dir(role: &str, path: &Path) -> Result<PathBuf, PlanError> {
    if !path.is_absolute() || has_parent_component(path) {
        return Err(PlanError::new(
            "usage",
            format!("{role} must be absolute and normalized: {}", path.display()),
        ));
    }
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        PlanError::new(
            "io",
            format!("cannot inspect {role} {}: {error}", path.display()),
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(PlanError::new(
            "path",
            format!("{role} {} is not a real directory", path.display()),
        ));
    }
    fs::canonicalize(path).map_err(|error| {
        PlanError::new(
            "io",
            format!("cannot canonicalize {role} {}: {error}", path.display()),
        )
    })
}

fn require_absent(path: &Path, role: &str) -> Result<(), PlanError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(PlanError::new(
            "usage",
            format!("{role} {} already exists", path.display()),
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(PlanError::new(
            "io",
            format!("cannot inspect {role} {}: {error}", path.display()),
        )),
    }
}

fn has_parent_component(path: &Path) -> bool {
    path.components()
        .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
}

fn mtime_ns(metadata: &fs::Metadata) -> Result<i128, PlanError> {
    let modified = metadata
        .modified()
        .map_err(|error| PlanError::new("io", format!("file mtime is unavailable: {error}")))?;
    Ok(system_time_ns(modified))
}

fn system_time_ns(time: SystemTime) -> i128 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => i128::try_from(duration.as_nanos()).unwrap_or(i128::MAX),
        Err(error) => -i128::try_from(error.duration().as_nanos()).unwrap_or(i128::MAX),
    }
}

fn now_ns() -> i128 {
    system_time_ns(SystemTime::now())
}

/// Compute the one common offset and the resulting maximum mtime.
///
/// The earliest admitted file must end up strictly later than the newest
/// recipient source. The same offset is then applied to every admitted file.
/// A shifted mtime at or after the planning clock is refused: this trial never
/// publishes a future timestamp.
fn plan_offset(
    source_max: i128,
    file_min: i128,
    file_max: i128,
    now: i128,
) -> Result<(i128, i128), PlanError> {
    if file_min > file_max {
        return Err(PlanError::new(
            "timestamp",
            "admitted file mtime range is inverted",
        ));
    }
    let offset = if source_max >= file_min {
        source_max
            .checked_sub(file_min)
            .and_then(|value| value.checked_add(1))
            .ok_or_else(|| PlanError::new("timestamp", "mtime offset overflowed"))?
    } else {
        0
    };
    let planned_max = file_max
        .checked_add(offset)
        .ok_or_else(|| PlanError::new("timestamp", "shifted mtime overflowed"))?;
    if planned_max < 0 {
        return Err(PlanError::new(
            "timestamp",
            "shifted mtime is before the Unix epoch",
        ));
    }
    if planned_max >= now {
        return Err(PlanError::new(
            "timestamp",
            format!(
                "the single required offset ({offset} ns) would publish mtime {planned_max}, \
                 which is not strictly before the planning clock {now}; refusing future mtimes"
            ),
        ));
    }
    Ok((offset, planned_max))
}

fn time_from_ns(nanos: i128) -> Option<SystemTime> {
    let nanos = u64::try_from(nanos).ok()?;
    UNIX_EPOCH.checked_add(Duration::from_nanos(nanos))
}

pub(crate) fn reject_legacy_layout(profile_root: &Path) -> Result<(), PlanError> {
    for legacy in [".fingerprint", "deps"] {
        match fs::symlink_metadata(profile_root.join(legacy)) {
            Ok(_) => {
                return Err(PlanError::new(
                    "layout",
                    format!(
                        "profile {} contains legacy {legacy}; only Cargo {MODERN_CARGO_VERSION} \
                         modern whole units are accepted",
                        profile_root.display()
                    ),
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(PlanError::new(
                    "io",
                    format!("cannot inspect legacy layout marker {legacy}: {error}"),
                ));
            }
        }
    }
    Ok(())
}

fn summary_reasons(
    admitted: usize,
    excluded: usize,
    offset: i128,
    files: usize,
    excluded_report: &[ExcludedMember],
) -> Vec<String> {
    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for member in excluded_report {
        *counts.entry(member.reason).or_insert(0) += 1;
    }
    let mut reasons = vec![
        format!(
            "existing Cargo {MODERN_CARGO_VERSION} modern whole units: admitted={admitted}, \
             excluded={excluded}, planned_files={files}"
        ),
        "mtime evidence is accepted only inside the trusted isolated same-commit trial; it does \
         not authenticate an arbitrary donor and backdated sources can deceive a generic checker"
            .to_owned(),
        format!(
            "one uniform offset of {offset} ns is applied to every admitted file, including \
             invoked.timestamp and the dep-* freshness marker, preserving donor mtime order"
        ),
    ];
    if !counts.is_empty() {
        let rendered = counts
            .iter()
            .map(|(reason, count)| format!("{reason}={count}"))
            .collect::<Vec<_>>()
            .join(", ");
        reasons.push(format!("excluded reasons: {rendered}"));
    }
    reasons
}

/// The stable package facts used for classification. The lookup key is the
/// modern layout's package component (Cargo's package name), not a crate name.
pub(crate) struct PackageFacts {
    pub(crate) root: PathBuf,
    pub(crate) origin: PackageOrigin,
    pub(crate) build_script: bool,
    pub(crate) proc_macro: bool,
    pub(crate) native_links: bool,
}

pub(crate) fn package_table(
    metadata: &CargoMetadata,
) -> Result<BTreeMap<String, Option<PackageFacts>>, PlanError> {
    let mut table: BTreeMap<String, Option<PackageFacts>> = BTreeMap::new();
    for package in &metadata.packages {
        let root = package
            .manifest_path
            .parent()
            .ok_or_else(|| {
                PlanError::new(
                    "metadata",
                    format!("package {} has no manifest parent", package.name),
                )
            })
            .and_then(|root| canonical_real_dir("package root", root))?;
        let facts = PackageFacts {
            root,
            origin: PackageOrigin::from_source(package.source.as_deref()),
            build_script: package
                .targets
                .iter()
                .any(|target| target.kind.iter().any(|kind| kind == "custom-build")),
            proc_macro: package
                .targets
                .iter()
                .any(|target| target.kind.iter().any(|kind| kind == "proc-macro")),
            native_links: package
                .links
                .as_deref()
                .is_some_and(|links| !links.is_empty()),
        };
        match table.get_mut(&package.name) {
            None => {
                table.insert(package.name.clone(), Some(facts));
            }
            // A duplicate package name with different roots cannot be mapped to
            // a single modern unit directory. Keep the name but mark it
            // ambiguous so every unit under that component fails closed.
            Some(slot @ Some(_)) => {
                let existing = slot.as_ref().expect("matched Some");
                if existing.root != facts.root || existing.origin != facts.origin {
                    *slot = None;
                }
            }
            Some(None) => {}
        }
    }
    Ok(table)
}

/// Origin per package name, resolving duplicate names by origin only.
///
/// A name shared by several registry versions is still unambiguously external;
/// a name shared by a local path package and a registry/git package, or by
/// packages whose source spelling is unknown, is ambiguous and yields `None`.
pub(crate) fn package_origins(metadata: &CargoMetadata) -> BTreeMap<String, Option<PackageOrigin>> {
    let mut origins: BTreeMap<String, Option<PackageOrigin>> = BTreeMap::new();
    for package in &metadata.packages {
        let origin = PackageOrigin::from_source(package.source.as_deref());
        let origin = (origin != PackageOrigin::Other).then_some(origin);
        match origins.get_mut(&package.name) {
            None => {
                origins.insert(package.name.clone(), origin);
            }
            Some(slot) => {
                if *slot != origin {
                    *slot = None;
                }
            }
        }
    }
    origins
}

// ---------------------------------------------------------------------------
// Unit inventory
// ---------------------------------------------------------------------------

struct ScanContext<'a> {
    profile_root: &'a Path,
    donor_target: &'a Path,
    workspace_root: &'a Path,
    donor_worktree: &'a Path,
    recipient_worktree: &'a Path,
    packages: &'a BTreeMap<String, Option<PackageFacts>>,
    origins: &'a BTreeMap<String, Option<PackageOrigin>>,
}

impl ScanContext<'_> {
    fn is_opaque_external(&self, package: &str) -> bool {
        matches!(
            self.origins.get(package),
            Some(Some(PackageOrigin::Registry | PackageOrigin::Git))
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClassKind {
    Lib,
    Bin,
}

/// One modern unit as observed on disk.
struct UnitDraft {
    package: String,
    hash: String,
    origin: PackageOrigin,
    /// Whether Cargo 1.100.1 is expected to uplift one of this unit's outputs.
    requires_uplift: bool,
    /// Absolute regular files inside the unit directory.
    files: Vec<PathBuf>,
    /// Absolute uplifted output paths that belong to this unit.
    uplift: Vec<PathBuf>,
    own_hash: Option<u64>,
    dep_hashes: Vec<u64>,
    invoked_mtime: Option<i128>,
    /// Resolved absolute source paths shared by the raw and internal records.
    sources: Vec<PathBuf>,
    /// Initial classification reason and detail, if the unit is already rejected.
    failure: Option<(&'static str, String)>,
}

impl UnitDraft {
    fn classification_failure(
        &self,
        packages: &BTreeMap<String, Option<PackageFacts>>,
    ) -> Option<(&'static str, String)> {
        if matches!(self.origin, PackageOrigin::Registry | PackageOrigin::Git) {
            return None;
        }
        let Some(Some(facts)) = packages.get(&self.package) else {
            return Some((
                REASON_UNRESOLVED_DEPENDENCY,
                format!(
                    "modern unit package {:?} is absent or ambiguous in cargo metadata",
                    self.package
                ),
            ));
        };
        if facts.origin == PackageOrigin::Other {
            return Some((
                REASON_UNRESOLVED_DEPENDENCY,
                "package source is not registry, git, or local path".to_owned(),
            ));
        }
        if facts.build_script {
            return Some((
                REASON_BUILD_SCRIPT,
                "package has a build script; its units and consumers are outside this trial"
                    .to_owned(),
            ));
        }
        if facts.proc_macro {
            return Some((
                REASON_PROC_MACRO,
                "package contains a proc-macro target; arbitrary compile-time inputs are rejected"
                    .to_owned(),
            ));
        }
        if facts.native_links {
            return Some((
                REASON_NATIVE_INPUT,
                "package declares native links; native linker/archive inputs are not enumerated"
                    .to_owned(),
            ));
        }
        if let Some((reason, detail)) = &self.failure {
            return Some((reason, detail.clone()));
        }
        if self.requires_uplift && self.uplift.is_empty() {
            return Some((
                REASON_UNVERIFIED,
                "compiled unit has no matching uplifted output".to_owned(),
            ));
        }
        None
    }
}

fn scan_units(context: &ScanContext<'_>) -> Result<Vec<UnitDraft>, PlanError> {
    let build = context.profile_root.join("build");
    let build_metadata = match fs::symlink_metadata(&build) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(PlanError::new(
                "io",
                format!(
                    "cannot inspect build directory {}: {error}",
                    build.display()
                ),
            ));
        }
    };
    if build_metadata.file_type().is_symlink() || !build_metadata.is_dir() {
        return Err(PlanError::new(
            "layout",
            format!("build path {} is not a real directory", build.display()),
        ));
    }
    let packages_entries = read_dir_sorted(&build)?;
    let mut units = Vec::new();
    for package_entry in packages_entries {
        let package_metadata = fs::symlink_metadata(&package_entry).map_err(|error| {
            PlanError::new(
                "io",
                format!("cannot inspect {}: {error}", package_entry.display()),
            )
        })?;
        if package_metadata.file_type().is_symlink() {
            return Err(PlanError::new(
                "path",
                format!("build entry {} is a symlink", package_entry.display()),
            ));
        }
        if !package_metadata.is_dir() {
            continue;
        }
        let package_name = package_entry
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| {
                PlanError::new(
                    "layout",
                    format!(
                        "build entry {} is not a UTF-8 package name",
                        package_entry.display()
                    ),
                )
            })?
            .to_owned();
        let unit_entries = read_dir_sorted(&package_entry)?;
        for unit_entry in unit_entries {
            let unit_metadata = fs::symlink_metadata(&unit_entry).map_err(|error| {
                PlanError::new(
                    "io",
                    format!("cannot inspect {}: {error}", unit_entry.display()),
                )
            })?;
            if unit_metadata.file_type().is_symlink() {
                return Err(PlanError::new(
                    "path",
                    format!("build entry {} is a symlink", unit_entry.display()),
                ));
            }
            if !unit_metadata.is_dir() {
                continue;
            }
            let hash = unit_entry
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default()
                .to_owned();
            if !is_unit_hash(&hash) {
                // A legacy `build/<name>-<hash>` directory means the profile is
                // not the pure modern shape this trial accepts.
                if hash
                    .rsplit_once('-')
                    .is_some_and(|(_, suffix)| is_unit_hash(suffix))
                {
                    return Err(PlanError::new(
                        "layout",
                        format!(
                            "build entry {} has the legacy build-script shape; only modern \
                             whole units are accepted",
                            unit_entry.display()
                        ),
                    ));
                }
                continue;
            }
            let opaque = context.is_opaque_external(&package_name);
            units.push(scan_unit(
                context,
                &package_name,
                &hash,
                &unit_entry,
                opaque,
            )?);
        }
    }
    units.sort_by(|left, right| {
        left.package
            .cmp(&right.package)
            .then_with(|| left.hash.cmp(&right.hash))
    });
    Ok(units)
}

fn scan_opaque_external_unit(
    context: &ScanContext<'_>,
    package: &str,
    hash: &str,
    dir: &Path,
) -> Result<UnitDraft, PlanError> {
    let origin = context
        .origins
        .get(package)
        .and_then(|origin| *origin)
        .unwrap_or(PackageOrigin::Other);
    let mut unit = UnitDraft {
        package: package.to_owned(),
        hash: hash.to_owned(),
        origin,
        requires_uplift: false,
        files: Vec::new(),
        uplift: Vec::new(),
        own_hash: None,
        dep_hashes: Vec::new(),
        invoked_mtime: None,
        sources: Vec::new(),
        failure: None,
    };
    // Opaque externals are terminal dependency state. Only the fingerprint
    // hashes needed to connect local consumers are read. Their file inventory,
    // symlinks, build scripts, proc-macros and native inputs are never walked;
    // the whole-target clone preserves those entries verbatim.
    let fingerprint_dir = dir.join("fingerprint");
    let fingerprint_metadata = match fs::symlink_metadata(&fingerprint_dir) {
        Ok(metadata) => metadata,
        Err(_) => return Ok(unit),
    };
    if fingerprint_metadata.file_type().is_symlink() || !fingerprint_metadata.is_dir() {
        return Ok(unit);
    }
    let entries = match read_dir_sorted(&fingerprint_dir) {
        Ok(entries) => entries,
        Err(_) => return Ok(unit),
    };
    let mut hash_values: BTreeSet<u64> = BTreeSet::new();
    let mut json_documents: Vec<(String, PathBuf)> = Vec::new();
    for entry in entries {
        let Some(name) = entry.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let metadata = match fs::symlink_metadata(&entry) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            continue;
        }
        if name == "invoked.timestamp" {
            unit.invoked_mtime = mtime_ns(&metadata).ok();
            continue;
        }
        if name.starts_with("dep-") || name.starts_with("output-") {
            continue;
        }
        if let Some(class) = name.strip_suffix(".json") {
            json_documents.push((class.to_owned(), entry.clone()));
            continue;
        }
        if let Ok(text) = fs::read_to_string(&entry)
            && let Some(value) = parse_unit_hash_text(text.trim())
        {
            hash_values.insert(value);
        }
    }
    if hash_values.len() == 1 {
        unit.own_hash = hash_values.into_iter().next();
    }
    // A malformed opaque fingerprint must not make the whole seed fail; local
    // dependency edges that cannot resolve still fail closed in edge analysis.
    let _ = parse_dependency_hashes(&json_documents, &mut unit);
    Ok(unit)
}

fn scan_unit(
    context: &ScanContext<'_>,
    package: &str,
    hash: &str,
    dir: &Path,
    opaque_external: bool,
) -> Result<UnitDraft, PlanError> {
    if opaque_external {
        return scan_opaque_external_unit(context, package, hash, dir);
    }
    let mut files = Vec::new();
    collect_regular_files(dir, &mut files)?;
    let origin = context
        .packages
        .get(package)
        .and_then(Option::as_ref)
        .map_or(PackageOrigin::Other, |facts| facts.origin);
    let mut unit = UnitDraft {
        package: package.to_owned(),
        hash: hash.to_owned(),
        origin,
        requires_uplift: false,
        files,
        uplift: Vec::new(),
        own_hash: None,
        dep_hashes: Vec::new(),
        invoked_mtime: None,
        sources: Vec::new(),
        failure: None,
    };

    let fingerprint_dir = dir.join("fingerprint");
    let fingerprint_metadata = match fs::symlink_metadata(&fingerprint_dir) {
        Ok(metadata) => metadata,
        Err(error) => {
            unit.failure = Some((
                REASON_UNVERIFIED,
                format!("fingerprint directory is unavailable: {error}"),
            ));
            return Ok(unit);
        }
    };
    if fingerprint_metadata.file_type().is_symlink() || !fingerprint_metadata.is_dir() {
        unit.failure = Some((
            REASON_UNVERIFIED,
            "fingerprint path is not a real directory".to_owned(),
        ));
        return Ok(unit);
    }

    let fingerprints = match read_dir_sorted(&fingerprint_dir) {
        Ok(entries) => entries,
        Err(error) => {
            unit.failure = Some((
                REASON_UNVERIFIED,
                format!("cannot enumerate fingerprint directory: {error}"),
            ));
            return Ok(unit);
        }
    };
    let mut classes: BTreeSet<String> = BTreeSet::new();
    let mut hash_values: BTreeSet<u64> = BTreeSet::new();
    let mut json_documents: Vec<(String, PathBuf)> = Vec::new();
    for entry in &fingerprints {
        let Some(name) = entry.file_name().and_then(|name| name.to_str()) else {
            unit.failure = Some((
                REASON_UNVERIFIED,
                "fingerprint contains a non-UTF-8 name".to_owned(),
            ));
            continue;
        };
        if name == "invoked.timestamp" {
            let metadata = fs::symlink_metadata(entry).map_err(|error| {
                PlanError::new("io", format!("cannot inspect {}: {error}", entry.display()))
            })?;
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                unit.failure = Some((
                    REASON_UNVERIFIED,
                    "invoked.timestamp is not a regular file".to_owned(),
                ));
            } else {
                unit.invoked_mtime = Some(mtime_ns(&metadata)?);
            }
            continue;
        }
        if name.starts_with("dep-") || name.starts_with("output-") {
            continue;
        }
        if let Some(class) = name.strip_suffix(".json") {
            classes.insert(class.to_owned());
            json_documents.push((class.to_owned(), entry.clone()));
            continue;
        }
        let metadata = fs::symlink_metadata(entry).map_err(|error| {
            PlanError::new("io", format!("cannot inspect {}: {error}", entry.display()))
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            unit.failure = Some((
                REASON_UNVERIFIED,
                format!("fingerprint entry {name} is not a regular file"),
            ));
            continue;
        }
        let text = fs::read_to_string(entry).map_err(|error| {
            PlanError::new(
                "io",
                format!("cannot read fingerprint hash {name}: {error}"),
            )
        })?;
        match parse_unit_hash_text(text.trim()) {
            Some(value) => {
                hash_values.insert(value);
            }
            None => {
                unit.failure = Some((
                    REASON_UNVERIFIED,
                    format!("fingerprint hash {name} is not a 16-digit Cargo hash"),
                ));
            }
        }
    }
    if classes.len() != 1 {
        unit.failure.get_or_insert_with(|| {
            (
                REASON_UNVERIFIED,
                format!(
                    "unit has {} fingerprint classes instead of one",
                    classes.len()
                ),
            )
        });
    }
    if hash_values.len() != 1 {
        unit.failure.get_or_insert_with(|| {
            (
                REASON_UNVERIFIED,
                format!(
                    "unit has {} fingerprint hashes instead of one",
                    hash_values.len()
                ),
            )
        });
    }
    unit.own_hash = hash_values.into_iter().next();
    let Some(class) = classes.into_iter().next() else {
        return Ok(unit);
    };

    // Build-script and non-build target classes are rejected before requiring
    // the files only compile units have.
    if class.starts_with("build-script-") || class.starts_with("run-build-script-") {
        unit.failure.get_or_insert_with(|| {
            (
                REASON_BUILD_SCRIPT,
                "unit is a build-script compile or run step".to_owned(),
            )
        });
        parse_dependency_hashes(&json_documents, &mut unit)?;
        return Ok(unit);
    }
    let class_kind = if let Some(crate_name) = class.strip_prefix("lib-") {
        if crate_name.is_empty() {
            unit.failure.get_or_insert_with(|| {
                (
                    REASON_UNSUPPORTED_TARGET,
                    format!("fingerprint class {class:?} has no crate name"),
                )
            });
            return Ok(unit);
        }
        Some((ClassKind::Lib, crate_name.to_owned()))
    } else if let Some(name) = class.strip_prefix("bin-") {
        if name.is_empty() {
            unit.failure.get_or_insert_with(|| {
                (
                    REASON_UNSUPPORTED_TARGET,
                    format!("fingerprint class {class:?} has no binary name"),
                )
            });
            return Ok(unit);
        }
        Some((ClassKind::Bin, name.to_owned()))
    } else {
        None
    };
    let Some((class_kind, class_name)) = class_kind else {
        unit.failure.get_or_insert_with(|| {
            (
                REASON_UNSUPPORTED_TARGET,
                format!("fingerprint class {class:?} is not a build lib/bin unit this trial plans"),
            )
        });
        parse_dependency_hashes(&json_documents, &mut unit)?;
        return Ok(unit);
    };

    unit.requires_uplift = match class_kind {
        ClassKind::Bin => true,
        ClassKind::Lib => unit.files.iter().any(|file| {
            file.extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| matches!(extension, "dylib" | "so" | "a"))
        }),
    };

    parse_dependency_hashes(&json_documents, &mut unit)?;
    let Some((_, json_path)) = json_documents.iter().find(|(name, _)| *name == class) else {
        unit.failure.get_or_insert_with(|| {
            (
                REASON_UNVERIFIED,
                format!("missing fingerprint JSON for class {class}"),
            )
        });
        return Ok(unit);
    };
    let json_bytes = read_limited(json_path, MAX_FINGERPRINT_JSON_BYTES)?;
    let json: serde_json::Value = match serde_json::from_slice(&json_bytes) {
        Ok(value) => value,
        Err(error) => {
            unit.failure.get_or_insert_with(|| {
                (
                    REASON_UNVERIFIED,
                    format!("fingerprint JSON is not valid: {error}"),
                )
            });
            return Ok(unit);
        }
    };
    if let Some(local) = json.get("local").and_then(serde_json::Value::as_array) {
        if local.len() != 1 {
            unit.failure.get_or_insert_with(|| {
                (
                    REASON_UNVERIFIED,
                    format!(
                        "fingerprint has {} local inputs instead of one",
                        local.len()
                    ),
                )
            });
        }
        for item in local {
            let Some(object) = item.as_object() else {
                unit.failure.get_or_insert_with(|| {
                    (
                        REASON_UNVERIFIED,
                        "fingerprint local input is not an object".to_owned(),
                    )
                });
                continue;
            };
            let Some((kind, value)) = object.iter().next() else {
                continue;
            };
            match kind.as_str() {
                "CheckDepInfo" => {
                    let Some(dep_info) = value.get("dep_info").and_then(serde_json::Value::as_str)
                    else {
                        unit.failure.get_or_insert_with(|| {
                            (
                                REASON_UNVERIFIED,
                                "CheckDepInfo has no dep_info path".to_owned(),
                            )
                        });
                        continue;
                    };
                    let profile_name = context
                        .profile_root
                        .file_name()
                        .and_then(|name| name.to_str())
                        .unwrap_or_default();
                    let expected = Path::new(profile_name)
                        .join("build")
                        .join(package)
                        .join(hash)
                        .join("fingerprint")
                        .join(format!("dep-{class}"));
                    if Path::new(dep_info) != expected {
                        unit.failure.get_or_insert_with(|| {
                            (
                                REASON_UNVERIFIED,
                                format!(
                                    "CheckDepInfo path {dep_info:?} is not the exact expected \
                                     internal deps marker {expected:?}"
                                ),
                            )
                        });
                    }
                }
                "RerunIfChanged" | "RerunIfEnvChanged" => {
                    unit.failure.get_or_insert_with(|| {
                        (
                            REASON_BUILD_SCRIPT,
                            "fingerprint has build-script rerun inputs".to_owned(),
                        )
                    });
                }
                _ => {
                    unit.failure.get_or_insert_with(|| {
                        (
                            REASON_NATIVE_INPUT,
                            format!("fingerprint has an unmodelled local input {kind:?}"),
                        )
                    });
                }
            }
        }
    } else {
        unit.failure.get_or_insert_with(|| {
            (
                REASON_UNVERIFIED,
                "fingerprint has no local input list".to_owned(),
            )
        });
    }

    // Parse Cargo's internal encoded dep-info. This is the freshness anchor
    // Cargo itself consults; raw rustc `.d` files alone are not enough.
    let dep_marker = fingerprint_dir.join(format!("dep-{class}"));
    let encoded = match read_limited(&dep_marker, MAX_ENCODED_DEP_INFO_BYTES) {
        Ok(bytes) => match decode_encoded_dep_info(&bytes) {
            Ok(encoded) => Some(encoded),
            Err(error) => {
                unit.failure.get_or_insert_with(|| {
                    (
                        REASON_UNVERIFIED,
                        format!("internal dep-info marker is not usable: {error}"),
                    )
                });
                None
            }
        },
        Err(error) => {
            unit.failure.get_or_insert_with(|| {
                (
                    REASON_UNVERIFIED,
                    format!("cannot read internal dep-info marker: {error}"),
                )
            });
            None
        }
    };

    // Parse raw rustc `.d` files under the unit's out directory. They are the
    // unmediated record of what rustc read and wrote.
    let out = dir.join("out");
    let mut raw_files = Vec::new();
    match fs::symlink_metadata(&out) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
            collect_files_with_extension(&out, "d", &mut raw_files)?;
        }
        Ok(_) => {
            unit.failure.get_or_insert_with(|| {
                (
                    REASON_UNVERIFIED,
                    "unit out path is not a real directory".to_owned(),
                )
            });
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            unit.failure.get_or_insert_with(|| {
                (
                    REASON_UNVERIFIED,
                    format!("cannot inspect unit out directory: {error}"),
                )
            });
        }
    }
    raw_files.sort();
    let mut raw_union: Option<RawDepInfo> = None;
    for raw_path in &raw_files {
        let bytes = match read_limited(raw_path, MAX_RAW_DEP_INFO_BYTES) {
            Ok(bytes) => bytes,
            Err(error) => {
                unit.failure.get_or_insert_with(|| {
                    (
                        REASON_UNVERIFIED,
                        format!("cannot read raw dep-info {}: {error}", raw_path.display()),
                    )
                });
                continue;
            }
        };
        let raw = match parse_rustc_dep_info(&bytes) {
            Ok(raw) => raw,
            Err(error) => {
                unit.failure.get_or_insert_with(|| {
                    (
                        REASON_UNVERIFIED,
                        format!("raw dep-info {} is not usable: {error}", raw_path.display()),
                    )
                });
                continue;
            }
        };
        match &mut raw_union {
            None => raw_union = Some(raw),
            Some(existing) => existing.merge(raw, &mut unit.failure),
        }
    }
    let Some(raw_union) = raw_union else {
        unit.failure.get_or_insert_with(|| {
            (
                REASON_UNVERIFIED,
                "compiled unit has no raw rustc dep-info".to_owned(),
            )
        });
        return Ok(unit);
    };

    let Some(facts) = context.packages.get(package).and_then(Option::as_ref) else {
        unit.failure.get_or_insert_with(|| {
            (
                REASON_UNRESOLVED_DEPENDENCY,
                format!("package {package:?} is absent or ambiguous in cargo metadata"),
            )
        });
        return Ok(unit);
    };

    // Resolve raw paths in the workspace coordinate space. Relative raw paths
    // are workspace-root relative; they are NOT package-root relative.
    let mut raw_sources = Vec::new();
    for source in &raw_union.sources {
        match resolve_path(context.workspace_root, source) {
            Some(path) => raw_sources.push(path),
            None => {
                unit.failure.get_or_insert_with(|| {
                    (
                        REASON_UNVERIFIED,
                        format!("raw source {source:?} cannot be normalized"),
                    )
                });
            }
        }
    }
    raw_sources.sort();
    raw_sources.dedup();
    raw_sources = canonicalize_source_set(raw_sources, REASON_STALE_SOURCE, &mut unit.failure);
    let mut raw_targets = Vec::new();
    for target in &raw_union.targets {
        match resolve_path(context.workspace_root, target) {
            Some(path) => raw_targets.push(path),
            None => {
                unit.failure.get_or_insert_with(|| {
                    (
                        REASON_UNVERIFIED,
                        format!("raw output {target:?} cannot be normalized"),
                    )
                });
            }
        }
    }
    raw_targets.sort();
    raw_targets.dedup();
    if raw_targets.is_empty() {
        unit.failure.get_or_insert_with(|| {
            (
                REASON_UNVERIFIED,
                "raw dep-info names no output target".to_owned(),
            )
        });
    }

    // Resolve Cargo's encoded paths in their own coordinate spaces.
    let mut internal_sources = Vec::new();
    if let Some(encoded) = &encoded {
        for (path_type, path) in &encoded.files {
            let root = match path_type {
                0 => facts.root.clone(),
                1 => context.donor_target.to_path_buf(),
                2 => context.workspace_root.to_path_buf(),
                _ => {
                    unit.failure.get_or_insert_with(|| {
                        (
                            REASON_UNVERIFIED,
                            format!("encoded dep-info has unknown path type {path_type}"),
                        )
                    });
                    continue;
                }
            };
            match resolve_path(&root, path) {
                Some(resolved) => internal_sources.push(resolved),
                None => {
                    unit.failure.get_or_insert_with(|| {
                        (
                            REASON_UNVERIFIED,
                            format!("internal dep-info path {path:?} cannot be normalized"),
                        )
                    });
                }
            }
        }
    }
    internal_sources.sort();
    internal_sources.dedup();
    internal_sources =
        canonicalize_source_set(internal_sources, REASON_STALE_SOURCE, &mut unit.failure);
    if encoded.is_some() && internal_sources != raw_sources {
        unit.failure.get_or_insert_with(|| {
            (
                REASON_UNVERIFIED,
                "raw workspace-relative sources and Cargo package-relative dep-info paths \
                 do not resolve to the same file set; refusing to guess"
                    .to_owned(),
            )
        });
    }

    // Source locality: every source must be a real regular file under a package
    // root named by metadata, and must not be a generated target file.
    for source in &raw_sources {
        match fs::symlink_metadata(source) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {}
            Ok(_) => {
                unit.failure.get_or_insert_with(|| {
                    (
                        REASON_UNVERIFIED,
                        format!(
                            "source {} is not a regular non-symlink file",
                            source.display()
                        ),
                    )
                });
                continue;
            }
            Err(error) => {
                unit.failure.get_or_insert_with(|| {
                    (
                        REASON_STALE_SOURCE,
                        format!("donor source {} is unavailable: {error}", source.display()),
                    )
                });
                continue;
            }
        }
        if source.starts_with(context.donor_target) {
            unit.failure.get_or_insert_with(|| {
                (
                    REASON_NATIVE_INPUT,
                    format!("source {} is generated under the target", source.display()),
                )
            });
            continue;
        }
        let under_package = context
            .packages
            .values()
            .flatten()
            .any(|facts| source.starts_with(&facts.root));
        if !under_package {
            unit.failure.get_or_insert_with(|| {
                (
                    REASON_NATIVE_INPUT,
                    format!(
                        "source {} is outside every metadata package root",
                        source.display()
                    ),
                )
            });
        }
    }

    // Recipient byte identity. The caller proved same commit; an uncommitted or
    // restored difference still has to be caught here because mtime cannot.
    for source in &raw_sources {
        let recipient = match recipient_source_path(
            context.donor_worktree,
            context.recipient_worktree,
            context.donor_target,
            source,
        ) {
            Ok(path) => path,
            Err(error) => {
                unit.failure.get_or_insert((error.kind, error.detail));
                continue;
            }
        };
        let recipient_meta = match fs::symlink_metadata(&recipient) {
            Ok(metadata) => metadata,
            Err(error) => {
                unit.failure.get_or_insert_with(|| {
                    (
                        REASON_CHANGED_SOURCE,
                        format!(
                            "recipient source {} is unavailable: {error}",
                            recipient.display()
                        ),
                    )
                });
                continue;
            }
        };
        if recipient_meta.file_type().is_symlink() || !recipient_meta.is_file() {
            unit.failure.get_or_insert_with(|| {
                (
                    REASON_CHANGED_SOURCE,
                    format!(
                        "recipient source {} is not a regular file",
                        recipient.display()
                    ),
                )
            });
            continue;
        }
        match same_file_bytes(source, &recipient) {
            Ok(true) => {}
            Ok(false) => {
                unit.failure.get_or_insert_with(|| {
                    (
                        REASON_CHANGED_SOURCE,
                        format!(
                            "recipient source {} differs from the donor source",
                            recipient.display()
                        ),
                    )
                });
            }
            Err(error) => {
                unit.failure.get_or_insert_with(|| {
                    (
                        REASON_UNVERIFIED,
                        format!("cannot compare source bytes: {error}"),
                    )
                });
            }
        }
    }

    // Environment dependencies. The raw `.d` record is the broadest list;
    // Cargo's encoded marker omits synthetic command env vars, so it must not
    // be used to quiet a forbidden raw entry.
    let mut raw_env: BTreeMap<String, Option<String>> = BTreeMap::new();
    for entry in &raw_union.env {
        if let Some(existing) = raw_env.get(&entry.name) {
            if existing != &entry.value {
                unit.failure.get_or_insert_with(|| {
                    (
                        REASON_ENV_UNKNOWN,
                        format!("environment input {} has conflicting values", entry.name),
                    )
                });
            }
        } else {
            raw_env.insert(entry.name.clone(), entry.value.clone());
        }
    }
    if let Some(encoded) = &encoded {
        for (name, value) in &encoded.env {
            match raw_env.get(name) {
                Some(existing) if existing == value => {}
                Some(_) => {
                    unit.failure.get_or_insert_with(|| {
                        (
                            REASON_ENV_UNKNOWN,
                            format!(
                                "environment input {name} is inconsistent between raw and \
                                 internal dep-info"
                            ),
                        )
                    });
                }
                None => {
                    unit.failure.get_or_insert_with(|| {
                        (
                            REASON_ENV_UNKNOWN,
                            format!(
                                "internal dep-info tracks an environment input {name} that the \
                                 raw record did not show"
                            ),
                        )
                    });
                }
            }
        }
    }
    let donor_text = context.donor_worktree.to_string_lossy();
    let target_text = context.donor_target.to_string_lossy();
    for (name, value) in &raw_env {
        if forbidden_env_name(name) {
            unit.failure.get_or_insert_with(|| {
                (
                    REASON_ENV_PATH,
                    format!("environment path input {name} is not relocatable"),
                )
            });
            continue;
        }
        if let Some(value) = value {
            if value.contains(donor_text.as_ref()) || value.contains(target_text.as_ref()) {
                unit.failure.get_or_insert_with(|| {
                    (
                        REASON_ENV_PATH,
                        format!("environment input {name} contains the donor path"),
                    )
                });
                continue;
            }
            if Path::new(value).is_absolute() {
                unit.failure.get_or_insert_with(|| {
                    (
                        REASON_ENV_PATH,
                        format!("environment input {name} has an absolute path value"),
                    )
                });
                continue;
            }
        }
        if !safe_env_name(name) {
            unit.failure.get_or_insert_with(|| {
                (
                    REASON_ENV_UNKNOWN,
                    format!("environment input {name} is not in the Cargo non-path allowlist"),
                )
            });
        }
    }

    // Uplift association. Cargo 1.100.1 uplifts rlibs and binaries. The uplift
    // is a copy (macOS) or hardlink (Linux); matching size+mtime (or inode)
    // binds it to exactly one internal output instead of guessing by filename.
    match class_kind {
        ClassKind::Lib => {
            let candidates = [
                format!("lib{class_name}.rlib"),
                format!("lib{class_name}.dylib"),
                format!("lib{class_name}.so"),
                format!("lib{class_name}.a"),
            ];
            for name in candidates {
                let candidate = context.profile_root.join(&name);
                if let Ok(metadata) = fs::symlink_metadata(&candidate) {
                    if metadata.file_type().is_symlink() || !metadata.is_file() {
                        unit.failure.get_or_insert_with(|| {
                            (
                                REASON_UNVERIFIED,
                                format!("uplift {name} is not a regular file"),
                            )
                        });
                        continue;
                    }
                    if uplift_matches_internal(&candidate, &unit.files)? {
                        unit.uplift.push(candidate);
                    }
                }
            }
        }
        ClassKind::Bin => {
            let candidates = [class_name.clone(), format!("{class_name}.exe")];
            for candidate_name in candidates {
                let candidate = context.profile_root.join(&candidate_name);
                if let Ok(metadata) = fs::symlink_metadata(&candidate) {
                    if metadata.file_type().is_symlink() || !metadata.is_file() {
                        unit.failure.get_or_insert_with(|| {
                            (
                                REASON_UNVERIFIED,
                                format!("uplift {candidate_name} is not a regular file"),
                            )
                        });
                        continue;
                    }
                    if uplift_matches_internal(&candidate, &unit.files)? {
                        unit.uplift.push(candidate);
                    }
                }
            }
        }
    }

    // Mtime ordering against the raw record, Cargo's marker, and the uplift.
    let dep_marker_mtime = match fs::symlink_metadata(&dep_marker) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
            mtime_ns(&metadata)?
        }
        Ok(_) => {
            unit.failure.get_or_insert_with(|| {
                (
                    REASON_UNVERIFIED,
                    "internal dep-info marker is not a regular file".to_owned(),
                )
            });
            return Ok(unit);
        }
        Err(error) => {
            unit.failure.get_or_insert_with(|| {
                (
                    REASON_UNVERIFIED,
                    format!("internal dep-info marker is unavailable: {error}"),
                )
            });
            return Ok(unit);
        }
    };
    let mut output_mtimes = Vec::new();
    for target in &raw_targets {
        match fs::symlink_metadata(target) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
                output_mtimes.push(mtime_ns(&metadata)?);
            }
            Ok(_) => {
                unit.failure.get_or_insert_with(|| {
                    (
                        REASON_UNVERIFIED,
                        format!("raw output {} is not a regular file", target.display()),
                    )
                });
            }
            Err(error) => {
                unit.failure.get_or_insert_with(|| {
                    (
                        REASON_UNVERIFIED,
                        format!("raw output {} is unavailable: {error}", target.display()),
                    )
                });
            }
        }
    }
    for file in &unit.files {
        if file.starts_with(dir.join("out")) {
            let metadata = fs::symlink_metadata(file).map_err(|error| {
                PlanError::new("io", format!("cannot stat {}: {error}", file.display()))
            })?;
            output_mtimes.push(mtime_ns(&metadata)?);
        }
    }
    for uplift in &unit.uplift {
        let metadata = fs::symlink_metadata(uplift).map_err(|error| {
            PlanError::new("io", format!("cannot stat {}: {error}", uplift.display()))
        })?;
        output_mtimes.push(mtime_ns(&metadata)?);
    }
    if output_mtimes.is_empty() {
        unit.failure.get_or_insert_with(|| {
            (
                REASON_UNVERIFIED,
                "unit has no relevant output files".to_owned(),
            )
        });
    }
    let min_output = output_mtimes.iter().copied().min();
    for source in &raw_sources {
        let metadata = fs::symlink_metadata(source).map_err(|error| {
            PlanError::new(
                "io",
                format!("cannot stat source {}: {error}", source.display()),
            )
        })?;
        let source_mtime = mtime_ns(&metadata)?;
        if source_mtime > dep_marker_mtime {
            unit.failure.get_or_insert_with(|| {
                (
                    REASON_STALE_SOURCE,
                    format!(
                        "donor source is newer than Cargo's internal dep-* freshness anchor: {}",
                        source.display()
                    ),
                )
            });
        }
        if let Some(min_output) = min_output
            && source_mtime > min_output
        {
            unit.failure.get_or_insert_with(|| {
                (
                    REASON_STALE_SOURCE,
                    format!(
                        "donor source is newer than a relevant output: {}",
                        source.display()
                    ),
                )
            });
        }
    }
    if let Some(min_output) = min_output
        && dep_marker_mtime > min_output
    {
        unit.failure.get_or_insert_with(|| {
            (
                REASON_STALE_SOURCE,
                "Cargo dep-* marker is newer than every unit output".to_owned(),
            )
        });
    }
    if let Some(invoked) = unit.invoked_mtime {
        if dep_marker_mtime > invoked {
            unit.failure.get_or_insert_with(|| {
                (
                    REASON_STALE_SOURCE,
                    "Cargo dep-* marker is newer than invoked.timestamp; the anchor was not \
                     rewound to the invocation start"
                        .to_owned(),
                )
            });
        }
        if let Some(min_output) = min_output
            && invoked > min_output
        {
            unit.failure.get_or_insert_with(|| {
                (
                    REASON_STALE_SOURCE,
                    "invoked.timestamp is newer than every unit output".to_owned(),
                )
            });
        }
    } else {
        unit.failure
            .get_or_insert_with(|| (REASON_UNVERIFIED, "invoked.timestamp is missing".to_owned()));
    }

    unit.sources = raw_sources;
    Ok(unit)
}

fn parse_dependency_hashes(
    documents: &[(String, PathBuf)],
    unit: &mut UnitDraft,
) -> Result<(), PlanError> {
    let Some((_, path)) = documents.first() else {
        return Ok(());
    };
    let bytes = match read_limited(path, MAX_FINGERPRINT_JSON_BYTES) {
        Ok(bytes) => bytes,
        Err(error) => {
            unit.failure.get_or_insert_with(|| {
                (
                    REASON_UNVERIFIED,
                    format!("fingerprint JSON is unreadable: {error}"),
                )
            });
            return Ok(());
        }
    };
    let value: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(value) => value,
        Err(error) => {
            unit.failure.get_or_insert_with(|| {
                (
                    REASON_UNVERIFIED,
                    format!("fingerprint JSON is not valid: {error}"),
                )
            });
            return Ok(());
        }
    };
    let Some(deps) = value.get("deps").and_then(serde_json::Value::as_array) else {
        unit.failure.get_or_insert_with(|| {
            (
                REASON_UNVERIFIED,
                "fingerprint JSON has no deps array".to_owned(),
            )
        });
        return Ok(());
    };
    for dependency in deps {
        let Some(parts) = dependency.as_array() else {
            unit.failure.get_or_insert_with(|| {
                (
                    REASON_UNVERIFIED,
                    "fingerprint dep entry is not an array".to_owned(),
                )
            });
            continue;
        };
        let Some(hash) = parts.get(3).and_then(serde_json::Value::as_u64) else {
            unit.failure.get_or_insert_with(|| {
                (
                    REASON_UNVERIFIED,
                    "fingerprint dep entry has no exact unit hash".to_owned(),
                )
            });
            continue;
        };
        unit.dep_hashes.push(hash);
    }
    unit.dep_hashes.sort_unstable();
    unit.dep_hashes.dedup();
    Ok(())
}

// ---------------------------------------------------------------------------
// Raw rustc dep-info parser
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
struct RawDepInfo {
    /// Original path spellings, in file order.
    sources: Vec<PathBuf>,
    targets: Vec<PathBuf>,
    env: Vec<RawEnv>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RawEnv {
    name: String,
    value: Option<String>,
}

impl RawDepInfo {
    fn merge(&mut self, other: Self, failure: &mut Option<(&'static str, String)>) {
        let mut left: BTreeSet<PathBuf> = self.sources.iter().cloned().collect();
        let right: BTreeSet<PathBuf> = other.sources.iter().cloned().collect();
        if left != right {
            failure.get_or_insert_with(|| {
                (
                    REASON_UNVERIFIED,
                    "raw dep-info files in one unit name different source sets".to_owned(),
                )
            });
        }
        left.extend(other.sources);
        self.sources = left.into_iter().collect();
        let mut targets: BTreeSet<PathBuf> = self.targets.iter().cloned().collect();
        targets.extend(other.targets);
        self.targets = targets.into_iter().collect();
        for entry in other.env {
            if let Some(existing) = self.env.iter().find(|existing| existing.name == entry.name) {
                if existing.value != entry.value {
                    failure.get_or_insert_with(|| {
                        (
                            REASON_ENV_UNKNOWN,
                            format!("raw dep-info has conflicting env input {}", entry.name),
                        )
                    });
                }
            } else {
                self.env.push(entry);
            }
        }
    }
}

fn parse_rustc_dep_info(bytes: &[u8]) -> Result<RawDepInfo, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "raw dep-info is not UTF-8")?;
    let mut info = RawDepInfo::default();
    let mut rules: Vec<Vec<PathBuf>> = Vec::new();
    let mut phony: BTreeSet<PathBuf> = BTreeSet::new();
    let mut saw_env = false;
    let mut previous_blank = true;
    for (index, raw_line) in text.split('\n').enumerate() {
        let line_number = index + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            previous_blank = true;
            continue;
        }
        if line.starts_with(char::is_whitespace) {
            return Err(format!("line {line_number}: leading whitespace"));
        }
        let preceded_by_blank = previous_blank;
        previous_blank = false;
        if let Some(rest) = line.strip_prefix("# env-dep:") {
            if !saw_env && !preceded_by_blank {
                // rustc starts the terminal env block after a blank line. The
                // first env line must be separated from the rules; later env
                // lines may be contiguous.
                return Err(format!(
                    "line {line_number}: env-dep without a preceding blank line"
                ));
            }
            saw_env = true;
            let (name, value) = parse_env_entry(rest, line_number)?;
            info.env.push(RawEnv { name, value });
            continue;
        }
        if line.starts_with('#') {
            return Err(format!("line {line_number}: unsupported comment"));
        }
        if saw_env {
            return Err(format!("line {line_number}: rule after env-dep block"));
        }
        if let Some(pos) = line.find(": ") {
            let targets = parse_path_list(&line[..pos], line_number)?;
            let sources = parse_path_list(&line[pos + 2..], line_number)?;
            if targets.len() != 1 || sources.is_empty() {
                return Err(format!(
                    "line {line_number}: expected one target and at least one source"
                ));
            }
            info.targets.push(targets[0].clone());
            rules.push(sources);
        } else if let Some(target) = line.strip_suffix(':') {
            let targets = parse_path_list(target, line_number)?;
            if targets.len() != 1 {
                return Err(format!(
                    "line {line_number}: phony rule has several targets"
                ));
            }
            phony.insert(targets[0].clone());
        } else {
            return Err(format!("line {line_number}: missing `: ` separator"));
        }
    }
    let Some(first) = rules.first() else {
        return Err("raw dep-info has no output rule".to_owned());
    };
    for rule in rules.iter().skip(1) {
        if rule != first {
            return Err("raw dep-info rules disagree about their source set".to_owned());
        }
    }
    let source_set: BTreeSet<PathBuf> = first.iter().cloned().collect();
    let phony_set: BTreeSet<PathBuf> = phony.into_iter().collect();
    if phony_set != source_set {
        return Err("raw dep-info phony set does not match its source set".to_owned());
    }
    info.sources = source_set.into_iter().collect();
    Ok(info)
}

fn parse_env_entry(rest: &str, line: usize) -> Result<(String, Option<String>), String> {
    let mut parts = rest.splitn(2, '=');
    let name = parts.next().unwrap_or_default();
    if name.is_empty() {
        return Err(format!("line {line}: env-dep has no name"));
    }
    let name = unescape_env(name, line)?;
    if name.is_empty() || name.chars().any(char::is_control) {
        return Err(format!("line {line}: env-dep name is not representable"));
    }
    let value = match parts.next() {
        None => None,
        Some(value) => {
            let value = unescape_env(value, line)?;
            if value.chars().any(char::is_control) {
                return Err(format!("line {line}: env-dep value has a control byte"));
            }
            Some(value)
        }
    };
    Ok((name, value))
}

fn unescape_env(text: &str, line: usize) -> Result<String, String> {
    let mut output = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(character) = chars.next() {
        if character != '\\' {
            output.push(character);
            continue;
        }
        match chars.next() {
            Some('\\') => output.push('\\'),
            Some('n') => output.push('\n'),
            Some('r') => output.push('\r'),
            Some(other) => return Err(format!("line {line}: unknown env escape \\{other}")),
            None => return Err(format!("line {line}: trailing env escape")),
        }
    }
    Ok(output)
}

fn parse_path_list(text: &str, line: usize) -> Result<Vec<PathBuf>, String> {
    let mut paths = Vec::new();
    let mut current = String::new();
    let mut chars = text.chars().peekable();
    while let Some(character) = chars.next() {
        match character {
            '\\' => match chars.peek() {
                Some(' ') => {
                    chars.next();
                    current.push(' ');
                }
                Some(_) => current.push('\\'),
                None => return Err(format!("line {line}: trailing path escape")),
            },
            ' ' => {
                if !current.is_empty() {
                    paths.push(PathBuf::from(std::mem::take(&mut current)));
                }
            }
            c if c.is_control() => {
                return Err(format!("line {line}: path has a control byte"));
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        paths.push(PathBuf::from(current));
    }
    for path in &paths {
        if path.as_os_str().is_empty() || path.to_str().is_none() {
            return Err(format!("line {line}: path is not representable"));
        }
        if path.to_str().is_some_and(|value| value.ends_with(':')) {
            return Err(format!("line {line}: path ends with ':'"));
        }
    }
    Ok(paths)
}

// ---------------------------------------------------------------------------
// Cargo encoded dep-info decoder
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
struct EncodedDepInfo {
    /// `(path type, path bytes as written by Cargo)`.
    files: Vec<(u8, PathBuf)>,
    env: Vec<(String, Option<String>)>,
}

fn decode_encoded_dep_info(bytes: &[u8]) -> Result<EncodedDepInfo, String> {
    let mut cursor = Cursor { bytes, offset: 0 };
    let marker = cursor.u32()?;
    let invalid_type = cursor.u8()?;
    if marker != 1 || invalid_type != u8::MAX {
        return Err("encoded dep-info has an unsupported magic marker".to_owned());
    }
    let version = cursor.u8()?;
    if version != 1 {
        return Err(format!("encoded dep-info version {version} is unsupported"));
    }
    let file_count = cursor.length("file count")?;
    if file_count > 1_000_000 {
        return Err("encoded dep-info has too many files".to_owned());
    }
    let mut files = Vec::with_capacity(file_count);
    for _ in 0..file_count {
        let path_type = cursor.u8()?;
        if path_type > 2 {
            return Err(format!("encoded dep-info path type {path_type} is unknown"));
        }
        let path = PathBuf::from(cursor.string("file path")?);
        let has_checksum = cursor.u8()?;
        if has_checksum != 0 {
            // This module only implements mtime freshness. A content-checksum
            // record would require interpreting the checksum algorithm and
            // bytes; refusing is the only safe answer.
            return Err("encoded dep-info uses content checksums, not mtime".to_owned());
        }
        files.push((path_type, path));
    }
    let env_count = cursor.length("env count")?;
    if env_count > 1_000_000 {
        return Err("encoded dep-info has too many env inputs".to_owned());
    }
    let mut env = Vec::with_capacity(env_count);
    for _ in 0..env_count {
        let name = cursor.string("env name")?;
        let present = cursor.u8()?;
        let value = match present {
            0 => None,
            1 => Some(cursor.string("env value")?),
            other => return Err(format!("encoded dep-info env presence {other} is unknown")),
        };
        env.push((name, value));
    }
    if cursor.offset != bytes.len() {
        return Err("encoded dep-info has trailing bytes".to_owned());
    }
    Ok(EncodedDepInfo { files, env })
}

struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], String> {
        let end = self
            .offset
            .checked_add(count)
            .ok_or_else(|| "encoded dep-info length overflow".to_owned())?;
        let slice = self
            .bytes
            .get(self.offset..end)
            .ok_or_else(|| "encoded dep-info is truncated".to_owned())?;
        self.offset = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, String> {
        let bytes: [u8; 4] = self
            .take(4)?
            .try_into()
            .expect("take returned exactly four bytes");
        Ok(u32::from_le_bytes(bytes))
    }

    fn length(&mut self, what: &str) -> Result<usize, String> {
        let value = self.u32()? as usize;
        if value > 16 * 1024 * 1024 {
            return Err(format!("encoded dep-info {what} is unreasonably large"));
        }
        Ok(value)
    }

    fn string(&mut self, what: &str) -> Result<String, String> {
        let length = self.length(what)?;
        let bytes = self.take(length)?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| format!("encoded dep-info {what} is not UTF-8"))
    }
}

// ---------------------------------------------------------------------------
// Filesystem and path helpers
// ---------------------------------------------------------------------------

fn read_dir_sorted(path: &Path) -> Result<Vec<PathBuf>, io::Error> {
    let mut entries = fs::read_dir(path)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<Vec<_>, _>>()?;
    entries.sort();
    Ok(entries)
}

fn collect_regular_files(path: &Path, output: &mut Vec<PathBuf>) -> Result<(), PlanError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        PlanError::new("io", format!("cannot inspect {}: {error}", path.display()))
    })?;
    if metadata.file_type().is_symlink() {
        return Err(PlanError::new(
            "path",
            format!("unit tree contains a symlink at {}", path.display()),
        ));
    }
    if metadata.is_dir() {
        for entry in read_dir_sorted(path)? {
            collect_regular_files(&entry, output)?;
        }
    } else if metadata.is_file() {
        // Never carry target locks or Cargo ownership tags even if one appears
        // inside a unit directory. They are not unit outputs.
        if !is_volatile_name(path.file_name()) {
            output.push(path.to_path_buf());
        }
    } else {
        return Err(PlanError::new(
            "path",
            format!(
                "unit tree contains a non-regular entry at {}",
                path.display()
            ),
        ));
    }
    Ok(())
}

fn collect_files_with_extension(
    path: &Path,
    extension: &str,
    output: &mut Vec<PathBuf>,
) -> Result<(), PlanError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        PlanError::new("io", format!("cannot inspect {}: {error}", path.display()))
    })?;
    if metadata.file_type().is_symlink() {
        return Err(PlanError::new(
            "path",
            format!("dep-info tree contains a symlink at {}", path.display()),
        ));
    }
    if metadata.is_dir() {
        for entry in read_dir_sorted(path)? {
            collect_files_with_extension(&entry, extension, output)?;
        }
    } else if metadata.is_file()
        && path
            .extension()
            .and_then(|value| value.to_str())
            .is_some_and(|value| value == extension)
    {
        output.push(path.to_path_buf());
    }
    Ok(())
}

/// Resolve a path written in a known coordinate space.
///
/// Relative paths are joined to `root`; absolute paths must already be normal.
/// Any parent/current component is rejected rather than normalized silently.
fn resolve_path(root: &Path, path: &Path) -> Option<PathBuf> {
    let mut output = if path.is_absolute() {
        PathBuf::new()
    } else {
        root.to_path_buf()
    };
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => output.push(prefix.as_os_str()),
            Component::RootDir => output.push(Path::new("/")),
            Component::CurDir | Component::ParentDir => return None,
            Component::Normal(part) => output.push(part),
        }
    }
    Some(output)
}

fn is_unit_hash(hash: &str) -> bool {
    hash.len() == 16 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_volatile_name(name: Option<&std::ffi::OsStr>) -> bool {
    let Some(name) = name.and_then(|name| name.to_str()) else {
        return false;
    };
    matches!(
        name,
        ".cargo-lock" | ".cargo-build-lock" | ".cargo-artifact-lock" | "CACHEDIR.TAG"
    )
}

/// Canonicalize a resolved source set once and fail if any source is not a real
/// regular non-symlink file. This makes raw/internal set comparison identity
/// based, not spelling based, and ensures the later byte comparison and offset
/// planning operate on the same objects.
fn canonicalize_source_set(
    sources: Vec<PathBuf>,
    stale_reason: &'static str,
    failure: &mut Option<(&'static str, String)>,
) -> Vec<PathBuf> {
    let mut canonical = Vec::new();
    for source in sources {
        match fs::symlink_metadata(&source) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {}
            Ok(_) => {
                failure.get_or_insert_with(|| {
                    (
                        REASON_UNVERIFIED,
                        format!(
                            "source {} is not a regular non-symlink file",
                            source.display()
                        ),
                    )
                });
                continue;
            }
            Err(error) => {
                failure.get_or_insert_with(|| {
                    (
                        stale_reason,
                        format!("donor source {} is unavailable: {error}", source.display()),
                    )
                });
                continue;
            }
        }
        match fs::canonicalize(&source) {
            Ok(path) => canonical.push(path),
            Err(error) => {
                failure.get_or_insert_with(|| {
                    (
                        stale_reason,
                        format!("cannot canonicalize source {}: {error}", source.display()),
                    )
                });
            }
        }
    }
    canonical.sort();
    canonical.dedup();
    canonical
}

fn parse_unit_hash_text(text: &str) -> Option<u64> {
    if !is_unit_hash(text) {
        return None;
    }
    let mut bytes = [0_u8; 8];
    let raw = text.as_bytes();
    for (index, byte) in bytes.iter_mut().enumerate() {
        let high = hex_nibble(raw[index * 2])?;
        let low = hex_nibble(raw[index * 2 + 1])?;
        *byte = (high << 4) | low;
    }
    Some(u64::from_le_bytes(bytes))
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn read_limited(path: &Path, limit: u64) -> Result<Vec<u8>, PlanError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        PlanError::new("io", format!("cannot inspect {}: {error}", path.display()))
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(PlanError::new(
            "path",
            format!("{} is not a regular non-symlink file", path.display()),
        ));
    }
    if metadata.len() > limit {
        return Err(PlanError::new(
            "unverified",
            format!(
                "{} exceeds the {} byte evidence limit",
                path.display(),
                limit
            ),
        ));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|error| {
            PlanError::new("io", format!("cannot open {}: {error}", path.display()))
        })?;
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    file.by_ref()
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            PlanError::new("io", format!("cannot read {}: {error}", path.display()))
        })?;
    if bytes.len() as u64 > limit {
        return Err(PlanError::new(
            "unverified",
            format!("{} grew beyond the evidence limit", path.display()),
        ));
    }
    Ok(bytes)
}

fn same_file_bytes(left: &Path, right: &Path) -> io::Result<bool> {
    let left_meta = fs::symlink_metadata(left)?;
    let right_meta = fs::symlink_metadata(right)?;
    if left_meta.file_type().is_symlink()
        || right_meta.file_type().is_symlink()
        || !left_meta.is_file()
        || !right_meta.is_file()
    {
        return Ok(false);
    }
    if left_meta.len() != right_meta.len() {
        return Ok(false);
    }
    let mut left_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(left)?;
    let mut right_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(right)?;
    let mut left_buffer = [0_u8; 64 * 1024];
    let mut right_buffer = [0_u8; 64 * 1024];
    loop {
        let left_read = read_chunk(&mut left_file, &mut left_buffer)?;
        let right_read = read_chunk(&mut right_file, &mut right_buffer)?;
        if left_read != right_read {
            return Ok(false);
        }
        if left_read == 0 {
            return Ok(true);
        }
        if left_buffer[..left_read] != right_buffer[..right_read] {
            return Ok(false);
        }
    }
}

fn read_chunk(file: &mut std::fs::File, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match file.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

fn recipient_source_path(
    donor_worktree: &Path,
    recipient_worktree: &Path,
    donor_target: &Path,
    source: &Path,
) -> Result<PathBuf, PlanError> {
    if source.starts_with(donor_target) {
        return Err(PlanError::new(
            REASON_NATIVE_INPUT,
            format!(
                "source {} is a generated target path, not a checked-in input",
                source.display()
            ),
        ));
    }
    let canonical = fs::canonicalize(source).map_err(|error| {
        PlanError::new(
            REASON_STALE_SOURCE,
            format!(
                "cannot canonicalize donor source {}: {error}",
                source.display()
            ),
        )
    })?;
    if canonical.starts_with(donor_target) {
        return Err(PlanError::new(
            REASON_NATIVE_INPUT,
            format!(
                "source {} canonicalizes under the donor target; generated inputs are rejected",
                canonical.display()
            ),
        ));
    }
    if canonical.starts_with(donor_worktree) {
        let relative = canonical
            .strip_prefix(donor_worktree)
            .expect("checked above");
        return Ok(recipient_worktree.join(relative));
    }
    if canonical.starts_with(recipient_worktree) {
        return Err(PlanError::new(
            REASON_CHANGED_SOURCE,
            format!(
                "donor source {} already resolves under the recipient worktree",
                canonical.display()
            ),
        ));
    }
    Ok(canonical)
}

/// Compare an uplift path with the unit's internal outputs without guessing
/// bytes. A copy preserves size and mtime on macOS; a hardlink shares the
/// inode on Linux. If several internal files are indistinguishable by that
/// evidence, stream-compare the ambiguous pair before accepting it.
fn uplift_matches_internal(path: &Path, files: &[PathBuf]) -> Result<bool, PlanError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        PlanError::new(
            "io",
            format!("cannot inspect uplift {}: {error}", path.display()),
        )
    })?;
    let modified = metadata.modified().ok();
    let mut matches = Vec::new();
    for file in files {
        let file_metadata = fs::symlink_metadata(file).map_err(|error| {
            PlanError::new(
                "io",
                format!("cannot inspect output {}: {error}", file.display()),
            )
        })?;
        if file_metadata.is_file()
            && file_metadata.len() == metadata.len()
            && file_metadata.modified().ok() == modified
        {
            if file_metadata.dev() == metadata.dev() && file_metadata.ino() == metadata.ino() {
                return Ok(true);
            }
            matches.push(file);
        }
    }
    match matches.as_slice() {
        [] => Ok(false),
        [only] => same_file_bytes(only, path)
            .map_err(|error| PlanError::new("io", format!("cannot compare uplift bytes: {error}"))),
        _ => {
            for candidate in matches {
                if same_file_bytes(candidate, path).map_err(|error| {
                    PlanError::new("io", format!("cannot compare uplift bytes: {error}"))
                })? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
    }
}

/// Resolve uplift path conflicts between multiple units of one package.
///
/// The winner is the unit whose internal output matches the uplift bytes. Any
/// other unit loses its uplift and is excluded; a path claimed by two winners
/// is ambiguous and both lose.
fn resolve_uplift_conflicts(units: &[UnitDraft], excluded: &mut BTreeMap<usize, ExcludedMember>) {
    let mut claims: BTreeMap<PathBuf, Vec<usize>> = BTreeMap::new();
    for (index, unit) in units.iter().enumerate() {
        if excluded.contains_key(&index) || unit.origin != PackageOrigin::LocalPath {
            continue;
        }
        for uplift in &unit.uplift {
            claims.entry(uplift.clone()).or_default().push(index);
        }
    }
    for (path, owners) in claims {
        if owners.len() <= 1 {
            continue;
        }
        let matching: Vec<usize> = owners
            .iter()
            .copied()
            .filter(|index| uplift_matches_internal(&path, &units[*index].files).unwrap_or(false))
            .collect();
        if matching.len() != 1 {
            for index in owners {
                let unit = &units[index];
                excluded.entry(index).or_insert_with(|| ExcludedMember {
                    package: unit.package.clone(),
                    unit_hash: unit.hash.clone(),
                    reason: REASON_UNVERIFIED,
                    detail: format!(
                        "uplift path {} is ambiguously claimed by several units",
                        path.display()
                    ),
                });
            }
            continue;
        }
        let winner = matching[0];
        for index in owners {
            if index == winner {
                continue;
            }
            let unit = &units[index];
            excluded.entry(index).or_insert_with(|| ExcludedMember {
                package: unit.package.clone(),
                unit_hash: unit.hash.clone(),
                reason: REASON_UNVERIFIED,
                detail: format!(
                    "uplift path {} belongs to another unit; this unit has no matching uplift",
                    path.display()
                ),
            });
        }
    }
}

fn forbidden_env_name(name: &str) -> bool {
    PATH_ENV_NAMES.contains(&name)
        || PATH_ENV_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

fn safe_env_name(name: &str) -> bool {
    SAFE_METADATA_ENV_NAMES.contains(&name) || name.starts_with(SAFE_METADATA_ENV_PREFIX)
}

fn dependency_cycles(edges: &[Vec<usize>]) -> Vec<Vec<usize>> {
    // Tarjan SCC over the observed graph. A self-loop is also a cycle.
    let count = edges.len();
    let mut index = 0_usize;
    let mut indices = vec![None; count];
    let mut low = vec![0_usize; count];
    let mut on_stack = vec![false; count];
    let mut stack = Vec::new();
    let mut cycles = Vec::new();
    #[allow(clippy::too_many_arguments)]
    fn strong_connect(
        node: usize,
        edges: &[Vec<usize>],
        index: &mut usize,
        indices: &mut [Option<usize>],
        low: &mut [usize],
        on_stack: &mut [bool],
        stack: &mut Vec<usize>,
        cycles: &mut Vec<Vec<usize>>,
    ) {
        indices[node] = Some(*index);
        low[node] = *index;
        *index += 1;
        stack.push(node);
        on_stack[node] = true;
        for &dependency in &edges[node] {
            if indices[dependency].is_none() {
                strong_connect(
                    dependency, edges, index, indices, low, on_stack, stack, cycles,
                );
                low[node] = low[node].min(low[dependency]);
            } else if on_stack[dependency] {
                low[node] = low[node].min(indices[dependency].expect("visited"));
            }
        }
        if low[node] == indices[node].expect("visited") {
            let mut component = Vec::new();
            while let Some(member) = stack.pop() {
                on_stack[member] = false;
                component.push(member);
                if member == node {
                    break;
                }
            }
            let self_edge = component.len() == 1 && edges[node].contains(&node);
            if component.len() > 1 || self_edge {
                component.sort_unstable();
                cycles.push(component);
            }
        }
    }
    for node in 0..count {
        if indices[node].is_none() {
            strong_connect(
                node,
                edges,
                &mut index,
                &mut indices,
                &mut low,
                &mut on_stack,
                &mut stack,
                &mut cycles,
            );
        }
    }
    cycles
}

// ---------------------------------------------------------------------------
// Timestamp seam
// ---------------------------------------------------------------------------

impl TimestampSeam for UniformOffset {
    fn assign(&self, staged: &[StagedArtifact]) -> io::Result<Tick> {
        let mut max = i128::MIN;
        for artifact in staged {
            let current = identity_of(&artifact.staged).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    identity_message("staged clone", &artifact.staged, error),
                )
            })?;
            if !artifact.identity.same_object(&current) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "staged clone {} changed before timestamp assignment",
                        artifact.staged.display()
                    ),
                ));
            }
            let moved = artifact
                .identity
                .mtime_ns
                .checked_add(self.offset_ns)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "timestamp offset overflowed".to_owned(),
                    )
                })?;
            if moved < 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "timestamp offset moved a file before the Unix epoch".to_owned(),
                ));
            }
            if self.offset_ns != 0 {
                let time = time_from_ns(moved).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "timestamp offset is not representable".to_owned(),
                    )
                })?;
                let file = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&artifact.staged)?;
                file.set_times(FileTimes::new().set_modified(time))?;
                let after = identity_of(&artifact.staged).map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        identity_message("shifted clone", &artifact.staged, error),
                    )
                })?;
                if !after.same_object(&current) || after.mtime_ns != moved {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "staged clone {} did not accept the planned timestamp",
                            artifact.staged.display()
                        ),
                    ));
                }
            }
            max = max.max(moved);
        }
        if max == i128::MIN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no staged files received a timestamp",
            ));
        }
        if max > self.planned_max_mtime_ns {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "assigned mtime {max} exceeds the planned maximum {}",
                    self.planned_max_mtime_ns
                ),
            ));
        }
        Ok(Tick::from_unix_nanos(max))
    }
}

fn identity_message(role: &str, path: &Path, error: IdentityError) -> String {
    format!("cannot identify {role} {}: {error}", path.display())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use tempfile::TempDir;

    #[test]
    fn raw_dep_info_parser_keeps_paths_and_env_separate() {
        let bytes = br#"/ws/target/debug/build/demo/0123456789abcdef/out/demo.d: crate/src/lib.rs

/ws/target/debug/build/demo/0123456789abcdef/out/libdemo-0123456789abcdef.rlib: crate/src/lib.rs

crate/src/lib.rs:

# env-dep:CARGO_PKG_VERSION=1.2.3
# env-dep:UNSET_VALUE
"#;
        let parsed = parse_rustc_dep_info(bytes).expect("valid rustc dep-info");
        assert_eq!(parsed.sources, vec![PathBuf::from("crate/src/lib.rs")]);
        assert_eq!(parsed.targets.len(), 2);
        assert_eq!(
            parsed.env,
            vec![
                RawEnv {
                    name: "CARGO_PKG_VERSION".to_owned(),
                    value: Some("1.2.3".to_owned()),
                },
                RawEnv {
                    name: "UNSET_VALUE".to_owned(),
                    value: None,
                },
            ]
        );
    }

    #[test]
    fn raw_dep_info_parser_rejects_a_split_or_ambiguous_rule() {
        let indented = b"target: one\n  two\n";
        assert!(parse_rustc_dep_info(indented).is_err());
        let disagreeing = b"a: one\nb: two\n";
        assert!(parse_rustc_dep_info(disagreeing).is_err());
        let missing_phony = b"a: one\n";
        assert!(parse_rustc_dep_info(missing_phony).is_err());
    }

    #[test]
    fn encoded_dep_info_round_trips_the_three_path_types() {
        let bytes = test_encoded_dep_info(
            &[
                (0, "src/lib.rs"),
                (1, "debug/build/demo/0123456789abcdef/out/demo.d"),
                (2, "crate/src/lib.rs"),
            ],
            &[("CARGO_PKG_VERSION", Some("1.2.3")), ("UNSET", None)],
        );
        let decoded = decode_encoded_dep_info(&bytes).expect("decodes");
        assert_eq!(decoded.files.len(), 3);
        assert_eq!(decoded.files[0], (0, PathBuf::from("src/lib.rs")));
        assert_eq!(decoded.files[1].0, 1);
        assert_eq!(decoded.files[2].0, 2);
        assert_eq!(
            decoded.env,
            vec![
                ("CARGO_PKG_VERSION".to_owned(), Some("1.2.3".to_owned())),
                ("UNSET".to_owned(), None),
            ]
        );

        let mut truncated = bytes.clone();
        truncated.pop();
        assert!(decode_encoded_dep_info(&truncated).is_err());
        let mut content_checksum = bytes;
        // The checksum flag is the byte after the first path. Flip it to
        // exercise the fail-closed path.
        let first_path_len =
            u32::from_le_bytes(content_checksum[7..11].try_into().unwrap()) as usize;
        let flag = 11 + first_path_len;
        content_checksum[flag] = 1;
        assert!(decode_encoded_dep_info(&content_checksum).is_err());
    }

    #[test]
    fn workspace_and_package_roots_are_not_interchangeable() {
        let workspace = Path::new("/ws");
        let package = Path::new("/ws/crate");
        assert_eq!(
            resolve_path(workspace, Path::new("crate/src/lib.rs")),
            Some(PathBuf::from("/ws/crate/src/lib.rs"))
        );
        assert_eq!(
            resolve_path(package, Path::new("src/lib.rs")),
            Some(PathBuf::from("/ws/crate/src/lib.rs"))
        );
        // The same relative spelling under the wrong coordinate space is a
        // different file; the planner must never silently substitute one.
        assert_ne!(
            resolve_path(workspace, Path::new("src/lib.rs")),
            resolve_path(package, Path::new("src/lib.rs"))
        );
        assert_eq!(resolve_path(workspace, Path::new("../escape")), None);
    }

    #[test]
    fn path_env_classifier_rejects_the_four_cargo_names_and_prefix() {
        for name in [
            "OUT_DIR",
            "CARGO_MANIFEST_DIR",
            "CARGO_MANIFEST_PATH",
            "CARGO",
        ] {
            assert!(forbidden_env_name(name), "{name} must be rejected");
        }
        assert!(forbidden_env_name("CARGO_BIN_EXE_demo"));
        assert!(!forbidden_env_name("CARGO_PKG_VERSION"));
        assert!(safe_env_name("CARGO_PKG_VERSION"));
        assert!(safe_env_name("CARGO_PKG_LICENSE_FILE"));
        assert!(safe_env_name("CARGO_CRATE_NAME"));
        assert!(!safe_env_name("LEPTOS_ENV"));
    }

    #[test]
    fn invalid_or_legacy_layout_is_rejected_before_planning() {
        let dir = TempDir::new().unwrap();
        let profile = dir.path();
        fs::create_dir_all(profile.join("deps")).unwrap();
        let error = reject_legacy_layout(profile).unwrap_err();
        assert_eq!(error.kind(), "layout");
    }

    #[test]
    fn plan_requires_an_absent_recipient_target() {
        let dir = TempDir::new().unwrap();
        let donor = dir.path().join("donor");
        let recipient = dir.path().join("recipient");
        fs::create_dir_all(donor.join("target")).unwrap();
        fs::create_dir_all(recipient.join("target")).unwrap();
        let metadata = CargoMetadata {
            workspace_root: donor.clone(),
            target_directory: donor.join("target"),
            workspace_members: Vec::new(),
            packages: Vec::new(),
        };
        let error = plan_existing_cache(&donor, &recipient, "debug", &metadata).unwrap_err();
        assert_eq!(error.kind(), "usage");
    }

    #[test]
    fn package_facts_reject_build_script_proc_macro_and_native_links() {
        let root = PathBuf::from("/fixture/pkg");
        let unit = UnitDraft {
            package: "pkg".to_owned(),
            hash: "0123456789abcdef".to_owned(),
            origin: PackageOrigin::LocalPath,
            requires_uplift: false,
            files: Vec::new(),
            uplift: Vec::new(),
            own_hash: Some(0),
            dep_hashes: Vec::new(),
            invoked_mtime: None,
            sources: Vec::new(),
            failure: None,
        };
        let facts = |build_script, proc_macro, native_links| PackageFacts {
            root: root.clone(),
            origin: PackageOrigin::LocalPath,
            build_script,
            proc_macro,
            native_links,
        };
        let mut packages = BTreeMap::new();
        packages.insert("pkg".to_owned(), Some(facts(true, false, false)));
        assert_eq!(
            unit.classification_failure(&packages).expect("rejected").0,
            REASON_BUILD_SCRIPT
        );
        packages.insert("pkg".to_owned(), Some(facts(false, true, false)));
        assert_eq!(
            unit.classification_failure(&packages).expect("rejected").0,
            REASON_PROC_MACRO
        );
        packages.insert("pkg".to_owned(), Some(facts(false, false, true)));
        assert_eq!(
            unit.classification_failure(&packages).expect("rejected").0,
            REASON_NATIVE_INPUT
        );
        packages.insert("pkg".to_owned(), Some(facts(false, false, false)));
        assert!(unit.classification_failure(&packages).is_none());
    }

    #[test]
    fn external_proc_macro_is_opaque_and_does_not_block_a_local_consumer() {
        let external = UnitDraft {
            package: "leptos_macro".to_owned(),
            hash: "aaaaaaaaaaaaaaaa".to_owned(),
            origin: PackageOrigin::Registry,
            requires_uplift: false,
            files: Vec::new(),
            uplift: Vec::new(),
            own_hash: Some(1),
            dep_hashes: Vec::new(),
            invoked_mtime: None,
            sources: Vec::new(),
            failure: None,
        };
        let consumer = UnitDraft {
            package: "local-app".to_owned(),
            hash: "bbbbbbbbbbbbbbbb".to_owned(),
            origin: PackageOrigin::LocalPath,
            requires_uplift: false,
            files: Vec::new(),
            uplift: Vec::new(),
            own_hash: Some(2),
            dep_hashes: vec![1],
            invoked_mtime: None,
            sources: Vec::new(),
            failure: None,
        };
        let packages = BTreeMap::from([(
            "leptos_macro".to_owned(),
            Some(PackageFacts {
                root: PathBuf::from("/registry/leptos_macro"),
                origin: PackageOrigin::Registry,
                build_script: false,
                proc_macro: true,
                native_links: false,
            }),
        )]);
        assert!(
            external.classification_failure(&packages).is_none(),
            "registry proc-macros are opaque terminal endpoints"
        );
        // Simulate a local exclusion on the external unit itself; propagation
        // must not follow that edge into the local consumer.
        let units = vec![consumer, external];
        let edges = vec![vec![1], Vec::new()];
        let mut excluded = BTreeMap::from([(
            1,
            ExcludedMember {
                package: "leptos_macro".to_owned(),
                unit_hash: "aaaaaaaaaaaaaaaa".to_owned(),
                reason: REASON_PROC_MACRO,
                detail: "opaque external".to_owned(),
            },
        )]);
        propagate_rejections(&units, &edges, &mut excluded);
        assert!(
            !excluded.contains_key(&0),
            "a locally excluded external must not propagate to its local consumer"
        );
    }

    #[test]
    fn uniform_offset_is_strict_and_refuses_future_mtimes() {
        // Already later than every source: no shift.
        assert_eq!(plan_offset(10, 20, 30, 100).unwrap(), (0, 30));
        // Equal source and earliest file: exactly +1 ns.
        assert_eq!(plan_offset(20, 20, 30, 100).unwrap(), (1, 31));
        // One common offset preserves the file range.
        assert_eq!(plan_offset(25, 20, 30, 100).unwrap(), (6, 36));
        // The shifted maximum must be strictly before the planning clock.
        assert_eq!(plan_offset(25, 20, 30, 36).unwrap_err().kind(), "timestamp");
        assert_eq!(plan_offset(25, 20, 30, 37).unwrap(), (6, 36));
    }

    #[cfg(target_os = "macos")]
    mod real_cargo {
        use super::*;

        const BUILD_ENV: [&str; 10] = [
            "CARGO_TARGET_DIR",
            "CARGO_BUILD_BUILD_DIR",
            "CARGO_BUILD_TARGET_DIR",
            "CARGO_BUILD_TARGET",
            "RUSTC_WRAPPER",
            "RUSTC_WORKSPACE_WRAPPER",
            "RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
            "CARGO_INCREMENTAL",
            "RUSTDOCFLAGS",
        ];

        fn cargo_1_100_1() -> Option<PathBuf> {
            let mut candidates = Vec::new();
            for key in ["FERUN_TEST_CARGO", "FERUN_FIXTURE_MODERN_CARGO", "CARGO"] {
                if let Some(path) = std::env::var_os(key) {
                    candidates.push(PathBuf::from(path));
                }
            }
            if let Some(path) = find_on_path("cargo") {
                candidates.push(path);
            }
            let rustup = std::env::var_os("RUSTUP_HOME")
                .map(PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".rustup"))
                });
            if let Some(rustup) = rustup
                && let Ok(entries) = fs::read_dir(rustup.join("toolchains"))
            {
                for entry in entries.flatten() {
                    if entry.file_name().to_string_lossy().starts_with("1.100.1") {
                        let cargo = entry.path().join("bin/cargo");
                        if cargo.is_file() {
                            candidates.push(cargo);
                        }
                    }
                }
            }
            candidates.sort();
            candidates.dedup();
            for candidate in candidates {
                if !candidate.is_absolute() || !candidate.is_file() {
                    continue;
                }
                let output = Command::new(&candidate).arg("--version").output().ok()?;
                if output.status.success()
                    && String::from_utf8_lossy(&output.stdout).starts_with("cargo 1.100.1 ")
                {
                    eprintln!("using Cargo 1.100.1 at {}", candidate.display());
                    return Some(candidate);
                }
            }
            None
        }

        fn find_on_path(name: &str) -> Option<PathBuf> {
            let path = std::env::var_os("PATH")?;
            std::env::split_paths(&path)
                .map(|directory| directory.join(name))
                .find(|candidate| candidate.is_file())
        }

        fn command(cargo: &Path, cwd: &Path) -> Command {
            let mut command = Command::new(cargo);
            command.current_dir(cwd);
            for key in BUILD_ENV {
                command.env_remove(key);
            }
            command
        }

        fn write_fixture(root: &Path, mode: FixtureMode) -> io::Result<()> {
            fs::create_dir_all(root.join("app/src"))?;
            fs::create_dir_all(root.join("vendor/or_poisoned/src"))?;
            fs::write(
                root.join("Cargo.toml"),
                "[workspace]\nmembers = [\"app\"]\nexclude = [\"vendor\"]\nresolver = \"3\"\n",
            )?;
            fs::write(
                root.join("app/Cargo.toml"),
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
                 [dependencies]\nor_poisoned = { path = \"../vendor/or_poisoned\" }\n",
            )?;
            let main = match mode {
                FixtureMode::Pure => {
                    "fn main() { println!(\"{}\", or_poisoned::poison()); }\n".to_owned()
                }
                FixtureMode::EnvPath => {
                    "fn main() { println!(\"{}\", or_poisoned::poison()); }\n".to_owned()
                }
                FixtureMode::BuildScript => {
                    "fn main() { println!(\"{}\", or_poisoned::poison()); }\n".to_owned()
                }
            };
            fs::write(root.join("app/src/main.rs"), main)?;
            let (manifest, source, build) = match mode {
                FixtureMode::Pure => (
                    "[package]\nname = \"or_poisoned\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"
                        .to_owned(),
                    "pub fn poison() -> bool { false }\n".to_owned(),
                    None,
                ),
                FixtureMode::EnvPath => (
                    "[package]\nname = \"or_poisoned\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"
                        .to_owned(),
                    "pub fn poison() -> &'static str { env!(\"CARGO_MANIFEST_DIR\") }\n".to_owned(),
                    None,
                ),
                FixtureMode::BuildScript => (
                    "[package]\nname = \"or_poisoned\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\
                     build = \"build.rs\"\n"
                        .to_owned(),
                    "pub fn poison() -> &'static str { env!(\"LEAF_GEN\") }\n".to_owned(),
                    Some("fn main() { println!(\"cargo:rustc-env=LEAF_GEN=ok\"); }\n".to_owned()),
                ),
            };
            fs::write(root.join("vendor/or_poisoned/Cargo.toml"), manifest)?;
            fs::write(root.join("vendor/or_poisoned/src/lib.rs"), source)?;
            if let Some(build) = build {
                fs::write(root.join("vendor/or_poisoned/build.rs"), build)?;
            }
            Ok(())
        }

        /// Mimic the hosted regression: a lib root package, one pure workspace
        /// member, and one nonmember local path package that embeds
        /// `CARGO_MANIFEST_DIR`. `cargo build -p app` does not uplift dependency
        /// rlibs, which is the important variant for the real trial.
        fn write_hosted_like_fixture(root: &Path) -> io::Result<()> {
            for relative in ["src", "leaf/src", "env-probe/src"] {
                fs::create_dir_all(root.join(relative))?;
            }
            fs::write(
                root.join("Cargo.toml"),
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 publish = false\n\n[workspace]\nmembers = [\"leaf\"]\nexclude = [\"env-probe\"]\n\
                 resolver = \"2\"\n\n[dependencies]\nleaf = { path = \"leaf\" }\n\
                 env-probe = { path = \"env-probe\" }\n",
            )?;
            fs::write(
                root.join("src/lib.rs"),
                "pub fn leaf_value() -> u32 { leaf::PURE_LEAF }\n\
                 pub fn env_probe_manifest_dir() -> &'static str { env_probe::manifest_dir() }\n",
            )?;
            fs::write(
                root.join("leaf/Cargo.toml"),
                "[package]\nname = \"leaf\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 publish = false\n",
            )?;
            fs::write(
                root.join("leaf/src/lib.rs"),
                "pub const PURE_LEAF: u32 = 7;\n",
            )?;
            fs::write(
                root.join("env-probe/Cargo.toml"),
                "[package]\nname = \"env-probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 publish = false\n",
            )?;
            fs::write(
                root.join("env-probe/src/lib.rs"),
                "pub fn manifest_dir() -> &'static str { env!(\"CARGO_MANIFEST_DIR\") }\n",
            )?;
            Ok(())
        }

        #[derive(Clone, Copy)]
        enum FixtureMode {
            Pure,
            EnvPath,
            BuildScript,
        }

        fn build_donor(cargo: &Path, donor: &Path) -> io::Result<()> {
            let output = command(cargo, donor)
                .args(["build", "--offline"])
                .output()?;
            if !output.status.success() {
                return Err(io::Error::other(format!(
                    "donor build failed: status={:?} stdout={} stderr={}",
                    output.status.code(),
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                )));
            }
            Ok(())
        }

        fn metadata(cargo: &Path, donor: &Path) -> CargoMetadata {
            let output = command(cargo, donor)
                .args(["metadata", "--offline", "--locked", "--format-version", "1"])
                .output()
                .expect("metadata runs");
            assert!(
                output.status.success(),
                "metadata failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            parse_cargo_metadata(&output.stdout).expect("metadata parses")
        }

        fn copy_without_target(from: &Path, to: &Path) -> io::Result<()> {
            fs::create_dir_all(to)?;
            let mut entries = fs::read_dir(from)?
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<Result<Vec<_>, _>>()?;
            entries.sort();
            for entry in entries {
                let name = entry.file_name().expect("entry name");
                if name == "target" {
                    continue;
                }
                let destination = to.join(name);
                let metadata = fs::symlink_metadata(entry.as_path())?;
                if metadata.file_type().is_symlink() {
                    return Err(io::Error::other("fixture unexpectedly contains a symlink"));
                }
                if metadata.is_dir() {
                    copy_without_target(&entry, &destination)?;
                } else if metadata.is_file() {
                    fs::copy(&entry, &destination)?;
                    let mtime = metadata.modified()?;
                    let file = OpenOptions::new().read(true).open(&destination)?;
                    file.set_times(FileTimes::new().set_modified(mtime))?;
                }
            }
            Ok(())
        }

        fn set_mtime(path: &Path, nanos: i128) {
            let time = time_from_ns(nanos).expect("representable mtime");
            let file = OpenOptions::new()
                .read(true)
                .open(path)
                .expect("open for mtime");
            file.set_times(FileTimes::new().set_modified(time))
                .expect("set mtime");
        }

        fn min_unit_mtime(target: &Path) -> i128 {
            let mut minimum = None;
            let build = target.join("debug/build");
            let mut stack = vec![build];
            while let Some(path) = stack.pop() {
                let Ok(entries) = fs::read_dir(&path) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let path = entry.path();
                    let Ok(metadata) = fs::symlink_metadata(&path) else {
                        continue;
                    };
                    if metadata.is_dir() {
                        stack.push(path);
                    } else if metadata.is_file() {
                        let mtime = mtime_ns(&metadata).expect("mtime");
                        minimum = Some(minimum.map_or(mtime, |value: i128| value.min(mtime)));
                    }
                }
            }
            minimum.expect("fixture has modern unit files")
        }

        fn set_tree_mtime(path: &Path, nanos: i128) {
            let Ok(entries) = fs::read_dir(path) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let Ok(metadata) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if metadata.is_dir() {
                    set_tree_mtime(&path, nanos);
                } else if metadata.is_file() {
                    set_mtime(&path, nanos);
                }
            }
        }

        fn plan_for(cargo: &Path, donor: &Path, recipient: &Path) -> (CargoMetadata, MemberPlan) {
            let metadata = metadata(cargo, donor);
            let plan = plan_existing_cache(donor, recipient, "debug", &metadata)
                .expect("planning succeeds");
            (metadata, plan)
        }

        #[test]
        fn modern_whole_units_seed_and_real_cargo_reports_the_leaf_fresh() {
            let Some(cargo) = cargo_1_100_1() else {
                eprintln!("skipping: no Cargo 1.100.1 available");
                return;
            };
            let temp = TempDir::new().unwrap();
            let donor = temp.path().join("donor");
            let recipient = temp.path().join("recipient");
            fs::create_dir_all(&donor).unwrap();
            fs::create_dir_all(&recipient).unwrap();
            write_fixture(&donor, FixtureMode::Pure).unwrap();
            build_donor(&cargo, &donor).unwrap();

            // Copy the source tree without the donor target. Fresh copy mtimes
            // would sit in the middle of the donor build; pin them below the
            // earliest unit file so the required offset is positive but tiny.
            copy_without_target(&donor, &recipient).unwrap();
            let minimum = min_unit_mtime(&donor.join("target"));
            set_tree_mtime(&recipient, minimum);

            let (_, plan) = plan_for(&cargo, &donor, &recipient);
            assert_eq!(plan.admitted.len(), 2, "{:?}", plan.excluded);
            assert!(plan.excluded.is_empty(), "{:?}", plan.excluded);
            assert!(
                plan.offset_ns > 0,
                "recipient sources are not older than every admitted file"
            );
            assert!(plan.timestamps.planned_max_mtime_ns() < now_ns());
            let planned_offset = plan.offset_ns;

            let seed_plan = plan.plan.as_ref().expect("a non-empty plan");
            let donor_target = donor.join("target");
            assert!(
                fs::symlink_metadata(recipient.join("target")).is_err(),
                "the staging destination must still be absent before staging"
            );

            let published = stage_member_seed(&plan).expect("member seed publishes");
            assert_eq!(
                published.target,
                fs::canonicalize(recipient.join("target")).unwrap()
            );
            for artifact in seed_plan.artifacts() {
                let relative = artifact.relative();
                let donor_path = donor_target.join(relative);
                let recipient_path = recipient.join("target").join(relative);
                assert_eq!(
                    fs::read(&donor_path).unwrap(),
                    fs::read(&recipient_path).unwrap(),
                    "staged bytes differ for {}",
                    relative.display()
                );
                let donor_mtime = mtime_ns(&fs::symlink_metadata(&donor_path).unwrap()).unwrap();
                let recipient_mtime =
                    mtime_ns(&fs::symlink_metadata(&recipient_path).unwrap()).unwrap();
                assert_eq!(recipient_mtime, donor_mtime + planned_offset);
                assert!(
                    recipient_mtime > minimum,
                    "every staged file must be strictly later than recipient sources"
                );
            }
            assert!(fs::symlink_metadata(recipient.join("target/debug/.cargo-lock")).is_err());
            assert!(fs::symlink_metadata(recipient.join("target/debug/deps")).is_err());
            assert!(fs::symlink_metadata(recipient.join("target/debug/.fingerprint")).is_err());

            let output = command(&cargo, &recipient)
                .args(["build", "--offline", "--locked", "--message-format=json"])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "recipient build failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let mut seen = false;
            let mut app_fresh = None;
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
                    continue;
                };
                if value.get("reason").and_then(serde_json::Value::as_str)
                    != Some("compiler-artifact")
                {
                    continue;
                }
                let package = value
                    .get("package_id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default();
                let target_name = value
                    .get("target")
                    .and_then(|target| target.get("name"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default();
                let fresh = value
                    .get("fresh")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                if target_name == "or_poisoned" || package.contains("or_poisoned") {
                    assert!(fresh, "the seeded leaf must be Fresh");
                    seen = true;
                }
                if target_name == "app" {
                    app_fresh = Some(fresh);
                }
            }
            assert!(
                seen,
                "recipient Cargo did not report the pure leaf artifact"
            );
            assert_eq!(
                app_fresh,
                Some(true),
                "the same-commit app must remain Fresh"
            );

            // Negative: a donor source newer than its dep-info anchor must be
            // refused as stale instead of being called fresh by mtime sleight.
            fs::remove_dir_all(recipient.join("target")).unwrap();
            let original_source = donor.join("vendor/or_poisoned/src/lib.rs");
            let original_mtime =
                mtime_ns(&fs::symlink_metadata(&original_source).unwrap()).unwrap();
            set_mtime(&original_source, now_ns());
            let (_, stale) = plan_for(&cargo, &donor, &recipient);
            assert!(stale.plan.is_none());
            assert!(stale.admitted.is_empty());
            assert!(
                stale
                    .excluded
                    .iter()
                    .any(|member| member.package == "or_poisoned"
                        && member.reason == REASON_STALE_SOURCE),
                "{:?}",
                stale.excluded
            );
            assert!(
                stale.excluded.iter().any(|member| member.package == "app"
                    && member.reason == REASON_UNRESOLVED_DEPENDENCY),
                "{:?}",
                stale.excluded
            );

            // Negative: same commit mtime, different recipient bytes, must be
            // changed-source even when the mtime ordering is perfectly fresh.
            set_mtime(&original_source, original_mtime);
            fs::write(
                recipient.join("vendor/or_poisoned/src/lib.rs"),
                b"pub fn poison() -> bool { true }\n",
            )
            .unwrap();
            set_mtime(&recipient.join("vendor/or_poisoned/src/lib.rs"), minimum);
            let (_, changed) = plan_for(&cargo, &donor, &recipient);
            assert!(changed.plan.is_none());
            assert!(
                changed
                    .excluded
                    .iter()
                    .any(|member| member.package == "or_poisoned"
                        && member.reason == REASON_CHANGED_SOURCE),
                "{:?}",
                changed.excluded
            );
        }

        #[test]
        fn path_environment_value_is_rejected_with_its_consumer() {
            let Some(cargo) = cargo_1_100_1() else {
                eprintln!("skipping: no Cargo 1.100.1 available");
                return;
            };
            let temp = TempDir::new().unwrap();
            let donor = temp.path().join("donor");
            let recipient = temp.path().join("recipient");
            fs::create_dir_all(&donor).unwrap();
            fs::create_dir_all(&recipient).unwrap();
            write_fixture(&donor, FixtureMode::EnvPath).unwrap();
            build_donor(&cargo, &donor).unwrap();
            copy_without_target(&donor, &recipient).unwrap();
            set_tree_mtime(&recipient, min_unit_mtime(&donor.join("target")));

            let (_, plan) = plan_for(&cargo, &donor, &recipient);
            assert!(plan.plan.is_none());
            assert!(plan.admitted.is_empty());
            let leaf = plan
                .excluded
                .iter()
                .find(|member| member.package == "or_poisoned")
                .expect("leaf is reported");
            assert_eq!(leaf.reason, REASON_ENV_PATH, "{leaf:?}");
            let consumer = plan
                .excluded
                .iter()
                .find(|member| member.package == "app")
                .expect("consumer is reported");
            assert_eq!(
                consumer.reason, REASON_UNRESOLVED_DEPENDENCY,
                "{consumer:?}"
            );
        }

        #[test]
        fn build_script_is_rejected_with_its_consumer() {
            let Some(cargo) = cargo_1_100_1() else {
                eprintln!("skipping: no Cargo 1.100.1 available");
                return;
            };
            let temp = TempDir::new().unwrap();
            let donor = temp.path().join("donor");
            let recipient = temp.path().join("recipient");
            fs::create_dir_all(&donor).unwrap();
            fs::create_dir_all(&recipient).unwrap();
            write_fixture(&donor, FixtureMode::BuildScript).unwrap();
            build_donor(&cargo, &donor).unwrap();
            copy_without_target(&donor, &recipient).unwrap();
            set_tree_mtime(&recipient, min_unit_mtime(&donor.join("target")));

            let (_, plan) = plan_for(&cargo, &donor, &recipient);
            assert!(plan.plan.is_none());
            assert!(plan.admitted.is_empty());
            assert!(
                plan.excluded
                    .iter()
                    .any(|member| member.package == "or_poisoned"
                        && member.reason == REASON_BUILD_SCRIPT),
                "{:?}",
                plan.excluded
            );
            assert!(
                plan.excluded.iter().any(|member| member.package == "app"
                    && member.reason == REASON_UNRESOLVED_DEPENDENCY),
                "{:?}",
                plan.excluded
            );
        }

        /// The hosted fixture shape: `cargo build -p app` where `app` is a lib
        /// and `leaf` is a workspace member used only as a dependency. Cargo
        /// 1.100.1 does not uplift a dependency's rlib in this shape, so the
        /// planner must admit the internal whole unit without inventing an
        /// uplift alias.
        #[test]
        fn dependency_whole_unit_without_uplift_is_fresh() {
            let Some(cargo) = cargo_1_100_1() else {
                eprintln!("skipping: no Cargo 1.100.1 available");
                return;
            };
            let temp = TempDir::new().unwrap();
            let donor = temp.path().join("donor");
            let recipient = temp.path().join("recipient");
            fs::create_dir_all(&donor).unwrap();
            fs::create_dir_all(&recipient).unwrap();
            write_hosted_like_fixture(&donor).unwrap();
            let output = command(&cargo, &donor)
                .args(["build", "-p", "app", "--offline"])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "donor build failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                fs::symlink_metadata(donor.join("target/debug/libleaf.rlib")).is_err(),
                "this fixture is only meaningful when Cargo does not uplift the dependency rlib"
            );
            copy_without_target(&donor, &recipient).unwrap();
            set_tree_mtime(&recipient, min_unit_mtime(&donor.join("target")));

            let (_, plan) = plan_for(&cargo, &donor, &recipient);
            assert_eq!(
                plan.admitted.len(),
                1,
                "admitted={:?} excluded={:?}",
                plan.admitted,
                plan.excluded
            );
            assert_eq!(plan.admitted[0].package, "leaf");
            assert!(
                plan.excluded.iter().any(|member| member.package == "env-probe"
                    && member.reason == REASON_ENV_PATH),
                "{:?}",
                plan.excluded
            );
            assert!(
                plan.excluded.iter().any(|member| member.package == "app"
                    && member.reason == REASON_UNRESOLVED_DEPENDENCY),
                "{:?}",
                plan.excluded
            );

            let published = stage_member_seed(&plan).expect("member seed publishes");
            assert_eq!(
                published.target,
                fs::canonicalize(recipient.join("target")).unwrap()
            );
            assert!(
                fs::symlink_metadata(recipient.join("target/debug/build/leaf")).is_ok(),
                "leaf's internal whole unit must be present"
            );
            assert!(
                fs::symlink_metadata(recipient.join("target/debug/build/env-probe")).is_err(),
                "the env-path package must not be copied"
            );

            let output = command(&cargo, &recipient)
                .args([
                    "build",
                    "-p",
                    "app",
                    "--offline",
                    "--locked",
                    "--message-format=json",
                ])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "recipient build failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let mut leaf_fresh = None;
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
                    continue;
                };
                if value.get("reason").and_then(serde_json::Value::as_str)
                    != Some("compiler-artifact")
                {
                    continue;
                }
                let target_name = value
                    .get("target")
                    .and_then(|target| target.get("name"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default();
                if target_name == "leaf" {
                    leaf_fresh = value.get("fresh").and_then(serde_json::Value::as_bool);
                }
            }
            assert_eq!(leaf_fresh, Some(true), "leaf must be Fresh after the seed");
        }
    }

    /// Build a Cargo 1.100.1 encoded dep-info record for parser tests.
    fn test_encoded_dep_info(files: &[(u8, &str)], env: &[(&str, Option<&str>)]) -> Vec<u8> {
        fn push_u32(out: &mut Vec<u8>, value: usize) {
            out.extend_from_slice(&(value as u32).to_le_bytes());
        }
        fn push_bytes(out: &mut Vec<u8>, value: &[u8]) {
            push_u32(out, value.len());
            out.extend_from_slice(value);
        }
        let mut out = Vec::new();
        push_u32(&mut out, 1);
        out.push(u8::MAX);
        out.push(1);
        push_u32(&mut out, files.len());
        for (path_type, path) in files {
            out.push(*path_type);
            push_bytes(&mut out, path.as_bytes());
            out.push(0);
        }
        push_u32(&mut out, env.len());
        for (name, value) in env {
            push_bytes(&mut out, name.as_bytes());
            match value {
                None => out.push(0),
                Some(value) => {
                    out.push(1);
                    push_bytes(&mut out, value.as_bytes());
                }
            }
        }
        out
    }
}
