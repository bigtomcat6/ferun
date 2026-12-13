//! Bounded reuse of existing Cargo 1.100.1 *modern whole units*.
//!
//! This module is the member-worker half of the explicit hosted seed trial. It
//! plans which already-built units from one donor `target` may be copied into a
//! sibling recipient whose `target` is still absent, then hands the resulting
//! [`SeedPlan`] and one common timestamp to the reviewed
//! [`super::staging::stage_seed`] transaction. It never runs a production seed,
//! never edits the donor, and never writes the recipient directly.
//!
//! # What is reused
//!
//! Only Cargo 1.100.1's co-located modern layout is reusable:
//!
//! ```text
//! <target>/<profile>/build/<package>/<16-hex>/{fingerprint,out,run,...}
//! ```
//!
//! A donor may additionally contain genuine legacy content left by an older
//! Cargo in the same target. Coexistence requires positive modern unit state.
//! The mixed path uses the same whole-target clone and member-pruning/timestamp
//! semantics as a pure-modern donor. Recognized legacy layout (including an
//! interrupted old package-hash directory with `invoked.timestamp` and `out/`),
//! the whole `debug/examples` directory, and unowned top-level artifact/dep-info
//! pairs are excluded; other inert build entries survive verbatim. Pure
//! old-toolchain layouts are refused. Profile-level `incremental/` exists in
//! both layouts (Cargo 1.100.1 still writes it) and therefore is never legacy
//! evidence.
//!
//! A unit is the complete `build/<package>/<hash>` directory plus the uplifted
//! rlib that Cargo checked and that is not itself a unit directory. Only two
//! exact Cargo target shapes are admitted for local reuse: a default `[lib]`
//! (`kind=["lib"]`, `crate_types=["lib"]`) or an explicit
//! `crate-type=["rlib"]` (`kind=["rlib"]`, `crate_types=["rlib"]`), each with
//! exactly one `.rlib` and one `.rmeta` and no other linkable output. A target
//! with exact `proc-macro` kind/crate types is the only exception: it is kept
//! as a compilation-time input and must contain one platform proc-macro dylib,
//! not an rlib or static archive. Binaries, test/bench/example harnesses,
//! cdylibs, dylibs, staticlibs, mixed crate types and unknown output shapes are
//! never admitted.
//!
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
//! The normal proof contract in the standalone proof slice requires build-time
//! provenance. This bounded trial intentionally relaxes that one requirement:
//! the caller is inside a trusted, isolated, same-commit sibling-worktree
//! trial, and the only question is whether Cargo will consider the donor's
//! already-produced unit fresh in the recipient. The evidence used is therefore
//! current filesystem evidence:
//!
//! * the raw rustc `.d` records under the unit's `out/` directory;
//! * Cargo's internal `fingerprint/dep-*` encoded dep-info marker;
//! * `fingerprint/invoked.timestamp` and the fingerprint JSON dependency edges;
//! * the donor and recipient source bytes;
//! * the complete Cargo package source set for the unit's local package
//!   (Cargo-generated lock, VCS-info and manifest-copy entries excluded).
//!
//! Package sets come from pinned Cargo 1.100.1's own read-only
//! `package --list` selection, which implements the exact `package.include`,
//! `package.exclude`, tracked-file and unignored-untracked semantics. The
//! listing runs with `--exclude-lockfile` so its list-only path never resolves
//! the registry, and with an empty isolated `CARGO_HOME` plus `CARGO_TARGET_DIR`
//! inside the verified trial root, so the real package cache, global cache
//! tracker and donor target are untouched. Raw `.d` prerequisites outside that
//! package are byte-compared as well. A proc macro can read an arbitrary
//! package file that never appears in `.d`; identical package bytes make that
//! unrecorded read reproducible, and every donor package file's mtime must not
//! be newer than the unit's dep-* freshness anchor, so a file edited after the
//! compilation cannot be mistaken for old output. Cargo archives a
//! workspace-inherited `readme`/`license-file` that lives above the package
//! root under its file name; those exact metadata-backed paths are mapped into
//! the same union rather than guessed. Cross-package or out-of-package
//! arbitrary macro I/O that is not a `.d` prerequisite remains unmodelled and
//! is covered only by the same-commit trusted-trial boundary.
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
//! A path may climb with `..` (an in-worktree input above the package root),
//! but every resolution is checked: the path may not leave the worktree (or,
//! for a shared external package, that package root), and no component may be
//! a symlink. Cargo keeps an absolute in-worktree path verbatim in its encoded
//! marker; after relocation Cargo would stat that donor object rather than the
//! recipient copy, so such a unit is omitted rather than left returning a stale
//! `Fresh` on a later recipient edit. Absolute shared paths outside both
//! worktrees (registry/git sources) are immutable terminals and remain
//! admissible.
//!
//! The resolved raw source set must exactly equal the resolved internal
//! dep-info source set. A mismatch is `unverified`, not a best-effort guess.
//! Generated build-script/native inputs are rejected.
//!
//! # Environment inputs
//!
//! Every `# env-dep:` entry found in the raw `.d` records of a candidate unit is
//! inspected. Cargo 1.100.1's encoded `dep-*` marker is the authority for what
//! Cargo will actually compare after publication:
//!
//! * names present in the encoded marker are retained by Cargo's binary
//!   fingerprint. Their recorded value, including absence, is preserved verbatim
//!   and Cargo compares it in the recipient; `LEPTOS_OUTPUT_NAME` and
//!   `FERUN_TEST_X` are examples of ordinary names that must not be rejected;
//! * Cargo-injected names that the marker dropped (`CARGO_PKG_NAME`,
//!   version components, `CARGO_CRATE_NAME`, and other metadata fields) are
//!   admitted only when their recorded value exactly equals the authoritative
//!   `cargo metadata` / pinned-manifest value; an unknown or different injected
//!   value fails closed;
//! * injection is target-dependent. A library's absent `CARGO_BIN_NAME` is
//!   admitted only when the encoded marker retains the same absence; any value
//!   there or a binary's name is admitted only when the encoded marker retains
//!   the same state for Cargo to compare. A binary must have its exact injected
//!   name;
//! * `OUT_DIR`, `CARGO_MANIFEST_DIR`, `CARGO_MANIFEST_PATH`, `CARGO` and the
//!   `CARGO_BIN_EXE_*` prefix are always rejected as path-sensitive, and any
//!   recorded value containing the donor worktree or target alias is rejected.
//!
//! Local packages with build scripts, packages with native `links`,
//! `RerunIfChanged`/`RerunIfEnvChanged` fingerprints and generated source
//! inputs remain rejected; every transitive consumer of a rejected unit is
//! rejected with `unresolved-dependency`. An exact local proc-macro target is
//! retained only as a compilation-time exception: its whole-package byte
//! comparison covers unrecorded package-file reads, and a dependency proc-macro
//! may be admitted without an uplift when Cargo does not uplift it. That
//! exception never widens to a generic dylib, cdylib, staticlib, binary, test
//! harness, bench, example, or mixed crate type.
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
//! One common timestamp `T` is assigned to every file of every admitted unit
//! and its uplifted output, including `fingerprint/dep-*` and
//! `fingerprint/invoked.timestamp`. `T` is the maximum of the newest verified
//! recipient source referenced by an admitted unit and, for every retained
//! dependency edge from an admitted local unit to a registry/git prerequisite,
//! the exact output Cargo's fingerprint compares: only the `.rmeta` when the
//! consumer is an rlib-only unit, otherwise the newest normal/linkable output.
//! Warning logs, object files, `dep-*`, `invoked.timestamp`, incremental state
//! and other fingerprint bookkeeping are not part of Cargo's dependency mtime
//! comparison and never raise `T`; an external unit whose compared outputs are
//! ambiguous fails the plan closed. Cargo compares mtimes inclusively, so
//! `source <= T` is fresh; external units keep their donor timestamps, so `T`
//! must also not precede the external outputs a consumer compares against.
//! `T` must be a real filesystem timestamp and strictly earlier than the
//! planning clock; the seam refuses to publish a future mtime and reads every
//! assigned file back to require exactly `T`. Cargo's own staging gate then
//! refuses to publish unless the real clock has advanced past the returned tick.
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
//! `unresolved-dependency`, plus the narrower `env-unknown`,
//! `native-input`, `unsupported-target` and `unverified`. The `proc-macro`
//! label remains reserved but is no longer emitted for local packages.
//!
//! # Current scope
//!
//! macOS/Linux only, matching the compilation gate on the parent `seed` module.
//! The end-to-end tests exercise real Cargo 1.100.1 fixtures on APFS; the pure
//! parser/classifier tests run on every platform where this module compiles.

use super::native_unix::{CheckedParent, NativeUnixBackend};
use super::staging::{
    ApprovedArtifact, IdentityError, SeedPlan, StageError, StagedArtifact, Tick, TimestampSeam,
    identity_of, stage_seed,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, FileTimes, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The captured hosted baseline for the modern whole-unit layout. The exact
/// supported stable releases live in [`SUPPORTED_STABLE_CARGO_VERSIONS`]; this
/// keeps the documented 1.100.1 fixture anchor for prose and defaults.
pub const MODERN_CARGO_VERSION: &str = "1.100.1";

pub use crate::cargo_version::{
    SUPPORTED_STABLE_CARGO_VERSIONS, cargo_identity_version, is_supported_cargo_version,
    supported_cargo_versions,
};

/// Refuse a Cargo identity that is not in [`SUPPORTED_STABLE_CARGO_VERSIONS`],
/// naming the supported list and the observed identity token.
pub(crate) fn require_supported_cargo_version(
    program: &Path,
    observed: Option<&str>,
    context: &str,
) -> Result<(), PlanError> {
    match observed {
        Some(version) if is_supported_cargo_version(version) => Ok(()),
        Some(version) => Err(PlanError::new(
            "metadata",
            format!(
                "{context} requires a supported stable Cargo ({}); observed cargo {version} from {}",
                supported_cargo_versions(),
                program.display()
            ),
        )),
        None => Err(PlanError::new(
            "metadata",
            format!(
                "{context} requires a supported stable Cargo ({}); observed output did not identify \
                 Cargo at {}",
                supported_cargo_versions(),
                program.display()
            ),
        )),
    }
}

/// Stable reason labels used by the report.
pub const REASON_ENV_PATH: &str = "env-path";
/// An environment input that is not in the Cargo-retained or metadata set.
pub const REASON_ENV_UNKNOWN: &str = "env-unknown";
/// A build-script unit, or a unit whose package has a build script.
pub const REASON_BUILD_SCRIPT: &str = "build-script";
/// Historical label retained for report compatibility. Local proc-macro
/// packages are no longer vetoed by this planner.
pub const REASON_PROC_MACRO: &str = "proc-macro";
/// A native/linker/static-archive input the proof model cannot enumerate.
pub const REASON_NATIVE_INPUT: &str = "native-input";
/// Donor source is newer than the unit's output/dep-info anchor.
pub const REASON_STALE_SOURCE: &str = "stale-source";
/// Donor and recipient source bytes differ, or the recipient source is missing.
pub const REASON_CHANGED_SOURCE: &str = "changed-source";
/// A dependency edge could not be observed, mapped, or its unit was rejected.
pub const REASON_UNRESOLVED_DEPENDENCY: &str = "unresolved-dependency";
/// A target class or output shape this bounded trial does not plan:
/// bin/test/bench/example, cdylib/dylib/staticlib/mixed, or an unknown layout.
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

#[derive(Clone, Debug, Default, Deserialize)]
pub struct MetadataPackage {
    #[serde(default)]
    pub id: String,
    pub name: String,
    pub manifest_path: PathBuf,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub authors: Vec<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub homepage: Option<String>,
    #[serde(default)]
    pub repository: Option<String>,
    #[serde(default)]
    pub license: Option<String>,
    #[serde(default)]
    pub license_file: Option<String>,
    #[serde(default)]
    pub readme: Option<String>,
    #[serde(default)]
    pub rust_version: Option<String>,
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
    #[serde(default)]
    pub crate_types: Vec<String>,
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
    /// Cargo alias basename of the validated library target, even when not uplifted.
    pub reusable_uplift_name: Option<String>,
}

/// One package's exact source file set as selected by Cargo's
/// `include`/`exclude` semantics for pinned Cargo 1.100.1. Cargo-generated
/// `Cargo.lock`, `.cargo_vcs_info.json` and `Cargo.toml.orig` archive entries
/// are not source inputs and are not inventoried.
pub type PackageFileSet = BTreeSet<PathBuf>;

/// Donor and recipient inventories for one local package.
#[derive(Clone, Debug, Default)]
pub struct PackageInventory {
    pub entries: BTreeMap<String, PackageInventoryEntry>,
}

#[derive(Clone, Debug)]
pub struct PackageInventoryEntry {
    pub donor: Result<PackageFileSet, String>,
    pub recipient: Result<PackageFileSet, String>,
}

impl PackageInventory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_ready(
        &mut self,
        package: impl Into<String>,
        donor: PackageFileSet,
        recipient: PackageFileSet,
    ) {
        self.entries.insert(
            package.into(),
            PackageInventoryEntry {
                donor: Ok(donor),
                recipient: Ok(recipient),
            },
        );
    }

    pub fn insert_unavailable(&mut self, package: impl Into<String>, detail: impl Into<String>) {
        let detail = detail.into();
        self.entries.insert(
            package.into(),
            PackageInventoryEntry {
                donor: Err(detail.clone()),
                recipient: Err(detail),
            },
        );
    }
}

/// Compare one local package's complete donor/recipient file set and bytes.
///
/// The set equality catches added and removed files in either worktree; the
/// byte comparison catches edits. A missing or unavailable inventory is never
/// treated as a fallback to `.d`-only reuse.
///
/// If `anchor_mtime` is supplied, each donor file's modification time is
/// required to be no later than that anchor; a newer source would be considered
/// stale and the unit excluded. This mirrors how Cargo's dep-* marker anchors
/// the `.d` freshness checks, and applies the same principle to arbitrary
/// inventoried source files.
fn package_inventory_failure(
    inventory: &PackageInventory,
    package: &str,
    facts: &PackageFacts,
    donor_worktree: &Path,
    recipient_worktree: &Path,
    anchor_mtime: Option<i128>,
) -> Option<(&'static str, String)> {
    let Some(entry) = inventory.entries.get(package) else {
        return Some((
            REASON_UNVERIFIED,
            format!("no authoritative package inventory was supplied for {package}"),
        ));
    };
    let donor_files = match &entry.donor {
        Ok(files) => files,
        Err(error) => {
            return Some((
                REASON_UNVERIFIED,
                format!("donor package inventory for {package} is unavailable: {error}"),
            ));
        }
    };
    let recipient_files = match &entry.recipient {
        Ok(files) => files,
        Err(error) => {
            return Some((
                REASON_UNVERIFIED,
                format!("recipient package inventory for {package} is unavailable: {error}"),
            ));
        }
    };
    if donor_files != recipient_files {
        return Some((
            REASON_CHANGED_SOURCE,
            format!("package {package} donor and recipient file sets differ"),
        ));
    }
    let recipient_root =
        match recipient_package_root(&facts.root, donor_worktree, recipient_worktree) {
            Ok(root) => root,
            Err(error) => return Some((error.kind, error.detail)),
        };
    if let Err(error) = canonical_real_dir("recipient package root", &recipient_root) {
        return Some((REASON_CHANGED_SOURCE, error.detail));
    }
    for relative in donor_files {
        if !is_safe_package_relative(relative) {
            return Some((
                REASON_UNVERIFIED,
                format!("package inventory path {relative:?} is not a relative package path"),
            ));
        }
        // Package-root-relative keys from the inventory normally name files
        // inside the package; a workspace-inherited `readme`/`license-file`
        // may climb with `..`. Both sides are resolved with checked no-follow
        // ancestry and must stay inside their worktree.
        let donor_boundary = if facts.root.starts_with(donor_worktree) {
            donor_worktree
        } else {
            &facts.root
        };
        let recipient_boundary = if recipient_root.starts_with(recipient_worktree) {
            recipient_worktree
        } else {
            &recipient_root
        };
        let donor_path = match resolve_checked_relative(&facts.root, relative, donor_boundary) {
            Ok(path) => path,
            Err(detail) => {
                return Some((
                    REASON_UNVERIFIED,
                    format!("package file {relative:?} is unusable: {detail}"),
                ));
            }
        };
        let recipient_path =
            match resolve_checked_relative(&recipient_root, relative, recipient_boundary) {
                Ok(path) => path,
                Err(detail) => {
                    return Some((
                        REASON_UNVERIFIED,
                        format!("recipient package file {relative:?} is unusable: {detail}"),
                    ));
                }
            };
        for path in [&donor_path, &recipient_path] {
            if path.starts_with(donor_worktree) && path.starts_with(donor_worktree.join("target")) {
                return Some((
                    REASON_NATIVE_INPUT,
                    format!(
                        "package file {} is generated under the donor target",
                        relative.display()
                    ),
                ));
            }
            if path.starts_with(recipient_worktree.join("target")) {
                return Some((
                    REASON_UNVERIFIED,
                    format!(
                        "package file {} is generated under the recipient target",
                        relative.display()
                    ),
                ));
            }
            match fs::symlink_metadata(path) {
                Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {}
                Ok(_) => {
                    return Some((
                        REASON_UNVERIFIED,
                        format!(
                            "package file {} is not a regular non-symlink file",
                            path.display()
                        ),
                    ));
                }
                Err(error) => {
                    return Some((
                        REASON_CHANGED_SOURCE,
                        format!("package file {} is unavailable: {error}", path.display()),
                    ));
                }
            }
        }
        match same_file_bytes(&donor_path, &recipient_path) {
            Ok(true) => {}
            Ok(false) => {
                return Some((
                    REASON_CHANGED_SOURCE,
                    format!(
                        "package file {} differs between donor and recipient",
                        relative.display()
                    ),
                ));
            }
            Err(error) => {
                return Some((
                    REASON_UNVERIFIED,
                    format!(
                        "cannot compare package file {}: {error}",
                        relative.display()
                    ),
                ));
            }
        }
        // If a freshness anchor was recorded for this unit, ensure the donor
        // file is not newer than that anchor. This mirrors Cargo's dep-* marker
        // freshness checks for raw `.d` records and prevents seeding stale
        // source files that were modified after the donor compilation.
        if let Some(anchor) = anchor_mtime {
            let metadata = match fs::symlink_metadata(&donor_path) {
                Ok(metadata) => metadata,
                Err(error) => {
                    return Some((
                        REASON_CHANGED_SOURCE,
                        format!(
                            "package file {} is unavailable: {error}",
                            donor_path.display()
                        ),
                    ));
                }
            };
            if !metadata.is_file() || metadata.file_type().is_symlink() {
                return Some((
                    REASON_UNVERIFIED,
                    format!(
                        "package file {} is not a regular non-symlink file",
                        donor_path.display()
                    ),
                ));
            }
            match mtime_ns(&metadata) {
                Ok(source_mtime_ns) if source_mtime_ns <= anchor => {}
                Ok(_) => {
                    return Some((
                        REASON_STALE_SOURCE,
                        format!(
                            "donor source {} is newer than Cargo's freshness anchor",
                            donor_path.display()
                        ),
                    ));
                }
                Err(error) => {
                    return Some((error.kind, error.detail));
                }
            }
        }
    }
    None
}

/// Build the authoritative donor and recipient package inventories.
///
/// Uses pinned Cargo 1.100.1's own `package --list` selection, which implements
/// the exact `package.include`/`package.exclude` and Git tracked/unignored
/// untracked semantics. The command is read-only on package source and locks:
/// `--exclude-lockfile` makes the list-only path skip dependency resolution
/// entirely, so locked offline registry dependencies need neither the real
/// registry cache nor the network; `--locked` still refuses to generate or
/// rewrite a lock, `CARGO_CACHE_RUSTC_INFO=0` disables the rustc-info cache,
/// and both `CARGO_TARGET_DIR` and `CARGO_HOME` point at caller supplied
/// scratch directories inside the verified trial root so no donor target,
/// real Cargo cache, package cache lock, or global cache tracker is touched.
pub fn list_package_inventory(
    cargo: &Path,
    donor_worktree: &Path,
    recipient_worktree: &Path,
    metadata: &CargoMetadata,
    environment: &[(OsString, OsString)],
    scratch_target: &Path,
    scratch_cargo_home: &Path,
) -> Result<PackageInventory, PlanError> {
    list_package_inventory_with_staging(
        cargo,
        donor_worktree,
        recipient_worktree,
        metadata,
        environment,
        scratch_target,
        scratch_cargo_home,
        None,
    )
}

/// The final inventory omits only descendants of the transaction's held root.
#[allow(clippy::too_many_arguments)]
pub(super) fn list_package_inventory_with_staging(
    cargo: &Path,
    donor_worktree: &Path,
    recipient_worktree: &Path,
    metadata: &CargoMetadata,
    environment: &[(OsString, OsString)],
    scratch_target: &Path,
    scratch_cargo_home: &Path,
    staging_root: Option<&CheckedParent>,
) -> Result<PackageInventory, PlanError> {
    let scratch_target = scratch_dir(scratch_target, "package inventory scratch target")?;
    let scratch_cargo_home =
        scratch_dir(scratch_cargo_home, "package inventory scratch CARGO_HOME")?;
    let donor_worktree = canonical_real_dir("donor worktree", donor_worktree)?;
    let recipient_worktree = canonical_real_dir("recipient worktree", recipient_worktree)?;
    let verify_staging_root = || -> Result<(), PlanError> {
        if let Some(root) = staging_root {
            if root.path().parent() != Some(recipient_worktree.as_path()) {
                return Err(PlanError::new(
                    "metadata",
                    "private staging root is not a direct child of the recipient".to_owned(),
                ));
            }
            CheckedParent::open_path(root.path(), root.identity()).map_err(|error| {
                PlanError::new("metadata", format!("private staging root changed: {error}"))
            })?;
        }
        Ok(())
    };
    verify_staging_root()?;
    if scratch_target == scratch_cargo_home {
        return Err(PlanError::new(
            "usage",
            "package inventory scratch target and CARGO_HOME must be distinct".to_owned(),
        ));
    }
    for path in [&scratch_target, &scratch_cargo_home] {
        if path.starts_with(&donor_worktree) || path.starts_with(&recipient_worktree) {
            return Err(PlanError::new(
                "usage",
                format!(
                    "package inventory scratch directory {} must be outside both worktrees",
                    path.display()
                ),
            ));
        }
    }
    let effective_home = environment
        .iter()
        .find(|(key, _)| key == "CARGO_HOME")
        .and_then(|(_, value)| fs::canonicalize(value).ok());
    if effective_home.as_deref() == Some(scratch_cargo_home.as_path()) {
        return Err(PlanError::new(
            "usage",
            "package inventory scratch CARGO_HOME must be isolated from the observed CARGO_HOME"
                .to_owned(),
        ));
    }
    require_pinned_cargo(cargo, &donor_worktree, environment, &scratch_cargo_home)?;
    let mut by_name: BTreeMap<String, Vec<&MetadataPackage>> = BTreeMap::new();
    for package in &metadata.packages {
        if package.source.is_none() {
            by_name
                .entry(package.name.clone())
                .or_default()
                .push(package);
        }
    }
    let mut inventory = PackageInventory::new();
    for (name, packages) in by_name {
        let [package] = packages.as_slice() else {
            inventory.insert_unavailable(
                name,
                "package name is ambiguous in cargo metadata".to_owned(),
            );
            continue;
        };
        let donor_root = match package
            .manifest_path
            .parent()
            .ok_or_else(|| {
                PlanError::new(
                    "metadata",
                    format!("package {} has no manifest parent", package.name),
                )
            })
            .and_then(|root| canonical_real_dir("package root", root))
        {
            Ok(root) => root,
            Err(error) => {
                inventory.insert_unavailable(package.name.clone(), error.detail);
                continue;
            }
        };
        let recipient_root =
            match recipient_package_root(&donor_root, &donor_worktree, &recipient_worktree) {
                Ok(root) => root,
                Err(error) => {
                    inventory.insert_unavailable(package.name.clone(), error.detail);
                    continue;
                }
            };
        let recipient_manifest = recipient_root.join("Cargo.toml");
        // A local path package may live outside both worktrees (a shared
        // external dependency). Its inventory is still byte-compared at its
        // shared absolute root, but no `..` may climb out of that root.
        let donor_boundary = if donor_root.starts_with(&donor_worktree) {
            donor_worktree.as_path()
        } else {
            donor_root.as_path()
        };
        let recipient_boundary = if recipient_root.starts_with(&recipient_worktree) {
            recipient_worktree.as_path()
        } else {
            recipient_root.as_path()
        };
        let owned_staging_relative = staging_root
            .filter(|_| recipient_root.starts_with(&recipient_worktree))
            .and_then(|root| root.path().strip_prefix(&recipient_root).ok())
            .filter(|relative| !relative.as_os_str().is_empty());
        let donor_list = run_package_list(
            cargo,
            &donor_worktree,
            &package.manifest_path,
            environment,
            &scratch_target,
            &scratch_cargo_home,
        );
        let recipient_list = run_package_list(
            cargo,
            &recipient_worktree,
            &recipient_manifest,
            environment,
            &scratch_target,
            &scratch_cargo_home,
        );
        match (donor_list, recipient_list) {
            (Ok(donor_bytes), Ok(recipient_bytes)) => {
                match (
                    parse_package_list(&donor_root, donor_boundary, &donor_bytes, package, None),
                    parse_package_list(
                        &recipient_root,
                        recipient_boundary,
                        &recipient_bytes,
                        package,
                        owned_staging_relative,
                    ),
                ) {
                    (Ok(donor), Ok(recipient)) => {
                        inventory.insert_ready(package.name.clone(), donor, recipient);
                    }
                    (donor, recipient) => {
                        let detail = donor
                            .err()
                            .or_else(|| recipient.err())
                            .unwrap_or_else(|| "package list is unusable".to_owned());
                        inventory.insert_unavailable(package.name.clone(), detail);
                    }
                }
            }
            (donor, recipient) => {
                let detail = donor
                    .err()
                    .or_else(|| recipient.err())
                    .unwrap_or_else(|| "cargo package --list failed".to_owned());
                inventory.insert_unavailable(package.name.clone(), detail);
            }
        }
    }
    verify_staging_root()?;
    Ok(inventory)
}

pub(crate) fn require_pinned_cargo(
    cargo: &Path,
    cwd: &Path,
    environment: &[(OsString, OsString)],
    scratch_cargo_home: &Path,
) -> Result<(), PlanError> {
    let mut command = Command::new(cargo);
    command
        .current_dir(cwd)
        .arg("--version")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    replay_environment(&mut command, environment);
    // Version probing must not touch the real package cache either.
    command.env("CARGO_HOME", scratch_cargo_home);
    command.env("CARGO_NET_OFFLINE", "true");
    let output = command.output().map_err(|error| {
        PlanError::new(
            "metadata",
            format!("cannot run Cargo {} --version: {error}", cargo.display()),
        )
    })?;
    validate_pinned_cargo_output(
        cargo,
        &output.stdout,
        &output.stderr,
        output.status.success(),
        output.status,
    )
}

/// Validate the exact Cargo identity line used by package inventory planning.
/// The caller supplies the already-captured stdout/stderr and exit status; this
/// keeps the genuine hosted sample test on the same production path as the real
/// probe without spawning a fake Cargo.
///
/// The Cargo binary must be able to run (`success`) and its identity token must
/// be one of the exact supported stable releases. Every refusal prints the
/// observed status plus the raw stdout/stderr, and names the supported list.
fn validate_pinned_cargo_output(
    program: &Path,
    stdout: &[u8],
    stderr: &[u8],
    success: bool,
    status: impl std::fmt::Display,
) -> Result<(), PlanError> {
    let stderr = String::from_utf8_lossy(stderr);
    let observed = cargo_identity_version(stdout);
    if !success {
        return Err(PlanError::new(
            "metadata",
            format!(
                "package inventory requires a supported stable Cargo ({}); observed status {status}, \
                 stdout {:?}, stderr {:?} from {}",
                supported_cargo_versions(),
                String::from_utf8_lossy(stdout).trim(),
                stderr.trim(),
                program.display()
            ),
        ));
    }
    require_supported_cargo_version(program, observed.as_deref(), "package inventory")
}

fn run_package_list(
    cargo: &Path,
    cwd: &Path,
    manifest: &Path,
    environment: &[(OsString, OsString)],
    scratch_target: &Path,
    scratch_cargo_home: &Path,
) -> Result<Vec<u8>, String> {
    let mut command = Command::new(cargo);
    command
        .current_dir(cwd)
        .arg("package")
        .arg("--list")
        .arg("--manifest-path")
        .arg(manifest)
        .args([
            "--locked",
            "--offline",
            "--allow-dirty",
            "--exclude-lockfile",
            "--quiet",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    replay_environment(&mut command, environment);
    command.env("CARGO_TARGET_DIR", scratch_target);
    command.env("CARGO_HOME", scratch_cargo_home);
    command.env("CARGO_CACHE_RUSTC_INFO", "0");
    command.env("CARGO_NET_OFFLINE", "true");
    let output = command
        .output()
        .map_err(|error| format!("cannot run cargo package --list: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo package --list failed for {} (CARGO_HOME {}): {}",
            manifest.display(),
            scratch_cargo_home.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(output.stdout)
}

fn replay_environment(command: &mut Command, environment: &[(OsString, OsString)]) {
    command.env_clear();
    for (key, value) in environment {
        command.env(key, value);
    }
}

fn parse_package_list(
    root: &Path,
    boundary: &Path,
    bytes: &[u8],
    package: &MetadataPackage,
    owned_staging_relative: Option<&Path>,
) -> Result<PackageFileSet, String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|error| format!("cargo package --list output is not UTF-8: {error}"))?;
    let mut files = PackageFileSet::new();
    // Cargo archives a workspace-inherited `readme`/`license-file` that lives
    // above the package root under its file name in the archive root. The
    // manifest metadata string is the only documented source path; map only
    // exactly those archive names and never guess another outside path.
    let mut aliases: Vec<(&str, &Path)> = Vec::new();
    for field in [package.readme.as_deref(), package.license_file.as_deref()] {
        let Some(field) = field else {
            continue;
        };
        let path = Path::new(field);
        if !is_safe_package_relative(path) {
            return Err(format!(
                "metadata source path {field:?} is not a relative package path"
            ));
        }
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            return Err(format!("metadata source path {field:?} has no file name"));
        };
        aliases.push((name, path));
    }
    for line in text.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        if matches!(line, "Cargo.toml.orig" | ".cargo_vcs_info.json") {
            continue;
        }
        if line.bytes().any(|byte| byte.is_ascii_control()) {
            return Err(format!(
                "package list path {line:?} contains a control byte"
            ));
        }
        let relative = Path::new(line);
        if !is_safe_package_relative(relative) {
            return Err(format!(
                "package list path {line:?} is not a normal relative path"
            ));
        }
        if owned_staging_relative.is_some_and(|owned| {
            relative
                .strip_prefix(owned)
                .is_ok_and(|remainder| !remainder.as_os_str().is_empty())
        }) {
            continue;
        }
        let direct = root.join(relative);
        match fs::symlink_metadata(&direct) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
                if let Err(detail) = resolve_checked_relative(root, relative, boundary) {
                    return Err(format!("package list path {line:?} is unusable: {detail}"));
                }
                files.insert(relative.to_path_buf());
            }
            Ok(_) => {
                return Err(format!(
                    "package file {} is not a regular non-symlink file",
                    direct.display()
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                // These are Cargo-generated package files, not source inputs.
                if matches!(
                    line,
                    "Cargo.lock" | "Cargo.toml.orig" | ".cargo_vcs_info.json"
                ) {
                    continue;
                }
                let alias = aliases
                    .iter()
                    .find(|(name, _)| relative == Path::new(name))
                    .map(|(_, path)| path);
                let Some(alias) = alias else {
                    return Err(format!(
                        "package file {} is missing: {error}",
                        direct.display()
                    ));
                };
                validate_metadata_source(boundary, root, alias)?;
                files.insert(alias.to_path_buf());
            }
            Err(error) => {
                return Err(format!(
                    "cannot inspect package file {}: {error}",
                    direct.display()
                ));
            }
        }
    }
    Ok(files)
}

/// Verify a metadata-backed `readme`/`license-file` path that Cargo lists under
/// its archive name. The path is package-root-relative and may climb with `..`,
/// but it must stay inside the package's worktree boundary; no symlink is
/// followed and the final path is a regular non-symlink file.
fn validate_metadata_source(boundary: &Path, root: &Path, relative: &Path) -> Result<(), String> {
    let resolved = resolve_checked_relative(root, relative, boundary).map_err(|detail| {
        format!(
            "metadata source {} is unusable: {detail}",
            relative.display()
        )
    })?;
    let metadata = fs::symlink_metadata(&resolved).map_err(|error| {
        format!(
            "cannot inspect metadata source {}: {error}",
            resolved.display()
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!(
            "metadata source {} is not a regular non-symlink file",
            resolved.display()
        ));
    }
    Ok(())
}

/// Resolve an inventory key relative to a package root, allowing leading
/// `..` components while rejecting any escape from `boundary`.
///
/// Every ancestor below `boundary` is checked with `symlink_metadata`; a
/// symlink anywhere on the path is refused rather than followed.
fn resolve_checked_relative(
    root: &Path,
    relative: &Path,
    boundary: &Path,
) -> Result<PathBuf, String> {
    if relative.as_os_str().is_empty() || relative.is_absolute() {
        return Err("path is not relative and non-empty".to_owned());
    }
    if !root.starts_with(boundary) {
        return Err(format!(
            "package root {} is outside its worktree boundary {}",
            root.display(),
            boundary.display()
        ));
    }
    let mut path = root.to_path_buf();
    for component in relative.components() {
        match component {
            Component::Normal(part) => path.push(part),
            Component::ParentDir => {
                if !path.pop() || !path.starts_with(boundary) {
                    return Err("path climbs outside its worktree boundary".to_owned());
                }
            }
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {
                return Err("path contains a non-normal component".to_owned());
            }
        }
    }
    if !path.starts_with(boundary) {
        return Err("path resolves outside its worktree boundary".to_owned());
    }
    let relative_to_boundary = path
        .strip_prefix(boundary)
        .map_err(|_| "path resolves outside its worktree boundary".to_owned())?;
    let mut cursor = boundary.to_path_buf();
    let components: Vec<_> = relative_to_boundary.components().collect();
    for (index, part) in components.iter().enumerate() {
        cursor.push(part.as_os_str());
        let metadata = fs::symlink_metadata(&cursor)
            .map_err(|error| format!("cannot inspect {}: {error}", cursor.display()))?;
        if metadata.file_type().is_symlink() {
            return Err(format!("{} is a symlink", cursor.display()));
        }
        if index + 1 < components.len() && !metadata.is_dir() {
            return Err(format!("{} is not a directory", cursor.display()));
        }
    }
    let real = fs::canonicalize(&path)
        .map_err(|error| format!("cannot canonicalize {}: {error}", path.display()))?;
    if !real.starts_with(boundary) {
        return Err(format!(
            "{} canonicalizes outside its worktree boundary",
            path.display()
        ));
    }
    Ok(real)
}

/// Reject absolute, current or empty inventory spellings. Leading `..`
/// components are permitted only when the final resolution stays inside the
/// worktree boundary; callers check that with [`resolve_checked_relative`].
fn is_safe_package_relative(path: &Path) -> bool {
    if path.as_os_str().is_empty() || path.is_absolute() {
        return false;
    }
    let mut seen_normal = false;
    for component in path.components() {
        match component {
            Component::ParentDir if !seen_normal => {}
            Component::Normal(_) => seen_normal = true,
            _ => return false,
        }
    }
    seen_normal
}

/// Map a donor package root into the recipient worktree when it lives inside
/// the donor; a package outside both worktrees keeps its shared absolute path.
fn recipient_package_root(
    root: &Path,
    donor_worktree: &Path,
    recipient_worktree: &Path,
) -> Result<PathBuf, PlanError> {
    if root.starts_with(donor_worktree) {
        let relative = root.strip_prefix(donor_worktree).map_err(|_| {
            PlanError::new(
                REASON_UNVERIFIED,
                "donor package root is not under the donor worktree".to_owned(),
            )
        })?;
        Ok(recipient_worktree.join(relative))
    } else if root.starts_with(recipient_worktree) {
        Err(PlanError::new(
            REASON_CHANGED_SOURCE,
            "donor package root already resolves under the recipient worktree".to_owned(),
        ))
    } else {
        Ok(root.to_path_buf())
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct ExcludedMember {
    pub package: String,
    pub unit_hash: String,
    pub reason: &'static str,
    pub detail: String,
}

/// One fixed timestamp assigned to every staged local unit file.
///
/// This is the `TimestampSeam` handed to `stage_seed`. It is intentionally
/// independent of `SystemTime::now()` at assignment time: the timestamp and its
/// upper bound were planned against donor/recipient evidence and the planning
/// clock. Every file receives exactly this value; no relative donor mtime is
/// preserved.
#[derive(Clone, Copy, Debug)]
pub struct UniformTimestamp {
    timestamp_ns: i128,
}

impl UniformTimestamp {
    #[must_use]
    pub fn new(timestamp_ns: i128) -> Self {
        Self { timestamp_ns }
    }

    /// The common timestamp written to every reusable local unit file.
    #[must_use]
    pub fn timestamp_ns(self) -> i128 {
        self.timestamp_ns
    }

    /// Legacy report spelling. The planner no longer applies a relative
    /// offset, so this is always zero.
    #[must_use]
    pub fn offset_ns(self) -> i128 {
        0
    }

    /// The latest mtime the seam may assign. With one common timestamp this is
    /// the timestamp itself.
    #[must_use]
    pub fn planned_max_mtime_ns(self) -> i128 {
        self.timestamp_ns
    }
}

/// Historical type name retained for callers that used the relative-offset
/// planner. It now names the one common timestamp strategy.
pub type UniformOffset = UniformTimestamp;

/// The complete member planning result.
///
/// `plan` is `None` when every candidate was rejected. In that case the caller
/// reports `admitted_count == 0` and must not claim a fresh member seed.
#[derive(Debug)]
pub struct MemberPlan {
    pub plan: Option<SeedPlan>,
    pub timestamps: UniformTimestamp,
    pub admitted: Vec<AdmittedMember>,
    pub excluded: Vec<ExcludedMember>,
    pub reasons: Vec<String>,
    /// Legacy relative-offset field. It is always zero now; `timestamp_ns` is
    /// the single common timestamp assigned to every reusable local unit file.
    pub offset_ns: i128,
    /// The single common timestamp assigned to every reusable local unit file,
    /// or zero when no member was admitted.
    pub timestamp_ns: i128,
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
    /// Legacy relative-offset field. It is always zero now; `timestamp_ns` is
    /// the single common timestamp assigned to every reusable local unit file.
    pub offset_ns: i128,
    /// The single common timestamp assigned to every reusable local unit file.
    pub timestamp_ns: i128,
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
            timestamp_ns: self.timestamp_ns,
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
/// The caller must supply `cargo_metadata` from the donor workspace and an
/// authoritative [`PackageInventory`] for every local package. Running Cargo is
/// outside this module so the hosted adapter keeps control of the exact Cargo
/// invocation and its environment.
///
/// The inventory is mandatory: a missing or unavailable package listing fails
/// closed with `unverified`; it is never replaced by `.d`-only reuse.
pub fn plan_existing_cache(
    donor_worktree: &Path,
    recipient_worktree: &Path,
    profile: &str,
    cargo_metadata: &CargoMetadata,
    package_inventory: &PackageInventory,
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
    let _layout = classify_profile_layout(&profile_root)?;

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
                reusable_uplift_name: unit.reusable_uplift_name.clone(),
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
    for (index, unit) in units.iter_mut().enumerate() {
        unit.has_consumer = edges
            .iter()
            .any(|dependencies| dependencies.contains(&index));
    }
    // Compare every local package's complete Cargo package file set and bytes.
    // A proc macro can read an arbitrary tracked or untracked package file that
    // never appears in `.d`; the unit and its downstream consumers must be
    // omitted when those bytes differ.
    for unit in &mut units {
        if unit.origin != PackageOrigin::LocalPath {
            continue;
        }
        let Some(Some(facts)) = package_table.get(&unit.package) else {
            continue;
        };
        if let Some((reason, detail)) = package_inventory_failure(
            package_inventory,
            &unit.package,
            facts,
            &donor_worktree,
            &recipient_worktree,
            unit.anchor_mtime,
        ) {
            unit.failure.get_or_insert((reason, detail));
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
        // A whole-target clone retains the unit's uplifted output whether the
        // profile also carries recognized legacy content or not. The timestamp
        // seam must cover that retained alias exactly as the pure-modern path
        // always has.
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
            timestamps: UniformTimestamp::new(0),
            admitted,
            reasons: summary_reasons(0, excluded_total, 0, 0, &excluded_report),
            excluded: excluded_report,
            offset_ns: 0,
            timestamp_ns: 0,
            artifact_count: 0,
            bytes: 0,
            units: unit_facts.clone(),
        });
    }

    // One common timestamp. Sources are mapped to the recipient before their
    // mtimes participate: registry/git sources and shared path sources have the
    // same absolute path; sources under the donor worktree map to the sibling
    // path. Cargo compares mtimes inclusively, so the newest verified recipient
    // source is already a sufficient lower bound. Prerequisite registry/git
    // units keep their donor timestamps, so their latest file is a lower bound
    // too; a consumer may not be published older than an external it links.
    let mut source_max: Option<i128> = None;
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
    }
    let source_max = source_max.ok_or_else(|| {
        PlanError::new(
            "stale-source",
            "admitted units have no observed source files",
        )
    })?;
    let external_anchor =
        prerequisite_external_anchor(&donor_target, &units, &unit_facts, &edges, &excluded)?;
    let timestamp = plan_common_timestamp(source_max, external_anchor, now_ns())?;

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
        timestamp,
        admitted_files,
        &excluded_report,
    );
    Ok(MemberPlan {
        plan: Some(plan),
        timestamps: UniformTimestamp::new(timestamp),
        admitted,
        excluded: excluded_report,
        reasons,
        offset_ns: 0,
        timestamp_ns: timestamp,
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
            reusable_uplift_name: unit.reusable_uplift_name,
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

/// Require a caller-supplied scratch directory to be an absolute, normalized,
/// real directory. Scratch paths are never followed through symlinks.
fn scratch_dir(path: &Path, role: &str) -> Result<PathBuf, PlanError> {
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

/// Compute the single timestamp assigned to every reusable local unit file.
///
/// Cargo treats a prerequisite as fresh when its mtime is less than or equal to
/// the output's, so the newest verified recipient source is already a valid
/// lower bound. Registry/git prerequisites are published verbatim with their
/// donor timestamps, so the exact output Cargo compares on each retained edge
/// is a lower bound as well. The result must be a real timestamp and strictly
/// earlier than the planning clock: this trial never publishes a future mtime.
fn plan_common_timestamp(
    source_max: i128,
    external_anchor: Option<i128>,
    now: i128,
) -> Result<i128, PlanError> {
    let timestamp = external_anchor.map_or(source_max, |anchor| source_max.max(anchor));
    if timestamp < 0 {
        return Err(PlanError::new(
            "timestamp",
            "common timestamp is before the Unix epoch",
        ));
    }
    if time_from_ns(timestamp).is_none() {
        return Err(PlanError::new(
            "timestamp",
            "common timestamp is not representable",
        ));
    }
    if timestamp >= now {
        return Err(PlanError::new(
            "timestamp",
            format!(
                "common timestamp {timestamp} is not strictly before the planning clock {now}; \
                 refusing future mtimes"
            ),
        ));
    }
    Ok(timestamp)
}

/// One external unit's exact Cargo-compared output set.
struct ExternalOutputs {
    /// Primary output plus the rmeta companion when this is an rlib unit.
    files: BTreeSet<PathBuf>,
    /// The rmeta output Cargo selects for an rlib-only dependency edge.
    rmeta: Option<PathBuf>,
    /// Whether producing this unit requires upstream object files. Cargo can
    /// compare rmeta alone only when both ends are rlib-only builds.
    requires_upstream_objects: bool,
}

/// Latest compared output among the external units a reusable local unit
/// depends on.
///
/// External registry/git units are never rewritten, so their own output mtimes
/// are the freshness anchor a local consumer must not precede. Cargo 1.100.1's
/// `Fingerprint::check_filesystem` compares the consumer's newest output with
/// each direct dependency's newest output, or only with the dependency's
/// `.rmeta` when both units build rlibs. Only that exact file set participates:
/// warning logs, object files, dep-info, `invoked.timestamp`, incremental state
/// and other fingerprint bookkeeping are not read by that comparison. Ambiguous
/// or missing compared outputs fail closed instead of raising `T` arbitrarily.
fn prerequisite_external_anchor(
    donor_target: &Path,
    units: &[UnitDraft],
    facts: &[UnitFacts],
    edges: &[Vec<usize>],
    excluded: &BTreeMap<usize, ExcludedMember>,
) -> Result<Option<i128>, PlanError> {
    debug_assert_eq!(units.len(), facts.len());
    let mut outputs: BTreeMap<usize, ExternalOutputs> = BTreeMap::new();
    let mut anchor = None;
    for (index, unit) in units.iter().enumerate() {
        if unit.origin != PackageOrigin::LocalPath || excluded.contains_key(&index) {
            continue;
        }
        for dependency in &edges[index] {
            if units[*dependency].origin == PackageOrigin::LocalPath {
                continue;
            }
            if !outputs.contains_key(dependency) {
                let resolved = external_unit_outputs(donor_target, &facts[*dependency])?;
                outputs.insert(*dependency, resolved);
            }
            let compared = &outputs[dependency];
            let latest = if !unit.requires_uplift && !compared.requires_upstream_objects {
                let rmeta = compared.rmeta.as_ref().ok_or_else(|| {
                    PlanError::new(
                        "timestamp",
                        format!(
                            "rlib prerequisite {}/{} has no compared rmeta output",
                            facts[*dependency].package, facts[*dependency].hash
                        ),
                    )
                })?;
                let metadata = fs::symlink_metadata(rmeta).map_err(|error| {
                    PlanError::new(
                        "timestamp",
                        format!(
                            "cannot inspect compared output {}: {error}",
                            rmeta.display()
                        ),
                    )
                })?;
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    return Err(PlanError::new(
                        "timestamp",
                        format!("compared output {} is not a regular file", rmeta.display()),
                    ));
                }
                mtime_ns(&metadata)?
            } else {
                let mut latest = None;
                for file in &compared.files {
                    let metadata = fs::symlink_metadata(file).map_err(|error| {
                        PlanError::new(
                            "timestamp",
                            format!("cannot inspect compared output {}: {error}", file.display()),
                        )
                    })?;
                    if metadata.file_type().is_symlink() || !metadata.is_file() {
                        return Err(PlanError::new(
                            "timestamp",
                            format!("compared output {} is not a regular file", file.display()),
                        ));
                    }
                    let mtime = mtime_ns(&metadata)?;
                    latest = Some(latest.map_or(mtime, |value: i128| value.max(mtime)));
                }
                latest.ok_or_else(|| {
                    PlanError::new(
                        "timestamp",
                        format!(
                            "prerequisite {}/{} has no compared outputs",
                            facts[*dependency].package, facts[*dependency].hash
                        ),
                    )
                })?
            };
            anchor = Some(anchor.map_or(latest, |value: i128| value.max(latest)));
        }
    }
    Ok(anchor)
}

/// Resolve the outputs Cargo's fingerprint compares for one external unit.
///
/// `Fingerprint::outputs` contains the primary rustc artifact and, for rlib
/// units, the `.rmeta`; debug-info and auxiliary files are filtered out by
/// Cargo. The unit's raw rustc `.d` names the primary artifact exactly, so it is
/// the authority here rather than a filename guess. A build-script run unit is
/// compared through its `run/stdout` or `run/output` file. Any other ambiguity
/// fails closed.
fn external_unit_outputs(
    donor_target: &Path,
    facts: &UnitFacts,
) -> Result<ExternalOutputs, PlanError> {
    let directory = donor_target.join(&facts.directory);
    let fingerprint = directory.join("fingerprint");
    if external_is_run_build_script(&fingerprint)? {
        // A run-build-script unit's fingerprint output is the file Cargo
        // rewinds and later compares: its stdout, stored as `run/stdout` in
        // the modern layout and `run/output` in the legacy one.
        let run = directory.join("run");
        let mut output = None;
        for name in ["stdout", "output"] {
            let candidate = run.join(name);
            match fs::symlink_metadata(&candidate) {
                Ok(metadata) if !metadata.file_type().is_symlink() && metadata.is_file() => {
                    output = Some(candidate);
                    break;
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(PlanError::new(
                        "timestamp",
                        format!(
                            "cannot inspect build-script run output {}: {error}",
                            candidate.display()
                        ),
                    ));
                }
            }
        }
        let output = output.ok_or_else(|| {
            PlanError::new(
                "timestamp",
                format!(
                    "build-script run prerequisite {}/{} has no compared output",
                    facts.package, facts.hash
                ),
            )
        })?;
        return Ok(ExternalOutputs {
            files: BTreeSet::from([output]),
            rmeta: None,
            requires_upstream_objects: true,
        });
    }
    let out = directory.join("out");
    let out_metadata = fs::symlink_metadata(&out).map_err(|error| {
        PlanError::new(
            "timestamp",
            format!(
                "cannot inspect prerequisite external output directory {}: {error}",
                out.display()
            ),
        )
    })?;
    if out_metadata.file_type().is_symlink() || !out_metadata.is_dir() {
        return Err(PlanError::new(
            "timestamp",
            format!(
                "prerequisite external output directory {} is not a real directory",
                out.display()
            ),
        ));
    }
    let mut dep_infos = Vec::new();
    for entry in read_dir_sorted(&out).map_err(|error| {
        PlanError::new(
            "timestamp",
            format!(
                "cannot enumerate prerequisite external outputs {}: {error}",
                out.display()
            ),
        )
    })? {
        let metadata = fs::symlink_metadata(&entry).map_err(|error| {
            PlanError::new(
                "timestamp",
                format!(
                    "cannot inspect prerequisite external output {}: {error}",
                    entry.display()
                ),
            )
        })?;
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_file()
            && entry.extension().and_then(|extension| extension.to_str()) == Some("d")
        {
            dep_infos.push(entry);
        }
    }
    let [dep_info] = dep_infos.as_slice() else {
        return Err(PlanError::new(
            "timestamp",
            format!(
                "prerequisite external unit {}/{} has {} raw dep-info files; \
                 refusing ambiguous compared outputs",
                facts.package,
                facts.hash,
                dep_infos.len()
            ),
        ));
    };
    let bytes = read_limited(dep_info, MAX_RAW_DEP_INFO_BYTES)?;
    let parsed = parse_rustc_dep_info(&bytes).map_err(|detail| {
        PlanError::new(
            "timestamp",
            format!(
                "prerequisite external raw dep-info {} is not usable: {detail}",
                dep_info.display()
            ),
        )
    })?;
    let mut primary = Vec::new();
    for target in &parsed.targets {
        if target == dep_info
            || target.extension().and_then(|extension| extension.to_str()) == Some("d")
        {
            // rustc records its own dep-info as a rule target; Cargo does not
            // compare it.
            continue;
        }
        if !target.is_absolute() {
            return Err(PlanError::new(
                "timestamp",
                format!(
                    "prerequisite external output {} is not absolute; \
                     refusing ambiguous compared outputs",
                    target.display()
                ),
            ));
        }
        if !target.starts_with(&out) {
            return Err(PlanError::new(
                "timestamp",
                format!(
                    "prerequisite external output {} escapes {}",
                    target.display(),
                    out.display()
                ),
            ));
        }
        let metadata = fs::symlink_metadata(target).map_err(|error| {
            PlanError::new(
                "timestamp",
                format!(
                    "cannot inspect compared output {}: {error}",
                    target.display()
                ),
            )
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(PlanError::new(
                "timestamp",
                format!("compared output {} is not a regular file", target.display()),
            ));
        }
        primary.push(target.clone());
    }
    if primary.is_empty() {
        return Err(PlanError::new(
            "timestamp",
            format!(
                "prerequisite external unit {}/{} names no compared outputs",
                facts.package, facts.hash
            ),
        ));
    }
    // Cargo computes a branch of `only_requires_rmeta` from the dependency
    // target kind: it is false only for a unit whose sole crate type is rlib.
    let requires_upstream_objects = !(primary.len() == 1
        && primary[0]
            .extension()
            .and_then(|extension| extension.to_str())
            == Some("rlib"));
    let mut files = BTreeSet::new();
    let mut rmeta = None;
    for target in primary {
        if !requires_upstream_objects {
            let candidate = target.with_extension("rmeta");
            let metadata = fs::symlink_metadata(&candidate).map_err(|error| {
                PlanError::new(
                    "timestamp",
                    format!(
                        "rlib prerequisite {}/{} has no compared rmeta output {}: {error}",
                        facts.package,
                        facts.hash,
                        candidate.display()
                    ),
                )
            })?;
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(PlanError::new(
                    "timestamp",
                    format!(
                        "rlib prerequisite {}/{} compared rmeta output {} is not a regular file",
                        facts.package,
                        facts.hash,
                        candidate.display()
                    ),
                ));
            }
            files.insert(candidate.clone());
            rmeta = Some(candidate);
        }
        files.insert(target);
    }
    Ok(ExternalOutputs {
        files,
        rmeta,
        requires_upstream_objects,
    })
}

/// Whether an external unit is Cargo's build-script *run* step, whose
/// fingerprint compares its stdout/output file rather than rustc artifacts.
fn external_is_run_build_script(fingerprint: &Path) -> Result<bool, PlanError> {
    let metadata = match fs::symlink_metadata(fingerprint) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(PlanError::new(
                "timestamp",
                format!(
                    "cannot inspect prerequisite external fingerprint {}: {error}",
                    fingerprint.display()
                ),
            ));
        }
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Ok(false);
    }
    for entry in read_dir_sorted(fingerprint).map_err(|error| {
        PlanError::new(
            "timestamp",
            format!(
                "cannot enumerate prerequisite external fingerprint {}: {error}",
                fingerprint.display()
            ),
        )
    })? {
        let Some(name) = entry.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if name.starts_with("run-build-script-") && name.ends_with(".json") {
            return Ok(true);
        }
    }
    Ok(false)
}

fn time_from_ns(nanos: i128) -> Option<SystemTime> {
    let nanos = u64::try_from(nanos).ok()?;
    UNIX_EPOCH.checked_add(Duration::from_nanos(nanos))
}

/// Recognized profile layout family.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ProfileKind {
    /// No recognized legacy-only root/build-script content was observed.
    #[default]
    Modern,
    /// Recognized legacy content and at least one positively evidenced modern
    /// whole unit coexist in one profile.
    Mixed,
}

/// Recognized profile layout facts used to admit genuine old/new coexistence.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ProfileLayout {
    pub(crate) kind: ProfileKind,
    /// Modern `build/<package>/<hash>` units with positive fingerprint
    /// evidence. An empty hash-shaped directory is not evidence.
    pub(crate) modern_unit_paths: Vec<PathBuf>,
    /// Profile-root-relative recognized legacy-only directories that must
    /// never be seeded.
    ///
    /// `incremental/` is deliberately absent: Cargo 1.100.1 still writes the
    /// profile-level incremental cache, so it is shared state with its own
    /// existing planning rules rather than legacy evidence.
    pub(crate) legacy: Vec<PathBuf>,
    /// Unrecognized build entries. They are not positively legacy, so a mixed
    /// clone preserves them verbatim as inert donor state; only the recognized
    /// legacy set is excluded.
    pub(crate) unknown: Vec<PathBuf>,
}

/// Inspect the profile without applying mixed-admission policy.
pub(crate) fn inspect_profile_layout(profile_root: &Path) -> Result<ProfileLayout, PlanError> {
    let mut layout = ProfileLayout::default();
    for legacy in ["deps", ".fingerprint"] {
        let path = profile_root.join(legacy);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                return Err(PlanError::new(
                    "layout",
                    format!("legacy marker {} is not a real directory", path.display()),
                ));
            }
            Ok(_) => {
                layout.legacy.push(PathBuf::from(legacy));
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

    let build = profile_root.join("build");
    match fs::symlink_metadata(&build) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(PlanError::new(
                    "layout",
                    format!("build path {} is not a real directory", build.display()),
                ));
            }
            for package in read_dir_sorted(&build)? {
                let Some(package_file_name) = package.file_name() else {
                    continue;
                };
                let relative = PathBuf::from("build").join(package_file_name);
                let Some(package_name) = package_file_name.to_str() else {
                    layout.unknown.push(relative);
                    continue;
                };
                let metadata = fs::symlink_metadata(&package).map_err(|error| {
                    PlanError::new(
                        "io",
                        format!("cannot inspect {}: {error}", package.display()),
                    )
                })?;
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    layout.unknown.push(relative);
                    continue;
                }
                if legacy_build_script_shape(package_name)
                    && is_legacy_build_script(&package, package_name)?
                {
                    layout.legacy.push(relative);
                    continue;
                }

                let mut has_modern_unit = false;
                for unit in read_dir_sorted(&package)? {
                    let Some(unit_file_name) = unit.file_name() else {
                        continue;
                    };
                    let relative_unit = relative.join(unit_file_name);
                    let Some(unit_name) = unit_file_name.to_str() else {
                        layout.unknown.push(relative_unit);
                        continue;
                    };
                    let metadata = fs::symlink_metadata(&unit).map_err(|error| {
                        PlanError::new("io", format!("cannot inspect {}: {error}", unit.display()))
                    })?;
                    if metadata.file_type().is_symlink() || !metadata.is_dir() {
                        layout.unknown.push(relative_unit);
                        continue;
                    }
                    if is_unit_hash(unit_name) && is_positive_modern_unit(profile_root, &unit)? {
                        has_modern_unit = true;
                        layout.modern_unit_paths.push(relative_unit);
                    } else {
                        layout.unknown.push(relative_unit);
                    }
                }
                if !has_modern_unit {
                    // A `<package>-<16-hex>` name alone is not legacy proof.
                    // Cargo package names are arbitrary and may legitimately
                    // end in a hash-shaped suffix; an interrupted modern unit
                    // under such a package must stay modern material. Only the
                    // exact old compile/run evidence checked above may classify
                    // this directory as legacy.
                    layout.unknown.push(relative);
                }
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(PlanError::new(
                "io",
                format!(
                    "cannot inspect build directory {}: {error}",
                    build.display()
                ),
            ));
        }
    }
    layout.modern_unit_paths.sort();
    layout.legacy.sort();
    layout.unknown.sort();
    Ok(layout)
}

/// Accept a mixed profile only when it also contains at least one positively
/// evidenced modern whole unit and no unrecognized build entries. A pure
/// old-toolchain profile remains refused exactly as before.
pub(crate) fn classify_profile_layout(profile_root: &Path) -> Result<ProfileLayout, PlanError> {
    let mut layout = inspect_profile_layout(profile_root)?;
    if layout.legacy.is_empty() {
        layout.kind = ProfileKind::Modern;
        return Ok(layout);
    }
    if layout.modern_unit_paths.is_empty() {
        return Err(PlanError::new(
            "layout",
            format!(
                "profile {} contains legacy {} but no positively evidenced modern whole unit; only \
                 Cargo {} modern whole units are accepted",
                profile_root.display(),
                layout
                    .legacy
                    .iter()
                    .map(|path| path.to_string_lossy())
                    .collect::<Vec<_>>()
                    .join(", "),
                supported_cargo_versions()
            ),
        ));
    }
    // Unrecognized build entries are inert: they have no positively evidenced
    // fingerprint, so preserving them cannot grant reuse. Only the recognized
    // legacy set (deps/.fingerprint plus old package-hash directories) is
    // excluded from the whole-target clone.
    layout.kind = ProfileKind::Mixed;
    Ok(layout)
}

pub(crate) fn reject_legacy_layout(profile_root: &Path) -> Result<(), PlanError> {
    classify_profile_layout(profile_root).map(|_| ())
}

/// Match the direct-child shape of Cargo 1.91's build-script compile or run
/// directory. Generated contents under a real run's `out` are never staged.
///
/// A genuinely interrupted run may contain only `invoked.timestamp` and an
/// empty `out/` directory. That is still positive legacy evidence: the old
/// package-hash directory cannot belong to a modern whole unit, and the state
/// must be excluded rather than treated as unexplained modern material.
fn is_legacy_build_script(directory: &Path, name: &str) -> Result<bool, PlanError> {
    let (_, hash) = name
        .rsplit_once('-')
        .expect("checked legacy directory name");
    let executable = format!("build_script_build-{hash}");
    let dep_info = format!("{executable}.d");
    let mut names = BTreeSet::new();
    for entry in read_dir_sorted(directory)? {
        let Some(name) = entry.file_name().and_then(|name| name.to_str()) else {
            return Ok(false);
        };
        let metadata = fs::symlink_metadata(&entry).map_err(|error| {
            PlanError::new("io", format!("cannot inspect {}: {error}", entry.display()))
        })?;
        if !(if name == "out" {
            metadata.is_dir()
        } else {
            metadata.is_file()
        }) {
            return Ok(false);
        }
        names.insert(name.to_owned());
    }
    let exact_run = names.iter().map(String::as_str).eq([
        "invoked.timestamp",
        "out",
        "output",
        "root-output",
        "stderr",
    ]);
    let exact_compile = names.iter().map(String::as_str).eq([
        "build-script-build",
        executable.as_str(),
        dep_info.as_str(),
    ]);
    // A genuine old run always leaves a direct `invoked.timestamp` file and an
    // `out/` directory. Extra regular files can be generated by the build
    // script, but any other directory (notably a modern hash-named nested
    // unit) means this package directory is not the old direct run shape.
    let interrupted_run = names.contains("invoked.timestamp") && names.contains("out");
    Ok(exact_run || exact_compile || interrupted_run)
}

/// The mixed path accepts any positively evidenced modern unit directory, not
/// only the reusable lib/bin shapes. Test, example, and build-script units are
/// still excluded by the member rules, but their genuine fingerprint plus
/// compile or run payload proves the directory is modern rather than legacy.
/// A hash-shaped directory, empty `out/`, or standalone JSON is not proof.
fn is_positive_modern_unit(profile: &Path, unit: &Path) -> Result<bool, PlanError> {
    let fingerprint = unit.join("fingerprint");
    let metadata = match fs::symlink_metadata(&fingerprint) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(PlanError::new(
                "io",
                format!("cannot inspect {}: {error}", fingerprint.display()),
            ));
        }
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Ok(false);
    }
    let out = unit.join("out");
    let run = unit.join("run");
    let documents: Vec<_> = read_dir_sorted(&fingerprint)?
        .into_iter()
        .filter(|path| path.extension() == Some(OsStr::new("json")))
        .collect();
    let [document] = documents.as_slice() else {
        return Ok(false);
    };
    let Some(class) = document.file_stem().and_then(OsStr::to_str) else {
        return Ok(false);
    };
    if class.is_empty() {
        return Ok(false);
    }
    let regular = |path: &Path, min_len| {
        fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.len() >= min_len)
    };
    let dep = fingerprint.join(format!("dep-{class}"));
    let marker = fingerprint.join(class);
    if !regular(document, 1) || !regular(&marker, 16) {
        return Ok(false);
    }
    if !read_limited(&marker, 17).is_ok_and(|bytes| {
        std::str::from_utf8(&bytes)
            .ok()
            .is_some_and(|text| parse_unit_hash_text(text.trim()).is_some())
    }) {
        return Ok(false);
    }
    let Ok(json) = serde_json::from_slice::<serde_json::Value>(&read_limited(
        document,
        MAX_FINGERPRINT_JSON_BYTES,
    )?) else {
        return Ok(false);
    };
    let common = [
        "rustc",
        "target",
        "profile",
        "path",
        "config",
        "compile_kind",
    ]
    .iter()
    .all(|key| json[*key].is_u64())
        && ["features", "declared_features"]
            .iter()
            .all(|key| json[*key].is_string())
        && json["deps"].as_array().is_some_and(|deps| {
            deps.iter().all(|dep| {
                dep.as_array().is_some_and(|parts| {
                    parts.len() == 4
                        && parts[0].is_u64()
                        && parts[1].is_string()
                        && parts[2].is_boolean()
                        && parts[3].is_u64()
                })
            })
        })
        && json["rustflags"]
            .as_array()
            .is_some_and(|flags| flags.iter().all(serde_json::Value::is_string));
    if !common {
        return Ok(false);
    }

    // A build-script run unit lives in `run/` and records its own executed
    // timestamp there; only compile units have out/ payload plus a dep- file.
    if class.starts_with("run-build-script-") {
        if !regular(&run.join("invoked.timestamp"), 1) {
            return Ok(false);
        }
        return directory_has_payload(&run);
    }

    if !regular(&fingerprint.join("invoked.timestamp"), 0) || !regular(&dep, 1) {
        return Ok(false);
    }
    let expected_dep = Path::new(profile.file_name().expect("profile name"))
        .join(dep.strip_prefix(profile).expect("unit under profile"));
    if !(json["local"]
        .as_array()
        .is_some_and(|local| local.len() == 1)
        && json["local"][0]["CheckDepInfo"]["fingerprint"].as_str() == Some("mtime")
        && json["local"][0]["CheckDepInfo"]["dep_info"]
            .as_str()
            .map(Path::new)
            == Some(expected_dep.as_path()))
    {
        return Ok(false);
    }
    directory_has_payload(&out)
}

fn directory_has_payload(path: &Path) -> Result<bool, PlanError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(PlanError::new(
                "io",
                format!("cannot inspect {}: {error}", path.display()),
            ));
        }
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Ok(false);
    }
    for entry in read_dir_sorted(path)? {
        let metadata = fs::symlink_metadata(&entry).map_err(|error| {
            PlanError::new("io", format!("cannot inspect {}: {error}", entry.display()))
        })?;
        if metadata.is_file() && !metadata.file_type().is_symlink() && metadata.len() > 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether a top-level `build/` entry has the exact legacy build-script shape
/// `build/<package>-<16-hex>`. Modern package names are arbitrary; a package
/// directory that owns a modern hash unit is classified modern before this
/// helper is consulted.
fn legacy_build_script_shape(name: &str) -> bool {
    name.rsplit_once('-')
        .is_some_and(|(_, suffix)| is_unit_hash(suffix))
}

fn summary_reasons(
    admitted: usize,
    excluded: usize,
    timestamp: i128,
    files: usize,
    excluded_report: &[ExcludedMember],
) -> Vec<String> {
    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for member in excluded_report {
        *counts.entry(member.reason).or_insert(0) += 1;
    }
    let mut reasons = vec![
        format!(
            "existing Cargo {} modern whole units: admitted={admitted}, excluded={excluded}, \
             planned_files={files}",
            supported_cargo_versions()
        ),
        "mtime evidence is accepted only inside the trusted isolated same-commit trial; it does \
         not authenticate an arbitrary donor and backdated sources can deceive a generic checker"
            .to_owned(),
        format!(
            "one common timestamp of {timestamp} ns is assigned to every admitted local unit \
             file, including invoked.timestamp and the dep-* freshness marker, so Cargo's \
             inclusive source comparison is the only mtime boundary"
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

/// Package metadata that Cargo injects into the rustc environment.
///
/// These values are authoritative `cargo metadata` fields (parsed from the same
/// pinned manifest) rather than guesses from a build directory name.
#[derive(Clone, Debug, Default)]
pub(crate) struct PackageEnv {
    pub(crate) name: String,
    pub(crate) version: Option<String>,
    pub(crate) authors: Vec<String>,
    pub(crate) description: Option<String>,
    pub(crate) homepage: Option<String>,
    pub(crate) repository: Option<String>,
    pub(crate) license: Option<String>,
    pub(crate) license_file: Option<String>,
    pub(crate) readme: Option<String>,
    pub(crate) rust_version: Option<String>,
}

/// The stable package facts used for classification. The lookup key is the
/// modern layout's package component (Cargo's package name), not a crate name.
pub(crate) struct PackageFacts {
    pub(crate) root: PathBuf,
    pub(crate) origin: PackageOrigin,
    pub(crate) build_script: bool,
    pub(crate) native_links: bool,
    pub(crate) env: PackageEnv,
    pub(crate) targets: Vec<MetadataTarget>,
}

/// The only two Cargo target shapes this bounded trial can reuse locally.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TargetFlavor {
    /// Default `[lib]` (`kind=["lib"]`) or explicit `crate-type=["rlib"]`
    /// (`kind=["rlib"]`), both of which emit one rlib and one rmeta.
    Rlib,
    /// An exact `proc-macro = true` target. It is reused only as a
    /// compilation-time input; it is never a linked application artifact.
    ProcMacro,
}

impl TargetFlavor {
    fn from_metadata(target: &MetadataTarget) -> Result<Self, (&'static str, String)> {
        let kind = exact_single(&target.kind);
        let crate_types = exact_single(&target.crate_types);
        match (kind, crate_types) {
            (Some("lib"), Some("lib")) | (Some("rlib"), Some("rlib")) => Ok(Self::Rlib),
            (Some("proc-macro"), Some("proc-macro")) => Ok(Self::ProcMacro),
            _ => Err((
                REASON_UNSUPPORTED_TARGET,
                format!(
                    "Cargo target {:?} has kind {:?} and crate_types {:?}; only \
                     default-lib/explicit-rlib and an exact proc-macro target are reusable",
                    target.name, target.kind, target.crate_types
                ),
            )),
        }
    }
}

fn exact_single(values: &[String]) -> Option<&str> {
    match values {
        [value] => Some(value.as_str()),
        _ => None,
    }
}

fn is_library_metadata_target(target: &MetadataTarget) -> bool {
    // Cargo metadata can give a non-library target a library-looking
    // crate_type (for example `kind=["example"], crate_types=["rlib"]`).
    // Select the target by its Cargo kind first; crate_types is validated only
    // after the exact target has been selected.
    target.kind.iter().any(|value| {
        matches!(
            value.as_str(),
            "lib" | "rlib" | "proc-macro" | "cdylib" | "dylib" | "staticlib"
        )
    })
}

/// Resolve the exact Cargo metadata target that owns a `lib-<name>` unit.
///
/// A package can legitimately contain a lib and a bin (or test/example) with
/// the same target name. Only targets that describe a library are candidates;
/// the class prefix already says this unit is a library. Anything missing,
/// duplicated, mixed, or outside the two admitted shapes fails closed.
fn library_target_flavor(
    facts: &PackageFacts,
    class_name: &str,
) -> Result<TargetFlavor, (&'static str, String)> {
    let named: Vec<&MetadataTarget> = facts
        .targets
        .iter()
        .filter(|target| target.name == class_name)
        .collect();
    if named.is_empty() {
        return Err((
            REASON_UNVERIFIED,
            format!(
                "Cargo metadata has no target named {class_name:?} for package {:?}",
                facts.env.name
            ),
        ));
    }
    let mut candidates = named
        .into_iter()
        .filter(|target| is_library_metadata_target(target));
    let Some(target) = candidates.next() else {
        return Err((
            REASON_UNSUPPORTED_TARGET,
            format!(
                "Cargo target {class_name:?} of package {:?} is not a library target",
                facts.env.name
            ),
        ));
    };
    if candidates.next().is_some() {
        return Err((
            REASON_UNVERIFIED,
            format!(
                "Cargo metadata has more than one library target named {class_name:?} for \
                 package {:?}; refusing to guess",
                facts.env.name
            ),
        ));
    }
    TargetFlavor::from_metadata(target)
}

/// Require the exact linkable-output shape of an admitted library unit.
///
/// An ordinary lib/rlib unit must contain one `.rlib` and one `.rmeta`, and no
/// shared/static library or executable. Cargo's exact proc-macro exception is
/// the only shared-library unit this trial admits; it must contain one
/// platform proc-macro dylib/so and no rlib/rmeta/static archive. `.d` and
/// codegen `.o` files are compilation bookkeeping, not linkable outputs.
fn validate_reusable_outputs(
    flavor: TargetFlavor,
    out: &Path,
    files: &[PathBuf],
    raw_targets: &[PathBuf],
) -> Option<(&'static str, String)> {
    let mut rlib = 0_usize;
    let mut rmeta = 0_usize;
    let mut shared = 0_usize;
    let mut unexpected = Vec::new();
    for target in raw_targets {
        match target.extension().and_then(|extension| extension.to_str()) {
            Some("d") => {}
            Some("rlib") => rlib += 1,
            Some("rmeta") => rmeta += 1,
            Some("dylib" | "so") => shared += 1,
            _ => unexpected.push(target.display().to_string()),
        }
    }
    let mut unexpected_files = Vec::new();
    let mut file_rlib = 0_usize;
    let mut file_rmeta = 0_usize;
    let mut file_shared = 0_usize;
    for file in files {
        if !file.starts_with(out) {
            continue;
        }
        match file.extension().and_then(|extension| extension.to_str()) {
            Some("d") | Some("o") => {}
            Some("rlib") => file_rlib += 1,
            Some("rmeta") => file_rmeta += 1,
            Some("dylib" | "so") => file_shared += 1,
            _ => unexpected_files.push(file.display().to_string()),
        }
    }
    let shape = match flavor {
        TargetFlavor::Rlib => {
            if rlib == 1
                && rmeta == 1
                && shared == 0
                && file_rlib == 1
                && file_rmeta == 1
                && file_shared == 0
                && unexpected.is_empty()
                && unexpected_files.is_empty()
            {
                return None;
            }
            "one .rlib and one .rmeta"
        }
        TargetFlavor::ProcMacro => {
            if rlib == 0
                && rmeta == 0
                && shared == 1
                && file_rlib == 0
                && file_rmeta == 0
                && file_shared == 1
                && unexpected.is_empty()
                && unexpected_files.is_empty()
            {
                return None;
            }
            "one platform proc-macro dylib and no rlib/rmeta/static archive"
        }
    };
    Some((
        REASON_UNSUPPORTED_TARGET,
        format!(
            "unit output shape is not the admitted library shape ({shape}); raw targets \
             {:?}, unit files {:?}",
            unexpected, unexpected_files
        ),
    ))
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
            native_links: package
                .links
                .as_deref()
                .is_some_and(|links| !links.is_empty()),
            env: PackageEnv {
                name: package.name.clone(),
                version: package.version.clone(),
                authors: package.authors.clone(),
                description: package.description.clone(),
                homepage: package.homepage.clone(),
                repository: package.repository.clone(),
                license: package.license.clone(),
                license_file: package.license_file.clone(),
                readme: package.readme.clone(),
                rust_version: package.rust_version.clone(),
            },
            targets: package.targets.clone(),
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
    reusable_uplift_name: Option<String>,
    /// Whether another observed unit depends on this unit.
    has_consumer: bool,
    own_hash: Option<u64>,
    dep_hashes: Vec<u64>,
    invoked_mtime: Option<i128>,
    /// Cargo's internal dep-* freshness anchor mtime for this unit.
    anchor_mtime: Option<i128>,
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
        if self.requires_uplift && self.uplift.is_empty() && !self.has_consumer {
            return Some((
                REASON_UNVERIFIED,
                "root compiled unit has no matching uplifted output".to_owned(),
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
                // not the pure modern shape this trial accepts. Recognition is
                // shared with the profile classifier so both paths agree.
                if legacy_build_script_shape(&hash) {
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
        reusable_uplift_name: None,
        has_consumer: false,
        own_hash: None,
        dep_hashes: Vec::new(),
        invoked_mtime: None,
        anchor_mtime: None,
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

/// Record only matches for this unit; the whole-target planner requires one
/// owner across all units. In particular, a check unit shares the build unit's
/// fingerprint class but does not have its linked output.
fn record_example_alias_matches(
    profile_root: &Path,
    unit_dir: &Path,
    class_name: &str,
    hash: &str,
    files: &[PathBuf],
    uplift: &mut Vec<PathBuf>,
) -> Result<(), PlanError> {
    let examples = profile_root.join("examples");
    match fs::symlink_metadata(&examples) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
        Ok(_) => {
            return Err(PlanError::new(
                "path",
                format!(
                    "example output directory {} is not a real directory",
                    examples.display()
                ),
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(PlanError::new(
                "io",
                format!("cannot inspect {}: {error}", examples.display()),
            ));
        }
    }
    let crate_name = class_name.replace('-', "_");
    // Cargo keeps dashes in the binary alias, but rustc normalizes the
    // internal binary and both library filenames. Only libraries keep the
    // unit hash in their internal linked filenames.
    let outputs = std::iter::once((class_name.to_owned(), crate_name.clone())).chain(
        ["rlib", "dylib", "so", "a"].into_iter().map(|ext| {
            (
                format!("lib{crate_name}.{ext}"),
                format!("lib{crate_name}-{hash}.{ext}"),
            )
        }),
    );
    let out = unit_dir.join("out");
    for (alias_name, output_name) in outputs {
        let internal = out.join(output_name);
        if !files.contains(&internal) {
            continue;
        }
        let alias = examples.join(alias_name);
        match fs::symlink_metadata(&alias) {
            Ok(metadata) if metadata.is_file() => {}
            Ok(_) => {
                return Err(PlanError::new(
                    "path",
                    format!(
                        "example alias {} is not a regular non-symlink file",
                        alias.display()
                    ),
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(PlanError::new(
                    "io",
                    format!("cannot inspect {}: {error}", alias.display()),
                ));
            }
        }
        if uplift_matches_internal(&alias, &[internal])? {
            uplift.push(alias);
        }
    }
    Ok(())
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
        reusable_uplift_name: None,
        has_consumer: false,
        own_hash: None,
        dep_hashes: Vec::new(),
        invoked_mtime: None,
        anchor_mtime: None,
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
    let single_class = classes.len() == 1;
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
        let flavor = match context.packages.get(package).and_then(Option::as_ref) {
            Some(facts) => match library_target_flavor(facts, crate_name) {
                Ok(flavor) => Some(flavor),
                Err((reason, detail)) => {
                    unit.failure.get_or_insert((reason, detail));
                    None
                }
            },
            // A missing/ambiguous package is reported by classification_failure;
            // do not invent a target shape before that check runs.
            None => None,
        };
        Some((ClassKind::Lib, crate_name.to_owned(), flavor))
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
        unit.failure.get_or_insert_with(|| {
            (
                REASON_UNSUPPORTED_TARGET,
                format!(
                    "fingerprint class {class:?} is a linked binary, test harness, bench, or \
                     example target; only ordinary library rlib units are reusable"
                ),
            )
        });
        Some((ClassKind::Bin, name.to_owned(), None))
    } else {
        None
    };
    let Some((class_kind, class_name, target_flavor)) = class_kind else {
        if single_class
            && let Some(example_name) = class
                .strip_prefix("example-")
                .filter(|name| !name.is_empty())
        {
            record_example_alias_matches(
                context.profile_root,
                dir,
                example_name,
                hash,
                &unit.files,
                &mut unit.uplift,
            )?;
        }
        unit.failure.get_or_insert_with(|| {
            (
                REASON_UNSUPPORTED_TARGET,
                format!(
                    "fingerprint class {class:?} is not an ordinary library unit this trial plans"
                ),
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
    // are workspace-root relative; they are NOT package-root relative. A raw
    // path may legitimately climb above the package root (for example
    // `include_str!("../../../README.md")`); it may not leave the donor
    // worktree unless it is an absolute path to an already-shared external
    // package source root.
    let donor_source_boundary = if facts.root.starts_with(context.donor_worktree) {
        context.donor_worktree
    } else {
        &facts.root
    };
    let mut raw_sources = Vec::new();
    for source in &raw_union.sources {
        let resolved = if source.is_absolute() {
            resolve_absolute_checked(
                source,
                &[context.donor_worktree, context.donor_target, &facts.root],
            )
        } else {
            resolve_path(context.workspace_root, source, donor_source_boundary)
        };
        match resolved {
            Ok(path) => raw_sources.push(path),
            Err(detail) => {
                unit.failure.get_or_insert_with(|| {
                    (
                        REASON_UNVERIFIED,
                        format!("raw source {source:?} cannot be normalized: {detail}"),
                    )
                });
            }
        }
    }
    raw_sources.sort();
    raw_sources.dedup();
    raw_sources = canonicalize_source_set(raw_sources, REASON_STALE_SOURCE, &mut unit.failure);
    // A raw `.d` prerequisite may be an absolute donor source path, generated
    // output, or a proxy/alias spelling. Only the Cargo-observed inputs below
    // decide admission: the encoded dep-info and the package inventory. Raw
    // `.d` is a diagnostic record here, so it is intentionally not a second
    // admission gate.
    let mut raw_targets = Vec::new();
    for target in &raw_union.targets {
        let resolved = if target.is_absolute() {
            resolve_absolute_checked(target, &[context.donor_target])
        } else {
            resolve_path(context.workspace_root, target, context.workspace_root)
        };
        match resolved {
            Ok(path) => raw_targets.push(path),
            Err(detail) => {
                unit.failure.get_or_insert_with(|| {
                    let marker = if target.is_absolute()
                        && target.strip_prefix(context.donor_worktree).is_ok()
                    {
                        "raw dep-info keeps absolute donor path"
                    } else {
                        "raw output"
                    };
                    (REASON_UNVERIFIED, format!("{marker} {target:?}: {detail}"))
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
    if let Some(flavor) = target_flavor {
        if let Some((reason, detail)) =
            validate_reusable_outputs(flavor, &out, &unit.files, &raw_targets)
        {
            unit.failure.get_or_insert((reason, detail));
        } else if single_class {
            let extension = match flavor {
                TargetFlavor::Rlib => "rlib",
                TargetFlavor::ProcMacro => std::env::consts::DLL_EXTENSION,
            };
            if unit.files.iter().any(|file| {
                file.starts_with(&out) && file.extension() == Some(OsStr::new(extension))
            }) {
                unit.reusable_uplift_name = Some(format!("lib{class_name}.{extension}"));
            }
        }
    }

    // Resolve Cargo's encoded paths in their own coordinate spaces. Package-
    // and workspace-relative entries may contain `..` for in-worktree files
    // above the package root; BuildRootRelative entries may also carry an
    // absolute donor path, which Cargo's own `make_absolute_path` accepts
    // verbatim. Every resolution is boundary- and no-follow-checked.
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
            let resolved = if path.is_absolute() {
                resolve_absolute_checked(
                    path,
                    &[context.donor_worktree, context.donor_target, &facts.root],
                )
            } else {
                let boundary = if facts.root.starts_with(context.donor_worktree) {
                    context.donor_worktree
                } else {
                    facts.root.as_path()
                };
                resolve_path(&root, path, boundary)
            };
            // Cargo keeps an absolute path verbatim in its encoded dep-info.
            // After relocation Cargo will stat that donor object, not the
            // recipient copy, so a later recipient edit could stay Fresh
            // forever. The exclusion is checked twice and fails closed:
            //
            // * the original spelling, for a plainly absolute donor path; and
            // * the resolved canonical object, so an alias or symlink spelling
            //   (`/var` -> `/private/var`, a scratch alias, or a bound path)
            //   that names a donor file is still refused.
            //
            // A relative entry that resolves to a donor file is also refused:
            // that is the same non-portable evidence in a different coordinate
            // space. Absolute shared paths outside the worktree (registry/git
            // sources) are immutable terminals and stay admissible.
            let spelled_donor = path.is_absolute() && path.starts_with(context.donor_worktree);
            // Only an absolute entry can be a donor-bound alias. A relative
            // package/workspace path is normally resolved to an absolute
            // in-worktree object and must stay admissible.
            let resolved_donor = path.is_absolute()
                && resolved
                    .as_ref()
                    .is_ok_and(|resolved| resolved.starts_with(context.donor_worktree));
            let donor_path = match &resolved {
                Ok(resolved) => resolved.clone(),
                Err(_) => path.clone(),
            };
            if spelled_donor || resolved_donor {
                unit.failure.get_or_insert_with(|| {
                    (
                        REASON_UNVERIFIED,
                        format!(
                            "encoded dep-info keeps absolute donor path {}; Cargo would compare \
                             the donor object after relocation instead of the recipient copy",
                            donor_path.display()
                        ),
                    )
                });
                continue;
            }
            match resolved {
                Ok(resolved) => {
                    internal_sources.push(resolved);
                }
                Err(detail) => {
                    unit.failure.get_or_insert_with(|| {
                        (
                            REASON_UNVERIFIED,
                            format!("internal dep-info path {path:?}: {detail}"),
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
    // The per-entry check above already rejects an absolute/alias spelling
    // whose resolved object lives under the donor. Do not reject relative
    // entries merely because their canonical in-worktree object is absolute:
    // that is the normal package/workspace-relative source set.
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
        // Raw `.d` prerequisites outside the unit's package are still build
        // inputs. They are mapped into the recipient and byte-compared below;
        // only generated target paths were rejected above.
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
    let encoded_env = encoded.as_ref().map(|encoded| encoded.env.clone());
    if let Some((reason, detail)) = classify_environment(
        &raw_env,
        encoded_env.as_ref(),
        facts,
        class_kind,
        &class_name,
        context.donor_worktree,
        context.donor_target,
    ) {
        unit.failure.get_or_insert((reason, detail));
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
                if unit
                    .reusable_uplift_name
                    .as_ref()
                    .is_some_and(|alias| alias != &name)
                {
                    continue;
                }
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
            let value = mtime_ns(&metadata)?;
            unit.anchor_mtime = Some(value);
            value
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

/// Encode the `files` section of one Cargo `fingerprint/dep-*` marker with no
/// env inputs. This is the inverse of [`decode_encoded_dep_info`] for the
/// absolute-path rejection test; it deliberately writes path type 1 so a unit's
/// encoded dep-info can keep an absolute donor path regardless of what the
/// supported Cargo on this host writes.
#[cfg(test)]
fn encode_encoded_dep_info(files: &[(u8, &Path)]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&1_u32.to_le_bytes());
    bytes.push(u8::MAX);
    bytes.push(1);
    bytes.extend_from_slice(&(files.len() as u32).to_le_bytes());
    for (path_type, path) in files {
        bytes.push(*path_type);
        let text = path.as_os_str().as_encoded_bytes();
        bytes.extend_from_slice(&(text.len() as u32).to_le_bytes());
        bytes.extend_from_slice(text);
        bytes.push(0);
    }
    bytes.extend_from_slice(&0_u32.to_le_bytes());
    bytes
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

/// Resolve a path written in a known coordinate space, allowing `..` while
/// requiring the result to stay inside `boundary`.
///
/// Relative paths are joined to `root`; absolute paths are resolved from `/`.
/// A parent component may climb but never out of `boundary` (for absolute
/// external paths the caller passes `/` so only the filesystem root limits it).
/// The resolved chain is no-follow checked: `canonicalize` must reproduce the
/// lexical candidate exactly, which rejects a symlink anywhere in the ancestry
/// and any alias spelling, so an escape cannot be hidden behind a link.
fn resolve_path(root: &Path, path: &Path, boundary: &Path) -> Result<PathBuf, String> {
    if path.is_absolute() {
        return Err("absolute paths use resolve_absolute_checked".to_owned());
    }
    if !root.starts_with(boundary) {
        return Err(format!(
            "relative root {} is outside its boundary {}",
            root.display(),
            boundary.display()
        ));
    }
    let mut output = root.to_path_buf();
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => {
                return Err("relative path contains an absolute component".to_owned());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if output.as_os_str() == boundary.as_os_str()
                    || !output.pop()
                    || !output.starts_with(boundary)
                {
                    return Err(format!("parent component escapes its boundary in {path:?}"));
                }
            }
            Component::Normal(part) => output.push(part),
        }
    }
    if !output.starts_with(boundary) {
        return Err(format!(
            "path {} resolves outside its boundary {}",
            output.display(),
            boundary.display()
        ));
    }
    let real = fs::canonicalize(&output)
        .map_err(|error| format!("cannot canonicalize {}: {error}", output.display()))?;
    if real != output {
        return Err(format!(
            "path {} resolves through a symlink or alias to {}",
            output.display(),
            real.display()
        ));
    }
    Ok(real)
}

/// Resolve an absolute path (possibly spelled through `..` or the macOS
/// `/var` alias) and require its real object to live under one of `allowed`.
///
/// The lexical climb is bounded by the filesystem root; the canonical form is
/// then membership-checked against the canonical worktree/target/package roots, so an alias
/// spelling or a symlink cannot smuggle a foreign file into the source set.
fn resolve_absolute_checked(path: &Path, allowed: &[&Path]) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err("path is not absolute".to_owned());
    }
    let mut output = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => output.push(prefix.as_os_str()),
            Component::RootDir => output.push(Path::new("/")),
            Component::CurDir => {}
            Component::ParentDir => {
                if !output.pop() {
                    return Err(format!(
                        "absolute path escapes the root: {}",
                        path.display()
                    ));
                }
            }
            Component::Normal(part) => output.push(part),
        }
    }
    let real = fs::canonicalize(&output)
        .map_err(|error| format!("cannot canonicalize {}: {error}", output.display()))?;
    let Some(boundary) = allowed
        .iter()
        .filter(|boundary| real.starts_with(boundary))
        .max_by_key(|boundary| boundary.components().count())
    else {
        return Err(format!(
            "{} resolves outside every allowed root",
            real.display()
        ));
    };
    // Locate the lexical spelling of the allowed boundary. On macOS `/var`
    // often aliases `/private/var`; that alias is fine, but a real symlink
    // below the boundary is not.
    let mut lexical_boundary = None;
    let mut prefix = PathBuf::new();
    for component in output.components() {
        match component {
            Component::Prefix(prefix_component) => prefix.push(prefix_component.as_os_str()),
            Component::RootDir => prefix.push(Path::new("/")),
            Component::Normal(part) => prefix.push(part),
            Component::CurDir | Component::ParentDir => {
                return Err(format!("{} is not normalized", output.display()));
            }
        }
        if fs::canonicalize(&prefix).is_ok_and(|candidate| candidate == *boundary) {
            lexical_boundary = Some(prefix.clone());
            break;
        }
    }
    let Some(lexical_boundary) = lexical_boundary else {
        return Err(format!(
            "cannot locate the allowed root spelling for {}",
            output.display()
        ));
    };
    let rest = output
        .strip_prefix(&lexical_boundary)
        .map_err(|_| format!("{} is not below its allowed root", output.display()))?;
    let mut cursor = lexical_boundary;
    let parts: Vec<_> = rest.components().collect();
    for (index, part) in parts.iter().enumerate() {
        cursor.push(part.as_os_str());
        let metadata = fs::symlink_metadata(&cursor)
            .map_err(|error| format!("cannot inspect {}: {error}", cursor.display()))?;
        if metadata.file_type().is_symlink() {
            return Err(format!("{} is a symlink", cursor.display()));
        }
        if index + 1 < parts.len() && !metadata.is_dir() {
            return Err(format!("{} is not a directory", cursor.display()));
        }
    }
    Ok(real)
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

pub(crate) fn same_file_bytes(left: &Path, right: &Path) -> io::Result<bool> {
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

/// Return `Ok(())` when every observed env input is acceptable for reuse, or
/// `Some((reason, detail))` when it must be excluded.
///
/// Ordinary recorded env variables — including absent ones such as
/// `LEPTOS_OUTPUT_NAME` and `FERUN_TEST_X` — are compared after publication
/// and kept because Cargo's encoded fingerprint actually retains them.
///
/// Cargo-injected variables keep only exact known identical recipient values:
/// `CARGO_PKG_*` plus `CARGO_CRATE_NAME`/`CARGO_BIN_NAME` must match the
/// authoritative metadata fields for this package and target class. Any other
/// injected value or a different value fails closed.
#[must_use]
fn classify_environment(
    raw_env: &BTreeMap<String, Option<String>>,
    encoded_env: Option<&Vec<(String, Option<String>)>>,
    facts: &PackageFacts,
    class_kind: ClassKind,
    class_name: &str,
    donor_worktree: &Path,
    donor_target: &Path,
) -> Option<(&'static str, String)> {
    let donor_text = donor_worktree.to_string_lossy();
    let target_text = donor_target.to_string_lossy();

    for (name, value) in raw_env {
        if forbidden_env_name(name) {
            return Some((
                REASON_ENV_PATH,
                format!("environment path input {name} is not relocatable"),
            ));
        }
        if let Some(value) = value
            && (value.contains(donor_text.as_ref()) || value.contains(target_text.as_ref()))
        {
            return Some((
                REASON_ENV_PATH,
                format!("environment input {name} contains the donor path"),
            ));
        }
        if is_safe_metadata_env(name) {
            let Some(expected) = package_metadata_env(name, facts, class_kind, class_name) else {
                return Some((
                    REASON_ENV_UNKNOWN,
                    format!("injected {name} has no Cargo metadata identity for {class_name}"),
                ));
            };
            match expected {
                InjectedEnv::Value(expected) => {
                    if value.as_deref() == Some(expected.as_str()) {
                        continue;
                    }
                    return Some((
                        REASON_ENV_UNKNOWN,
                        format!(
                            "injected {name}={value:?} does not match Cargo metadata identity \
                             {expected:?} for {class_name}"
                        ),
                    ));
                }
                InjectedEnv::Absent => {
                    // Cargo does not inject this name for this target class.
                    // Its presence or absence is admissible only when Cargo's
                    // encoded marker retains the same state for comparison;
                    // otherwise a later recipient environment could differ and
                    // Cargo would still return a stale Fresh.
                    if encoded_env_agrees(encoded_env, name, value.as_ref()) {
                        continue;
                    }
                    return Some((
                        REASON_ENV_UNKNOWN,
                        format!(
                            "environment input {name}={value:?} is not injected by Cargo for \
                             {class_name} and is not retained by Cargo's encoded marker"
                        ),
                    ));
                }
            }
        }
        if retained_by_encoded(encoded_env, name) {
            // Cargo's binary fingerprint retained this variable. It is compared
            // after publication and stays invariant across worktrees.
            continue;
        }
        return Some((
            REASON_ENV_UNKNOWN,
            format!("environment input {name} is not in the Cargo non-path allowlist"),
        ));
    }
    if let Some(encoded) = encoded_env {
        for (name, _) in encoded {
            if !raw_env.contains_key(name) {
                return Some((
                    REASON_ENV_UNKNOWN,
                    format!(
                        "internal dep-info tracks an environment input {name} that the raw record did not show"
                    ),
                ));
            }
        }
    }
    None
}

/// Whether Cargo's encoded dep-info marker retained this env variable. The raw
/// `.d` record is the broadest list; Cargo's encoded marker omits synthetic
/// command env vars, so presence here keeps an ordinary recorded variable.
fn retained_by_encoded(encoded: Option<&Vec<(String, Option<String>)>>, name: &str) -> bool {
    encoded
        .and_then(|entries| entries.iter().find(|(n, _)| n == name))
        .is_some()
}

/// Whether this env name derives from authoritative Cargo metadata and may be
/// admitted only at its exact metadata value.
fn is_safe_metadata_env(name: &str) -> bool {
    name.starts_with("CARGO_PKG_") || name == "CARGO_CRATE_NAME" || name == "CARGO_BIN_NAME"
}

/// Cargo's injection policy for one metadata-derived environment name.
enum InjectedEnv {
    /// Cargo injects this name with this exact value for the current class.
    Value(String),
    /// Cargo does not inject this name for the current class; the only
    /// acceptable state is absence.
    Absent,
}

/// The value Cargo injects for one metadata-derived env name.
///
/// Returns `None` only when the name is not metadata-derived at all. A
/// metadata-derived name that Cargo does not inject for this target class
/// returns [`InjectedEnv::Absent`], so callers can require agreement with
/// actual injection instead of treating a Cargo-tracked absence as unknown.
fn package_metadata_env(
    name: &str,
    facts: &PackageFacts,
    class_kind: ClassKind,
    class_name: &str,
) -> Option<InjectedEnv> {
    let value = match name {
        "CARGO_PKG_NAME" => facts.env.name.clone(),
        "CARGO_PKG_VERSION" => facts.env.version.clone()?,
        "CARGO_PKG_VERSION_MAJOR" => major_of(facts.env.version.as_deref()?),
        "CARGO_PKG_VERSION_MINOR" => minor_of(facts.env.version.as_deref()?),
        "CARGO_PKG_VERSION_PATCH" => patch_of(facts.env.version.as_deref()?),
        "CARGO_PKG_VERSION_PRE" => pre_of(facts.env.version.as_deref()?)
            .unwrap_or_default()
            .to_owned(),
        "CARGO_PKG_AUTHORS" => facts.env.authors.join(":"),
        "CARGO_PKG_DESCRIPTION" => facts.env.description.clone().unwrap_or_default(),
        "CARGO_PKG_HOMEPAGE" => facts.env.homepage.clone().unwrap_or_default(),
        "CARGO_PKG_REPOSITORY" => facts.env.repository.clone().unwrap_or_default(),
        "CARGO_PKG_LICENSE" => facts.env.license.clone().unwrap_or_default(),
        "CARGO_PKG_LICENSE_FILE" => facts.env.license_file.clone().unwrap_or_default(),
        "CARGO_PKG_README" => facts.env.readme.clone().unwrap_or_default(),
        "CARGO_PKG_RUST_VERSION" => facts.env.rust_version.clone().unwrap_or_default(),
        "CARGO_CRATE_NAME" => crate_name(class_name),
        "CARGO_BIN_NAME" => match class_kind {
            ClassKind::Bin => return Some(InjectedEnv::Value(class_name.to_owned())),
            ClassKind::Lib => return Some(InjectedEnv::Absent),
        },
        _ => return None,
    };
    Some(InjectedEnv::Value(value))
}

/// Whether Cargo's encoded marker retains the same presence and value as the
/// raw record for one environment name. Cargo 1.100.1 tracks a library's
/// `CARGO_BIN_NAME` absence exactly this way; an injected value that Cargo
/// really tracks must not be rejected merely because it came from Cargo.
fn encoded_env_agrees(
    encoded_env: Option<&Vec<(String, Option<String>)>>,
    name: &str,
    raw_value: Option<&String>,
) -> bool {
    encoded_env
        .and_then(|entries| entries.iter().find(|(n, _)| n == name))
        .map(|(_, value)| value.as_ref() == raw_value)
        .unwrap_or(false)
}

fn crate_name(name: &str) -> String {
    name.replace('-', "_")
}

fn major_of(version: &str) -> String {
    version_body(version)
        .split('.')
        .next()
        .unwrap_or(version)
        .to_owned()
}

fn minor_of(version: &str) -> String {
    let mut parts = version_body(version).split('.');
    parts.next();
    parts.next().unwrap_or("0").to_owned()
}

fn patch_of(version: &str) -> String {
    let mut parts = version_body(version).split('.');
    parts.next();
    parts.next();
    let patch = parts.next().unwrap_or("0");
    patch
        .split_once('-')
        .map_or_else(|| patch.to_owned(), |(p, _)| p.to_owned())
}

fn pre_of(version: &str) -> Option<&str> {
    version_body(version).split_once('-').map(|(_, pre)| pre)
}

fn version_body(version: &str) -> &str {
    version.split_once('+').map_or(version, |(body, _)| body)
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

impl TimestampSeam for UniformTimestamp {
    fn assign(&self, staged: &[StagedArtifact]) -> io::Result<Tick> {
        let timestamp = self.timestamp_ns;
        if timestamp < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "common timestamp is before the Unix epoch".to_owned(),
            ));
        }
        let time = time_from_ns(timestamp).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "common timestamp is not representable".to_owned(),
            )
        })?;
        // The planning clock must still be ahead. Otherwise assigning the
        // planned value now would expose a mtime at or after the current time.
        if timestamp >= now_ns() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "common timestamp {timestamp} is not before the assignment clock; refusing \
                     future exposure"
                ),
            ));
        }
        if staged.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no staged files received a timestamp",
            ));
        }
        let mut minimum = i128::MAX;
        let mut maximum = i128::MIN;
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
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&artifact.staged)?;
            file.set_times(FileTimes::new().set_modified(time))?;
            let after = identity_of(&artifact.staged).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    identity_message("timestamped clone", &artifact.staged, error),
                )
            })?;
            if !after.same_object(&current) || after.mtime_ns != timestamp {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "staged clone {} did not read back the common timestamp {timestamp}",
                        artifact.staged.display()
                    ),
                ));
            }
            minimum = minimum.min(after.mtime_ns);
            maximum = maximum.max(after.mtime_ns);
        }
        if minimum != timestamp || maximum != timestamp {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("timestamped files span {minimum}..={maximum}, not the common {timestamp}"),
            ));
        }
        Ok(Tick::from_unix_nanos(timestamp))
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

    const HOSTED_METADATA: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/hosted-output/macos-26.6.1/cargo-metadata.json"
    ));
    const HOSTED_CARGO_VERSION: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/hosted-output/macos-26.6.1/cargo-version.txt"
    ));

    fn set_test_mtime(path: &Path, nanos: i128) {
        let time = time_from_ns(nanos).expect("representable test mtime");
        let file = OpenOptions::new()
            .read(true)
            .open(path)
            .unwrap_or_else(|error| panic!("open {} for mtime: {error}", path.display()));
        file.set_times(FileTimes::new().set_modified(time))
            .unwrap_or_else(|error| panic!("set mtime on {}: {error}", path.display()));
    }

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
    fn pinned_cargo_validator_accepts_actual_hosted_cargo_version() {
        let cargo = Path::new("cargo");
        validate_pinned_cargo_output(
            cargo,
            HOSTED_CARGO_VERSION.as_bytes(),
            b"",
            true,
            "exit 0",
        )
        .unwrap_or_else(|error| {
            panic!(
                "actual hosted cargo --version sample was refused: {error}\nobserved output: {HOSTED_CARGO_VERSION:?}"
            )
        });
        let error = validate_pinned_cargo_output(
            cargo,
            HOSTED_CARGO_VERSION.as_bytes(),
            b"",
            false,
            "exit 1",
        )
        .expect_err("a failed cargo probe must still be refused with the observed values");
        assert!(
            error.to_string().contains("observed status exit 1"),
            "{error}"
        );
        assert!(
            error.to_string().contains(HOSTED_CARGO_VERSION.trim()),
            "{error}"
        );
    }

    #[test]
    fn pinned_cargo_validator_names_observed_version_and_supported_list() {
        let cargo = Path::new("/trusted/bin/cargo");
        for observed in [
            "cargo 1.99.0 (5f94df478 2026-08-27)\n",
            "cargo 9.9.9-beta.5 (111443f3d 2026-11-05)\n",
            "cargo 1.101.1 (000000000 2026-12-24)\n",
            "cargo 1.102.0 (000000000 2027-01-01)\n",
        ] {
            let error =
                match validate_pinned_cargo_output(cargo, observed.as_bytes(), b"", true, "exit 0")
                {
                    Ok(()) => panic!("{observed} unexpectedly accepted"),
                    Err(error) => error,
                };
            let rendered = error.to_string();
            assert!(
                rendered.contains(observed.split_whitespace().nth(1).unwrap()),
                "observed token must be named: {rendered}"
            );
            assert!(
                rendered.contains(&supported_cargo_versions()),
                "supported list must be named: {rendered}"
            );
        }
        let error = validate_pinned_cargo_output(cargo, b"not-cargo\n", b"", true, "exit 0")
            .expect_err("unidentified Cargo output must be refused");
        assert!(
            error.to_string().contains(&supported_cargo_versions()),
            "{error}"
        );
        assert!(
            error.to_string().contains("did not identify Cargo"),
            "{error}"
        );
    }

    #[test]
    fn cargo_metadata_parser_accepts_actual_hosted_metadata() {
        let metadata = parse_cargo_metadata(HOSTED_METADATA).unwrap_or_else(|error| {
            panic!(
                "actual hosted cargo metadata failed to parse: {error}\nobserved bytes:\n{}",
                String::from_utf8_lossy(HOSTED_METADATA)
            )
        });
        assert_eq!(
            metadata.workspace_root,
            PathBuf::from("/Users/runner/work/_temp/scenario-one/ferun/apfs/leptos/wt-0")
        );
        assert_eq!(metadata.packages.len(), 3);
        assert_eq!(metadata.workspace_members.len(), 2);
        assert!(metadata.packages.iter().any(|package| {
            package.name == "itoa"
                && package.source.as_deref()
                    == Some("registry+https://github.com/rust-lang/crates.io-index")
        }));
        assert!(
            metadata
                .packages
                .iter()
                .any(|package| { package.name == "leptos" && package.source.is_none() })
        );
    }

    #[test]
    fn raw_dep_info_parser_accepts_actual_rustc_output() {
        let dir = TempDir::new().unwrap();
        let root = canonical_real_dir("dep-info fixture", dir.path()).unwrap();
        fs::create_dir(root.join("src")).unwrap();
        fs::create_dir(root.join("out")).unwrap();
        fs::write(root.join("src/lib.rs"), b"pub fn fixture() -> u32 { 1 }\n").unwrap();
        let rustc = std::env::var_os("RUSTC")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("rustc"));
        let output = Command::new(&rustc)
            .current_dir(&root)
            .args([
                "--crate-name",
                "dep_fixture",
                "--crate-type",
                "lib",
                "--emit=dep-info",
                "--out-dir",
                "out",
                "src/lib.rs",
            ])
            .output()
            .unwrap_or_else(|error| panic!("run {}: {error}", rustc.display()));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "{} failed with {}\nstdout:\n{}\nstderr:\n{stderr}",
            rustc.display(),
            output.status,
            String::from_utf8_lossy(&output.stdout)
        );
        let dep_path = root.join("out/dep_fixture.d");
        let bytes = fs::read(&dep_path).unwrap_or_else(|error| {
            panic!("read actual rustc dep-info {}: {error}", dep_path.display())
        });
        let parsed = parse_rustc_dep_info(&bytes).unwrap_or_else(|error| {
            panic!(
                "actual rustc dep-info failed to parse: {error}\nobserved bytes:\n{}",
                String::from_utf8_lossy(&bytes)
            )
        });
        assert_eq!(parsed.targets, vec![PathBuf::from("out/dep_fixture.d")]);
        assert_eq!(parsed.sources, vec![PathBuf::from("src/lib.rs")]);
        assert!(parsed.env.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn package_list_parser_accepts_actual_cargo_output() {
        let dir = TempDir::new().unwrap();
        let root = canonical_real_dir("package-list fixture", dir.path()).unwrap();
        fs::create_dir(root.join("src")).unwrap();
        fs::create_dir(root.join("cargo-home")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            b"[package]\nname = \"sampler\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(root.join("src/lib.rs"), b"pub fn fixture() {}\n").unwrap();
        let cargo = std::env::var_os("CARGO")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("cargo"));
        let output = Command::new(&cargo)
            .current_dir(&root)
            .args([
                "package",
                "--list",
                "--locked",
                "--offline",
                "--allow-dirty",
                "--exclude-lockfile",
                "--quiet",
            ])
            .env("CARGO_HOME", root.join("cargo-home"))
            .env("CARGO_TARGET_DIR", root.join("target"))
            .env("CARGO_NET_OFFLINE", "true")
            .output()
            .unwrap_or_else(|error| panic!("run {} package --list: {error}", cargo.display()));
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{} package --list failed with {}\nstdout:\n{stdout}\nstderr:\n{}",
            cargo.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        let package = MetadataPackage {
            name: "sampler".to_owned(),
            ..MetadataPackage::default()
        };
        let files = parse_package_list(&root, &root, &output.stdout, &package, None)
            .unwrap_or_else(|error| {
                panic!("actual cargo package --list output failed to parse: {error}\nobserved output:\n{stdout}")
            });
        assert_eq!(
            files,
            BTreeSet::from([PathBuf::from("Cargo.toml"), PathBuf::from("src/lib.rs")]),
            "observed cargo package --list output:\n{stdout}"
        );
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
    fn absolute_sources_require_no_follow_ancestry_inside_the_worktree() {
        let dir = TempDir::new().unwrap();
        let worktree = canonical_real_dir("worktree", dir.path()).unwrap();
        fs::create_dir_all(worktree.join("real")).unwrap();
        fs::write(worktree.join("real/input.txt"), b"input\n").unwrap();
        std::os::unix::fs::symlink("real", worktree.join("link")).unwrap();

        assert_eq!(
            resolve_absolute_checked(&worktree.join("real/input.txt"), &[&worktree]),
            Ok(worktree.join("real/input.txt"))
        );
        let error = resolve_absolute_checked(&worktree.join("link/input.txt"), &[&worktree])
            .expect_err("a symlink in the path is never followed");
        assert!(error.contains("symlink"), "{error}");
        let outside = TempDir::new().unwrap();
        fs::write(outside.path().join("outside.txt"), b"outside\n").unwrap();
        let error = resolve_absolute_checked(&outside.path().join("outside.txt"), &[&worktree])
            .expect_err("a source outside the worktree is refused");
        assert!(error.contains("outside every allowed root"), "{error}");
    }

    #[test]
    fn workspace_and_package_roots_are_not_interchangeable() {
        let dir = TempDir::new().unwrap();
        let workspace = canonical_real_dir("workspace", dir.path()).unwrap();
        let package = workspace.join("crate");
        fs::create_dir_all(package.join("src")).unwrap();
        fs::write(package.join("src/lib.rs"), b"source\n").unwrap();
        let workspace = fs::canonicalize(&workspace).unwrap();
        let package = fs::canonicalize(&package).unwrap();
        assert_eq!(
            resolve_path(&workspace, Path::new("crate/src/lib.rs"), &workspace),
            Ok(workspace.join("crate/src/lib.rs"))
        );
        assert_eq!(
            resolve_path(&package, Path::new("src/lib.rs"), &workspace),
            Ok(package.join("src/lib.rs"))
        );
        // The same relative spelling under the wrong coordinate space is a
        // different file; the planner must never silently substitute one.
        assert_ne!(
            resolve_path(&workspace, Path::new("src/lib.rs"), &workspace),
            resolve_path(&package, Path::new("src/lib.rs"), &workspace)
        );
        // A parent component may climb within the boundary, but never out of it.
        assert!(
            resolve_path(&package, Path::new("../crate/src/lib.rs"), &workspace).is_ok(),
            "a checked `..` inside the worktree is a legitimate in-worktree input"
        );
        assert!(
            resolve_path(&workspace, Path::new("../escape"), &workspace).is_err(),
            "a `..` that leaves the worktree must be refused"
        );
    }

    fn env_entry(name: &str, value: Option<&str>) -> (String, Option<String>) {
        (name.to_owned(), value.map(str::to_owned))
    }

    fn env_map(entries: &[(&str, Option<&str>)]) -> BTreeMap<String, Option<String>> {
        entries
            .iter()
            .map(|(name, value)| env_entry(name, *value))
            .collect()
    }

    fn env_list(entries: &[(&str, Option<&str>)]) -> Vec<(String, Option<String>)> {
        entries
            .iter()
            .map(|(name, value)| env_entry(name, *value))
            .collect()
    }

    fn env_facts(name: &str, version: &str) -> PackageFacts {
        PackageFacts {
            root: PathBuf::from("/fixture/pkg"),
            origin: PackageOrigin::LocalPath,
            build_script: false,
            native_links: false,
            env: PackageEnv {
                name: name.to_owned(),
                version: Some(version.to_owned()),
                authors: vec!["A".to_owned(), "B".to_owned()],
                description: Some("description".to_owned()),
                homepage: None,
                repository: None,
                license: None,
                license_file: None,
                readme: None,
                rust_version: Some("1.91.0".to_owned()),
            },
            targets: Vec::new(),
        }
    }

    #[test]
    fn ordinary_env_inputs_retained_by_cargo_fingerprint_do_not_exclude() {
        let facts = env_facts("app", "1.2.3");
        let donor = Path::new("/trial/donor");
        let target = Path::new("/trial/donor/target");
        let raw = env_map(&[
            ("LEPTOS_OUTPUT_NAME", None),
            ("FERUN_TEST_X", Some("value")),
            ("ORDINARY_RELATIVE", Some("sub/tool")),
        ]);
        let encoded = env_list(&[
            ("LEPTOS_OUTPUT_NAME", None),
            ("FERUN_TEST_X", Some("value")),
            ("ORDINARY_RELATIVE", Some("sub/tool")),
        ]);
        assert_eq!(
            classify_environment(
                &raw,
                Some(&encoded),
                &facts,
                ClassKind::Lib,
                "app",
                donor,
                target
            ),
            None,
            "a rustc env-dep recorded in Cargo's binary marker is compared after publication"
        );
    }

    #[test]
    fn injected_env_inputs_require_exact_metadata_identity() {
        let facts = env_facts("app", "1.2.3");
        let donor = Path::new("/trial/donor");
        let target = Path::new("/trial/donor/target");
        let encoded: Vec<(String, Option<String>)> = Vec::new();

        let exact = env_map(&[
            ("CARGO_PKG_NAME", Some("app")),
            ("CARGO_PKG_VERSION", Some("1.2.3")),
            ("CARGO_PKG_VERSION_MAJOR", Some("1")),
            ("CARGO_PKG_VERSION_MINOR", Some("2")),
            ("CARGO_PKG_VERSION_PATCH", Some("3")),
            ("CARGO_PKG_VERSION_PRE", Some("")),
            ("CARGO_PKG_AUTHORS", Some("A:B")),
            ("CARGO_PKG_DESCRIPTION", Some("description")),
            ("CARGO_PKG_RUST_VERSION", Some("1.91.0")),
            ("CARGO_CRATE_NAME", Some("app")),
        ]);
        assert_eq!(
            classify_environment(
                &exact,
                Some(&encoded),
                &facts,
                ClassKind::Lib,
                "app",
                donor,
                target
            ),
            None,
            "Cargo-injected values derived from the same metadata are identical"
        );

        let different = env_map(&[("CARGO_PKG_NAME", Some("other"))]);
        assert_eq!(
            classify_environment(
                &different,
                Some(&encoded),
                &facts,
                ClassKind::Lib,
                "app",
                donor,
                target
            )
            .expect("a different injected value must fail closed")
            .0,
            REASON_ENV_UNKNOWN
        );

        let unknown = env_map(&[("SOME_BUILD_VALUE", Some("value"))]);
        assert_eq!(
            classify_environment(
                &unknown,
                Some(&encoded),
                &facts,
                ClassKind::Lib,
                "app",
                donor,
                target
            )
            .expect("an unknown untracked value must fail closed")
            .0,
            REASON_ENV_UNKNOWN
        );

        for name in [
            "OUT_DIR",
            "CARGO_MANIFEST_DIR",
            "CARGO_MANIFEST_PATH",
            "CARGO",
        ] {
            let raw = env_map(&[(name, Some("/trial/donor/path"))]);
            assert_eq!(
                classify_environment(
                    &raw,
                    Some(&encoded),
                    &facts,
                    ClassKind::Lib,
                    "app",
                    donor,
                    target
                )
                .expect("path inputs are never relocatable")
                .0,
                REASON_ENV_PATH,
                "{name} must stay excluded"
            );
        }
        let bin_exe = env_map(&[("CARGO_BIN_EXE_demo", Some("/trial/donor/demo"))]);
        assert_eq!(
            classify_environment(
                &bin_exe,
                Some(&encoded),
                &facts,
                ClassKind::Lib,
                "app",
                donor,
                target
            )
            .expect("bin exe paths are never relocatable")
            .0,
            REASON_ENV_PATH
        );

        let donor_value = env_map(&[("FERUN_TEST_X", Some("/trial/donor/value"))]);
        let retained = env_list(&[("FERUN_TEST_X", Some("/trial/donor/value"))]);
        assert_eq!(
            classify_environment(
                &donor_value,
                Some(&retained),
                &facts,
                ClassKind::Lib,
                "app",
                donor,
                target
            )
            .expect("a donor path is never relocatable")
            .0,
            REASON_ENV_PATH
        );
    }

    #[test]
    fn target_dependent_injected_env_must_agree_with_actual_injection() {
        let facts = env_facts("app", "1.2.3");
        let donor = Path::new("/trial/donor");
        let target = Path::new("/trial/donor/target");

        // A library has no Cargo-injected CARGO_BIN_NAME. Cargo's encoded
        // marker records that absence, so the unit is genuinely Cargo-tracked
        // and must not be rejected merely because the value is missing.
        let lib_absent = env_map(&[("CARGO_BIN_NAME", None)]);
        let lib_marker = env_list(&[("CARGO_BIN_NAME", None)]);
        assert_eq!(
            classify_environment(
                &lib_absent,
                Some(&lib_marker),
                &facts,
                ClassKind::Lib,
                "app",
                donor,
                target
            ),
            None,
            "a library's absent CARGO_BIN_NAME is Cargo-tracked, not unknown"
        );
        assert_eq!(
            classify_environment(
                &lib_absent,
                Some(&Vec::new()),
                &facts,
                ClassKind::Lib,
                "app",
                donor,
                target
            )
            .expect("an unretained absence must fail closed")
            .0,
            REASON_ENV_UNKNOWN
        );

        // A caller-provided value for a library is admissible only when the
        // encoded marker retains the same value for Cargo's comparison.
        let lib_value = env_map(&[("CARGO_BIN_NAME", Some("app"))]);
        let lib_value_marker = env_list(&[("CARGO_BIN_NAME", Some("app"))]);
        assert_eq!(
            classify_environment(
                &lib_value,
                Some(&lib_value_marker),
                &facts,
                ClassKind::Lib,
                "app",
                donor,
                target
            ),
            None,
            "a retained CARGO_BIN_NAME value is Cargo-compared after publication"
        );
        assert_eq!(
            classify_environment(
                &lib_value,
                Some(&Vec::new()),
                &facts,
                ClassKind::Lib,
                "app",
                donor,
                target
            )
            .expect("an unretained value must fail closed")
            .0,
            REASON_ENV_UNKNOWN
        );

        // A binary really is injected with the target name; the exact value is
        // required, and absence is not a valid binary state.
        let bin_value = env_map(&[("CARGO_BIN_NAME", Some("app"))]);
        assert_eq!(
            classify_environment(
                &bin_value,
                Some(&Vec::new()),
                &facts,
                ClassKind::Bin,
                "app",
                donor,
                target
            ),
            None
        );
        assert_eq!(
            classify_environment(
                &env_map(&[("CARGO_BIN_NAME", None)]),
                Some(&Vec::new()),
                &facts,
                ClassKind::Bin,
                "app",
                donor,
                target
            )
            .expect("a binary must have its injected name")
            .0,
            REASON_ENV_UNKNOWN
        );
    }

    fn metadata_target(name: &str, kind: &[&str], crate_types: &[&str]) -> MetadataTarget {
        MetadataTarget {
            name: name.to_owned(),
            kind: kind.iter().map(|value| (*value).to_owned()).collect(),
            crate_types: crate_types
                .iter()
                .map(|value| (*value).to_owned())
                .collect(),
        }
    }

    fn target_facts(name: &str, targets: Vec<MetadataTarget>) -> PackageFacts {
        PackageFacts {
            root: PathBuf::from(format!("/fixture/{name}")),
            origin: PackageOrigin::LocalPath,
            build_script: false,
            native_links: false,
            env: PackageEnv {
                name: name.to_owned(),
                ..PackageEnv::default()
            },
            targets,
        }
    }

    #[test]
    fn library_target_flavor_accepts_default_lib_explicit_rlib_and_exact_proc_macro() {
        for (kind, crate_types) in [(&["lib"][..], &["lib"][..]), (&["rlib"][..], &["rlib"][..])] {
            let facts = target_facts(
                "ordinary",
                vec![metadata_target("ordinary", kind, crate_types)],
            );
            assert_eq!(
                library_target_flavor(&facts, "ordinary"),
                Ok(TargetFlavor::Rlib),
                "Cargo kind={kind:?} crate_types={crate_types:?}"
            );
        }
        let facts = target_facts(
            "macros",
            vec![metadata_target("macros", &["proc-macro"], &["proc-macro"])],
        );
        assert_eq!(
            library_target_flavor(&facts, "macros"),
            Ok(TargetFlavor::ProcMacro)
        );
    }

    #[test]
    fn library_target_flavor_rejects_linked_mixed_unknown_and_ambiguous_targets() {
        for (kind, crate_types) in [
            (&["bin"][..], &["bin"][..]),
            (&["test"][..], &["bin"][..]),
            (&["bench"][..], &["bin"][..]),
            (&["example"][..], &["bin"][..]),
            (&["cdylib"][..], &["cdylib"][..]),
            (&["dylib"][..], &["dylib"][..]),
            (&["staticlib"][..], &["staticlib"][..]),
            (&["rlib", "cdylib"][..], &["rlib", "cdylib"][..]),
            (&["lib"][..], &["cdylib"][..]),
            (&["lib", "rlib"][..], &["lib", "rlib"][..]),
        ] {
            let facts = target_facts("pkg", vec![metadata_target("pkg", kind, crate_types)]);
            let error = library_target_flavor(&facts, "pkg")
                .expect_err("only ordinary lib/rlib and exact proc-macro pass");
            assert_eq!(
                error.0, REASON_UNSUPPORTED_TARGET,
                "kind={kind:?} crate_types={crate_types:?}: {error:?}"
            );
        }

        let facts = target_facts("pkg", vec![metadata_target("other", &["lib"], &["lib"])]);
        assert_eq!(
            library_target_flavor(&facts, "pkg")
                .expect_err("no matching library target must fail closed")
                .0,
            REASON_UNVERIFIED
        );

        let facts = target_facts(
            "pkg",
            vec![
                metadata_target("pkg", &["lib"], &["lib"]),
                metadata_target("pkg", &["rlib"], &["rlib"]),
            ],
        );
        assert_eq!(
            library_target_flavor(&facts, "pkg")
                .expect_err("ambiguous library targets must fail closed")
                .0,
            REASON_UNVERIFIED
        );

        // A same-named non-library target can legitimately carry a crate type
        // that looks library-ish (for example an example target with
        // crate_types=["rlib"]). The expected Cargo kind selects the library
        // target; crate_types is validated only after that selection.
        let facts = target_facts(
            "pkg",
            vec![
                metadata_target("pkg", &["example"], &["rlib"]),
                metadata_target("pkg", &["lib"], &["lib"]),
            ],
        );
        assert_eq!(
            library_target_flavor(&facts, "pkg"),
            Ok(TargetFlavor::Rlib),
            "the example kind must not hide the genuine same-named library"
        );
        let facts = target_facts(
            "pkg",
            vec![
                metadata_target("pkg", &["lib"], &["lib"]),
                metadata_target("pkg", &["example"], &["rlib"]),
            ],
        );
        assert_eq!(
            library_target_flavor(&facts, "pkg"),
            Ok(TargetFlavor::Rlib),
            "metadata order must not change the library selection"
        );
    }

    #[test]
    fn reusable_outputs_require_the_exact_rlib_shape() {
        let out = PathBuf::from("/fixture/debug/build/pkg/hash/out");
        let paths =
            |names: &[&str]| -> Vec<PathBuf> { names.iter().map(|name| out.join(name)).collect() };

        assert_eq!(
            validate_reusable_outputs(
                TargetFlavor::Rlib,
                &out,
                &paths(&["pkg.d", "libpkg.rlib", "libpkg.rmeta", "pkg.o"]),
                &paths(&["pkg.d", "libpkg.rlib", "libpkg.rmeta"]),
            ),
            None
        );
        for (unit_files, targets) in [
            (vec!["pkg.d", "libpkg.rlib"], vec!["pkg.d", "libpkg.rlib"]),
            (
                vec!["pkg.d", "libpkg.rlib", "libpkg.rmeta", "libpkg.dylib"],
                vec!["pkg.d", "libpkg.rlib", "libpkg.rmeta", "libpkg.dylib"],
            ),
            (
                vec!["pkg.d", "libpkg.rlib", "libpkg.rmeta", "libpkg.a"],
                vec!["pkg.d", "libpkg.rlib", "libpkg.rmeta", "libpkg.a"],
            ),
            (
                vec!["pkg.d", "libpkg.rlib", "libpkg.rmeta"],
                vec!["pkg.d", "libpkg.rlib", "libpkg.rmeta", "pkg"],
            ),
        ] {
            assert_eq!(
                validate_reusable_outputs(
                    TargetFlavor::Rlib,
                    &out,
                    &paths(&unit_files),
                    &paths(&targets),
                )
                .expect("a non-rlib shape must be rejected")
                .0,
                REASON_UNSUPPORTED_TARGET,
                "files={unit_files:?} targets={targets:?}"
            );
        }
    }

    #[test]
    fn reusable_outputs_allow_only_one_exact_proc_macro_shared_library() {
        let out = PathBuf::from("/fixture/debug/build/pkg/hash/out");
        let paths =
            |names: &[&str]| -> Vec<PathBuf> { names.iter().map(|name| out.join(name)).collect() };

        assert_eq!(
            validate_reusable_outputs(
                TargetFlavor::ProcMacro,
                &out,
                &paths(&["pkg.d", "libpkg.dylib", "pkg.o"]),
                &paths(&["pkg.d", "libpkg.dylib"]),
            ),
            None
        );
        assert_eq!(
            validate_reusable_outputs(
                TargetFlavor::ProcMacro,
                &out,
                &paths(&["pkg.d", "libpkg.so", "pkg.o"]),
                &paths(&["pkg.d", "libpkg.so"]),
            ),
            None
        );
        for (unit_files, targets) in [
            (
                vec!["pkg.d", "libpkg.dylib", "libpkg.rlib"],
                vec!["pkg.d", "libpkg.dylib", "libpkg.rlib"],
            ),
            (
                vec!["pkg.d", "libpkg.dylib", "libpkg.dylib"],
                vec!["pkg.d", "libpkg.dylib", "libpkg.dylib"],
            ),
            (
                vec!["pkg.d", "libpkg.dylib", "libpkg.a"],
                vec!["pkg.d", "libpkg.dylib", "libpkg.a"],
            ),
            (
                vec!["pkg.d", "libpkg.so", "libpkg.dylib"],
                vec!["pkg.d", "libpkg.so", "libpkg.dylib"],
            ),
        ] {
            assert_eq!(
                validate_reusable_outputs(
                    TargetFlavor::ProcMacro,
                    &out,
                    &paths(&unit_files),
                    &paths(&targets),
                )
                .expect("a non-exact proc-macro shape must be rejected")
                .0,
                REASON_UNSUPPORTED_TARGET,
                "files={unit_files:?} targets={targets:?}"
            );
        }
    }

    #[test]
    fn example_unit_records_only_matching_outputs() {
        let temp = TempDir::new().unwrap();
        let profile = temp.path().join("debug");
        let unit = profile.join("build/libpkg/0123456789abcdef");
        let out = unit.join("out");
        fs::create_dir_all(&out).unwrap();
        let internal = out.join("demo");
        fs::write(&internal, b"example-binary\n").unwrap();
        set_test_mtime(&internal, 100);
        let examples = profile.join("examples");
        fs::create_dir_all(&examples).unwrap();
        let alias = examples.join("demo");
        fs::write(&alias, b"example-binary\n").unwrap();
        set_test_mtime(&alias, 100);

        let mut uplift = Vec::new();
        let scan = |files: &[PathBuf], uplift: &mut Vec<PathBuf>| {
            record_example_alias_matches(&profile, &unit, "demo", "0123456789abcdef", files, uplift)
        };
        let files = [internal.clone()];
        scan(&files, &mut uplift).unwrap();
        assert_eq!(uplift, vec![alias.clone()]);
        uplift.clear();

        fs::write(&alias, b"changed-binary\n").unwrap();
        set_test_mtime(&alias, 100);
        scan(&files, &mut uplift).unwrap();
        assert!(
            uplift.is_empty(),
            "mismatched bytes must not count as a claim"
        );

        fs::remove_file(&alias).unwrap();
        std::os::unix::fs::symlink(&internal, &alias).unwrap();
        let error =
            scan(&files, &mut uplift).expect_err("a symlinked example alias must fail closed");
        assert_eq!(error.kind(), "path");
        assert!(error.to_string().contains("non-symlink"), "{error}");

        fs::remove_file(&alias).unwrap();
        scan(&files, &mut uplift).unwrap();
        assert!(uplift.is_empty(), "an absent alias is not invented");
    }

    #[test]
    fn local_proc_macro_dependency_without_uplift_is_admitted() {
        let packages = BTreeMap::from([(
            "macro".to_owned(),
            Some(PackageFacts {
                root: PathBuf::from("/fixture/macro"),
                origin: PackageOrigin::LocalPath,
                build_script: false,
                native_links: false,
                env: PackageEnv::default(),
                targets: Vec::new(),
            }),
        )]);
        let mut unit = UnitDraft {
            package: "macro".to_owned(),
            hash: "0123456789abcdef".to_owned(),
            origin: PackageOrigin::LocalPath,
            requires_uplift: true,
            files: Vec::new(),
            uplift: Vec::new(),
            reusable_uplift_name: None,
            own_hash: Some(1),
            dep_hashes: Vec::new(),
            invoked_mtime: None,
            anchor_mtime: None,
            sources: Vec::new(),
            has_consumer: true,
            failure: None,
        };
        assert!(
            unit.classification_failure(&packages).is_none(),
            "Cargo does not uplift a dependency proc-macro dylib"
        );
        unit.has_consumer = false;
        assert_eq!(
            unit.classification_failure(&packages)
                .expect("a root unit without its uplift is unverified")
                .0,
            REASON_UNVERIFIED
        );
    }

    #[test]
    fn package_inventory_rejects_files_newer_than_the_freshness_anchor() {
        let dir = TempDir::new().unwrap();
        let donor_root = dir.path().join("donor/pkg");
        let recipient_root = dir.path().join("recipient/pkg");
        fs::create_dir_all(donor_root.join("src")).unwrap();
        fs::create_dir_all(recipient_root.join("src")).unwrap();
        fs::write(donor_root.join("README.md"), b"readme\n").unwrap();
        fs::write(recipient_root.join("README.md"), b"readme\n").unwrap();
        let donor_worktree =
            canonical_real_dir("donor worktree", &dir.path().join("donor")).unwrap();
        let recipient_worktree =
            canonical_real_dir("recipient worktree", &dir.path().join("recipient")).unwrap();
        let facts = PackageFacts {
            root: canonical_real_dir("package root", &donor_root).unwrap(),
            origin: PackageOrigin::LocalPath,
            build_script: false,
            native_links: false,
            env: PackageEnv::default(),
            targets: Vec::new(),
        };
        let files = BTreeSet::from([PathBuf::from("README.md")]);
        let mut inventory = PackageInventory::new();
        inventory.insert_ready("pkg".to_owned(), files.clone(), files.clone());

        // The donor file is newer than this anchor, so the unit output cannot
        // be assumed to predate the current package bytes.
        assert_eq!(
            package_inventory_failure(
                &inventory,
                "pkg",
                &facts,
                &donor_worktree,
                &recipient_worktree,
                Some(0)
            )
            .expect("a source newer than the anchor must fail closed")
            .0,
            REASON_STALE_SOURCE
        );

        // A later anchor accepts the same file. The recipient mtime is not
        // consulted: an unchanged or backdated recipient with identical bytes
        // remains admissible.
        assert_eq!(
            package_inventory_failure(
                &inventory,
                "pkg",
                &facts,
                &donor_worktree,
                &recipient_worktree,
                Some(now_ns() + 1)
            ),
            None
        );
    }

    #[test]
    fn package_inventory_maps_workspace_readme_and_license_aliases() {
        let dir = TempDir::new().unwrap();
        let donor_worktree = canonical_real_dir("donor worktree", dir.path()).unwrap();
        let package_root = donor_worktree.join("crates/pkg");
        fs::create_dir_all(package_root.join("src")).unwrap();
        fs::write(package_root.join("Cargo.toml"), b"[package]\n").unwrap();
        fs::write(package_root.join("src/lib.rs"), b"pub fn x() {}\n").unwrap();
        fs::write(donor_worktree.join("README.md"), b"workspace readme\n").unwrap();
        fs::write(donor_worktree.join("LICENSE"), b"workspace license\n").unwrap();
        let package = MetadataPackage {
            name: "pkg".to_owned(),
            readme: Some("../../README.md".to_owned()),
            license_file: Some("../../LICENSE".to_owned()),
            ..MetadataPackage::default()
        };
        let files = parse_package_list(
            &package_root,
            &donor_worktree,
            b"Cargo.toml\nLICENSE\nREADME.md\nsrc/lib.rs\n",
            &package,
            None,
        )
        .expect("workspace-inherited readme and license are mapped");
        assert_eq!(
            files,
            BTreeSet::from([
                PathBuf::from("Cargo.toml"),
                PathBuf::from("../../LICENSE"),
                PathBuf::from("../../README.md"),
                PathBuf::from("src/lib.rs"),
            ]),
            "the exact metadata-backed outside paths are added to the union"
        );

        // An unrelated archive name is never guessed into an outside path.
        let error = parse_package_list(
            &package_root,
            &donor_worktree,
            b"Cargo.toml\nNOTES.md\nsrc/lib.rs\n",
            &package,
            None,
        )
        .expect_err("an unmapped missing file must fail closed");
        assert!(error.contains("missing"), "{error}");

        // A metadata path that escapes the worktree is refused.
        let escape = MetadataPackage {
            name: "pkg".to_owned(),
            readme: Some("../../../escape.md".to_owned()),
            ..MetadataPackage::default()
        };
        let error = parse_package_list(
            &package_root,
            &donor_worktree,
            b"Cargo.toml\nescape.md\nsrc/lib.rs\n",
            &escape,
            None,
        )
        .expect_err("a readme outside the worktree must fail closed");
        assert!(error.contains("boundary"), "{error}");
    }

    #[test]
    fn package_inventory_requires_identical_sets_and_bytes() {
        let dir = TempDir::new().unwrap();
        let donor_root = dir.path().join("donor/pkg");
        let recipient_root = dir.path().join("recipient/pkg");
        fs::create_dir_all(donor_root.join("src")).unwrap();
        fs::create_dir_all(recipient_root.join("src")).unwrap();
        fs::write(donor_root.join("src/lib.rs"), b"pub const X: u32 = 1;\n").unwrap();
        fs::write(
            recipient_root.join("src/lib.rs"),
            b"pub const X: u32 = 1;\n",
        )
        .unwrap();
        fs::write(donor_root.join("README.md"), b"readme\n").unwrap();
        fs::write(recipient_root.join("README.md"), b"readme\n").unwrap();
        let donor_worktree =
            canonical_real_dir("donor worktree", &dir.path().join("donor")).unwrap();
        let recipient_worktree =
            canonical_real_dir("recipient worktree", &dir.path().join("recipient")).unwrap();
        let facts = PackageFacts {
            root: canonical_real_dir("package root", &donor_root).unwrap(),
            origin: PackageOrigin::LocalPath,
            build_script: false,
            native_links: false,
            env: PackageEnv::default(),
            targets: Vec::new(),
        };
        let files = BTreeSet::from([PathBuf::from("README.md"), PathBuf::from("src/lib.rs")]);
        let mut inventory = PackageInventory::new();
        inventory.insert_ready("pkg".to_owned(), files.clone(), files.clone());
        assert_eq!(
            package_inventory_failure(
                &inventory,
                "pkg",
                &facts,
                &donor_worktree,
                &recipient_worktree,
                None
            ),
            None
        );

        fs::write(recipient_root.join("README.md"), b"changed\n").unwrap();
        assert_eq!(
            package_inventory_failure(
                &inventory,
                "pkg",
                &facts,
                &donor_worktree,
                &recipient_worktree,
                None
            )
            .expect("different bytes must fail closed")
            .0,
            REASON_CHANGED_SOURCE
        );
        fs::write(recipient_root.join("README.md"), b"readme\n").unwrap();

        let mut extra = files.clone();
        extra.insert(PathBuf::from("src/extra.rs"));
        fs::write(recipient_root.join("src/extra.rs"), b"extra\n").unwrap();
        fs::write(donor_root.join("src/extra.rs"), b"extra\n").unwrap();
        inventory.insert_ready("pkg".to_owned(), files.clone(), extra);
        assert_eq!(
            package_inventory_failure(
                &inventory,
                "pkg",
                &facts,
                &donor_worktree,
                &recipient_worktree,
                None
            )
            .expect("different package file sets must fail closed")
            .0,
            REASON_CHANGED_SOURCE
        );

        inventory.insert_unavailable("pkg".to_owned(), "cargo listing failed".to_owned());
        assert_eq!(
            package_inventory_failure(
                &inventory,
                "pkg",
                &facts,
                &donor_worktree,
                &recipient_worktree,
                None
            )
            .expect("an unavailable inventory must fail closed")
            .0,
            REASON_UNVERIFIED
        );

        let empty = PackageInventory::new();
        assert_eq!(
            package_inventory_failure(
                &empty,
                "pkg",
                &facts,
                &donor_worktree,
                &recipient_worktree,
                None,
            )
            .expect("missing inventory is never a fallback to .d-only reuse")
            .0,
            REASON_UNVERIFIED
        );

        std::os::unix::fs::symlink("src/lib.rs", donor_root.join("link.rs")).unwrap();
        let mut symlinked = files.clone();
        symlinked.insert(PathBuf::from("link.rs"));
        inventory.insert_ready("pkg".to_owned(), symlinked.clone(), symlinked);
        assert_eq!(
            package_inventory_failure(
                &inventory,
                "pkg",
                &facts,
                &donor_worktree,
                &recipient_worktree,
                None
            )
            .expect("a symlink is outside the compared regular-file set")
            .0,
            REASON_UNVERIFIED
        );
    }

    fn write_positive_modern_unit(profile: &Path, package: &str, hash: &str) {
        let unit = profile.join("build").join(package).join(hash);
        fs::create_dir_all(unit.join("fingerprint")).unwrap();
        fs::create_dir_all(unit.join("out")).unwrap();
        for (name, bytes) in [
            (format!("lib-{package}"), "0123456789abcdef"),
            (format!("dep-lib-{package}"), "dep info"),
            ("invoked.timestamp".to_owned(), ""),
        ] {
            fs::write(unit.join("fingerprint").join(name), bytes).unwrap();
        }
        fs::write(
            unit.join("out").join(format!("{package}-{hash}.d")),
            "dep info",
        )
        .unwrap();
        fs::write(
            unit.join("out").join(format!("lib{package}-{hash}.rlib")),
            "artifact",
        )
        .unwrap();
        fs::write(
            unit.join("fingerprint").join(format!("lib-{package}.json")),
            serde_json::json!({
                "rustc": 1,
                "features": "[]",
                "declared_features": "[]",
                "target": 1,
                "profile": 1,
                "path": 1,
                "deps": [],
                "config": 0,
                "compile_kind": 0,
                "rustflags": [],
                "local": [{"CheckDepInfo": {
                    "dep_info": format!("{}/build/{package}/{hash}/fingerprint/dep-lib-{package}", profile.file_name().unwrap().to_str().unwrap()),
                    "fingerprint": "mtime",
                }}],
            })
            .to_string(),
        )
        .unwrap();
    }

    fn write_legacy_run_dir(profile: &Path, package: &str, hash: &str) {
        let unit = profile.join("build").join(format!("{package}-{hash}"));
        fs::create_dir_all(unit.join("out")).unwrap();
        fs::write(unit.join("output"), b"fixture output").unwrap();
        fs::write(unit.join("root-output"), b"fixture root output").unwrap();
        fs::write(unit.join("invoked.timestamp"), b"").unwrap();
        fs::write(unit.join("stderr"), b"").unwrap();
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
    fn pure_legacy_build_script_layout_is_rejected() {
        let dir = TempDir::new().unwrap();
        let profile = dir.path();
        write_legacy_run_dir(profile, "app", "0123456789abcdef");
        let error = classify_profile_layout(profile).unwrap_err();
        assert_eq!(error.kind(), "layout");
        assert!(
            error.to_string().contains("build/app-0123456789abcdef"),
            "{error}"
        );
    }

    #[test]
    fn coexisting_legacy_and_modern_layouts_are_classified_and_accepted() {
        let dir = TempDir::new().unwrap();
        let profile = dir.path();
        fs::create_dir_all(profile.join("deps")).unwrap();
        fs::create_dir_all(profile.join(".fingerprint")).unwrap();
        write_positive_modern_unit(profile, "app", "0123456789abcdef");
        write_legacy_run_dir(profile, "app", "fedcba9876543210");
        fs::create_dir_all(profile.join("incremental/app-abc123")).unwrap();

        let layout = classify_profile_layout(profile).unwrap();
        assert_eq!(layout.kind, ProfileKind::Mixed);
        assert_eq!(layout.modern_unit_paths.len(), 1);
        assert_eq!(layout.legacy.len(), 3, "{layout:?}");
        for legacy in ["deps", ".fingerprint", "build/app-fedcba9876543210"] {
            assert!(
                layout.legacy.contains(&PathBuf::from(legacy)),
                "missing recognized legacy {legacy}: {layout:?}"
            );
        }
        assert!(
            !layout
                .legacy
                .iter()
                .any(|path| path.starts_with("incremental")),
            "1.100.1 profile-level incremental state must never be legacy evidence: {layout:?}"
        );
        reject_legacy_layout(profile).unwrap();
    }

    #[test]
    fn unmarked_and_out_only_package_hash_shapes_are_not_legacy_evidence() {
        for child in ["unknown", "out"] {
            let dir = TempDir::new().unwrap();
            let profile = dir.path();
            fs::create_dir_all(profile.join("deps")).unwrap();
            fs::create_dir_all(profile.join(".fingerprint")).unwrap();
            write_positive_modern_unit(profile, "app", "0123456789abcdef");
            fs::create_dir_all(profile.join("build/app-bbbbbbbbbbbbbbbb").join(child)).unwrap();
            let layout = classify_profile_layout(profile).unwrap();
            assert_eq!(layout.kind, ProfileKind::Mixed);
            assert!(
                !layout
                    .legacy
                    .contains(&PathBuf::from("build/app-bbbbbbbbbbbbbbbb")),
                "{child}: a package-name suffix alone is not legacy proof: {layout:?}"
            );
            assert!(
                layout
                    .unknown
                    .contains(&PathBuf::from("build/app-bbbbbbbbbbbbbbbb")),
                "{child}: {layout:?}"
            );
        }
    }

    #[test]
    fn legal_modern_package_with_hash_suffix_keeps_interrupted_units_modern() {
        let dir = TempDir::new().unwrap();
        let profile = dir.path();
        let package = "legal-0123456789abcdef";
        write_positive_modern_unit(profile, "app", "0123456789abcdef");
        let interrupted = profile.join("build").join(package).join("1111111111111111");
        fs::create_dir_all(interrupted.join("fingerprint")).unwrap();
        fs::create_dir(interrupted.join("out")).unwrap();
        fs::write(interrupted.join("fingerprint/invoked.timestamp"), b"").unwrap();

        // Without any legacy marker the pure-modern profile stays modern and
        // accepts the incomplete unit as inert unknown material.
        let layout = classify_profile_layout(profile).unwrap();
        assert_eq!(layout.kind, ProfileKind::Modern, "{layout:?}");
        assert!(layout.legacy.is_empty(), "{layout:?}");
        assert!(
            layout
                .modern_unit_paths
                .contains(&PathBuf::from("build/app/0123456789abcdef"))
        );
        assert!(
            layout
                .unknown
                .contains(&PathBuf::from(format!("build/{package}/1111111111111111"))),
            "{layout:?}"
        );

        // With real legacy markers elsewhere the same directory still must
        // never be named as legacy merely because its package name ends in a
        // hash-shaped suffix.
        fs::create_dir_all(profile.join("deps")).unwrap();
        fs::create_dir_all(profile.join(".fingerprint")).unwrap();
        let layout = classify_profile_layout(profile).unwrap();
        assert_eq!(layout.kind, ProfileKind::Mixed, "{layout:?}");
        assert!(
            !layout
                .legacy
                .contains(&PathBuf::from(format!("build/{package}"))),
            "{layout:?}"
        );
    }

    #[test]
    fn real_old_compile_and_interrupted_run_evidence_stays_legacy() {
        let dir = TempDir::new().unwrap();
        let profile = dir.path();
        write_positive_modern_unit(profile, "app", "0123456789abcdef");
        let compile = profile.join("build/oldpkg-1111111111111111");
        fs::create_dir_all(&compile).unwrap();
        for name in [
            "build-script-build",
            "build_script_build-1111111111111111",
            "build_script_build-1111111111111111.d",
        ] {
            fs::write(compile.join(name), b"old compile").unwrap();
        }
        let run = profile.join("build/oldpkg-2222222222222222");
        fs::create_dir_all(run.join("out")).unwrap();
        fs::write(run.join("invoked.timestamp"), b"").unwrap();
        let layout = classify_profile_layout(profile).unwrap();
        assert_eq!(layout.kind, ProfileKind::Mixed, "{layout:?}");
        for legacy in [
            "build/oldpkg-1111111111111111",
            "build/oldpkg-2222222222222222",
        ] {
            assert!(
                layout.legacy.contains(&PathBuf::from(legacy)),
                "real old evidence {legacy} was not classified legacy: {layout:?}"
            );
        }
    }

    #[test]
    fn mixed_layout_excludes_a_real_interrupted_legacy_run_and_its_siblings() {
        let dir = TempDir::new().unwrap();
        let profile = dir.path();
        write_positive_modern_unit(profile, "app", "0123456789abcdef");
        write_legacy_run_dir(profile, "app", "fedcba9876543210");
        let old = profile.join("build/app-fedcba9876543210");
        fs::write(old.join("unexpected"), b"unknown").unwrap();
        let layout = classify_profile_layout(profile).unwrap();
        assert_eq!(layout.kind, ProfileKind::Mixed);
        assert!(
            layout
                .legacy
                .contains(&PathBuf::from("build/app-fedcba9876543210")),
            "{layout:?}"
        );
        fs::remove_file(old.join("unexpected")).unwrap();
        fs::remove_file(old.join("output")).unwrap();
        fs::remove_file(old.join("root-output")).unwrap();
        fs::remove_file(old.join("stderr")).unwrap();
        // A genuinely interrupted old run leaves only invoked.timestamp and
        // out/. It is positive legacy evidence and must be excluded, not
        // treated as unexplained modern material.
        let layout = classify_profile_layout(profile).unwrap();
        assert_eq!(layout.kind, ProfileKind::Mixed);
        assert!(
            layout
                .legacy
                .contains(&PathBuf::from("build/app-fedcba9876543210")),
            "{layout:?}"
        );
    }

    #[test]
    fn empty_or_unknown_fingerprint_is_not_modern_evidence() {
        let dir = TempDir::new().unwrap();
        let profile = dir.path();
        fs::create_dir(profile.join("deps")).unwrap();
        let unit = profile.join("build/app/0123456789abcdef");
        fs::create_dir_all(unit.join("out")).unwrap();
        fs::create_dir(unit.join("fingerprint")).unwrap();
        for json in ["{}", r#"{"deps":[],"local":[]}"#] {
            fs::write(unit.join("fingerprint/lib-app.json"), json).unwrap();
            assert_eq!(
                classify_profile_layout(profile).unwrap_err().kind(),
                "layout"
            );
        }
    }

    #[test]
    fn empty_hash_shaped_directory_is_not_modern_evidence() {
        let dir = TempDir::new().unwrap();
        let profile = dir.path();
        fs::create_dir_all(profile.join("deps")).unwrap();
        fs::create_dir_all(profile.join("build/app/0123456789abcdef")).unwrap();
        let error = classify_profile_layout(profile).unwrap_err();
        assert_eq!(error.kind(), "layout");
        assert!(
            error.to_string().contains("no positively evidenced modern"),
            "{error}"
        );
    }

    #[test]
    fn modern_incremental_profile_is_not_classified_legacy() {
        let dir = TempDir::new().unwrap();
        let profile = dir.path();
        write_positive_modern_unit(profile, "app", "0123456789abcdef");
        fs::create_dir_all(profile.join("incremental/app-abc123")).unwrap();
        let layout = classify_profile_layout(profile).unwrap();
        assert_eq!(layout.kind, ProfileKind::Modern);
        assert_eq!(layout.modern_unit_paths.len(), 1);
        assert!(layout.legacy.is_empty(), "{layout:?}");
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
        let error = plan_existing_cache(
            &donor,
            &recipient,
            "debug",
            &metadata,
            &PackageInventory::new(),
        )
        .unwrap_err();
        assert_eq!(error.kind(), "usage");
    }

    #[test]
    fn package_facts_still_reject_build_script_and_native_links() {
        let root = PathBuf::from("/fixture/pkg");
        let unit = UnitDraft {
            package: "pkg".to_owned(),
            hash: "0123456789abcdef".to_owned(),
            origin: PackageOrigin::LocalPath,
            requires_uplift: false,
            files: Vec::new(),
            uplift: Vec::new(),
            reusable_uplift_name: None,
            own_hash: Some(0),
            dep_hashes: Vec::new(),
            invoked_mtime: None,
            anchor_mtime: None,
            sources: Vec::new(),
            has_consumer: false,
            failure: None,
        };
        let facts = |build_script, native_links| PackageFacts {
            root: root.clone(),
            origin: PackageOrigin::LocalPath,
            build_script,
            native_links,
            env: PackageEnv::default(),
            targets: Vec::new(),
        };
        let mut packages = BTreeMap::new();
        packages.insert("pkg".to_owned(), Some(facts(true, false)));
        assert_eq!(
            unit.classification_failure(&packages).expect("rejected").0,
            REASON_BUILD_SCRIPT
        );
        packages.insert("pkg".to_owned(), Some(facts(false, true)));
        assert_eq!(
            unit.classification_failure(&packages).expect("rejected").0,
            REASON_NATIVE_INPUT
        );
        packages.insert("pkg".to_owned(), Some(facts(false, false)));
        assert!(
            unit.classification_failure(&packages).is_none(),
            "a local proc-macro package is no longer vetoed"
        );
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
            reusable_uplift_name: None,
            own_hash: Some(1),
            dep_hashes: Vec::new(),
            invoked_mtime: None,
            anchor_mtime: None,
            sources: Vec::new(),
            has_consumer: false,
            failure: None,
        };
        let consumer = UnitDraft {
            package: "local-app".to_owned(),
            hash: "bbbbbbbbbbbbbbbb".to_owned(),
            origin: PackageOrigin::LocalPath,
            requires_uplift: false,
            files: Vec::new(),
            uplift: Vec::new(),
            reusable_uplift_name: None,
            own_hash: Some(2),
            dep_hashes: vec![1],
            invoked_mtime: None,
            anchor_mtime: None,
            sources: Vec::new(),
            has_consumer: false,
            failure: None,
        };
        let packages = BTreeMap::from([(
            "leptos_macro".to_owned(),
            Some(PackageFacts {
                root: PathBuf::from("/registry/leptos_macro"),
                origin: PackageOrigin::Registry,
                build_script: false,
                native_links: false,
                env: PackageEnv::default(),
                targets: Vec::new(),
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
    fn common_timestamp_uses_cargo_inclusive_source_and_external_boundaries() {
        // Cargo's freshness comparison is inclusive: a source at exactly the
        // output timestamp is fresh. The common timestamp must therefore be at
        // least the newest verified recipient source.
        assert_eq!(plan_common_timestamp(20, None, 100).unwrap(), 20);
        // A prerequisite external unit is preserved verbatim, so its own
        // latest file timestamp is also a lower bound.
        assert_eq!(plan_common_timestamp(20, Some(10), 100).unwrap(), 20);
        assert_eq!(plan_common_timestamp(20, Some(30), 100).unwrap(), 30);
        // The timestamp is strictly earlier than the planning clock; equality
        // would be a future exposure at assignment time.
        assert_eq!(
            plan_common_timestamp(20, Some(30), 30).unwrap_err().kind(),
            "timestamp"
        );
        assert_eq!(
            plan_common_timestamp(20, None, 19).unwrap_err().kind(),
            "timestamp"
        );
        assert_eq!(
            plan_common_timestamp(-1, None, 100).unwrap_err().kind(),
            "timestamp"
        );
    }

    #[test]
    fn common_timestamp_seam_rewinds_every_file_and_reads_back_exactly() {
        let temp = TempDir::new().unwrap();
        let relatives = [
            "fingerprint/invoked.timestamp",
            "fingerprint/dep-lib-app",
            "out/libapp-0123456789abcdef.rlib",
        ];
        let mut staged = Vec::new();
        for (index, relative) in relatives.iter().enumerate() {
            let path = temp.path().join(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, format!("file {index}")).unwrap();
            // Give the files distinct input timestamps; the seam must replace
            // all of them with the one planned value, not preserve a delta.
            let input = 10 + i128::try_from(index).unwrap();
            set_test_mtime(&path, input);
            staged.push(StagedArtifact {
                relative: PathBuf::from(relative),
                staged: path.clone(),
                identity: identity_of(&path).unwrap(),
            });
        }

        let timestamp = 1_000_000_000;
        let seam = UniformTimestamp::new(timestamp);
        let tick = seam.assign(&staged).expect("timestamp assignment");
        assert_eq!(tick.unix_nanos(), timestamp);
        for artifact in &staged {
            let metadata = fs::symlink_metadata(&artifact.staged).unwrap();
            assert_eq!(
                mtime_ns(&metadata).unwrap(),
                timestamp,
                "{} must read back exactly the common timestamp",
                artifact.staged.display()
            );
        }
    }

    #[test]
    fn common_timestamp_seam_refuses_assignment_at_or_before_the_clock() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("invoked.timestamp");
        fs::write(&path, b"x").unwrap();
        let staged = vec![StagedArtifact {
            relative: PathBuf::from("invoked.timestamp"),
            identity: identity_of(&path).unwrap(),
            staged: path,
        }];
        let seam = UniformTimestamp::new(now_ns().saturating_add(1_000_000_000));
        assert!(seam.assign(&staged).is_err());
        let empty = UniformTimestamp::new(1);
        assert!(empty.assign(&[]).is_err());
    }

    fn write_test_external_outputs(
        root: &Path,
        package: &str,
        hash: &str,
        rlib: i128,
        rmeta: i128,
    ) -> (PathBuf, PathBuf) {
        let write = |relative: &str, nanos: i128| {
            let path = root.join(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, b"x").unwrap();
            set_test_mtime(&path, nanos);
            path
        };
        let source = write("source/lib.rs", 1);
        let rlib_path = write(
            &format!("debug/build/{package}/{hash}/out/libpackage.rlib"),
            rlib,
        );
        let rmeta_path = write(
            &format!("debug/build/{package}/{hash}/out/libpackage.rmeta"),
            rmeta,
        );
        let dep_info = root
            .join("debug/build")
            .join(package)
            .join(hash)
            .join("out/package.d");
        fs::write(
            &dep_info,
            format!(
                "{}: {}\n{}: {}\n\n{}:\n",
                dep_info.display(),
                source.display(),
                rlib_path.display(),
                source.display(),
                source.display()
            ),
        )
        .unwrap();
        set_test_mtime(&dep_info, 90);
        (rlib_path, rmeta_path)
    }

    fn test_external_facts(units: &[UnitDraft]) -> Vec<UnitFacts> {
        units
            .iter()
            .map(|unit| UnitFacts {
                package: unit.package.clone(),
                hash: unit.hash.clone(),
                origin: unit.origin,
                directory: PathBuf::from("debug/build")
                    .join(&unit.package)
                    .join(&unit.hash),
                uplift: Vec::new(),
                reusable_uplift_name: None,
            })
            .collect()
    }

    #[test]
    fn external_anchor_uses_only_cargo_compared_outputs_for_rlib_edges() {
        let temp = TempDir::new().unwrap();
        let (rlib, rmeta) =
            write_test_external_outputs(temp.path(), "ext", "1111111111111111", 25, 21);
        // None of these are in Cargo's `Fingerprint::outputs`; a future warning
        // log or fingerprint bookkeeping file must not raise the timestamp.
        let write = |relative: &str, nanos: i128| {
            let path = temp.path().join(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, b"x").unwrap();
            set_test_mtime(&path, nanos);
        };
        write(
            "debug/build/ext/1111111111111111/out/warning.log",
            test_mtime(&rlib) + 10,
        );
        write(
            "debug/build/ext/1111111111111111/out/libpackage.o",
            test_mtime(&rlib) + 20,
        );
        write(
            "debug/build/ext/1111111111111111/fingerprint/dep-lib-package",
            test_mtime(&rlib) + 30,
        );
        write(
            "debug/build/ext/1111111111111111/fingerprint/invoked.timestamp",
            test_mtime(&rlib) + 40,
        );
        assert_eq!((test_mtime(&rlib), test_mtime(&rmeta)), (25, 21));

        // An external that no admitted local unit depends on must not influence
        // the timestamp, even though its outputs are newer.
        write_test_external_outputs(temp.path(), "unrelated", "2222222222222222", 100, 100);

        let mut units = vec![
            test_unit_draft("app", "0000000000000000", PackageOrigin::LocalPath),
            test_unit_draft("ext", "1111111111111111", PackageOrigin::Registry),
            test_unit_draft("unrelated", "2222222222222222", PackageOrigin::Git),
        ];
        let facts = test_external_facts(&units);
        let edges = vec![vec![1], Vec::new(), Vec::new()];
        // An rlib consumer compares only the prerequisite rmeta.
        assert_eq!(
            prerequisite_external_anchor(temp.path(), &units, &facts, &edges, &BTreeMap::new())
                .unwrap(),
            Some(21)
        );
        // A bin consumer requires upstream objects, so Cargo compares every
        // normal/linkable output (the newer rlib), still not the warning log.
        units[0].requires_uplift = true;
        assert_eq!(
            prerequisite_external_anchor(temp.path(), &units, &facts, &edges, &BTreeMap::new())
                .unwrap(),
            Some(25)
        );
    }

    #[test]
    fn external_anchor_uses_build_script_run_output() {
        let temp = TempDir::new().unwrap();
        let fingerprint = temp
            .path()
            .join("debug/build/ext/1111111111111111/fingerprint");
        fs::create_dir_all(&fingerprint).unwrap();
        fs::write(
            fingerprint.join("run-build-script-build-script-build.json"),
            b"{}",
        )
        .unwrap();
        let generated = temp
            .path()
            .join("debug/build/ext/1111111111111111/out/generated.h");
        fs::create_dir_all(generated.parent().unwrap()).unwrap();
        fs::write(&generated, b"x").unwrap();
        set_test_mtime(&generated, 10);
        let run = temp.path().join("debug/build/ext/1111111111111111/run");
        fs::create_dir_all(&run).unwrap();
        let output = run.join("stdout");
        fs::write(&output, b"x").unwrap();
        set_test_mtime(&output, 100);

        let units = vec![
            test_unit_draft("app", "0000000000000000", PackageOrigin::LocalPath),
            test_unit_draft("ext", "1111111111111111", PackageOrigin::Registry),
        ];
        let facts = test_external_facts(&units);
        let edges = vec![vec![1], Vec::new()];
        assert_eq!(
            prerequisite_external_anchor(temp.path(), &units, &facts, &edges, &BTreeMap::new())
                .unwrap(),
            Some(100),
            "Cargo compares the run-build-script stdout output, not generated OUT_DIR files"
        );
    }

    #[test]
    fn external_anchor_refuses_ambiguous_compared_outputs() {
        let temp = TempDir::new().unwrap();
        let out = temp.path().join("debug/build/ext/1111111111111111/out");
        fs::create_dir_all(&out).unwrap();
        fs::write(out.join("one.d"), b"x").unwrap();
        fs::write(out.join("two.d"), b"x").unwrap();

        let units = vec![
            test_unit_draft("app", "0000000000000000", PackageOrigin::LocalPath),
            test_unit_draft("ext", "1111111111111111", PackageOrigin::Registry),
        ];
        let facts = test_external_facts(&units);
        let edges = vec![vec![1], Vec::new()];
        let error =
            prerequisite_external_anchor(temp.path(), &units, &facts, &edges, &BTreeMap::new())
                .unwrap_err();
        assert_eq!(error.kind(), "timestamp");
    }

    fn test_mtime(path: &Path) -> i128 {
        mtime_ns(&fs::symlink_metadata(path).unwrap()).unwrap()
    }

    fn test_unit_draft(package: &str, hash: &str, origin: PackageOrigin) -> UnitDraft {
        UnitDraft {
            package: package.to_owned(),
            hash: hash.to_owned(),
            origin,
            requires_uplift: false,
            files: Vec::new(),
            uplift: Vec::new(),
            reusable_uplift_name: None,
            has_consumer: false,
            own_hash: None,
            dep_hashes: Vec::new(),
            invoked_mtime: None,
            anchor_mtime: None,
            sources: Vec::new(),
            failure: None,
        }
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

        fn supported_cargo() -> Option<PathBuf> {
            let mut explicit = Vec::new();
            for key in ["FERUN_TEST_CARGO", "FERUN_FIXTURE_MODERN_CARGO", "CARGO"] {
                if let Some(path) = std::env::var_os(key) {
                    explicit.push(PathBuf::from(path));
                }
            }
            let mut candidates = Vec::new();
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
                    let cargo = entry.path().join("bin/cargo");
                    if cargo.is_file() {
                        candidates.push(cargo);
                    }
                }
            }
            candidates.sort();
            candidates.dedup();
            explicit.extend(candidates);
            explicit.dedup();
            for candidate in explicit {
                if !candidate.is_absolute() || !candidate.is_file() {
                    continue;
                }
                let Ok(output) = Command::new(&candidate).arg("--version").output() else {
                    continue;
                };
                if output.status.success()
                    && crate::cargo_version::cargo_identity_version(&output.stdout)
                        .as_deref()
                        .is_some_and(crate::cargo_version::is_supported_cargo_version)
                {
                    eprintln!(
                        "using supported Cargo ({}) at {}",
                        crate::cargo_version::supported_cargo_versions(),
                        candidate.display()
                    );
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

        #[derive(Clone, Debug)]
        struct BuildArtifact {
            name: String,
            kinds: Vec<String>,
            fresh: bool,
        }

        fn build_recipient(
            cargo: &Path,
            build_home: &Path,
            recipient: &Path,
        ) -> Vec<BuildArtifact> {
            let output = command(cargo, recipient)
                .args([
                    "build",
                    "-p",
                    "app",
                    "--offline",
                    "--locked",
                    "--message-format=json",
                    "--target-dir",
                ])
                .arg(recipient.join("target"))
                // Keep the caller's toolchain selection (for example a pinned
                // direct Cargo with its RUSTC/RUSTDOC siblings) while isolating
                // HOME and CARGO_HOME so no developer Cargo config or wrapper
                // leak in. The fixture's `command` already scrubs build
                // overrides; HOME/CARGO_HOME are re-pinned here.
                .env("HOME", build_home)
                .env("CARGO_HOME", build_home)
                .env("CARGO_CACHE_RUSTC_INFO", "0")
                .env("CARGO_NET_OFFLINE", "true")
                .env("CARGO_INCREMENTAL", "0")
                .env("CARGO_TERM_COLOR", "never")
                .output()
                .unwrap_or_else(|error| {
                    panic!("run cargo build in {}: {error}", recipient.display())
                });
            assert!(
                output.status.success(),
                "recipient build failed in {}: status {}\nstdout:\n{}\nstderr:\n{}",
                recipient.display(),
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                .filter(|value| value["reason"] == "compiler-artifact")
                .map(|value| BuildArtifact {
                    name: value["target"]["name"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                    kinds: value["target"]["kind"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|kind| kind.as_str().map(str::to_owned))
                        .collect(),
                    fresh: value["fresh"].as_bool().unwrap_or(false),
                })
                .collect()
        }

        fn lib_fresh(artifacts: &[BuildArtifact], package: &str) -> Option<bool> {
            artifacts
                .iter()
                .find(|artifact| {
                    artifact.name == package && artifact.kinds.iter().any(|kind| kind == "lib")
                })
                .map(|artifact| artifact.fresh)
        }

        fn run_recipient_app(recipient: &Path) -> String {
            let binary = recipient.join("target/debug/app");
            let output = Command::new(&binary)
                .output()
                .unwrap_or_else(|error| panic!("run {}: {error}", binary.display()));
            assert!(
                output.status.success(),
                "{} failed: status {}\nstdout:\n{}\nstderr:\n{}",
                binary.display(),
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8_lossy(&output.stdout).into_owned()
        }

        fn write_recipient_readme(recipient: &Path, value: &str) {
            // Ensure the edited source is newer than the seeded/fallback
            // outputs even on a coarse filesystem timestamp granularity.
            std::thread::sleep(std::time::Duration::from_millis(1100));
            fs::write(recipient.join("README.md"), value).unwrap();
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
            // The root package is an ordinary library. The linked binary,
            // test/bench/example, and non-rlib target shapes are covered by the
            // dedicated target-shape fixture below.
            fs::write(
                root.join("app/src/lib.rs"),
                "pub fn app_value() -> u32 { 1 }\n",
            )?;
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
            let rustc = cargo
                .parent()
                .expect("cargo has a toolchain sibling directory")
                .join("rustc");
            let environment =
                crate::cargo_scope::EnvironmentSnapshot::from_pairs(std::env::vars_os())
                    .expect("unique process environment");
            let platforms = crate::cargo_scope::metadata_filter_platforms(
                &rustc,
                &environment,
                &donor.join("target"),
            )
            .expect("metadata platforms");
            let mut command = command(cargo, donor);
            command.args(["metadata", "--offline", "--locked", "--format-version", "1"]);
            for platform in platforms {
                command.arg("--filter-platform").arg(platform);
            }
            let output = command.output().expect("metadata runs");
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

        /// Return the macOS `/var` alias spelling of a canonical
        /// `/private/var/...` path, when the host really has that alias.
        fn alternate_absolute_spelling(path: &Path) -> Option<PathBuf> {
            let alias = Path::new("/var");
            let real = fs::canonicalize(alias).ok()?;
            if real == alias {
                return None;
            }
            let relative = path.strip_prefix(&real).ok()?;
            Some(alias.join(relative))
        }

        /// Rewrite the absolute donor-target prefix in every raw rustc `.d`
        /// record to its workspace-relative spelling. The planner only resolves
        /// raw outputs under the canonical target root; the encoded dep-info
        /// stays untouched.
        fn rewrite_raw_dep_info_outputs(donor: &Path) -> io::Result<()> {
            let canonical = fs::canonicalize(donor)?;
            let prefixes = [
                format!("{}/", donor.display()),
                format!("{}/", canonical.display()),
            ];
            let mut stack = vec![donor.join("target/debug/build")];
            while let Some(path) = stack.pop() {
                let Ok(entries) = fs::read_dir(&path) else {
                    continue;
                };
                for entry in entries {
                    let path = entry?.path();
                    let metadata = fs::symlink_metadata(&path)?;
                    if metadata.is_dir() {
                        stack.push(path);
                    } else if path.extension().and_then(|value| value.to_str()) == Some("d") {
                        let text = fs::read_to_string(&path)?;
                        let mut text = text;
                        for prefix in &prefixes {
                            text = text.replace(prefix, "");
                        }
                        fs::write(&path, text)?;
                    }
                }
            }
            Ok(())
        }

        /// Copy a complete tree, including `target`, preserving the source
        /// file mtimes that the planner's freshness anchors compare.
        fn copy_tree(from: &Path, to: &Path) -> io::Result<()> {
            fs::create_dir_all(to)?;
            let mut entries = fs::read_dir(from)?
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<Result<Vec<_>, _>>()?;
            entries.sort();
            for entry in entries {
                let name = entry.file_name().expect("entry name");
                let destination = to.join(name);
                let metadata = fs::symlink_metadata(entry.as_path())?;
                if metadata.file_type().is_symlink() {
                    return Err(io::Error::other("fixture unexpectedly contains a symlink"));
                }
                if metadata.is_dir() {
                    copy_tree(&entry, &destination)?;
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
            let environment: Vec<(OsString, OsString)> = std::env::vars_os().collect();
            let scratch = TempDir::new().unwrap();
            let scratch_home = TempDir::new().unwrap();
            let inventory = list_package_inventory(
                cargo,
                donor,
                recipient,
                &metadata,
                &environment,
                scratch.path(),
                scratch_home.path(),
            )
            .expect("package inventory lists");
            let plan = plan_existing_cache(donor, recipient, "debug", &metadata, &inventory)
                .expect("planning succeeds");
            (metadata, plan)
        }

        fn write_metadata_lock(root: &Path, name: &str) -> io::Result<()> {
            fs::write(
                root.join("Cargo.lock"),
                format!(
                    "# This file is automatically @generated by Cargo.\n\
                     # It is not intended for manual editing.\n\
                     version = 4\n\n\
                     [[package]]\nname = \"{name}\"\nversion = \"0.1.0\"\n"
                ),
            )
        }

        fn git_commit_fixture(git: &Path, root: &Path) -> io::Result<()> {
            let run = |arguments: &[&str]| -> io::Result<()> {
                let output = Command::new(git)
                    .current_dir(root)
                    .args(["-c", "core.hooksPath=/dev/null"])
                    .args(arguments)
                    .output()?;
                if !output.status.success() {
                    return Err(io::Error::other(format!(
                        "git {:?} failed: {}",
                        arguments,
                        String::from_utf8_lossy(&output.stderr)
                    )));
                }
                Ok(())
            };
            run(&["init", "-q"])?;
            run(&["config", "user.name", "Ferun Inventory Test"])?;
            run(&["config", "user.email", "ferun@example.invalid"])?;
            run(&["config", "commit.gpgsign", "false"])?;
            run(&["add", "-A"])?;
            run(&[
                "commit",
                "-q",
                "--no-verify",
                "-m",
                "chore(test): inventory fixture",
            ])
        }

        fn write_include_fixture(root: &Path, name: &str) -> io::Result<()> {
            fs::create_dir_all(root.join("src"))?;
            fs::create_dir_all(root.join("data"))?;
            fs::create_dir_all(root.join("ignored"))?;
            fs::write(
                root.join("Cargo.toml"),
                format!(
                    "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                     publish = false\ninclude = [\"src/**\", \"data/**\", \"Cargo.toml\"]\n"
                ),
            )?;
            fs::write(root.join("src/lib.rs"), "pub fn x() -> u32 { 1 }\n")?;
            fs::write(root.join("data/keep.txt"), "keep\n")?;
            fs::write(root.join(".gitignore"), "*.tmp\n")?;
            fs::write(root.join("ignored/no.txt"), "not included\n")?;
            fs::write(root.join("outside.txt"), "not included\n")?;
            write_metadata_lock(root, name)?;
            fs::write(
                root.join("data/ignored.tmp"),
                "gitignored but include matches\n",
            )?;
            Ok(())
        }

        fn write_exclude_fixture(root: &Path, name: &str) -> io::Result<()> {
            fs::create_dir_all(root.join("src"))?;
            fs::create_dir_all(root.join("sub"))?;
            fs::write(
                root.join("Cargo.toml"),
                format!(
                    "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                     publish = false\nexclude = [\"excluded.txt\", \"sub/no.txt\"]\n"
                ),
            )?;
            fs::write(root.join("src/lib.rs"), "pub fn x() -> u32 { 1 }\n")?;
            fs::write(root.join(".gitignore"), "*.log\n")?;
            fs::write(root.join("excluded.txt"), "excluded\n")?;
            fs::write(root.join("sub/no.txt"), "excluded\n")?;
            fs::write(root.join("debug.log"), "ignored\n")?;
            write_metadata_lock(root, name)?;
            Ok(())
        }

        fn write_registry_dep_fixture(root: &Path, name: &str) -> io::Result<()> {
            fs::create_dir_all(root.join("src"))?;
            fs::write(
                root.join("Cargo.toml"),
                format!(
                    "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                     publish = false\n\n[dependencies]\nserde = \"1\"\n"
                ),
            )?;
            fs::write(root.join("src/lib.rs"), "pub fn x() -> u32 { 1 }\n")?;
            fs::write(
                root.join("Cargo.lock"),
                format!(
                    "version = 4\n\n[[package]]\nname = \"{name}\"\nversion = \"0.1.0\"\n\
                     dependencies = [\"serde\"]\n\n[[package]]\nname = \"serde\"\n\
                     version = \"1.0.229\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
                     checksum = \"0000000000000000000000000000000000000000000000000000000000000000\"\n"
                ),
            )?;
            Ok(())
        }

        #[test]
        fn package_inventory_isolates_cargo_home_for_locked_offline_registry_deps() {
            let Some(cargo) = supported_cargo() else {
                eprintln!(
                    "skipping: no supported stable Cargo ({}) available",
                    supported_cargo_versions()
                );
                return;
            };
            let temp = TempDir::new().unwrap();
            let root = temp.path().join("registry");
            write_registry_dep_fixture(&root, "regdep").unwrap();
            let claimed_home = temp.path().join("claimed-home");
            fs::create_dir(&claimed_home).unwrap();
            let scratch_target = temp.path().join("scratch-target");
            let scratch_home = temp.path().join("scratch-home");
            fs::create_dir(&scratch_target).unwrap();
            fs::create_dir(&scratch_home).unwrap();

            let mut environment: Vec<(OsString, OsString)> = std::env::vars_os().collect();
            environment.retain(|(key, _)| key != "CARGO_HOME");
            environment.push((
                OsString::from("CARGO_HOME"),
                claimed_home.as_os_str().to_os_string(),
            ));
            // Build metadata without resolving the registry: a real
            // `cargo metadata --locked` here would itself need the global
            // cache this test is proving is not necessary.
            let metadata = CargoMetadata {
                workspace_root: root.clone(),
                target_directory: root.join("target"),
                workspace_members: Vec::new(),
                packages: vec![MetadataPackage {
                    name: "regdep".to_owned(),
                    manifest_path: root.join("Cargo.toml"),
                    source: None,
                    ..MetadataPackage::default()
                }],
            };
            let inventory = list_package_inventory(
                &cargo,
                &root,
                &root,
                &metadata,
                &environment,
                &scratch_target,
                &scratch_home,
            )
            .expect("locked offline registry deps still list without the real CARGO_HOME");
            let entry = inventory
                .entries
                .get("regdep")
                .expect("regdep is inventoried");
            assert!(
                entry.donor.is_ok(),
                "inventory must be ready: {:?}",
                entry.donor
            );
            assert!(
                fs::read_dir(&claimed_home).unwrap().next().is_none(),
                "the observed CARGO_HOME must not receive any package-lock or global-cache writes"
            );
            assert!(
                fs::read_dir(&scratch_home).unwrap().next().is_none(),
                "the isolated CARGO_HOME stays empty for a list-only, lock-free-resolution run"
            );
            assert!(
                fs::read_dir(&scratch_target).unwrap().next().is_none(),
                "the isolated target stays empty; the listing must not build or cache"
            );
        }

        #[test]
        fn workspace_readme_alias_maps_but_absolute_encoded_donor_path_is_omitted() {
            let Some(cargo) = supported_cargo() else {
                eprintln!(
                    "skipping: no supported stable Cargo ({}) available",
                    supported_cargo_versions()
                );
                return;
            };
            let temp = TempDir::new().unwrap();
            let donor = temp.path().join("donor");
            let recipient = temp.path().join("recipient");
            // The unit's raw rustc dep-info always names its own generated
            // output, which is absolute and inside the donor target. The
            // module's raw-output normalization never accepted that, so remove
            // it after the build here: this unit is analyzed through Cargo's
            // encoded dep-info and the package inventory, exactly like the
            // other fixture shapes that have no raw `.d`.
            fs::create_dir_all(donor.join("app/src")).unwrap();
            fs::create_dir_all(donor.join("leaf/src")).unwrap();
            fs::write(
                donor.join("Cargo.toml"),
                "[workspace]\nmembers = [\"app\", \"leaf\"]\nresolver = \"2\"\n\n\
                 [workspace.package]\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 readme = \"README.md\"\nlicense-file = \"LICENSE\"\n",
            )
            .unwrap();
            fs::write(
                donor.join("app/Cargo.toml"),
                "[package]\nname = \"app\"\nversion.workspace = true\nedition.workspace = true\n\
                 readme.workspace = true\nlicense-file.workspace = true\n\n\
                 [dependencies]\nleaf = { path = \"../leaf\" }\n",
            )
            .unwrap();
            fs::write(
                donor.join("app/src/lib.rs"),
                "pub const R: &str = include_str!(\"../../README.md\");\n\
                 pub fn value() -> u32 { leaf::value() }\n",
            )
            .unwrap();
            fs::write(
                donor.join("app/src/main.rs"),
                "fn main() { print!(\"{}\", app::R); }\n",
            )
            .unwrap();
            fs::write(
                donor.join("leaf/Cargo.toml"),
                "[package]\nname = \"leaf\"\nversion.workspace = true\nedition.workspace = true\n",
            )
            .unwrap();
            fs::write(
                donor.join("leaf/src/lib.rs"),
                "pub fn value() -> u32 { 7 }\n",
            )
            .unwrap();
            fs::write(donor.join("README.md"), "workspace readme\n").unwrap();
            fs::write(donor.join("LICENSE"), "workspace license\n").unwrap();
            fs::write(
                donor.join("Cargo.lock"),
                "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\
                 dependencies = [\"leaf\"]\n\n[[package]]\nname = \"leaf\"\nversion = \"0.1.0\"\n",
            )
            .unwrap();
            copy_without_target(&donor, &recipient).unwrap();

            let build_home = temp.path().join("build-home");
            fs::create_dir(&build_home).unwrap();
            let output = command(&cargo, &donor)
                .args([
                    "build",
                    "-p",
                    "app",
                    "--offline",
                    "--locked",
                    "--target-dir",
                ])
                .arg(donor.join("target"))
                .env("CARGO_HOME", &build_home)
                .env("CARGO_CACHE_RUSTC_INFO", "0")
                .env("CARGO_NET_OFFLINE", "true")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "donor build failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            // The product's raw-output normalization accepts only paths
            // already under the canonical donor target, not raw `.d` spellings
            // such as `/var/...` or an absolute `-o` output. Rewrite only the
            // absolute donor-target prefix to its workspace-relative spelling
            // (`target/...`) so the raw-output normalization resolves the same
            // file. The encoded dep-info is left exactly as Cargo wrote it:
            // which absolute path it keeps is the admission difference this
            // test observes between supported Cargo lines.
            rewrite_raw_dep_info_outputs(&donor).unwrap();

            let observed_home = temp.path().join("observed-home");
            let scratch_target = temp.path().join("scratch-target");
            let scratch_home = temp.path().join("scratch-home");
            for path in [&observed_home, &scratch_target, &scratch_home] {
                fs::create_dir(path).unwrap();
            }
            let mut environment: Vec<(OsString, OsString)> = std::env::vars_os().collect();
            environment.retain(|(key, _)| key != "CARGO_HOME");
            environment.push((
                OsString::from("CARGO_HOME"),
                observed_home.as_os_str().to_os_string(),
            ));
            let metadata = metadata(&cargo, &donor);
            let inventory = list_package_inventory(
                &cargo,
                &donor,
                &recipient,
                &metadata,
                &environment,
                &scratch_target,
                &scratch_home,
            )
            .unwrap();
            let entry = inventory.entries.get("app").expect("app is inventoried");
            let files = entry.donor.as_ref().expect("donor inventory is ready");
            assert!(
                files.contains(Path::new("../README.md")),
                "workspace readme archive alias must map to its real source: {files:?}"
            );
            assert!(
                files.contains(Path::new("../LICENSE")),
                "workspace license-file alias must map to its real source: {files:?}"
            );
            assert_eq!(
                entry.donor.as_ref().unwrap(),
                entry.recipient.as_ref().unwrap(),
                "both worktrees must select the exact same union"
            );

            let plan = plan_existing_cache(&donor, &recipient, "debug", &metadata, &inventory)
                .expect("planning succeeds");
            assert_eq!(
                plan.admitted
                    .iter()
                    .filter(|member| member.package == "leaf")
                    .count(),
                1,
                "the unaffected leaf unit must stay admitted: {:?}",
                plan.excluded
            );
            // The two supported Cargo lines spell the workspace-inherited
            // `readme` input differently, and both are correct admissions:
            //
            // * 1.100.1 keeps an absolute donor path in its encoded dep-info.
            //   Relocated, Cargo would stat the donor file forever, so the unit
            //   is omitted (`unverified`) and the fallback build must produce
            //   the recipient's own README content.
            // * A newer line that the hosted run observed leaves the `..`
            //   alias package-relative, so the unit is admitted and Cargo
            //   compares the recipient copy after seeding.
            //
            // This is the dep-info difference the user accepted for G2; the
            // absolute-path rejection itself is retained below and by the
            // targeted omission detail assertion.
            let observed = cargo_identity_version(
                &Command::new(&cargo)
                    .arg("--version")
                    .output()
                    .unwrap()
                    .stdout,
            )
            .expect("cargo identifies itself");
            let app_unit = plan
                .units
                .iter()
                .find(|unit| {
                    unit.package == "app"
                        && donor
                            .join("target")
                            .join(&unit.directory)
                            .join("fingerprint/dep-lib-app")
                            .is_file()
                })
                .unwrap_or_else(|| {
                    panic!(
                        "the app lib unit is observed: {:?}",
                        plan.units
                            .iter()
                            .map(|unit| (&unit.package, &unit.directory))
                            .collect::<Vec<_>>()
                    )
                });
            let encoded = fs::read(
                donor
                    .join("target")
                    .join(&app_unit.directory)
                    .join("fingerprint/dep-lib-app"),
            )
            .expect("the app lib encoded dep-info is readable");
            let decoded = decode_encoded_dep_info(&encoded).expect("the encoded dep-info decodes");
            let absolute_readme = decoded.files.iter().any(|(path_type, path)| {
                *path_type != 0 && path.is_absolute() && path.ends_with("README.md")
            });
            let app = plan
                .admitted
                .iter()
                .filter(|member| member.package == "app")
                .collect::<Vec<_>>();
            let app_exclusion = plan
                .excluded
                .iter()
                .find(|member| member.package == "app" && member.unit_hash == app_unit.hash);
            match observed.as_str() {
                "1.100.1" => {
                    assert!(
                        absolute_readme,
                        "1.100.1 must keep the absolute README donor path"
                    );
                    assert!(
                        app.is_empty(),
                        "1.100.1 app must be omitted, not admitted: {app:?}"
                    );
                    let app = app_exclusion.expect("1.100.1 must omit the app unit");
                    assert!(
                        matches!(app.reason, REASON_UNVERIFIED | REASON_UNSUPPORTED_TARGET),
                        "1.100.1 must omit the app test/build unit: {app:?}"
                    );
                }
                other if is_supported_cargo_version(other) => {
                    assert!(
                        !absolute_readme,
                        "supported cargo {other} spell no absolute donor path; observed {decoded:?}"
                    );
                    assert!(
                        !app.is_empty(),
                        "supported cargo {other} must admit the app unit: {:?}",
                        plan.excluded
                    );
                    assert!(
                        app_exclusion.is_none(),
                        "supported cargo {other} must not exclude app"
                    );
                }
                other => panic!("unsupported Cargo {other} ran this test"),
            }

            // Isolate the retained absolute-path rejection in a fresh copy of
            // the same donor/recipient pair. The main fixture below deliberately
            // edits and removes its donor README, so the copy is made now while
            // both sides are still byte-identical and anchor-ordered.
            let rewrite_donor = temp.path().join("rewrite-donor");
            let rewrite_recipient = temp.path().join("rewrite-recipient");
            copy_tree(&donor, &rewrite_donor).unwrap();
            copy_without_target(&donor, &rewrite_recipient).unwrap();
            // Capture the live donor spellings before the main sequence removes
            // it; the synthetic control below is deliberately built from that
            // captured evidence and must not need the donor afterwards.
            let source_root = format!("{}/", fs::canonicalize(&donor).unwrap().display());
            let source_root_lexical = format!("{}/", donor.display());
            let rewrite_root = fs::canonicalize(&rewrite_donor).unwrap();
            let rewrite_prefix = format!("{}/", rewrite_root.display());

            // Real Cargo behavior for the actual admitted line. Both supported
            // lines run this same sequence:
            //
            // 1. 1.100.1 omitted app, so the product fallback compiles from
            //    recipient sources and prints the donor's original README.
            // 2. A newer supported line admitted app, so the seeded unit must
            //    be Fresh immediately and print the same original content.
            // 3. A recipient README edit must recompile app and print the new
            //    recipient content.
            // 4. A donor README edit must leave the recipient app Fresh and the
            //    recipient content unchanged.
            // 5. Donor README disappearance must leave the recipient build
            //    valid and unchanged.
            let build_home = temp.path().join("real-build-home");
            fs::create_dir(&build_home).unwrap();
            let originally_seeded = observed != "1.100.1";
            if originally_seeded {
                stage_member_seed(&plan).expect("the admitted app and leaf units seed");
            }
            let first = build_recipient(&cargo, &build_home, &recipient);
            if originally_seeded {
                assert_eq!(
                    lib_fresh(&first, "app"),
                    Some(true),
                    "the cloned app unit must be Fresh immediately: {first:?}"
                );
                assert_eq!(
                    lib_fresh(&first, "leaf"),
                    Some(true),
                    "the cloned leaf unit must be Fresh immediately: {first:?}"
                );
            } else {
                assert_eq!(
                    lib_fresh(&first, "app"),
                    Some(false),
                    "the 1.100.1 omission fallback must compile app normally: {first:?}"
                );
                assert_eq!(
                    lib_fresh(&first, "leaf"),
                    Some(false),
                    "the 1.100.1 omission fallback must compile leaf normally: {first:?}"
                );
            }
            assert_eq!(
                run_recipient_app(&recipient),
                "workspace readme\n",
                "the first recipient build must embed the original README copy"
            );

            write_recipient_readme(&recipient, "recipient readme\n");
            let edited = build_recipient(&cargo, &build_home, &recipient);
            assert_eq!(
                lib_fresh(&edited, "app"),
                Some(false),
                "a recipient README edit must recompile app: {edited:?}"
            );
            assert_eq!(
                run_recipient_app(&recipient),
                "recipient readme\n",
                "the recipient build must embed the edited README content"
            );

            fs::write(donor.join("README.md"), "donor edited readme\n").unwrap();
            let donor_edited = build_recipient(&cargo, &build_home, &recipient);
            assert_eq!(
                lib_fresh(&donor_edited, "app"),
                Some(true),
                "a donor README edit must leave the recipient app Fresh: {donor_edited:?}"
            );
            assert_eq!(
                run_recipient_app(&recipient),
                "recipient readme\n",
                "a donor README edit must not change recipient content"
            );

            // Every value the final build could need from the donor was
            // captured above (plan, inventory, original README, app unit id).
            // Remove the ENTIRE donor worktree, not just its README: the
            // recipient must have no dependency on any surviving donor path,
            // and a recipient build that only works while the donor exists
            // would be invalid.
            fs::remove_dir_all(&donor).unwrap_or_else(|error| {
                panic!("remove the entire donor {}: {error}", donor.display())
            });
            assert!(
                fs::symlink_metadata(&donor).is_err(),
                "the donor must be gone before the final recipient build"
            );
            let donor_missing = build_recipient(&cargo, &build_home, &recipient);
            assert_eq!(
                lib_fresh(&donor_missing, "app"),
                Some(true),
                "donor disappearance must leave the recipient app Fresh: {donor_missing:?}"
            );
            assert_eq!(
                run_recipient_app(&recipient),
                "recipient readme\n",
                "donor disappearance must leave the recipient build valid"
            );

            // The product retains the absolute donor-path rejection itself,
            // independent of which supported Cargo produced the fixture. The
            // copied app unit's encoded dep-info is rewritten so its absolute
            // README path names the new donor root; the planner must omit it as
            // `unverified`, never admit evidence Cargo cannot invalidate after
            // relocation. The rewrite records the donor's ORIGINAL spelling
            // before it is removed, so the copy's absolute path is still a
            // donor-relative absolute path.
            let rewrite_metadata = self::metadata(&cargo, &rewrite_donor);
            let rewrite_environment: Vec<(OsString, OsString)> = std::env::vars_os().collect();
            let rewrite_scratch = TempDir::new().unwrap();
            let rewrite_scratch_home = TempDir::new().unwrap();
            let rewrite_inventory = list_package_inventory(
                &cargo,
                &rewrite_donor,
                &rewrite_recipient,
                &rewrite_metadata,
                &rewrite_environment,
                rewrite_scratch.path(),
                rewrite_scratch_home.path(),
            )
            .expect("the rewritten package inventory lists");
            // Provenance for the synthetic record: this donor/recipient pair
            // is byte-identical, so the existing absolute `README.md` entry is
            // enough. The planner checks Cargo's actual encoded spelling, not
            // a path it canonicalizes.
            let marker = rewrite_donor
                .join("target")
                .join(&app_unit.directory)
                .join("fingerprint/dep-lib-app");
            let original = fs::read(&marker).expect("the encoded dep-info is readable");
            let mut synthetic =
                decode_encoded_dep_info(&original).expect("the encoded dep-info decodes");
            let mut absolute_donor = 0;
            let mut alias_used = false;
            for (path_type, path) in &mut synthetic.files {
                let text = path.to_string_lossy();
                let mut rewritten = text.into_owned();
                for prefix in [&source_root, &source_root_lexical] {
                    rewritten = rewritten.replace(prefix, &rewrite_prefix);
                }
                *path = PathBuf::from(rewritten);
                // 1.100.1 already keeps an absolute in-worktree README path;
                // a newer line spells the same alias package-relative. Both
                // are valid producers, so promote the README input to an
                // absolute donor-bound spelling. This control must be refused
                // after resolution/alias mapping, not only when Cargo itself
                // happened to spell it absolute.
                if *path_type != 0 && !path.is_absolute() && path.ends_with("README.md") {
                    *path = rewrite_root.join("README.md");
                }
                if *path_type != 0 && path.is_absolute() {
                    // On macOS, /var is the real alias for /private/var. Prefer
                    // that spelling for the canonical control so the test proves
                    // the check is on the resolved object, not the string.
                    if let Some(aliased) = alternate_absolute_spelling(path) {
                        *path = aliased;
                        alias_used = true;
                    }
                    absolute_donor += 1;
                }
            }
            assert!(
                absolute_donor > 0,
                "the copied fixture must provide an absolute donor-bound input: {synthetic:?}"
            );
            if alias_used {
                assert!(
                    synthetic
                        .files
                        .iter()
                        .all(|(_, path)| { !path.starts_with(&rewrite_root) }),
                    "at least one absolute control must spell the donor through the alias: {synthetic:?}"
                );
            }
            let encoded_files = synthetic
                .files
                .iter()
                .map(|(path_type, path)| (*path_type, path.as_path()))
                .collect::<Vec<_>>();
            fs::write(&marker, encode_encoded_dep_info(&encoded_files)).unwrap();
            rewrite_raw_dep_info_outputs(&rewrite_donor).unwrap();
            let rewritten = plan_existing_cache(
                &rewrite_donor,
                &rewrite_recipient,
                "debug",
                &rewrite_metadata,
                &rewrite_inventory,
            )
            .expect("planning the rewritten fixture succeeds");
            let omitted = rewritten
                .excluded
                .iter()
                .find(|member| member.package == "app" && member.unit_hash == app_unit.hash)
                .unwrap_or_else(|| {
                    panic!(
                        "an absolute donor path must still omit the app lib unit; excluded: {:?}",
                        rewritten.excluded
                    )
                });
            assert_eq!(omitted.reason, REASON_UNVERIFIED);
            assert!(
                omitted.detail.contains("absolute donor path"),
                "the omission must name Cargo's absolute donor path: {}",
                omitted.detail
            );
            assert!(
                rewritten
                    .admitted
                    .iter()
                    .all(|member| member.package != "app"),
                "the rewritten app unit must not be admitted: {:?}",
                rewritten.admitted
            );
        }

        #[test]
        fn final_inventory_ignores_only_the_held_staging_root_and_refuses_replacement() {
            let Some(cargo) = supported_cargo() else {
                eprintln!(
                    "skipping: no supported stable Cargo ({}) available",
                    supported_cargo_versions()
                );
                return;
            };
            let cargo = cargo.canonicalize().unwrap();
            let temp = TempDir::new().unwrap();
            let root = temp.path().canonicalize().unwrap();
            let donor = root.join("donor");
            let recipient = root.join("recipient");
            let scratch = root.join("scratch");
            let home = root.join("home");
            fs::create_dir(&scratch).unwrap();
            fs::create_dir(&home).unwrap();
            for worktree in [&donor, &recipient] {
                fs::create_dir_all(worktree.join("src")).unwrap();
                fs::write(worktree.join("Cargo.toml"), "[package]\nname = 'fixture'\nversion = '0.1.0'\nedition = '2024'\ninclude = ['**/*']\n").unwrap();
                fs::write(
                    worktree.join("Cargo.lock"),
                    "version = 4\n[[package]]\nname = 'fixture'\nversion = '0.1.0'\n",
                )
                .unwrap();
                fs::write(worktree.join("src/lib.rs"), "pub fn fixture() {}\n").unwrap();
            }
            let staged = ".ferun-seed-v1.owned/clone/artifact";
            let untracked = ".ferun-seed-v1.owned-neighbor/source";
            for relative in [staged, untracked] {
                let path = recipient.join(relative);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, b"fixture").unwrap();
            }
            let staging = recipient.join(".ferun-seed-v1.owned");
            let identity = super::super::super::staging::directory_identity_of(&staging).unwrap();
            let held = CheckedParent::open_path(&staging, identity).unwrap();
            let environment = [(
                "RUSTC".into(),
                cargo.with_file_name("rustc").into_os_string(),
            )];
            let metadata = CargoMetadata {
                workspace_root: donor.clone(),
                target_directory: donor.join("target"),
                workspace_members: vec![],
                packages: vec![MetadataPackage {
                    name: "fixture".to_owned(),
                    manifest_path: donor.join("Cargo.toml"),
                    ..Default::default()
                }],
            };
            let inventory = |held| {
                list_package_inventory_with_staging(
                    &cargo,
                    &donor,
                    &recipient,
                    &metadata,
                    &environment,
                    &scratch,
                    &home,
                    held,
                )
            };
            let during = inventory(None).unwrap();
            assert!(
                during.entries["fixture"]
                    .recipient
                    .as_ref()
                    .unwrap()
                    .contains(Path::new(staged))
            );
            let final_inventory = inventory(Some(&held)).unwrap();
            let files = final_inventory.entries["fixture"]
                .recipient
                .as_ref()
                .unwrap();
            assert!(!files.contains(Path::new(staged)));
            assert!(files.contains(Path::new(untracked)));
            fs::rename(&staging, root.join("moved-staging")).unwrap();
            fs::create_dir(&staging).unwrap();
            assert!(
                inventory(Some(&held))
                    .unwrap_err()
                    .detail
                    .contains("staging root changed")
            );
        }

        #[test]
        fn package_inventory_uses_cargo_include_exclude_and_git_selection() {
            let Some(cargo) = supported_cargo() else {
                eprintln!(
                    "skipping: no supported stable Cargo ({}) available",
                    supported_cargo_versions()
                );
                return;
            };
            let Some(git) = find_on_path("git") else {
                eprintln!("skipping: git is unavailable");
                return;
            };
            let temp = TempDir::new().unwrap();
            let include_root = temp.path().join("include");
            let exclude_root = temp.path().join("exclude");
            write_include_fixture(&include_root, "inc").unwrap();
            git_commit_fixture(&git, &include_root).unwrap();
            // Untracked but include-matched; ignored and include-matched files
            // are both selected by Cargo's include walk.
            fs::write(
                include_root.join("data/untracked.txt"),
                "untracked include\n",
            )
            .unwrap();
            write_exclude_fixture(&exclude_root, "exc").unwrap();
            git_commit_fixture(&git, &exclude_root).unwrap();
            fs::write(exclude_root.join("untracked.txt"), "untracked\n").unwrap();

            let environment: Vec<(OsString, OsString)> = std::env::vars_os().collect();
            let scratch = TempDir::new().unwrap();
            let scratch_home = TempDir::new().unwrap();
            let include_manifest_before = fs::read(include_root.join("Cargo.toml")).unwrap();
            let include_lock_before = fs::read(include_root.join("Cargo.lock")).unwrap();
            let include_metadata = metadata(&cargo, &include_root);
            let include_inventory = list_package_inventory(
                &cargo,
                &include_root,
                &include_root,
                &include_metadata,
                &environment,
                scratch.path(),
                scratch_home.path(),
            )
            .unwrap();
            let include_entry = include_inventory
                .entries
                .get("inc")
                .expect("inc is inventoried");
            let include_files = include_entry
                .donor
                .as_ref()
                .expect("inc inventory is ready");
            // `--exclude-lockfile` keeps the list-only path from resolving
            // dependencies or regenerating a lock; the generated Cargo.lock is
            // not a source input and is intentionally absent from the set.
            let expected_include = BTreeSet::from([
                PathBuf::from("Cargo.toml"),
                PathBuf::from("data/ignored.tmp"),
                PathBuf::from("data/keep.txt"),
                PathBuf::from("data/untracked.txt"),
                PathBuf::from("src/lib.rs"),
            ]);
            assert_eq!(
                include_files, &expected_include,
                "include must select tracked and untracked matched files and ignore exclude/gitignore for include matches"
            );
            assert_eq!(
                fs::read(include_root.join("Cargo.toml")).unwrap(),
                include_manifest_before,
                "package listing must not edit the donor manifest"
            );
            assert_eq!(
                fs::read(include_root.join("Cargo.lock")).unwrap(),
                include_lock_before,
                "package listing must not rewrite the donor lock"
            );

            let exclude_metadata = metadata(&cargo, &exclude_root);
            let exclude_inventory = list_package_inventory(
                &cargo,
                &exclude_root,
                &exclude_root,
                &exclude_metadata,
                &environment,
                scratch.path(),
                scratch_home.path(),
            )
            .unwrap();
            let exclude_entry = exclude_inventory
                .entries
                .get("exc")
                .expect("exc is inventoried");
            let exclude_files = exclude_entry
                .donor
                .as_ref()
                .expect("exc inventory is ready");
            let expected_exclude = BTreeSet::from([
                PathBuf::from(".gitignore"),
                PathBuf::from("Cargo.toml"),
                PathBuf::from("src/lib.rs"),
                PathBuf::from("untracked.txt"),
            ]);
            assert_eq!(
                exclude_files, &expected_exclude,
                "exclude must remove matched files, keep untracked unignored files, and drop gitignored files"
            );
        }

        #[test]
        fn modern_whole_units_seed_and_real_cargo_reports_the_leaf_fresh() {
            let Some(cargo) = supported_cargo() else {
                eprintln!(
                    "skipping: no supported stable Cargo ({}) available",
                    supported_cargo_versions()
                );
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
            // would sit in the middle of the donor build; pin them to the
            // earliest unit file so the expected common timestamp is exact.
            copy_without_target(&donor, &recipient).unwrap();
            let minimum = min_unit_mtime(&donor.join("target"));
            set_tree_mtime(&recipient, minimum);

            let (_, plan) = plan_for(&cargo, &donor, &recipient);
            assert_eq!(
                plan.admitted.len(),
                2,
                "the ordinary app and leaf rlibs may be reused: {:?}",
                plan.excluded
            );
            assert!(plan.excluded.is_empty(), "{:?}", plan.excluded);
            let timestamp = plan.timestamp_ns;
            assert_eq!(
                timestamp, minimum,
                "Cargo's inclusive comparison needs exactly the newest recipient source"
            );
            assert!(
                timestamp < now_ns(),
                "common timestamp must be before the clock"
            );
            assert_eq!(plan.offset_ns, 0, "legacy offset is always zero");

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
                let recipient_mtime =
                    mtime_ns(&fs::symlink_metadata(&recipient_path).unwrap()).unwrap();
                assert_eq!(
                    recipient_mtime, timestamp,
                    "staged file must read back the common timestamp"
                );
                assert!(
                    recipient_mtime >= minimum,
                    "every staged file must be no earlier than recipient sources"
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
                "the same-commit ordinary app rlib must remain Fresh"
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
            let Some(cargo) = supported_cargo() else {
                eprintln!(
                    "skipping: no supported stable Cargo ({}) available",
                    supported_cargo_versions()
                );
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
            let Some(cargo) = supported_cargo() else {
                eprintln!(
                    "skipping: no supported stable Cargo ({}) available",
                    supported_cargo_versions()
                );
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

        fn assert_example_prunes(
            example: &str,
            crate_types: &str,
            check_first: bool,
            expected: &[&str],
        ) {
            let Some(cargo) = supported_cargo() else {
                eprintln!(
                    "skipping: no supported stable Cargo ({}) available",
                    supported_cargo_versions()
                );
                return;
            };
            let temp = TempDir::new().unwrap();
            let donor = temp.path().join("donor");
            let recipient = temp.path().join("recipient");
            fs::create_dir_all(donor.join("examples")).unwrap();
            fs::create_dir_all(donor.join("src")).unwrap();
            fs::create_dir(&recipient).unwrap();
            fs::write(
                donor.join("Cargo.toml"),
                format!(
                    "[package]\nname = \"example-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                     [profile.dev]\nincremental = false\n\n\
                     [[example]]\nname = \"{example}\"\ncrate-type = {crate_types}\n"
                ),
            )
            .unwrap();
            fs::write(donor.join("src/lib.rs"), "pub fn value() -> u32 { 7 }\n").unwrap();
            fs::write(
                donor.join("examples").join(format!("{example}.rs")),
                "pub fn demo() {}\nfn main() {}\n",
            )
            .unwrap();
            write_metadata_lock(&donor, "example-fixture").unwrap();
            for subcommand in if check_first {
                &["check", "build"][..]
            } else {
                &["build"][..]
            } {
                let output = command(&cargo, &donor)
                    .env("CARGO_BUILD_RUSTC_WRAPPER", "")
                    .args([subcommand, "--locked", "--offline", "--example", example])
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "{subcommand}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            copy_without_target(&donor, &recipient).unwrap();
            set_tree_mtime(&recipient, min_unit_mtime(&donor.join("target")));
            let expected: BTreeSet<_> = expected
                .iter()
                .map(|name| Path::new("debug/examples").join(name))
                .collect();
            let actual: BTreeSet<_> = fs::read_dir(donor.join("target/debug/examples"))
                .unwrap()
                .map(|entry| Path::new("debug/examples").join(entry.unwrap().file_name()))
                .collect();
            assert_eq!(actual, expected, "unexpected files from Cargo");

            let (metadata, members) = plan_for(&cargo, &donor, &recipient);
            assert!(members.plan.is_some(), "{:?}", members.excluded);
            assert_eq!(
                members.admitted.len(),
                1,
                "only the built library is reusable"
            );
            assert_eq!(
                members
                    .excluded
                    .iter()
                    .filter(|unit| {
                        unit.reason == REASON_UNSUPPORTED_TARGET
                            && donor
                                .join("target/debug/build")
                                .join(&unit.package)
                                .join(&unit.unit_hash)
                                .join(format!("fingerprint/example-{example}.json"))
                                .is_file()
                    })
                    .count(),
                if check_first { 2 } else { 1 },
                "each observed example remains excluded: {:?}",
                members.excluded
            );
            let identity = crate::seed::staging::directory_identity_of(&recipient).unwrap();
            let layout = crate::seed::whole_target::inspect_target(&donor.join("target"))
                .expect("anchored donor layout");
            for whole in [
                crate::seed::whole_target::plan_basic(
                    &donor, &recipient, &metadata, &layout, identity,
                ),
                crate::seed::whole_target::plan_members(
                    &donor, &recipient, &metadata, &members, &layout, identity,
                ),
            ] {
                let whole = whole.expect("whole-target plan");
                let pruned: BTreeSet<_> = whole
                    .plan
                    .prune()
                    .iter()
                    .filter(|entry| entry.relative().starts_with("debug/examples"))
                    .map(|entry| entry.relative().to_path_buf())
                    .collect();
                assert_eq!(
                    pruned,
                    BTreeSet::from([PathBuf::from("debug/examples")]),
                    "{:?}: the whole examples directory must be excluded",
                    whole.mode
                );
                let _ = expected;
            }
        }

        #[test]
        fn real_example_library_aliases_are_pruned() {
            assert_example_prunes(
                "demo",
                "[\"cdylib\"]",
                false,
                &["libdemo.dylib", "libdemo.d"],
            );
        }

        #[test]
        fn real_example_check_and_build_accept_the_unique_build_owner() {
            assert_example_prunes("demo", "[\"bin\"]", true, &["demo", "demo.d"]);
            assert_example_prunes(
                "dash-demo",
                "[\"bin\"]",
                true,
                &["dash-demo", "dash-demo.d"],
            );
        }

        #[test]
        fn real_example_crate_types_share_one_cargo_sidecar() {
            assert_example_prunes(
                "mixed-demo",
                "[\"rlib\", \"cdylib\", \"staticlib\"]",
                true,
                &[
                    "libmixed_demo.a",
                    "libmixed_demo.d",
                    "libmixed_demo.dylib",
                    "libmixed_demo.rlib",
                ],
            );
        }

        /// The hosted fixture shape: `cargo build -p app` where `app` is a lib
        /// and `leaf` is a workspace member used only as a dependency. Cargo
        /// 1.100.1 does not uplift a dependency's rlib in this shape, so the
        /// planner must admit the internal whole unit without inventing an
        /// uplift alias.
        fn write_target_shape_fixture(root: &Path) -> io::Result<()> {
            for relative in [
                "libpkg/src",
                "libpkg/tests",
                "libpkg/benches",
                "libpkg/examples",
                "rlibpkg/src",
                "procpkg/src",
                "binpkg/src",
                "cdylibpkg/src",
                "dylibpkg/src",
                "staticlibpkg/src",
                "mixedpkg/src",
            ] {
                fs::create_dir_all(root.join(relative))?;
            }
            fs::write(
                root.join("Cargo.toml"),
                "[workspace]\nmembers = [\"libpkg\", \"binpkg\", \"cdylibpkg\", \
                 \"dylibpkg\", \"staticlibpkg\", \"mixedpkg\"]\n\
                 exclude = [\"rlibpkg\", \"procpkg\"]\nresolver = \"2\"\n\n\
                 [profile.dev]\ndebug = 2\nincremental = false\n",
            )?;
            fs::write(
                root.join("libpkg/Cargo.toml"),
                "[package]\nname = \"libpkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
                 [dependencies]\nrlibpkg = { path = \"../rlibpkg\" }\n\
                 procpkg = { path = \"../procpkg\" }\n",
            )?;
            fs::write(
                root.join("libpkg/src/lib.rs"),
                "pub fn value() -> u32 { rlibpkg::value() }\n\
                 pub fn expand() { let _ = procpkg::noop!(1); }\n\
                 #[cfg(test)]\nmod tests { #[test] fn unit() { \
                 assert_eq!(super::value(), 7); } }\n",
            )?;
            fs::write(
                root.join("libpkg/src/main.rs"),
                "fn main() { println!(\"{}\", libpkg::value()); }\n",
            )?;
            fs::write(
                root.join("libpkg/tests/integration.rs"),
                "#[test]\nfn integration() { assert_eq!(libpkg::value(), 7); }\n",
            )?;
            fs::write(
                root.join("libpkg/benches/benchish.rs"),
                "#[test]\nfn benchish() { assert_eq!(libpkg::value(), 7); }\n",
            )?;
            fs::write(
                root.join("libpkg/examples/demo.rs"),
                "fn main() { println!(\"{}\", libpkg::value()); }\n",
            )?;
            fs::write(
                root.join("rlibpkg/Cargo.toml"),
                "[package]\nname = \"rlibpkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
                 [lib]\ncrate-type = [\"rlib\"]\n",
            )?;
            fs::write(
                root.join("rlibpkg/src/lib.rs"),
                "pub fn value() -> u32 { 7 }\n",
            )?;
            fs::write(
                root.join("procpkg/Cargo.toml"),
                "[package]\nname = \"procpkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
                 [lib]\nproc-macro = true\n",
            )?;
            fs::write(
                root.join("procpkg/src/lib.rs"),
                "extern crate proc_macro;\nuse proc_macro::TokenStream;\n\
                 #[proc_macro]\npub fn noop(input: TokenStream) -> TokenStream { input }\n",
            )?;
            fs::write(
                root.join("binpkg/Cargo.toml"),
                "[package]\nname = \"binpkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
                 [dependencies]\nlibpkg = { path = \"../libpkg\" }\n",
            )?;
            fs::write(
                root.join("binpkg/src/main.rs"),
                "fn main() { println!(\"{}\", libpkg::value()); }\n",
            )?;
            for (name, manifest) in [
                (
                    "cdylibpkg",
                    "[package]\nname = \"cdylibpkg\"\nversion = \"0.1.0\"\n\
                     edition = \"2021\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n",
                ),
                (
                    "dylibpkg",
                    "[package]\nname = \"dylibpkg\"\nversion = \"0.1.0\"\n\
                     edition = \"2021\"\n\n[lib]\ncrate-type = [\"dylib\"]\n",
                ),
                (
                    "staticlibpkg",
                    "[package]\nname = \"staticlibpkg\"\nversion = \"0.1.0\"\n\
                     edition = \"2021\"\n\n[lib]\ncrate-type = [\"staticlib\"]\n",
                ),
                (
                    "mixedpkg",
                    "[package]\nname = \"mixedpkg\"\nversion = \"0.1.0\"\n\
                     edition = \"2021\"\n\n[lib]\ncrate-type = [\"rlib\", \"cdylib\"]\n",
                ),
            ] {
                fs::write(root.join(name).join("Cargo.toml"), manifest)?;
                fs::write(
                    root.join(name).join("src/lib.rs"),
                    "#[no_mangle]\npub extern \"C\" fn value() -> u32 { 7 }\n",
                )?;
            }
            Ok(())
        }

        #[test]
        fn target_shape_fixture_reuses_only_ordinary_rlibs_and_exact_proc_macro() {
            let Some(cargo) = supported_cargo() else {
                eprintln!(
                    "skipping: no supported stable Cargo ({}) available",
                    supported_cargo_versions()
                );
                return;
            };
            let temp = TempDir::new().unwrap();
            let donor = temp.path().join("donor");
            let recipient = temp.path().join("recipient");
            fs::create_dir_all(&donor).unwrap();
            fs::create_dir_all(&recipient).unwrap();
            write_target_shape_fixture(&donor).unwrap();
            let output = command(&cargo, &donor)
                .args(["build", "--workspace", "--all-targets", "--offline"])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "target-shape donor build failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                fs::symlink_metadata(donor.join("target/debug/libprocpkg.dylib")).is_err(),
                "this fixture must keep the proc macro as an un-uplifted dependency"
            );
            copy_without_target(&donor, &recipient).unwrap();
            set_tree_mtime(&recipient, min_unit_mtime(&donor.join("target")));

            let (metadata, plan) = plan_for(&cargo, &donor, &recipient);
            let admitted: BTreeSet<&str> = plan
                .admitted
                .iter()
                .map(|member| member.package.as_str())
                .collect();
            assert_eq!(
                admitted,
                BTreeSet::from(["libpkg", "procpkg", "rlibpkg"]),
                "only the two ordinary rlib layouts and the exact proc macro may be reused; \
                 excluded={:?}",
                plan.excluded
            );
            assert!(
                plan.plan.is_some(),
                "the admitted rlib/proc-macro units must produce a seed plan"
            );
            assert_eq!(
                plan.excluded.len(),
                16,
                "the pinned all-targets fixture observed 16 rejected local units: {:?}",
                plan.excluded
            );
            for member in &plan.excluded {
                assert_eq!(
                    member.reason, REASON_UNSUPPORTED_TARGET,
                    "every ineligible target shape must fail closed as unsupported: {member:?}"
                );
            }
            for package in [
                "binpkg",
                "cdylibpkg",
                "dylibpkg",
                "staticlibpkg",
                "mixedpkg",
            ] {
                assert!(
                    plan.excluded.iter().any(|member| member.package == package),
                    "expected {package} to be excluded; excluded={:?}",
                    plan.excluded
                );
                assert!(
                    !plan.admitted.iter().any(|member| member.package == package),
                    "{package} must not be admitted"
                );
            }
            assert!(
                plan.excluded
                    .iter()
                    .filter(|member| member.package == "libpkg")
                    .count()
                    >= 1,
                "the libpkg bin/test/bench/example units must be excluded: {:?}",
                plan.excluded
            );

            // The whole-target members arm must prune every rejected local
            // unit and every uplift alias it owns, not just the unit directory.
            let layout = crate::seed::whole_target::inspect_target(&donor.join("target"))
                .expect("anchored donor layout");
            let whole = crate::seed::whole_target::plan_members(
                &donor,
                &recipient,
                &metadata,
                &plan,
                &layout,
                crate::seed::staging::directory_identity_of(&recipient).unwrap(),
            )
            .expect("whole-target members plan");
            let pruned: BTreeSet<PathBuf> = whole
                .plan
                .prune()
                .iter()
                .map(|entry| entry.relative().to_path_buf())
                .collect();
            let example_dir = donor.join("target/debug/examples");
            let example_entries: BTreeSet<PathBuf> = fs::read_dir(&example_dir)
                .unwrap_or_else(|error| panic!("read {}: {error}", example_dir.display()))
                .map(|entry| {
                    let path = entry.expect("example entry").path();
                    PathBuf::from("debug/examples")
                        .join(path.file_name().expect("example entry has a file name"))
                })
                .collect();
            assert_eq!(
                example_entries,
                BTreeSet::from([
                    PathBuf::from("debug/examples/demo"),
                    PathBuf::from("debug/examples/demo.d"),
                ]),
                "the real fixture must expose exactly the example binary and its dep-info"
            );
            let assert_rejected_shapes_pruned = |pruned: &BTreeSet<PathBuf>, arm: &str| {
                for path in [
                    "debug/build/binpkg",
                    "debug/binpkg",
                    "debug/binpkg.d",
                    "debug/libpkg",
                    "debug/libpkg.d",
                    "debug/libcdylibpkg.d",
                    "debug/libcdylibpkg.dylib",
                    "debug/libdylibpkg.d",
                    "debug/libdylibpkg.dylib",
                    "debug/libstaticlibpkg.a",
                    "debug/libstaticlibpkg.d",
                    "debug/libmixedpkg.d",
                    "debug/libmixedpkg.rlib",
                    "debug/libmixedpkg.dylib",
                    "debug/examples/demo",
                    "debug/examples/demo.d",
                ] {
                    let path = Path::new(path);
                    assert!(
                        pruned.iter().any(|entry| {
                            entry == path || entry.starts_with(path) || path.starts_with(entry)
                        }),
                        "{arm}: rejected shape {path:?} must be pruned; pruned={pruned:?}"
                    );
                }
            };
            assert_rejected_shapes_pruned(&pruned, "members");

            // The no-reuse/basic arm must keep the same safety even when no
            // member plan is available: every local unit and every linked
            // alias, including the rejected example and its sibling .d, is
            // dropped.
            let basic = crate::seed::whole_target::plan_basic(
                &donor,
                &recipient,
                &metadata,
                &layout,
                crate::seed::staging::directory_identity_of(&recipient).unwrap(),
            )
            .expect("whole-target basic plan");
            assert_eq!(basic.admitted, 0);
            assert_eq!(basic.excluded, 19);
            let basic_pruned: BTreeSet<PathBuf> = basic
                .plan
                .prune()
                .iter()
                .map(|entry| entry.relative().to_path_buf())
                .collect();
            assert_rejected_shapes_pruned(&basic_pruned, "basic/no-reuse");
            assert!(
                basic_pruned.contains(Path::new("debug/examples")),
                "basic/no-reuse: the whole examples directory must be pruned; \
                 entries={example_entries:?} pruned={basic_pruned:?}"
            );
        }

        #[test]
        fn dependency_whole_unit_without_uplift_is_fresh() {
            let Some(cargo) = supported_cargo() else {
                eprintln!(
                    "skipping: no supported stable Cargo ({}) available",
                    supported_cargo_versions()
                );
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
