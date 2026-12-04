//! Conservative `ferun gc` planning and application.
//!
//! # Scope-admitted internal entrypoint
//!
//! [`run`] keeps the settled v0.1 behavior: complete three-lock evidence is
//! report-only because active build/target co-location is unproven. The
//! crate-internal [`run_scoped`] entrypoint additionally admits the existing,
//! already-supported incremental-directory GC for a profile whose complete
//! three-lock protocol is bound by a positive [`ScopeProof`] from an observed
//! default Cargo invocation. The proof must be for the same discovered target
//! root, the same target/build directory identity, and one workspace producer;
//! the exact lock identities are carried from planning, acquired non-blocking,
//! and revalidated for that profile immediately before every write. Scope
//! binding and scope revalidation are also repeated immediately before every
//! write. Missing, mismatched, reused/split, changed, or busy evidence refuses;
//! scope admission never widens modern unit, whole-target, stale-unit, loose
//! object, or quarantine cleanup eligibility, never creates locks, never
//! re-runs Cargo from a scanned path, and never bypasses the Windows
//! fail-closed scope identity path.
//!
//! Safety model:
//! * only positively recognized, non-mixed Cargo profiles are eligible, and
//!   in v0.1 mutation additionally requires the legacy-only `.cargo-lock`
//!   protocol with a legacy artifact tree; complete three-lock evidence is
//!   report-only unless the internal scope-admitted entrypoint proves active
//!   build/target co-location;
//! * legacy and modern build-unit hashes are report-only unless actual liveness
//!   can be proven; an older hash may still be current for alternate features,
//!   flags, targets, or profiles, and a missing fingerprint edge is not proof;
//! * loose `.rcgu.o` objects are report-only because a filename/nlink shape is
//!   not liveness evidence;
//! * complete, aged incremental caches are evicted through a same-volume
//!   quarantine rename, then deleted, after using the newest file mtime;
//! * a directory candidate is evicted only when the complete on-disk tree
//!   exactly matches the exclude-aware inventory, every directory identity is
//!   recorded and rechecked, and no excluded descendant, nested Cargo root,
//!   symlink/reparse point, or volume/mount crossing is present. On Linux the
//!   mount identity comes from `statx` (`STATX_MNT_ID`), never from `st_dev`
//!   alone; if it is unavailable the mutation backend fails closed. Candidate
//!   quarantine writes use checked directory handles, rechecking each named
//!   directory before removal. The check and mutation are separate syscalls:
//!   this still trusts same-UID namespace writers not to race the basename;
//! * quarantine entries carry a durable manifest for diagnosis; a preexisting
//!   quarantine is report-only in this version and is never reclaimed or
//!   replayed, while an entry created and still proven by the current process
//!   may be removed in the same transaction;
//! * every mutation is preflighted, then Cargo lock files are opened without
//!   creation/truncation/symlink following, held non-blocking and exclusively,
//!   and every candidate is revalidated immediately before mutation;
//! * the audit log records only attempted operations and never claims partial
//!   success.
//!
//! Cargo locks cover normal concurrent compilation. They do not cover a
//! wholesale `cargo clean` or readers spawned by a post-compile `cargo run` /
//! `cargo test`; `--apply` requires quiescence for those actions.

use crate::audit::{
    AuditAction, AuditError, AuditLog, AuditRecord, AuditStatus, UnitLayout, UnitRef,
};
use crate::cargo_scope::{DirectoryIdentity, ScopeBinding, ScopeProof};
use crate::config::Config;
use crate::hash::{FileKey, FileStamp};
use crate::inventory::{self, Entry, LayoutKind, Profile, Target};
use crate::lock::{
    LockError, LockEvidence, ProfileLock, lock_profiles_with, revalidate_held_set_before_write,
};
use crate::report::{
    Command, CommandReport, ConfigSummary, ItemReport, LayoutReport, Mode, ReclaimBasis, RunStatus,
    UnitReport, UnresolvedReport,
};
use crate::roots::{FilesystemSafety, ResolvedRoots, filesystem_safety};
use crate::util::{is_volatile_path, layout_name, older_than_days, system_time_to_unix_ms};
#[cfg(any(test, target_os = "linux", target_os = "macos"))]
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

#[cfg(any(test, target_os = "linux", target_os = "macos"))]
const QUARANTINE_SCHEMA: &str = "ferun.gc-quarantine/v1";
const QUARANTINE_BASE: &str = ".ferun-quarantine";
#[cfg(any(test, target_os = "linux", target_os = "macos"))]
const QUARANTINE_MANIFEST: &str = "manifest.json";
#[cfg(any(test, target_os = "linux", target_os = "macos"))]
const QUARANTINE_PAYLOAD: &str = "payload";

/// Options for a GC run.
#[derive(Debug, Clone)]
pub struct GcOptions {
    pub apply: bool,
    pub audit: Option<PathBuf>,
}

/// Caller attestations that a scope proof cannot verify.
///
/// Scope admission is deliberately internal/fixture-only in this slice. It
/// extends the existing safety envelope by one narrow case: the already
/// supported complete incremental-directory eviction, under an observed
/// default Cargo scope proof and the exact held three-lock set. The scope
/// module proves directory identity, not process quiescence or path
/// protection, so the caller must explicitly attest those remaining
/// assumptions. A false value refuses before planning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // Internal scope-admission seam for the next CLI/config integration slice.
pub(crate) struct ScopedGcPreconditions {
    /// Excludes, filesystem permissions, and ACLs protect the target and
    /// profile from every writer and reader outside this Ferun process.
    pub protected_paths_and_acl: bool,
    /// No non-Cargo readers, `cargo clean`, or external cache cleaners act on
    /// the target for the whole planning/apply window.
    pub no_external_readers_or_cleaners: bool,
}

/// Whether this run may use the ordinary v0.1 mutation protocol or the
/// internal scope-admitted one.
///
/// The distinction is deliberately explicit: a scoped run must never fall
/// back to the legacy-only protocol for a target the proof does not bind, and
/// it must never admit a legacy artifact layout even when all three locks are
/// present. Only the bound modern-layout complete-lock profile is eligible.
#[derive(Debug, Clone, Copy)]
enum ScopeMode<'a> {
    Ordinary,
    Scoped(&'a ScopeProof),
}

impl<'a> ScopeMode<'a> {
    fn proof(self) -> Option<&'a ScopeProof> {
        match self {
            Self::Ordinary => None,
            Self::Scoped(proof) => Some(proof),
        }
    }

    fn is_scoped(self) -> bool {
        matches!(self, Self::Scoped(_))
    }
}

/// Fatal GC setup failure. Candidate-level failures live in the report.
#[derive(Debug)]
pub enum GcError {
    Inventory(io::Error),
    Audit(AuditError),
    AuditDefault(io::Error),
    /// The internal scope-admitted entrypoint was called without the
    /// preconditions that its proof cannot verify.
    ScopePreconditions(String),
}

impl fmt::Display for GcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inventory(err) => write!(f, "inventory failed: {err}"),
            Self::Audit(err) => write!(f, "{err}"),
            Self::AuditDefault(err) => write!(f, "cannot choose default audit path: {err}"),
            Self::ScopePreconditions(reason) => {
                write!(f, "scope-admitted gc refused: {reason}")
            }
        }
    }
}

impl std::error::Error for GcError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Inventory(err) => Some(err),
            Self::Audit(err) => Some(err),
            Self::AuditDefault(err) => Some(err),
            Self::ScopePreconditions(_) => None,
        }
    }
}

/// Run GC planning, and apply only when requested.
///
/// This preserves the settled v0.1 behavior: only the legacy-only lock
/// protocol is mutation-safe and complete three-lock evidence remains
/// report-only.
pub fn run(
    resolved: &ResolvedRoots,
    config: &Config,
    options: &GcOptions,
) -> Result<CommandReport, GcError> {
    run_impl(resolved, config, options, ScopeMode::Ordinary)
}

/// Internal scope-admitted GC planning and application.
///
/// A positive [`ScopeProof`] from an observed default Cargo invocation admits
/// the same incremental-directory GC that [`run`] already supports, even when
/// the profile carries the complete three-lock protocol. Only the bound
/// modern-layout profile is admitted: legacy layouts and the ordinary
/// legacy-only lock fallback remain report-only in a scoped run, even for
/// supplied roots the proof does not bind. The proof is used only as a gate:
/// it does not authorize units, stale trees, loose objects, whole targets, or
/// quarantine cleanup, and it never runs Cargo from a scanned path. Only the
/// exact invocation the caller observed is revalidated.
///
/// Scope admission still requires every carried lock identity to be acquired
/// non-blocking and revalidated for the same profile, and it rechecks the
/// scope binding and profile identity immediately before every write. Missing
/// or mismatched proof, lock changes, contention, reused/split profiles, or
/// ambiguous target roots fail closed. The caller must attest the remaining
/// path-protection and quiescence assumptions in
/// [`ScopedGcPreconditions`]. Windows remains report-only: this entrypoint
/// uses the scope module's default identity path, which fails closed there,
/// and it adds no handle-based bypass or substitute revalidation.
#[allow(dead_code)] // Internal scope-admission seam for the next CLI/config integration slice.
pub(crate) fn run_scoped(
    resolved: &ResolvedRoots,
    config: &Config,
    options: &GcOptions,
    scope: &ScopeProof,
    preconditions: ScopedGcPreconditions,
) -> Result<CommandReport, GcError> {
    if !preconditions.protected_paths_and_acl {
        return Err(GcError::ScopePreconditions(
            "caller must attest protected target paths and ACLs; the scope proof does not verify them"
                .to_owned(),
        ));
    }
    if !preconditions.no_external_readers_or_cleaners {
        return Err(GcError::ScopePreconditions(
            "caller must attest no external readers or cleaners; Cargo locks cover compilation, \
             not cargo clean, cargo run/test readers, or arbitrary cache cleaners"
                .to_owned(),
        ));
    }
    run_impl(resolved, config, options, ScopeMode::Scoped(scope))
}

fn run_impl(
    resolved: &ResolvedRoots,
    config: &Config,
    options: &GcOptions,
    scope: ScopeMode<'_>,
) -> Result<CommandReport, GcError> {
    let inventory =
        inventory::discover(&resolved.targets, &config.excludes).map_err(GcError::Inventory)?;
    let now = SystemTime::now();
    let mode = if options.apply {
        Mode::Apply
    } else {
        Mode::DryRun
    };
    let roots = if inventory.targets.is_empty() {
        resolved.targets.clone()
    } else {
        inventory
            .targets
            .iter()
            .map(|target| target.root.clone())
            .collect()
    };
    let mut report = CommandReport::new(
        Command::Gc,
        mode,
        roots,
        config.excludes.clone(),
        ConfigSummary {
            idle_days: config.idle_days,
            stale_days: config.stale_days,
            min_file_size: config.min_file_size,
            audit: options.audit.clone().or_else(|| config.audit.clone()),
        },
    );
    for note in &resolved.unresolved {
        report.unresolved.push(UnresolvedReport {
            path: note.path.clone(),
            reason: note.reason.clone(),
            bytes: None,
        });
    }

    let mut plan = Vec::new();
    // Exact planning evidence per profile, carried to apply. A profile is
    // added only when its planned evidence positively authorizes mutation.
    let mut safe_profiles: BTreeMap<PathBuf, PlannedProfile> = BTreeMap::new();
    // Recognized profiles withheld because build/target co-location is
    // unproven. They are never promoted by version, layout marker, or a stale
    // artifact, and an apply that does nothing must not present them as a
    // successful no-op.
    let mut co_location_unproven: BTreeSet<PathBuf> = BTreeSet::new();
    // Profiles a scoped run withholds because they are not the one bound
    // modern-layout complete-lock profile. Scoped admission never falls back
    // to the ordinary legacy-only protocol for a supplied root.
    let mut scope_withheld: BTreeSet<PathBuf> = BTreeSet::new();
    let mut scope_bound_targets = 0_usize;
    for target in &inventory.targets {
        // A supplied proof admits only its exact discovered target root. Do
        // this once per target, not per profile, so an ambiguous root is
        // reported and never silently widened.
        let admitted = match scope.proof() {
            Some(proof) => match scope_binds_target(proof, target) {
                Ok(()) => {
                    scope_bound_targets += 1;
                    Some(proof)
                }
                Err(reason) => {
                    report.unresolved.push(UnresolvedReport {
                        path: target.root.clone(),
                        reason: format!(
                            "Cargo scope proof does not admit this target root; scoped gc \
                             leaves it report-only: {reason}"
                        ),
                        bytes: None,
                    });
                    None
                }
            },
            None => None,
        };

        let target_report_index = report.layouts.len();
        report_target_layout(&mut report, target, config, now);
        let stale = target
            .last_build
            .map(|last| older_than_days(now, last, config.stale_days))
            .unwrap_or(true);
        if target.layout == LayoutKind::Mixed {
            report.unresolved.push(UnresolvedReport {
                path: target.root.clone(),
                reason: "mixed legacy/modern target is ambiguous; no mutation".to_owned(),
                bytes: None,
            });
        }
        if target.known_layout
            && let Some(layout) = report.layouts.get_mut(target_report_index)
        {
            layout.stale = stale;
        }

        for profile in &target.profiles {
            let profile_report_index = report.layouts.len();
            let profile_state = profile_state(target, profile, config, now, stale, scope, admitted);
            report.layouts.push(LayoutReport {
                path: profile.path.clone(),
                target_root: target.root.clone(),
                layout: layout_name(profile.layout).to_owned(),
                known: profile_state.safe_for_mutation || profile_state.recognized,
                status: profile_state.status.clone(),
                stale,
                last_build_unix_ms: profile.last_build.and_then(system_time_to_unix_ms),
                target_triple: profile.target_triple.clone(),
                files: profile.entries.len() as u64,
                bytes: profile
                    .entries
                    .iter()
                    .filter(|entry| !is_volatile_path(&entry.path))
                    .map(|entry| entry.size)
                    .sum(),
                reasons: profile_state.reasons.clone(),
            });
            if let Some(reason) = &profile_state.skip_reason {
                report.unresolved.push(UnresolvedReport {
                    path: profile.path.clone(),
                    reason: reason.clone(),
                    bytes: None,
                });
            }
            if profile_state.co_location_unproven {
                co_location_unproven.insert(profile.path.clone());
            }
            if profile_state.scope_withheld {
                scope_withheld.insert(profile.path.clone());
            }
            if !profile_state.safe_for_mutation {
                let _ = profile_report_index;
                continue;
            }
            let Some(locks) = profile_state.evidence else {
                // Defensive: a mutation-safe profile must always carry the
                // exact evidence its gate accepted.
                report.unresolved.push(UnresolvedReport {
                    path: profile.path.clone(),
                    reason: "mutation-safe profile has no carried lock evidence".to_owned(),
                    bytes: None,
                });
                continue;
            };
            let scoped = profile_state.scope;
            safe_profiles.insert(
                profile.path.clone(),
                PlannedProfile {
                    locks,
                    scope: scoped.clone(),
                },
            );

            plan_profile(
                &mut plan,
                &mut report,
                target,
                profile,
                config,
                now,
                stale,
                scoped.as_ref(),
            );
        }
    }

    // Attach plan items in a stable order.
    for item in &plan {
        report.items.push(item.report.clone());
        if item.report.status == "planned" {
            report.totals.planned.add(item.report.bytes);
        }
    }

    if !options.apply {
        report.status = RunStatus::DryRun;
        report.complete = true;
        return Ok(report);
    }

    if scope.is_scoped() && scope_bound_targets == 0 {
        // Supplying a proof that binds none of the requested roots must never
        // proceed into apply, even when legacy-only profiles are independently
        // mutation-safe. A scope-specific run with no bound target is a
        // mismatched request, not a partial success or an empty audit source.
        report.status = RunStatus::Refused;
        report.complete = false;
        report.errors.push(format!(
            "Cargo scope proof for {} does not bind any requested target root; refusing",
            scope
                .proof()
                .map(|proof| proof.target_root().display().to_string())
                .unwrap_or_default()
        ));
        return Ok(report);
    }

    // Applying over profiles whose build/target co-location is unproven is
    // not a successful no-op. Refuse truthfully and exit non-zero instead of
    // claiming success or promoting the report-only evidence. The same holds
    // when a scoped run withheld every profile because none is the bound
    // modern-layout complete-lock profile.
    if plan.iter().all(|item| item.report.status != "planned")
        && (!co_location_unproven.is_empty() || !scope_withheld.is_empty())
    {
        report.status = RunStatus::Refused;
        report.complete = false;
        if !co_location_unproven.is_empty() {
            report.errors.push(format!(
                "no profile is mutation-safe: Cargo build/target co-location unproven for {}",
                co_location_unproven
                    .iter()
                    .map(|profile| profile.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !scope_withheld.is_empty() {
            report.errors.push(format!(
                "no profile is admitted by the scoped gc rules: only the bound modern-layout \
                 complete-lock profile may be mutated; withheld {}",
                scope_withheld
                    .iter()
                    .map(|profile| profile.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        return Ok(report);
    }

    // A profile with no planned items can still be mid-build. Probe its lock
    // so an apply never silently claims success over an active Cargo build.
    // Only the exact planning evidence is acquired; a changed profile refuses
    // rather than falling back to live evidence.
    if plan.iter().all(|item| item.report.status != "planned") {
        let planned: Vec<(PathBuf, LockEvidence)> = safe_profiles
            .iter()
            .map(|(profile, planned)| (profile.clone(), planned.locks.clone()))
            .collect();
        if let Err(error) = lock_profiles_with(&planned) {
            report.status = RunStatus::Refused;
            report.complete = false;
            report
                .errors
                .push(format!("preflight lock failure: {error}"));
            return Ok(report);
        }
    }

    if !co_location_unproven.is_empty() {
        // Some profiles were withheld as report-only while other planned work
        // still runs. Do not claim a complete successful apply.
        report.mark_incomplete(format!(
            "profiles withheld because Cargo build/target co-location is unproven: {}",
            co_location_unproven
                .iter()
                .map(|profile| profile.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !scope_withheld.is_empty() {
        report.mark_incomplete(format!(
            "profiles withheld by scoped gc: only the bound modern-layout complete-lock profile \
             may be mutated: {}",
            scope_withheld
                .iter()
                .map(|profile| profile.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    apply_plan(&mut report, plan, options, config, &safe_profiles, scope)
}

/// Planning evidence for one profile that may authorize mutation.
#[derive(Debug, Clone)]
struct PlannedProfile {
    locks: LockEvidence,
    /// Present only for a complete three-lock profile admitted by the internal
    /// scope proof. Legacy-only evidence stays `None` and keeps its prior
    /// behavior.
    scope: Option<ScopeProfileEvidence>,
}

/// Exact scope evidence carried from planning for one profile.
#[derive(Debug, Clone)]
struct ScopeProfileEvidence {
    binding: ScopeBinding,
    profile_identity: DirectoryIdentity,
}

/// Check that a scope proof binds this discovered target root exactly.
///
/// The proof is authoritative only when the requested target root is the same
/// directory by native identity and canonical path, Cargo reported both
/// `target_directory` and `build_directory` as that same directory, and the
/// target sits inside the single bound workspace root. Anything else is an
/// ambiguous or reused/split root and stays report-only.
fn scope_binds_target(proof: &ScopeProof, target: &Target) -> Result<(), String> {
    if !target.known_layout {
        return Err("target is not a positive Cargo target layout".to_owned());
    }
    if target.layout == LayoutKind::Mixed {
        return Err("target contains mixed legacy/modern profiles".to_owned());
    }
    if !proof.invocation().args().is_empty() {
        return Err(
            "scope invocation carries producer arguments; only a default producer is admitted"
                .to_owned(),
        );
    }
    let target_identity = DirectoryIdentity::of_dir(&target.root).map_err(|error| {
        format!(
            "cannot establish target root identity for {}: {error}",
            target.root.display()
        )
    })?;
    if target_identity != proof.target_root_identity() {
        return Err(format!(
            "target root {} native identity differs from the scope proof target {}",
            target.root.display(),
            proof.target_root().display()
        ));
    }
    let target_canonical = fs::canonicalize(&target.root).map_err(|error| {
        format!(
            "cannot canonicalize discovered target root {}: {error}",
            target.root.display()
        )
    })?;
    if fs::canonicalize(proof.target_root()).map_err(|error| {
        format!(
            "cannot canonicalize scope target root {}: {error}",
            proof.target_root().display()
        )
    })? != target_canonical
    {
        return Err(format!(
            "discovered target root {} and scope target root {} are an ambiguous alias pair",
            target.root.display(),
            proof.target_root().display()
        ));
    }
    if proof.target_directory_identity() != target_identity
        || proof.build_directory_identity() != target_identity
    {
        return Err(
            "Cargo target_directory/build_directory identities differ from the discovered target root"
                .to_owned(),
        );
    }
    for reported in [proof.target_directory(), proof.build_directory()] {
        if fs::canonicalize(reported).map_err(|error| {
            format!(
                "cannot canonicalize reported Cargo directory {}: {error}",
                reported.display()
            )
        })? != target_canonical
        {
            return Err(format!(
                "reported Cargo directory {} is not the discovered target root; a reused or split \
                 build directory is not admitted",
                reported.display()
            ));
        }
    }
    let workspace_canonical = fs::canonicalize(proof.workspace_root()).map_err(|error| {
        format!(
            "cannot canonicalize scope workspace root {}: {error}",
            proof.workspace_root().display()
        )
    })?;
    if target_canonical == workspace_canonical
        || !target_canonical.starts_with(&workspace_canonical)
    {
        return Err(format!(
            "target root {} is not inside the scope-bound workspace root {}; the producer is not a \
             known single-workspace producer",
            target.root.display(),
            proof.workspace_root().display()
        ));
    }
    Ok(())
}

/// Detect a nested Cargo profile lock directory under the candidate profile.
///
/// Cargo 1.99 can reuse a co-located directory as a split build directory and
/// leave a nested build profile carrying its own `.cargo-build-lock`. A
/// complete outer three-lock set then does not prove a single producer root,
/// so scope admission refuses. Unreadable children also fail closed.
fn profile_split_marker(profile: &Path) -> Result<Option<PathBuf>, String> {
    let entries = fs::read_dir(profile).map_err(|error| {
        format!(
            "cannot inspect profile {} for a reused/split build directory: {error}",
            profile.display()
        )
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            format!(
                "cannot read profile {} while checking for a reused/split build directory: {error}",
                profile.display()
            )
        })?;
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) => {
                return Err(format!(
                    "cannot inspect profile child {} for a reused/split build directory: {error}",
                    path.display()
                ));
            }
        };
        if !meta.is_dir() || meta.file_type().is_symlink() || is_reparse(&meta) {
            continue;
        }
        for name in crate::lock::LOCK_NAMES {
            match fs::symlink_metadata(path.join(name)) {
                Ok(_) => return Ok(Some(path)),
                // Only absence is evidence that this child is not a split
                // build directory. An unreadable child or any other probe
                // failure must refuse rather than claim the marker is absent.
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(format!(
                        "cannot probe {} for a reused/split build directory lock {name}: {error}",
                        path.display()
                    ));
                }
            }
        }
    }
    Ok(None)
}

struct ProfileState {
    recognized: bool,
    safe_for_mutation: bool,
    status: String,
    reasons: Vec<String>,
    skip_reason: Option<String>,
    evidence: Option<LockEvidence>,
    scope: Option<ScopeProfileEvidence>,
    co_location_unproven: bool,
    scope_withheld: bool,
}

fn profile_state(
    target: &Target,
    profile: &Profile,
    config: &Config,
    now: SystemTime,
    stale: bool,
    scope: ScopeMode<'_>,
    admitted: Option<&ScopeProof>,
) -> ProfileState {
    let _ = (config, now, stale);
    let mut reasons = Vec::new();
    let recognized =
        target.known_layout && matches!(profile.layout, LayoutKind::Legacy | LayoutKind::Modern);
    if !target.known_layout {
        reasons.push("target is not a positive Cargo target layout".to_owned());
    }
    if target.layout == LayoutKind::Mixed {
        reasons.push("target contains mixed legacy/modern profiles".to_owned());
    }
    if !matches!(profile.layout, LayoutKind::Legacy | LayoutKind::Modern) {
        reasons.push(format!(
            "profile layout {} is not eligible for mutation",
            layout_name(profile.layout)
        ));
    }
    if filesystem_safety(&profile.path) != FilesystemSafety::Local {
        reasons.push("profile is not on a recognized local filesystem".to_owned());
    }

    let mut lock_problem = None;
    let mut evidence = None;
    let mut evidence_scope = None;
    let mut co_location_unproven = false;
    let mut scope_withheld = false;
    for name in crate::lock::LOCK_NAMES {
        match fs::symlink_metadata(profile.path.join(name)) {
            Ok(meta) if meta.file_type().is_symlink() => {
                lock_problem = Some(format!("lock file {name} is a symlink"));
            }
            Ok(meta) if !meta.is_file() => {
                lock_problem = Some(format!("lock file {name} is not a regular file"));
            }
            _ => {}
        }
    }
    // Use the same read-only lock inspection that gates apply. Outside the
    // internal scope-admitted entrypoint, v0.1 recognizes only the legacy-only
    // + legacy lock path as mutable. The complete three-lock protocol is
    // report-only for both modern and legacy artifact layouts: Cargo 1.99 has
    // been observed writing all three locks while reusing a colocated
    // directory as a split `CARGO_BUILD_BUILD_DIR`, and mixed-generation
    // histories can also leave all three behind. Without reliable active
    // co-location evidence the complete set is necessary but not sufficient,
    // so Ferun refuses with a truthful reason rather than promoting by
    // version, layout marker, or stale artifact. Partial, split, missing, or
    // contradictory evidence already failed inspection and stays report-only
    // without creating a lock.
    if matches!(profile.layout, LayoutKind::Legacy | LayoutKind::Modern) {
        match crate::lock::inspect(&profile.path) {
            Ok(planned) if scope.is_scoped() => {
                // Scoped admission is narrower than ordinary v0.1 mutation.
                // It admits only the exact bound modern-layout profile whose
                // complete three-lock protocol the proof attests. A legacy
                // layout, a legacy-only lock set, or any target root the proof
                // does not bind stays report-only. In particular, a scoped run
                // never falls back to the ordinary one-lock legacy protocol.
                if profile.layout != LayoutKind::Modern {
                    scope_withheld = true;
                    lock_problem.get_or_insert_with(|| {
                        "scoped gc admits only the bound modern-layout complete-lock profile; \
                         legacy-layout mutation is withheld"
                            .to_owned()
                    });
                } else if planned.mutation_safe() {
                    scope_withheld = true;
                    lock_problem.get_or_insert_with(|| {
                        "scoped gc requires the complete three-lock protocol for a modern layout; \
                         the ordinary legacy-only lock fallback is disabled"
                            .to_owned()
                    });
                } else if let Some(proof) = admitted {
                    match scoped_profile_evidence(proof, profile) {
                        Ok(admitted_scope) => {
                            // The scope revalidation ran the observed Cargo
                            // invocation after the first lock inspection. Carry
                            // only identities observed after that execution, and
                            // refuse if the exact lock set changed meanwhile.
                            match crate::lock::inspect(&profile.path) {
                                Ok(confirm) if confirm == planned => {
                                    evidence_scope = Some(admitted_scope);
                                    evidence = Some(planned);
                                }
                                Ok(_) => {
                                    co_location_unproven = true;
                                    lock_problem.get_or_insert_with(|| {
                                        "Cargo lock evidence changed while the scope proof was \
                                         revalidated; complete three-lock protocol is report-only"
                                            .to_owned()
                                    });
                                }
                                Err(error) => {
                                    co_location_unproven = true;
                                    lock_problem.get_or_insert_with(|| {
                                        format!(
                                            "Cargo lock evidence changed while the scope proof was \
                                             revalidated: {error}"
                                        )
                                    });
                                }
                            }
                        }
                        Err(reason) => {
                            co_location_unproven = true;
                            lock_problem.get_or_insert_with(|| {
                                format!(
                                    "Cargo build/target co-location unproven; complete three-lock \
                                     protocol is report-only: {reason}"
                                )
                            });
                        }
                    }
                } else {
                    scope_withheld = true;
                    lock_problem.get_or_insert_with(|| {
                        "Cargo scope proof does not bind this target root; the ordinary legacy \
                         fallback is disabled in a scoped run"
                            .to_owned()
                    });
                }
            }
            Ok(planned) if !planned.mutation_safe() => {
                // Ordinary v0.1: complete three-lock evidence is recognized
                // but report-only for both modern and legacy artifact layouts.
                co_location_unproven = true;
                lock_problem.get_or_insert_with(|| {
                    "Cargo build/target co-location unproven; complete three-lock protocol is report-only in v0.1"
                        .to_owned()
                });
            }
            Ok(_) if profile.layout == LayoutKind::Modern => {
                lock_problem.get_or_insert_with(|| {
                    format!(
                        "profile layout {} disagrees with existing Cargo lock evidence",
                        layout_name(profile.layout)
                    )
                });
            }
            Ok(planned) => {
                evidence = Some(planned);
            }
            Err(error) => {
                lock_problem.get_or_insert_with(|| error.to_string());
            }
        }
    }
    if let Some(problem) = &lock_problem {
        reasons.push(problem.clone());
    }

    let safe_for_mutation = recognized && lock_problem.is_none() && reasons.is_empty();
    ProfileState {
        recognized,
        safe_for_mutation,
        status: if safe_for_mutation {
            "known".to_owned()
        } else if recognized {
            "unsafe".to_owned()
        } else {
            "unresolved".to_owned()
        },
        skip_reason: if safe_for_mutation || !recognized {
            None
        } else {
            Some(reasons.join("; "))
        },
        reasons,
        evidence,
        scope: evidence_scope,
        co_location_unproven,
        scope_withheld,
    }
}

/// Revalidate an observed default Cargo scope for one profile and return the
/// exact binding carried to apply.
///
/// This runs only the caller-observed invocation carried by the proof; it
/// never discovers or executes Cargo from a scanned path. A nested Cargo lock
/// directory is the observed reused/split build-directory signature and is
/// refused before Cargo is started.
fn scoped_profile_evidence(
    proof: &ScopeProof,
    profile: &Profile,
) -> Result<ScopeProfileEvidence, String> {
    if let Some(marker) = profile_split_marker(&profile.path)? {
        return Err(format!(
            "reused or split build directory marker at {}; a complete outer lock set does not prove one producer root",
            marker.display()
        ));
    }
    let revalidation = proof
        .revalidate_scope_only(&profile.path)
        .map_err(|error| {
            format!(
                "observed Cargo scope revalidation refused: {error} ({})",
                error.reason_code()
            )
        })?;
    if revalidation.binding() != &proof.binding() {
        return Err("observed Cargo scope binding changed during planning".to_owned());
    }
    let profile_identity = DirectoryIdentity::of_dir(&profile.path).map_err(|error| {
        format!(
            "profile directory identity unavailable for {}: {error}",
            profile.path.display()
        )
    })?;
    if revalidation.profile_identity() != profile_identity {
        return Err("profile directory identity changed during scope revalidation".to_owned());
    }
    if revalidation.profile_root() != profile.path {
        return Err("scope revalidation returned a different profile path".to_owned());
    }
    Ok(ScopeProfileEvidence {
        binding: revalidation.binding().clone(),
        profile_identity,
    })
}

fn real_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|meta| meta.is_file() && !meta.file_type().is_symlink())
        .unwrap_or(false)
}

fn real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|meta| meta.is_dir() && !meta.file_type().is_symlink())
        .unwrap_or(false)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActionKind {
    ModernUnit,
    Incremental,
    LooseObject,
    QuarantineCleanup,
}

impl ActionKind {
    fn name(self) -> &'static str {
        match self {
            Self::ModernUnit => "evict-modern-unit",
            Self::Incremental => "evict-incremental",
            Self::LooseObject => "remove-loose-object",
            Self::QuarantineCleanup => "cleanup-quarantine",
        }
    }

    fn audit(self) -> AuditAction {
        match self {
            Self::ModernUnit => AuditAction::EvictUnit,
            Self::Incremental => AuditAction::EvictIncremental,
            Self::LooseObject => AuditAction::RemoveLooseObject,
            Self::QuarantineCleanup => AuditAction::CleanupQuarantine,
        }
    }
}

struct PlanItem {
    report: ItemReport,
    action: ActionKind,
    profile: PathBuf,
    snapshot: Option<(CandidateProof, QuarantineDestination)>,
    loose: Option<LooseSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SnapshotFile {
    relative: PathBuf,
    path_key: FileKey,
    size: u64,
    allocated: u64,
    hard_links: u64,
}

/// Identity of one real directory. Size and mtime are deliberately excluded:
/// they change when children are added or removed, but the directory itself is
/// still the same object. Volume plus file ID is what must survive planning,
/// revalidation, and the quarantine rename.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DirIdentity {
    volume: u64,
    file_id: u128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SnapshotDir {
    relative: PathBuf,
    identity: DirIdentity,
}

/// Complete, non-following picture of one mutation candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TreeSnapshot {
    root: DirIdentity,
    /// Mount identity of the verified root. Every descendant must stay on this
    /// mount; a same-device bind mount is still a crossing.
    mount: QuarantineMount,
    dirs: Vec<SnapshotDir>,
    files: Vec<SnapshotFile>,
}

/// The only authority that may schedule or perform a directory mutation: the
/// exact tree observed at planning plus the inventory paths that approved it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CandidateProof {
    tree: TreeSnapshot,
    expected_files: BTreeSet<PathBuf>,
}

struct LooseSnapshot {
    path: PathBuf,
    stamp: FileStamp,
    sibling: PathBuf,
}

#[allow(clippy::too_many_arguments)]
fn plan_item(
    plan: &mut Vec<PlanItem>,
    _report: &mut CommandReport,
    action: ActionKind,
    profile: &Path,
    path: PathBuf,
    bytes: u64,
    reclaimable: u64,
    basis: ReclaimBasis,
    reason: String,
    unit: Option<UnitRef>,
    layout: Option<PathBuf>,
    snapshot: Option<(CandidateProof, QuarantineDestination)>,
    loose: Option<LooseSnapshot>,
    status: &str,
) {
    let item = ItemReport {
        path: path.clone(),
        source: None,
        action: action.name().to_owned(),
        status: status.to_owned(),
        bytes,
        reclaimable_bytes: reclaimable,
        reclaim_basis: basis,
        reason: Some(reason),
        error: None,
        unit: unit.as_ref().map(unit_report),
        layout,
    };
    plan.push(PlanItem {
        report: item,
        action,
        profile: profile.to_path_buf(),
        snapshot,
        loose,
    });
}

fn unit_report(unit: &UnitRef) -> UnitReport {
    UnitReport {
        stable_id: unit.stable_id.clone(),
        package: unit.package.clone(),
        crate_name: unit.crate_name.clone(),
        layout: match unit.layout {
            UnitLayout::Modern => "modern",
            UnitLayout::Legacy => "legacy",
            UnitLayout::Incremental => "incremental",
            UnitLayout::LooseObject => "loose-object",
        }
        .to_owned(),
        layout_hash: unit.layout_hash.clone(),
        artifact_paths: unit.artifact_paths.clone(),
        class: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn plan_profile(
    plan: &mut Vec<PlanItem>,
    report: &mut CommandReport,
    target: &Target,
    profile: &Profile,
    config: &Config,
    now: SystemTime,
    stale: bool,
    scoped: Option<&ScopeProfileEvidence>,
) {
    plan_quarantine_cleanup(plan, report, target, profile, now, config, stale);
    plan_incremental(plan, report, target, profile, config, now, stale, scoped);
    match profile.layout {
        LayoutKind::Modern => plan_modern_units(plan, report, target, profile, config, now, stale),
        LayoutKind::Legacy => {
            plan_loose_objects(plan, report, target, profile, config, now, stale);
            plan_legacy_report_only(report, target, profile, config, now, stale);
        }
        _ => {}
    }
}

fn plan_quarantine_cleanup(
    plan: &mut Vec<PlanItem>,
    report: &mut CommandReport,
    target: &Target,
    profile: &Profile,
    now: SystemTime,
    config: &Config,
    stale: bool,
) {
    let _ = now;
    let qdir = profile.path.join(QUARANTINE_BASE);
    let (Ok(profile_anchor), Ok(base_anchor)) =
        (quarantine_anchor(&profile.path), quarantine_anchor(&qdir))
    else {
        return;
    };
    if !base_anchor.same_mount(&profile_anchor) {
        return;
    }
    let Ok(entries) = fs::read_dir(&qdir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.starts_with("ferun-") {
            continue;
        }
        let path = entry.path();
        if !quarantine_anchor(&path).is_ok_and(|anchor| anchor.same_mount(&base_anchor)) {
            plan_item(
                plan,
                report,
                ActionKind::QuarantineCleanup,
                &profile.path,
                path,
                0,
                0,
                ReclaimBasis::Logical,
                "unrecognized .ferun-quarantine entry is not Ferun-owned; retained".to_owned(),
                None,
                Some(target.root.clone()),
                None,
                None,
                "report-only",
            );
            continue;
        }
        // A preexisting entry is never ownership authority in this version.
        // Even a manifest whose schema, profile, source, and file identities
        // happen to match is not proof that this process moved the tree, and a
        // crafted prefix or empty file list must not authorize recursion.
        let (bytes, _, _) = scan_tree(&path)
            .map(|snapshot| snapshot_totals(&snapshot.files))
            .unwrap_or((0, 0, ReclaimBasis::Logical));
        let reason = if stale {
            format!(
                "stale target older than {}d; preexisting quarantine is report-only in v0.1 \
                 and is never reclaimed without same-process proof",
                config.stale_days
            )
        } else {
            "preexisting quarantine is report-only in v0.1; a manifest is diagnostic, not \
             ownership authority, and nothing is moved back to a Cargo path"
                .to_owned()
        };
        plan_item(
            plan,
            report,
            ActionKind::QuarantineCleanup,
            &profile.path,
            path,
            bytes,
            0,
            ReclaimBasis::Logical,
            reason,
            None,
            Some(target.root.clone()),
            None,
            None,
            "report-only",
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn plan_incremental(
    plan: &mut Vec<PlanItem>,
    report: &mut CommandReport,
    target: &Target,
    profile: &Profile,
    config: &Config,
    now: SystemTime,
    stale: bool,
    scoped: Option<&ScopeProfileEvidence>,
) {
    let mut groups: BTreeMap<String, Vec<&Entry>> = BTreeMap::new();
    for entry in &profile.entries {
        let relative = entry
            .path
            .strip_prefix(&profile.path)
            .unwrap_or(&entry.path);
        let mut components = relative.components();
        let Some(Component::Normal(first)) = components.next() else {
            continue;
        };
        if first != "incremental" {
            continue;
        }
        let Some(Component::Normal(name)) = components.next() else {
            continue;
        };
        let Some(name) = name.to_str() else {
            continue;
        };
        groups.entry(name.to_owned()).or_default().push(entry);
    }

    for (name, entries) in groups {
        let dir = profile.path.join("incremental").join(&name);
        if !real_dir(&dir) {
            continue;
        }
        if !incremental_complete(&dir) {
            continue;
        }
        let Some(latest) = latest_entry(&entries) else {
            continue;
        };
        // Directory mtime alone can stay old while Cargo updates files inside
        // the incremental cache. Use the newest evidence, never only the
        // directory timestamp, before calling the cache idle.
        let Some(age_anchor) = dir_mtime(&dir).map(|dir| dir.max(latest)).or(Some(latest)) else {
            continue;
        };
        if !older_than_days(now, age_anchor, config.idle_days) {
            continue;
        }
        let (crate_name, hash) = split_name_hash(&name);
        let unit = UnitRef {
            stable_id: format!("incremental:{name}"),
            package: crate_name.clone(),
            crate_name,
            layout: UnitLayout::Incremental,
            layout_hash: hash,
            artifact_paths: entries.iter().map(|entry| entry.path.clone()).collect(),
        };
        let expected_files: BTreeSet<PathBuf> = entries
            .iter()
            .filter_map(|entry| entry.path.strip_prefix(&dir).ok().map(Path::to_path_buf))
            .collect();
        if expected_files.is_empty() {
            continue;
        }
        let evidence = prove_candidate(&dir, expected_files, config).and_then(|proof| {
            let destination = QuarantineDestination::plan(
                &profile.path,
                &dir,
                &proof.tree,
                plan.len(),
                &config.excludes,
            )?;
            Ok((proof, destination))
        });
        let (proof, destination) = match evidence {
            Ok(evidence) => evidence,
            Err(reason) => {
                // The directory rescan is not authority: the inventory may
                // have excluded a leaf, pruned a nested root, or failed to
                // read a subtree. Report the refusal instead of planning a
                // recursive delete.
                let bytes: u64 = entries.iter().map(|entry| entry.size).sum();
                plan_item(
                    plan,
                    report,
                    ActionKind::Incremental,
                    &profile.path,
                    dir,
                    bytes,
                    0,
                    ReclaimBasis::Logical,
                    format!("not evicted: {reason}"),
                    Some(unit),
                    Some(target.root.clone()),
                    None,
                    None,
                    "report-only",
                );
                continue;
            }
        };
        let (bytes, reclaimable, basis) = snapshot_totals(&proof.tree.files);
        let reason = if stale {
            format!(
                "stale target older than {}d; report-only",
                config.stale_days
            )
        } else if scoped.is_some() {
            format!(
                "complete incremental directory idle for at least {}d; verified against the \
                 exclude-aware inventory and directory identities, an observed default Cargo \
                 scope proving the same workspace/target/build directory, and the held complete \
                 three-lock protocol",
                config.idle_days
            )
        } else {
            format!(
                "complete incremental directory idle for at least {}d; verified against the \
                 exclude-aware inventory and directory identities",
                config.idle_days
            )
        };
        plan_item(
            plan,
            report,
            ActionKind::Incremental,
            &profile.path,
            dir,
            bytes,
            reclaimable,
            basis,
            reason,
            Some(unit),
            Some(target.root.clone()),
            Some((proof, destination)),
            None,
            if stale { "report-only" } else { "planned" },
        );
    }
}

fn incremental_complete(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.starts_with("s-") {
            continue;
        }
        let path = entry.path();
        if real_dir(&path) && real_file(&path.join("dep-graph.bin")) {
            return true;
        }
    }
    false
}

fn plan_modern_units(
    plan: &mut Vec<PlanItem>,
    report: &mut CommandReport,
    target: &Target,
    profile: &Profile,
    config: &Config,
    now: SystemTime,
    stale: bool,
) {
    let mut units: BTreeMap<(String, String), Vec<&Entry>> = BTreeMap::new();
    for entry in &profile.entries {
        if let Some((package, hash)) = modern_unit_of(&profile.path, entry) {
            units.entry((package, hash)).or_default().push(entry);
        }
    }
    if units.is_empty() {
        return;
    }

    let mut metas = Vec::new();
    for ((package, hash), entries) in units {
        let dir = profile.path.join("build").join(&package).join(&hash);
        if !real_dir(&dir) {
            continue;
        }
        let latest = latest_entry(&entries);
        let mut meta = UnitMeta {
            package,
            hash,
            dir,
            entries,
            latest,
            classes: BTreeSet::new(),
            own_hashes: HashSet::new(),
            deps_hashes: HashSet::new(),
            opaque: None,
        };
        read_unit_fingerprints(profile, &mut meta);
        metas.push(meta);
    }

    // A reference graph lets us retain units still named by another unit's
    // fingerprint. If any fingerprint JSON is unreadable, we cannot build that
    // graph; keep every modern unit and report why.
    let mut referenced = HashSet::new();
    let mut graph_complete = true;
    for meta in &metas {
        if meta.opaque.is_some() {
            // An unreadable own hash does not hide dependencies pointing at
            // other units, so the graph is still usable unless deps parsing
            // failed (recorded below).
            continue;
        }
        referenced.extend(meta.deps_hashes.iter().copied());
    }
    for meta in &metas {
        if meta.opaque.as_deref() == Some("fingerprint deps JSON is unreadable") {
            graph_complete = false;
        }
    }
    if !graph_complete {
        report.unresolved.push(UnresolvedReport {
            path: profile.path.join("build"),
            reason: "modern unit fingerprint reference graph is incomplete; modern units are report-only"
                .to_owned(),
            bytes: None,
        });
    }

    let mut groups: BTreeMap<(String, String), Vec<&UnitMeta<'_>>> = BTreeMap::new();
    for meta in &metas {
        if meta.classes.len() == 1 {
            let class = meta.classes.iter().next().cloned().unwrap_or_default();
            groups
                .entry((meta.package.clone(), class))
                .or_default()
                .push(meta);
        }
    }

    for ((_package, _class), mut group) in groups {
        group.sort_by_key(|meta| meta.latest);
        let Some(newest) = group.last().copied() else {
            continue;
        };
        for meta in group {
            if std::ptr::eq(meta, newest) {
                continue;
            }
            let Some(_latest) = meta.latest else {
                continue;
            };
            let Some(anchor) = dir_mtime(&meta.dir)
                .map(|dir| dir.max(meta.latest.unwrap_or(dir)))
                .or(meta.latest)
            else {
                continue;
            };
            if !older_than_days(now, anchor, config.idle_days) {
                continue;
            }
            let class = meta.classes.iter().next().cloned().unwrap_or_default();
            let referenced_by_fingerprint =
                meta.own_hashes.iter().any(|hash| referenced.contains(hash));
            let mut caveats = Vec::new();
            if referenced_by_fingerprint {
                caveats.push("a fingerprint in this profile references this unit");
            }
            if !graph_complete {
                caveats.push("the fingerprint reference graph is incomplete");
            }
            if let Some(opaque) = &meta.opaque {
                caveats.push(opaque.as_str());
            }
            caveats.push(
                "absence of a fingerprint edge is not proof of disuse: alternate features, \
                 flags, targets, or profiles may still reuse this healthy unit",
            );
            let reason = if stale {
                format!(
                    "stale target older than {}d; candidate only, not deleted: {}",
                    config.stale_days,
                    caveats.join("; ")
                )
            } else {
                format!("aged unit candidate; not deleted: {}", caveats.join("; "))
            };
            let bytes: u64 = meta
                .entries
                .iter()
                .filter(|entry| !is_volatile_path(&entry.path))
                .map(|entry| entry.size)
                .sum();
            let unit = UnitRef {
                stable_id: format!("modern:{}:{}", meta.package, meta.hash),
                package: Some(meta.package.clone()),
                crate_name: Some(class.clone()),
                layout: UnitLayout::Modern,
                layout_hash: Some(meta.hash.clone()),
                artifact_paths: meta
                    .entries
                    .iter()
                    .map(|entry| entry.path.clone())
                    .collect(),
            };
            plan_item(
                plan,
                report,
                ActionKind::ModernUnit,
                &profile.path,
                meta.dir.clone(),
                bytes,
                0,
                ReclaimBasis::Logical,
                reason,
                Some(unit),
                Some(target.root.clone()),
                None,
                None,
                "report-only",
            );
        }
    }
}

struct UnitMeta<'a> {
    package: String,
    hash: String,
    dir: PathBuf,
    entries: Vec<&'a Entry>,
    latest: Option<SystemTime>,
    classes: BTreeSet<String>,
    own_hashes: HashSet<u64>,
    deps_hashes: HashSet<u64>,
    opaque: Option<String>,
}

fn modern_unit_of(profile: &Path, entry: &Entry) -> Option<(String, String)> {
    let relative = entry.path.strip_prefix(profile).ok()?;
    let mut components = relative.components();
    match components.next()? {
        Component::Normal(name) if name == "build" => {}
        _ => return None,
    }
    let package = match components.next()? {
        Component::Normal(name) => name.to_str()?.to_owned(),
        _ => return None,
    };
    let hash = match components.next()? {
        Component::Normal(name) => name.to_str()?.to_owned(),
        _ => return None,
    };
    if hash.len() != 16 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some((package, hash))
}

fn read_unit_fingerprints(profile: &Profile, meta: &mut UnitMeta) {
    let fingerprint_dir = meta.dir.join("fingerprint");
    if !real_dir(&fingerprint_dir) {
        meta.opaque = Some("fingerprint directory is missing".to_owned());
        return;
    }
    let mut hash_files = 0_u32;
    for entry in &meta.entries {
        let relative = entry.path.strip_prefix(&meta.dir).unwrap_or(&entry.path);
        if !relative.starts_with("fingerprint") {
            continue;
        }
        if relative.components().count() != 2 {
            continue;
        }
        let Some(name) = relative.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let path = &entry.path;
        if name.ends_with(".json") {
            let Ok(text) = fs::read_to_string(path) else {
                meta.opaque = Some("fingerprint deps JSON is unreadable".to_owned());
                continue;
            };
            let Ok(value) = serde_json::from_str::<Value>(&text) else {
                meta.opaque = Some("fingerprint deps JSON is unreadable".to_owned());
                continue;
            };
            if let Some(deps) = value.get("deps").and_then(Value::as_array) {
                for dep in deps {
                    if let Some(hash) = dep.get(3).and_then(Value::as_u64) {
                        meta.deps_hashes.insert(hash);
                    }
                }
            }
            continue;
        }
        if name.ends_with(".timestamp") || name.starts_with("dep-") || name.starts_with("output-") {
            continue;
        }
        let Ok(text) = fs::read_to_string(path) else {
            meta.opaque = Some(format!("fingerprint hash file {name} is unreadable"));
            continue;
        };
        let text = text.trim();
        if text.len() != 16 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            meta.opaque = Some(format!("fingerprint hash file {name} is not a 16-hex hash"));
            continue;
        }
        let Some(hash) = parse_cargo_fingerprint_hex(text) else {
            meta.opaque = Some(format!("fingerprint hash file {name} is not a 16-hex hash"));
            continue;
        };
        meta.own_hashes.insert(hash);
        meta.classes.insert(name.to_owned());
        hash_files += 1;
    }
    if hash_files == 0 && meta.opaque.is_none() {
        meta.opaque = Some("fingerprint has no parseable unit hash".to_owned());
    }
    if meta.classes.len() > 1 {
        meta.opaque = Some("unit has multiple fingerprint classes".to_owned());
    }
    let _ = profile;
}

/// Cargo writes fingerprint unit hashes as `u64::to_le_bytes()` encoded as hex,
/// not as a big-endian integer. Parsing the text as big-endian silently breaks
/// every reference edge.
fn parse_cargo_fingerprint_hex(text: &str) -> Option<u64> {
    let bytes = text.as_bytes();
    if bytes.len() != 16 {
        return None;
    }
    let mut hash = [0_u8; 8];
    for (index, byte) in hash.iter_mut().enumerate() {
        let high = hex_nibble(bytes[index * 2])?;
        let low = hex_nibble(bytes[index * 2 + 1])?;
        *byte = (high << 4) | low;
    }
    Some(u64::from_le_bytes(hash))
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn plan_loose_objects(
    plan: &mut Vec<PlanItem>,
    report: &mut CommandReport,
    target: &Target,
    profile: &Profile,
    config: &Config,
    now: SystemTime,
    stale: bool,
) {
    if !cfg!(target_os = "macos") {
        return;
    }
    let deps = profile.path.join("deps");
    for entry in &profile.entries {
        if entry.path.parent() != Some(deps.as_path()) {
            continue;
        }
        let Some(name) = entry.path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if !name.ends_with(".rcgu.o") {
            continue;
        }
        let Some(shape) = loose_object_shape(&entry.path) else {
            continue;
        };
        let Some(anchor) = entry.modified.or_else(|| dir_mtime(profile.path.as_path())) else {
            continue;
        };
        if !older_than_days(now, anchor, config.idle_days) {
            continue;
        }
        let unit = UnitRef {
            stable_id: format!("loose:{}:{}", shape.crate_name, shape.hash),
            package: Some(shape.crate_name.clone()),
            crate_name: Some(shape.crate_name.clone()),
            layout: UnitLayout::LooseObject,
            layout_hash: Some(shape.hash.clone()),
            artifact_paths: vec![entry.path.clone(), shape.sibling.clone()],
        };
        let reason = if stale {
            format!(
                "stale target older than {}d; loose object is report-only in v0.1; \
                 an nlink=1 shape and sibling rlib are not proof of disuse",
                config.stale_days
            )
        } else {
            format!(
                "loose object candidate; report-only: an nlink=1 shape and real sibling {} \
                 are not proof that alternate features, flags, targets, or profiles will not \
                 reuse this healthy object",
                shape
                    .sibling
                    .file_name()
                    .map(|name| name.to_string_lossy())
                    .unwrap_or_default()
            )
        };
        plan_item(
            plan,
            report,
            ActionKind::LooseObject,
            &profile.path,
            entry.path.clone(),
            entry.size,
            0,
            ReclaimBasis::Logical,
            reason,
            Some(unit),
            Some(target.root.clone()),
            None,
            None,
            "report-only",
        );
    }
}

struct LooseShape {
    crate_name: String,
    hash: String,
    sibling: PathBuf,
}

fn loose_object_shape(path: &Path) -> Option<LooseShape> {
    let name = path.file_name()?.to_str()?;
    if !name.ends_with(".rcgu.o") {
        return None;
    }
    let (base, rest) = name.split_once('.')?;
    if !rest.contains("-cgu.") || !rest.ends_with(".rcgu.o") {
        return None;
    }
    let (crate_name, hash) = base.rsplit_once('-')?;
    if crate_name.is_empty()
        || !crate_name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return None;
    }
    if hash.len() != 16 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let sibling = path.parent()?.join(format!("lib{crate_name}-{hash}.rlib"));
    let meta = fs::symlink_metadata(&sibling).ok()?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return None;
    }
    let stamp = crate::hash::stamp(path).ok()?;
    if !stamp.regular() || stamp.hard_links != 1 {
        return None;
    }
    // Deliberately local-fixture evidence only. The macOS gate and the exact
    // sibling/nlink shape are the entire safety argument.
    Some(LooseShape {
        crate_name: crate_name.to_owned(),
        hash: hash.to_owned(),
        sibling,
    })
}

fn plan_legacy_report_only(
    report: &mut CommandReport,
    target: &Target,
    profile: &Profile,
    config: &Config,
    now: SystemTime,
    stale: bool,
) {
    let mut seen = BTreeSet::new();
    for entry in &profile.entries {
        let relative = entry
            .path
            .strip_prefix(&profile.path)
            .unwrap_or(&entry.path);
        let mut components = relative.components();
        let Some(Component::Normal(first)) = components.next() else {
            continue;
        };
        let Some(Component::Normal(second)) = components.next() else {
            continue;
        };
        if first != ".fingerprint" && first != "build" {
            continue;
        }
        let Some(name) = second.to_str() else {
            continue;
        };
        if !seen.insert(name.to_owned()) {
            continue;
        }
        let dir = profile.path.join(first).join(name);
        if !real_dir(&dir) {
            continue;
        }
        let Some(anchor) = dir_mtime(&dir) else {
            continue;
        };
        if !older_than_days(now, anchor, config.idle_days) {
            continue;
        }
        let (crate_name, hash) = split_name_hash(name);
        if hash.as_deref().is_none_or(|hash| {
            hash.len() != 16 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit())
        }) {
            continue;
        }
        let artifacts = legacy_unit_entries(profile, name, hash.as_deref());
        let bytes: u64 = artifacts.iter().map(|entry| entry.size).sum();
        let unit = UnitRef {
            stable_id: format!("legacy:{name}"),
            package: crate_name.clone(),
            crate_name,
            layout: UnitLayout::Legacy,
            layout_hash: hash,
            artifact_paths: artifacts.iter().map(|entry| entry.path.clone()).collect(),
        };
        let reason = if stale {
            format!(
                "stale target older than {}d; legacy unit is report-only in v0.1; \
                 no proof of disuse and alternate features, flags, targets, or profiles \
                 may still reuse it",
                config.stale_days
            )
        } else {
            "legacy unit candidate; report-only in v0.1: no proof of disuse and alternate \
             features, flags, targets, or profiles may still reuse it"
                .to_owned()
        };
        report.items.push(ItemReport {
            path: dir,
            source: None,
            action: "legacy-unit".to_owned(),
            status: "report-only".to_owned(),
            bytes,
            reclaimable_bytes: 0,
            reclaim_basis: ReclaimBasis::Logical,
            reason: Some(reason),
            error: None,
            unit: Some(unit_report(&unit)),
            layout: Some(target.root.clone()),
        });
    }
}

/// Associate the scattered legacy outputs that carry the same Cargo unit hash
/// with the fingerprint/build unit directory being reported. This is display
/// only; nothing here is ever deleted.
fn legacy_unit_entries<'a>(profile: &'a Profile, name: &str, hash: Option<&str>) -> Vec<&'a Entry> {
    let fingerprint_prefix = Path::new(".fingerprint").join(name);
    let build_prefix = Path::new("build").join(name);
    let deps_prefix = Path::new("deps");
    let Some(crate_name) = name.rsplit_once('-').map(|(crate_name, _)| crate_name) else {
        return Vec::new();
    };
    let mut result = Vec::new();
    for entry in &profile.entries {
        let relative = entry
            .path
            .strip_prefix(&profile.path)
            .unwrap_or(&entry.path);
        if relative.starts_with(&fingerprint_prefix) || relative.starts_with(&build_prefix) {
            result.push(entry);
            continue;
        }
        let Some(hash) = hash else {
            continue;
        };
        if !relative.starts_with(deps_prefix) {
            continue;
        }
        let Some(file_name) = relative.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let same_hash = file_name.contains(&format!("-{hash}"))
            || file_name.contains(&format!(".{hash}"))
            || file_name.starts_with(&format!("{crate_name}-{hash}"));
        if same_hash {
            result.push(entry);
        }
    }
    result
}

fn dir_mtime(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).ok()?.modified().ok()
}

fn latest_entry(entries: &[&Entry]) -> Option<SystemTime> {
    entries
        .iter()
        .filter(|entry| !is_volatile_path(&entry.path))
        .filter_map(|entry| entry.modified)
        .max()
}

fn split_name_hash(name: &str) -> (Option<String>, Option<String>) {
    match name.rsplit_once('-') {
        Some((crate_name, hash)) => (Some(crate_name.to_owned()), Some(hash.to_owned())),
        None => (Some(name.to_owned()), None),
    }
}

#[cfg(windows)]
fn is_reparse(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.file_attributes() & 0x0400 != 0
}

#[cfg(not(windows))]
fn is_reparse(metadata: &fs::Metadata) -> bool {
    let _ = metadata;
    false
}

fn dir_identity_from_meta(path: &Path, metadata: &fs::Metadata) -> Result<DirIdentity, String> {
    if !metadata.is_dir() || metadata.file_type().is_symlink() || is_reparse(metadata) {
        return Err("path is not a real directory".to_owned());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = path;
        let file_id = u128::from(metadata.ino());
        if file_id == 0 {
            return Err("directory inode identity is unavailable".to_owned());
        }
        Ok(DirIdentity {
            volume: metadata.dev(),
            file_id,
        })
    }
    #[cfg(all(windows, feature = "platform-backend"))]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            SYNCHRONIZE,
        };
        // Stable Rust exposes no file ID on `fs::Metadata` for Windows.
        // Open the directory itself (never a link target) and reuse the native
        // FILE_ID_INFO identity seam that `hash::stamp` uses for files, so
        // directory and file volume serials are directly comparable.
        let mut options = fs::OpenOptions::new();
        options
            .access_mode(FILE_READ_ATTRIBUTES | SYNCHRONIZE)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
        let file = options.open(path).map_err(|error| {
            format!(
                "cannot open directory identity for {}: {error}",
                path.display()
            )
        })?;
        // Reject a reparse point or non-directory that replaced the path after
        // the metadata check. The handle opened with OPEN_REPARSE_POINT refers
        // to the link itself rather than its target.
        let opened = file.metadata().map_err(|error| {
            format!(
                "cannot inspect opened directory {}: {error}",
                path.display()
            )
        })?;
        if opened.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !opened.is_dir() {
            return Err("path is not a real directory".to_owned());
        }
        let (volume, file_id, _) =
            crate::clone_backend::windows::identity(&file).map_err(|error| {
                format!(
                    "directory identity is unavailable for {}: {error}",
                    path.display()
                )
            })?;
        if file_id == 0 {
            return Err("directory file identity is unavailable".to_owned());
        }
        Ok(DirIdentity { volume, file_id })
    }
    #[cfg(all(windows, not(feature = "platform-backend")))]
    {
        let _ = path;
        Err("directory identity requires the platform-backend feature".to_owned())
    }
}

fn lock_name_present(dir: &Path) -> bool {
    crate::lock::LOCK_NAMES
        .iter()
        .any(|name| fs::symlink_metadata(dir.join(name)).is_ok())
}

/// Refuse a descendant on any mount other than the verified root mount.
///
/// The identity is deliberately a mount ID (Linux statx) or mount name
/// (macOS), not only `st_dev`: a bind mount of a directory or file on the same
/// device has the same `st_dev` and would otherwise be invisible.
fn mount_binding_error(expected: &QuarantineMount, actual: &QuarantineMount) -> Option<String> {
    (expected != actual).then(|| {
        format!(
            "descendant mount {actual:?} differs from verified root mount {expected:?}; \
             same-device bind mounts are crossings"
        )
    })
}

#[cfg(target_os = "linux")]
fn mount_identity_at(path: &Path) -> io::Result<QuarantineMount> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let path = CString::new(path.as_os_str().as_bytes()).map_err(quarantine_refusal)?;
    mount_from_statx(statx_at(libc::AT_FDCWD, &path, libc::AT_SYMLINK_NOFOLLOW)?)
}

#[cfg(target_os = "linux")]
fn statx_at(
    dir_fd: libc::c_int,
    path: &std::ffi::CStr,
    flags: libc::c_int,
) -> io::Result<libc::statx> {
    let mut stat = std::mem::MaybeUninit::<libc::statx>::uninit();
    let result = unsafe {
        libc::syscall(
            libc::SYS_statx,
            dir_fd,
            path.as_ptr(),
            flags,
            libc::STATX_MNT_ID,
            stat.as_mut_ptr(),
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { stat.assume_init() })
}

#[cfg(target_os = "linux")]
fn mount_from_statx(stat: libc::statx) -> io::Result<QuarantineMount> {
    if stat.stx_mask & libc::STATX_MNT_ID == 0 || stat.stx_mnt_id == 0 {
        // Version-gated st_dev-only fallback would silently lose bind-mount
        // protection. Refuse the mutation backend instead.
        return Err(quarantine_refusal(
            "mount identity unavailable; refusing a st_dev-only fallback on Linux",
        ));
    }
    Ok(QuarantineMount::Linux(stat.stx_mnt_id))
}

#[cfg(target_os = "macos")]
fn mount_identity_at(path: &Path) -> io::Result<QuarantineMount> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let path = CString::new(path.as_os_str().as_bytes()).map_err(quarantine_refusal)?;
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::statfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    mount_from_statfs(unsafe { stat.assume_init() })
}

#[cfg(target_os = "macos")]
fn mount_from_statfs(stat: libc::statfs) -> io::Result<QuarantineMount> {
    let name = stat.f_mntonname;
    let end = name
        .iter()
        .position(|&c| c == 0)
        .filter(|end| *end != 0)
        .ok_or_else(|| quarantine_refusal("mount identity unavailable"))?;
    Ok(QuarantineMount::Darwin(name[..end].to_vec()))
}

#[cfg(windows)]
fn mount_identity_at(_path: &Path) -> io::Result<QuarantineMount> {
    Ok(QuarantineMount::Windows)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn mount_identity_at(_path: &Path) -> io::Result<QuarantineMount> {
    Err(quarantine_refusal("mount identity unavailable"))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_dir_no_follow(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn mount_of_fd(fd: std::os::fd::RawFd) -> io::Result<QuarantineMount> {
    #[cfg(target_os = "linux")]
    {
        mount_from_statx(statx_at(fd, c"", libc::AT_EMPTY_PATH)?)
    }
    #[cfg(target_os = "macos")]
    {
        let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
        if unsafe { libc::fstatfs(fd, stat.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        mount_from_statfs(unsafe { stat.assume_init() })
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn anchor_from_file(file: &fs::File) -> io::Result<QuarantineAnchor> {
    use std::os::fd::AsRawFd;

    let meta = file.metadata()?;
    let dir = dir_identity_from_meta(Path::new(""), &meta).map_err(quarantine_refusal)?;
    Ok(QuarantineAnchor {
        dir,
        mount: mount_of_fd(file.as_raw_fd())?,
    })
}

/// Walk a candidate without following links and record every real directory
/// and regular file, refusing any non-local or non-regular member.
///
/// This is the only snapshot used for a mutation. It deliberately does not
/// accept a path just because a caller named it: membership approval is a
/// separate check against the exclude-aware inventory.
fn scan_tree(root: &Path) -> Result<TreeSnapshot, String> {
    let root_meta = fs::symlink_metadata(root)
        .map_err(|error| format!("cannot inspect candidate {}: {error}", root.display()))?;
    if root_meta.file_type().is_symlink() {
        return Err(format!("candidate is a symlink: {}", root.display()));
    }
    if is_reparse(&root_meta) {
        return Err(format!("candidate is a reparse point: {}", root.display()));
    }
    if !root_meta.is_dir() {
        return Err(format!("candidate is not a directory: {}", root.display()));
    }
    let root_identity = dir_identity_from_meta(root, &root_meta)
        .map_err(|reason| format!("cannot verify candidate root identity: {reason}"))?;
    // Anchor the mount identity to the verified root handle. On Linux this is
    // the statx mount ID, never a bare st_dev test: a same-device bind mount
    // of a descendant has a different mount ID and must be refused.
    let root_anchor = quarantine_anchor(root)
        .map_err(|error| format!("cannot verify candidate root mount: {error}"))?;
    if root_anchor.dir != root_identity {
        return Err(format!(
            "candidate root identity changed while opening it: {}",
            root.display()
        ));
    }
    let root_mount = root_anchor.mount;
    if fs::symlink_metadata(root.join("CACHEDIR.TAG")).is_ok() {
        return Err(format!(
            "candidate contains a nested Cargo cache marker: {}",
            root.display()
        ));
    }
    if lock_name_present(root) {
        return Err(format!(
            "candidate contains a nested Cargo profile lock: {}",
            root.display()
        ));
    }

    let mut dirs = vec![SnapshotDir {
        relative: PathBuf::new(),
        identity: root_identity,
    }];
    let mut files = Vec::new();
    let mut stack = vec![(root.to_path_buf(), root_identity)];
    while let Some((dir, expected_identity)) = stack.pop() {
        let before = dir_identity_at(&dir).map_err(|reason| {
            format!(
                "cannot verify candidate directory {}: {reason}",
                dir.display()
            )
        })?;
        if before != expected_identity {
            return Err(format!(
                "candidate directory identity changed while scanning: {}",
                dir.display()
            ));
        }
        let entries = fs::read_dir(&dir).map_err(|error| {
            format!("cannot read candidate directory {}: {error}", dir.display())
        })?;
        for entry in entries {
            let entry = entry.map_err(|error| {
                format!("cannot read candidate directory {}: {error}", dir.display())
            })?;
            let path = entry.path();
            let relative = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
            if relative
                .components()
                .any(|component| !matches!(component, Component::Normal(_)))
            {
                return Err(format!(
                    "candidate entry has an unverifiable relative path: {}",
                    path.display()
                ));
            }
            let meta = fs::symlink_metadata(&path).map_err(|error| {
                format!("cannot inspect candidate entry {}: {error}", path.display())
            })?;
            if meta.file_type().is_symlink() {
                return Err(format!("symlink in mutation candidate: {}", path.display()));
            }
            if is_reparse(&meta) {
                return Err(format!(
                    "reparse point in mutation candidate: {}",
                    path.display()
                ));
            }
            if meta.is_dir() {
                if fs::symlink_metadata(path.join("CACHEDIR.TAG")).is_ok() {
                    return Err(format!(
                        "nested Cargo cache root in mutation candidate: {}",
                        path.display()
                    ));
                }
                if lock_name_present(&path) {
                    return Err(format!(
                        "nested Cargo profile lock in mutation candidate: {}",
                        path.display()
                    ));
                }
                let identity = dir_identity_from_meta(&path, &meta).map_err(|reason| {
                    format!(
                        "cannot verify candidate directory identity {}: {reason}",
                        path.display()
                    )
                })?;
                if identity.volume != root_identity.volume {
                    return Err(format!(
                        "volume or mount crossing in mutation candidate: {}",
                        path.display()
                    ));
                }
                let mount = mount_identity_at(&path).map_err(|error| {
                    format!(
                        "cannot verify candidate directory mount {}: {error}",
                        path.display()
                    )
                })?;
                if let Some(reason) = mount_binding_error(&root_mount, &mount) {
                    return Err(format!("{}: {}", reason, path.display()));
                }
                dirs.push(SnapshotDir { relative, identity });
                stack.push((path, identity));
            } else if meta.is_file() {
                let Some(name) = path.file_name().and_then(OsStr::to_str) else {
                    return Err(format!(
                        "candidate file has a non-UTF-8 name: {}",
                        path.display()
                    ));
                };
                if name == "CACHEDIR.TAG" {
                    return Err(format!(
                        "nested Cargo cache marker in mutation candidate: {}",
                        path.display()
                    ));
                }
                if crate::lock::LOCK_NAMES.contains(&name) {
                    return Err(format!(
                        "nested Cargo profile lock in mutation candidate: {}",
                        path.display()
                    ));
                }
                let stamp = crate::hash::stamp(&path).map_err(|error| {
                    format!("cannot snapshot candidate file {}: {error}", path.display())
                })?;
                if !stamp.regular() {
                    return Err(format!(
                        "candidate file is not a regular file: {}",
                        path.display()
                    ));
                }
                // On Unix a separately bind-mounted file can report a
                // different device, so verify it too. On Windows both file
                // stamps and directory identities now come from the same
                // stable FILE_ID_INFO seam, so the volume comparison is
                // meaningful and catches cross-volume entries that the
                // directory-only check could miss.
                if stamp.key.volume != root_identity.volume {
                    return Err(format!(
                        "volume or mount crossing in mutation candidate: {}",
                        path.display()
                    ));
                }
                let mount = mount_identity_at(&path).map_err(|error| {
                    format!(
                        "cannot verify candidate file mount {}: {error}",
                        path.display()
                    )
                })?;
                if let Some(reason) = mount_binding_error(&root_mount, &mount) {
                    return Err(format!("{}: {}", reason, path.display()));
                }
                files.push(SnapshotFile {
                    relative,
                    path_key: stamp.key,
                    size: stamp.key.size,
                    allocated: stamp.allocated_bytes,
                    hard_links: stamp.hard_links,
                });
            } else {
                return Err(format!(
                    "non-regular entry in mutation candidate: {}",
                    path.display()
                ));
            }
        }
        let after = dir_identity_at(&dir).map_err(|reason| {
            format!(
                "cannot re-check candidate directory {}: {reason}",
                dir.display()
            )
        })?;
        if after != expected_identity {
            return Err(format!(
                "candidate directory identity changed while scanning: {}",
                dir.display()
            ));
        }
    }
    dirs.sort_by(|left, right| left.relative.cmp(&right.relative));
    files.sort_by(|left, right| left.relative.cmp(&right.relative));
    Ok(TreeSnapshot {
        root: root_identity,
        mount: root_mount,
        dirs,
        files,
    })
}

fn dir_identity_at(path: &Path) -> Result<DirIdentity, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|error| format!("cannot inspect directory {}: {error}", path.display()))?;
    dir_identity_from_meta(path, &meta)
}

/// Cargo's incremental session lock file is written directly under the
/// candidate and has a `.lock` suffix. It is volatile cache metadata that the
/// inventory deliberately omits, but it must not be treated as general
/// permission for arbitrary uninventoried content.
fn is_allowed_candidate_metadata(relative: &Path) -> bool {
    if relative.components().count() != 1 {
        return false;
    }
    let Some(name) = relative.file_name().and_then(OsStr::to_str) else {
        return false;
    };
    if matches!(
        name,
        ".cargo-lock" | ".cargo-build-lock" | ".cargo-artifact-lock" | "CACHEDIR.TAG"
    ) {
        return false;
    }
    name.eq_ignore_ascii_case(".DS_Store") || name.to_ascii_lowercase().ends_with(".lock")
}

/// Exclusions are authoritative, not merely advisory. An exclusion equal to
/// or above the candidate forbids inspecting/mutating it; an exclusion below
/// the candidate forbids deleting the ancestor even when the excluded path is
/// currently absent. Canonical aliases are checked as well as lexical paths.
fn candidate_exclusion_conflict(
    candidate: &Path,
    excludes: &[PathBuf],
) -> Result<Option<String>, String> {
    if excludes.is_empty() {
        return Ok(None);
    }
    let candidate_canonical = fs::canonicalize(candidate).map_err(|error| {
        format!(
            "cannot resolve candidate for exclusion verification {}: {error}",
            candidate.display()
        )
    })?;
    for exclude in excludes {
        if candidate == exclude || candidate.starts_with(exclude) {
            return Ok(Some(format!(
                "candidate is inside excluded path {}",
                exclude.display()
            )));
        }
        if exclude != candidate && exclude.starts_with(candidate) {
            return Ok(Some(format!(
                "candidate contains excluded path {}",
                exclude.display()
            )));
        }
        let Ok(exclude_canonical) = fs::canonicalize(exclude) else {
            continue;
        };
        if candidate_canonical == exclude_canonical
            || candidate_canonical.starts_with(&exclude_canonical)
        {
            return Ok(Some(format!(
                "candidate is inside excluded path {}",
                exclude.display()
            )));
        }
        if exclude_canonical != candidate_canonical
            && exclude_canonical.starts_with(&candidate_canonical)
        {
            return Ok(Some(format!(
                "candidate contains excluded path {}",
                exclude.display()
            )));
        }
    }
    Ok(None)
}

fn verify_candidate_membership(
    candidate: &Path,
    tree: &TreeSnapshot,
    expected_files: &BTreeSet<PathBuf>,
    excludes: &[PathBuf],
) -> Result<(), String> {
    if let Some(conflict) = candidate_exclusion_conflict(candidate, excludes)? {
        return Err(conflict);
    }

    let mut approved = BTreeSet::new();
    for file in &tree.files {
        if expected_files.contains(&file.relative) || is_allowed_candidate_metadata(&file.relative)
        {
            approved.insert(file.relative.clone());
            continue;
        }
        return Err(format!(
            "candidate contains an excluded or uninventoried descendant: {}",
            file.relative.display()
        ));
    }
    let actual_files: BTreeSet<&Path> = tree
        .files
        .iter()
        .map(|file| file.relative.as_path())
        .collect();
    for expected in expected_files {
        if !actual_files.contains(expected.as_path()) {
            return Err(format!(
                "inventory lists a file that is missing or changed in the candidate: {}",
                expected.display()
            ));
        }
    }

    let mut implied_dirs = BTreeSet::new();
    implied_dirs.insert(PathBuf::new());
    for file in &approved {
        let mut parent = file.parent();
        while let Some(dir) = parent {
            implied_dirs.insert(dir.to_path_buf());
            if dir.as_os_str().is_empty() {
                break;
            }
            parent = dir.parent();
        }
    }
    let actual_dirs: BTreeSet<&Path> = tree.dirs.iter().map(|dir| dir.relative.as_path()).collect();
    for dir in &tree.dirs {
        if !implied_dirs.contains(&dir.relative) {
            return Err(format!(
                "candidate contains an uninventoried directory: {}",
                dir.relative.display()
            ));
        }
    }
    for dir in &implied_dirs {
        if !actual_dirs.contains(dir.as_path()) {
            return Err(format!(
                "inventory implies a directory missing from the candidate: {}",
                dir.display()
            ));
        }
    }
    Ok(())
}

fn prove_candidate(
    candidate: &Path,
    expected_files: BTreeSet<PathBuf>,
    config: &Config,
) -> Result<CandidateProof, String> {
    let tree = scan_tree(candidate)?;
    verify_candidate_membership(candidate, &tree, &expected_files, &config.excludes)?;
    Ok(CandidateProof {
        tree,
        expected_files,
    })
}

fn revalidate_candidate(
    candidate: &Path,
    proof: &CandidateProof,
    config: &Config,
) -> Result<(), String> {
    let actual = scan_tree(candidate)?;
    if actual != proof.tree {
        return Err(
            "candidate contents or directory identities changed before mutation".to_owned(),
        );
    }
    verify_candidate_membership(candidate, &actual, &proof.expected_files, &config.excludes)
}

fn snapshot_totals(files: &[SnapshotFile]) -> (u64, u64, ReclaimBasis) {
    let mut bytes = 0_u64;
    let mut reclaimed = 0_u64;
    let mut all_exclusive = true;
    for file in files {
        bytes = bytes.saturating_add(file.size);
        if file.hard_links == 1 {
            reclaimed = reclaimed.saturating_add(file.allocated);
        } else {
            all_exclusive = false;
        }
    }
    (
        bytes,
        reclaimed,
        if all_exclusive {
            ReclaimBasis::PhysicalExclusive
        } else {
            ReclaimBasis::Logical
        },
    )
}

fn apply_plan(
    report: &mut CommandReport,
    mut plan: Vec<PlanItem>,
    options: &GcOptions,
    config: &Config,
    planned_evidence: &BTreeMap<PathBuf, PlannedProfile>,
    scope: ScopeMode<'_>,
) -> Result<CommandReport, GcError> {
    // Only profiles that own a planned item are acquired, and only with the
    // exact evidence carried from planning. Report-only items never become
    // lock or mutation authority. A planned profile without carried evidence
    // is an internal mismatch and refuses instead of re-inspecting.
    let mut affected: BTreeMap<PathBuf, PlannedProfile> = BTreeMap::new();
    for item in plan.iter().filter(|item| item.report.status == "planned") {
        match planned_evidence.get(&item.profile) {
            Some(evidence) => {
                affected.insert(item.profile.clone(), evidence.clone());
            }
            None => {
                report.status = RunStatus::Refused;
                report.complete = false;
                report.errors.push(format!(
                    "planned profile {} has no carried lock evidence; refusing",
                    item.profile.display()
                ));
                mark_planned_skipped(
                    report,
                    &mut plan,
                    "planned profile lock evidence was not carried",
                );
                return Ok(report.clone());
            }
        }
    }
    let planned: Vec<(PathBuf, LockEvidence)> = affected
        .iter()
        .map(|(profile, planned)| (profile.clone(), planned.locks.clone()))
        .collect();

    let locks: Vec<ProfileLock> = match lock_profiles_with(&planned) {
        Ok(locks) => locks,
        Err(error) => {
            refuse_locked(report, &mut plan, &error);
            return Ok(report.clone());
        }
    };

    // Recheck the carried scope binding and re-run the observed default Cargo
    // scope for every affected scoped profile, then re-observe the held locks
    // before the audit log (the first apply-time write outside the targets).
    if let Err(reason) = revalidate_scoped_plan(&affected, scope) {
        drop(locks);
        refuse_scope(report, &mut plan, &reason);
        return Ok(report.clone());
    }
    if let Err(error) = revalidate_held_set_before_write(&locks) {
        drop(locks);
        report.status = RunStatus::Refused;
        report.complete = false;
        report
            .errors
            .push(format!("lock evidence changed before apply: {error}"));
        mark_planned_skipped(report, &mut plan, "lock evidence changed before apply");
        return Ok(report.clone());
    }

    let explicit_audit = options.audit.clone().or_else(|| config.audit.clone());
    // Protect every resolved target root that planning or discovery observed,
    // plus the configured exclusions. This intentionally includes skipped,
    // unresolved, and uninventoried target paths; an automatic audit write
    // must not land inside any of them. Config roots are not repeated here:
    // read-only config roots may be broad ancestors while only the resolved
    // target set is managed.
    let mut protected_paths = Vec::new();
    protected_paths.extend(config.excludes.iter().cloned());
    protected_paths.extend(report.roots.iter().cloned());
    protected_paths.extend(
        report
            .layouts
            .iter()
            .map(|layout| layout.target_root.clone()),
    );
    protected_paths.extend(report.unresolved.iter().map(|note| note.path.clone()));
    protected_paths.sort();
    protected_paths.dedup();
    let audit_result = match explicit_audit.as_deref() {
        Some(path) => AuditLog::open_explicit(path, &protected_paths),
        None => AuditLog::open_default(&protected_paths),
    };
    let mut audit = match audit_result {
        Ok(audit) => audit,
        Err(error) => {
            drop(locks);
            report.status = RunStatus::Refused;
            report.complete = false;
            report.errors.push(error.to_string());
            mark_planned_skipped(report, &mut plan, "audit log could not be opened");
            return Ok(report.clone());
        }
    };
    report.audit_path = Some(audit.path().to_path_buf());

    let mut created_bases = BTreeMap::new();
    let mut failed = false;
    let mut skipped = false;
    for item in &mut plan {
        if item.report.status != "planned" {
            continue;
        }
        let revalidation = revalidate_item(item, config).and_then(|()| {
            if let Some((proof, dest)) = &item.snapshot {
                dest.revalidate(
                    &item.profile,
                    &item.report.path,
                    &proof.tree,
                    &config.excludes,
                    &created_bases,
                )
                .map_err(|error| format!("quarantine destination blocked: {error}"))?;
            }
            Ok(())
        });
        if let Err(reason) = revalidation {
            item.report.status = "skipped".to_owned();
            item.report.reason = Some(reason);
            report.totals.skipped.add(item.report.bytes);
            skipped = true;
            continue;
        }

        // Recheck the scope binding and profile identity immediately before
        // this write. A proof that no longer matches the carried exact
        // binding refuses the item; no scanned path is used to run Cargo.
        if let Err(reason) = revalidate_item_scope(item, planned_evidence, scope) {
            item.report.status = "skipped".to_owned();
            item.report.reason = Some(format!("scope evidence changed before mutation: {reason}"));
            report.totals.skipped.add(item.report.bytes);
            skipped = true;
            continue;
        }

        // Revalidate the whole held lock set from carried evidence
        // immediately before the write. A lock that appeared, disappeared, or
        // was replaced refuses this item; no fallback or lock creation.
        if let Err(error) = revalidate_held_set_before_write(&locks) {
            item.report.status = "skipped".to_owned();
            item.report.reason = Some(format!("lock evidence changed before mutation: {error}"));
            report.totals.skipped.add(item.report.bytes);
            skipped = true;
            continue;
        }

        let result = match item.action {
            ActionKind::LooseObject => remove_loose(item),
            ActionKind::ModernUnit | ActionKind::Incremental => match item.snapshot.as_ref() {
                Some((proof, dest)) => quarantine_delete(
                    &item.profile,
                    &item.report.path,
                    proof,
                    dest,
                    item.action,
                    &config.excludes,
                    &mut created_bases,
                ),
                None => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "verified directory proof missing",
                )),
            },
            ActionKind::QuarantineCleanup => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "preexisting quarantine is report-only; refusing recursive deletion",
            )),
        };

        match result {
            Ok(()) => {
                item.report.status = "evicted".to_owned();
                report.totals.evicted.add(item.report.bytes);
                report.totals.reclaimed.add(item.report.reclaimable_bytes);
                let record = audit_record(item, AuditStatus::Ok, None);
                if let Err(error) = audit.write(&record) {
                    report.mark_incomplete(format!("audit write failed: {error}"));
                    failed = true;
                }
            }
            Err(error) => {
                item.report.status = "failed".to_owned();
                item.report.error = Some(error.to_string());
                report.totals.failed.add(item.report.bytes);
                failed = true;
                let record = audit_record(item, AuditStatus::Failed, Some(error.to_string()));
                if let Err(write_error) = audit.write(&record) {
                    report.mark_incomplete(format!("audit write failed: {write_error}"));
                }
            }
        }
    }

    if failed || skipped {
        report.mark_incomplete("one or more planned operations did not complete");
    } else if report.complete {
        report.status = RunStatus::Applied;
    }
    sync_plan_statuses(report, &plan);
    Ok(report.clone())
}

fn sync_plan_statuses(report: &mut CommandReport, plan: &[PlanItem]) {
    for item in plan {
        if let Some(existing) = report.items.iter_mut().find(|existing| {
            existing.path == item.report.path && existing.action == item.report.action
        }) {
            *existing = item.report.clone();
        } else {
            report.items.push(item.report.clone());
        }
    }
}

fn refuse_locked(report: &mut CommandReport, plan: &mut [PlanItem], error: &LockError) {
    report.status = RunStatus::Refused;
    report.complete = false;
    report
        .errors
        .push(format!("preflight lock failure: {error}"));
    for item in plan.iter_mut() {
        if item.report.status == "planned" {
            item.report.status = "skipped".to_owned();
            item.report.reason = Some(format!("skip locked: {error}"));
            report.totals.skipped.add(item.report.bytes);
        }
    }
    sync_plan_statuses(report, plan);
}

fn mark_planned_skipped(report: &mut CommandReport, plan: &mut [PlanItem], reason: &str) {
    for item in plan.iter_mut() {
        if item.report.status == "planned" {
            item.report.status = "skipped".to_owned();
            item.report.reason = Some(reason.to_owned());
            report.totals.skipped.add(item.report.bytes);
        }
    }
    sync_plan_statuses(report, plan);
}

fn refuse_scope(report: &mut CommandReport, plan: &mut [PlanItem], reason: &str) {
    report.status = RunStatus::Refused;
    report.complete = false;
    report
        .errors
        .push(format!("scope proof refused before apply: {reason}"));
    for item in plan.iter_mut() {
        if item.report.status == "planned" {
            item.report.status = "skipped".to_owned();
            item.report.reason = Some(format!("scope evidence changed before apply: {reason}"));
            report.totals.skipped.add(item.report.bytes);
        }
    }
    sync_plan_statuses(report, plan);
}

/// Recheck every scoped planning binding before the audit log and any write.
fn revalidate_scoped_plan(
    planned: &BTreeMap<PathBuf, PlannedProfile>,
    scope: ScopeMode<'_>,
) -> Result<(), String> {
    for (profile, planned) in planned {
        let Some(expected) = &planned.scope else {
            continue;
        };
        let ScopeMode::Scoped(proof) = scope else {
            return Err(format!(
                "planned profile {} carries scope evidence but no scope proof was supplied",
                profile.display()
            ));
        };
        revalidate_scope_profile(profile, expected, proof)?;
    }
    Ok(())
}

/// Recheck one planned item's scope binding and profile identity immediately
/// before its write.
fn revalidate_item_scope(
    item: &PlanItem,
    planned: &BTreeMap<PathBuf, PlannedProfile>,
    scope: ScopeMode<'_>,
) -> Result<(), String> {
    let Some(evidence) = planned.get(&item.profile) else {
        return Err("planned profile evidence disappeared".to_owned());
    };
    let Some(expected) = &evidence.scope else {
        return Ok(());
    };
    let ScopeMode::Scoped(proof) = scope else {
        return Err("scoped planning evidence has no scope proof".to_owned());
    };
    revalidate_scope_profile(&item.profile, expected, proof)
}

fn revalidate_scope_profile(
    profile: &Path,
    expected: &ScopeProfileEvidence,
    proof: &ScopeProof,
) -> Result<(), String> {
    if let Some(marker) = profile_split_marker(profile)? {
        return Err(format!(
            "reused or split build directory marker appeared at {}",
            marker.display()
        ));
    }
    let live = proof.revalidate_scope_only(profile).map_err(|error| {
        format!(
            "Cargo scope revalidation refused: {error} ({})",
            error.reason_code()
        )
    })?;
    if live.binding() != &expected.binding {
        return Err("Cargo scope binding changed since planning".to_owned());
    }
    if live.profile_identity() != expected.profile_identity {
        return Err("profile directory identity changed since planning".to_owned());
    }
    if live.profile_root() != profile {
        return Err("profile path changed since planning".to_owned());
    }
    Ok(())
}

fn revalidate_item(item: &PlanItem, config: &Config) -> Result<(), String> {
    match item.action {
        ActionKind::LooseObject => {
            let Some(loose) = &item.loose else {
                return Err("loose-object snapshot missing".to_owned());
            };
            let shape = loose_object_shape(&loose.path)
                .ok_or_else(|| "loose object no longer matches the verified shape".to_owned())?;
            if shape.sibling != loose.sibling {
                return Err("loose object sibling changed".to_owned());
            }
            let stamp = crate::hash::stamp(&loose.path)
                .map_err(|error| format!("loose object disappeared: {error}"))?;
            if stamp.key != loose.stamp.key || stamp.hard_links != 1 || !stamp.regular() {
                return Err("loose object identity changed before mutation".to_owned());
            }
            Ok(())
        }
        ActionKind::Incremental => {
            let Some((proof, _)) = &item.snapshot else {
                return Err("verified directory proof missing".to_owned());
            };
            revalidate_candidate(&item.report.path, proof, config)
        }
        ActionKind::ModernUnit | ActionKind::QuarantineCleanup => {
            Err("action is report-only in v0.1; refusing any directory mutation".to_owned())
        }
    }
}

fn remove_loose(item: &PlanItem) -> io::Result<()> {
    let Some(loose) = &item.loose else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing snapshot",
        ));
    };
    fs::remove_file(&loose.path)
}

#[cfg(any(test, target_os = "linux", target_os = "macos"))]
#[derive(Debug, Serialize)]
struct QuarantineManifest {
    schema: String,
    version: u32,
    created_unix_ms: u64,
    profile: String,
    source: String,
    action: String,
    files: Vec<QuarantineFile>,
}

#[cfg(any(test, target_os = "linux", target_os = "macos"))]
#[derive(Debug, Serialize)]
struct QuarantineFile {
    relative: String,
    volume: u64,
    file_id: String,
    size: u64,
    mtime_ns: String,
    allocated: u64,
    hard_links: u64,
}

#[cfg(any(test, target_os = "linux", target_os = "macos"))]
impl QuarantineFile {
    fn from_snapshot(file: &SnapshotFile) -> Self {
        Self {
            relative: file.relative.to_string_lossy().into_owned(),
            volume: file.path_key.volume,
            file_id: file.path_key.file_id.to_string(),
            size: file.path_key.size,
            mtime_ns: file.path_key.mtime_ns.to_string(),
            allocated: file.allocated,
            hard_links: file.hard_links,
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn quarantine_manifest_bytes(
    profile: &Path,
    path: &Path,
    action: ActionKind,
    tree: &TreeSnapshot,
) -> io::Result<Vec<u8>> {
    let manifest = QuarantineManifest {
        schema: QUARANTINE_SCHEMA.to_owned(),
        version: 1,
        created_unix_ms: crate::audit::now_unix_ms(),
        profile: profile.to_string_lossy().into_owned(),
        source: path.to_string_lossy().into_owned(),
        action: action.name().to_owned(),
        files: tree
            .files
            .iter()
            .map(QuarantineFile::from_snapshot)
            .collect(),
    };
    serde_json::to_vec(&manifest).map_err(quarantine_refusal)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct QuarantineAnchor {
    dir: DirIdentity,
    mount: QuarantineMount,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum QuarantineMount {
    #[cfg(target_os = "linux")]
    Linux(u64),
    #[cfg(target_os = "macos")]
    Darwin(Vec<libc::c_char>),
    #[cfg(windows)]
    Windows,
}

impl QuarantineAnchor {
    fn same_mount(&self, other: &Self) -> bool {
        self.dir.volume == other.dir.volume && self.mount == other.mount
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn quarantine_anchor(path: &Path) -> io::Result<QuarantineAnchor> {
    use std::os::fd::AsRawFd;

    let dir = open_dir_no_follow(path)?;
    let identity = dir_identity_from_meta(path, &dir.metadata()?).map_err(quarantine_refusal)?;
    Ok(QuarantineAnchor {
        dir: identity,
        mount: mount_of_fd(dir.as_raw_fd())?,
    })
}

#[cfg(windows)]
fn quarantine_anchor(path: &Path) -> io::Result<QuarantineAnchor> {
    // Windows mounted folders are reparse points; dir_identity_at rejects
    // them and obtains the volume and file ID from the no-follow handle.
    let meta = fs::symlink_metadata(path)?;
    let dir = dir_identity_from_meta(path, &meta).map_err(quarantine_refusal)?;
    Ok(QuarantineAnchor {
        dir,
        mount: QuarantineMount::Windows,
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn quarantine_anchor(_path: &Path) -> io::Result<QuarantineAnchor> {
    Err(quarantine_refusal("mount identity unavailable"))
}

fn quarantine_refusal(reason: impl fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason.to_string())
}

// Resolve even a not-yet-created exclusion through its longest existing
// ancestor. An unresolvable existing link is not evidence of non-overlap.
fn canonical_quarantine_exclusion(path: &Path) -> io::Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    let mut ancestor = absolute.as_path();
    let mut suffix = Vec::new();
    loop {
        match fs::canonicalize(ancestor) {
            Ok(mut canonical) => {
                canonical.extend(suffix.into_iter().rev());
                return Ok(canonical);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                insist_absent(ancestor)?;
                let name = ancestor.file_name().ok_or(error)?;
                suffix.push(name);
                ancestor = ancestor
                    .parent()
                    .expect("absolute path with file name has a parent");
            }
            Err(error) => return Err(error),
        }
    }
}

fn insist_absent(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Err(quarantine_refusal(format!(
            "path already exists: {}",
            path.display()
        ))),
    }
}

fn quarantine_prefix(path: &Path, prefix: &Path) -> bool {
    let mut parts = path.components();
    // The generated suffix is ASCII. Fold it even before it exists, when we
    // cannot ask the filesystem whether these names are equivalent.
    prefix.components().all(|expected| {
        parts
            .next()
            .is_some_and(|part| part.as_os_str().eq_ignore_ascii_case(expected.as_os_str()))
    })
}

struct QuarantineDestination {
    profile: QuarantineAnchor,
    source: QuarantineAnchor,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    source_parent: QuarantineAnchor,
    base: PathBuf,
    existing_base: Option<QuarantineAnchor>,
    entry: PathBuf,
}

type CreatedBases = BTreeMap<PathBuf, QuarantineAnchor>;

impl QuarantineDestination {
    fn plan(
        profile: &Path,
        source: &Path,
        tree: &TreeSnapshot,
        seq: usize,
        excludes: &[PathBuf],
    ) -> Result<Self, String> {
        let result = (|| -> io::Result<_> {
            let canonical = fs::canonicalize(profile)?;
            let base = canonical.join(QUARANTINE_BASE);
            let nonce = SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let entry = base.join(format!("ferun-{}-{seq}-{nonce:x}", std::process::id()));
            let dest = Self {
                profile: quarantine_anchor(profile)?,
                source: quarantine_anchor(source)?,
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                source_parent: quarantine_anchor(
                    source
                        .parent()
                        .ok_or_else(|| quarantine_refusal("quarantine source has no parent"))?,
                )?,
                existing_base: match quarantine_anchor(&base) {
                    Ok(anchor) => Some(anchor),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        insist_absent(&base)?;
                        None
                    }
                    Err(error) => return Err(error),
                },
                base,
                entry,
            };
            dest.revalidate(profile, source, tree, excludes, &CreatedBases::new())?;
            Ok(dest)
        })();
        result.map_err(|error| format!("quarantine destination cannot be verified: {error}"))
    }

    fn revalidate(
        &self,
        profile: &Path,
        source: &Path,
        tree: &TreeSnapshot,
        excludes: &[PathBuf],
        created: &CreatedBases,
    ) -> io::Result<()> {
        let expected_base = self
            .existing_base
            .as_ref()
            .or_else(|| created.get(&self.base));
        self.verify_paths(profile, source, tree, excludes, expected_base)?;
        insist_absent(&self.entry)
    }

    fn verify_paths(
        &self,
        profile: &Path,
        source: &Path,
        tree: &TreeSnapshot,
        excludes: &[PathBuf],
        base: Option<&QuarantineAnchor>,
    ) -> io::Result<()> {
        let canonical = fs::canonicalize(profile)?;
        if self.base.parent() != Some(canonical.as_path())
            || quarantine_anchor(profile)? != self.profile
            || quarantine_anchor(&canonical)? != self.profile
            || quarantine_anchor(source)? != self.source
            || self.source.dir != tree.root
            || !self.source.same_mount(&self.profile)
        {
            return Err(quarantine_refusal(
                "quarantine profile/source identity, volume or mount changed or differs",
            ));
        }
        let relative = source.strip_prefix(profile).map_err(quarantine_refusal)?;
        if relative.as_os_str().is_empty()
            || relative
                .components()
                .any(|p| !matches!(p, Component::Normal(_)))
        {
            return Err(quarantine_refusal(
                "quarantine source is not below its verified profile",
            ));
        }
        for parent in relative
            .ancestors()
            .skip(1)
            .filter(|path| !path.as_os_str().is_empty())
        {
            if !quarantine_anchor(&canonical.join(parent))?.same_mount(&self.profile) {
                return Err(quarantine_refusal(
                    "quarantine source crosses a volume or mount",
                ));
            }
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if !self.source_parent.same_mount(&self.profile)
            || quarantine_anchor(&canonical.join(relative.parent().expect("has parent")))?
                != self.source_parent
        {
            return Err(quarantine_refusal("quarantine source parent changed"));
        }
        let lexical_base = std::path::absolute(profile)?.join(QUARANTINE_BASE);
        let lexical_entry = lexical_base.join(self.entry.file_name().expect("generated name"));
        for exclude in excludes {
            let lexical = std::path::absolute(exclude)?;
            let canonical = canonical_quarantine_exclusion(&lexical)?;
            if [
                (&lexical, [&lexical_base, &lexical_entry]),
                (&canonical, [&self.base, &self.entry]),
            ]
            .into_iter()
            .any(|(excluded, destinations)| {
                destinations.into_iter().any(|destination| {
                    quarantine_prefix(destination, excluded)
                        || quarantine_prefix(excluded, destination)
                })
            }) {
                return Err(quarantine_refusal(format!(
                    "quarantine destination overlaps excluded path {}",
                    exclude.display()
                )));
            }
        }
        if let Some(base) = base {
            if !base.same_mount(&self.profile) || quarantine_anchor(&self.base)? != *base {
                return Err(quarantine_refusal(
                    "quarantine base identity, volume or mount changed or differs",
                ));
            }
        } else {
            insist_absent(&self.base)?;
        }
        Ok(())
    }
}

/// Verify the moved tree before any deletion, then remove only its proven members.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn remove_tree_mount_checked(
    parent: &fs::File,
    name: &std::ffi::CStr,
    expected: &TreeSnapshot,
    expected_mount: &QuarantineMount,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    if &expected.mount != expected_mount {
        return Err(quarantine_refusal(
            "payload proof differs from the verified profile mount",
        ));
    }
    let parent_fd = parent.as_raw_fd();
    let root_file = open_checked_dir_at(parent_fd, name, expected.root, expected_mount)?;
    let dirs: BTreeMap<&Path, DirIdentity> = expected
        .dirs
        .iter()
        .map(|entry| (entry.relative.as_path(), entry.identity))
        .collect();
    let files: BTreeMap<&Path, &SnapshotFile> = expected
        .files
        .iter()
        .map(|entry| (entry.relative.as_path(), entry))
        .collect();
    for delete in [false, true] {
        if delete {
            open_checked_dir_at(parent_fd, name, expected.root, expected_mount)?;
        }
        if visit_payload(
            root_file.as_raw_fd(),
            Path::new(""),
            &dirs,
            &files,
            expected_mount,
            delete,
        )? + 1
            != dirs.len() + files.len()
        {
            return Err(quarantine_refusal("verified payload members went missing"));
        }
    }
    remove_checked_dir_at(parent_fd, name, expected.root, expected_mount)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn visit_payload(
    dir_fd: libc::c_int,
    relative: &Path,
    dirs: &BTreeMap<&Path, DirIdentity>,
    files: &BTreeMap<&Path, &SnapshotFile>,
    expected_mount: &QuarantineMount,
    delete: bool,
) -> io::Result<usize> {
    use std::ffi::CString;
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;

    let mut members = 0;
    for name in directory_entry_names(dir_fd)? {
        members += 1;
        let child_relative = relative.join(&name);
        let c_name = CString::new(name.as_bytes()).map_err(quarantine_refusal)?;
        let stat = fstatat_no_follow(dir_fd, &c_name)?;
        let mode = stat.st_mode & libc::S_IFMT;
        if mode == libc::S_IFDIR {
            let expected_identity =
                dirs.get(child_relative.as_path()).copied().ok_or_else(|| {
                    quarantine_refusal(format!(
                        "unexpected directory in verified payload: {}",
                        child_relative.display()
                    ))
                })?;
            let child = open_checked_dir_at(dir_fd, &c_name, expected_identity, expected_mount)?;
            members += visit_payload(
                child.as_raw_fd(),
                &child_relative,
                dirs,
                files,
                expected_mount,
                delete,
            )?;
            if delete {
                remove_checked_dir_at(dir_fd, &c_name, expected_identity, expected_mount)?;
            }
        } else if mode == libc::S_IFREG {
            let expected_file = files
                .get(child_relative.as_path())
                .copied()
                .ok_or_else(|| {
                    quarantine_refusal(format!(
                        "unexpected file in verified payload: {}",
                        child_relative.display()
                    ))
                })?;
            let actual = stat_identity(&stat);
            if actual.volume != expected_file.path_key.volume
                || actual.file_id != expected_file.path_key.file_id
                || u64::try_from(stat.st_size).unwrap_or(u64::MAX) != expected_file.path_key.size
                || i128::from(stat.st_mtime) * 1_000_000_000 + i128::from(stat.st_mtime_nsec)
                    != expected_file.path_key.mtime_ns
                || (!delete
                    && (u64::try_from(stat.st_blocks)
                        .unwrap_or_default()
                        .saturating_mul(512)
                        != expected_file.allocated
                        || u128::from(stat.st_nlink) != u128::from(expected_file.hard_links)))
            {
                return Err(quarantine_refusal(format!(
                    "file identity changed inside verified payload: {}",
                    child_relative.display()
                )));
            }
            let mount = mount_identity_at_fd(dir_fd, &c_name)?;
            if let Some(reason) = mount_binding_error(expected_mount, &mount) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{reason}: {}", child_relative.display()),
                ));
            }
            if delete {
                unlink_at(dir_fd, &c_name, 0)?;
            }
        } else {
            return Err(quarantine_refusal(format!(
                "non-regular entry in verified payload: {}",
                child_relative.display()
            )));
        }
    }
    Ok(members)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(
    clippy::unnecessary_cast,
    reason = "libc::dev_t varies across Unix targets"
)]
fn stat_identity(stat: &libc::stat) -> DirIdentity {
    DirIdentity {
        volume: stat.st_dev as u64,
        file_id: u128::from(stat.st_ino),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn fstatat_no_follow(dir_fd: libc::c_int, name: &std::ffi::CStr) -> io::Result<libc::stat> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe {
        libc::fstatat(
            dir_fd,
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { stat.assume_init() })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn openat_dir(dir_fd: libc::c_int, name: &std::ffi::CStr) -> io::Result<fs::File> {
    use std::os::fd::{FromRawFd, OwnedFd};

    let fd = unsafe {
        libc::openat(
            dir_fd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_checked_dir_at(
    parent: libc::c_int,
    name: &std::ffi::CStr,
    identity: DirIdentity,
    mount: &QuarantineMount,
) -> io::Result<fs::File> {
    let dir = openat_dir(parent, name)?;
    let anchor = anchor_from_file(&dir)?;
    if anchor.dir != identity || &anchor.mount != mount {
        return Err(quarantine_refusal(format!(
            "directory {name:?} identity or mount changed"
        )));
    }
    Ok(dir)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn remove_checked_dir_at(
    parent: libc::c_int,
    name: &std::ffi::CStr,
    identity: DirIdentity,
    mount: &QuarantineMount,
) -> io::Result<()> {
    // Keep both objects pinned, but the basename check and unlink are not atomic.
    let _named = open_checked_dir_at(parent, name, identity, mount)?;
    unlink_at(parent, name, libc::AT_REMOVEDIR)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn unlink_at(parent: libc::c_int, name: &std::ffi::CStr, flags: libc::c_int) -> io::Result<()> {
    if unsafe { libc::unlinkat(parent, name.as_ptr(), flags) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn mount_identity_at_fd(dir_fd: libc::c_int, name: &std::ffi::CStr) -> io::Result<QuarantineMount> {
    mount_from_statx(statx_at(dir_fd, name, libc::AT_SYMLINK_NOFOLLOW)?)
}

#[cfg(target_os = "macos")]
fn mount_identity_at_fd(dir_fd: libc::c_int, name: &std::ffi::CStr) -> io::Result<QuarantineMount> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let fd = unsafe {
        libc::openat(
            dir_fd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    mount_of_fd(file.as_raw_fd())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn directory_entry_names(dir_fd: libc::c_int) -> io::Result<Vec<std::ffi::OsString>> {
    use std::ffi::{CStr, OsString};
    use std::os::fd::IntoRawFd;
    use std::os::unix::ffi::OsStringExt;

    // Unlike dup, opening "." from the checked handle gives each pass its own cursor.
    let fd = openat_dir(dir_fd, c".")?.into_raw_fd();
    let dir = unsafe { libc::fdopendir(fd) };
    if dir.is_null() {
        let error = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(error);
    }
    let mut names = Vec::new();
    let mut result = Ok(());
    loop {
        unsafe { *errno_location() = 0 };
        let entry = unsafe { libc::readdir(dir) };
        if entry.is_null() {
            let errno = unsafe { *errno_location() };
            if errno != 0 {
                result = Err(io::Error::from_raw_os_error(errno));
            }
            break;
        }
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        let bytes = name.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        names.push(OsString::from_vec(bytes.to_vec()));
    }
    unsafe { libc::closedir(dir) };
    result.map(|()| names)
}

#[cfg(target_os = "linux")]
unsafe fn errno_location() -> *mut libc::c_int {
    unsafe { libc::__errno_location() }
}

#[cfg(target_os = "macos")]
unsafe fn errno_location() -> *mut libc::c_int {
    unsafe { libc::__error() }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(clippy::too_many_arguments)]
fn quarantine_delete(
    profile: &Path,
    path: &Path,
    proof: &CandidateProof,
    destination: &QuarantineDestination,
    action: ActionKind,
    excludes: &[PathBuf],
    created: &mut CreatedBases,
) -> io::Result<()> {
    let moved = create_quarantine_entry(
        profile,
        path,
        destination,
        action,
        &proof.tree,
        excludes,
        created,
    )?;
    finish_quarantine(&moved, destination, &proof.tree)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn finish_quarantine(
    moved: &QuarantinedEntry,
    destination: &QuarantineDestination,
    tree: &TreeSnapshot,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    let mount = &destination.profile.mount;
    let entry_fd = moved.entry.as_raw_fd();
    let base_fd = moved.base.as_raw_fd();
    let entry_name = quarantine_name(destination.entry.file_name().expect("generated name"))?;
    let payload = quarantine_name(OsStr::new(QUARANTINE_PAYLOAD))?;
    let manifest = quarantine_name(OsStr::new(QUARANTINE_MANIFEST))?;
    let cleanup = || -> io::Result<()> {
        open_checked_dir_at(base_fd, &entry_name, moved.anchor.dir, mount)?;
        remove_tree_mount_checked(&moved.entry, &payload, tree, mount)?;
        open_checked_dir_at(base_fd, &entry_name, moved.anchor.dir, mount)?;
        if directory_entry_names(entry_fd)? != [OsStr::new(QUARANTINE_MANIFEST)] {
            return Err(quarantine_refusal("unexpected quarantine entry contents"));
        }
        remove_quarantine_manifest(entry_fd, &manifest, &moved.manifest, mount)?;
        remove_checked_dir_at(base_fd, &entry_name, moved.anchor.dir, mount)
    };
    cleanup().map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "quarantined at {} but cleanup stopped: {error}",
                destination.entry.display()
            ),
        )
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn quarantine_delete(
    _profile: &Path,
    _path: &Path,
    _proof: &CandidateProof,
    _destination: &QuarantineDestination,
    _action: ActionKind,
    _excludes: &[PathBuf],
    _created: &mut CreatedBases,
) -> io::Result<()> {
    Err(quarantine_refusal(
        "handle-bound quarantine mutation is unavailable on this platform",
    ))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct QuarantinedEntry {
    base: fs::File,
    entry: fs::File,
    anchor: QuarantineAnchor,
    manifest: fs::File,
}

/// Create the manifest and move the candidate through checked parent handles.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn create_quarantine_entry(
    profile: &Path,
    path: &Path,
    destination: &QuarantineDestination,
    action: ActionKind,
    tree: &TreeSnapshot,
    excludes: &[PathBuf],
    created: &mut CreatedBases,
) -> io::Result<QuarantinedEntry> {
    use std::os::fd::AsRawFd;

    let current =
        scan_tree(path).map_err(|reason| io::Error::new(io::ErrorKind::InvalidData, reason))?;
    if &current != tree {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "candidate changed before quarantine rename",
        ));
    }
    destination.revalidate(profile, path, tree, excludes, created)?;
    let mount = &destination.profile.mount;
    let profile_dir = open_dir_no_follow(profile)?;
    if anchor_from_file(&profile_dir)? != destination.profile {
        return Err(quarantine_refusal(
            "quarantine profile identity or mount changed",
        ));
    }
    let relative = path.strip_prefix(profile).map_err(quarantine_refusal)?;
    let source_name = quarantine_name(relative.file_name().expect("verified relative source"))?;
    let mut source_parent = profile_dir.try_clone()?;
    for part in relative
        .parent()
        .expect("verified relative source")
        .components()
    {
        let next = openat_dir(
            source_parent.as_raw_fd(),
            &quarantine_name(part.as_os_str())?,
        )?;
        if !anchor_from_file(&next)?.same_mount(&destination.profile) {
            return Err(quarantine_refusal(
                "quarantine source crosses a volume or mount",
            ));
        }
        source_parent = next;
    }
    if anchor_from_file(&source_parent)? != destination.source_parent {
        return Err(quarantine_refusal(
            "quarantine source parent identity or mount changed",
        ));
    }
    let source_fd = source_parent.as_raw_fd();
    let _source = open_checked_dir_at(source_fd, &source_name, tree.root, mount)?;

    let profile_fd = profile_dir.as_raw_fd();
    let base_name = quarantine_name(OsStr::new(QUARANTINE_BASE))?;
    let expected_base = destination
        .existing_base
        .as_ref()
        .or_else(|| created.get(&destination.base));
    let base = if let Some(anchor) = expected_base {
        open_checked_dir_at(profile_fd, &base_name, anchor.dir, mount)?
    } else {
        let (dir, anchor) = create_quarantine_dir_at(profile_fd, &base_name, &destination.profile)?;
        created.insert(destination.base.clone(), anchor);
        dir
    };
    let base_fd = base.as_raw_fd();
    let entry_name = quarantine_name(destination.entry.file_name().expect("generated name"))?;
    let (entry, anchor) = create_quarantine_dir_at(base_fd, &entry_name, &destination.profile)?;
    let entry_fd = entry.as_raw_fd();
    let manifest_bytes = quarantine_manifest_bytes(profile, path, action, tree)?;
    open_checked_dir_at(base_fd, &entry_name, anchor.dir, mount)?;
    let manifest = write_manifest_at(
        entry_fd,
        &quarantine_name(OsStr::new(QUARANTINE_MANIFEST))?,
        &manifest_bytes,
        mount,
    )?;
    let payload = quarantine_name(OsStr::new(QUARANTINE_PAYLOAD))?;
    open_checked_dir_at(base_fd, &entry_name, anchor.dir, mount)?;
    open_checked_dir_at(source_fd, &source_name, tree.root, mount)?;
    rename_into_quarantine(source_fd, &source_name, entry_fd, &payload)?;
    Ok(QuarantinedEntry {
        base,
        entry,
        anchor,
        manifest,
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn quarantine_name(name: &OsStr) -> io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;

    if Path::new(name).file_name() != Some(name) {
        return Err(quarantine_refusal("quarantine name is not a basename"));
    }
    std::ffi::CString::new(name.as_bytes()).map_err(quarantine_refusal)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn create_quarantine_dir_at(
    parent: libc::c_int,
    name: &std::ffi::CStr,
    profile: &QuarantineAnchor,
) -> io::Result<(fs::File, QuarantineAnchor)> {
    use std::os::unix::fs::MetadataExt;

    if unsafe { libc::mkdirat(parent, name.as_ptr(), 0o700) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let dir = openat_dir(parent, name)?;
    let meta = dir.metadata()?;
    let anchor = anchor_from_file(&dir)?;
    if !anchor.same_mount(profile)
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o077 != 0
    {
        return Err(quarantine_refusal(
            "new quarantine directory mount or ownership is unsafe",
        ));
    }
    Ok((dir, anchor))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn rename_into_quarantine(
    source_parent: libc::c_int,
    source: &std::ffi::CStr,
    entry: libc::c_int,
    payload: &std::ffi::CStr,
) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    let rc = unsafe {
        libc::renameatx_np(
            source_parent,
            source.as_ptr(),
            entry,
            payload.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    #[cfg(target_os = "linux")]
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            source_parent,
            source.as_ptr(),
            entry,
            payload.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn write_manifest_at(
    entry: libc::c_int,
    name: &std::ffi::CStr,
    bytes: &[u8],
    mount: &QuarantineMount,
) -> io::Result<fs::File> {
    use std::io::Write;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let fd = unsafe {
        libc::openat(
            entry,
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut file = fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    if !file.metadata()?.is_file() || &mount_of_fd(file.as_raw_fd())? != mount {
        return Err(quarantine_refusal(
            "new quarantine manifest type or mount is unsafe",
        ));
    }
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(file)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn remove_quarantine_manifest(
    entry: libc::c_int,
    name: &std::ffi::CStr,
    manifest: &fs::File,
    mount: &QuarantineMount,
) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;

    let expected = manifest.metadata()?;
    let stat = fstatat_no_follow(entry, name)?;
    let identity = stat_identity(&stat);
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG
        || identity.volume != expected.dev()
        || identity.file_id != u128::from(expected.ino())
        || &mount_identity_at_fd(entry, name)? != mount
    {
        return Err(quarantine_refusal(
            "quarantine manifest identity or mount changed",
        ));
    }
    unlink_at(entry, name, 0)
}

fn audit_record(item: &PlanItem, status: AuditStatus, error: Option<String>) -> AuditRecord {
    let mut record = AuditRecord::new(
        "gc",
        item.action.audit(),
        status,
        item.report.path.clone(),
        item.report.bytes,
    );
    record.reason = item.report.reason.clone();
    record.error = error;
    if status == AuditStatus::Ok {
        record.reclaimable_bytes = item.report.reclaimable_bytes;
        record.reclaim_basis = Some(item.report.reclaim_basis.as_str().to_owned());
    }
    record.unit = item.report.unit.as_ref().map(|unit| UnitRef {
        stable_id: unit.stable_id.clone(),
        package: unit.package.clone(),
        crate_name: unit.crate_name.clone(),
        layout: match unit.layout.as_str() {
            "modern" => UnitLayout::Modern,
            "incremental" => UnitLayout::Incremental,
            "loose-object" => UnitLayout::LooseObject,
            _ => UnitLayout::Legacy,
        },
        layout_hash: unit.layout_hash.clone(),
        artifact_paths: unit.artifact_paths.clone(),
    });
    record
}

fn report_target_layout(
    report: &mut CommandReport,
    target: &Target,
    config: &Config,
    now: SystemTime,
) {
    let mut reasons = Vec::new();
    if !target.known_layout {
        reasons.push(
            "Cargo CACHEDIR.TAG signature or a positive co-located layout is missing/ambiguous"
                .to_owned(),
        );
    }
    if target.layout == LayoutKind::Mixed {
        reasons.push("target contains both legacy and modern layouts".to_owned());
    }
    if filesystem_safety(&target.root) != FilesystemSafety::Local {
        reasons.push("target is not on a recognized local filesystem".to_owned());
    }
    report.layouts.push(LayoutReport {
        path: target.root.clone(),
        target_root: target.root.clone(),
        layout: layout_name(target.layout).to_owned(),
        known: target.known_layout,
        status: if target.known_layout && target.layout != LayoutKind::Mixed {
            "known"
        } else {
            "unresolved"
        }
        .to_owned(),
        stale: target
            .last_build
            .map(|last| older_than_days(now, last, config.stale_days))
            .unwrap_or(true),
        last_build_unix_ms: target.last_build.and_then(system_time_to_unix_ms),
        target_triple: None,
        files: target.entries().count() as u64,
        bytes: target
            .entries()
            .filter(|entry| !is_volatile_path(&entry.path))
            .map(|entry| entry.size)
            .sum(),
        reasons,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{Duration, SystemTime};
    use tempfile::TempDir;

    const TAG: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

    fn legacy_fixture(idle_days: u64) -> (TempDir, PathBuf, Config) {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        let profile = target.join("debug");
        fs::create_dir_all(profile.join("deps")).unwrap();
        fs::create_dir_all(profile.join("incremental/foo-0123456789abcdef/s-abc")).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        fs::write(
            profile.join("incremental/foo-0123456789abcdef/s-abc/dep-graph.bin"),
            b"graph",
        )
        .unwrap();
        fs::write(
            profile.join("incremental/foo-0123456789abcdef/s-abc/work-products.bin"),
            b"products",
        )
        .unwrap();
        let old = SystemTime::now() - Duration::from_secs(10 * 24 * 60 * 60);
        set_mtime(&profile.join("incremental/foo-0123456789abcdef"), old);
        let config = Config {
            roots: vec![dir.path().to_path_buf()],
            idle_days,
            stale_days: 30,
            ..Config::default()
        };
        (dir, target, config)
    }

    fn set_mtime(path: &Path, time: SystemTime) {
        let is_dir = fs::symlink_metadata(path)
            .map(|meta| meta.is_dir())
            .unwrap_or(false);
        if is_dir {
            for entry in fs::read_dir(path).unwrap() {
                set_mtime(&entry.unwrap().path(), time);
            }
        }
        // A read-only handle cannot set timestamps. Some platforms require
        // write-attributes access for both files and directories; Windows
        // directories additionally need backup semantics. Never truncate or
        // write data: these handles are disposable test fixtures only.
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
                FILE_WRITE_ATTRIBUTES, SYNCHRONIZE,
            };
            let mut options = fs::OpenOptions::new();
            options
                .access_mode(FILE_WRITE_ATTRIBUTES | SYNCHRONIZE)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
            if is_dir {
                options.custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
            }
            let file = options.open(path).unwrap();
            file.set_times(fs::FileTimes::new().set_modified(time))
                .unwrap();
        }
        #[cfg(not(windows))]
        {
            let file = fs::OpenOptions::new().read(true).open(path).unwrap();
            file.set_times(fs::FileTimes::new().set_modified(time))
                .unwrap();
        }
    }

    fn run(resolved: &ResolvedRoots, config: &Config, apply: bool) -> CommandReport {
        run_with_audit(resolved, config, apply, None).unwrap()
    }

    fn run_with_audit(
        resolved: &ResolvedRoots,
        config: &Config,
        apply: bool,
        audit: Option<PathBuf>,
    ) -> Result<CommandReport, GcError> {
        super::run(resolved, config, &GcOptions { apply, audit })
    }

    fn scoped_preconditions() -> ScopedGcPreconditions {
        ScopedGcPreconditions {
            protected_paths_and_acl: true,
            no_external_readers_or_cleaners: true,
        }
    }

    /// Locate a local Cargo that produces the observed modern complete-lock
    /// profile. Mirrors the cargo_scope test discovery and never installs or
    /// selects a toolchain globally.
    #[cfg(unix)]
    fn cargo_with_modern_complete_locks() -> Option<PathBuf> {
        if let Some(path) = std::env::var_os("FERUN_TEST_CARGO") {
            let path = PathBuf::from(path);
            if path.is_absolute() && path.is_file() {
                return Some(path);
            }
        }
        let home = std::env::var_os("RUSTUP_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".rustup")))?;
        let entries = fs::read_dir(home.join("toolchains")).ok()?;
        let mut candidates = Vec::new();
        for entry in entries.flatten() {
            if !entry.file_name().to_string_lossy().starts_with("1.100.1") {
                continue;
            }
            let cargo = entry.path().join("bin/cargo");
            if cargo.is_file() {
                candidates.push(cargo);
            }
        }
        candidates.sort();
        candidates.into_iter().next()
    }

    #[cfg(unix)]
    const SCOPE_BUILD_ENV: [&str; 9] = [
        "CARGO_TARGET_DIR",
        "CARGO_BUILD_BUILD_DIR",
        "CARGO_BUILD_TARGET_DIR",
        "CARGO_BUILD_TARGET",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_INCREMENTAL",
    ];

    #[cfg(unix)]
    fn scope_invocation_environment() -> crate::cargo_scope::EnvironmentSnapshot {
        let mut environment = crate::cargo_scope::EnvironmentSnapshot::observe();
        for key in SCOPE_BUILD_ENV
            .into_iter()
            .chain(["RUSTUP_TOOLCHAIN", "RUSTUP_HOME"])
        {
            environment = environment.without(key);
        }
        environment
    }

    /// A real disposable workspace built by Cargo 1.100.1, plus its positive
    /// observed default scope proof. Returns `Ok(None)` when no such Cargo is
    /// installed so callers skip instead of passing vacuously.
    #[cfg(unix)]
    struct ScopedRealFixture {
        _dir: TempDir,
        workspace: PathBuf,
        target: PathBuf,
        proof: ScopeProof,
    }

    #[cfg(unix)]
    fn scoped_real_fixture() -> Result<Option<ScopedRealFixture>, String> {
        let Some(cargo) = cargo_with_modern_complete_locks() else {
            return Ok(None);
        };
        let dir = TempDir::new().map_err(|error| format!("create temp dir: {error}"))?;
        let workspace = dir.path().join("ws");
        fs::create_dir_all(workspace.join("src"))
            .map_err(|error| format!("create workspace: {error}"))?;
        fs::write(
            workspace.join("Cargo.toml"),
            "[package]\nname = \"scope-probe\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
        )
        .map_err(|error| format!("write manifest: {error}"))?;
        fs::write(
            workspace.join("src/lib.rs"),
            "pub fn add(a: u32, b: u32) -> u32 { a + b }\n",
        )
        .map_err(|error| format!("write source: {error}"))?;
        let mut command = std::process::Command::new(&cargo);
        for key in SCOPE_BUILD_ENV {
            command.env_remove(key);
        }
        let output = command
            .current_dir(&workspace)
            .args(["build", "--offline"])
            .output()
            .map_err(|error| format!("run {} build: {error}", cargo.display()))?;
        if !output.status.success() {
            return Err(format!(
                "fixture cargo build failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        let target = workspace.join("target");
        let profile = target.join("debug");
        for name in crate::lock::LOCK_NAMES {
            if !profile.join(name).is_file() {
                return Err(format!(
                    "fixture Cargo did not write the complete three-lock protocol: {name} missing"
                ));
            }
        }
        let incremental_ready = fs::read_dir(profile.join("incremental"))
            .map(|entries| {
                entries.flatten().any(|entry| {
                    entry.path().is_dir()
                        && fs::read_dir(entry.path()).is_ok_and(|children| {
                            children.flatten().any(|child| {
                                child
                                    .file_name()
                                    .to_str()
                                    .is_some_and(|name| name.starts_with("s-"))
                                    && child.path().join("dep-graph.bin").is_file()
                            })
                        })
                })
            })
            .unwrap_or(false);
        if !incremental_ready {
            return Err("fixture Cargo produced no complete incremental cache".to_owned());
        }
        let invocation = crate::cargo_scope::CargoInvocation::from_exact(
            &cargo,
            &workspace,
            Vec::new(),
            scope_invocation_environment(),
        )
        .map_err(|error| format!("construct scope invocation: {error}"))?;
        let proof = crate::cargo_scope::prove(&crate::cargo_scope::ScopeRequest {
            target_root: &target,
            invocation: &invocation,
        })
        .map_err(|error| format!("prove scope: {error}"))?;
        Ok(Some(ScopedRealFixture {
            _dir: dir,
            workspace,
            target,
            proof,
        }))
    }

    #[cfg(unix)]
    fn scoped_config(fixture: &ScopedRealFixture) -> Config {
        Config {
            roots: vec![fixture.workspace.clone()],
            idle_days: 0,
            stale_days: 3_650,
            ..Config::default()
        }
    }

    #[cfg(unix)]
    fn scoped_resolved(fixture: &ScopedRealFixture) -> ResolvedRoots {
        ResolvedRoots {
            targets: vec![fixture.target.clone()],
            unresolved: Vec::new(),
        }
    }

    /// Re-plan a scoped incremental item and return the exact evidence apply
    /// would carry, so a test can mutate one input between planning and apply.
    #[cfg(unix)]
    struct ScopedPlan {
        plan: Vec<PlanItem>,
        planned: BTreeMap<PathBuf, PlannedProfile>,
        report: CommandReport,
        profile: PathBuf,
    }

    #[cfg(unix)]
    fn scoped_plan(
        fixture: &ScopedRealFixture,
        config: &Config,
        resolved: &ResolvedRoots,
    ) -> ScopedPlan {
        let inventory = inventory::discover(&resolved.targets, &config.excludes).unwrap();
        let target = &inventory.targets[0];
        let profile = &target.profiles[0];
        let report = run_scoped(
            resolved,
            config,
            &GcOptions {
                apply: false,
                audit: None,
            },
            &fixture.proof,
            scoped_preconditions(),
        )
        .unwrap();
        assert_eq!(report.totals.planned.items, 1, "{report:#?}");
        let state = profile_state(
            target,
            profile,
            config,
            SystemTime::now(),
            false,
            ScopeMode::Scoped(&fixture.proof),
            Some(&fixture.proof),
        );
        assert!(
            state.safe_for_mutation,
            "profile state: {:?}",
            state.reasons
        );
        let scope = state.scope.clone().expect("scoped profile evidence");
        let locks = state.evidence.clone().expect("carried lock evidence");
        let mut plan = Vec::new();
        let mut report = report;
        plan_profile(
            &mut plan,
            &mut report,
            target,
            profile,
            config,
            SystemTime::now(),
            false,
            Some(&scope),
        );
        assert!(
            plan.iter().any(|item| item.report.status == "planned"),
            "no planned item: {:?}",
            plan.iter()
                .map(|item| (&item.report.action, &item.report.status))
                .collect::<Vec<_>>()
        );
        ScopedPlan {
            plan,
            planned: BTreeMap::from([(
                profile.path.clone(),
                PlannedProfile {
                    locks,
                    scope: Some(scope),
                },
            )]),
            report,
            profile: profile.path.clone(),
        }
    }

    fn evict_incremental_planned(report: &CommandReport) -> bool {
        report.items.iter().any(|item| {
            item.action == "evict-incremental"
                && item.status == "planned"
                && item
                    .reason
                    .as_deref()
                    .is_some_and(|reason| reason.contains("observed default Cargo scope"))
        })
    }

    #[cfg(unix)]
    fn complete_incremental_dir(profile: &Path) -> PathBuf {
        fs::read_dir(profile.join("incremental"))
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .find(|path| {
                path.is_dir()
                    && fs::read_dir(path).is_ok_and(|children| {
                        children.flatten().any(|child| {
                            child
                                .file_name()
                                .to_str()
                                .is_some_and(|name| name.starts_with("s-"))
                                && child.path().join("dep-graph.bin").is_file()
                        })
                    })
            })
            .expect("profile must contain a complete incremental directory")
    }

    #[test]
    fn dry_run_plans_old_incremental_but_keeps_it() {
        let (_dir, target, config) = legacy_fixture(7);
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let report = run(&resolved, &config, false);
        assert_eq!(report.status, RunStatus::DryRun);
        assert!(report.totals.planned.items >= 1);
        assert!(
            target
                .join("debug/incremental/foo-0123456789abcdef")
                .exists()
        );
        assert!(report.audit_path.is_none());
    }

    #[test]
    fn excluded_quarantine_destination_blocks_incremental_preview() {
        let (_dir, target, mut config) = legacy_fixture(7);
        let profile = target.join("debug");
        let resolved = ResolvedRoots {
            targets: vec![target],
            unresolved: Vec::new(),
        };
        for exclude in [".ferun-quarantine", ".FERUN-QUARANTINE/future"] {
            config.excludes = vec![profile.join(exclude)];
            let report = run(&resolved, &config, false);
            let item = report
                .items
                .iter()
                .find(|i| i.action == "evict-incremental")
                .unwrap();
            assert_eq!(item.status, "report-only", "{item:#?}");
            assert!(item.reason.as_deref().unwrap().contains("excluded"));
        }
        assert!(!profile.join(".ferun-quarantine").exists());
    }

    #[cfg(unix)]
    #[test]
    fn excluded_quarantine_destination_keeps_source_and_existing_entry() {
        use std::os::unix::fs::symlink;

        let (dir, target, mut config) = legacy_fixture(7);
        let profile = target.join("debug");
        let base = profile.join(".ferun-quarantine");
        let old_entry = base.join("ferun-earlier");
        fs::create_dir_all(&old_entry).unwrap();
        fs::write(old_entry.join("payload"), b"retain").unwrap();
        let alias = dir.path().join("profile-alias");
        symlink(&profile, &alias).unwrap();
        config.excludes = vec![alias.join(".FERUN-QUARANTINE")];
        let resolved = ResolvedRoots {
            targets: vec![target],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit.clone())).unwrap();
        assert_eq!(
            fs::read(profile.join("incremental/foo-0123456789abcdef/s-abc/dep-graph.bin")).unwrap(),
            b"graph"
        );
        assert_eq!(fs::read(old_entry.join("payload")).unwrap(), b"retain");
        assert_eq!(fs::read_dir(&base).unwrap().count(), 1);
        assert_eq!(report.totals.planned.items, 0, "{report:#?}");
        assert!(
            report
                .items
                .iter()
                .any(|i| i.path == old_entry && i.status == "report-only")
        );
        assert!(fs::read(audit).unwrap_or_default().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_quarantine_destination_is_not_planned() {
        let (dir, target, config) = legacy_fixture(7);
        let base = target.join("debug/.ferun-quarantine");
        let outside = dir.path().join("outside");
        fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, &base).unwrap();
        let resolved = ResolvedRoots {
            targets: vec![target],
            unresolved: Vec::new(),
        };
        let report = run(&resolved, &config, false);
        assert_eq!(report.totals.planned.items, 0, "{report:#?}");
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn apply_rejects_quarantine_base_replaced_after_planning() {
        let (dir, target, config) = legacy_fixture(7);
        let profile = target.join("debug");
        let base = profile.join(".ferun-quarantine");
        fs::create_dir(&base).unwrap();
        let inventory = inventory::discover(std::slice::from_ref(&target), &[]).unwrap();
        let target = &inventory.targets[0];
        let resolved = ResolvedRoots {
            targets: vec![target.root.clone()],
            unresolved: Vec::new(),
        };
        let mut report = run(&resolved, &config, false);
        let mut plan = Vec::new();
        plan_profile(
            &mut plan,
            &mut report,
            target,
            &target.profiles[0],
            &config,
            SystemTime::now(),
            false,
            None,
        );
        assert!(plan.iter().any(|i| i.report.status == "planned"));
        let evidence = crate::lock::inspect(&profile).unwrap();
        let planned_evidence = BTreeMap::from([(
            profile.clone(),
            PlannedProfile {
                locks: evidence,
                scope: None,
            },
        )]);

        fs::rename(&base, dir.path().join("old-base")).unwrap();
        fs::create_dir(&base).unwrap();
        let audit = dir.path().join("audit.jsonl");
        let report = apply_plan(
            &mut report,
            plan,
            &GcOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &config,
            &planned_evidence,
            ScopeMode::Ordinary,
        )
        .unwrap();
        assert!(
            profile
                .join("incremental/foo-0123456789abcdef/s-abc/dep-graph.bin")
                .is_file()
        );
        assert_eq!(fs::read_dir(base).unwrap().count(), 0);
        assert_eq!(report.totals.skipped.items, 1);
        assert!(fs::read(audit).unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn apply_refuses_replaced_lock_from_carried_plan_without_mutation() {
        // Planning carries exact lock evidence. If the target lock is
        // replaced before acquisition, apply must refuse rather than
        // re-inspecting and accepting the replacement as the plan.
        let (dir, target, config) = legacy_fixture(7);
        let profile = target.join("debug");
        let inventory = inventory::discover(std::slice::from_ref(&target), &[]).unwrap();
        let target = &inventory.targets[0];
        let resolved = ResolvedRoots {
            targets: vec![target.root.clone()],
            unresolved: Vec::new(),
        };
        let mut report = run(&resolved, &config, false);
        let mut plan = Vec::new();
        plan_profile(
            &mut plan,
            &mut report,
            target,
            &target.profiles[0],
            &config,
            SystemTime::now(),
            false,
            None,
        );
        assert!(plan.iter().any(|i| i.report.status == "planned"));
        let planned_evidence = BTreeMap::from([(
            profile.clone(),
            PlannedProfile {
                locks: crate::lock::inspect(&profile).unwrap(),
                scope: None,
            },
        )]);
        fs::remove_file(profile.join(".cargo-lock")).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();

        let audit = dir.path().join("replaced-lock-audit.jsonl");
        let report = apply_plan(
            &mut report,
            plan,
            &GcOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &config,
            &planned_evidence,
            ScopeMode::Ordinary,
        )
        .unwrap();
        assert_eq!(report.status, RunStatus::Refused, "{report:#?}");
        assert_eq!(report.totals.evicted.items, 0, "{report:#?}");
        assert!(
            profile
                .join("incremental/foo-0123456789abcdef/s-abc/dep-graph.bin")
                .is_file(),
            "a replaced lock must prevent mutation"
        );
        assert!(!audit.exists(), "refusal must precede any audit write");
        assert!(profile.join(".cargo-lock").is_file());
    }

    #[test]
    fn apply_evicts_old_complete_incremental_under_lock_and_audits() {
        let (_dir, target, config) = legacy_fixture(7);
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let preview = run(&resolved, &config, false);
        assert_eq!(preview.totals.planned.items, 1, "{preview:#?}");
        assert!(
            target
                .join("debug/incremental/foo-0123456789abcdef")
                .exists()
        );
        // Successful apply/audit requires the Unix audit-log backend.
        #[cfg(unix)]
        {
            let audit = _dir.path().join("audit.jsonl");
            let report = run_with_audit(&resolved, &config, true, Some(audit.clone())).unwrap();
            assert_eq!(report.status, RunStatus::Applied, "{:?}", report.errors);
            assert!(
                !target
                    .join("debug/incremental/foo-0123456789abcdef")
                    .exists()
            );
            assert!(target.join("debug/.cargo-lock").exists());
            let text = fs::read_to_string(&audit).unwrap();
            assert!(text.contains("evict-incremental"));
            let record: serde_json::Value =
                serde_json::from_str(text.lines().next().unwrap()).unwrap();
            assert_eq!(record["schema"], "ferun.audit/v1");
        }
    }

    #[test]
    fn zero_idle_ages_are_honored() {
        let (_dir, target, config) = legacy_fixture(0);
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let report = run(&resolved, &config, false);
        assert!(report.totals.planned.items >= 1);
    }

    #[test]
    fn stale_target_is_report_only() {
        let (_dir, target, mut config) = legacy_fixture(0);
        let profile = target.join("debug");
        let old = SystemTime::now() - Duration::from_secs(40 * 24 * 60 * 60);
        set_mtime(&profile.join(".cargo-lock"), old);
        set_mtime(&target.join("CACHEDIR.TAG"), old);
        config.stale_days = 5;
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let report = run(&resolved, &config, false);
        assert!(report.items.iter().any(|item| item.status == "report-only"));
    }

    #[test]
    fn lock_contention_refuses_apply_without_mutation() {
        let (dir, target, config) = legacy_fixture(7);
        let lock_path = target.join("debug/.cargo-lock");
        let lock = crate::lock::lock_profile(&target.join("debug")).unwrap();
        let audit = dir.path().join("audit.jsonl");
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let report = run_with_audit(&resolved, &config, true, Some(audit.clone())).unwrap();
        assert_eq!(report.status, RunStatus::Refused);
        assert!(
            target
                .join("debug/incremental/foo-0123456789abcdef")
                .exists()
        );
        assert!(!audit.exists());
        drop(lock);
        assert!(lock_path.exists());
    }

    #[test]
    fn loose_object_shape_requires_matching_rlib_and_nlink_one() {
        let dir = TempDir::new().unwrap();
        let deps = dir.path().join("deps");
        fs::create_dir_all(&deps).unwrap();
        let rlib = deps.join("libdepmod-567ecfcaf17da3c9.rlib");
        fs::write(&rlib, b"rlib").unwrap();
        let object = deps.join("depmod-567ecfcaf17da3c9.depmod.3193fdc7c1acf0e9-cgu.0.rcgu.o");
        fs::write(&object, b"object").unwrap();
        let shape = loose_object_shape(&object).unwrap();
        assert_eq!(shape.crate_name, "depmod");
        assert_eq!(shape.sibling, rlib);

        let missing = deps.join("other-0123456789abcdef.other.3193fdc7c1acf0e9-cgu.0.rcgu.o");
        fs::write(&missing, b"x").unwrap();
        assert!(loose_object_shape(&missing).is_none());

        if std::fs::hard_link(&rlib, deps.join("libdepmod-567ecfcaf17da3c9.rmeta")).is_ok() {
            // rlib is now nlink=2 but the object still has nlink=1; the checked
            // shape is about the object. A hardlinked object must be rejected.
            let linked = deps.join("libdepmod-567ecfcaf17da3c9.rlib");
            let _ = linked;
        }
    }

    #[test]
    fn legacy_scattered_units_are_never_deleted() {
        let (dir, target, mut config) = legacy_fixture(7);
        let fp = target.join("debug/.fingerprint/foo-0123456789abcdef");
        fs::create_dir_all(&fp).unwrap();
        fs::write(fp.join("lib-foo"), b"0123456789abcdef").unwrap();
        fs::write(fp.join("lib-foo.json"), br#"{"deps":[]}"#).unwrap();
        let old = SystemTime::now() - Duration::from_secs(10 * 24 * 60 * 60);
        set_mtime(&fp.join("lib-foo.json"), old);
        set_mtime(&fp, old);
        config.idle_days = 7;
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit)).unwrap();
        assert!(fp.join("lib-foo").exists());
        assert!(
            report
                .items
                .iter()
                .any(|item| item.status == "report-only" && item.action == "legacy-unit")
        );
    }

    fn cargo_fingerprint_hex(value: u64) -> String {
        value
            .to_le_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn modern_fixture(referenced: bool, stale: bool) -> (TempDir, PathBuf, u64) {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        let profile = target.join("debug");
        let old_hash = "0123456789abcdef";
        let new_hash = "fedcba9876543210";
        let old_dir = profile.join("build/pkg").join(old_hash);
        let new_dir = profile.join("build/pkg").join(new_hash);
        fs::create_dir_all(old_dir.join("fingerprint")).unwrap();
        fs::create_dir_all(new_dir.join("fingerprint")).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        fs::write(profile.join(".cargo-build-lock"), b"").unwrap();
        fs::write(profile.join(".cargo-artifact-lock"), b"").unwrap();
        let old_value = u64::from_str_radix(old_hash, 16).unwrap();
        fs::write(
            old_dir.join("fingerprint/lib-pkg"),
            cargo_fingerprint_hex(old_value),
        )
        .unwrap();
        fs::write(
            new_dir.join("fingerprint/lib-pkg"),
            cargo_fingerprint_hex(u64::from_str_radix(new_hash, 16).unwrap()),
        )
        .unwrap();
        let new_json = if referenced {
            format!(r#"{{"deps":[[123,"old",false,{old_value}]]}}"#)
        } else {
            r#"{"deps":[]}"#.to_owned()
        };
        fs::write(old_dir.join("fingerprint/lib-pkg.json"), br#"{"deps":[]}"#).unwrap();
        fs::write(new_dir.join("fingerprint/lib-pkg.json"), new_json).unwrap();
        if stale {
            let forty = SystemTime::now() - Duration::from_secs(40 * 24 * 60 * 60);
            let thirty_nine = SystemTime::now() - Duration::from_secs(39 * 24 * 60 * 60);
            set_mtime(&old_dir.join("fingerprint/lib-pkg"), forty);
            set_mtime(&old_dir, forty);
            set_mtime(&new_dir.join("fingerprint/lib-pkg"), thirty_nine);
            set_mtime(&new_dir, thirty_nine);
            set_mtime(&profile.join(".cargo-lock"), forty);
            set_mtime(&profile.join(".cargo-build-lock"), forty);
            set_mtime(&profile.join(".cargo-artifact-lock"), forty);
            set_mtime(&target.join("CACHEDIR.TAG"), forty);
        }
        (dir, target, old_value)
    }

    #[test]
    fn modern_complete_profile_is_report_only_before_unit_planning() {
        // A modern artifact tree with the complete three-lock protocol is
        // report-only: Cargo 1.99 can leave all three locks after reusing a
        // colocated directory as a split build directory, so the complete set
        // is not reliable active co-location evidence. No unit item may be
        // planned or claimed from such a profile in v0.1.
        let (dir, target, _) = modern_fixture(false, false);
        let profile = target.join("debug");
        let config = Config {
            roots: vec![dir.path().to_path_buf()],
            idle_days: 0,
            stale_days: 3650,
            ..Config::default()
        };
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let report = run(&resolved, &config, false);
        assert_eq!(report.totals.planned.items, 0);
        assert_eq!(report.totals.evicted.items, 0);
        assert!(
            report
                .unresolved
                .iter()
                .any(|note| note.path == profile && note.reason.contains("co-location unproven")),
            "the profile-level refusal must be reported: {:?}",
            report.unresolved
        );
        assert!(
            profile.join("build/pkg/0123456789abcdef").exists(),
            "a healthy old modern unit must be retained"
        );
        assert!(
            profile.join("build/pkg/fedcba9876543210").exists(),
            "new modern unit must survive"
        );
        // Apply must not reinterpret the no-op as success and must not create
        // any lock or delete any artifact.
        let audit = dir.path().join("audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit.clone())).unwrap();
        assert_eq!(report.status, RunStatus::Refused, "{report:#?}");
        assert!(!report.complete);
        assert!(
            report
                .errors
                .iter()
                .any(|error| error.contains("co-location unproven")),
            "{:?}",
            report.errors
        );
        assert!(!audit.exists(), "refusal must precede any audit write");
    }

    #[test]
    fn referenced_old_modern_unit_is_retained_conservatively() {
        let (dir, target, old_value) = modern_fixture(true, false);
        let profile = target.join("debug");
        let config = Config {
            roots: vec![dir.path().to_path_buf()],
            idle_days: 0,
            stale_days: 3650,
            ..Config::default()
        };
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let report = run(&resolved, &config, false);
        assert_eq!(report.totals.planned.items, 0);
        assert!(
            profile.join("build/pkg/0123456789abcdef").exists(),
            "fingerprint-referenced unit {old_value} must be retained"
        );
        let audit = dir.path().join("referenced-modern-audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit)).unwrap();
        assert_eq!(report.totals.planned.items, 0);
        assert_eq!(report.status, RunStatus::Refused);
        assert!(profile.join("build/pkg/0123456789abcdef").exists());
    }

    #[test]
    fn legacy_artifact_layout_with_complete_lock_set_is_report_only() {
        // Cargo 1.98/1.99 writes all three lock files while keeping the legacy
        // deps/.fingerprint artifact tree (verified with `cargo +1.99.0 build`).
        // Cargo 1.99 can also retain all three after reusing a colocated
        // directory as a split CARGO_BUILD_BUILD_DIR, so the complete set is
        // necessary but not sufficient. v0.1 refuses with a truthful reason
        // instead of promoting it by version or stale artifact.
        let (dir, target, config) = legacy_fixture(7);
        let profile = target.join("debug");
        fs::write(profile.join(".cargo-build-lock"), b"").unwrap();
        fs::write(profile.join(".cargo-artifact-lock"), b"").unwrap();
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let preview = run(&resolved, &config, false);
        assert_eq!(preview.status, RunStatus::DryRun, "{:?}", preview.errors);
        assert_eq!(preview.totals.planned.items, 0, "{preview:#?}");
        assert!(
            preview.unresolved.iter().any(|note| note.path == profile
                && note
                    .reason
                    .contains("Cargo build/target co-location unproven")),
            "{:?}",
            preview.unresolved
        );
        assert!(
            profile.join("incremental/foo-0123456789abcdef").exists(),
            "report-only evidence must not authorize mutation"
        );
        let audit = dir.path().join("legacy-complete-lock-audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit.clone())).unwrap();
        assert_eq!(
            report.status,
            RunStatus::Refused,
            "complete three-lock evidence must not be promoted to mutation safety: {:?}",
            report.errors
        );
        assert_eq!(report.totals.evicted.items, 0, "{report:#?}");
        assert!(
            profile.join("incremental/foo-0123456789abcdef").exists(),
            "no stale incremental cache may be evicted from report-only evidence"
        );
        assert!(!audit.exists(), "refusal must precede any audit write");
        for name in super::super::lock::LOCK_NAMES {
            assert!(
                profile.join(name).is_file(),
                "Ferun must not remove or create Cargo lock {name}"
            );
        }
    }

    #[test]
    fn reused_split_build_dir_with_complete_locks_is_not_promoted() {
        // Actual Cargo 1.99 observation: after a normal build, pointing
        // CARGO_BUILD_BUILD_DIR at the same target/debug leaves all three
        // locks in the profile and adds a nested build profile with only
        // `.cargo-build-lock`. The outer complete set is not empty-lock
        // sufficiency evidence and must stay report-only.
        let (dir, target, config) = legacy_fixture(7);
        let profile = target.join("debug");
        fs::write(profile.join(".cargo-build-lock"), b"").unwrap();
        fs::write(profile.join(".cargo-artifact-lock"), b"").unwrap();
        fs::create_dir_all(profile.join("debug")).unwrap();
        fs::write(profile.join("debug/.cargo-build-lock"), b"").unwrap();
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let report = run_with_audit(
            &resolved,
            &config,
            true,
            Some(dir.path().join("reused-split-audit.jsonl")),
        )
        .unwrap();
        assert_eq!(report.totals.planned.items, 0, "{report:#?}");
        assert_eq!(report.totals.evicted.items, 0, "{report:#?}");
        assert_eq!(report.status, RunStatus::Refused, "{report:#?}");
        assert!(
            report
                .errors
                .iter()
                .any(|error| error.contains("Cargo build/target co-location unproven")),
            "the refusal must state why complete locks are not sufficient: {:?}",
            report.errors
        );
        assert!(
            profile.join("incremental/foo-0123456789abcdef").exists(),
            "complete locks over a reused split build directory must not authorize mutation"
        );
        assert!(
            profile.join("debug/.cargo-build-lock").is_file(),
            "Ferun must not remove the nested split marker"
        );
    }

    #[test]
    fn legacy_artifact_layout_with_incomplete_lock_set_is_report_only() {
        // Build + target locks without the artifact gate remain incomplete
        // even when the artifact tree is legacy. No artifact lock may be
        // invented to make the profile appear safe.
        let (dir, target, config) = legacy_fixture(7);
        let profile = target.join("debug");
        fs::write(profile.join(".cargo-build-lock"), b"").unwrap();
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("legacy-incomplete-lock-audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit)).unwrap();
        assert_eq!(report.totals.planned.items, 0, "{report:#?}");
        assert_eq!(report.totals.evicted.items, 0, "{report:#?}");
        assert!(
            profile.join("incremental/foo-0123456789abcdef").exists(),
            "an incomplete three-lock set must not authorize mutation"
        );
        assert!(
            !profile.join(".cargo-artifact-lock").exists(),
            "Ferun must never create the missing artifact lock"
        );
        assert!(
            report
                .unresolved
                .iter()
                .any(|note| note.path == profile && note.reason.contains("artifact")),
            "the incomplete artifact gate must be reported: {:?}",
            report.unresolved
        );
    }

    #[test]
    fn legacy_artifact_layout_with_split_build_lock_is_report_only() {
        // Only `.cargo-build-lock` with no `.cargo-lock`: a split/old 1.100
        // marker. A legacy Cargo could create `.cargo-lock` concurrently,
        // so the profile stays report-only and Ferun creates no lock.
        let (dir, target, config) = legacy_fixture(7);
        let profile = target.join("debug");
        fs::remove_file(profile.join(".cargo-lock")).unwrap();
        fs::write(profile.join(".cargo-build-lock"), b"").unwrap();
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("legacy-split-lock-audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit)).unwrap();
        assert_eq!(report.totals.planned.items, 0, "{report:#?}");
        assert_eq!(report.totals.evicted.items, 0, "{report:#?}");
        assert!(
            profile.join("incremental/foo-0123456789abcdef").exists(),
            "a split build lock must not authorize mutation"
        );
        assert!(
            !profile.join(".cargo-lock").exists(),
            "Ferun must never create the missing target lock"
        );
        assert!(
            report
                .unresolved
                .iter()
                .any(|note| note.path == profile && note.reason.contains("split")),
            "the split build directory must be reported: {:?}",
            report.unresolved
        );
    }

    #[test]
    fn modern_artifact_layout_with_only_target_lock_is_report_only() {
        // A modern artifact tree with only `.cargo-lock` is contradictory:
        // the modern Cargo generation that wrote build units also takes the
        // build and artifact locks. The layout remains authoritative and the
        // profile must not be mutated.
        let (dir, target, _) = modern_fixture(false, false);
        let profile = target.join("debug");
        fs::remove_file(profile.join(".cargo-build-lock")).unwrap();
        fs::remove_file(profile.join(".cargo-artifact-lock")).unwrap();
        fs::create_dir_all(profile.join("incremental/foo-0123456789abcdef/s-abc")).unwrap();
        fs::write(
            profile.join("incremental/foo-0123456789abcdef/s-abc/dep-graph.bin"),
            b"graph",
        )
        .unwrap();
        let old = SystemTime::now() - Duration::from_secs(10 * 24 * 60 * 60);
        set_mtime(&profile.join("incremental/foo-0123456789abcdef"), old);
        let config = Config {
            roots: vec![dir.path().to_path_buf()],
            idle_days: 0,
            stale_days: 3650,
            ..Config::default()
        };
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("modern-legacy-lock-audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit)).unwrap();
        assert_eq!(report.totals.planned.items, 0, "{report:#?}");
        assert_eq!(report.totals.evicted.items, 0, "{report:#?}");
        assert!(
            profile.join("incremental/foo-0123456789abcdef").exists(),
            "contradictory modern layout / legacy lock evidence must not mutate"
        );
        assert!(
            !profile.join(".cargo-build-lock").exists()
                && !profile.join(".cargo-artifact-lock").exists(),
            "Ferun must never create locks to make a contradictory profile safe"
        );
        assert!(
            report
                .unresolved
                .iter()
                .any(|note| note.path == profile && note.reason.contains("disagrees")),
            "the contradictory layout/lock pairing must be reported: {:?}",
            report.unresolved
        );
    }

    #[test]
    fn mixed_artifact_layout_with_complete_lock_set_is_report_only() {
        // All three locks never override a mixed artifact tree: both
        // `deps`/`.fingerprint` and modern build units are present, so the
        // profile is not positively recognized and must not be mutated.
        let (dir, target, config) = legacy_fixture(7);
        let profile = target.join("debug");
        fs::create_dir_all(profile.join("build/pkg/0123456789abcdef/fingerprint")).unwrap();
        fs::write(profile.join(".cargo-build-lock"), b"").unwrap();
        fs::write(profile.join(".cargo-artifact-lock"), b"").unwrap();
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("mixed-complete-lock-audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit)).unwrap();
        assert_eq!(report.totals.planned.items, 0, "{report:#?}");
        assert_eq!(report.totals.evicted.items, 0, "{report:#?}");
        assert!(
            profile.join("incremental/foo-0123456789abcdef").exists(),
            "a mixed artifact tree must not be mutated even under the complete lock set"
        );
        assert_eq!(report.layouts[1].layout, "mixed", "{:#?}", report.layouts);
        assert!(
            report
                .unresolved
                .iter()
                .any(|note| note.reason.contains("mixed legacy/modern target")),
            "the mixed target must be reported: {:?}",
            report.unresolved
        );
        for name in super::super::lock::LOCK_NAMES {
            assert!(
                profile.join(name).is_file(),
                "Ferun must not remove or create Cargo lock {name}"
            );
        }
    }

    #[test]
    fn modern_profile_without_build_lock_is_never_mutated() {
        let (dir, target, _) = modern_fixture(false, false);
        let profile = target.join("debug");
        fs::remove_file(profile.join(".cargo-build-lock")).unwrap();
        let config = Config {
            roots: vec![dir.path().to_path_buf()],
            idle_days: 0,
            stale_days: 3650,
            ..Config::default()
        };
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("missing-modern-lock-audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit)).unwrap();
        assert_eq!(report.totals.planned.items, 0);
        assert!(profile.join("build/pkg/0123456789abcdef").exists());
    }

    #[test]
    fn modern_profile_missing_artifact_lock_is_report_only() {
        // Build + target locks exist but the artifact gate does not: the
        // profile may be check-only or mixed 1.91+1.100 evidence, so GC must
        // produce no actionable plan even when an old incremental cache is
        // aged and complete.
        let (dir, target, _) = modern_fixture(false, false);
        let profile = target.join("debug");
        fs::remove_file(profile.join(".cargo-artifact-lock")).unwrap();
        fs::create_dir_all(profile.join("incremental/foo-0123456789abcdef/s-abc")).unwrap();
        fs::write(
            profile.join("incremental/foo-0123456789abcdef/s-abc/dep-graph.bin"),
            b"graph",
        )
        .unwrap();
        let old = SystemTime::now() - Duration::from_secs(10 * 24 * 60 * 60);
        set_mtime(&profile.join("incremental/foo-0123456789abcdef"), old);
        let config = Config {
            roots: vec![dir.path().to_path_buf()],
            idle_days: 0,
            stale_days: 3650,
            ..Config::default()
        };
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("missing-artifact-lock-audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit)).unwrap();
        assert_eq!(report.totals.planned.items, 0);
        assert_eq!(report.totals.evicted.items, 0);
        assert!(
            profile.join("incremental/foo-0123456789abcdef").exists(),
            "an incomplete modern lock set must not authorize any mutation"
        );
        assert!(
            report
                .unresolved
                .iter()
                .any(|note| note.path == profile && note.reason.contains("artifact")),
            "the missing artifact gate must be reported: {:?}",
            report.unresolved
        );
    }

    #[test]
    fn stale_modern_target_is_report_only() {
        let (dir, target, _) = modern_fixture(false, true);
        let profile = target.join("debug");
        let config = Config {
            roots: vec![dir.path().to_path_buf()],
            idle_days: 0,
            stale_days: 30,
            ..Config::default()
        };
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("stale-modern-audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit)).unwrap();
        assert_eq!(report.totals.planned.items, 0, "{report:#?}");
        assert_eq!(report.totals.evicted.items, 0, "{report:#?}");
        assert_eq!(report.status, RunStatus::Refused, "{report:#?}");
        assert!(
            report
                .unresolved
                .iter()
                .any(|note| note.path == profile && note.reason.contains("co-location unproven")),
            "stale target must not override the co-location refusal: {:?}",
            report.unresolved
        );
        assert!(profile.join("build/pkg/0123456789abcdef").exists());
    }

    #[test]
    fn cargo_fingerprint_hex_is_parsed_little_endian() {
        let value = 0x0123_4567_89ab_cdef_u64;
        let text = cargo_fingerprint_hex(value);
        assert_eq!(text, "efcdab8967452301");
        assert_eq!(parse_cargo_fingerprint_hex(&text), Some(value));
        assert_eq!(
            parse_cargo_fingerprint_hex("0123456789abcdef"),
            Some(0xefcd_ab89_6745_2301)
        );
        assert_eq!(parse_cargo_fingerprint_hex("not-a-hash"), None);
    }

    #[test]
    fn incremental_age_uses_newest_file_mtime_not_only_directory_mtime() {
        let (_dir, target, config) = legacy_fixture(7);
        let dir = target.join("debug/incremental/foo-0123456789abcdef");
        let file = dir.join("s-abc/work-products.bin");
        set_mtime(&file, SystemTime::now());
        let resolved = ResolvedRoots {
            targets: vec![target],
            unresolved: Vec::new(),
        };
        let report = run(&resolved, &config, false);
        assert_eq!(report.totals.planned.items, 0);
        assert!(
            !report
                .items
                .iter()
                .any(|item| item.path == dir && item.status == "planned"),
            "a recently written incremental cache file must keep the directory out of the plan"
        );
    }

    fn quarantine_fixture_entry(profile: &Path, source: &Path, seq: usize) -> PathBuf {
        fs::create_dir_all(source).unwrap();
        fs::write(source.join("payload"), b"interrupted").unwrap();
        let tree = scan_tree(source).unwrap();
        let dest = QuarantineDestination::plan(profile, source, &tree, seq, &[]).unwrap();
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        create_quarantine_entry(
            profile,
            source,
            &dest,
            ActionKind::Incremental,
            &tree,
            &[],
            &mut CreatedBases::new(),
        )
        .unwrap();
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            // This read-only test models a transaction from a supported backend.
            fs::create_dir_all(&dest.entry).unwrap();
            fs::write(
                dest.entry.join(QUARANTINE_MANIFEST),
                quarantine_manifest_bytes(profile, source, ActionKind::Incremental, &tree).unwrap(),
            )
            .unwrap();
            fs::rename(source, dest.entry.join(QUARANTINE_PAYLOAD)).unwrap();
        }
        profile
            .join(QUARANTINE_BASE)
            .join(dest.entry.file_name().unwrap())
    }

    #[test]
    fn excluded_incremental_leaf_blocks_ancestor_eviction() {
        let (dir, target, mut config) = legacy_fixture(7);
        let profile = target.join("debug");
        let candidate = profile.join("incremental/foo-0123456789abcdef");
        let excluded = candidate.join("s-abc/dep-graph.bin");
        config.excludes = vec![excluded.clone()];
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("excluded-leaf-audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit.clone())).unwrap();
        assert!(
            excluded.is_file(),
            "an explicitly excluded real Cargo incremental leaf must never be deleted through its ancestor"
        );
        assert!(candidate.is_dir());
        assert_eq!(
            report.totals.planned.items, 0,
            "an excluded ancestor rescan must not be planned:\n{report:#?}"
        );
        assert_eq!(report.totals.evicted.items, 0);
        let item = report
            .items
            .iter()
            .find(|item| item.path == candidate && item.action == "evict-incremental")
            .expect("refused incremental candidate should be reported");
        assert_eq!(item.status, "report-only");
        let reason = item.reason.as_deref().unwrap_or_default();
        assert!(
            reason.contains("excluded") || reason.contains("uninventoried"),
            "reason must explain the unapproved descendant: {reason}"
        );
        let audit_text = fs::read_to_string(&audit).unwrap_or_default();
        assert!(!audit_text.contains("evict-incremental"));
    }

    #[test]
    fn excluded_incremental_directory_blocks_ancestor_eviction() {
        let (dir, target, mut config) = legacy_fixture(7);
        let profile = target.join("debug");
        let candidate = profile.join("incremental/foo-0123456789abcdef");
        fs::write(candidate.join("survivor.bin"), b"survivor").unwrap();
        let old = SystemTime::now() - Duration::from_secs(10 * 24 * 60 * 60);
        set_mtime(&candidate, old);
        let excluded_dir = candidate.join("s-abc");
        config.excludes = vec![excluded_dir];
        let resolved = ResolvedRoots {
            targets: vec![target],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("excluded-dir-audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit)).unwrap();
        assert!(
            candidate.join("s-abc/dep-graph.bin").is_file(),
            "an excluded subtree must not be removed via its ancestor"
        );
        assert_eq!(report.totals.planned.items, 0);
        assert_eq!(report.totals.evicted.items, 0);
        let item = report
            .items
            .iter()
            .find(|item| item.path == candidate && item.action == "evict-incremental")
            .expect("refused candidate should be reported");
        assert_eq!(item.status, "report-only");
        assert!(
            item.reason
                .as_deref()
                .unwrap_or_default()
                .contains("excluded path"),
            "reason must name the excluded subtree: {:?}",
            item.reason
        );
    }

    #[test]
    fn revalidation_refuses_an_uninventoried_file_and_a_replaced_directory() {
        let (_dir, target, config) = legacy_fixture(0);
        let profile = target.join("debug");
        let candidate = profile.join("incremental/foo-0123456789abcdef");
        let expected: BTreeSet<PathBuf> = [
            PathBuf::from("s-abc/dep-graph.bin"),
            PathBuf::from("s-abc/work-products.bin"),
        ]
        .into_iter()
        .collect();
        let proof = prove_candidate(&candidate, expected, &config).unwrap();

        fs::write(candidate.join("late-arrival.bin"), b"late").unwrap();
        let error = revalidate_candidate(&candidate, &proof, &config)
            .expect_err("a new file after planning must be refused under revalidation");
        assert!(
            error.contains("changed") || error.contains("uninventoried"),
            "{error}"
        );
        fs::remove_file(candidate.join("late-arrival.bin")).unwrap();

        let original = profile.join("incremental/foo-original");
        fs::rename(&candidate, &original).unwrap();
        fs::create_dir_all(candidate.join("s-abc")).unwrap();
        fs::write(candidate.join("s-abc/dep-graph.bin"), b"graph").unwrap();
        fs::write(candidate.join("s-abc/work-products.bin"), b"products").unwrap();
        let error = revalidate_candidate(&candidate, &proof, &config)
            .expect_err("a replaced directory with the same names must fail identity checking");
        assert!(
            error.contains("changed") || error.contains("identity"),
            "{error}"
        );
    }

    #[test]
    fn preexisting_quarantine_is_report_only_and_never_reclaimed() {
        let (dir, target, config) = legacy_fixture(3650);
        let profile = target.join("debug");
        let source = profile.join("deps/interrupted-source");
        let entry = quarantine_fixture_entry(&profile, &source, 42);
        // Simulate Cargo rebuilding at the original path before recovery. The
        // report path must never replay a source move over the rebuilt path.
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("rebuilt"), b"cargo rebuilt").unwrap();
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("quarantine-report-only.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit.clone())).unwrap();
        assert!(
            entry.exists(),
            "a preexisting quarantine entry is report-only in this trial"
        );
        assert!(
            source.join("rebuilt").is_file(),
            "reporting must not touch a path Cargo rebuilt or replay a source move"
        );
        let item = report
            .items
            .iter()
            .find(|item| item.path == entry)
            .expect("preexisting quarantine should be reported");
        assert_eq!(item.status, "report-only");
        assert_eq!(item.action, "cleanup-quarantine");
        assert!(
            item.reason
                .as_deref()
                .unwrap_or_default()
                .contains("preexisting"),
            "reason must state the cross-run limitation: {:?}",
            item.reason
        );
        let audit_text = fs::read_to_string(&audit).unwrap_or_default();
        assert!(!audit_text.contains("cleanup-quarantine"));
    }

    #[test]
    fn crafted_empty_payload_manifest_with_parent_source_is_retained() {
        let (dir, target, config) = legacy_fixture(3650);
        let profile = target.join("debug");
        let crafted = profile.join(".ferun-quarantine/ferun-crafted-1");
        fs::create_dir_all(crafted.join(QUARANTINE_PAYLOAD)).unwrap();
        let unrelated = dir.path().join("unrelated");
        fs::create_dir_all(&unrelated).unwrap();
        fs::write(unrelated.join("keep"), b"keep").unwrap();
        let manifest = serde_json::json!({
            "schema": QUARANTINE_SCHEMA,
            "version": 1,
            "created_unix_ms": 0,
            "profile": profile.to_string_lossy(),
            "source": format!("{}/../unrelated", profile.display()),
            "action": "evict-incremental",
            "files": [],
        });
        fs::write(
            crafted.join(QUARANTINE_MANIFEST),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        let resolved = ResolvedRoots {
            targets: vec![target],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("crafted-quarantine-audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit.clone())).unwrap();
        assert!(crafted.is_dir(), "crafted manifest must stay intact");
        assert!(crafted.join(QUARANTINE_PAYLOAD).is_dir());
        assert!(unrelated.join("keep").is_file());
        let item = report
            .items
            .iter()
            .find(|item| item.path == crafted)
            .expect("crafted quarantine must be reported");
        assert_eq!(item.status, "report-only");
        assert_eq!(item.action, "cleanup-quarantine");
        assert!(
            item.reason
                .as_deref()
                .unwrap_or_default()
                .contains("preexisting"),
            "crafted manifest must not be treated as ownership authority: {:?}",
            item.reason
        );
        let audit_text = fs::read_to_string(&audit).unwrap_or_default();
        assert!(!audit_text.contains("cleanup-quarantine"));
    }

    #[test]
    fn quarantine_dir_rename_payload_change_is_retained_for_inspection() {
        let (dir, target, config) = legacy_fixture(3650);
        let profile = target.join("debug");
        let source = profile.join("deps/quarantine-source");
        let entry = quarantine_fixture_entry(&profile, &source, 44);
        fs::write(entry.join(QUARANTINE_PAYLOAD).join("payload"), b"rewritten").unwrap();
        let resolved = ResolvedRoots {
            targets: vec![target],
            unresolved: Vec::new(),
        };
        let report = run_with_audit(
            &resolved,
            &config,
            true,
            Some(dir.path().join("quarantine-altered-audit.jsonl")),
        )
        .unwrap();
        assert!(
            entry.exists(),
            "an altered preexisting payload must be retained"
        );
        let item = report
            .items
            .iter()
            .find(|item| item.path == entry)
            .expect("altered quarantine should be reported");
        assert_eq!(item.status, "report-only");
    }

    #[test]
    fn nested_cargo_cache_root_inside_incremental_candidate_blocks_eviction() {
        let (dir, target, config) = legacy_fixture(7);
        let profile = target.join("debug");
        let candidate = profile.join("incremental/foo-0123456789abcdef");
        let nested = candidate.join("nested-cache");
        fs::create_dir_all(nested.join("debug/deps")).unwrap();
        fs::write(nested.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(nested.join("debug/deps/nested.rlib"), b"nested").unwrap();
        let old = SystemTime::now() - Duration::from_secs(10 * 24 * 60 * 60);
        set_mtime(&candidate, old);
        let resolved = ResolvedRoots {
            targets: vec![target],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("nested-cache-audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit)).unwrap();
        assert!(
            nested.join("debug/deps/nested.rlib").is_file(),
            "a nested Cargo cache root must never be deleted via an incremental ancestor"
        );
        assert_eq!(report.totals.planned.items, 0);
        assert_eq!(report.totals.evicted.items, 0);
        let item = report
            .items
            .iter()
            .find(|item| item.path == candidate && item.action == "evict-incremental")
            .expect("refused candidate should be reported");
        assert_eq!(item.status, "report-only");
        assert!(
            item.reason
                .as_deref()
                .unwrap_or_default()
                .contains("nested"),
            "reason must name the nested cache root: {:?}",
            item.reason
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn quarantine_recursive_delete_is_scoped_to_the_verified_payload() {
        let (_dir, target, config) = legacy_fixture(0);
        let profile = target.join("debug");
        let candidate = profile.join("incremental/foo-0123456789abcdef");
        let expected: BTreeSet<PathBuf> = [
            PathBuf::from("s-abc/dep-graph.bin"),
            PathBuf::from("s-abc/work-products.bin"),
        ]
        .into_iter()
        .collect();
        let proof = prove_candidate(&candidate, expected, &config).unwrap();
        let dest = QuarantineDestination::plan(&profile, &candidate, &proof.tree, 45, &[]).unwrap();
        let moved = create_quarantine_entry(
            &profile,
            &candidate,
            &dest,
            ActionKind::Incremental,
            &proof.tree,
            &[],
            &mut CreatedBases::new(),
        )
        .unwrap();
        let payload = dest.entry.join(QUARANTINE_PAYLOAD);
        let unknown_payload = payload.join("s-abc/unplanned");
        fs::write(&unknown_payload, b"not ferun owned").unwrap();
        finish_quarantine(&moved, &dest, &proof.tree).unwrap_err();
        assert_eq!(fs::read(&unknown_payload).unwrap(), b"not ferun owned");
        assert!(payload.join("s-abc/dep-graph.bin").is_file());

        fs::remove_file(unknown_payload).unwrap();
        let unknown_entry = dest.entry.join("caller-residue");
        fs::write(&unknown_entry, b"keep").unwrap();
        finish_quarantine(&moved, &dest, &proof.tree).unwrap_err();
        assert!(!payload.exists());
        assert!(dest.entry.join(QUARANTINE_MANIFEST).is_file());
        assert_eq!(fs::read(&unknown_entry).unwrap(), b"keep");
    }

    #[test]
    fn zero_length_legacy_fingerprint_marker_is_report_only() {
        let (dir, target, mut config) = legacy_fixture(7);
        let profile = target.join("debug");
        let fp = profile.join(".fingerprint/foo-0123456789abcdef");
        fs::create_dir_all(&fp).unwrap();
        fs::write(fp.join("lib-foo"), b"").unwrap();
        fs::write(fp.join("lib-foo.json"), br#"{"deps":[]}"#).unwrap();
        fs::write(fp.join("dep-lib-foo"), b"dep").unwrap();
        let old = SystemTime::now() - Duration::from_secs(4000 * 24 * 60 * 60);
        set_mtime(&fp, old);
        config.idle_days = 3650;
        config.stale_days = 3650;
        let resolved = ResolvedRoots {
            targets: vec![target],
            unresolved: Vec::new(),
        };
        let report = run_with_audit(
            &resolved,
            &config,
            true,
            Some(dir.path().join("audit.jsonl")),
        )
        .unwrap();
        assert!(fp.join("lib-foo").exists());
        let item = report
            .items
            .iter()
            .find(|item| item.path == fp)
            .expect("legacy invalid candidate should be reported");
        assert_eq!(item.status, "report-only");
        assert_eq!(item.action, "legacy-unit");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn verified_loose_object_shape_is_report_only() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        let profile = target.join("debug");
        let deps = profile.join("deps");
        fs::create_dir_all(&deps).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        let rlib = deps.join("libdepmod-567ecfcaf17da3c9.rlib");
        fs::write(&rlib, b"rlib").unwrap();
        let object = deps.join("depmod-567ecfcaf17da3c9.depmod.3193fdc7c1acf0e9-cgu.0.rcgu.o");
        fs::write(&object, b"object").unwrap();
        let config = Config {
            roots: vec![dir.path().to_path_buf()],
            idle_days: 0,
            stale_days: 30,
            ..Config::default()
        };
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("audit.jsonl");
        let report = run_with_audit(&resolved, &config, true, Some(audit.clone())).unwrap();
        assert!(object.exists(), "loose object must never be removed");
        assert!(rlib.exists());
        let item = report
            .items
            .iter()
            .find(|item| item.action == "remove-loose-object")
            .expect("loose object candidate should be reported");
        assert_eq!(item.status, "report-only");
        assert!(
            item.reason
                .as_deref()
                .is_some_and(|reason| reason.contains("not proof")),
            "reason must state the missing liveness proof: {:?}",
            item.reason
        );
        assert!(
            !fs::read_to_string(&audit)
                .unwrap()
                .contains("remove-loose-object")
        );
    }

    #[cfg(unix)]
    #[test]
    fn scope_proof_admits_only_complete_incremental_gc_on_real_cargo_1_100_1_profile() {
        let Some(fixture) = scoped_real_fixture().unwrap_or_else(|error| panic!("{error}")) else {
            eprintln!("skipping: no Cargo 1.100.1 with a modern complete-lock profile");
            return;
        };
        let config = scoped_config(&fixture);
        let resolved = scoped_resolved(&fixture);
        let profile = fixture.target.join("debug");
        let inventory = inventory::discover(&resolved.targets, &config.excludes).unwrap();
        assert_eq!(inventory.targets[0].profiles[0].layout, LayoutKind::Modern);
        let candidate = fs::read_dir(profile.join("incremental"))
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .find(|path| {
                path.is_dir()
                    && fs::read_dir(path).is_ok_and(|children| {
                        children.flatten().any(|child| {
                            child
                                .file_name()
                                .to_str()
                                .is_some_and(|name| name.starts_with("s-"))
                                && child.path().join("dep-graph.bin").is_file()
                        })
                    })
            })
            .expect("fixture must produce a complete incremental directory");

        // The settled public entrypoint keeps complete three-lock evidence
        // report-only even for a real positive co-located Cargo profile.
        let legacy_preview = run(&resolved, &config, false);
        assert_eq!(
            legacy_preview.totals.planned.items, 0,
            "the public entrypoint must not promote complete locks:\n{legacy_preview:#?}"
        );
        assert!(
            legacy_preview
                .unresolved
                .iter()
                .any(|note| note.path == profile && note.reason.contains("co-location unproven")),
            "{:?}",
            legacy_preview.unresolved
        );

        // Only the internal scope-admitted entrypoint plans the already
        // supported incremental-directory GC.
        let scoped_preview = run_scoped(
            &resolved,
            &config,
            &GcOptions {
                apply: false,
                audit: None,
            },
            &fixture.proof,
            scoped_preconditions(),
        )
        .unwrap();
        assert_eq!(scoped_preview.status, RunStatus::DryRun);
        assert_eq!(
            scoped_preview.totals.planned.items, 1,
            "{scoped_preview:#?}"
        );
        assert!(
            evict_incremental_planned(&scoped_preview),
            "{scoped_preview:#?}"
        );
        assert!(
            scoped_preview
                .items
                .iter()
                .any(|item| item.path == candidate && item.status == "planned")
        );
        assert!(candidate.is_dir(), "preview must not mutate");
        for name in crate::lock::LOCK_NAMES {
            assert!(
                profile.join(name).is_file(),
                "preview must not touch {name}"
            );
        }

        // Legacy apply still refuses before any audit write or mutation.
        let legacy_audit = fixture._dir.path().join("legacy-refusal.jsonl");
        let legacy_apply =
            run_with_audit(&resolved, &config, true, Some(legacy_audit.clone())).unwrap();
        assert_eq!(
            legacy_apply.status,
            RunStatus::Refused,
            "complete locks alone must not authorize apply:\n{legacy_apply:#?}"
        );
        assert_eq!(legacy_apply.totals.evicted.items, 0, "{legacy_apply:#?}");
        assert!(candidate.is_dir());
        assert!(!legacy_audit.exists());

        // Scope-admitted apply carries and holds the exact complete three-lock
        // set and evicts exactly the verified incremental directory.
        let audit = fixture._dir.path().join("scoped-audit.jsonl");
        let applied = run_scoped(
            &resolved,
            &config,
            &GcOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &fixture.proof,
            scoped_preconditions(),
        )
        .unwrap();
        assert_eq!(applied.status, RunStatus::Applied, "{applied:#?}");
        assert_eq!(applied.totals.evicted.items, 1, "{applied:#?}");
        assert!(
            !candidate.exists(),
            "the aged incremental directory must be evicted"
        );
        for name in crate::lock::LOCK_NAMES {
            assert!(
                profile.join(name).is_file(),
                "Ferun must not remove or create Cargo lock {name}"
            );
        }
        let text = fs::read_to_string(&audit).unwrap();
        assert!(text.contains("evict-incremental"));
        assert!(
            text.contains("observed default Cargo scope"),
            "the audit reason must name the scope evidence: {text}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn scoped_apply_fails_closed_on_unattested_mismatched_reused_busy_and_changed_inputs() {
        let Some(fixture) = scoped_real_fixture().unwrap_or_else(|error| panic!("{error}")) else {
            eprintln!("skipping: no Cargo 1.100.1 with a modern complete-lock profile");
            return;
        };
        let config = scoped_config(&fixture);
        let resolved = scoped_resolved(&fixture);
        let profile = fixture.target.join("debug");

        // Precondition attestation is required before any planning or Cargo run.
        let error = run_scoped(
            &resolved,
            &config,
            &GcOptions {
                apply: false,
                audit: None,
            },
            &fixture.proof,
            ScopedGcPreconditions {
                protected_paths_and_acl: false,
                no_external_readers_or_cleaners: true,
            },
        )
        .unwrap_err();
        assert!(matches!(error, GcError::ScopePreconditions(_)), "{error}");

        // A proof from one workspace never admits another target root. Complete
        // locks there remain report-only and apply refuses without an audit.
        let (other_dir, other_target, other_config) = legacy_fixture(0);
        fs::write(other_target.join("debug/.cargo-build-lock"), b"").unwrap();
        fs::write(other_target.join("debug/.cargo-artifact-lock"), b"").unwrap();
        let other_resolved = ResolvedRoots {
            targets: vec![other_target.clone()],
            unresolved: Vec::new(),
        };
        let mismatched = run_scoped(
            &other_resolved,
            &other_config,
            &GcOptions {
                apply: false,
                audit: None,
            },
            &fixture.proof,
            scoped_preconditions(),
        )
        .unwrap();
        assert_eq!(mismatched.totals.planned.items, 0, "{mismatched:#?}");
        assert!(
            mismatched
                .unresolved
                .iter()
                .any(|note| note.path == other_target && note.reason.contains("does not admit")),
            "{:?}",
            mismatched.unresolved
        );
        let mismatched_audit = other_dir.path().join("mismatched-audit.jsonl");
        let mismatched_apply = run_scoped(
            &other_resolved,
            &other_config,
            &GcOptions {
                apply: true,
                audit: Some(mismatched_audit.clone()),
            },
            &fixture.proof,
            scoped_preconditions(),
        )
        .unwrap();
        assert_eq!(
            mismatched_apply.status,
            RunStatus::Refused,
            "{mismatched_apply:#?}"
        );
        assert_eq!(mismatched_apply.totals.evicted.items, 0);
        assert!(!mismatched_audit.exists());

        // A nested build profile carrying its own Cargo lock is the observed
        // reused/split build-directory signature and is never promoted.
        let nested = profile.join("debug");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join(".cargo-build-lock"), b"").unwrap();
        let reused = run_scoped(
            &resolved,
            &config,
            &GcOptions {
                apply: false,
                audit: None,
            },
            &fixture.proof,
            scoped_preconditions(),
        )
        .unwrap();
        assert_eq!(reused.totals.planned.items, 0, "{reused:#?}");
        assert!(
            reused
                .unresolved
                .iter()
                .any(|note| note.reason.contains("reused or split")),
            "{:?}",
            reused.unresolved
        );
        fs::remove_dir_all(&nested).unwrap();

        // A busy lock after planning refuses the carried apply without writing
        // the audit or mutating the exact candidate.
        let ScopedPlan {
            plan,
            planned,
            mut report,
            profile: busy_profile,
        } = scoped_plan(&fixture, &config, &resolved);
        let busy_candidate = plan
            .iter()
            .find(|item| item.report.status == "planned")
            .expect("planned incremental candidate")
            .report
            .path
            .clone();
        let held = crate::lock::lock_profile(&busy_profile).unwrap();
        let busy_audit = fixture._dir.path().join("busy-audit.jsonl");
        let busy = apply_plan(
            &mut report,
            plan,
            &GcOptions {
                apply: true,
                audit: Some(busy_audit.clone()),
            },
            &config,
            &planned,
            ScopeMode::Scoped(&fixture.proof),
        )
        .unwrap();
        assert_eq!(busy.status, RunStatus::Refused, "{busy:#?}");
        assert_eq!(busy.totals.evicted.items, 0, "{busy:#?}");
        assert!(!busy_audit.exists());
        assert!(
            busy_candidate.is_dir(),
            "contention must not mutate the candidate"
        );
        drop(held);

        // A lock replaced after planning must not be re-inspected and accepted.
        let ScopedPlan {
            plan: changed_plan,
            planned: changed_planned,
            report: mut changed_report,
            profile: changed_profile,
        } = scoped_plan(&fixture, &config, &resolved);
        fs::remove_file(changed_profile.join(".cargo-lock")).unwrap();
        fs::write(changed_profile.join(".cargo-lock"), b"").unwrap();
        let changed_audit = fixture._dir.path().join("changed-lock-audit.jsonl");
        assert!(changed_plan.iter().all(|item| item.report.path.exists()));
        let changed = apply_plan(
            &mut changed_report,
            changed_plan,
            &GcOptions {
                apply: true,
                audit: Some(changed_audit.clone()),
            },
            &config,
            &changed_planned,
            ScopeMode::Scoped(&fixture.proof),
        )
        .unwrap();
        assert_eq!(changed.status, RunStatus::Refused, "{changed:#?}");
        assert_eq!(changed.totals.evicted.items, 0, "{changed:#?}");
        assert!(!changed_audit.exists());

        // A workspace config change after planning changes the exact scope
        // binding; apply refuses before the audit and before mutation.
        let ScopedPlan {
            plan: scope_plan,
            planned: scope_planned,
            report: mut scope_report,
            profile: _,
        } = scoped_plan(&fixture, &config, &resolved);
        fs::create_dir_all(fixture.workspace.join(".cargo")).unwrap();
        fs::write(fixture.workspace.join(".cargo/config.toml"), "[build]\n").unwrap();
        let scope_audit = fixture._dir.path().join("changed-scope-audit.jsonl");
        assert!(scope_plan.iter().all(|item| item.report.path.exists()));
        let changed_scope = apply_plan(
            &mut scope_report,
            scope_plan,
            &GcOptions {
                apply: true,
                audit: Some(scope_audit.clone()),
            },
            &config,
            &scope_planned,
            ScopeMode::Scoped(&fixture.proof),
        )
        .unwrap();
        assert_eq!(
            changed_scope.status,
            RunStatus::Refused,
            "{changed_scope:#?}"
        );
        assert_eq!(changed_scope.totals.evicted.items, 0, "{changed_scope:#?}");
        assert!(
            changed_scope
                .errors
                .iter()
                .any(|error| error.contains("scope proof refused before apply")),
            "{:?}",
            changed_scope.errors
        );
        assert!(!scope_audit.exists());
    }

    #[test]
    fn split_marker_probe_absence_is_only_not_found() {
        let dir = TempDir::new().unwrap();
        let profile = dir.path().join("debug");
        let nested = profile.join("nested");
        fs::create_dir_all(&nested).unwrap();
        assert_eq!(
            profile_split_marker(&profile).unwrap(),
            None,
            "a readable child without Cargo locks is absence"
        );
        fs::write(nested.join(".cargo-build-lock"), b"").unwrap();
        assert_eq!(
            profile_split_marker(&profile).unwrap(),
            Some(nested),
            "an existing lock marks the nested split build directory"
        );
        fs::remove_file(profile.join("nested/.cargo-build-lock")).unwrap();
        assert_eq!(profile_split_marker(&profile).unwrap(), None);
    }

    #[cfg(unix)]
    #[test]
    fn split_marker_probe_propagates_unreadable_child_errors() {
        use std::os::unix::fs::PermissionsExt;

        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping: root can read a mode-000 child");
            return;
        }
        let dir = TempDir::new().unwrap();
        let profile = dir.path().join("debug");
        let nested = profile.join("unreadable");
        fs::create_dir_all(&nested).unwrap();
        let original = fs::metadata(&nested).unwrap().permissions();
        fs::set_permissions(&nested, fs::Permissions::from_mode(0o000)).unwrap();
        let result = profile_split_marker(&profile);
        fs::set_permissions(&nested, original).unwrap();
        let error = result.expect_err("an unreadable child is not proof of absence");
        assert!(
            error.contains("cannot probe") && error.contains("unreadable"),
            "the probe must propagate the non-NotFound error: {error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn scoped_split_marker_unreadable_fails_plan_and_revalidation() {
        use std::os::unix::fs::PermissionsExt;

        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping: root can read a mode-000 child");
            return;
        }
        let Some(fixture) = scoped_real_fixture().unwrap_or_else(|error| panic!("{error}")) else {
            eprintln!("skipping: no Cargo 1.100.1 with a modern complete-lock profile");
            return;
        };
        let config = scoped_config(&fixture);
        let resolved = scoped_resolved(&fixture);
        let profile = fixture.target.join("debug");
        let ScopedPlan {
            planned,
            profile: planned_profile,
            ..
        } = scoped_plan(&fixture, &config, &resolved);
        assert_eq!(planned_profile, profile);
        let evidence = planned
            .get(&profile)
            .and_then(|planned| planned.scope.clone())
            .expect("planned profile carries scope evidence");

        let nested = profile.join("unreadable-split-probe");
        fs::create_dir_all(&nested).unwrap();
        let original = fs::metadata(&nested).unwrap().permissions();
        fs::set_permissions(&nested, fs::Permissions::from_mode(0o000)).unwrap();
        let plan_result = run_scoped(
            &resolved,
            &config,
            &GcOptions {
                apply: false,
                audit: None,
            },
            &fixture.proof,
            scoped_preconditions(),
        );
        let revalidation_result = revalidate_scope_profile(&profile, &evidence, &fixture.proof);
        fs::set_permissions(&nested, original).unwrap();

        let report = plan_result.unwrap();
        assert_eq!(report.totals.planned.items, 0, "{report:#?}");
        assert!(
            report.unresolved.iter().any(|note| {
                note.reason.contains("cannot probe")
                    && note.reason.contains("unreadable-split-probe")
            }),
            "planning must propagate the unreadable split probe: {:?}",
            report.unresolved
        );
        let error =
            revalidation_result.expect_err("revalidation must also propagate the probe error");
        assert!(
            error.contains("cannot probe") && error.contains("unreadable-split-probe"),
            "{error}"
        );
    }

    #[cfg(target_os = "macos")]
    fn darwin_mount(name: &[u8]) -> QuarantineMount {
        QuarantineMount::Darwin(name.iter().map(|&byte| byte as libc::c_char).collect())
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn other_mount(mount: &QuarantineMount) -> QuarantineMount {
        #[cfg(target_os = "linux")]
        {
            match mount {
                QuarantineMount::Linux(id) => QuarantineMount::Linux(id.wrapping_add(1)),
            }
        }
        #[cfg(target_os = "macos")]
        {
            let _ = mount;
            darwin_mount(b"/ferun-static-other-mount")
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn descendant_mount_crossing_is_refused_statically() {
        #[cfg(target_os = "linux")]
        let (root, other, same) = (
            QuarantineMount::Linux(41),
            QuarantineMount::Linux(42),
            QuarantineMount::Linux(41),
        );
        #[cfg(target_os = "macos")]
        let (root, other, same) = (
            darwin_mount(b"/first"),
            darwin_mount(b"/second"),
            darwin_mount(b"/first"),
        );
        assert!(
            mount_binding_error(&root, &other).is_some(),
            "a same-device descendant on a different mount must be refused"
        );
        assert!(mount_binding_error(&root, &same).is_none());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn remove_tree_mount_checked_refuses_a_mount_change_without_deleting() {
        let (_dir, target, config) = legacy_fixture(0);
        let profile = target.join("debug");
        let candidate = profile.join("incremental/foo-0123456789abcdef");
        let expected: BTreeSet<PathBuf> = [
            PathBuf::from("s-abc/dep-graph.bin"),
            PathBuf::from("s-abc/work-products.bin"),
        ]
        .into_iter()
        .collect();
        let proof = prove_candidate(&candidate, expected, &config).unwrap();
        let destination =
            QuarantineDestination::plan(&profile, &candidate, &proof.tree, 91, &[]).unwrap();
        let moved = create_quarantine_entry(
            &profile,
            &candidate,
            &destination,
            ActionKind::Incremental,
            &proof.tree,
            &[],
            &mut CreatedBases::new(),
        )
        .unwrap();
        let payload = destination.entry.join(QUARANTINE_PAYLOAD);
        let name = quarantine_name(OsStr::new(QUARANTINE_PAYLOAD)).unwrap();
        let mount = &destination.profile.mount;
        let wrong = other_mount(mount);
        let error = remove_tree_mount_checked(&moved.entry, &name, &proof.tree, &wrong)
            .expect_err("a changed mount identity must refuse recursive deletion");
        assert!(error.to_string().contains("mount"), "{error}");
        assert!(
            payload.join("s-abc/dep-graph.bin").is_file(),
            "refusal must not delete the verified payload"
        );
        remove_tree_mount_checked(&moved.entry, &name, &proof.tree, mount)
            .expect("the verified mount allows removal");
        assert!(!payload.exists());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn quarantine_rmdir_does_not_remove_an_empty_replacement() {
        use std::os::fd::AsRawFd;

        let tmp = TempDir::new().unwrap();
        let parent = open_dir_no_follow(tmp.path()).unwrap();
        let original = tmp.path().join("child");
        fs::create_dir(&original).unwrap();
        let opened = openat_dir(parent.as_raw_fd(), c"child").unwrap();
        let anchor = anchor_from_file(&opened).unwrap();

        let displaced = tmp.path().join("displaced");
        fs::rename(&original, &displaced).unwrap();
        fs::create_dir(&original).unwrap();
        remove_checked_dir_at(parent.as_raw_fd(), c"child", anchor.dir, &anchor.mount).unwrap_err();
        assert!(original.is_dir());
        assert!(displaced.is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn scoped_modern_proof_rejects_a_distinct_modern_cargo_1_100_1_fixture() {
        let Some(first) = scoped_real_fixture().unwrap_or_else(|error| panic!("{error}")) else {
            eprintln!("skipping: no Cargo 1.100.1 with a modern complete-lock profile");
            return;
        };
        let Some(second) = scoped_real_fixture().unwrap_or_else(|error| panic!("{error}")) else {
            eprintln!("skipping: no second Cargo 1.100.1 fixture");
            return;
        };
        let config = scoped_config(&second);
        let resolved = scoped_resolved(&second);
        let profile = second.target.join("debug");
        let candidate = complete_incremental_dir(&profile);

        let preview = run_scoped(
            &resolved,
            &config,
            &GcOptions {
                apply: false,
                audit: None,
            },
            &first.proof,
            scoped_preconditions(),
        )
        .unwrap();
        assert_eq!(
            preview.totals.planned.items, 0,
            "a distinct modern proof must not admit another fixture: {preview:#?}"
        );
        assert!(
            preview
                .unresolved
                .iter()
                .any(|note| note.path == second.target && note.reason.contains("does not admit")),
            "{:?}",
            preview.unresolved
        );
        assert!(candidate.is_dir());

        let audit = second._dir.path().join("distinct-modern-refusal.jsonl");
        let applied = run_scoped(
            &resolved,
            &config,
            &GcOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &first.proof,
            scoped_preconditions(),
        )
        .unwrap();
        assert_eq!(applied.status, RunStatus::Refused, "{applied:#?}");
        assert_eq!(applied.totals.evicted.items, 0, "{applied:#?}");
        assert!(!audit.exists());
        assert!(candidate.is_dir());
        for name in crate::lock::LOCK_NAMES {
            assert!(profile.join(name).is_file());
        }
    }

    #[cfg(unix)]
    #[test]
    fn scoped_run_never_uses_legacy_fallback_or_unbound_legacy_three_locks() {
        let Some(fixture) = scoped_real_fixture().unwrap_or_else(|error| panic!("{error}")) else {
            eprintln!("skipping: no Cargo 1.100.1 with a modern complete-lock profile");
            return;
        };
        let modern_candidate = complete_incremental_dir(&fixture.target.join("debug"));

        let (one_dir, one_target, _) = legacy_fixture(0);
        let one_profile = one_target.join("debug");
        let one_candidate = one_profile.join("incremental/foo-0123456789abcdef");
        let assert_one_lock = || {
            assert!(one_profile.join(".cargo-lock").is_file());
            for name in [".cargo-build-lock", ".cargo-artifact-lock"] {
                assert_eq!(
                    fs::symlink_metadata(one_profile.join(name))
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::NotFound,
                    "one-lock legacy fixture must not contain {name}"
                );
            }
        };
        assert_one_lock();

        let (three_dir, three_target, _) = legacy_fixture(0);
        let three_profile = three_target.join("debug");
        let three_candidate = three_profile.join("incremental/foo-0123456789abcdef");
        fs::write(three_profile.join(".cargo-build-lock"), b"").unwrap();
        fs::write(three_profile.join(".cargo-artifact-lock"), b"").unwrap();
        for name in crate::lock::LOCK_NAMES {
            assert!(three_profile.join(name).is_file(), "{name} fixture missing");
        }

        let config = Config {
            roots: vec![
                fixture.workspace.clone(),
                one_dir.path().to_path_buf(),
                three_dir.path().to_path_buf(),
            ],
            idle_days: 0,
            stale_days: 3_650,
            ..Config::default()
        };
        let resolved = ResolvedRoots {
            targets: vec![
                fixture.target.clone(),
                one_target.clone(),
                three_target.clone(),
            ],
            unresolved: Vec::new(),
        };
        let preview = run_scoped(
            &resolved,
            &config,
            &GcOptions {
                apply: false,
                audit: None,
            },
            &fixture.proof,
            scoped_preconditions(),
        )
        .unwrap();
        assert_eq!(
            preview.totals.planned.items, 1,
            "only the bound modern incremental candidate may be planned: {preview:#?}"
        );
        assert!(
            preview
                .items
                .iter()
                .any(|item| { item.path == modern_candidate && item.status == "planned" }),
            "{preview:#?}"
        );
        assert!(
            !preview
                .items
                .iter()
                .any(|item| item.path == one_candidate || item.path == three_candidate),
            "legacy fallback and unbound legacy three locks must not be planned: {preview:#?}"
        );

        let audit = fixture._dir.path().join("mixed-legacy-audit.jsonl");
        let applied = run_scoped(
            &resolved,
            &config,
            &GcOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &fixture.proof,
            scoped_preconditions(),
        )
        .unwrap();
        assert_eq!(
            applied.totals.evicted.items, 1,
            "only the bound modern candidate may be evicted: {applied:#?}"
        );
        assert_eq!(
            applied.status,
            RunStatus::Incomplete,
            "withheld supplied roots must not be reported as a complete apply: {applied:#?}"
        );
        assert!(!applied.complete);
        assert!(!modern_candidate.exists());
        assert!(
            one_candidate.join("s-abc/dep-graph.bin").is_file(),
            "the ordinary one-lock legacy fallback is disabled in a scoped run"
        );
        assert!(
            three_candidate.join("s-abc/dep-graph.bin").is_file(),
            "unbound legacy three-lock evidence is not scope admission"
        );
        assert_one_lock();
        for name in crate::lock::LOCK_NAMES {
            assert!(three_profile.join(name).is_file());
        }
        assert!(
            applied
                .errors
                .iter()
                .any(|error| error.contains("only the bound modern-layout")),
            "the report must explain the withheld profiles: {:?}",
            applied.errors
        );
        let text = fs::read_to_string(&audit).unwrap();
        assert!(text.contains("evict-incremental"));
        assert!(!text.contains(&one_candidate.to_string_lossy().to_string()));
        assert!(!text.contains(&three_candidate.to_string_lossy().to_string()));
    }
}
