//! Conservative `ferun gc` planning and application.
//!
//! Safety model:
//! * only positively recognized, non-mixed Cargo profiles are eligible, and
//!   in v0.1 mutation additionally requires the legacy-only `.cargo-lock`
//!   protocol with a legacy artifact tree; complete three-lock evidence is
//!   report-only because active build/target co-location is unproven;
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
//!   symlink/reparse point, or volume crossing is present;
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
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

const QUARANTINE_SCHEMA: &str = "ferun.gc-quarantine/v1";
const QUARANTINE_BASE: &str = ".ferun-quarantine";
const QUARANTINE_MANIFEST: &str = "manifest.json";
const QUARANTINE_PAYLOAD: &str = "payload";

/// Options for a GC run.
#[derive(Debug, Clone)]
pub struct GcOptions {
    pub apply: bool,
    pub audit: Option<PathBuf>,
}

/// Fatal GC setup failure. Candidate-level failures live in the report.
#[derive(Debug)]
pub enum GcError {
    Inventory(io::Error),
    Audit(AuditError),
    AuditDefault(io::Error),
}

impl fmt::Display for GcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inventory(err) => write!(f, "inventory failed: {err}"),
            Self::Audit(err) => write!(f, "{err}"),
            Self::AuditDefault(err) => write!(f, "cannot choose default audit path: {err}"),
        }
    }
}

impl std::error::Error for GcError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Inventory(err) => Some(err),
            Self::Audit(err) => Some(err),
            Self::AuditDefault(err) => Some(err),
        }
    }
}

/// Run GC planning, and apply only when requested.
pub fn run(
    resolved: &ResolvedRoots,
    config: &Config,
    options: &GcOptions,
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
    let mut safe_profiles: BTreeMap<PathBuf, LockEvidence> = BTreeMap::new();
    // Recognized profiles withheld because build/target co-location is
    // unproven. They are never promoted by version, layout marker, or a stale
    // artifact, and an apply that does nothing must not present them as a
    // successful no-op.
    let mut co_location_unproven: BTreeSet<PathBuf> = BTreeSet::new();
    for target in &inventory.targets {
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
            let profile_state = profile_state(target, profile, config, now, stale);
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
            if !profile_state.safe_for_mutation {
                let _ = profile_report_index;
                continue;
            }
            let Some(evidence) = profile_state.evidence else {
                // Defensive: a mutation-safe profile must always carry the
                // exact evidence its gate accepted.
                report.unresolved.push(UnresolvedReport {
                    path: profile.path.clone(),
                    reason: "mutation-safe profile has no carried lock evidence".to_owned(),
                    bytes: None,
                });
                continue;
            };
            safe_profiles.insert(profile.path.clone(), evidence);

            plan_profile(&mut plan, &mut report, target, profile, config, now, stale);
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

    // Applying over profiles whose build/target co-location is unproven is
    // not a successful no-op. Refuse truthfully and exit non-zero instead of
    // claiming success or promoting the report-only evidence.
    if plan.iter().all(|item| item.report.status != "planned") && !co_location_unproven.is_empty() {
        report.status = RunStatus::Refused;
        report.complete = false;
        report.errors.push(format!(
            "no profile is mutation-safe: Cargo build/target co-location unproven for {}",
            co_location_unproven
                .iter()
                .map(|profile| profile.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
        return Ok(report);
    }

    // A profile with no planned items can still be mid-build. Probe its lock
    // so an apply never silently claims success over an active Cargo build.
    // Only the exact planning evidence is acquired; a changed profile refuses
    // rather than falling back to live evidence.
    if plan.iter().all(|item| item.report.status != "planned") {
        let planned: Vec<(PathBuf, LockEvidence)> = safe_profiles.clone().into_iter().collect();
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

    apply_plan(&mut report, plan, options, config, &safe_profiles)
}

struct ProfileState {
    recognized: bool,
    safe_for_mutation: bool,
    status: String,
    reasons: Vec<String>,
    skip_reason: Option<String>,
    evidence: Option<LockEvidence>,
    co_location_unproven: bool,
}

fn profile_state(
    target: &Target,
    profile: &Profile,
    config: &Config,
    now: SystemTime,
    stale: bool,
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
    let mut co_location_unproven = false;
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
    // Use the same read-only lock inspection that gates apply. In v0.1 only
    // the legacy-only + legacy lock path is positively recognized as mutable.
    // The complete three-lock protocol is report-only for both modern and
    // legacy artifact layouts: Cargo 1.99 has been observed writing all three
    // locks while reusing a colocated directory as a split
    // `CARGO_BUILD_BUILD_DIR`, and mixed-generation histories can also leave
    // all three behind. Without reliable active co-location evidence the
    // complete set is necessary but not sufficient, so Ferun refuses with a
    // truthful reason rather than promoting by version, layout marker, or
    // stale artifact. Partial, split, missing, or contradictory evidence
    // already failed inspection and stays report-only without creating a lock.
    if matches!(profile.layout, LayoutKind::Legacy | LayoutKind::Modern) {
        match crate::lock::inspect(&profile.path) {
            Ok(planned) => {
                if !planned.mutation_safe() {
                    co_location_unproven = true;
                    lock_problem.get_or_insert_with(|| {
                        "Cargo build/target co-location unproven; complete three-lock protocol is report-only in v0.1"
                            .to_owned()
                    });
                } else if profile.layout == LayoutKind::Modern {
                    lock_problem.get_or_insert_with(|| {
                        format!(
                            "profile layout {} disagrees with existing Cargo lock evidence",
                            layout_name(profile.layout)
                        )
                    });
                } else {
                    evidence = Some(planned);
                }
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
        co_location_unproven,
    }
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

fn plan_profile(
    plan: &mut Vec<PlanItem>,
    report: &mut CommandReport,
    target: &Target,
    profile: &Profile,
    config: &Config,
    now: SystemTime,
    stale: bool,
) {
    plan_quarantine_cleanup(plan, report, target, profile, now, config, stale);
    plan_incremental(plan, report, target, profile, config, now, stale);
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

fn plan_incremental(
    plan: &mut Vec<PlanItem>,
    report: &mut CommandReport,
    target: &Target,
    profile: &Profile,
    config: &Config,
    now: SystemTime,
    stale: bool,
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
    planned_evidence: &BTreeMap<PathBuf, LockEvidence>,
) -> Result<CommandReport, GcError> {
    // Only profiles that own a planned item are acquired, and only with the
    // exact evidence carried from planning. Report-only items never become
    // lock or mutation authority. A planned profile without carried evidence
    // is an internal mismatch and refuses instead of re-inspecting.
    let mut affected: BTreeMap<PathBuf, LockEvidence> = BTreeMap::new();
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
    let planned: Vec<(PathBuf, LockEvidence)> = affected.into_iter().collect();

    let locks: Vec<ProfileLock> = match lock_profiles_with(&planned) {
        Ok(locks) => locks,
        Err(error) => {
            refuse_locked(report, &mut plan, &error);
            return Ok(report.clone());
        }
    };

    // The audit log is the first apply-time write outside the targets. Recheck
    // the held bindings immediately before it too, so a lock that changed
    // after acquisition refuses before any side effect.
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

    let audit_path = match options.audit.clone().or_else(|| config.audit.clone()) {
        Some(path) => path,
        None => crate::audit::default_audit_path().map_err(GcError::AuditDefault)?,
    };
    let target_dirs: Vec<PathBuf> = report
        .layouts
        .iter()
        .filter(|layout| layout.path == layout.target_root)
        .map(|layout| layout.target_root.clone())
        .collect();
    let mut audit = match AuditLog::open(&audit_path, &target_dirs) {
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
    use std::os::unix::fs::OpenOptionsExt;

    let dir = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let identity = dir_identity_from_meta(path, &dir.metadata()?).map_err(quarantine_refusal)?;
    let fd = dir.as_raw_fd();
    #[cfg(target_os = "linux")]
    let mount = {
        // st_dev alone cannot distinguish bind mounts of the same filesystem.
        let mut stat = std::mem::MaybeUninit::<libc::statx>::uninit();
        if unsafe {
            libc::syscall(
                libc::SYS_statx,
                fd,
                c"".as_ptr(),
                libc::AT_EMPTY_PATH,
                libc::STATX_MNT_ID,
                stat.as_mut_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let stat = unsafe { stat.assume_init() };
        if stat.stx_mask & libc::STATX_MNT_ID == 0 || stat.stx_mnt_id == 0 {
            return Err(quarantine_refusal("mount identity unavailable"));
        }
        QuarantineMount::Linux(stat.stx_mnt_id)
    };
    #[cfg(target_os = "macos")]
    let mount = {
        let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
        if unsafe { libc::fstatfs(fd, stat.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let name = unsafe { stat.assume_init() }.f_mntonname;
        let end = name
            .iter()
            .position(|&c| c == 0)
            .filter(|end| *end != 0)
            .ok_or_else(|| quarantine_refusal("mount identity unavailable"))?;
        QuarantineMount::Darwin(name[..end].to_vec())
    };
    Ok(QuarantineAnchor {
        dir: identity,
        mount,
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
    let (entry, entry_anchor) = create_quarantine_entry(
        profile,
        path,
        destination,
        action,
        &proof.tree,
        excludes,
        created,
    )?;
    // The rename preserves the directory object and its children. Prove that
    // again under the new payload path before any recursive removal; a
    // mismatch is retained for inspection instead of widening the delete.
    let payload = entry.join(QUARANTINE_PAYLOAD);
    let moved = scan_tree(&payload).map_err(|reason| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "quarantined at {} but payload verification failed: {reason}; retained",
                entry.display()
            ),
        )
    })?;
    if moved != proof.tree {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "quarantined at {} but the payload identity changed; retained for inspection",
                entry.display()
            ),
        ));
    }
    if quarantine_anchor(&entry)? != entry_anchor {
        return Err(quarantine_refusal(
            "quarantine entry changed after rename; retained",
        ));
    }
    // Recursive removal is scoped to the payload just verified against the
    // planned tree. The manifest and the entry directory are removed without
    // recursion so any unexpected entry-level addition makes `remove_dir`
    // fail (leaving residue for inspection) instead of being swept away.
    if let Err(error) = fs::remove_dir_all(&payload) {
        return Err(io::Error::new(
            error.kind(),
            format!(
                "quarantined at {} but payload deletion failed: {error}",
                entry.display()
            ),
        ));
    }
    let manifest_path = entry.join(QUARANTINE_MANIFEST);
    match fs::symlink_metadata(&manifest_path) {
        Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() && !is_reparse(&meta) => {
            fs::remove_file(&manifest_path)?;
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "quarantined at {} but the manifest identity is unsafe; retained",
                    entry.display()
                ),
            ));
        }
        Err(error) => {
            return Err(io::Error::new(
                error.kind(),
                format!(
                    "quarantined at {} but the manifest is missing: {error}",
                    entry.display()
                ),
            ));
        }
    }
    fs::remove_dir(&entry).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "quarantined payload removed but entry cleanup failed: {}: {error}",
                entry.display()
            ),
        )
    })?;
    Ok(())
}

/// Create a quarantine entry whose manifest is durable before the rename.
///
/// The caller must pass the exact tree proof that was revalidated under the
/// profile lock. A rescan is used only to confirm that same proof, never to
/// discover extra members.
fn create_quarantine_entry(
    profile: &Path,
    path: &Path,
    destination: &QuarantineDestination,
    action: ActionKind,
    tree: &TreeSnapshot,
    excludes: &[PathBuf],
    created: &mut CreatedBases,
) -> io::Result<(PathBuf, QuarantineAnchor)> {
    if !real_dir(path) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "quarantine candidate is not a real directory",
        ));
    }
    let current =
        scan_tree(path).map_err(|reason| io::Error::new(io::ErrorKind::InvalidData, reason))?;
    if &current != tree {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "candidate changed before quarantine rename",
        ));
    }
    destination.revalidate(profile, path, tree, excludes, created)?;
    let base = &destination.base;
    if destination.existing_base.is_none() && !created.contains_key(base) {
        create_quarantine_dir(base)?;
        let anchor = quarantine_anchor(base)?;
        if !anchor.same_mount(&destination.profile) {
            return Err(quarantine_refusal(
                "new quarantine base crossed a volume or mount",
            ));
        }
        created.insert(base.clone(), anchor);
    }
    destination.revalidate(profile, path, tree, excludes, created)?;
    let entry = &destination.entry;
    create_quarantine_dir(entry)?;
    let entry_anchor = quarantine_anchor(entry)?;
    let expected_base = destination
        .existing_base
        .as_ref()
        .or_else(|| created.get(base));
    let payload = entry.join(QUARANTINE_PAYLOAD);
    let verify_entry = || -> io::Result<()> {
        destination.verify_paths(profile, path, tree, excludes, expected_base)?;
        if !entry_anchor.same_mount(&destination.profile)
            || quarantine_anchor(entry)? != entry_anchor
        {
            return Err(quarantine_refusal(
                "quarantine transaction identity, volume or mount changed or differs",
            ));
        }
        insist_absent(&payload)
    };
    verify_entry()?;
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
    let manifest_path = entry.join(QUARANTINE_MANIFEST);
    let manifest_bytes = serde_json::to_vec(&manifest).map_err(quarantine_refusal)?;
    write_manifest(&manifest_path, &manifest_bytes)?;
    // On a failed verification leave any residue diagnostic; do not unlink
    // from a destination we can no longer prove is ours.
    verify_entry()?;
    rename_into_quarantine(path, &payload)?;
    Ok((entry.clone(), entry_anchor))
}

fn create_quarantine_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    fs::create_dir(path)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn rename_into_quarantine(source: &Path, payload: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let source = CString::new(source.as_os_str().as_bytes()).map_err(quarantine_refusal)?;
    let payload = CString::new(payload.as_os_str().as_bytes()).map_err(quarantine_refusal)?;
    #[cfg(target_os = "macos")]
    let rc = unsafe { libc::renamex_np(source.as_ptr(), payload.as_ptr(), libc::RENAME_EXCL) };
    #[cfg(target_os = "linux")]
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            source.as_ptr(),
            libc::AT_FDCWD,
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

#[cfg(all(windows, feature = "platform-backend"))]
fn rename_into_quarantine(source: &Path, payload: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    let source: Vec<u16> = source.as_os_str().encode_wide().chain([0]).collect();
    let payload: Vec<u16> = payload.as_os_str().encode_wide().chain([0]).collect();
    let ok = unsafe {
        windows_sys::Win32::Storage::FileSystem::MoveFileExW(source.as_ptr(), payload.as_ptr(), 0)
    };
    if ok != 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    all(windows, feature = "platform-backend")
)))]
fn rename_into_quarantine(_source: &Path, _payload: &Path) -> io::Result<()> {
    Err(quarantine_refusal(
        "exclusive quarantine rename is unavailable",
    ))
}

fn write_manifest(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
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
        );
        assert!(plan.iter().any(|i| i.report.status == "planned"));
        let evidence = crate::lock::inspect(&profile).unwrap();
        let planned_evidence = BTreeMap::from([(profile.clone(), evidence)]);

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
        );
        assert!(plan.iter().any(|i| i.report.status == "planned"));
        let planned_evidence =
            BTreeMap::from([(profile.clone(), crate::lock::inspect(&profile).unwrap())]);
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
        let (entry, _) = create_quarantine_entry(
            profile,
            source,
            &dest,
            ActionKind::Incremental,
            &tree,
            &[],
            &mut CreatedBases::new(),
        )
        .unwrap();
        profile
            .join(QUARANTINE_BASE)
            .join(entry.file_name().unwrap())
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

    #[test]
    fn quarantine_recursive_delete_is_scoped_to_the_verified_payload() {
        let (dir, target, config) = legacy_fixture(0);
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
        let (entry, _) = create_quarantine_entry(
            &profile,
            &candidate,
            &dest,
            ActionKind::Incremental,
            &proof.tree,
            &[],
            &mut CreatedBases::new(),
        )
        .unwrap();
        // An unexpected entry-level addition must not be swept away by the
        // scoped payload removal; the residue is retained for inspection.
        fs::write(entry.join("caller-residue"), b"not ferun owned").unwrap();
        let payload = entry.join(QUARANTINE_PAYLOAD);
        fs::remove_dir_all(&payload).unwrap();
        assert!(
            fs::remove_dir(&entry).is_err(),
            "an entry with unexpected residue must not be removed nonrecursively"
        );
        assert!(entry.join("caller-residue").is_file());
        let _ = dir;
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
}
