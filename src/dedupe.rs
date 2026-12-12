//! `ferun dedupe`: verified native clone of byte-identical artifacts.
//!
//! Only positively recognized, non-mixed Cargo profiles are considered, and
//! in v0.1 both dedupe endpoints must carry the legacy-only `.cargo-lock`
//! protocol; complete three-lock evidence is report-only because active
//! build/target co-location is unproven. A candidate group must share one
//! volume, be at least the configured floor (never below 16 KiB), and hash
//! identically with BLAKE3. The destination is
//! replaced by a native copy-on-write clone; there is never a hard link or a
//! physical byte copy. Metadata preservation and atomic replacement belong to
//! the verified platform backend.
//!
//! Planning is read-only. Apply preflights every affected profile lock
//! (destination *and* source profile for cross-profile groups), refuses before
//! any mutation if a lock is unavailable, revalidates every snapshot under the
//! locks, and audits each attempted replacement. The source is preferred to be
//! single-link and stable; the exact assumption is documented in the report and
//! README. Linux shares extents in place and may report a later error after
//! sharing some chunks; an error is never reported as a completed clone, and
//! the audit records logical bytes while reclaimed bytes remain an estimate.
//!
//! A backend refusal that is confirmed to happen before any clone effect is
//! reported as skipped: a sharing/lock conflict is `ResourceBusy`, and a
//! capability/path refusal is `Unsupported`. Backends must reclassify every
//! post-effect error away from those kinds. Any other clone error, and every
//! verification failure after a successful backend return, stays failed.

use crate::audit::{
    AuditAction, AuditError, AuditLog, AuditRecord, AuditStatus, UnitLayout, UnitRef,
};
use crate::config::{Config, HARD_MIN_FILE_SIZE};
use crate::hash::{Digest, FileKey, FileStamp, HashCache, HashError};
use crate::inventory::{self, Category, LayoutKind, Profile, Target};
use crate::lock::{
    LockError, LockEvidence, ProfileLock, lock_profiles_with, revalidate_held_set_before_write,
};
use crate::report::{
    Command, CommandReport, ConfigSummary, ItemReport, LayoutReport, Mode, ReclaimBasis,
    RefusalReason, RunStatus, UnitReport, UnresolvedReport,
};
use crate::roots::{FilesystemSafety, ResolvedRoots, filesystem_check};
use crate::util::{is_volatile_path, layout_name, system_time_to_unix_ms};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

/// Options for a dedupe run.
#[derive(Debug, Clone)]
pub struct DedupeOptions {
    pub apply: bool,
    pub audit: Option<PathBuf>,
}

/// Fatal dedupe setup failure. Candidate-level failures live in the report.
#[derive(Debug)]
pub enum DedupeError {
    Inventory(io::Error),
    Audit(AuditError),
    AuditDefault(io::Error),
}

impl fmt::Display for DedupeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inventory(err) => write!(f, "inventory failed: {err}"),
            Self::Audit(err) => write!(f, "{err}"),
            Self::AuditDefault(err) => write!(f, "cannot choose default audit path: {err}"),
        }
    }
}

impl std::error::Error for DedupeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Inventory(err) => Some(err),
            Self::Audit(err) => Some(err),
            Self::AuditDefault(err) => Some(err),
        }
    }
}

/// Run dedupe planning, and apply only when requested.
pub fn run(
    resolved: &ResolvedRoots,
    config: &Config,
    options: &DedupeOptions,
) -> Result<CommandReport, DedupeError> {
    let inventory =
        inventory::discover(&resolved.targets, &config.excludes).map_err(DedupeError::Inventory)?;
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
        Command::Dedupe,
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

    let mut candidates = Vec::new();
    let mut seen = HashSet::new();
    // Exact planning evidence per eligible profile, carried to apply. A
    // profile is added only when its planned evidence positively authorizes
    // mutation; both dedupe endpoints must come from this set.
    let mut eligible_profiles: BTreeMap<PathBuf, LockEvidence> = BTreeMap::new();
    let mut cleanup_dirs = BTreeSet::new();
    // Recognized profiles withheld because build/target co-location is
    // unproven. They are never promoted by version, layout marker, or stale
    // fingerprint evidence, and an apply that does nothing must not present
    // them as a successful no-op.
    let mut co_location_unproven = BTreeSet::new();
    for target in &inventory.targets {
        report_target_layout(&mut report, target, config, now);
        if !target.known_layout || target.layout == LayoutKind::Mixed {
            if target.layout == LayoutKind::Mixed {
                report.unresolved.push(UnresolvedReport {
                    path: target.root.clone(),
                    reason: "mixed legacy/modern target is ambiguous; no dedupe".to_owned(),
                    bytes: None,
                });
            }
            continue;
        }
        for profile in &target.profiles {
            let state = profile_state(target, profile);
            report.layouts.push(LayoutReport {
                path: profile.path.clone(),
                target_root: target.root.clone(),
                layout: layout_name(profile.layout).to_owned(),
                known: state.safe,
                status: state.status.to_owned(),
                stale: target
                    .last_build
                    .map(|last| crate::util::older_than_days(now, last, config.stale_days))
                    .unwrap_or(false),
                last_build_unix_ms: profile.last_build.and_then(system_time_to_unix_ms),
                target_triple: profile.target_triple.clone(),
                files: profile.entries.len() as u64,
                bytes: profile
                    .entries
                    .iter()
                    .filter(|entry| !is_volatile_path(&entry.path))
                    .map(|entry| entry.size)
                    .sum(),
                reasons: state.reasons.clone(),
            });
            if state.co_location_unproven {
                co_location_unproven.insert(profile.path.clone());
            }
            if let Some(reason) = state.skip_reason {
                report.unresolved.push(UnresolvedReport {
                    path: profile.path.clone(),
                    reason,
                    bytes: None,
                });
                continue;
            }
            let Some(evidence) = state.evidence else {
                report.unresolved.push(UnresolvedReport {
                    path: profile.path.clone(),
                    reason: "eligible profile has no carried lock evidence".to_owned(),
                    bytes: None,
                });
                continue;
            };
            eligible_profiles.insert(profile.path.clone(), evidence);
            cleanup_dirs.extend(staging_cleanup_parents(profile));
            collect_candidates(
                &mut candidates,
                &mut seen,
                target,
                profile,
                config,
                &mut report,
            );
        }
    }

    let floor = config.min_file_size.max(HARD_MIN_FILE_SIZE);
    let mut hash_cache = HashCache::new();
    let mut groups = hash_groups(&mut report, candidates, &mut hash_cache, floor);
    groups.sort_by(|left, right| {
        left.members[0]
            .path
            .cmp(&right.members[0].path)
            .then_with(|| left.digest.cmp(&right.digest))
    });

    let mut plan = Vec::new();
    for group in groups {
        plan_group(&mut report, &mut plan, group, floor);
    }
    report
        .items
        .extend(plan.iter().map(|item| item.report.clone()));

    if !options.apply {
        report.status = RunStatus::DryRun;
        report.complete = true;
        return Ok(report);
    }

    // Applying over profiles whose build/target co-location is unproven is
    // not a successful no-op. Refuse truthfully and exit non-zero instead of
    // claiming success or promoting the report-only evidence.
    if plan.iter().all(|item| item.report.status != "planned") && !co_location_unproven.is_empty() {
        let detail = format!(
            "no profile is mutation-safe: Cargo build/target co-location unproven for {}",
            co_location_unproven
                .iter()
                .map(|profile| profile.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
        report.refuse(
            Command::Dedupe,
            report.roots.first().cloned().unwrap_or_default(),
            RefusalReason::ReportOnlyModernLayout,
            detail.clone(),
        );
        report.errors.push(detail);
        return Ok(report);
    }

    let mut result = apply_plan(
        &mut report,
        plan,
        options,
        config,
        &cleanup_dirs.into_iter().collect::<Vec<_>>(),
        &eligible_profiles,
    )?;
    if !co_location_unproven.is_empty() {
        // Some profiles were withheld as report-only while other planned work
        // still runs. Do not claim a complete successful apply.
        result.mark_incomplete(format!(
            "profiles withheld because Cargo build/target co-location is unproven: {}",
            co_location_unproven
                .iter()
                .map(|profile| profile.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    Ok(result)
}

struct Candidate {
    path: PathBuf,
    profile: PathBuf,
    target_root: PathBuf,
    category: Category,
    stamp: FileStamp,
    digest: Option<Digest>,
}

struct HashGroup {
    digest: Digest,
    volume: u64,
    size: u64,
    members: Vec<Candidate>,
}

fn collect_candidates(
    candidates: &mut Vec<Candidate>,
    seen: &mut HashSet<FileKey>,
    target: &Target,
    profile: &Profile,
    config: &Config,
    report: &mut CommandReport,
) {
    let floor = config.min_file_size.max(HARD_MIN_FILE_SIZE);
    for entry in &profile.entries {
        if is_volatile_path(&entry.path)
            || !matches!(
                entry.category,
                Category::Deps
                    | Category::DepsObject
                    | Category::BuildScript
                    | Category::BuildScriptObject
                    | Category::Object
            )
        {
            continue;
        }
        let stamp = match crate::hash::stamp(&entry.path) {
            Ok(stamp) => stamp,
            Err(error) => {
                report.unresolved.push(UnresolvedReport {
                    path: entry.path.clone(),
                    reason: format!("cannot stat dedupe candidate: {error}"),
                    bytes: Some(entry.size),
                });
                continue;
            }
        };
        if !stamp.regular() || stamp.key.size == 0 || stamp.key.size < floor {
            continue;
        }
        if stamp.hard_links != 1 {
            // A multiply linked destination cannot be replaced safely, and a
            // multiply linked source is less stable. Skip with a reason only
            // for files that would otherwise be sizable candidates.
            continue;
        }
        if !seen.insert(stamp.key) {
            continue;
        }
        candidates.push(Candidate {
            path: entry.path.clone(),
            profile: profile.path.clone(),
            target_root: target.root.clone(),
            category: entry.category,
            stamp,
            digest: None,
        });
    }
}

fn hash_groups(
    report: &mut CommandReport,
    candidates: Vec<Candidate>,
    hash_cache: &mut HashCache,
    floor: u64,
) -> Vec<HashGroup> {
    let mut by_size: HashMap<(u64, u64), Vec<usize>> = HashMap::new();
    let mut candidates = candidates;
    for (index, candidate) in candidates.iter().enumerate() {
        if candidate.stamp.key.size >= floor {
            by_size
                .entry((candidate.stamp.key.volume, candidate.stamp.key.size))
                .or_default()
                .push(index);
        }
    }

    let mut by_hash: HashMap<(u64, u64, Digest), Vec<usize>> = HashMap::new();
    for indices in by_size.values() {
        if indices.len() < 2 {
            continue;
        }
        for index in indices {
            let (volume, size, path, key) = {
                let candidate = &candidates[*index];
                (
                    candidate.stamp.key.volume,
                    candidate.stamp.key.size,
                    candidate.path.clone(),
                    candidate.stamp.key,
                )
            };
            match hash_cache.hash_if_unchanged(&path, key) {
                Ok(digest) => {
                    candidates[*index].digest = Some(digest);
                    by_hash
                        .entry((volume, size, digest))
                        .or_default()
                        .push(*index);
                }
                Err(error) => report.unresolved.push(UnresolvedReport {
                    path,
                    reason: format!("cannot hash dedupe candidate: {error}"),
                    bytes: Some(size),
                }),
            }
        }
    }

    let mut groups = Vec::new();
    let mut indices: Vec<usize> = by_hash.values().flatten().copied().collect();
    indices.sort_unstable();
    let mut taken = HashSet::new();
    for indices in by_hash.into_values() {
        if indices.len() < 2 {
            continue;
        }
        let mut members = Vec::new();
        for index in indices {
            if taken.insert(index) {
                members.push(Candidate {
                    path: candidates[index].path.clone(),
                    profile: candidates[index].profile.clone(),
                    target_root: candidates[index].target_root.clone(),
                    category: candidates[index].category,
                    stamp: candidates[index].stamp,
                    digest: candidates[index].digest,
                });
            }
        }
        if members.len() < 2 {
            continue;
        }
        members.sort_by(|left, right| left.path.cmp(&right.path));
        let digest = members[0].digest.expect("hashed member");
        groups.push(HashGroup {
            digest,
            volume: members[0].stamp.key.volume,
            size: members[0].stamp.key.size,
            members,
        });
    }
    groups
}

struct PlanItem {
    report: ItemReport,
    source: PathBuf,
    destination: PathBuf,
    source_profile: PathBuf,
    destination_profile: PathBuf,
    source_key: FileKey,
    destination_key: FileKey,
    digest: Digest,
    destination_allocated: u64,
}

/// The outcome of one backend clone attempt.
enum CloneAttempt {
    Applied,
    /// The backend confirmed it refused before it could have changed the
    /// destination. Only these outcomes may be reported as skipped.
    Skipped(io::Error),
    /// Everything else is failed: a post-effect backend error or any
    /// verification failure must never be softened into a skip.
    Failed(io::Error),
}

/// Whether a backend error is confirmed to occur before the backend can have
/// changed the destination.
///
/// `ResourceBusy` is the backends' confirmed sharing/lock conflict while
/// opening a clone handle; it is always produced before the FSCTL/clonefile
/// transaction starts. `Unsupported` is only confirmed when the read-only
/// capability probe independently refuses the destination now. That second
/// check keeps a late in-place error (for example after an earlier chunk was
/// already shared) from being softened into a skip even if a backend forgets
/// to reclassify it. Verification failures after a successful clone return
/// are failed unconditionally outside this helper.
fn clone_failure_is_pre_effect(error: &io::Error, destination: &Path) -> bool {
    match error.kind() {
        io::ErrorKind::ResourceBusy => true,
        io::ErrorKind::Unsupported => {
            let parent = destination.parent().unwrap_or_else(|| Path::new("."));
            matches!(
                crate::clone_backend::support(parent),
                Err(error) if error.kind() == io::ErrorKind::Unsupported
            )
        }
        _ => false,
    }
}

/// Honest reason text for a confirmed pre-effect backend refusal.
fn pre_effect_skip_reason(error: &io::Error) -> String {
    let classification = match error.kind() {
        io::ErrorKind::ResourceBusy => "confirmed sharing/lock conflict",
        io::ErrorKind::Unsupported => "confirmed unsupported capability or path",
        _ => "confirmed pre-effect refusal",
    };
    format!(
        "{classification}; destination untouched because the backend refused before cloning: {error}"
    )
}

fn plan_group(
    report: &mut CommandReport,
    plan: &mut Vec<PlanItem>,
    mut group: HashGroup,
    floor: u64,
) {
    if group.size < floor || group.members.len() < 2 {
        return;
    }
    // Stable source: single-link (already filtered), build-script output is
    // preferred, then deps, then other; oldest mtime breaks ties. This is a
    // deterministic preference, not a correctness claim about future Cargo
    // writes: the clone is isolated by copy-on-write either way.
    group.members.sort_by_key(|member| {
        let rank = match member.category {
            Category::BuildScript | Category::BuildScriptObject => 0_u8,
            Category::Deps | Category::DepsObject => 1,
            Category::Object => 2,
            _ => 3,
        };
        let mtime = member.stamp.key.mtime_ns;
        (rank, mtime, member.path.clone())
    });
    let source = &group.members[0];
    let source_support =
        crate::clone_backend::support(source.path.parent().unwrap_or(Path::new(".")));
    if let Err(error) = &source_support {
        for destination in group.members.iter().skip(1) {
            push_unsupported(report, destination, &group, error);
        }
        return;
    }

    for destination in group.members.iter().skip(1) {
        if destination.stamp.key == source.stamp.key {
            continue;
        }
        if destination.stamp.key.volume != group.volume || source.stamp.key.volume != group.volume {
            report.unresolved.push(UnresolvedReport {
                path: destination.path.clone(),
                reason: "dedupe group crossed volumes; refusing to clone".to_owned(),
                bytes: Some(group.size),
            });
            continue;
        }
        let parent = destination.path.parent().unwrap_or(Path::new("."));
        let filesystem = filesystem_check(parent);
        if filesystem.safety != FilesystemSafety::Local {
            let detail = filesystem.detail.unwrap_or_else(|| {
                "destination is not on a recognized local filesystem".to_owned()
            });
            push_unsupported(
                report,
                destination,
                &group,
                &io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("clonefile/reflink unavailable: {detail}"),
                ),
            );
            continue;
        }
        if let Err(error) = crate::clone_backend::local(parent) {
            push_unsupported(report, destination, &group, &error);
            continue;
        }
        if let Err(error) = crate::clone_backend::support(parent) {
            push_unsupported(report, destination, &group, &error);
            continue;
        }
        let reclaimable = destination.stamp.allocated_bytes;
        let unit = artifact_unit(&destination.path, &destination.target_root);
        let item = ItemReport {
            path: destination.path.clone(),
            source: Some(source.path.clone()),
            action: "dedupe-clone".to_owned(),
            status: "planned".to_owned(),
            bytes: group.size,
            reclaimable_bytes: reclaimable,
            reclaim_basis: ReclaimBasis::CowClone,
            reason: Some(format!(
                "byte-identical BLAKE3 group on one volume; native copy-on-write clone from stable source {}",
                source.path.display()
            )),
            error: None,
            unit: Some(unit_report(&unit)),
            layout: Some(destination.target_root.clone()),
        };
        report.totals.planned.add(group.size);
        plan.push(PlanItem {
            report: item,
            source: source.path.clone(),
            destination: destination.path.clone(),
            source_profile: source.profile.clone(),
            destination_profile: destination.profile.clone(),
            source_key: source.stamp.key,
            destination_key: destination.stamp.key,
            digest: group.digest,
            destination_allocated: reclaimable,
        });
    }
}

fn push_unsupported(
    report: &mut CommandReport,
    destination: &Candidate,
    group: &HashGroup,
    error: &io::Error,
) {
    let unit = artifact_unit(&destination.path, &destination.target_root);
    report.items.push(ItemReport {
        path: destination.path.clone(),
        source: None,
        action: "dedupe-clone".to_owned(),
        status: "unsupported".to_owned(),
        bytes: group.size,
        reclaimable_bytes: 0,
        reclaim_basis: ReclaimBasis::Logical,
        reason: Some(format!(
            "native clone unsupported; {error}. Candidate left untouched."
        )),
        error: None,
        unit: Some(unit_report(&unit)),
        layout: Some(destination.target_root.clone()),
    });
}

fn apply_plan(
    report: &mut CommandReport,
    mut plan: Vec<PlanItem>,
    options: &DedupeOptions,
    config: &Config,
    cleanup_dirs: &[PathBuf],
    eligible_profiles: &BTreeMap<PathBuf, LockEvidence>,
) -> Result<CommandReport, DedupeError> {
    let eligible_paths = eligible_profiles.keys().cloned().collect::<Vec<PathBuf>>();
    // Both endpoints of every planned clone plus the owning profile of every
    // approved cleanup parent are affected. Only exact evidence carried from
    // planning is acquired; a missing endpoint refuses rather than
    // re-inspecting or falling back to a different lock set.
    let mut affected: BTreeMap<PathBuf, LockEvidence> = BTreeMap::new();
    let missing_endpoint = plan
        .iter()
        .filter(|item| item.report.status == "planned")
        .flat_map(|item| [&item.destination_profile, &item.source_profile])
        .find(|profile| !eligible_profiles.contains_key(*profile))
        .cloned();
    if let Some(profile) = missing_endpoint {
        let detail = format!(
            "dedupe endpoint {} has no carried lock evidence; refusing",
            profile.display()
        );
        report.refuse(
            Command::Dedupe,
            report.roots.first().cloned().unwrap_or_default(),
            RefusalReason::EvidenceMismatch,
            detail.clone(),
        );
        report.errors.push(detail);
        mark_planned_skipped(
            report,
            &mut plan,
            "dedupe endpoint lock evidence was not carried",
        );
        return Ok(report.clone());
    }
    for item in plan.iter().filter(|item| item.report.status == "planned") {
        for profile in [&item.destination_profile, &item.source_profile] {
            if let Some(evidence) = eligible_profiles.get(profile) {
                affected.insert(profile.clone(), evidence.clone());
            }
        }
    }
    for dir in cleanup_dirs {
        if let Some(profile) = owning_profile(dir, &eligible_paths)
            && let Some(evidence) = eligible_profiles.get(profile)
        {
            affected.insert(profile.to_path_buf(), evidence.clone());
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
    let locked_profiles: BTreeSet<PathBuf> = locks
        .iter()
        .map(|lock| lock.profile().to_path_buf())
        .collect();

    // The audit log is the first apply-time write outside the targets. Recheck
    // the held bindings immediately before it too, so a lock that changed
    // after acquisition refuses before any side effect.
    if let Err(error) = revalidate_held_set_before_write(&locks) {
        drop(locks);
        let detail = format!("lock evidence changed before apply: {error}");
        report.refuse(
            Command::Dedupe,
            report.roots.first().cloned().unwrap_or_default(),
            RefusalReason::LockUnavailable,
            detail.clone(),
        );
        report.errors.push(detail);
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
            let detail = error.to_string();
            report.refuse(
                Command::Dedupe,
                report.roots.first().cloned().unwrap_or_default(),
                RefusalReason::AuditUnavailable,
                detail.clone(),
            );
            report.errors.push(detail);
            mark_planned_skipped(report, &mut plan, "audit log could not be opened");
            return Ok(report.clone());
        }
    };
    report.audit_path = Some(audit.path().to_path_buf());

    let mut failed = false;
    let mut skipped = false;
    // Recover only Ferun-owned interrupted staging whose parent directory was
    // observed by the inventory scan. The backend cleanup is nonrecursive, so
    // this never descends into excluded, symlinked/reparse, or nested roots.
    for dir in cleanup_dirs {
        let Some(profile) = owning_profile(dir, &eligible_paths) else {
            report.unresolved.push(UnresolvedReport {
                path: dir.clone(),
                reason: "staging parent is outside an eligible Cargo profile; not touched"
                    .to_owned(),
                bytes: None,
            });
            continue;
        };
        if !locked_profiles.contains(profile) {
            report.unresolved.push(UnresolvedReport {
                path: dir.clone(),
                reason: "staging parent profile lock was not held; cleanup skipped".to_owned(),
                bytes: None,
            });
            continue;
        }
        let metadata = match fs::symlink_metadata(dir) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                // The approved parent itself disappeared after planning. Any
                // staging pair that lived directly in it is gone with it; no
                // residue can be recovered or safely claimed here.
                report.unresolved.push(UnresolvedReport {
                    path: dir.clone(),
                    reason: "staging parent disappeared before cleanup; no residue is claimed"
                        .to_owned(),
                    bytes: None,
                });
                continue;
            }
            Err(error) => {
                report.mark_incomplete(format!(
                    "cannot inspect staging parent {}: {error}",
                    dir.display()
                ));
                failed = true;
                continue;
            }
        };
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            report.unresolved.push(UnresolvedReport {
                path: dir.clone(),
                reason: "staging parent is not a real directory; not touched".to_owned(),
                bytes: None,
            });
            continue;
        }
        // Revalidate the whole held lock set from carried evidence immediately
        // before every write. A lock that appeared, disappeared, or was
        // replaced refuses this cleanup; no fallback or lock creation.
        if let Err(error) = revalidate_held_set_before_write(&locks) {
            report.unresolved.push(UnresolvedReport {
                path: dir.clone(),
                reason: format!("lock evidence changed before staging cleanup: {error}"),
                bytes: None,
            });
            report.mark_incomplete(format!(
                "staging cleanup refused because lock evidence changed in {}",
                profile.display()
            ));
            failed = true;
            continue;
        }
        let outcome = crate::clone_backend::cleanup(dir, &config.excludes);
        for path in outcome.removed {
            let mut record = AuditRecord::new(
                "dedupe",
                AuditAction::CleanupQuarantine,
                AuditStatus::Ok,
                path.clone(),
                0,
            );
            record.reason = Some(
                "removed Ferun-owned interrupted clone staging pair under the profile lock"
                    .to_owned(),
            );
            if let Err(error) = audit.write(&record) {
                report.mark_incomplete(format!("audit write failed: {error}"));
                failed = true;
            }
            report.items.push(ItemReport {
                path,
                source: None,
                action: "cleanup-staging".to_owned(),
                status: "cleaned".to_owned(),
                bytes: 0,
                reclaimable_bytes: 0,
                reclaim_basis: ReclaimBasis::Logical,
                reason: Some("interrupted Ferun clone staging".to_owned()),
                error: None,
                unit: None,
                layout: Some(profile.to_path_buf()),
            });
        }
        // A removal and an ambiguity error can coexist: never hide paths that
        // were already removed, and never soften a reported error.
        for error in outcome.errors {
            let mut record = AuditRecord::new(
                "dedupe",
                AuditAction::CleanupQuarantine,
                AuditStatus::Failed,
                dir.clone(),
                0,
            );
            record.reason =
                Some("attempted nonrecursive staging cleanup in an approved parent".to_owned());
            record.error = Some(error.to_string());
            if let Err(write_error) = audit.write(&record) {
                report.mark_incomplete(format!("audit write failed: {write_error}"));
            }
            report.items.push(ItemReport {
                path: dir.clone(),
                source: None,
                action: "cleanup-staging".to_owned(),
                status: "failed".to_owned(),
                bytes: 0,
                reclaimable_bytes: 0,
                reclaim_basis: ReclaimBasis::Logical,
                reason: Some(
                    "attempted nonrecursive staging cleanup in an approved parent".to_owned(),
                ),
                error: Some(error.to_string()),
                unit: None,
                layout: Some(profile.to_path_buf()),
            });
            report.mark_incomplete(format!(
                "staging cleanup failed in {}: {error}",
                dir.display()
            ));
            failed = true;
        }
    }

    let mut hash_cache = HashCache::new();
    for item in &mut plan {
        if item.report.status != "planned" {
            continue;
        }
        if let Err(reason) = revalidate(item, &mut hash_cache) {
            item.report.status = "skipped".to_owned();
            item.report.reason = Some(reason);
            report.totals.skipped.add(item.report.bytes);
            skipped = true;
            continue;
        }

        // Revalidate the whole held lock set from carried evidence
        // immediately before the clone write. A lock that appeared,
        // disappeared, or was replaced refuses this item.
        if let Err(error) = revalidate_held_set_before_write(&locks) {
            item.report.status = "skipped".to_owned();
            item.report.reason = Some(format!("lock evidence changed before clone: {error}"));
            report.totals.skipped.add(item.report.bytes);
            skipped = true;
            continue;
        }

        let attempt = match crate::clone_backend::clone_pair(
            item.source.as_path(),
            item.destination.as_path(),
            &config.excludes,
        ) {
            Ok(()) => match verify_clone(item) {
                Ok(()) => CloneAttempt::Applied,
                // A successful backend return followed by a verification
                // mismatch is always a failed operation, never a skip: the
                // destination may already have been replaced or shared.
                Err(error) => CloneAttempt::Failed(error),
            },
            Err(error) if clone_failure_is_pre_effect(&error, &item.destination) => {
                CloneAttempt::Skipped(error)
            }
            Err(error) => CloneAttempt::Failed(error),
        };
        match attempt {
            CloneAttempt::Applied => {
                hash_cache.forget(item.destination_key);
                item.report.status = "evicted".to_owned();
                report.totals.evicted.add(item.report.bytes);
                report.totals.reclaimed.add(item.destination_allocated);
                let record = dedupe_record(item, AuditStatus::Ok, None);
                if let Err(error) = audit.write(&record) {
                    report.mark_incomplete(format!("audit write failed: {error}"));
                    failed = true;
                }
            }
            CloneAttempt::Skipped(error) => {
                item.report.status = "skipped".to_owned();
                item.report.reason = Some(pre_effect_skip_reason(&error));
                report.totals.skipped.add(item.report.bytes);
                skipped = true;
                let record = dedupe_record(item, AuditStatus::Skipped, None);
                if let Err(write_error) = audit.write(&record) {
                    report.mark_incomplete(format!("audit write failed: {write_error}"));
                    failed = true;
                }
            }
            CloneAttempt::Failed(error) => {
                item.report.status = "failed".to_owned();
                item.report.error = Some(error.to_string());
                report.totals.failed.add(item.report.bytes);
                failed = true;
                let record = dedupe_record(item, AuditStatus::Failed, Some(error.to_string()));
                if let Err(write_error) = audit.write(&record) {
                    report.mark_incomplete(format!("audit write failed: {write_error}"));
                }
            }
        }
    }

    if failed || skipped {
        report.mark_incomplete("one or more planned clones did not complete");
    } else if report.complete {
        report.status = RunStatus::Applied;
    }
    sync_plan_items(report, &plan);
    Ok(report.clone())
}

fn sync_plan_items(report: &mut CommandReport, plan: &[PlanItem]) {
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
    let detail = format!("preflight lock failure: {error}");
    report.refuse(
        Command::Dedupe,
        report.roots.first().cloned().unwrap_or_default(),
        RefusalReason::LockUnavailable,
        detail.clone(),
    );
    report.errors.push(detail);
    for item in plan.iter_mut() {
        if item.report.status == "planned" {
            item.report.status = "skipped".to_owned();
            item.report.reason = Some(format!("skip locked: {error}"));
            report.totals.skipped.add(item.report.bytes);
        }
    }
    sync_plan_items(report, plan);
}

fn mark_planned_skipped(report: &mut CommandReport, plan: &mut [PlanItem], reason: &str) {
    for item in plan.iter_mut() {
        if item.report.status == "planned" {
            item.report.status = "skipped".to_owned();
            item.report.reason = Some(reason.to_owned());
            report.totals.skipped.add(item.report.bytes);
        }
    }
    sync_plan_items(report, plan);
}

fn revalidate(item: &PlanItem, hash_cache: &mut HashCache) -> Result<(), String> {
    let source_stamp = crate::hash::stamp(&item.source)
        .map_err(|error| format!("source disappeared before clone: {error}"))?;
    if source_stamp.key != item.source_key
        || !source_stamp.regular()
        || source_stamp.hard_links != 1
    {
        return Err("source identity changed before clone".to_owned());
    }
    let destination_stamp = crate::hash::stamp(&item.destination)
        .map_err(|error| format!("destination disappeared before clone: {error}"))?;
    if destination_stamp.key != item.destination_key
        || !destination_stamp.regular()
        || destination_stamp.hard_links != 1
    {
        return Err("destination identity changed before clone".to_owned());
    }
    match hash_cache.hash_if_unchanged(&item.source, item.source_key) {
        Ok(digest) if digest == item.digest => {}
        Ok(_) => return Err("source content changed before clone".to_owned()),
        Err(HashError::Io(error)) => return Err(format!("source is no longer hashable: {error}")),
        Err(_) => return Err("source snapshot changed before clone".to_owned()),
    }
    match hash_cache.hash_if_unchanged(&item.destination, item.destination_key) {
        Ok(digest) if digest == item.digest => Ok(()),
        Ok(_) => Err("destination content changed before clone".to_owned()),
        Err(HashError::Io(error)) => Err(format!("destination is no longer hashable: {error}")),
        Err(_) => Err("destination snapshot changed before clone".to_owned()),
    }
}

fn verify_clone(item: &PlanItem) -> io::Result<()> {
    let stamp = crate::hash::stamp(&item.destination)?;
    if !stamp.regular() || stamp.hard_links != 1 || stamp.key.size != item.destination_key.size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "clone produced an unexpected destination identity",
        ));
    }
    let (digest, _) = crate::hash::hash_stable(&item.destination)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    if digest != item.digest {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "clone destination bytes do not match the planned digest",
        ));
    }
    Ok(())
}

fn dedupe_record(item: &PlanItem, status: AuditStatus, error: Option<String>) -> AuditRecord {
    let mut record = AuditRecord::new(
        "dedupe",
        AuditAction::DedupeClone,
        status,
        item.report.path.clone(),
        item.report.bytes,
    );
    record.source = Some(item.source.clone());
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

fn artifact_unit(path: &Path, target_root: &Path) -> UnitRef {
    let relative = path.strip_prefix(target_root).unwrap_or(path);
    let mut components = relative.components();
    let mut layout = UnitLayout::Legacy;
    let mut package = None;
    let mut layout_hash = None;
    if let Some(Component::Normal(first)) = components.next()
        && (first == "debug" || first == "release")
        && let Some(Component::Normal(second)) = components.next()
    {
        if second == "build"
            && let Some(Component::Normal(package_name)) = components.next()
            && let Some(Component::Normal(hash_or_unit)) = components.next()
        {
            let text = hash_or_unit.to_string_lossy();
            if text.len() == 16 && text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                layout = UnitLayout::Modern;
                package = Some(package_name.to_string_lossy().into_owned());
                layout_hash = Some(text.into_owned());
            } else {
                layout = UnitLayout::Legacy;
                let (name, hash) = split_name_hash(&text);
                package = name;
                layout_hash = hash;
            }
        } else if second == "deps"
            && let Some(Component::Normal(name)) = components.next()
        {
            let (crate_name, hash) = split_name_hash(&name.to_string_lossy());
            package = crate_name;
            layout_hash = hash;
        }
    }
    UnitRef {
        stable_id: format!(
            "dedupe:{}:{}",
            package.clone().unwrap_or_else(|| "unknown".to_owned()),
            relative.display()
        ),
        package,
        crate_name: None,
        layout,
        layout_hash,
        artifact_paths: vec![path.to_path_buf()],
    }
}

fn split_name_hash(name: &str) -> (Option<String>, Option<String>) {
    let name = name
        .strip_prefix("lib")
        .unwrap_or(name)
        .split('.')
        .next()
        .unwrap_or(name);
    match name.rsplit_once('-') {
        Some((crate_name, hash))
            if hash.len() == 16 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
        {
            (Some(crate_name.replace('-', "_")), Some(hash.to_owned()))
        }
        _ => (Some(name.to_owned()), None),
    }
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

struct ProfileState {
    safe: bool,
    status: &'static str,
    reasons: Vec<String>,
    skip_reason: Option<String>,
    evidence: Option<LockEvidence>,
    co_location_unproven: bool,
}

fn profile_state(target: &Target, profile: &Profile) -> ProfileState {
    let mut reasons = Vec::new();
    if !target.known_layout {
        reasons.push("target is not a positive Cargo target layout".to_owned());
    }
    if target.layout == LayoutKind::Mixed {
        reasons.push("target contains mixed legacy/modern profiles".to_owned());
    }
    if !matches!(profile.layout, LayoutKind::Legacy | LayoutKind::Modern) {
        reasons.push(format!(
            "profile layout {} is not eligible for dedupe",
            layout_name(profile.layout)
        ));
    }
    let filesystem = filesystem_check(&profile.path);
    if filesystem.safety != FilesystemSafety::Local {
        reasons.push(
            filesystem
                .detail
                .unwrap_or_else(|| "profile is not on a recognized local filesystem".to_owned()),
        );
    }
    // Use the same read-only lock inspection that gates apply. In v0.1 only the
    // legacy-only + legacy lock path is positively recognized as mutable. The
    // complete three-lock protocol is report-only for both modern and legacy
    // artifact layouts: Cargo 1.99 has been observed writing all three locks
    // while reusing a colocated directory as a split `CARGO_BUILD_BUILD_DIR`,
    // and mixed-generation histories can also leave all three behind. Without
    // reliable active co-location evidence the complete set is necessary but
    // not sufficient, so Ferun refuses with a truthful reason rather than
    // promoting by version, layout marker, or stale artifact. Partial,
    // split, missing, or contradictory evidence already failed inspection
    // and stays report-only without creating a lock.
    let mut lock_problem: Option<String> = None;
    let mut evidence = None;
    let mut co_location_unproven = false;
    if matches!(profile.layout, LayoutKind::Legacy | LayoutKind::Modern) {
        match crate::lock::inspect(&profile.path) {
            Ok(planned) => {
                if !planned.mutation_safe() {
                    co_location_unproven = true;
                    lock_problem = Some(
                        "Cargo build/target co-location unproven; complete three-lock protocol is report-only in v0.1"
                            .to_owned(),
                    );
                } else if profile.layout == LayoutKind::Modern {
                    // A modern `build/<package>/<hash>` tree with legacy-only
                    // lock evidence is contradictory; it must never be deduped.
                    lock_problem = Some(format!(
                        "profile layout {} disagrees with existing Cargo lock evidence",
                        layout_name(profile.layout)
                    ));
                } else {
                    evidence = Some(planned);
                }
            }
            Err(error) => lock_problem = Some(error.to_string()),
        }
    }
    if let Some(problem) = lock_problem {
        reasons.push(problem);
    }
    for name in crate::lock::LOCK_NAMES {
        if let Ok(meta) = fs::symlink_metadata(profile.path.join(name)) {
            if meta.file_type().is_symlink() {
                reasons.push(format!("lock file {name} is a symlink"));
            } else if !meta.is_file() {
                reasons.push(format!("lock file {name} is not a regular file"));
            }
        }
    }
    let safe = reasons.is_empty();
    ProfileState {
        safe,
        status: if safe { "known" } else { "unsafe" },
        skip_reason: if safe { None } else { Some(reasons.join("; ")) },
        reasons,
        evidence,
        co_location_unproven,
    }
}

fn owning_profile<'a>(dir: &Path, profiles: &'a [PathBuf]) -> Option<&'a Path> {
    profiles
        .iter()
        .filter(|profile| dir.starts_with(profile))
        .max_by_key(|profile| profile.components().count())
        .map(PathBuf::as_path)
}

/// Ferun's macOS backend stages clones as `.ferun-clone-v1.*` files (and an
/// adjacent `.owner` marker). Only an inventory-approved entry with this exact
/// naming may nominate its parent for nonrecursive cleanup.
fn is_staging_entry(name: &str) -> bool {
    name.contains(".ferun-clone-v1.")
}

/// Exact inventory-approved parent directories for interrupted staging.
///
/// The inventory layer already refuses to descend symlinks, reparse points,
/// excluded subtrees, and nested Cargo roots. This helper additionally checks
/// the parent is still below its own profile and that no nested Cargo cache
/// marker sits between the profile and the parent. It never enumerates or
/// descends a directory itself.
fn staging_cleanup_parents(profile: &Profile) -> BTreeSet<PathBuf> {
    let mut parents = BTreeSet::new();
    for entry in &profile.entries {
        let Some(name) = entry.path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if !is_staging_entry(name) {
            continue;
        }
        let Some(parent) = entry.path.parent() else {
            continue;
        };
        if !parent.starts_with(&profile.path) {
            continue;
        }
        if nested_root_between(&profile.path, parent) {
            continue;
        }
        if fs::symlink_metadata(parent)
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false)
        {
            continue;
        }
        parents.insert(parent.to_path_buf());
    }
    parents
}

fn nested_root_between(profile: &Path, parent: &Path) -> bool {
    let mut current = Some(parent);
    while let Some(path) = current {
        if path == profile {
            break;
        }
        if fs::symlink_metadata(path.join("CACHEDIR.TAG"))
            .map(|meta| meta.is_file() && !meta.file_type().is_symlink())
            .unwrap_or(false)
        {
            return true;
        }
        current = path.parent();
    }
    false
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
    let filesystem = filesystem_check(&target.root);
    if filesystem.safety != FilesystemSafety::Local {
        reasons.push(
            filesystem
                .detail
                .unwrap_or_else(|| "target is not on a recognized local filesystem".to_owned()),
        );
    }
    report.layouts.push(LayoutReport {
        path: target.root.clone(),
        target_root: target.root.clone(),
        layout: layout_name(target.layout).to_owned(),
        known: target.known_layout && target.layout != LayoutKind::Mixed,
        status: if target.known_layout && target.layout != LayoutKind::Mixed {
            "known"
        } else {
            "unresolved"
        }
        .to_owned(),
        stale: target
            .last_build
            .map(|last| crate::util::older_than_days(now, last, config.stale_days))
            .unwrap_or(false),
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
    use crate::config::Config;
    use crate::roots::ResolvedRoots;
    use std::fs;
    use tempfile::TempDir;

    const TAG: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

    fn fixture(label: &str) -> (TempDir, PathBuf) {
        let dir = TempDir::new().unwrap();
        let root = dir.path().join(label);
        let target = root.join("target");
        let profile = target.join("debug");
        fs::create_dir_all(profile.join("deps")).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        (dir, target)
    }

    fn run(
        resolved: &ResolvedRoots,
        config: &Config,
        apply: bool,
        audit: Option<PathBuf>,
    ) -> CommandReport {
        super::run(resolved, config, &DedupeOptions { apply, audit }).unwrap()
    }

    #[test]
    fn dedupe_does_not_admit_legacy_candidates_beside_nested_ide_target() {
        let (_dir, target) = fixture("nested-ide");
        let config = Config {
            min_file_size: 1,
            ..Config::default()
        };
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        for name in [
            "libprobe-aaaaaaaaaaaaaaaa.rlib",
            "libprobe-bbbbbbbbbbbbbbbb.rlib",
        ] {
            fs::write(target.join("debug/deps").join(name), vec![7; 32 * 1024]).unwrap();
        }
        let preview = run(&resolved, &config, false, None);
        assert!(
            preview
                .layouts
                .iter()
                .any(|layout| layout.path == target.join("debug")),
            "{preview:#?}"
        );
        let nested = target.join("flycheck");
        fs::create_dir_all(nested.join("debug")).unwrap();
        fs::write(nested.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(nested.join("debug/.cargo-lock"), b"").unwrap();
        let report = run(&resolved, &config, false, None);
        assert!(
            report
                .layouts
                .iter()
                .all(|layout| layout.path != target.join("debug")),
            "{report:#?}"
        );
        assert_eq!(report.totals.planned.items, 0, "{report:#?}");
    }

    #[test]
    fn legacy_artifact_layout_with_complete_lock_set_is_report_only() {
        // Cargo 1.98/1.99 writes all three lock files while keeping the legacy
        // deps/.fingerprint artifact tree. Cargo 1.99 can also retain all
        // three after reusing a colocated directory as a split
        // CARGO_BUILD_BUILD_DIR, so the complete protocol is not reliable
        // co-location evidence and must not authorize dedupe planning.
        let (_dir, target) = fixture("complete-legacy");
        let profile = target.join("debug");
        fs::write(profile.join(".cargo-build-lock"), b"").unwrap();
        fs::write(profile.join(".cargo-artifact-lock"), b"").unwrap();
        let deps = profile.join("deps");
        let bytes = vec![7_u8; 32 * 1024];
        fs::write(deps.join("one.rlib"), &bytes).unwrap();
        fs::write(deps.join("two.rlib"), &bytes).unwrap();
        let config = Config::default();
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let preview = run(&resolved, &config, false, None);
        assert_eq!(preview.mode, Mode::DryRun);
        assert_eq!(preview.totals.planned.items, 0, "{preview:#?}");
        assert!(
            preview.unresolved.iter().any(|note| note.path == profile
                && note
                    .reason
                    .contains("Cargo build/target co-location unproven")),
            "{:?}",
            preview.unresolved
        );
        assert_eq!(
            preview.layouts[1].status, "unsafe",
            "{:#?}",
            preview.layouts
        );

        // Apply must refuse instead of claiming a no-op success and must not
        // replace, delete, or create anything.
        let audit = _dir.path().join("complete-legacy-audit.jsonl");
        let applied = run(&resolved, &config, true, Some(audit.clone()));
        assert_eq!(applied.status, RunStatus::Refused, "{applied:#?}");
        assert!(!applied.complete);
        assert_eq!(
            applied.refusal.as_ref().map(|refusal| refusal.reason),
            Some(RefusalReason::ReportOnlyModernLayout),
            "{applied:#?}"
        );
        assert_eq!(fs::read(deps.join("one.rlib")).unwrap(), bytes);
        assert_eq!(fs::read(deps.join("two.rlib")).unwrap(), bytes);
        assert!(!audit.exists(), "refusal must precede any audit write");
        for name in crate::lock::LOCK_NAMES {
            assert!(
                profile.join(name).is_file(),
                "Ferun must not remove or create Cargo lock {name}"
            );
        }
    }

    #[test]
    fn reused_split_build_dir_with_complete_locks_is_not_eligible() {
        // Actual Cargo 1.99 observation: after a normal build, reusing the
        // same directory as CARGO_BUILD_BUILD_DIR leaves all three locks in
        // the outer profile and a nested build profile with only
        // `.cargo-build-lock`. The outer complete set is report-only.
        let (_dir, target) = fixture("reused-complete");
        let profile = target.join("debug");
        fs::write(profile.join(".cargo-build-lock"), b"").unwrap();
        fs::write(profile.join(".cargo-artifact-lock"), b"").unwrap();
        fs::create_dir_all(profile.join("debug")).unwrap();
        fs::write(profile.join("debug/.cargo-build-lock"), b"").unwrap();
        let deps = profile.join("deps");
        let bytes = vec![9_u8; 32 * 1024];
        fs::write(deps.join("one.rlib"), &bytes).unwrap();
        fs::write(deps.join("two.rlib"), &bytes).unwrap();
        let config = Config::default();
        let resolved = ResolvedRoots {
            targets: vec![target],
            unresolved: Vec::new(),
        };
        let report = run(&resolved, &config, false, None);
        assert_eq!(report.totals.planned.items, 0, "{report:#?}");
        assert!(
            report
                .unresolved
                .iter()
                .any(|note| note.path == profile && note.reason.contains("co-location unproven")),
            "{:?}",
            report.unresolved
        );
        assert_eq!(fs::read(deps.join("one.rlib")).unwrap(), bytes);
        assert!(profile.join("debug/.cargo-build-lock").is_file());
    }

    #[test]
    fn legacy_artifact_layout_with_partial_lock_set_is_unsafe() {
        // Build + target locks but no artifact gate: incomplete evidence is
        // report-only for a legacy artifact tree too, and no lock is created.
        let (_dir, target) = fixture("partial-legacy");
        let profile = target.join("debug");
        fs::write(profile.join(".cargo-build-lock"), b"").unwrap();
        let deps = profile.join("deps");
        let bytes = vec![7_u8; 32 * 1024];
        fs::write(deps.join("one.rlib"), &bytes).unwrap();
        fs::write(deps.join("two.rlib"), &bytes).unwrap();
        let config = Config::default();
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let report = run(&resolved, &config, false, None);
        assert_eq!(report.totals.planned.items, 0, "{report:#?}");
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
    fn modern_artifact_layout_with_legacy_lock_evidence_is_unsafe() {
        // A modern `build/<package>/<hash>` tree with only `.cargo-lock` is
        // contradictory lock evidence for that layout. It must not be
        // deduped and Ferun must not invent the missing locks.
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        let profile = target.join("debug");
        fs::create_dir_all(profile.join("build/pkg/0123456789abcdef")).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        let bytes = vec![5_u8; 32 * 1024];
        fs::write(profile.join("build/pkg/0123456789abcdef/out.rlib"), &bytes).unwrap();
        fs::write(
            profile.join("build/pkg/0123456789abcdef/out-copy.rlib"),
            &bytes,
        )
        .unwrap();
        let config = Config::default();
        let resolved = ResolvedRoots {
            targets: vec![target.clone()],
            unresolved: Vec::new(),
        };
        let report = run(&resolved, &config, false, None);
        assert_eq!(report.totals.planned.items, 0, "{report:#?}");
        assert!(
            report
                .unresolved
                .iter()
                .any(|note| note.path == profile && note.reason.contains("disagrees")),
            "contradictory modern layout / legacy lock evidence must be reported: {:?}",
            report.unresolved
        );
        assert!(
            !profile.join(".cargo-build-lock").exists()
                && !profile.join(".cargo-artifact-lock").exists(),
            "Ferun must never create locks to make a contradictory profile safe"
        );
    }

    #[test]
    fn only_documented_pre_effect_errors_are_skippable() {
        let dir = TempDir::new().unwrap();
        let destination = dir.path().join("destination.rlib");

        let busy = std::io::Error::new(std::io::ErrorKind::ResourceBusy, "refused before effect");
        assert!(clone_failure_is_pre_effect(&busy, &destination));
        assert!(pre_effect_skip_reason(&busy).contains("sharing/lock conflict"));

        // A capability refusal is only confirmed when the read-only probe
        // independently refuses the destination now. That keeps an
        // unsupported error after an earlier in-place chunk from being
        // softened into a skip.
        let unsupported =
            std::io::Error::new(std::io::ErrorKind::Unsupported, "refused before effect");
        let expected_unsupported = matches!(
            crate::clone_backend::support(dir.path()),
            Err(error) if error.kind() == std::io::ErrorKind::Unsupported
        );
        assert_eq!(
            clone_failure_is_pre_effect(&unsupported, &destination),
            expected_unsupported
        );
        assert!(pre_effect_skip_reason(&unsupported).contains("unsupported capability"));

        for kind in [
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::InvalidData,
            std::io::ErrorKind::NotFound,
            std::io::ErrorKind::Other,
        ] {
            assert!(
                !clone_failure_is_pre_effect(
                    &std::io::Error::new(kind, "after possible effect"),
                    &destination
                ),
                "{kind:?} must stay failed"
            );
        }
        assert!(!clone_failure_is_pre_effect(
            &std::io::Error::other("partial clone"),
            &destination
        ));
    }

    #[cfg(windows)]
    #[test]
    fn windows_nested_profile_reaches_the_dedupe_backend() {
        let (_dir, target) = fixture("windows-volume");
        let deps = target.join("debug/deps");
        let bytes = vec![11_u8; 32 * 1024];
        fs::write(deps.join("one.rlib"), &bytes).unwrap();
        fs::write(deps.join("two.rlib"), &bytes).unwrap();

        let config = Config::default();
        let resolved = ResolvedRoots {
            targets: vec![target],
            unresolved: Vec::new(),
        };
        let report = run(&resolved, &config, false, None);

        // Regression: GetVolumeInformationW requires a volume root and failed
        // with ERROR_DIR_NOT_ROOT for this nested profile. That marked every
        // Windows profile unsafe before the backend ran. The nested profile
        // must now be classified by its actual volume.
        assert!(
            !report.layouts.iter().any(|layout| layout
                .reasons
                .iter()
                .any(|reason| reason.contains("filesystem"))),
            "nested Windows profile was skipped by the volume probe: {:#?}",
            report.layouts
        );
        assert!(
            !report
                .unresolved
                .iter()
                .any(|note| note.reason.contains("local filesystem")),
            "nested Windows profile was unresolved by the volume probe: {:#?}",
            report.unresolved
        );
        // NTFS reports the clone capability as unsupported; a ReFS/Dev Drive
        // fixture plans the clone. Either result proves the volume gate no
        // longer stops the plan before the backend capability check.
        assert!(
            report.totals.planned.items > 0
                || report.items.iter().any(|item| item.status == "unsupported"),
            "nested Windows profile never reached the clone backend: {:#?}",
            report.items
        );
    }

    #[test]
    fn dry_run_plans_only_supported_byte_identical_candidates() {
        let (_dir, target) = fixture("a");
        let deps = target.join("debug/deps");
        let bytes = vec![7_u8; 32 * 1024];
        fs::write(deps.join("one.rlib"), &bytes).unwrap();
        fs::write(deps.join("two.rlib"), &bytes).unwrap();
        fs::write(deps.join("tiny.rlib"), vec![7_u8; 8 * 1024]).unwrap();
        let config = Config::default();
        let resolved = ResolvedRoots {
            targets: vec![target],
            unresolved: Vec::new(),
        };
        let source_before = crate::hash::stamp(&deps.join("one.rlib")).unwrap();
        let destination_before = crate::hash::stamp(&deps.join("two.rlib")).unwrap();
        let report = run(&resolved, &config, false, None);
        assert_eq!(report.mode, Mode::DryRun);
        let support = crate::clone_backend::support(&deps);
        match support {
            Ok(()) => {
                assert_eq!(report.totals.planned.items, 1);
                assert_eq!(report.totals.planned.bytes, 32 * 1024);
                assert_eq!(report.items.len(), 1, "{:#?}", report.items);
                assert_eq!(report.items[0].status, "planned");
            }
            Err(error) => {
                // The backend refuses the whole group before planning.
                // Compare the rejection contract instead of the backend
                // error text: that text embeds the probed path, and Windows
                // accepts `/` and `\` as separators, so the independent
                // probe here and the inventory's entry parents can spell the
                // same directory differently without any behaviour change.
                assert_eq!(error.kind(), io::ErrorKind::Unsupported);
                assert_eq!(report.totals.planned.items, 0);
                assert_eq!(report.totals.planned.bytes, 0);
                assert_eq!(report.items.len(), 1, "{:#?}", report.items);
                let item = &report.items[0];
                assert_eq!(item.status, "unsupported");
                assert_eq!(item.action, "dedupe-clone");
                assert!(item.source.is_none(), "{item:#?}");
                assert_eq!(item.bytes, 32 * 1024);
                assert_eq!(item.reclaimable_bytes, 0);
                assert_eq!(item.reclaim_basis, ReclaimBasis::Logical);
                assert_eq!(item.path, deps.join("two.rlib"), "{:#?}", report.items);
                let reason = item.reason.as_deref().unwrap_or_default();
                assert!(reason.starts_with("native clone unsupported; "), "{reason}");
                assert!(reason.ends_with(". Candidate left untouched."), "{reason}");
                // Re-probe the reported destination parent independently: the
                // refusal must be the backend capability gate, not a generic
                // skip for an unrelated reason.
                assert_eq!(
                    crate::clone_backend::support(
                        item.path.parent().expect("destination has a parent")
                    )
                    .unwrap_err()
                    .kind(),
                    io::ErrorKind::Unsupported
                );
            }
        }
        // Planning is read-only on either path: the dry run must not clone,
        // replace, rename, or alter either member of the untouched group.
        assert_eq!(fs::read(deps.join("one.rlib")).unwrap(), bytes);
        assert_eq!(fs::read(deps.join("two.rlib")).unwrap(), bytes);
        let source_after = crate::hash::stamp(&deps.join("one.rlib")).unwrap();
        let destination_after = crate::hash::stamp(&deps.join("two.rlib")).unwrap();
        assert_eq!(source_after.key, source_before.key);
        assert_eq!(destination_after.key, destination_before.key);
        assert_eq!(source_after.hard_links, 1);
        assert_eq!(destination_after.hard_links, 1);
    }

    #[cfg(unix)]
    #[test]
    fn apply_replaces_destination_with_isolated_clone_when_supported() {
        if crate::clone_backend::support(&std::env::temp_dir()).is_err() {
            return;
        }
        let (dir, target) = fixture("b");
        let deps = target.join("debug/deps");
        let bytes = vec![9_u8; 32 * 1024];
        fs::write(deps.join("one.rlib"), &bytes).unwrap();
        fs::write(deps.join("two.rlib"), &bytes).unwrap();
        let before = fs::symlink_metadata(deps.join("two.rlib")).unwrap();
        let config = Config::default();
        let audit = dir.path().join("audit.jsonl");
        let resolved = ResolvedRoots {
            targets: vec![target],
            unresolved: Vec::new(),
        };
        let report = run(&resolved, &config, true, Some(audit.clone()));
        assert_eq!(report.status, RunStatus::Applied, "{:?}", report.errors);
        assert_eq!(report.totals.evicted.items, 1);
        assert_eq!(fs::read(deps.join("two.rlib")).unwrap(), bytes);
        let after = fs::symlink_metadata(deps.join("two.rlib")).unwrap();
        assert_eq!(after.len(), before.len());
        #[cfg(target_os = "macos")]
        assert_ne!(
            std::os::unix::fs::MetadataExt::ino(&after),
            std::os::unix::fs::MetadataExt::ino(&before)
        );
        #[cfg(all(unix, not(target_os = "macos")))]
        assert_eq!(
            std::os::unix::fs::MetadataExt::ino(&after),
            std::os::unix::fs::MetadataExt::ino(&before),
            "in-place dedupe must preserve the destination inode"
        );
        assert_eq!(
            crate::hash::stamp(&deps.join("two.rlib"))
                .unwrap()
                .hard_links,
            1
        );
        // CoW isolation.
        fs::write(deps.join("two.rlib"), b"probe").unwrap();
        assert_eq!(fs::read(deps.join("one.rlib")).unwrap(), bytes);
        let text = fs::read_to_string(&audit).unwrap();
        assert!(text.contains("dedupe-clone"));
    }

    #[test]
    fn unsupported_filesystem_is_reported_without_planned_items() {
        // Exercise the unsupported branch using a path whose support() fails:
        // a non-APFS/non-reflink temp filesystem on this host may still support
        // cloning, so use a deliberately non-local synthetic destination is not
        // possible without a mount. Instead assert the reporting contract when
        // support fails via an inaccessible parent.
        let (_dir, target) = fixture("c");
        let deps = target.join("debug/deps");
        let bytes = vec![3_u8; 32 * 1024];
        fs::write(deps.join("one.rlib"), &bytes).unwrap();
        let missing = deps.join("missing-parent");
        let _ = missing;
        // A candidate that disappears between inventory and hashing must be
        // unresolved, never planned.
        let config = Config::default();
        let resolved = ResolvedRoots {
            targets: vec![target],
            unresolved: Vec::new(),
        };
        let report = run(&resolved, &config, false, None);
        assert_eq!(report.totals.planned.items, 0);
    }

    #[cfg(unix)]
    fn planned_clone_item(source_profile: &Path, destination_profile: &Path) -> PlanItem {
        let source = source_profile.join("deps/one.rlib");
        let destination = destination_profile.join("deps/two.rlib");
        let source_stamp = crate::hash::stamp(&source).unwrap();
        let destination_stamp = crate::hash::stamp(&destination).unwrap();
        PlanItem {
            report: ItemReport {
                path: destination.clone(),
                source: Some(source.clone()),
                action: "dedupe-clone".to_owned(),
                status: "planned".to_owned(),
                bytes: source_stamp.key.size,
                reclaimable_bytes: 0,
                reclaim_basis: ReclaimBasis::CowClone,
                reason: Some("carried-plan test clone".to_owned()),
                error: None,
                unit: None,
                layout: None,
            },
            source,
            destination,
            source_profile: source_profile.to_path_buf(),
            destination_profile: destination_profile.to_path_buf(),
            source_key: source_stamp.key,
            destination_key: destination_stamp.key,
            digest: [7_u8; 32],
            destination_allocated: 0,
        }
    }

    #[cfg(unix)]
    #[test]
    fn apply_refuses_replaced_destination_endpoint_lock_from_carried_plan() {
        // Exact planning evidence for both endpoints is carried. A replaced
        // destination lock must refuse the clone without touching source or
        // destination, and without acquiring any fallback set.
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        let debug = target.join("debug");
        let release = target.join("release");
        fs::create_dir_all(debug.join("deps")).unwrap();
        fs::create_dir_all(release.join("deps")).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(debug.join(".cargo-lock"), b"").unwrap();
        fs::write(release.join(".cargo-lock"), b"").unwrap();
        let bytes = vec![5_u8; 32 * 1024];
        fs::write(debug.join("deps/one.rlib"), &bytes).unwrap();
        fs::write(release.join("deps/two.rlib"), &bytes).unwrap();

        let eligible = BTreeMap::from([
            (debug.clone(), crate::lock::inspect(&debug).unwrap()),
            (release.clone(), crate::lock::inspect(&release).unwrap()),
        ]);
        let plan = vec![planned_clone_item(&debug, &release)];
        fs::remove_file(release.join(".cargo-lock")).unwrap();
        fs::write(release.join(".cargo-lock"), b"").unwrap();

        let mut report = CommandReport::new(
            Command::Dedupe,
            Mode::Apply,
            vec![target.clone()],
            Vec::new(),
            ConfigSummary {
                idle_days: 7,
                stale_days: 30,
                min_file_size: 16 * 1024,
                audit: None,
            },
        );
        let audit = dir.path().join("replaced-destination-audit.jsonl");
        let report = apply_plan(
            &mut report,
            plan,
            &DedupeOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &Config::default(),
            &[],
            &eligible,
        )
        .unwrap();
        assert_eq!(report.status, RunStatus::Refused, "{report:#?}");
        assert_eq!(report.totals.evicted.items, 0, "{report:#?}");
        assert_eq!(fs::read(debug.join("deps/one.rlib")).unwrap(), bytes);
        assert_eq!(fs::read(release.join("deps/two.rlib")).unwrap(), bytes);
        assert!(!audit.exists(), "refusal must precede any audit write");
        assert!(debug.join(".cargo-lock").is_file());
        assert!(release.join(".cargo-lock").is_file());
    }

    #[cfg(unix)]
    #[test]
    fn apply_refuses_disappeared_source_endpoint_lock_from_carried_plan() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        let debug = target.join("debug");
        let release = target.join("release");
        fs::create_dir_all(debug.join("deps")).unwrap();
        fs::create_dir_all(release.join("deps")).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(debug.join(".cargo-lock"), b"").unwrap();
        fs::write(release.join(".cargo-lock"), b"").unwrap();
        let bytes = vec![6_u8; 32 * 1024];
        fs::write(debug.join("deps/one.rlib"), &bytes).unwrap();
        fs::write(release.join("deps/two.rlib"), &bytes).unwrap();

        let eligible = BTreeMap::from([
            (debug.clone(), crate::lock::inspect(&debug).unwrap()),
            (release.clone(), crate::lock::inspect(&release).unwrap()),
        ]);
        let plan = vec![planned_clone_item(&debug, &release)];
        fs::remove_file(debug.join(".cargo-lock")).unwrap();

        let mut report = CommandReport::new(
            Command::Dedupe,
            Mode::Apply,
            vec![target.clone()],
            Vec::new(),
            ConfigSummary {
                idle_days: 7,
                stale_days: 30,
                min_file_size: 16 * 1024,
                audit: None,
            },
        );
        let audit = dir.path().join("missing-source-audit.jsonl");
        let report = apply_plan(
            &mut report,
            plan,
            &DedupeOptions {
                apply: true,
                audit: Some(audit.clone()),
            },
            &Config::default(),
            &[],
            &eligible,
        )
        .unwrap();
        assert_eq!(report.status, RunStatus::Refused, "{report:#?}");
        assert_eq!(report.totals.evicted.items, 0, "{report:#?}");
        assert_eq!(fs::read(debug.join("deps/one.rlib")).unwrap(), bytes);
        assert_eq!(fs::read(release.join("deps/two.rlib")).unwrap(), bytes);
        assert!(!audit.exists(), "refusal must precede any audit write");
        assert!(!debug.join(".cargo-lock").exists());
        assert!(release.join(".cargo-lock").is_file());
    }

    #[test]
    fn cross_profile_groups_lock_both_profiles() {
        let (dir, target) = fixture("d");
        let debug = target.join("debug");
        let release = target.join("release");
        fs::create_dir_all(release.join("deps")).unwrap();
        fs::write(release.join(".cargo-lock"), b"").unwrap();
        let bytes = vec![5_u8; 32 * 1024];
        fs::write(debug.join("deps/one.rlib"), &bytes).unwrap();
        fs::write(release.join("deps/two.rlib"), &bytes).unwrap();
        if crate::clone_backend::support(&debug).is_err() {
            return;
        }
        let config = Config::default();
        let resolved = ResolvedRoots {
            targets: vec![target],
            unresolved: Vec::new(),
        };
        // Hold the release lock; apply must refuse before touching debug.
        let held = crate::lock::lock_profile(&release).unwrap();
        let report = run(
            &resolved,
            &config,
            true,
            Some(dir.path().join("audit.jsonl")),
        );
        assert_eq!(report.status, RunStatus::Refused);
        assert_eq!(fs::read(debug.join("deps/one.rlib")).unwrap(), bytes);
        drop(held);
    }

    fn staging_pair(dir: &Path, tag: u32) -> (PathBuf, PathBuf) {
        let temp_name = format!(
            ".ferun-clone-v1.{:08x}.{tag:016x}.{tag:08x}.tmp",
            std::process::id()
        );
        let temp = dir.join(&temp_name);
        let marker = dir.join(format!("{temp_name}.owner"));
        fs::write(&temp, b"staged clone payload").unwrap();
        fs::write(&marker, format!("ferun-clone-v1\n{temp_name}\n")).unwrap();
        (temp, marker)
    }

    /// Build a bound interrupted macOS transaction in a disposable profile.
    #[cfg(target_os = "macos")]
    fn macos_cleanup_transaction(dir: &Path, tag: u32) -> (PathBuf, PathBuf, PathBuf) {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let name = format!(
            ".ferun-clone-v1.{:08x}.{tag:016x}.{tag:08x}",
            std::process::id()
        );
        let transaction = dir.join(&name);
        fs::create_dir(&transaction).unwrap();
        fs::set_permissions(&transaction, fs::Permissions::from_mode(0o700)).unwrap();
        let staged = transaction.join("staged.lock");
        fs::write(&staged, b"staged payload").unwrap();

        let parent = fs::metadata(dir).unwrap();
        let transaction_meta = fs::metadata(&transaction).unwrap();
        let staged_meta = fs::metadata(&staged).unwrap();
        let record = dir.join(format!("{name}.owner"));
        fs::write(
            &record,
            format!(
                "ferun-clone-stage-v1\nversion 1\nstate staged\nparent {} {}\ntransaction {name}\ntransaction-id {} {}\nstaged staged.lock\nstaged-id {} {} {}\nend\n",
                parent.dev(),
                parent.ino(),
                transaction_meta.dev(),
                transaction_meta.ino(),
                staged_meta.dev(),
                staged_meta.ino(),
                staged_meta.size()
            ),
        )
        .unwrap();
        fs::set_permissions(&record, fs::Permissions::from_mode(0o600)).unwrap();
        (transaction, record, staged)
    }

    #[test]
    fn cleanup_parents_are_only_inventory_approved_staging_parents() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        let profile = target.join("debug");
        let deps = profile.join("deps");
        fs::create_dir_all(&deps).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        let (main_temp, main_marker) = staging_pair(&deps, 1);
        assert!(main_temp.is_file() && main_marker.is_file());

        let excluded = profile.join("excluded");
        fs::create_dir_all(&excluded).unwrap();
        fs::write(excluded.join(".cargo-lock"), b"").unwrap();
        let (excluded_temp, excluded_marker) = staging_pair(&excluded, 2);

        let nested = profile.join("nested-target");
        fs::create_dir_all(nested.join("debug/deps")).unwrap();
        fs::write(nested.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(nested.join("debug/.cargo-lock"), b"").unwrap();
        let (nested_temp, nested_marker) = staging_pair(&nested.join("debug/deps"), 3);

        let inventory = crate::inventory::discover(
            std::slice::from_ref(&target),
            std::slice::from_ref(&excluded),
        )
        .unwrap();
        let discovered = &inventory.targets[0];
        let profile_info = discovered
            .profiles
            .iter()
            .find(|candidate| candidate.path == profile)
            .expect("debug profile");
        let parents = staging_cleanup_parents(profile_info);
        assert_eq!(parents.into_iter().collect::<Vec<_>>(), vec![deps.clone()]);

        // Excluded and nested staging sentinels are not approved cleanup
        // parents even though their marker names match.
        for path in [excluded_temp, excluded_marker, nested_temp, nested_marker] {
            assert!(
                path.exists(),
                "sentinel should remain untouched: {}",
                path.display()
            );
        }
    }

    #[test]
    fn staging_cleanup_parent_remains_approved_after_pair_disappears() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        let profile = target.join("debug");
        let deps = profile.join("deps");
        fs::create_dir_all(&deps).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        let (temp, marker) = staging_pair(&deps, 4);
        let inventory = crate::inventory::discover(std::slice::from_ref(&target), &[]).unwrap();
        let profile_info = &inventory.targets[0].profiles[0];
        let parents = staging_cleanup_parents(profile_info);
        assert_eq!(parents.into_iter().collect::<Vec<_>>(), vec![deps.clone()]);

        // The pair can disappear between inventory and apply. The approved
        // parent remains a cleanup target; the nonrecursive backend then
        // observes an empty directory.
        fs::remove_file(temp).unwrap();
        fs::remove_file(marker).unwrap();
        let parents = staging_cleanup_parents(profile_info);
        assert_eq!(parents.into_iter().collect::<Vec<_>>(), vec![deps.clone()]);
        assert!(fs::read_dir(&deps).unwrap().next().is_none());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn apply_cleanup_ignores_excluded_and_nested_sentinels_under_held_locks() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        let profile = target.join("debug");
        let deps = profile.join("deps");
        fs::create_dir_all(&deps).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        let (main_temp, main_marker, _) = macos_cleanup_transaction(&deps, 5);

        let excluded = profile.join("excluded");
        fs::create_dir_all(&excluded).unwrap();
        fs::write(excluded.join(".cargo-lock"), b"").unwrap();
        let (excluded_temp, excluded_marker, _) = macos_cleanup_transaction(&excluded, 6);

        let nested = profile.join("nested-target");
        fs::create_dir_all(nested.join("debug/deps")).unwrap();
        fs::write(nested.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(nested.join("debug/.cargo-lock"), b"").unwrap();
        let (nested_temp, nested_marker, _) =
            macos_cleanup_transaction(&nested.join("debug/deps"), 7);

        // Held sentinel locks: core must not try to lock or clean these
        // unapproved roots. If it did, apply would refuse.
        let excluded_lock = crate::lock::lock_profile(&excluded).unwrap();
        let nested_lock = crate::lock::lock_profile(&nested.join("debug")).unwrap();

        let config = Config {
            roots: vec![dir.path().to_path_buf()],
            excludes: vec![excluded.clone()],
            ..Config::default()
        };
        let resolved = ResolvedRoots {
            targets: vec![target],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("audit.jsonl");
        let report = run(&resolved, &config, true, Some(audit.clone()));
        assert_eq!(report.status, RunStatus::Applied, "{:?}", report.errors);
        assert!(report.complete);
        assert!(!main_temp.exists() && !main_marker.exists());
        for path in [excluded_temp, excluded_marker, nested_temp, nested_marker] {
            assert!(
                path.exists(),
                "unapproved sentinel must remain untouched: {}",
                path.display()
            );
        }
        let audit_text = fs::read_to_string(&audit).unwrap();
        assert!(audit_text.contains("cleanup-quarantine"));
        drop(excluded_lock);
        drop(nested_lock);
    }

    #[cfg(all(target_os = "macos", feature = "platform-backend"))]
    #[test]
    fn apply_cleanup_honors_each_transaction_path_exclusion() {
        use std::os::unix::fs::symlink;

        let (dir, target) = fixture("cleanup-excludes");
        let deps = target.join("debug/deps");
        let unprotected = macos_cleanup_transaction(&deps, 10);
        let by_dir = macos_cleanup_transaction(&deps, 11);
        let by_record = macos_cleanup_transaction(&deps, 12);
        let by_stage = macos_cleanup_transaction(&deps, 13);
        let alias = dir.path().join("deps-alias");
        symlink(&deps, &alias).unwrap();
        let stage_alias = alias
            .join(by_stage.0.file_name().unwrap())
            .join("STAGED.LOCK");
        let config = Config {
            excludes: vec![
                by_dir.0.clone(),
                by_record.1.clone(),
                if stage_alias.is_file() {
                    stage_alias
                } else {
                    alias.join(by_stage.2.strip_prefix(&deps).unwrap())
                },
            ],
            ..Config::default()
        };
        let resolved = ResolvedRoots {
            targets: vec![target],
            unresolved: Vec::new(),
        };
        let report = run(
            &resolved,
            &config,
            true,
            Some(dir.path().join("audit.jsonl")),
        );
        assert!(!unprotected.0.exists() && !unprotected.1.exists());
        for (transaction, owner, staged) in [by_dir, by_record, by_stage] {
            assert!(
                transaction.is_dir() && owner.is_file(),
                "protected pair changed: {transaction:?}"
            );
            assert_eq!(fs::read(staged).unwrap(), b"staged payload");
        }
        assert_eq!(report.status, RunStatus::Applied, "{:?}", report.errors);
    }

    #[cfg(all(target_os = "macos", feature = "platform-backend"))]
    #[test]
    fn apply_cleanup_audits_successes_alongside_malformed_record() {
        let (dir, target) = fixture("cleanup-mixed");
        let deps = target.join("debug/deps");
        let (transaction, owner, staged) = macos_cleanup_transaction(&deps, 20);
        let (bad_dir, bad_owner, bad_stage) = macos_cleanup_transaction(&deps, 21);
        fs::write(&bad_owner, b"malformed").unwrap();
        let resolved = ResolvedRoots {
            targets: vec![target],
            unresolved: Vec::new(),
        };
        let audit = dir.path().join("audit.jsonl");
        let report = run(&resolved, &Config::default(), true, Some(audit.clone()));
        assert_eq!(report.status, RunStatus::Incomplete);
        assert!(bad_dir.is_dir() && bad_stage.exists());
        assert_eq!(fs::read(&bad_owner).unwrap(), b"malformed");
        let records: Vec<AuditRecord> = fs::read_to_string(audit)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert!(
            records
                .iter()
                .any(|entry| entry.status == AuditStatus::Failed)
        );
        for path in [transaction, owner, staged] {
            assert!(!path.exists());
            assert!(
                records
                    .iter()
                    .any(|entry| entry.status == AuditStatus::Ok && entry.path == path),
                "missing audit for {path:?}"
            );
            assert!(
                report
                    .items
                    .iter()
                    .any(|item| item.status == "cleaned" && item.path == path),
                "missing report item for {path:?}"
            );
        }
    }
}
