//! Whole-target whole-directory clone seed semantics.
//!
//! The hosted trial clones the donor's entire `target` with one native APFS
//! directory clone, then prunes only proven local path-package units and their
//! uplift aliases/incremental side state. When a donor genuinely contains
//! modern units plus recognized legacy-only profile content from an older
//! Cargo, that legacy content is pruned too while the modern units remain.
//! Mixed plans additionally prove every retained or omitted top-level output
//! against a modern unit's own output or a legacy `deps` artifact; unexplained
//! material refuses publication. The plan also binds the exact retained path
//! set and re-runs the mixed decision against the live donor immediately before
//! publish. Registry and git units are never named in the unit plan, so they
//! are preserved verbatim: bytes, extended attributes, ACLs, symlinks and
//! timestamps survive the clone.

use super::member_trial::{self, MemberPlan, UnitFacts};
use super::native_unix::{CheckedParent, ChildKind};
use super::staging::{self, PruneEntry, PruneKind, WholeTargetPlan};
use blake3::Hasher;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

/// Relative path of the cache tag every Cargo target carries.
pub const CACHEDIR_TAG: &str = "CACHEDIR.TAG";
/// Maximum accepted cache tag size. Real Cargo tags are tiny.
const MAX_CACHEDIR_TAG_BYTES: u64 = 64 * 1024;
const EXAMPLE_ALIAS_DIR: &str = "debug/examples";
/// Stable exclusion label for the basic arm, which drops every local unit.
pub const REASON_LOCAL_PATH: &str = "local-path";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TopLevelAction {
    KeepControl,
    KeepModern,
    PruneLegacy,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TopLevelEntry {
    identity: member_trial::LayoutIdentity,
    action: TopLevelAction,
}

/// Bindable mixed-layout decision: recognized legacy directories plus an exact
/// top-level ownership decision for every retained or omitted profile entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MixedLayoutPlan {
    pub(crate) profile: member_trial::ProfileLayout,
    top_level: BTreeMap<PathBuf, TopLevelEntry>,
}

type OutputIndex = BTreeMap<(u64, i128), Vec<PathBuf>>;

/// Plan a mixed donor only when the classifier found positively evidenced
/// modern units and no unrecognized build entries.
pub(crate) fn plan_mixed_layout(
    profile_root: &Path,
) -> Result<Option<MixedLayoutPlan>, member_trial::PlanError> {
    let profile = member_trial::classify_profile_layout(profile_root)?;
    if profile.kind != member_trial::ProfileKind::Mixed {
        return Ok(None);
    }
    let top_level = plan_top_level(profile_root, &profile)?;
    Ok(Some(MixedLayoutPlan { profile, top_level }))
}

/// Re-run the mixed decision against the live donor at the publication
/// boundary. Any changed legacy/modern/top-level decision refuses publication.
pub(crate) fn revalidate_mixed_layout(
    profile_root: &Path,
    expected: &MixedLayoutPlan,
) -> Result<(), String> {
    match plan_mixed_layout(profile_root) {
        Ok(Some(current)) if &current == expected => Ok(()),
        Ok(Some(_)) => {
            Err("mixed legacy/modern layout decision changed before publication".to_owned())
        }
        Ok(None) => Err("mixed legacy/modern layout disappeared before publication".to_owned()),
        Err(error) => Err(format!(
            "mixed legacy/modern layout decision changed before publication: {error}"
        )),
    }
}

fn plan_top_level(
    profile_root: &Path,
    profile: &member_trial::ProfileLayout,
) -> Result<BTreeMap<PathBuf, TopLevelEntry>, member_trial::PlanError> {
    let modern_outputs = collect_modern_outputs(profile_root, &profile.modern_unit_paths)?;
    let legacy_outputs = collect_legacy_deps_outputs(profile_root, profile)?;
    let mut decisions = BTreeMap::new();
    let mut deferred_dep_info = Vec::new();

    for path in read_dir_sorted(profile_root)? {
        let Some(name) = path.file_name() else {
            continue;
        };
        if matches!(name.to_str(), Some("deps" | ".fingerprint" | "build")) {
            continue;
        }
        let relative = PathBuf::from(name);
        let metadata = fs::symlink_metadata(&path).map_err(|error| io_error(&path, error))?;
        if metadata.file_type().is_symlink() {
            return Err(unexpected_mixed(&relative, "is a symlink"));
        }
        if metadata.is_dir() {
            if matches!(name.to_str(), Some("incremental" | "examples")) {
                decisions.insert(
                    relative,
                    TopLevelEntry {
                        identity: member_trial::layout_identity(&path)?,
                        action: TopLevelAction::KeepControl,
                    },
                );
                continue;
            }
            return Err(unexpected_mixed(&relative, "is an unrecognized directory"));
        }
        if !metadata.is_file() {
            return Err(unexpected_mixed(
                &relative,
                "is not a regular file or directory",
            ));
        }
        if is_cargo_control_file(name) {
            // Locks and Cargo's bookkeeping files are explained shared control
            // state, not part of the legacy/modern layout decision.
            continue;
        }
        if matches_index(&path, &modern_outputs)? {
            decisions.insert(
                relative,
                TopLevelEntry {
                    identity: member_trial::layout_identity(&path)?,
                    action: TopLevelAction::KeepModern,
                },
            );
            continue;
        }
        if matches_index(&path, &legacy_outputs)? {
            decisions.insert(
                relative,
                TopLevelEntry {
                    identity: member_trial::layout_identity(&path)?,
                    action: TopLevelAction::PruneLegacy,
                },
            );
            continue;
        }
        if name.to_str().is_some_and(|name| name.ends_with(".d")) {
            deferred_dep_info.push((relative, path));
            continue;
        }
        return Err(unexpected_mixed(
            &relative,
            "is neither a modern uplift nor proven legacy output",
        ));
    }

    let canonical_profile = fs::canonicalize(profile_root).map_err(|error| {
        member_trial::PlanError::new(
            "path",
            format!(
                "cannot canonicalize mixed profile {}: {error}",
                profile_root.display()
            ),
        )
    })?;
    for (relative, path) in deferred_dep_info {
        let bytes = fs::read(&path).map_err(|error| io_error(&path, error))?;
        let target = parse_dep_info_target(&bytes).map_err(|detail| {
            unexpected_mixed(
                &relative,
                &format!("has an invalid dep-info target: {detail}"),
            )
        })?;
        let canonical_target = fs::canonicalize(&target).map_err(|error| {
            unexpected_mixed(
                &relative,
                &format!(
                    "dep-info target {} cannot be resolved: {error}",
                    target.display()
                ),
            )
        })?;
        let target_relative = canonical_target
            .strip_prefix(&canonical_profile)
            .map_err(|_| unexpected_mixed(&relative, "dep-info target escapes the profile"))?;
        if target_relative.components().count() != 1 {
            return Err(unexpected_mixed(
                &relative,
                "dep-info target does not name a direct profile entry",
            ));
        }
        let Some(target_entry) = decisions.get(target_relative) else {
            return Err(unexpected_mixed(
                &relative,
                "dep-info target ownership cannot be proven",
            ));
        };
        let action = match target_entry.action {
            TopLevelAction::KeepModern => TopLevelAction::KeepModern,
            TopLevelAction::PruneLegacy => TopLevelAction::PruneLegacy,
            TopLevelAction::KeepControl => {
                return Err(unexpected_mixed(
                    &relative,
                    "dep-info target is a control file, not a compiled output",
                ));
            }
        };
        decisions.insert(
            relative,
            TopLevelEntry {
                identity: member_trial::layout_identity(&path)?,
                action,
            },
        );
    }
    Ok(decisions)
}

fn unexpected_mixed(relative: &Path, detail: &str) -> member_trial::PlanError {
    member_trial::PlanError::new(
        "layout",
        format!(
            "mixed donor top-level entry {} {detail}; refusing to publish unrecognized material",
            relative.display()
        ),
    )
}

fn is_cargo_control_file(name: &OsStr) -> bool {
    matches!(
        name.to_str(),
        Some(".cargo-lock" | ".cargo-build-lock" | ".cargo-artifact-lock" | ".rustc_info.json")
    )
}

fn collect_modern_outputs(
    profile_root: &Path,
    unit_paths: &[PathBuf],
) -> Result<OutputIndex, member_trial::PlanError> {
    let mut index = BTreeMap::new();
    for unit_path in unit_paths {
        let out = profile_root.join(unit_path).join("out");
        let metadata = match fs::symlink_metadata(&out) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(io_error(&out, error)),
        };
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            continue;
        }
        let mut files = Vec::new();
        collect_regular_files_no_follow(&out, &mut files)?;
        for file in files {
            index_output(&mut index, &file)?;
        }
    }
    Ok(index)
}

fn collect_legacy_deps_outputs(
    profile_root: &Path,
    profile: &member_trial::ProfileLayout,
) -> Result<OutputIndex, member_trial::PlanError> {
    let mut index = BTreeMap::new();
    if !profile.legacy.iter().any(|path| path == Path::new("deps")) {
        return Ok(index);
    }
    let deps = profile_root.join("deps");
    let metadata = fs::symlink_metadata(&deps).map_err(|error| io_error(&deps, error))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(unexpected_mixed(
            Path::new("deps"),
            "is not a real directory",
        ));
    }
    for entry in read_dir_sorted(&deps)? {
        let metadata = fs::symlink_metadata(&entry).map_err(|error| io_error(&entry, error))?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            continue;
        }
        index_output(&mut index, &entry)?;
    }
    Ok(index)
}

fn index_output(index: &mut OutputIndex, path: &Path) -> Result<(), member_trial::PlanError> {
    let identity = staging::identity_of(path).map_err(|error| {
        member_trial::PlanError::new(
            "io",
            format!("cannot identify layout output {}: {error}", path.display()),
        )
    })?;
    index
        .entry((identity.size, identity.mtime_ns))
        .or_default()
        .push(path.to_path_buf());
    Ok(())
}

fn collect_regular_files_no_follow(
    root: &Path,
    files: &mut Vec<PathBuf>,
) -> Result<(), member_trial::PlanError> {
    for entry in read_dir_sorted(root)? {
        let metadata = fs::symlink_metadata(&entry).map_err(|error| io_error(&entry, error))?;
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            collect_regular_files_no_follow(&entry, files)?;
        } else if metadata.is_file() {
            files.push(entry);
        }
    }
    Ok(())
}

fn matches_index(path: &Path, index: &OutputIndex) -> Result<bool, member_trial::PlanError> {
    let identity = staging::identity_of(path).map_err(|error| {
        member_trial::PlanError::new(
            "io",
            format!("cannot identify layout entry {}: {error}", path.display()),
        )
    })?;
    let Some(candidates) = index.get(&(identity.size, identity.mtime_ns)) else {
        return Ok(false);
    };
    for candidate in candidates {
        if member_trial::same_file_bytes(candidate, path).map_err(|error| {
            member_trial::PlanError::new(
                "io",
                format!(
                    "cannot compare layout output {} with {}: {error}",
                    candidate.display(),
                    path.display()
                ),
            )
        })? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn collect_retained_paths(
    donor_target: &Path,
    prune: &[PruneEntry],
) -> Result<BTreeSet<PathBuf>, member_trial::PlanError> {
    let prune_dirs: BTreeSet<PathBuf> = prune
        .iter()
        .filter(|entry| entry.kind() == PruneKind::Directory)
        .map(|entry| entry.relative().to_path_buf())
        .collect();
    let prune_files: BTreeSet<PathBuf> = prune
        .iter()
        .filter(|entry| entry.kind() == PruneKind::File)
        .map(|entry| entry.relative().to_path_buf())
        .collect();
    let mut retained = BTreeSet::new();
    collect_retained_under(
        donor_target,
        Path::new(""),
        &prune_dirs,
        &prune_files,
        &mut retained,
    )?;
    Ok(retained)
}

fn collect_retained_under(
    directory: &Path,
    relative: &Path,
    prune_dirs: &BTreeSet<PathBuf>,
    prune_files: &BTreeSet<PathBuf>,
    retained: &mut BTreeSet<PathBuf>,
) -> Result<(), member_trial::PlanError> {
    for entry in read_dir_sorted(directory)? {
        let Some(name) = entry.file_name() else {
            continue;
        };
        let child = relative.join(name);
        if retained_is_pruned(&child, prune_dirs, prune_files) {
            continue;
        }
        retained.insert(child.clone());
        let metadata = fs::symlink_metadata(&entry).map_err(|error| io_error(&entry, error))?;
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            collect_retained_under(&entry, &child, prune_dirs, prune_files, retained)?;
        }
    }
    Ok(())
}

fn retained_is_pruned(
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

/// Whether the whole-target arm preserves all local units (none pruned) or
/// only the planner-approved ones (the rest pruned).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WholeTargetMode {
    /// Clone the donor target and drop every local path-package whole unit,
    /// including nonmembers.
    Basic,
    /// Clone the donor target and drop only local units the member rules
    /// reject; approved local units and every registry/git unit remain.
    Members,
}

/// The planned whole-target seed, ready for staging.
#[derive(Clone, Debug)]
pub struct WholeTargetPlanOut {
    pub plan: WholeTargetPlan,
    pub donor_worktree: PathBuf,
    pub destination_worktree: PathBuf,
    pub mode: WholeTargetMode,
    pub admitted: usize,
    pub excluded: usize,
    /// Known registry/git whole units preserved verbatim by the clone.
    pub external_units: usize,
    pub reasons: BTreeMap<String, usize>,
    pub tag: PreservedTag,
    /// Bindable mixed-layout decision when this donor genuinely coexists with
    /// a recognized old layout. `None` preserves the pure-modern path.
    pub(crate) mixed_layout: Option<MixedLayoutPlan>,
}

/// Preserved `CACHEDIR.TAG` evidence consumed alongside `whole_target_clone`.
#[derive(Clone, Debug, Serialize)]
pub struct PreservedTag {
    pub relative: &'static str,
    pub bytes: u64,
    pub blake3: String,
}

/// Plan the basic arm: inspect locked metadata, prove every package origin,
/// prune every local path-package whole unit, and capture tag evidence.
pub fn plan_basic(
    donor_worktree: &Path,
    recipient_worktree: &Path,
    metadata: &member_trial::CargoMetadata,
    destination_parent_identity: staging::DirIdentity,
) -> Result<WholeTargetPlanOut, member_trial::PlanError> {
    let (donor_worktree, recipient_worktree) = validate_roots(donor_worktree, recipient_worktree)?;
    let donor_target = validate_metadata(
        &metadata.workspace_root,
        &metadata.target_directory,
        &donor_worktree,
    )?;
    let destination_target = validate_recipient(&recipient_worktree)?;
    let origins = member_trial::package_origins(metadata);
    let units =
        member_trial::scan_unit_facts(&donor_worktree, &recipient_worktree, "debug", metadata)?;
    build_plan(
        &donor_worktree,
        &recipient_worktree,
        &donor_target,
        destination_target,
        destination_parent_identity,
        &origins,
        metadata,
        WholeTargetMode::Basic,
        units,
        None,
        BTreeMap::new(),
        Vec::new(),
    )
}

/// Plan the members arm from an already-reviewed member plan. The caller must
/// have refused `member_plan` when `plan` is `None`.
pub fn plan_members(
    donor_worktree: &Path,
    recipient_worktree: &Path,
    metadata: &member_trial::CargoMetadata,
    member_plan: &MemberPlan,
    destination_parent_identity: staging::DirIdentity,
) -> Result<WholeTargetPlanOut, member_trial::PlanError> {
    let (donor_worktree, recipient_worktree) = validate_roots(donor_worktree, recipient_worktree)?;
    let donor_target = validate_metadata(
        &metadata.workspace_root,
        &metadata.target_directory,
        &donor_worktree,
    )?;
    let destination_target = validate_recipient(&recipient_worktree)?;
    let admitted: BTreeSet<(String, String)> = member_plan
        .admitted
        .iter()
        .map(|member| (member.package.clone(), member.unit_hash.clone()))
        .collect();
    let origins = member_trial::package_origins(metadata);
    let mut units = member_plan.units.clone();
    for unit in &mut units {
        match origins.get(&unit.package) {
            Some(Some(origin)) => unit.origin = *origin,
            _ => {
                return Err(member_trial::PlanError::new(
                    "metadata",
                    format!(
                        "modern unit package {:?} is absent or has ambiguous local/external ownership; \
                         refusing to guess",
                        unit.package
                    ),
                ));
            }
        }
    }
    let excluded_reasons: BTreeMap<(String, String), String> = member_plan
        .excluded
        .iter()
        .map(|member| {
            (
                (member.package.clone(), member.unit_hash.clone()),
                member.reason.to_owned(),
            )
        })
        .collect();
    // Only local approved units may receive the existing uniform timestamp
    // offset. Registry and git units stay byte-and-timestamp verbatim.
    let mut local_approved_paths: BTreeSet<PathBuf> = BTreeSet::new();
    for unit in &units {
        if unit.origin != member_trial::PackageOrigin::LocalPath
            || !admitted.contains(&(unit.package.clone(), unit.hash.clone()))
        {
            continue;
        }
        local_approved_paths.insert(unit.directory.clone());
        local_approved_paths.extend(unit.uplift.iter().cloned());
    }
    let timestamp_files: Vec<PathBuf> = member_plan
        .plan
        .as_ref()
        .map(|seed_plan| {
            seed_plan
                .artifacts()
                .iter()
                .map(|artifact| artifact.relative().to_path_buf())
                .filter(|relative| {
                    local_approved_paths
                        .iter()
                        .any(|path| relative == path || relative.starts_with(path))
                })
                .collect()
        })
        .unwrap_or_default();
    build_plan(
        &donor_worktree,
        &recipient_worktree,
        &donor_target,
        destination_target,
        destination_parent_identity,
        &origins,
        metadata,
        WholeTargetMode::Members,
        units,
        Some(admitted),
        excluded_reasons,
        timestamp_files,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_plan(
    donor_worktree: &Path,
    destination_worktree: &Path,
    donor_target: &Path,
    destination_target: PathBuf,
    destination_parent_identity: staging::DirIdentity,
    origins: &BTreeMap<String, Option<member_trial::PackageOrigin>>,
    metadata: &member_trial::CargoMetadata,
    mode: WholeTargetMode,
    units: Vec<UnitFacts>,
    admitted: Option<BTreeSet<(String, String)>>,
    excluded_reasons: BTreeMap<(String, String), String>,
    timestamp_files: Vec<PathBuf>,
) -> Result<WholeTargetPlanOut, member_trial::PlanError> {
    let mut prune = Vec::new();
    let profile_root = donor_target.join("debug");
    let mixed_layout = plan_mixed_layout(&profile_root)?;
    if let Some(mixed) = &mixed_layout {
        for legacy in &mixed.profile.legacy {
            prune.push(PruneEntry::directory(Path::new("debug").join(legacy)));
        }
        for (relative, entry) in &mixed.top_level {
            if entry.action == TopLevelAction::PruneLegacy {
                prune.push(PruneEntry::file(Path::new("debug").join(relative)));
            }
        }
    }
    let mut local_admitted = 0_usize;
    let mut local_excluded = 0_usize;
    let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
    let mut pruned_aliases: BTreeSet<PathBuf> = BTreeSet::new();
    let mut kept_aliases: BTreeSet<PathBuf> = BTreeSet::new();
    let mut pruned_units: BTreeSet<PathBuf> = BTreeSet::new();
    let mut kept_units: BTreeSet<PathBuf> = BTreeSet::new();
    let mut all_units: BTreeSet<PathBuf> = BTreeSet::new();
    let mut all_aliases: BTreeSet<PathBuf> = BTreeSet::new();

    let example_prefix = Path::new(EXAMPLE_ALIAS_DIR);
    for unit in &units {
        let top_level_uplift = unit
            .uplift
            .iter()
            .filter(|alias| !alias.starts_with(example_prefix));
        all_units.insert(unit.directory.clone());
        all_aliases.extend(top_level_uplift.clone().cloned());
        if unit.origin != member_trial::PackageOrigin::LocalPath {
            continue;
        }
        let key = (unit.package.clone(), unit.hash.clone());
        let keep = mode == WholeTargetMode::Members
            && admitted
                .as_ref()
                .is_some_and(|admitted| admitted.contains(&key));
        if keep {
            local_admitted += 1;
            kept_units.insert(unit.directory.clone());
            kept_aliases.extend(top_level_uplift.cloned());
            continue;
        }
        local_excluded += 1;
        let reason = excluded_reasons
            .get(&key)
            .cloned()
            .unwrap_or_else(|| REASON_LOCAL_PATH.to_owned());
        *reasons.entry(reason).or_insert(0) += 1;
        prune.push(PruneEntry::directory(unit.directory.clone()));
        pruned_units.insert(unit.directory.clone());
        pruned_aliases.extend(top_level_uplift.cloned());
    }
    prune.extend(plan_example_aliases(donor_target, &units, &pruned_units)?);

    // Decode every top-level dep-info alias when any local unit is being
    // pruned. Cargo escapes spaces and other make-special bytes with a
    // backslash; a local alias we cannot decode or attribute is refused
    // instead of being left behind accidentally. Unrelated/external aliases
    // are left untouched.
    let local_names = local_target_names(origins, metadata);
    if !pruned_units.is_empty() || !pruned_aliases.is_empty() {
        let canonical_pruned_units = canonical_relative_set(donor_target, &pruned_units)?;
        let canonical_pruned_aliases = canonical_relative_set(donor_target, &pruned_aliases)?;
        let canonical_kept_units = canonical_relative_set(donor_target, &kept_units)?;
        let canonical_kept_aliases = canonical_relative_set(donor_target, &kept_aliases)?;
        let canonical_all_units = canonical_relative_set(donor_target, &all_units)?;
        let canonical_all_aliases = canonical_relative_set(donor_target, &all_aliases)?;
        for path in read_dir_sorted(&profile_root)? {
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let Some(stem) = name.strip_suffix(".d") else {
                continue;
            };
            let local_alias = local_names.contains(stem)
                || stem
                    .strip_prefix("lib")
                    .is_some_and(|stem| local_names.contains(stem));
            let metadata = fs::symlink_metadata(&path).map_err(|error| io_error(&path, error))?;
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                if local_alias {
                    return Err(member_trial::PlanError::new(
                        "path",
                        format!(
                            "local dep-info alias {} is not a regular non-symlink file",
                            path.display()
                        ),
                    ));
                }
                continue;
            }
            let bytes = match fs::read(&path) {
                Ok(bytes) => bytes,
                Err(error) if local_alias => return Err(io_error(&path, error)),
                Err(_) => continue,
            };
            let target = match parse_dep_info_target(&bytes) {
                Ok(target) => target,
                Err(detail) if local_alias => {
                    return Err(member_trial::PlanError::new(
                        "path",
                        format!(
                            "cannot decode local dep-info alias {}: {detail}",
                            path.display()
                        ),
                    ));
                }
                Err(_) => continue,
            };
            if !target.is_absolute() {
                if local_alias {
                    return Err(member_trial::PlanError::new(
                        "path",
                        format!(
                            "local dep-info alias {} names a non-absolute target {}",
                            path.display(),
                            target.display()
                        ),
                    ));
                }
                continue;
            }
            let canonical_target = match fs::canonicalize(&target) {
                Ok(target) => target,
                Err(error) if local_alias => {
                    return Err(member_trial::PlanError::new(
                        "path",
                        format!(
                            "local dep-info alias {} target {} cannot be resolved: {error}",
                            path.display(),
                            target.display()
                        ),
                    ));
                }
                Err(_) => continue,
            };
            let pruned = canonical_pruned_aliases.contains(&canonical_target)
                || path_is_under_any(&canonical_target, &canonical_pruned_units);
            let kept = if local_alias {
                canonical_kept_aliases.contains(&canonical_target)
                    || path_is_under_any(&canonical_target, &canonical_kept_units)
            } else {
                canonical_kept_aliases.contains(&canonical_target)
                    || path_is_under_any(&canonical_target, &canonical_kept_units)
                    || canonical_all_aliases.contains(&canonical_target)
                    || path_is_under_any(&canonical_target, &canonical_all_units)
            };
            if pruned {
                prune.push(PruneEntry::file(
                    path.strip_prefix(donor_target)
                        .map_err(|_| {
                            member_trial::PlanError::new("path", "alias escapes donor target")
                        })?
                        .to_path_buf(),
                ));
            } else if !kept && local_alias {
                return Err(member_trial::PlanError::new(
                    "path",
                    format!(
                        "local dep-info alias {} target {} belongs to no observed unit",
                        path.display(),
                        target.display()
                    ),
                ));
            }
        }
    }

    // Every incremental session belongs to a local path package. Attribute
    // each one to exactly one local target or refuse instead of guessing.
    let incremental = profile_root.join("incremental");
    match fs::read_dir(&incremental) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry.map_err(|error| io_error(&incremental, error))?;
                let name = entry.file_name().to_string_lossy().to_string();
                let matches: Vec<&String> = local_names
                    .iter()
                    .filter(|target| incremental_matches(&name, target))
                    .collect();
                match matches.len() {
                    0 => {
                        return Err(member_trial::PlanError::new(
                            "metadata",
                            format!("incremental side state {name} cannot be proven local"),
                        ));
                    }
                    1 => prune.push(PruneEntry::directory(
                        entry
                            .path()
                            .strip_prefix(donor_target)
                            .map_err(|_| {
                                member_trial::PlanError::new(
                                    "path",
                                    "incremental path escapes donor target",
                                )
                            })?
                            .to_path_buf(),
                    )),
                    _ => {
                        return Err(member_trial::PlanError::new(
                            "metadata",
                            format!("incremental side state {name} maps to multiple packages"),
                        ));
                    }
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(io_error(&incremental, error)),
    }

    for uplift in &pruned_aliases {
        prune.push(PruneEntry::file(uplift.clone()));
    }

    let expected_retained = if mixed_layout.is_some() {
        Some(collect_retained_paths(donor_target, &prune)?)
    } else {
        None
    };
    let tag = preserved_tag(donor_target)?;
    let source_scope = staging::SourceScope::attest(donor_target.to_path_buf())
        .map_err(|error| member_trial::PlanError::new("plan", error.to_string()))?;
    let mut plan = WholeTargetPlan::new_with_parent_identity(
        source_scope,
        destination_target,
        prune,
        timestamp_files,
        Some(destination_parent_identity),
    )
    .map_err(|error| member_trial::PlanError::new("plan", error.to_string()))?;
    if let Some(expected) = expected_retained {
        plan = plan.with_expected_retained(expected);
    }

    Ok(WholeTargetPlanOut {
        plan,
        donor_worktree: donor_worktree.to_path_buf(),
        destination_worktree: destination_worktree.to_path_buf(),
        mode,
        admitted: match mode {
            WholeTargetMode::Basic => 0,
            WholeTargetMode::Members => local_admitted,
        },
        excluded: local_excluded,
        external_units: units
            .iter()
            .filter(|unit| unit.origin != member_trial::PackageOrigin::LocalPath)
            .count(),
        reasons,
        tag,
        mixed_layout,
    })
}

fn canonical_relative_set(
    donor_target: &Path,
    paths: &BTreeSet<PathBuf>,
) -> Result<BTreeSet<PathBuf>, member_trial::PlanError> {
    paths
        .iter()
        .map(|relative| {
            fs::canonicalize(donor_target.join(relative)).map_err(|error| {
                member_trial::PlanError::new(
                    "path",
                    format!(
                        "cannot canonicalize donor path {}: {error}",
                        donor_target.join(relative).display()
                    ),
                )
            })
        })
        .collect()
}

fn path_is_under_any(path: &Path, roots: &BTreeSet<PathBuf>) -> bool {
    roots
        .iter()
        .any(|root| path == root || path.starts_with(root))
}

/// Decode the target path of the first dep-info rule.
///
/// Cargo/rustc emit make-style escapes for spaces, `#`, `:`, and backslashes.
/// The rule separator is an unescaped `: ` sequence.
fn parse_dep_info_target(bytes: &[u8]) -> Result<PathBuf, &'static str> {
    let line = bytes
        .split(|byte| *byte == b'\n')
        .next()
        .ok_or("empty dep-info")?;
    let mut output = Vec::new();
    let mut index = 0;
    while index < line.len() {
        match line[index] {
            b'\\' => {
                let Some(next) = line.get(index + 1) else {
                    return Err("trailing escape");
                };
                output.push(*next);
                index += 2;
            }
            b':' if line.get(index + 1) == Some(&b' ') => {
                if output.is_empty() {
                    return Err("empty target");
                }
                return Ok(PathBuf::from(std::ffi::OsString::from_vec(output)));
            }
            byte => {
                output.push(byte);
                index += 1;
            }
        }
    }
    Err("missing rule separator")
}

fn validate_roots(
    donor_worktree: &Path,
    recipient_worktree: &Path,
) -> Result<(PathBuf, PathBuf), member_trial::PlanError> {
    let donor_worktree = member_trial::canonical_real_dir("donor worktree", donor_worktree)?;
    let recipient_worktree =
        member_trial::canonical_real_dir("recipient worktree", recipient_worktree)?;
    if donor_worktree == recipient_worktree {
        return Err(member_trial::PlanError::new(
            "usage",
            "donor and recipient worktrees must be distinct",
        ));
    }
    if donor_worktree.starts_with(&recipient_worktree)
        || recipient_worktree.starts_with(&donor_worktree)
    {
        return Err(member_trial::PlanError::new(
            "usage",
            "donor and recipient worktrees must not contain one another",
        ));
    }
    Ok((donor_worktree, recipient_worktree))
}

fn validate_metadata(
    workspace_root: &Path,
    target_directory: &Path,
    donor_worktree: &Path,
) -> Result<PathBuf, member_trial::PlanError> {
    let donor_target =
        member_trial::canonical_real_dir("donor target", &donor_worktree.join("target"))?;
    let workspace_root =
        member_trial::canonical_real_dir("metadata workspace root", workspace_root)?;
    if workspace_root != donor_worktree {
        return Err(member_trial::PlanError::new(
            "metadata",
            format!(
                "cargo metadata workspace root {} is not the donor worktree",
                workspace_root.display()
            ),
        ));
    }
    let metadata_target =
        member_trial::canonical_real_dir("metadata target directory", target_directory)?;
    if metadata_target != donor_target {
        return Err(member_trial::PlanError::new(
            "metadata",
            format!(
                "cargo metadata target directory {} is not the donor target",
                metadata_target.display()
            ),
        ));
    }
    member_trial::reject_legacy_layout(&donor_target.join("debug"))?;
    reject_populated_unsupported_profiles(&donor_target)?;
    Ok(donor_target)
}

/// Refuse a donor target that contains populated profile state outside the
/// single supported `debug` profile. Cloning such a profile would silently
/// leave local units/aliases that this trial cannot safely prune.
fn reject_populated_unsupported_profiles(
    donor_target: &Path,
) -> Result<(), member_trial::PlanError> {
    let identity = staging::directory_identity_of(donor_target)
        .map_err(|error| member_trial::PlanError::new("path", error.to_string()))?;
    let root = CheckedParent::open_path(donor_target, identity)
        .map_err(|error| io_error(donor_target, error))?;
    for name in root
        .list_names()
        .map_err(|error| io_error(donor_target, error))?
    {
        if name != "debug" {
            check_unsupported_profile(&root, &name, true)?;
        }
    }
    Ok(())
}

fn check_unsupported_profile(
    parent: &CheckedParent,
    name: &OsStr,
    check_nested: bool,
) -> Result<(), member_trial::PlanError> {
    let path = parent.path().join(name);
    let snapshot = parent
        .child_snapshot(name)
        .map_err(|error| io_error(&path, error))?;
    if snapshot.kind != ChildKind::Directory {
        return Ok(());
    }
    let directory = parent
        .open_child(
            name,
            Some(staging::DirIdentity {
                volume: snapshot.volume,
                file_id: snapshot.file_id,
            }),
        )
        .map_err(|error| io_error(&path, error))?;
    let names = directory
        .list_names()
        .map_err(|error| io_error(&path, error))?;
    let has_marker = names.iter().any(|entry| {
        matches!(
            entry.to_str(),
            Some(
                "build"
                    | "incremental"
                    | ".fingerprint"
                    | "deps"
                    | ".cargo-lock"
                    | ".cargo-build-lock"
                    | ".cargo-artifact-lock"
            )
        )
    });
    if has_marker || (!names.is_empty() && (name == "debug" || name == "release")) {
        return Err(member_trial::PlanError::new(
            "layout",
            format!(
                "donor target contains populated unsupported profile {}; only the root debug profile is in scope",
                path.display()
            ),
        ));
    }
    // Cargo also writes target/<triple>/<profile>; never scan beneath that level.
    if check_nested {
        for name in names {
            check_unsupported_profile(&directory, &name, false)?;
        }
    }
    Ok(())
}

fn validate_recipient(recipient_worktree: &Path) -> Result<PathBuf, member_trial::PlanError> {
    let recipient_worktree =
        member_trial::canonical_real_dir("recipient worktree", recipient_worktree)?;
    let destination_target = recipient_worktree.join("target");
    match fs::symlink_metadata(&destination_target) {
        Ok(_) => {
            return Err(member_trial::PlanError::new(
                "usage",
                format!(
                    "destination target {} already exists",
                    destination_target.display()
                ),
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(io_error(&destination_target, error)),
    }
    Ok(destination_target)
}

fn read_dir_sorted(path: &Path) -> Result<Vec<PathBuf>, member_trial::PlanError> {
    let mut entries = fs::read_dir(path)
        .map_err(|error| io_error(path, error))?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| io_error(path, error))?;
    entries.sort();
    Ok(entries)
}

fn io_error(path: &Path, error: std::io::Error) -> member_trial::PlanError {
    member_trial::PlanError::new("io", format!("{}: {error}", path.display()))
}

/// Only exact Cargo example outputs and their own dep-info sidecars may be
/// pruned. Inspect this directory even without claims: an unsupported linked
/// output cannot safely survive the clone.
fn plan_example_aliases(
    donor_target: &Path,
    units: &[UnitFacts],
    pruned_units: &BTreeSet<PathBuf>,
) -> Result<Vec<PruneEntry>, member_trial::PlanError> {
    let prefix = Path::new(EXAMPLE_ALIAS_DIR);
    let examples = donor_target.join(prefix);
    let mut claims = BTreeSet::new();
    for unit in units {
        for alias in unit.uplift.iter().filter(|alias| alias.starts_with(prefix)) {
            if alias.parent() != Some(prefix)
                || unit.origin != member_trial::PackageOrigin::LocalPath
                || !pruned_units.contains(&unit.directory)
                || !claims.insert(alias.clone())
            {
                return Err(member_trial::PlanError::new(
                    "path",
                    format!(
                        "example alias {} does not have a unique pruned local owner",
                        alias.display()
                    ),
                ));
            }
        }
    }
    let entries = match fs::symlink_metadata(&examples) {
        Ok(metadata) if metadata.is_dir() => read_dir_sorted(&examples)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && claims.is_empty() => {
            return Ok(Vec::new());
        }
        Err(error) => return Err(io_error(&examples, error)),
        Ok(_) => {
            return Err(member_trial::PlanError::new(
                "path",
                format!(
                    "example output directory {} is not a real directory",
                    examples.display()
                ),
            ));
        }
    };
    let mut prune = Vec::new();
    let mut unresolved = claims.clone();
    for path in entries {
        let relative = prefix.join(path.file_name().expect("directory entry has a name"));
        let refuse = |detail: &str| {
            member_trial::PlanError::new(
                "path",
                format!("example output {}: {detail}", path.display()),
            )
        };
        if !fs::symlink_metadata(&path)
            .map_err(|error| io_error(&path, error))?
            .is_file()
        {
            return Err(refuse("not a regular non-symlink file"));
        }
        if !unresolved.remove(&relative) {
            if path.extension() != Some(OsStr::new("d")) {
                return Err(refuse("no matching unit output"));
            }
            let bytes = fs::read(&path).map_err(|error| io_error(&path, error))?;
            let target = parse_dep_info_target(&bytes).map_err(refuse)?;
            let sibling = target.file_name().map(|name| prefix.join(name));
            // Multi-crate-type examples share one .d keyed by the library
            // stem. Cargo's first rule names one of those proven outputs.
            if !sibling.is_some_and(|alias| {
                claims.contains(&alias) && alias.with_extension("d") == relative
            }) || !target.is_absolute()
                || target
                    .parent()
                    .and_then(|parent| fs::canonicalize(parent).ok())
                    .as_deref()
                    != Some(examples.as_path())
            {
                return Err(refuse("dep-info does not name a proven sibling alias"));
            }
        }
        prune.push(PruneEntry::file(relative));
    }
    if let Some(path) = unresolved.first() {
        return Err(member_trial::PlanError::new(
            "path",
            format!(
                "example alias {} disappeared during planning",
                path.display()
            ),
        ));
    }
    Ok(prune)
}

fn incremental_matches(name: &str, target: &str) -> bool {
    let Some(rest) = name.strip_prefix(target) else {
        return false;
    };
    let Some(hash) = rest.strip_prefix('-') else {
        return false;
    };
    !hash.is_empty() && !hash.contains('-')
}

fn local_target_names(
    origins: &BTreeMap<String, Option<member_trial::PackageOrigin>>,
    metadata: &member_trial::CargoMetadata,
) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for (package, origin) in origins {
        let Some(origin) = origin else { continue };
        if *origin != member_trial::PackageOrigin::LocalPath {
            continue;
        }
        names.insert(package.clone());
        names.insert(package.replace('-', "_"));
        if let Some(pkg) = metadata.packages.iter().find(|p| p.name == *package) {
            for target in &pkg.targets {
                if !target.name.is_empty() {
                    names.insert(target.name.clone());
                    names.insert(target.name.replace('-', "_"));
                }
            }
        }
    }
    names
}

fn preserved_tag(donor_target: &Path) -> Result<PreservedTag, member_trial::PlanError> {
    let path = donor_target.join(CACHEDIR_TAG);
    let metadata = fs::symlink_metadata(&path).map_err(|error| io_error(&path, error))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(member_trial::PlanError::new(
            "path",
            format!("{} is not a regular non-symlink file", path.display()),
        ));
    }
    if metadata.len() == 0 || metadata.len() > MAX_CACHEDIR_TAG_BYTES {
        return Err(member_trial::PlanError::new(
            "path",
            format!("{} has unsupported size {}", path.display(), metadata.len()),
        ));
    }
    let mut hasher = Hasher::new();
    let mut file = fs::File::open(&path).map_err(|error| io_error(&path, error))?;
    std::io::copy(&mut file, &mut hasher).map_err(|error| io_error(&path, error))?;
    Ok(PreservedTag {
        relative: CACHEDIR_TAG,
        bytes: metadata.len(),
        blake3: hasher.finalize().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn duplicate_example_alias_claims_fail_closed() {
        let target = tempfile::TempDir::new().unwrap();
        let unit = |package: &str, hash: &str| UnitFacts {
            package: package.to_owned(),
            hash: hash.to_owned(),
            origin: member_trial::PackageOrigin::LocalPath,
            directory: PathBuf::from(format!("debug/build/{package}/{hash}")),
            uplift: vec![PathBuf::from("debug/examples/demo")],
        };
        let units = [
            unit("one", "0000000000000000"),
            unit("two", "1111111111111111"),
        ];
        let pruned = units.iter().map(|unit| unit.directory.clone()).collect();
        let error = plan_example_aliases(target.path(), &units, &pruned)
            .expect_err("duplicate example alias ownership must fail closed");
        assert_eq!(error.kind(), "path");
        assert!(
            error.to_string().contains("unique pruned local owner"),
            "{error}"
        );
    }

    #[test]
    fn unsupported_or_unowned_example_entries_refuse_without_pruning() {
        for name in ["libdemo.dylib", "demo.d", "demo.dSYM"] {
            let target = tempfile::TempDir::new().unwrap();
            let examples = target.path().join(EXAMPLE_ALIAS_DIR);
            fs::create_dir_all(&examples).unwrap();
            let path = examples.join(name);
            if name.ends_with("dSYM") {
                fs::create_dir(&path).unwrap();
            } else {
                fs::write(&path, b"unproven").unwrap();
            }
            let error = plan_example_aliases(target.path(), &[], &BTreeSet::new())
                .expect_err("an entry without an owner must not survive the clone");
            assert_eq!(error.kind(), "path");
            assert!(error.to_string().contains(name), "{error}");
            assert!(path.exists());
        }
    }

    #[test]
    fn example_dep_info_must_name_its_own_proven_sibling() {
        let target = tempfile::TempDir::new().unwrap();
        let examples = target.path().join(EXAMPLE_ALIAS_DIR);
        fs::create_dir_all(&examples).unwrap();
        let alias = examples.join("libdemo.dylib");
        let sidecar = examples.join("other.d");
        fs::write(&alias, b"linked").unwrap();
        fs::write(&sidecar, format!("{}: source.rs\n", alias.display())).unwrap();
        let unit = UnitFacts {
            package: "one".into(),
            hash: "0000000000000000".into(),
            origin: member_trial::PackageOrigin::LocalPath,
            directory: "debug/build/one/0000000000000000".into(),
            uplift: vec!["debug/examples/libdemo.dylib".into()],
        };
        let pruned = BTreeSet::from([unit.directory.clone()]);
        let error = plan_example_aliases(target.path(), &[unit], &pruned)
            .expect_err("a .d that points to a different stem must not be pruned");
        assert_eq!(error.kind(), "path");
        assert!(
            error
                .to_string()
                .contains("does not name a proven sibling alias"),
            "{error}"
        );
        assert!(alias.exists() && sidecar.exists());
    }

    #[test]
    fn incremental_name_matches_only_the_exact_target_prefix() {
        assert!(incremental_matches("env_probe-abc123", "env_probe"));
        assert!(!incremental_matches("env_probe_extra-abc123", "env_probe"));
        assert!(!incremental_matches("env_probe", "env_probe"));
        assert!(!incremental_matches("leaf-abc-def", "leaf"));
    }

    #[test]
    fn dep_info_target_decodes_cargo_escapes_and_stops_at_rule_separator() {
        assert_eq!(
            parse_dep_info_target(b"/tmp/target/debug/libx.rlib: /tmp/src/lib.rs\n").unwrap(),
            PathBuf::from("/tmp/target/debug/libx.rlib")
        );
        assert_eq!(
            parse_dep_info_target(b"/tmp/target/debug/libmy\\ app.rlib: /tmp/src/lib.rs\n")
                .unwrap(),
            PathBuf::from("/tmp/target/debug/libmy app.rlib")
        );
        assert_eq!(
            parse_dep_info_target(b"/tmp/target/debug/liba\\:b.rlib: /tmp/src/lib.rs\n").unwrap(),
            PathBuf::from("/tmp/target/debug/liba:b.rlib")
        );
        assert!(parse_dep_info_target(b"").is_err());
    }

    fn write_positive_unit(profile: &Path, package: &str, hash: &str) {
        let unit = profile.join("build").join(package).join(hash);
        fs::create_dir_all(unit.join("fingerprint")).unwrap();
        fs::create_dir_all(unit.join("out")).unwrap();
        fs::write(
            unit.join("fingerprint").join(format!("lib-{package}.json")),
            br#"{"rustc":1,"features":"[]","target":1,"profile":1,"path":1,"deps":[]}"#,
        )
        .unwrap();
        fs::write(
            unit.join("out").join(format!("lib{package}-{hash}.rlib")),
            b"modern-rlib",
        )
        .unwrap();
    }

    fn write_dep_info(path: &Path, target: &Path) {
        fs::write(path, format!("{}: src/lib.rs\n", target.display())).unwrap();
    }

    #[test]
    fn mixed_top_level_old_only_outputs_are_proven_and_pruned() {
        let temp = tempfile::TempDir::new().unwrap();
        let profile = temp.path();
        fs::create_dir_all(profile.join(".fingerprint")).unwrap();
        fs::create_dir_all(profile.join("deps")).unwrap();
        fs::create_dir_all(profile.join("incremental/old-abc123")).unwrap();
        fs::create_dir_all(profile.join("examples")).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        write_positive_unit(profile, "app", "0123456789abcdef");

        let modern_top = profile.join("libapp.rlib");
        fs::hard_link(
            profile.join("build/app/0123456789abcdef/out/libapp-0123456789abcdef.rlib"),
            &modern_top,
        )
        .unwrap();
        write_dep_info(&profile.join("libapp.d"), &modern_top);

        let deps = profile.join("deps");
        fs::write(deps.join("tool-1111111111111111"), b"old-tool").unwrap();
        fs::write(deps.join("libold-2222222222222222.rlib"), b"old-rlib").unwrap();
        let old_tool = profile.join("tool");
        fs::hard_link(deps.join("tool-1111111111111111"), &old_tool).unwrap();
        write_dep_info(&profile.join("tool.d"), &old_tool);
        let old_lib = profile.join("libold.rlib");
        fs::hard_link(deps.join("libold-2222222222222222.rlib"), &old_lib).unwrap();
        write_dep_info(&profile.join("libold.d"), &old_lib);

        let legacy_script = profile.join("build/scripted-3333333333333333");
        fs::create_dir_all(legacy_script.join("out")).unwrap();
        fs::write(legacy_script.join("output"), b"legacy").unwrap();
        fs::write(legacy_script.join("root-output"), b"legacy-root").unwrap();

        let mixed = plan_mixed_layout(profile)
            .expect("mixed plan")
            .expect("mixed layout");
        assert_eq!(mixed.profile.kind, member_trial::ProfileKind::Mixed);
        for kept in ["libapp.rlib", "libapp.d", "incremental", "examples"] {
            let entry = mixed.top_level.get(Path::new(kept)).expect(kept);
            assert_ne!(entry.action, TopLevelAction::PruneLegacy, "{kept}");
        }
        for omitted in ["tool", "tool.d", "libold.rlib", "libold.d"] {
            assert_eq!(
                mixed
                    .top_level
                    .get(Path::new(omitted))
                    .map(|entry| entry.action),
                Some(TopLevelAction::PruneLegacy),
                "{omitted}"
            );
        }
        assert!(
            mixed
                .profile
                .legacy
                .contains(&PathBuf::from("build/scripted-3333333333333333"))
        );
    }

    #[test]
    fn mixed_top_level_unknown_or_changed_artifact_refuses() {
        let temp = tempfile::TempDir::new().unwrap();
        let profile = temp.path();
        fs::create_dir_all(profile.join(".fingerprint")).unwrap();
        fs::create_dir_all(profile.join("deps")).unwrap();
        write_positive_unit(profile, "app", "0123456789abcdef");
        let modern_top = profile.join("libapp.rlib");
        fs::hard_link(
            profile.join("build/app/0123456789abcdef/out/libapp-0123456789abcdef.rlib"),
            &modern_top,
        )
        .unwrap();
        fs::write(profile.join("mystery"), b"unknown material").unwrap();
        let error = plan_mixed_layout(profile).unwrap_err();
        assert_eq!(error.kind(), "layout");
        assert!(error.to_string().contains("mystery"), "{error}");

        let mixed = {
            fs::remove_file(profile.join("mystery")).unwrap();
            plan_mixed_layout(profile)
                .expect("mixed plan")
                .expect("mixed layout")
        };
        // Replacing the modern-owned top-level file with unexplained bytes
        // changes the live decision and must refuse at publication recheck.
        fs::remove_file(&modern_top).unwrap();
        fs::write(&modern_top, b"changed bytes").unwrap();
        assert!(
            revalidate_mixed_layout(profile, &mixed)
                .unwrap_err()
                .contains("changed")
        );
    }

    #[test]
    fn basic_prunes_every_local_unit_and_never_names_a_registry_unit() {
        let temp = tempfile::TempDir::new().unwrap();
        let donor = temp.path().join("donor");
        let destination = temp.path().join("dst");
        fs::create_dir_all(donor.join("src")).unwrap();
        fs::create_dir_all(donor.join("localpkg")).unwrap();
        fs::create_dir_all(donor.join("regpkg")).unwrap();
        fs::create_dir_all(&destination).unwrap();
        let target = donor.join("target");
        for (package, hash, class) in [
            ("localpkg", "aaaaaaaaaaaaaaaa", "lib-localpkg"),
            ("regpkg", "bbbbbbbbbbbbbbbb", "lib-regpkg"),
        ] {
            let unit = target.join("debug/build").join(package).join(hash);
            fs::create_dir_all(unit.join("fingerprint")).unwrap();
            fs::create_dir_all(unit.join("out")).unwrap();
            fs::write(
                unit.join("fingerprint").join(format!("{class}.json")),
                br#"{"rustc":1,"features":"[]","target":1,"profile":1,"path":1,"deps":[]}"#,
            )
            .unwrap();
            fs::write(unit.join("out").join(format!("{package}.rlib")), b"rlib").unwrap();
        }
        let legacy_script = target.join("debug/build/localpkg-cccccccccccccccc");
        fs::create_dir_all(legacy_script.join("out")).unwrap();
        fs::write(legacy_script.join("output"), b"legacy output").unwrap();
        fs::write(legacy_script.join("root-output"), b"legacy root").unwrap();
        fs::create_dir_all(target.join("debug/.fingerprint/localpkg-aaaaaaaaaaaaaaaa")).unwrap();
        fs::create_dir_all(target.join("debug/deps")).unwrap();
        fs::create_dir_all(target.join("debug/incremental/localpkg-abc123/session")).unwrap();
        let alias_target = target.join("debug/libmy app.rlib");
        fs::hard_link(
            target.join("debug/build/localpkg/aaaaaaaaaaaaaaaa/out/localpkg.rlib"),
            &alias_target,
        )
        .unwrap();
        let alias = format!(
            "{}: {}\n",
            alias_target.display().to_string().replace(' ', "\\ "),
            donor.join("src/lib.rs").display()
        );
        fs::write(target.join("debug/libmy app.d"), alias).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), b"Signature: fixture\n").unwrap();

        let metadata = member_trial::CargoMetadata {
            workspace_root: donor.clone(),
            target_directory: target.clone(),
            workspace_members: Vec::new(),
            packages: Vec::new(),
        };
        let units = vec![
            UnitFacts {
                package: "localpkg".to_owned(),
                hash: "aaaaaaaaaaaaaaaa".to_owned(),
                origin: member_trial::PackageOrigin::LocalPath,
                directory: PathBuf::from("debug/build/localpkg/aaaaaaaaaaaaaaaa"),
                uplift: vec![PathBuf::from("debug/libmy app.rlib")],
            },
            UnitFacts {
                package: "regpkg".to_owned(),
                hash: "bbbbbbbbbbbbbbbb".to_owned(),
                origin: member_trial::PackageOrigin::Registry,
                directory: PathBuf::from("debug/build/regpkg/bbbbbbbbbbbbbbbb"),
                uplift: Vec::new(),
            },
        ];
        let outcome = build_plan(
            &donor,
            &destination,
            &target,
            destination.join("target"),
            staging::directory_identity_of(&destination).unwrap(),
            &BTreeMap::from([
                (
                    "localpkg".to_owned(),
                    Some(member_trial::PackageOrigin::LocalPath),
                ),
                (
                    "regpkg".to_owned(),
                    Some(member_trial::PackageOrigin::Registry),
                ),
            ]),
            &metadata,
            WholeTargetMode::Basic,
            units,
            None,
            BTreeMap::new(),
            Vec::new(),
        )
        .expect("basic whole-target plan");

        assert_eq!(outcome.admitted, 0);
        assert_eq!(outcome.excluded, 1);
        assert_eq!(outcome.reasons.get(REASON_LOCAL_PATH), Some(&1));
        let pruned: Vec<&Path> = outcome
            .plan
            .prune()
            .iter()
            .map(PruneEntry::relative)
            .collect();
        assert!(pruned.contains(&Path::new("debug/build/localpkg/aaaaaaaaaaaaaaaa")));
        assert!(pruned.contains(&Path::new("debug/build/localpkg-cccccccccccccccc")));
        assert!(pruned.contains(&Path::new("debug/.fingerprint")));
        assert!(pruned.contains(&Path::new("debug/deps")));
        assert!(pruned.contains(&Path::new("debug/incremental/localpkg-abc123")));
        assert!(pruned.contains(&Path::new("debug/libmy app.rlib")));
        assert!(pruned.contains(&Path::new("debug/libmy app.d")));
        assert!(
            !pruned
                .iter()
                .any(|path| path.starts_with("debug/build/regpkg")),
            "registry units must never be pruned"
        );
        let expected = outcome
            .plan
            .expected_retained()
            .expect("mixed plans bind the retained path set");
        for omitted in [
            "debug/.fingerprint",
            "debug/deps",
            "debug/build/localpkg/aaaaaaaaaaaaaaaa",
            "debug/build/localpkg-cccccccccccccccc",
            "debug/incremental/localpkg-abc123",
            "debug/libmy app.rlib",
            "debug/libmy app.d",
        ] {
            assert!(
                !expected.contains(Path::new(omitted)),
                "legacy/pruned path {omitted} must not be retained"
            );
        }
        for kept in [
            "CACHEDIR.TAG",
            "debug/build/regpkg/bbbbbbbbbbbbbbbb/fingerprint",
            "debug/build/regpkg/bbbbbbbbbbbbbbbb/out/regpkg.rlib",
        ] {
            assert!(
                expected.contains(Path::new(kept)),
                "modern control/registry path {kept} must be retained"
            );
        }
        assert_eq!(outcome.tag.relative, CACHEDIR_TAG);
    }

    #[test]
    fn populated_unsupported_profile_is_refused() {
        for (profile, entry) in [
            ("aarch64-apple-darwin/debug", "liblocal.rlib"),
            ("release", "liblocal.rlib"),
            (
                "aarch64-apple-darwin/custom",
                "build/localpkg/aaaaaaaaaaaaaaaa/artifact",
            ),
        ] {
            let temp = tempfile::TempDir::new().unwrap();
            let target = temp.path().join("target");
            let artifact = target.join(profile).join(entry);
            fs::create_dir_all(artifact.parent().unwrap()).unwrap();
            fs::write(artifact, b"local unit").unwrap();
            let error = reject_populated_unsupported_profiles(&target).unwrap_err();
            assert_eq!(error.kind(), "layout", "{error}");
            assert!(error.to_string().contains(profile), "{error}");
        }
    }

    #[test]
    fn unsupported_profile_guard_skips_root_debug_and_directory_symlinks() {
        let temp = tempfile::TempDir::new().unwrap();
        let target = temp.path().join("target");
        fs::create_dir_all(target.join("debug/build/opaque/deps")).unwrap();
        fs::create_dir_all(target.join("aarch64-apple-darwin/release")).unwrap();
        fs::create_dir_all(temp.path().join("outside/debug/build")).unwrap();
        std::os::unix::fs::symlink(temp.path().join("outside"), target.join("linked")).unwrap();
        reject_populated_unsupported_profiles(&target).unwrap();
    }
}
