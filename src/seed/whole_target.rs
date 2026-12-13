//! Whole-target whole-directory clone seed semantics.
//!
//! The hosted trial clones an accepted donor's `target` with one native APFS
//! directory clone, then prunes only proven local path-package units and their
//! uplift aliases/incremental side state. A mixed legacy/modern donor uses the
//! same pipeline: positively recognized legacy layout and the whole
//! `debug/examples` directory join the exact exception set, and an unowned
//! top-level artifact/dep-info pair is removed as a pair. Registry and git
//! units, including completed external build-script compile and run steps, are
//! never named in the plan, so they are preserved verbatim: bytes, extended
//! attributes, ACLs, symlinks and timestamps survive the clone.

use super::member_trial::{self, MemberPlan, UnitFacts};
use super::native_unix::{CheckedParent, ChildKind};
use super::staging::{self, PruneEntry, WholeTargetPlan};
use blake3::Hasher;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStringExt;
use std::path::{Component, Path, PathBuf};

/// Relative path of the cache tag every Cargo target carries.
pub const CACHEDIR_TAG: &str = "CACHEDIR.TAG";
/// Maximum accepted cache tag size. Real Cargo tags are tiny.
const MAX_CACHEDIR_TAG_BYTES: u64 = 64 * 1024;
const EXAMPLES_DIR: &str = "debug/examples";
/// Stable exclusion label for the basic arm, which drops every local unit.
pub const REASON_LOCAL_PATH: &str = "local-path";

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
pub(super) fn plan_basic(
    donor_worktree: &Path,
    recipient_worktree: &Path,
    metadata: &member_trial::CargoMetadata,
    donor_layout: &DonorLayout,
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
        donor_layout,
        WholeTargetMode::Basic,
        units,
        None,
        BTreeMap::new(),
        Vec::new(),
    )
}

/// Plan the members arm from an already-reviewed member plan. The caller must
/// have refused `member_plan` when `plan` is `None`.
pub(super) fn plan_members(
    donor_worktree: &Path,
    recipient_worktree: &Path,
    metadata: &member_trial::CargoMetadata,
    member_plan: &MemberPlan,
    donor_layout: &DonorLayout,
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
        donor_layout,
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
    donor_layout: &DonorLayout,
    mode: WholeTargetMode,
    units: Vec<UnitFacts>,
    admitted: Option<BTreeSet<(String, String)>>,
    excluded_reasons: BTreeMap<(String, String), String>,
    timestamp_files: Vec<PathBuf>,
) -> Result<WholeTargetPlanOut, member_trial::PlanError> {
    let mut prune = Vec::new();
    let mut local_admitted = 0_usize;
    let mut local_excluded = 0_usize;
    let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
    let mut pruned_aliases: BTreeSet<PathBuf> = BTreeSet::new();
    let mut kept_aliases: BTreeSet<PathBuf> = BTreeSet::new();
    let mut pruned_units: BTreeSet<PathBuf> = BTreeSet::new();
    let mut kept_units: BTreeSet<PathBuf> = BTreeSet::new();
    let mut all_units: BTreeSet<PathBuf> = BTreeSet::new();
    let mut all_aliases: BTreeSet<PathBuf> = BTreeSet::new();

    let profile_root = donor_target.join("debug");
    // The clone and prune surface comes from the layout inspected before any
    // Cargo probe, never from a fresh enumeration taken here. A later plan or
    // publication step must compare this exact set with the anchored layout.
    let exclusions = donor_layout.excluded.clone();
    for relative in &exclusions {
        prune.push(PruneEntry::directory(relative.clone()));
    }

    let example_prefix = Path::new(EXAMPLES_DIR);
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
    for uplift in &pruned_aliases {
        prune.push(PruneEntry::file(uplift.clone()));
    }

    // Packages whose modern unit survives this clone. A stale top-level alias
    // left by the legacy build is still owned by an admitted package when
    // Cargo's target naming matches it; it must not be mistaken for a foreign
    // pair merely because its bytes predate the modern unit.
    let admitted_local_packages: BTreeSet<String> = units
        .iter()
        .filter(|unit| {
            unit.origin == member_trial::PackageOrigin::LocalPath
                && admitted.as_ref().is_some_and(|admitted| {
                    admitted.contains(&(unit.package.clone(), unit.hash.clone()))
                })
        })
        .map(|unit| unit.package.clone())
        .collect();

    // One exact top-level exception set: keep a dep-info sidecar only when its
    // decoded output belongs to a retained unit or uplift alias. Existing
    // pruned owners win first; a foreign, stale, or otherwise unowned pair is
    // excluded as a pair instead of refusing the whole seed. Read, parse, and
    // non-absolute-target failures still fail closed because they undermine
    // the ownership decision.
    prune.extend(plan_top_level_dep_info(
        donor_target,
        metadata,
        origins,
        &admitted_local_packages,
        &kept_units,
        &kept_aliases,
        &pruned_units,
        &pruned_aliases,
        &all_units,
        &all_aliases,
        &exclusions,
    )?);

    let local_names = local_target_names(origins, metadata);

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

    let tag = preserved_tag(donor_target)?;
    let debug_identity = donor_layout.debug_identity();
    let source_scope = staging::SourceScope::attest(donor_target.to_path_buf())
        .map_err(|error| member_trial::PlanError::new("plan", error.to_string()))?;
    let plan = WholeTargetPlan::new_with_parent_identity(
        source_scope,
        destination_target,
        prune,
        timestamp_files,
        Some(destination_parent_identity),
    )
    .map_err(|error| member_trial::PlanError::new("plan", error.to_string()))?
    .with_debug_identity(debug_identity)
    .with_profile_exclusions(exclusions);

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
    Ok(donor_target)
}

/// Bind unpruned and pruned paths for the seed-scoped donor surface.
///
/// The seed only considers the exact `debug/` profile directory and the root
/// `CACHEDIR.TAG`. Every other root entry (release, custom profiles,
/// target-triple directories, doc, flycheck, tmp, .rustc_info.json,
/// .DS_Store, rustdoc fingerprints, bundles, nested analyzers, symlinks, or
/// any unknown subtree) is deliberately invisible to the seed: it is neither
/// enumerated for identity, locked, copied, nor refused. Root entry additions
/// or deletions outside the scoped set never invalidate a plan; only a root
/// object replacement (directory inode change) refuses. `debug/.DS_Store` is
/// excluded from the scoped snapshot so it is never cloned or treated as a
/// refusal.
#[derive(Debug)]
pub(super) struct DonorLayout {
    pub(super) kind: member_trial::ProfileKind,
    identity: staging::DirIdentity,
    debug_identity: staging::DirIdentity,
    debug_acl: Vec<u32>,
    /// Scoped snapshot containing only `debug/**` (excluding `debug/.DS_Store`)
    /// and the root `CACHEDIR.TAG`. Other root entries are intentionally
    /// absent from this snapshot and do not participate in revalidation.
    /// Excluded legacy/examples entries are represented by their own root
    /// entry only; their descendants are never descended into.
    pub(super) tree: staging::TreeSnapshot,
    /// Target-relative profile entries excluded from the retained surface.
    pub(super) excluded: BTreeSet<PathBuf>,
}

impl DonorLayout {
    pub(super) fn revalidate(&self, target: &Path) -> Result<(), String> {
        let actual = inspect_target(target)
            .map_err(|err| format!("donor target changed before publication: {err}"))?;
        if actual.identity != self.identity
            || actual.debug_identity != self.debug_identity
            || actual.kind != self.kind
            || actual.excluded != self.excluded
            || actual.debug_acl != self.debug_acl
        {
            return Err("donor target snapshot changed before publication".to_owned());
        }
        if actual.tree.len() != self.tree.len() {
            return Err("donor target snapshot changed before publication".to_owned());
        }
        for (relative, before) in &self.tree {
            let Some(after) = actual.tree.get(relative) else {
                return Err("donor target snapshot changed before publication".to_owned());
            };
            // The `debug` directory itself is anchored by object identity. Its
            // own mtime/ctime/size are not gated because creating or removing
            // the excluded `debug/.DS_Store` (or a transient entry) changes
            // them without any in-scope content change. Every entry below
            // `debug` and the root `CACHEDIR.TAG` keep the full snapshot
            // comparison.
            let same = if relative == Path::new("debug") || self.excluded.contains(relative) {
                // The excluded entry is pruned after the clone. Its own
                // identity/kind must stay stable, but transient descendants
                // are never part of the retained surface and must not make a
                // seed fail. The same rule applies to the scoped debug root.
                before.kind == after.kind
                    && before.volume == after.volume
                    && before.file_id == after.file_id
                    && before.mode == after.mode
                    && before.uid == after.uid
                    && before.gid == after.gid
            } else {
                before == after
            };
            if !same {
                return Err("donor target snapshot changed before publication".to_owned());
            }
        }
        Ok(())
    }

    pub(super) fn debug_identity(&self) -> staging::DirIdentity {
        self.debug_identity
    }
}

/// Require a whole-target plan to use the exclusion set from the anchored
/// donor inspection. The plan must never derive a clone/prune surface from a
/// later live enumeration.
pub(super) fn require_anchored_exclusions(
    planned: &BTreeSet<PathBuf>,
    anchored: &BTreeSet<PathBuf>,
) -> Result<(), member_trial::PlanError> {
    if planned != anchored {
        return Err(member_trial::PlanError::new(
            "layout",
            "whole-target profile exclusions differ from the anchored donor inspection",
        ));
    }
    Ok(())
}

fn recheck_inspection_anchors(
    donor_target: &Path,
    root_identity: staging::DirIdentity,
    debug_identity: staging::DirIdentity,
) -> Result<(), member_trial::PlanError> {
    // Recheck BOTH live anchored objects after snapshot+classification. The
    // checks are no-follow and relative to the held root descriptor; a replaced
    // root or debug directory is refused even if metadata matches.
    let live_root = staging::directory_identity_of(donor_target).map_err(|error| {
        member_trial::PlanError::new(
            "layout",
            format!("donor target root changed while inspecting: {error}"),
        )
    })?;
    if live_root != root_identity {
        return Err(member_trial::PlanError::new(
            "layout",
            "donor target root identity changed while inspecting",
        ));
    }
    let reopened = CheckedParent::open_path(donor_target, root_identity)
        .map_err(|error| io_error(donor_target, error))?;
    reopened
        .open_child(OsStr::new("debug"), Some(debug_identity))
        .map_err(|error| {
            member_trial::PlanError::new(
                "layout",
                format!("donor target debug identity changed while inspecting: {error}"),
            )
        })?;
    let live_debug =
        staging::directory_identity_of(&donor_target.join("debug")).map_err(|error| {
            member_trial::PlanError::new(
                "layout",
                format!("donor target debug changed while inspecting: {error}"),
            )
        })?;
    if live_debug != debug_identity {
        return Err(member_trial::PlanError::new(
            "layout",
            "donor target debug identity changed while inspecting",
        ));
    }
    Ok(())
}

pub(super) fn inspect_target(donor_target: &Path) -> Result<DonorLayout, member_trial::PlanError> {
    let identity = staging::directory_identity_of(donor_target)
        .map_err(|error| member_trial::PlanError::new("path", error.to_string()))?;
    let root = CheckedParent::open_path(donor_target, identity)
        .map_err(|error| io_error(donor_target, error))?;

    // Scoped inspection: only the exact `debug/` directory and the root
    // `CACHEDIR.TAG` are considered. We never list the donor target root, so
    // release/custom/triple/doc/flycheck/tmp/.rustc_info.json/.DS_Store at
    // root/unknown/link subtrees are neither enumerated for identity, locked,
    // copied, nor refused. Root object replacement (identity change) is still
    // detected through `identity`.
    let debug_identity = match root.child_snapshot(OsStr::new("debug")) {
        Ok(snapshot) if snapshot.kind == ChildKind::Directory => staging::DirIdentity {
            volume: snapshot.volume,
            file_id: snapshot.file_id,
        },
        Ok(_) => {
            return Err(member_trial::PlanError::new(
                "layout",
                format!(
                    "donor target debug {} is not a real directory",
                    donor_target.join("debug").display()
                ),
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(member_trial::PlanError::new(
                "layout",
                "donor target is missing the required debug profile directory",
            ));
        }
        Err(error) => return Err(io_error(&donor_target.join("debug"), error)),
    };
    let debug_parent = root
        .open_child(OsStr::new("debug"), Some(debug_identity))
        .map_err(|error| io_error(&donor_target.join("debug"), error))?;
    let debug_acl = debug_parent
        .extended_acl()
        .map_err(|error| io_error(debug_parent.path(), error))?;
    let kind = member_trial::classify_profile_layout(&donor_target.join("debug"))?.kind;
    let excluded = profile_exclusions(donor_target)?;

    // Scoped snapshot: `debug` entry itself, then `debug/**` via snapshot_tree
    // on the debug parent, with `debug/.DS_Store` excluded exactly. Legacy and
    // whole-examples entries are captured as a single root entry and never
    // descended into.
    let mut tree = staging::TreeSnapshot::new();
    let root_debug_snapshot = root
        .child_snapshot(OsStr::new("debug"))
        .map_err(|error| io_error(&donor_target.join("debug"), error))?;
    tree.insert(PathBuf::from("debug"), root_debug_snapshot);

    let debug_tree = staging::scoped_debug_snapshot(&debug_parent, &excluded)
        .map_err(|error| member_trial::PlanError::new("layout", error.to_string()))?;
    for (relative, snapshot) in &debug_tree {
        tree.insert(Path::new("debug").join(relative), *snapshot);
    }

    // CACHEDIR.TAG at root. Absence is not rejected here (the whole-target
    // path later requires it through preserved_tag; the mixed member path
    // tolerates an absent tag), but any present non-regular file, symlink,
    // directory, or inspection error must fail closed for every donor.
    match root.child_snapshot(OsStr::new(CACHEDIR_TAG)) {
        Ok(snapshot) if snapshot.kind == ChildKind::File => {
            tree.insert(PathBuf::from(CACHEDIR_TAG), snapshot);
        }
        Ok(_) => {
            return Err(member_trial::PlanError::new(
                "layout",
                format!(
                    "donor target CACHEDIR.TAG {} is not a regular non-symlink file",
                    donor_target.join(CACHEDIR_TAG).display()
                ),
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(io_error(&donor_target.join(CACHEDIR_TAG), error)),
    }

    recheck_inspection_anchors(donor_target, identity, debug_identity)?;
    if debug_parent
        .extended_acl()
        .map_err(|error| io_error(debug_parent.path(), error))?
        != debug_acl
    {
        return Err(member_trial::PlanError::new(
            "layout",
            "donor debug ACL changed",
        ));
    }
    Ok(DonorLayout {
        kind,
        identity,
        debug_identity,
        debug_acl,
        tree,
        excluded,
    })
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

/// Every profile-relative entry the clone must discard without descending
/// into it: positively recognized legacy layout plus the whole `examples/`
/// directory. The same set feeds the donor snapshot, publication planning, and
/// staging so an excluded subtree never becomes part of the retained surface.
pub(super) fn profile_exclusions(
    donor_target: &Path,
) -> Result<BTreeSet<PathBuf>, member_trial::PlanError> {
    let profile_root = donor_target.join("debug");
    let layout = member_trial::classify_profile_layout(&profile_root)?;
    let mut excluded: BTreeSet<PathBuf> = layout
        .legacy
        .iter()
        .map(|relative| Path::new("debug").join(relative))
        .collect();
    let examples = profile_root.join("examples");
    match fs::symlink_metadata(&examples) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
            excluded.insert(PathBuf::from(EXAMPLES_DIR));
        }
        Ok(_) => {
            return Err(member_trial::PlanError::new(
                "layout",
                format!(
                    "donor debug examples {} is not a real directory",
                    examples.display()
                ),
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(io_error(&examples, error)),
    }
    Ok(excluded)
}

/// Plan the exact top-level artifact/`.d` exception set.
///
/// A sidecar is retained when its decoded output belongs to a retained modern
/// unit or uplift alias (or another observed opaque unit). A path owned by a
/// pruned local unit is removed with that unit. A sidecar whose output belongs
/// to no observed donor owner is a foreign/stale pair: both the sidecar and its
/// local direct-child output are excluded once Cargo's own artifact naming
/// proves the pair. The decoded path is never followed outside the donor
/// target; a vanished or rebuilt foreign worktree must not change the decision.
/// Directories, symlinks, special files, structural `debug/*` entries, and any
/// entry that could be an ancestor of a retained unit are refused instead of
/// pruned. Read, parse, and non-absolute-target failures still refuse because
/// they would make the ownership decision untrustworthy.
#[allow(clippy::too_many_arguments)]
fn plan_top_level_dep_info(
    donor_target: &Path,
    cargo_metadata: &member_trial::CargoMetadata,
    origins: &BTreeMap<String, Option<member_trial::PackageOrigin>>,
    admitted_local_packages: &BTreeSet<String>,
    kept_units: &BTreeSet<PathBuf>,
    kept_aliases: &BTreeSet<PathBuf>,
    pruned_units: &BTreeSet<PathBuf>,
    pruned_aliases: &BTreeSet<PathBuf>,
    all_units: &BTreeSet<PathBuf>,
    all_aliases: &BTreeSet<PathBuf>,
    exclusions: &BTreeSet<PathBuf>,
) -> Result<Vec<PruneEntry>, member_trial::PlanError> {
    let profile_root = donor_target.join("debug");
    let canonical_kept_units = canonical_relative_set(donor_target, kept_units)?;
    let canonical_kept_aliases = canonical_relative_set(donor_target, kept_aliases)?;
    let canonical_pruned_units = canonical_relative_set(donor_target, pruned_units)?;
    let canonical_pruned_aliases = canonical_relative_set(donor_target, pruned_aliases)?;
    let canonical_all_units = canonical_relative_set(donor_target, all_units)?;
    let canonical_all_aliases = canonical_relative_set(donor_target, all_aliases)?;

    let mut prune = Vec::new();
    for path in read_dir_sorted(&profile_root)? {
        if path.extension() != Some(OsStr::new("d")) {
            continue;
        }
        let relative = path
            .strip_prefix(donor_target)
            .map_err(|_| member_trial::PlanError::new("path", "dep-info escapes donor target"))?
            .to_path_buf();
        let metadata = fs::symlink_metadata(&path).map_err(|error| io_error(&path, error))?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(member_trial::PlanError::new(
                "path",
                format!(
                    "top-level dep-info alias {} is not a regular non-symlink file",
                    path.display()
                ),
            ));
        }
        let bytes = fs::read(&path).map_err(|error| io_error(&path, error))?;
        let target = parse_dep_info_target(&bytes).map_err(|detail| {
            member_trial::PlanError::new(
                "path",
                format!(
                    "cannot decode top-level dep-info alias {}: {detail}",
                    path.display()
                ),
            )
        })?;
        if !target.is_absolute() {
            return Err(member_trial::PlanError::new(
                "path",
                format!(
                    "top-level dep-info alias {} names a non-absolute target {}",
                    path.display(),
                    target.display()
                ),
            ));
        }

        // Only a lexically scoped `debug/` path may be canonicalized. A
        // decoded path outside the scoped profile (including `release/`,
        // another target triple, and another worktree) is never opened, so the
        // result cannot depend on whether a foreign original still exists.
        let target_relative = scoped_target_relative(donor_target, &profile_root, &target);
        let canonical_target = target_relative.and_then(|_| fs::canonicalize(&target).ok());
        let matches_owner = |aliases: &BTreeSet<PathBuf>,
                             units: &BTreeSet<PathBuf>,
                             canonical_aliases: &BTreeSet<PathBuf>,
                             canonical_units: &BTreeSet<PathBuf>| {
            target_relative.is_some_and(|relative| {
                aliases.contains(relative) || path_is_under_any(relative, units)
            }) || canonical_target.as_ref().is_some_and(|canonical| {
                canonical_aliases.contains(canonical)
                    || path_is_under_any(canonical, canonical_units)
            })
        };

        if matches_owner(
            pruned_aliases,
            pruned_units,
            &canonical_pruned_aliases,
            &canonical_pruned_units,
        ) {
            prune.push(PruneEntry::file(relative));
            continue;
        }
        if matches_owner(
            kept_aliases,
            kept_units,
            &canonical_kept_aliases,
            &canonical_kept_units,
        ) || matches_owner(
            all_aliases,
            all_units,
            &canonical_all_aliases,
            &canonical_all_units,
        ) {
            continue;
        }

        // The decoded target belongs to no observed unit or uplift alias. A
        // stale top-level alias for an admitted local package is still owned by
        // that package when Cargo's target naming matches; it must survive even
        // though its bytes predate the modern unit. An alias for a rejected
        // local package is removed, and a name that belongs to no local target
        // is a foreign/stale pair. The decoded path itself is never read.
        let Some(name) = target.file_name() else {
            return Err(member_trial::PlanError::new(
                "path",
                format!(
                    "top-level dep-info alias {} names an output without a file name",
                    path.display()
                ),
            ));
        };
        let artifact = Path::new("debug").join(name);
        if artifact == relative {
            // The rule names the sidecar itself; only the inert sidecar goes.
            prune.push(PruneEntry::file(relative));
            continue;
        }
        let direct =
            target_relative.is_some_and(|relative| relative.parent() == Some(Path::new("debug")));
        let sidecar_name = relative
            .file_name()
            .expect("top-level dep-info alias has a file name");
        if !cargo_dep_info_names_artifact(sidecar_name, name) {
            return Err(member_trial::PlanError::new(
                "path",
                format!(
                    "top-level dep-info alias {} does not name a Cargo artifact matching {}",
                    path.display(),
                    artifact.display()
                ),
            ));
        }
        let alias_owner = local_cargo_artifact_owner(name, origins, cargo_metadata)?;
        if alias_owner
            .as_ref()
            .is_some_and(|package| admitted_local_packages.contains(package))
        {
            if !direct {
                return Err(member_trial::PlanError::new(
                    "path",
                    format!(
                        "unowned top-level dep-info {} names a retained local package artifact {} \
                         but its decoded target is outside the exact donor profile; refusing an \
                         ambiguous owner",
                        path.display(),
                        artifact.display()
                    ),
                ));
            }
            let artifact_path = donor_target.join(&artifact);
            match fs::symlink_metadata(&artifact_path) {
                Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                    return Err(member_trial::PlanError::new(
                        "path",
                        format!(
                            "retained top-level alias {} is not a regular non-symlink file",
                            artifact_path.display()
                        ),
                    ));
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(io_error(&artifact_path, error)),
            }
            continue;
        }

        prune.push(PruneEntry::file(relative.clone()));
        if exclusions
            .iter()
            .any(|excluded| artifact == *excluded || artifact.starts_with(excluded))
        {
            // The artifact already belongs to an excluded subtree.
            continue;
        }
        if artifact_matches_pruned_owner(&artifact, pruned_units, pruned_aliases) {
            // The unit planner already prunes this local unit/alias; do not
            // duplicate the prune entry.
            continue;
        }
        if artifact_matches_observed_owner(
            &artifact,
            kept_units,
            kept_aliases,
            all_units,
            all_aliases,
        ) {
            return Err(member_trial::PlanError::new(
                "path",
                format!(
                    "unowned top-level dep-info {} collides with a retained or observed donor \
                     artifact {}; refusing to prune an ambiguous owner",
                    path.display(),
                    artifact.display()
                ),
            ));
        }
        let artifact_path = donor_target.join(&artifact);
        let metadata = match fs::symlink_metadata(&artifact_path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(io_error(&artifact_path, error)),
        };
        if metadata.file_type().is_symlink() {
            return Err(member_trial::PlanError::new(
                "path",
                format!(
                    "unowned top-level output {} is a symlink",
                    artifact_path.display()
                ),
            ));
        }
        if metadata.is_dir() {
            return Err(member_trial::PlanError::new(
                "path",
                format!(
                    "unowned top-level output {} is a structural directory, not an eligible \
                     Cargo artifact",
                    artifact_path.display()
                ),
            ));
        }
        if !metadata.is_file() {
            return Err(member_trial::PlanError::new(
                "path",
                format!(
                    "unowned top-level output {} is not a regular file",
                    artifact_path.display()
                ),
            ));
        }
        prune.push(PruneEntry::file(artifact));
    }
    verify_dep_info_prune_entries(&prune, kept_units, kept_aliases, all_units, all_aliases)?;
    Ok(prune)
}

/// Return the target-relative path only for a lexical path inside the exact
/// `debug/` profile with no `.` or `..` components. Such a path is safe to
/// canonicalize; every other decoded path is treated as opaque foreign input.
fn scoped_target_relative<'a>(
    donor_target: &Path,
    profile_root: &Path,
    target: &'a Path,
) -> Option<&'a Path> {
    target.strip_prefix(profile_root).ok()?;
    let relative = target.strip_prefix(donor_target).ok()?;
    if relative
        .components()
        .any(|component| !matches!(component, Component::Normal(_)))
    {
        return None;
    }
    Some(relative)
}

/// Cargo writes a dep-info sidecar by replacing the output extension with
/// `.d`, so `libfoo.rlib`, `libfoo.dylib`, `foo`, and `foo.exe` all become
/// `libfoo.d`/`foo.d`. Require the decoded output name to match that rule
/// before deleting a local direct-child file.
fn cargo_dep_info_names_artifact(sidecar: &OsStr, artifact: &OsStr) -> bool {
    let (Some(sidecar), Some(artifact)) = (sidecar.to_str(), artifact.to_str()) else {
        return false;
    };
    let Some(stem) = sidecar.strip_suffix(".d") else {
        return false;
    };
    if stem.is_empty() {
        return false;
    }
    artifact == stem
        || artifact
            .strip_prefix(stem)
            .is_some_and(|rest| rest.starts_with('.'))
}

fn local_cargo_artifact_owner(
    name: &OsStr,
    origins: &BTreeMap<String, Option<member_trial::PackageOrigin>>,
    metadata: &member_trial::CargoMetadata,
) -> Result<Option<String>, member_trial::PlanError> {
    let Some(name) = name.to_str() else {
        return Ok(None);
    };
    let mut owners = BTreeSet::new();
    for package in &metadata.packages {
        if origins.get(&package.name) != Some(&Some(member_trial::PackageOrigin::LocalPath)) {
            continue;
        }
        if package
            .targets
            .iter()
            .any(|target| cargo_target_aliases(target).contains(name))
        {
            owners.insert(package.name.clone());
        }
    }
    match owners.len() {
        0 => Ok(None),
        1 => Ok(owners.into_iter().next()),
        _ => Err(member_trial::PlanError::new(
            "metadata",
            format!(
                "top-level artifact {name} matches multiple local package targets: {}",
                owners.into_iter().collect::<Vec<_>>().join(", ")
            ),
        )),
    }
}

/// Top-level alias names Cargo may uplift for one metadata target.
fn cargo_target_aliases(target: &member_trial::MetadataTarget) -> BTreeSet<String> {
    let mut aliases = BTreeSet::new();
    let library = target.kind.iter().any(|kind| {
        matches!(
            kind.as_str(),
            "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro"
        )
    });
    if library {
        for name in [target.name.clone(), target.name.replace('-', "_")] {
            if name.is_empty() {
                continue;
            }
            for extension in ["rlib", "dylib", "so", "a"] {
                aliases.insert(format!("lib{name}.{extension}"));
            }
        }
    }
    if target.kind.iter().any(|kind| kind == "bin") {
        aliases.insert(target.name.clone());
        aliases.insert(format!("{}.exe", target.name));
    }
    aliases
}

fn artifact_matches_pruned_owner(
    artifact: &Path,
    pruned_units: &BTreeSet<PathBuf>,
    pruned_aliases: &BTreeSet<PathBuf>,
) -> bool {
    pruned_aliases.contains(artifact)
        || pruned_units
            .iter()
            .any(|unit| artifact == unit || artifact.starts_with(unit))
}

fn artifact_matches_observed_owner(
    artifact: &Path,
    kept_units: &BTreeSet<PathBuf>,
    kept_aliases: &BTreeSet<PathBuf>,
    all_units: &BTreeSet<PathBuf>,
    all_aliases: &BTreeSet<PathBuf>,
) -> bool {
    [kept_units, all_units].iter().any(|units| {
        units.iter().any(|unit| {
            artifact == unit || artifact.starts_with(unit) || unit.starts_with(artifact)
        })
    }) || [kept_aliases, all_aliases]
        .iter()
        .any(|aliases| aliases.contains(artifact))
}

/// Recheck the dep-info-only prune set against the anchored donor ownership
/// evidence. These entries are deliberately restricted to top-level regular
/// files and can never be an ancestor of a retained unit or alias.
fn verify_dep_info_prune_entries(
    entries: &[PruneEntry],
    kept_units: &BTreeSet<PathBuf>,
    kept_aliases: &BTreeSet<PathBuf>,
    all_units: &BTreeSet<PathBuf>,
    all_aliases: &BTreeSet<PathBuf>,
) -> Result<(), member_trial::PlanError> {
    for entry in entries {
        let relative = entry.relative();
        if entry.kind() != staging::PruneKind::File || relative.parent() != Some(Path::new("debug"))
        {
            return Err(member_trial::PlanError::new(
                "path",
                format!(
                    "dep-info prune {} is not a direct regular file under debug/",
                    relative.display()
                ),
            ));
        }
        for roots in [kept_units, kept_aliases, all_units, all_aliases] {
            if let Some(root) = roots
                .iter()
                .find(|root| relative == *root || relative.starts_with(root))
            {
                return Err(member_trial::PlanError::new(
                    "path",
                    format!(
                        "dep-info prune {} would remove retained donor state {}",
                        relative.display(),
                        root.display()
                    ),
                ));
            }
        }
    }
    Ok(())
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

    fn fixture_roots() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
        let dir = tempfile::TempDir::new().unwrap();
        let donor = dir.path().join("donor");
        let destination = dir.path().join("destination");
        fs::create_dir_all(&donor).unwrap();
        fs::create_dir_all(&destination).unwrap();
        let target = donor.join("target");
        fs::create_dir_all(target.join("debug/build")).unwrap();
        fs::write(
            target.join(CACHEDIR_TAG),
            b"Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        (dir, donor, destination, target)
    }

    fn write_modern_unit(profile: &Path, package: &str, hash: &str) {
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
                    "dep_info": format!(
                        "{}/build/{package}/{hash}/fingerprint/dep-lib-{package}",
                        profile.file_name().unwrap().to_str().unwrap()
                    ),
                    "fingerprint": "mtime",
                }}],
            })
            .to_string(),
        )
        .unwrap();
    }

    fn write_dep_info(profile: &Path, name: &str, target: &Path) {
        fs::write(
            profile.join(format!("{name}.d")),
            format!(
                "{}: {}\n",
                target.display(),
                profile.join("source.rs").display()
            ),
        )
        .unwrap();
    }

    #[test]
    fn mixed_whole_target_excludes_legacy_examples_and_keeps_external_units() {
        let (_dir, donor, destination, target) = fixture_roots();
        let profile = target.join("debug");
        write_modern_unit(&profile, "app", "aaaaaaaaaaaaaaaa");
        write_modern_unit(&profile, "external", "bbbbbbbbbbbbbbbb");
        for legacy in ["deps", ".fingerprint"] {
            fs::create_dir_all(profile.join(legacy)).unwrap();
            fs::write(profile.join(legacy).join("old-output"), b"old").unwrap();
        }
        let interrupted = profile.join("build/oldpkg-0123456789abcdef");
        fs::create_dir_all(interrupted.join("out")).unwrap();
        fs::write(interrupted.join("invoked.timestamp"), b"").unwrap();
        fs::create_dir_all(profile.join("examples")).unwrap();
        fs::write(profile.join("examples/demo"), b"example").unwrap();
        fs::write(profile.join("libapp.rlib"), b"modern alias").unwrap();
        write_dep_info(&profile, "libapp", &profile.join("libapp.rlib"));
        fs::write(profile.join("libforeign.rlib"), b"foreign").unwrap();
        write_dep_info(&profile, "libforeign", &profile.join("libforeign.rlib"));

        let metadata = member_trial::CargoMetadata {
            workspace_root: donor.clone(),
            target_directory: target.clone(),
            workspace_members: Vec::new(),
            packages: Vec::new(),
        };
        let origins = BTreeMap::from([
            (
                "app".to_owned(),
                Some(member_trial::PackageOrigin::LocalPath),
            ),
            (
                "external".to_owned(),
                Some(member_trial::PackageOrigin::Registry),
            ),
        ]);
        let units = vec![
            UnitFacts {
                package: "app".to_owned(),
                hash: "aaaaaaaaaaaaaaaa".to_owned(),
                origin: member_trial::PackageOrigin::LocalPath,
                directory: PathBuf::from("debug/build/app/aaaaaaaaaaaaaaaa"),
                uplift: vec![PathBuf::from("debug/libapp.rlib")],
            },
            UnitFacts {
                package: "external".to_owned(),
                hash: "bbbbbbbbbbbbbbbb".to_owned(),
                origin: member_trial::PackageOrigin::Registry,
                directory: PathBuf::from("debug/build/external/bbbbbbbbbbbbbbbb"),
                uplift: Vec::new(),
            },
        ];
        let layout = inspect_target(&target).expect("anchored donor layout");
        let outcome = build_plan(
            &donor,
            &destination,
            &target,
            destination.join("target"),
            staging::directory_identity_of(&destination).unwrap(),
            &origins,
            &metadata,
            &layout,
            WholeTargetMode::Members,
            units,
            Some(BTreeSet::from([(
                "app".to_owned(),
                "aaaaaaaaaaaaaaaa".to_owned(),
            )])),
            BTreeMap::new(),
            Vec::new(),
        )
        .unwrap();
        let pruned: BTreeSet<PathBuf> = outcome
            .plan
            .prune()
            .iter()
            .map(|entry| entry.relative().to_path_buf())
            .collect();
        for excluded in [
            "debug/deps",
            "debug/.fingerprint",
            "debug/build/oldpkg-0123456789abcdef",
            "debug/examples",
            "debug/libforeign.d",
            "debug/libforeign.rlib",
        ] {
            assert!(
                pruned.contains(Path::new(excluded)),
                "{excluded} must be excluded; pruned={pruned:?}"
            );
        }
        for kept in [
            "debug/libapp.rlib",
            "debug/libapp.d",
            "debug/build/app/aaaaaaaaaaaaaaaa",
            "debug/build/external/bbbbbbbbbbbbbbbb",
        ] {
            assert!(
                !pruned.iter().any(|entry| entry == Path::new(kept)),
                "retained {kept} was pruned; pruned={pruned:?}"
            );
        }
        assert_eq!(outcome.external_units, 1);
        assert!(
            outcome
                .plan
                .profile_exclusions()
                .contains(Path::new("debug/examples")),
            "{:?}",
            outcome.plan.profile_exclusions()
        );
    }

    #[test]
    fn unowned_top_level_dep_info_pair_is_excluded_without_refusal() {
        let (_dir, donor, destination, target) = fixture_roots();
        let profile = target.join("debug");
        write_modern_unit(&profile, "app", "aaaaaaaaaaaaaaaa");
        fs::write(profile.join("libforeign.rlib"), b"foreign").unwrap();
        write_dep_info(&profile, "libforeign", &profile.join("libforeign.rlib"));

        let layout = inspect_target(&target).expect("anchored donor layout");
        let outcome = build_plan(
            &donor,
            &destination,
            &target,
            destination.join("target"),
            staging::directory_identity_of(&destination).unwrap(),
            &BTreeMap::new(),
            &member_trial::CargoMetadata {
                workspace_root: donor.clone(),
                target_directory: target.clone(),
                workspace_members: Vec::new(),
                packages: Vec::new(),
            },
            &layout,
            WholeTargetMode::Basic,
            Vec::new(),
            None,
            BTreeMap::new(),
            Vec::new(),
        )
        .unwrap();
        let pruned: BTreeSet<PathBuf> = outcome
            .plan
            .prune()
            .iter()
            .map(|entry| entry.relative().to_path_buf())
            .collect();
        assert!(
            pruned.contains(Path::new("debug/libforeign.d")),
            "{pruned:?}"
        );
        assert!(
            pruned.contains(Path::new("debug/libforeign.rlib")),
            "{pruned:?}"
        );
    }

    #[test]
    fn copied_foreign_uplift_pair_is_excluded_by_cargo_naming() {
        let (_dir, donor, destination, target) = fixture_roots();
        let profile = target.join("debug");
        write_modern_unit(&profile, "app", "aaaaaaaaaaaaaaaa");
        let foreign = donor.join("foreign-worktree/target/debug/foreign-tool");
        fs::create_dir_all(foreign.parent().unwrap()).unwrap();
        fs::write(&foreign, b"genuine foreign bytes").unwrap();
        fs::write(profile.join("foreign-tool"), b"genuine foreign bytes").unwrap();
        write_dep_info(&profile, "foreign-tool", &foreign);

        let layout = inspect_target(&target).expect("anchored donor layout");
        let outcome = build_plan(
            &donor,
            &destination,
            &target,
            destination.join("target"),
            staging::directory_identity_of(&destination).unwrap(),
            &BTreeMap::new(),
            &member_trial::CargoMetadata {
                workspace_root: donor.clone(),
                target_directory: target.clone(),
                workspace_members: Vec::new(),
                packages: Vec::new(),
            },
            &layout,
            WholeTargetMode::Basic,
            Vec::new(),
            None,
            BTreeMap::new(),
            Vec::new(),
        )
        .unwrap();
        let pruned: BTreeSet<PathBuf> = outcome
            .plan
            .prune()
            .iter()
            .map(|entry| entry.relative().to_path_buf())
            .collect();
        assert!(
            pruned.contains(Path::new("debug/foreign-tool.d")),
            "{pruned:?}"
        );
        assert!(
            pruned.contains(Path::new("debug/foreign-tool")),
            "{pruned:?}"
        );
    }

    #[test]
    fn unowned_foreign_pair_is_removed_when_original_is_vanished_or_rebuilt() {
        let (_dir, donor, destination, target) = fixture_roots();
        let profile = target.join("debug");
        write_modern_unit(&profile, "app", "aaaaaaaaaaaaaaaa");
        let foreign = donor.join("foreign-worktree/target/debug/foreign-tool");
        fs::create_dir_all(foreign.parent().unwrap()).unwrap();
        fs::write(&foreign, b"genuine foreign bytes").unwrap();
        fs::write(profile.join("foreign-tool"), b"genuine foreign bytes").unwrap();
        write_dep_info(&profile, "foreign-tool", &foreign);
        fs::remove_file(&foreign).unwrap();

        let metadata = member_trial::CargoMetadata {
            workspace_root: donor.clone(),
            target_directory: target.clone(),
            workspace_members: Vec::new(),
            packages: Vec::new(),
        };
        let plan = |donor: &Path, destination: &Path, target: &Path| {
            let layout = inspect_target(target).expect("anchored donor layout");
            build_plan(
                donor,
                destination,
                target,
                destination.join("target"),
                staging::directory_identity_of(destination).unwrap(),
                &BTreeMap::new(),
                &metadata,
                &layout,
                WholeTargetMode::Basic,
                Vec::new(),
                None,
                BTreeMap::new(),
                Vec::new(),
            )
            .map(|outcome| {
                outcome
                    .plan
                    .prune()
                    .iter()
                    .map(|entry| entry.relative().to_path_buf())
                    .collect::<BTreeSet<_>>()
            })
        };

        for state in ["vanished", "rebuilt"] {
            if state == "rebuilt" {
                fs::write(&foreign, b"rebuilt foreign bytes").unwrap();
            }
            let pruned = plan(&donor, &destination, &target)
                .unwrap_or_else(|error| panic!("{state}: {error}"));
            assert!(
                pruned.contains(Path::new("debug/foreign-tool.d")),
                "{state}: {pruned:?}"
            );
            assert!(
                pruned.contains(Path::new("debug/foreign-tool")),
                "{state}: {pruned:?}"
            );
        }
    }

    #[test]
    fn unowned_pair_naming_an_excluded_release_output_is_removed_without_reading_it() {
        let (_dir, donor, destination, target) = fixture_roots();
        let profile = target.join("debug");
        write_modern_unit(&profile, "app", "aaaaaaaaaaaaaaaa");
        let release = target.join("release/foreign-tool");
        fs::create_dir_all(release.parent().unwrap()).unwrap();
        fs::write(&release, b"release bytes are outside the seed").unwrap();
        fs::write(profile.join("foreign-tool"), b"donor copy").unwrap();
        write_dep_info(&profile, "foreign-tool", &release);

        let layout = inspect_target(&target).expect("anchored donor layout");
        let outcome = build_plan(
            &donor,
            &destination,
            &target,
            destination.join("target"),
            staging::directory_identity_of(&destination).unwrap(),
            &BTreeMap::new(),
            &member_trial::CargoMetadata {
                workspace_root: donor.clone(),
                target_directory: target.clone(),
                workspace_members: Vec::new(),
                packages: Vec::new(),
            },
            &layout,
            WholeTargetMode::Basic,
            Vec::new(),
            None,
            BTreeMap::new(),
            Vec::new(),
        )
        .unwrap();
        let pruned: BTreeSet<PathBuf> = outcome
            .plan
            .prune()
            .iter()
            .map(|entry| entry.relative().to_path_buf())
            .collect();
        assert!(
            pruned.contains(Path::new("debug/foreign-tool.d")),
            "{pruned:?}"
        );
        assert!(
            pruned.contains(Path::new("debug/foreign-tool")),
            "{pruned:?}"
        );
    }

    #[test]
    fn top_level_dep_info_never_prunes_a_structural_directory() {
        let (_dir, donor, destination, target) = fixture_roots();
        let profile = target.join("debug");
        write_modern_unit(&profile, "app", "aaaaaaaaaaaaaaaa");
        write_dep_info(&profile, "build", &profile.join("build"));

        let layout = inspect_target(&target).expect("anchored donor layout");
        let error = build_plan(
            &donor,
            &destination,
            &target,
            destination.join("target"),
            staging::directory_identity_of(&destination).unwrap(),
            &BTreeMap::new(),
            &member_trial::CargoMetadata {
                workspace_root: donor.clone(),
                target_directory: target.clone(),
                workspace_members: Vec::new(),
                packages: Vec::new(),
            },
            &layout,
            WholeTargetMode::Basic,
            Vec::new(),
            None,
            BTreeMap::new(),
            Vec::new(),
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("ambiguous owner")
                || error.to_string().contains("structural directory"),
            "{error}"
        );
    }

    #[test]
    fn unowned_dep_info_colliding_with_a_retained_alias_fails_closed() {
        let (_dir, donor, destination, target) = fixture_roots();
        let profile = target.join("debug");
        write_modern_unit(&profile, "app", "aaaaaaaaaaaaaaaa");
        fs::write(profile.join("libapp.rlib"), b"modern alias").unwrap();
        let foreign = donor.join("foreign-worktree/target/debug/libapp.rlib");
        fs::create_dir_all(foreign.parent().unwrap()).unwrap();
        fs::write(&foreign, b"foreign alias").unwrap();
        write_dep_info(&profile, "libapp", &foreign);
        let unit = UnitFacts {
            package: "app".to_owned(),
            hash: "aaaaaaaaaaaaaaaa".to_owned(),
            origin: member_trial::PackageOrigin::LocalPath,
            directory: PathBuf::from("debug/build/app/aaaaaaaaaaaaaaaa"),
            uplift: vec![PathBuf::from("debug/libapp.rlib")],
        };
        let layout = inspect_target(&target).expect("anchored donor layout");
        let error = build_plan(
            &donor,
            &destination,
            &target,
            destination.join("target"),
            staging::directory_identity_of(&destination).unwrap(),
            &BTreeMap::from([(
                "app".to_owned(),
                Some(member_trial::PackageOrigin::LocalPath),
            )]),
            &member_trial::CargoMetadata {
                workspace_root: donor.clone(),
                target_directory: target.clone(),
                workspace_members: Vec::new(),
                packages: Vec::new(),
            },
            &layout,
            WholeTargetMode::Members,
            vec![unit],
            Some(BTreeSet::from([(
                "app".to_owned(),
                "aaaaaaaaaaaaaaaa".to_owned(),
            )])),
            BTreeMap::new(),
            Vec::new(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("ambiguous owner"), "{error}");
    }

    #[test]
    fn anchored_profile_exclusions_are_never_recomputed() {
        let (_dir, donor, destination, target) = fixture_roots();
        let profile = target.join("debug");
        write_modern_unit(&profile, "app", "aaaaaaaaaaaaaaaa");
        fs::create_dir_all(profile.join("examples")).unwrap();
        fs::write(profile.join("examples/demo"), b"example").unwrap();
        let layout = inspect_target(&target).expect("anchored donor layout");
        assert!(layout.excluded.contains(Path::new("debug/examples")));
        let outcome = build_plan(
            &donor,
            &destination,
            &target,
            destination.join("target"),
            staging::directory_identity_of(&destination).unwrap(),
            &BTreeMap::new(),
            &member_trial::CargoMetadata {
                workspace_root: donor.clone(),
                target_directory: target.clone(),
                workspace_members: Vec::new(),
                packages: Vec::new(),
            },
            &layout,
            WholeTargetMode::Basic,
            Vec::new(),
            None,
            BTreeMap::new(),
            Vec::new(),
        )
        .unwrap();
        assert!(
            outcome
                .plan
                .profile_exclusions()
                .contains(Path::new("debug/examples"))
        );

        // The anchored inspection is authoritative: a later live enumeration
        // must not silently drop the exclusion or publish a renamed directory.
        fs::rename(profile.join("examples"), target.join("examples.held")).unwrap();
        let later = inspect_target(&target).expect("later donor layout");
        assert!(!later.excluded.contains(Path::new("debug/examples")));
        let error = require_anchored_exclusions(outcome.plan.profile_exclusions(), &later.excluded)
            .unwrap_err();
        assert_eq!(error.kind(), "layout");
        assert!(layout.revalidate(&target).is_err());
    }

    #[test]
    fn stale_alias_of_an_admitted_package_is_retained_but_rejected_package_alias_is_pruned() {
        let (_dir, donor, destination, target) = fixture_roots();
        let profile = target.join("debug");
        write_modern_unit(&profile, "app", "aaaaaaaaaaaaaaaa");
        write_modern_unit(&profile, "leaf", "bbbbbbbbbbbbbbbb");
        // The legacy build left stale top-level aliases whose bytes do not
        // match the modern unit outputs.
        for name in ["libleaf.rlib", "libscripted.rlib", "stray-copy"] {
            fs::write(profile.join(name), b"stale legacy alias").unwrap();
            write_dep_info(
                &profile,
                name.trim_end_matches(".rlib"),
                &profile.join(name),
            );
        }
        let metadata = member_trial::CargoMetadata {
            workspace_root: donor.clone(),
            target_directory: target.clone(),
            workspace_members: Vec::new(),
            packages: vec![
                member_trial::MetadataPackage {
                    name: "leaf".to_owned(),
                    targets: vec![member_trial::MetadataTarget {
                        name: "leaf".to_owned(),
                        kind: vec!["lib".to_owned()],
                        crate_types: Vec::new(),
                    }],
                    ..Default::default()
                },
                member_trial::MetadataPackage {
                    name: "scripted".to_owned(),
                    targets: vec![member_trial::MetadataTarget {
                        name: "scripted".to_owned(),
                        kind: vec!["lib".to_owned()],
                        crate_types: Vec::new(),
                    }],
                    ..Default::default()
                },
            ],
        };
        let origins = BTreeMap::from([
            (
                "app".to_owned(),
                Some(member_trial::PackageOrigin::LocalPath),
            ),
            (
                "leaf".to_owned(),
                Some(member_trial::PackageOrigin::LocalPath),
            ),
            (
                "scripted".to_owned(),
                Some(member_trial::PackageOrigin::LocalPath),
            ),
        ]);
        let units = vec![
            UnitFacts {
                package: "app".to_owned(),
                hash: "aaaaaaaaaaaaaaaa".to_owned(),
                origin: member_trial::PackageOrigin::LocalPath,
                directory: PathBuf::from("debug/build/app/aaaaaaaaaaaaaaaa"),
                uplift: Vec::new(),
            },
            UnitFacts {
                package: "leaf".to_owned(),
                hash: "bbbbbbbbbbbbbbbb".to_owned(),
                origin: member_trial::PackageOrigin::LocalPath,
                directory: PathBuf::from("debug/build/leaf/bbbbbbbbbbbbbbbb"),
                uplift: Vec::new(),
            },
        ];
        let layout = inspect_target(&target).expect("anchored donor layout");
        let outcome = build_plan(
            &donor,
            &destination,
            &target,
            destination.join("target"),
            staging::directory_identity_of(&destination).unwrap(),
            &origins,
            &metadata,
            &layout,
            WholeTargetMode::Members,
            units,
            Some(BTreeSet::from([
                ("app".to_owned(), "aaaaaaaaaaaaaaaa".to_owned()),
                ("leaf".to_owned(), "bbbbbbbbbbbbbbbb".to_owned()),
            ])),
            BTreeMap::new(),
            Vec::new(),
        )
        .unwrap();
        let pruned: BTreeSet<PathBuf> = outcome
            .plan
            .prune()
            .iter()
            .map(|entry| entry.relative().to_path_buf())
            .collect();
        for retained in ["debug/libleaf.rlib", "debug/libleaf.d"] {
            assert!(
                !pruned.contains(Path::new(retained)),
                "stale alias of admitted leaf must survive: {pruned:?}"
            );
        }
        for rejected in [
            "debug/libscripted.rlib",
            "debug/libscripted.d",
            "debug/stray-copy",
            "debug/stray-copy.d",
        ] {
            assert!(
                pruned.contains(Path::new(rejected)),
                "{rejected} must be pruned: {pruned:?}"
            );
        }
    }

    #[test]
    fn retained_owner_precedence_keeps_its_top_level_dep_info() {
        let (_dir, donor, destination, target) = fixture_roots();
        let profile = target.join("debug");
        write_modern_unit(&profile, "app", "aaaaaaaaaaaaaaaa");
        fs::write(profile.join("libapp.rlib"), b"modern alias").unwrap();
        write_dep_info(&profile, "libapp", &profile.join("libapp.rlib"));
        let unit = UnitFacts {
            package: "app".to_owned(),
            hash: "aaaaaaaaaaaaaaaa".to_owned(),
            origin: member_trial::PackageOrigin::LocalPath,
            directory: PathBuf::from("debug/build/app/aaaaaaaaaaaaaaaa"),
            uplift: vec![PathBuf::from("debug/libapp.rlib")],
        };
        let layout = inspect_target(&target).expect("anchored donor layout");
        let outcome = build_plan(
            &donor,
            &destination,
            &target,
            destination.join("target"),
            staging::directory_identity_of(&destination).unwrap(),
            &BTreeMap::from([(
                "app".to_owned(),
                Some(member_trial::PackageOrigin::LocalPath),
            )]),
            &member_trial::CargoMetadata {
                workspace_root: donor.clone(),
                target_directory: target.clone(),
                workspace_members: Vec::new(),
                packages: Vec::new(),
            },
            &layout,
            WholeTargetMode::Members,
            vec![unit],
            Some(BTreeSet::from([(
                "app".to_owned(),
                "aaaaaaaaaaaaaaaa".to_owned(),
            )])),
            BTreeMap::new(),
            Vec::new(),
        )
        .unwrap();
        let pruned: BTreeSet<PathBuf> = outcome
            .plan
            .prune()
            .iter()
            .map(|entry| entry.relative().to_path_buf())
            .collect();
        assert!(
            !pruned.contains(Path::new("debug/libapp.rlib")),
            "{pruned:?}"
        );
        assert!(!pruned.contains(Path::new("debug/libapp.d")), "{pruned:?}");
    }

    #[test]
    fn malformed_top_level_dep_info_still_fails_closed() {
        let (_dir, donor, destination, target) = fixture_roots();
        let profile = target.join("debug");
        write_modern_unit(&profile, "app", "aaaaaaaaaaaaaaaa");
        fs::write(profile.join("libbad.d"), b"not-a-rule\n").unwrap();
        let layout = inspect_target(&target).expect("anchored donor layout");
        let error = build_plan(
            &donor,
            &destination,
            &target,
            destination.join("target"),
            staging::directory_identity_of(&destination).unwrap(),
            &BTreeMap::new(),
            &member_trial::CargoMetadata {
                workspace_root: donor.clone(),
                target_directory: target.clone(),
                workspace_members: Vec::new(),
                packages: Vec::new(),
            },
            &layout,
            WholeTargetMode::Basic,
            Vec::new(),
            None,
            BTreeMap::new(),
            Vec::new(),
        )
        .unwrap_err();
        assert_eq!(error.kind(), "path");
        assert!(error.to_string().contains("libbad.d"), "{error}");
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
        fs::create_dir_all(target.join("debug/build/localpkg/aaaaaaaaaaaaaaaa")).unwrap();
        fs::create_dir_all(target.join("debug/build/regpkg/bbbbbbbbbbbbbbbb")).unwrap();
        fs::create_dir_all(target.join("debug/incremental/localpkg-abc123/session")).unwrap();
        fs::write(target.join("debug/libmy app.rlib"), b"rlib").unwrap();
        let alias_target = target.join("debug/libmy app.rlib");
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
        let layout = inspect_target(&target).expect("anchored donor layout");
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
            &layout,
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
        assert!(pruned.contains(&Path::new("debug/incremental/localpkg-abc123")));
        assert!(pruned.contains(&Path::new("debug/libmy app.rlib")));
        assert!(pruned.contains(&Path::new("debug/libmy app.d")));
        assert!(
            !pruned
                .iter()
                .any(|path| path.starts_with("debug/build/regpkg")),
            "registry units must never be pruned"
        );
        assert_eq!(outcome.tag.relative, CACHEDIR_TAG);
    }

    #[test]
    fn out_of_scope_root_entries_are_ignored_not_refused() {
        let temp = tempfile::TempDir::new().unwrap();
        let target = temp.path().join("target");
        fs::create_dir_all(target.join("debug/build/opaque/deps")).unwrap();
        for (relative, contents) in [
            ("release/liblocal.rlib", b"release".as_slice()),
            (
                "aarch64-apple-darwin/debug/liblocal.rlib",
                b"triple-debug".as_slice(),
            ),
            (
                "aarch64-apple-darwin/custom/build/localpkg/aaaaaaaaaaaaaaaa/artifact",
                b"custom".as_slice(),
            ),
            ("doc/index.html", b"doc".as_slice()),
            ("flycheck0/liblocal.rlib", b"flycheck".as_slice()),
            ("tmp/scratch", b"tmp".as_slice()),
            (".rustc_info.json", b"rustc-info".as_slice()),
            (".DS_Store", b"root-store".as_slice()),
            (".rustdoc_fingerprint.json", b"future-report".as_slice()),
            ("unknown/entry", b"unknown".as_slice()),
            ("bundle.bin", b"bundle".as_slice()),
        ] {
            let path = target.join(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, contents).unwrap();
        }
        std::os::unix::fs::symlink("debug/build/opaque", target.join("link")).unwrap();
        fs::write(target.join("debug/.DS_Store"), b"debug store").unwrap();
        fs::write(target.join("CACHEDIR.TAG"), b"Signature: fixture\n").unwrap();

        let layout = inspect_target(&target).expect("out-of-scope root entries are ignored");
        assert!(
            layout.tree.keys().all(|path| {
                let path = path.as_path();
                path == Path::new("debug")
                    || path.starts_with("debug")
                    || path == Path::new(CACHEDIR_TAG)
            }),
            "scoped snapshot must only contain debug/** and CACHEDIR.TAG: {:?}",
            layout.tree
        );
        assert!(
            !layout.tree.contains_key(Path::new("debug/.DS_Store")),
            "exact debug/.DS_Store must be excluded from the scoped snapshot"
        );

        let missing = temp.path().join("missing-debug");
        fs::create_dir(&missing).unwrap();
        let error = inspect_target(&missing).unwrap_err();
        assert_eq!(error.kind(), "layout", "{error}");
        assert!(error.to_string().contains("debug"), "{error}");
    }

    #[test]
    fn whole_target_binding_ignores_late_out_of_scope_root_entries() {
        let temp = tempfile::TempDir::new().unwrap();
        let target = temp.path().join("target");
        fs::create_dir_all(target.join("debug/build/opaque/deps")).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), b"Signature: fixture\n").unwrap();
        let plan = inspect_target(&target).unwrap();
        plan.revalidate(&target).unwrap();

        for (unexpected, kind) in [
            ("release", false),
            ("custom", false),
            ("aarch64-apple-darwin/release", false),
            ("aarch64-apple-darwin/custom", false),
            ("doc", false),
            ("flycheck0", false),
            ("tmp/nonempty", false),
            (".rustc_info.json", true),
            (".DS_Store", true),
            (".rustdoc_fingerprint.json", true),
            ("debug/.DS_Store", true),
            ("unknown", false),
        ] {
            let path = target.join(unexpected);
            if kind {
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(&path, b"ignored").unwrap();
            } else {
                fs::create_dir_all(&path).unwrap();
            }
            plan.revalidate(&target)
                .unwrap_or_else(|error| panic!("{unexpected} must not invalidate: {error}"));
        }
        std::os::unix::fs::symlink("debug", target.join("link")).unwrap();
        plan.revalidate(&target)
            .expect("a late root symlink must not invalidate the seeded donor");
    }

    #[test]
    fn whole_target_binding_refuses_late_inside_debug_mutation() {
        let temp = tempfile::TempDir::new().unwrap();
        let target = temp.path().join("target");
        fs::create_dir_all(target.join("debug/build/opaque/deps")).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), b"Signature: fixture\n").unwrap();
        let plan = inspect_target(&target).unwrap();
        plan.revalidate(&target).unwrap();

        fs::write(target.join("debug/late-entry"), b"late").unwrap();
        assert!(plan.revalidate(&target).unwrap_err().contains("changed"));

        fs::remove_file(target.join("debug/late-entry")).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), b"Signature: changed\n").unwrap();
        assert!(plan.revalidate(&target).unwrap_err().contains("changed"));
    }

    #[test]
    fn whole_target_binding_refuses_root_object_replacement() {
        let temp = tempfile::TempDir::new().unwrap();
        let target = temp.path().join("target");
        fs::create_dir_all(target.join("debug/build/opaque/deps")).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), b"Signature: fixture\n").unwrap();
        let plan = inspect_target(&target).unwrap();
        plan.revalidate(&target).unwrap();

        let replaced = temp.path().join("target.old");
        fs::rename(&target, &replaced).unwrap();
        fs::create_dir(&target).unwrap();
        fs::create_dir(target.join("debug")).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), b"Signature: fixture\n").unwrap();
        assert!(
            plan.revalidate(&target).unwrap_err().contains("changed"),
            "a replaced donor target root object must refuse"
        );
    }

    #[test]
    fn anchored_recheck_refuses_replaced_debug_directory() {
        let temp = tempfile::TempDir::new().unwrap();
        let target = temp.path().join("target");
        fs::create_dir_all(target.join("debug/build/opaque/deps")).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), b"Signature: fixture\n").unwrap();
        let root_identity = staging::directory_identity_of(&target).unwrap();
        let debug_identity = staging::directory_identity_of(&target.join("debug")).unwrap();
        recheck_inspection_anchors(&target, root_identity, debug_identity).unwrap();

        // Replace the debug directory object while keeping equivalent content.
        let old_debug = temp.path().join("debug.old");
        fs::rename(target.join("debug"), &old_debug).unwrap();
        fs::create_dir(target.join("debug")).unwrap();
        fs::create_dir_all(target.join("debug/build/opaque/deps")).unwrap();
        let error = recheck_inspection_anchors(&target, root_identity, debug_identity).unwrap_err();
        assert_eq!(error.kind(), "layout", "{error}");
        assert!(error.to_string().contains("debug"), "{error}");
    }

    #[test]
    fn anchored_recheck_refuses_replaced_root_directory() {
        let temp = tempfile::TempDir::new().unwrap();
        let target = temp.path().join("target");
        fs::create_dir_all(target.join("debug/build/opaque/deps")).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), b"Signature: fixture\n").unwrap();
        let root_identity = staging::directory_identity_of(&target).unwrap();
        let debug_identity = staging::directory_identity_of(&target.join("debug")).unwrap();
        recheck_inspection_anchors(&target, root_identity, debug_identity).unwrap();

        let old_target = temp.path().join("target.old");
        fs::rename(&target, &old_target).unwrap();
        fs::create_dir(&target).unwrap();
        fs::create_dir(target.join("debug")).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), b"Signature: fixture\n").unwrap();
        let error = recheck_inspection_anchors(&target, root_identity, debug_identity).unwrap_err();
        assert_eq!(error.kind(), "layout", "{error}");
        assert!(error.to_string().contains("root"), "{error}");
    }

    #[test]
    fn debug_ds_store_exact_bytes_are_skipped_but_ambiguous_alias_is_refused() {
        // Exact `.DS_Store` is an ignored immediate child; even a directory with
        // children must not appear in the scoped snapshot because it is skipped
        // before stat/traversal.
        let exact = tempfile::TempDir::new().unwrap();
        let exact_target = exact.path().join("target");
        fs::create_dir_all(exact_target.join("debug/build/opaque/deps")).unwrap();
        fs::create_dir_all(exact_target.join("debug/.DS_Store/child")).unwrap();
        fs::write(exact_target.join("CACHEDIR.TAG"), b"Signature: fixture\n").unwrap();
        let exact_layout = inspect_target(&exact_target).unwrap();
        assert!(
            !exact_layout
                .tree
                .keys()
                .any(|path| path.to_string_lossy().contains(".DS_Store")),
            "exact debug/.DS_Store and its subtree must be skipped: {:?}",
            exact_layout.tree
        );

        // A `.ds_store` spelling is not ignored. On a case-insensitive volume
        // it must be refused rather than risk inspecting the ignored name.
        let lower = tempfile::TempDir::new().unwrap();
        let lower_target = lower.path().join("target");
        fs::create_dir_all(lower_target.join("debug/build/opaque/deps")).unwrap();
        fs::write(lower_target.join("debug/.ds_store"), b"lower").unwrap();
        fs::write(lower_target.join("CACHEDIR.TAG"), b"Signature: fixture\n").unwrap();
        let result = inspect_target(&lower_target);
        if lower_target.join("debug/.DS_Store").exists() {
            let error = result.unwrap_err();
            assert!(error.to_string().contains("ambiguous"), "{error}");
        } else {
            assert!(
                result
                    .unwrap()
                    .tree
                    .contains_key(Path::new("debug/.ds_store"))
            );
        }
    }

    #[test]
    fn donor_layout_rejects_debug_acl_changes_even_when_finder_churn_is_allowed() {
        let fixture = tempfile::TempDir::new().unwrap();
        let target = fixture.path().join("target");
        let debug = target.join("debug");
        fs::create_dir_all(&debug).unwrap();
        let before = inspect_target(&target).unwrap();
        fs::write(debug.join(".DS_Store"), b"finder").unwrap();
        before.revalidate(&target).unwrap();
        assert!(
            std::process::Command::new("/bin/chmod")
                .args(["+a", "everyone allow list"])
                .arg(debug)
                .status()
                .unwrap()
                .success()
        );
        assert!(before.revalidate(&target).is_err());
    }

    #[test]
    fn cachedir_tag_non_file_kinds_fail_closed_for_whole_and_mixed_layouts() {
        for kind in ["symlink", "directory"] {
            for mixed in [false, true] {
                let temp = tempfile::TempDir::new().unwrap();
                let target = temp.path().join("target");
                fs::create_dir_all(target.join("debug/build")).unwrap();
                if mixed {
                    fs::create_dir_all(target.join("debug/deps")).unwrap();
                    fs::create_dir_all(target.join("debug/.fingerprint")).unwrap();
                    write_fixture_modern_unit(&target.join("debug"), "app", "0123456789abcdef");
                }
                match kind {
                    "symlink" => {
                        std::os::unix::fs::symlink("elsewhere", target.join(CACHEDIR_TAG)).unwrap();
                    }
                    "directory" => {
                        fs::create_dir(target.join(CACHEDIR_TAG)).unwrap();
                    }
                    _ => unreachable!(),
                }
                let error = inspect_target(&target).unwrap_err();
                assert_eq!(error.kind(), "layout", "{kind}/{mixed}: {error}");
                assert!(
                    error.to_string().contains(CACHEDIR_TAG),
                    "{kind}/{mixed}: {error}"
                );
            }
        }
    }

    fn write_fixture_modern_unit(profile: &Path, package: &str, hash: &str) {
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
}
