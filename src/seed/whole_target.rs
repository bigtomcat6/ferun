//! Whole-target whole-directory clone seed semantics.
//!
//! The hosted trial clones a modern donor's `target` with one native APFS
//! directory clone, then prunes only proven local path-package units and their
//! uplift aliases/incremental side state. Registry and git units are never
//! named in the plan, so they are preserved verbatim: bytes, extended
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
use std::path::{Path, PathBuf};

/// Relative path of the cache tag every Cargo target carries.
pub const CACHEDIR_TAG: &str = "CACHEDIR.TAG";
/// Maximum accepted cache tag size. Real Cargo tags are tiny.
const MAX_CACHEDIR_TAG_BYTES: u64 = 64 * 1024;
const EXAMPLE_ALIAS_DIR: &str = "debug/examples";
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
    let profile_root = donor_target.join("debug");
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

    let tag = preserved_tag(donor_target)?;
    let debug_identity =
        staging::directory_identity_of(&donor_target.join("debug")).map_err(|error| {
            member_trial::PlanError::new(
                "path",
                format!(
                    "donor debug directory {}: {error}",
                    donor_target.join("debug").display()
                ),
            )
        })?;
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
    .with_debug_identity(debug_identity);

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
    if inspect_target(&donor_target)?.kind == member_trial::ProfileKind::Mixed {
        return Err(member_trial::PlanError::new(
            "layout",
            "mixed donors cannot use the whole-target clone",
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
    debug_acl: Vec<u32>,
    /// Scoped snapshot containing only `debug/**` (excluding `debug/.DS_Store`)
    /// and the root `CACHEDIR.TAG`. Other root entries are intentionally
    /// absent from this snapshot and do not participate in revalidation.
    pub(super) tree: staging::TreeSnapshot,
}

impl DonorLayout {
    pub(super) fn revalidate(&self, target: &Path) -> Result<(), String> {
        let actual = inspect_target(target)
            .map_err(|err| format!("donor target changed before publication: {err}"))?;
        if actual.identity != self.identity
            || actual.kind != self.kind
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
            let same = if relative == Path::new("debug") {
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

    // Scoped snapshot: `debug` entry itself, then `debug/**` via snapshot_tree
    // on the debug parent, with `debug/.DS_Store` excluded exactly.
    let mut tree = staging::TreeSnapshot::new();
    let root_debug_snapshot = root
        .child_snapshot(OsStr::new("debug"))
        .map_err(|error| io_error(&donor_target.join("debug"), error))?;
    tree.insert(PathBuf::from("debug"), root_debug_snapshot);

    let debug_tree = staging::scoped_debug_snapshot(&debug_parent)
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

    let kind = member_trial::classify_profile_layout(&donor_target.join("debug"))?.kind;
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
        debug_acl,
        tree,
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
