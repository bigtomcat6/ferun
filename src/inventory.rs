//! Read-only inventory of Cargo target directories.
//!
//! This module intentionally performs no mutation: no directory is created,
//! removed, renamed, or written to. It is also deliberately conservative about
//! what it calls a *known* Cargo layout. A target is `known_layout` only when
//! its `CACHEDIR.TAG` starts with Cargo's exact cache signature. Recognizable
//! profile trees without that marker are still inventoried, but stay
//! `known_layout == false` so a later mutating phase cannot delete user data by
//! mistake.
//!
//! Physical file identities are supplied by an optional callback (Unix dev/inode,
//! Windows volume/file index, test doubles, ...). The default [`discover`] API is
//! a pure path inventory and leaves identities unset.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

/// Name of the cache marker Cargo writes at every target/build root.
pub(crate) const CACHEDIR_TAG_NAME: &str = "CACHEDIR.TAG";

/// Exact, case-sensitive prefix required for a Cargo cache marker.
///
/// Cargo itself validates this with `read_exact`, so extra bytes after the
/// signature are allowed. A different signature must never be treated as a
/// Cargo target.
const CACHEDIR_SIGNATURE: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

/// Hard stop for pathological or unexpected directory nesting. A normal Cargo
/// target is nowhere near this deep; crossing it means we cannot confidently
/// account for the tree and must stop descending.
const MAX_SCAN_DEPTH: usize = 64;

/// Bounded walk from a caller-supplied ancestor directory to its Cargo target
/// directories. Targets normally sit at the workspace root or one directory
/// below a repository root; this only stops a pathological directory tree.
const MAX_ANCESTOR_SCAN_DEPTH: usize = 16;

/// `.git` pointer files and `commondir` files are tiny. Refuse to read more so a
/// malformed or hostile file cannot exhaust memory during project discovery.
const MAX_GIT_POINTER_BYTES: u64 = 64 * 1024;

#[cfg(windows)]
const WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Complete read-only view of all requested target roots.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Inventory {
    /// Stable order: sorted by absolute target root.
    pub targets: Vec<Target>,
}

impl Inventory {
    /// Sum of the sizes reported for every regular file entry.
    ///
    /// This is an inventory metric, not a physical-disk metric. Hard links are
    /// counted once per path; consumers that need unique storage should use an
    /// identity callback or a later deduplication pass.
    #[allow(dead_code)] // Public-internal accounting helper for later report slices.
    pub(crate) fn total_bytes(&self) -> u64 {
        self.targets
            .iter()
            .flat_map(Target::entries)
            .map(|entry| entry.size)
            .sum()
    }
}

/// One Cargo target root (usually a `target` directory).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Target {
    /// Normalized absolute path supplied as a root.
    pub root: PathBuf,
    /// Git common directory/worktree grouping, or `Unknown`.
    pub project: Project,
    /// Result of validating `<root>/CACHEDIR.TAG`.
    pub cache_tag: CacheTag,
    /// Legacy/profile layout observed below this root.
    pub layout: LayoutKind,
    /// True only for a real directory with Cargo's exact cache signature and a
    /// complete host profile scan. Deferred mutation must still reject
    /// mixed or unknown layouts at either level; see `gc` for the policy.
    pub known_layout: bool,
    /// Stable, sorted, deduplicated evidence for the classification.
    pub evidence: Vec<Evidence>,
    /// Recognized profiles, sorted by path.
    pub profiles: Vec<Profile>,
    /// Regular files outside recognized profiles (target-root files, `doc/`,
    /// `package/`, tool-specific directories, ...).
    pub root_entries: Vec<Entry>,
    /// Most recent observed build-file modification time, excluding probable
    /// triples and volatile lock/tag files. `None` means no timestamp was observed.
    pub last_build: Option<SystemTime>,
}

impl Target {
    /// All entries belonging to this target, profiles included.
    pub(crate) fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.root_entries.iter().chain(
            self.profiles
                .iter()
                .flat_map(|profile| profile.entries.iter()),
        )
    }
}

/// One recognized Cargo profile directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Profile {
    /// Directory name (`debug`, `release`, custom profile, ...).
    pub name: String,
    /// Probable target triple container. Such profiles are report-only because
    /// the container may be an independent Cargo cache.
    pub target_triple: Option<String>,
    /// Absolute profile directory path.
    pub path: PathBuf,
    /// Layout observed inside this profile.
    pub layout: LayoutKind,
    /// Regular files below the profile, sorted by target-relative path.
    pub entries: Vec<Entry>,
    /// Most recent observed build-file modification time for this profile.
    pub last_build: Option<SystemTime>,
}

/// One regular file in a target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    /// Normalized absolute path.
    pub path: PathBuf,
    /// Path relative to the target root. This is the stable path identity
    /// within a target, independent of where the target is mounted.
    pub relative_path: PathBuf,
    /// Coarse location/kind used by storage accounting and cleanup planning.
    pub category: Category,
    /// File length in bytes as observed without following links.
    pub size: u64,
    /// File modification time, when available.
    pub modified: Option<SystemTime>,
    /// Optional caller-supplied physical identity (for example Unix dev/inode).
    pub identity: Option<Identity>,
}

impl Entry {
    /// Stable key for this entry inside its target.
    pub(crate) fn stable_key(&self) -> &Path {
        &self.relative_path
    }
}

/// Opaque physical identity chosen by the caller.
///
/// This module never queries platform-specific file identity. On Unix callers
/// can fill `device`/`file` from `dev`/`ino`; on Windows they can use the volume
/// serial number and file index. Keeping the pair opaque avoids any Windows
/// dependency in inventory code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Identity {
    pub device: u64,
    pub file: u64,
}

/// Evidence supporting a target's classification.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Evidence {
    CargoCacheTag,
    ForeignCacheTag,
    MissingCacheTag,
    SymlinkCacheTag,
    ReparseCacheTag,
    NonFileCacheTag,
    UnreadableCacheTag,
    LegacyProfile(PathBuf),
    ModernProfile(PathBuf),
    MixedProfile(PathBuf),
    TargetTriple(PathBuf),
    NestedTargetPruned(PathBuf),
    GitPruned(PathBuf),
    SymlinkPruned(PathBuf),
    ReparsePruned(PathBuf),
    DepthLimitReached(PathBuf),
    Unreadable(PathBuf),
    MissingRoot,
    RootUnreadable,
    SymlinkRoot,
    ReparseRoot,
    RootNotDirectory,
    AmbiguousLayout,
}

/// Classification of the root cache marker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum CacheTag {
    /// Regular file whose first bytes are Cargo's exact signature.
    Cargo,
    /// Regular file with a different signature.
    Foreign,
    /// No `CACHEDIR.TAG` at all.
    Missing,
    /// The marker is a symbolic link and was not followed.
    Symlink,
    /// A Windows reparse point or another non-followable marker.
    Reparse,
    /// Present but not a regular file (directory, device, ...).
    NonFile,
    /// Could not be opened or read.
    Unreadable,
}

impl CacheTag {
    pub(crate) fn is_cargo(self) -> bool {
        matches!(self, Self::Cargo)
    }
}

/// Observed target/profile layout family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum LayoutKind {
    /// Traditional `profile/deps`, `profile/.fingerprint`, and
    /// `profile/build/<package>-<hash>` layout.
    Legacy,
    /// Co-located unit layout with `profile/build/<package>/<hash>`.
    Modern,
    /// Both families were observed (for example during a Cargo transition).
    Mixed,
    /// A Cargo root/tag exists, but no artifacts have populated a profile yet.
    Empty,
    /// The structure or its ownership could not be identified confidently.
    Unknown,
}

/// File bucket used by inventory reports and deferred cleanup planning.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Category {
    /// Compiler incremental state (`profile/incremental/...`).
    Incremental,
    /// Non-object dependency artifacts (`profile/deps/...`).
    Deps,
    /// Object/PDB files inside `profile/deps/...`.
    DepsObject,
    /// Legacy build-script directories or modern unit directories.
    BuildScript,
    /// Object/PDB files inside a build-script/unit directory.
    BuildScriptObject,
    /// Object/PDB files outside the dedicated dependency/build areas.
    Object,
    /// Regular files directly in a scan root (target root or profile root).
    TopLevel,
    /// All remaining files (`examples`, `doc`, fingerprints, package output...).
    Other,
}

impl Category {
    /// Whether this bucket contains compiler object/PDB files.
    #[allow(dead_code)] // Public-internal seam used by storage planning slices.
    pub(crate) fn is_object(self) -> bool {
        matches!(
            self,
            Self::DepsObject | Self::BuildScriptObject | Self::Object
        )
    }
}

/// Git project grouping.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Project {
    /// A worktree whose `.git` points at (or is) a common Git directory.
    Git {
        /// Canonical/common Git directory shared by sibling worktrees.
        common_dir: PathBuf,
        /// Root of the worktree containing this target.
        worktree_root: PathBuf,
    },
    /// No usable Git metadata was found. Such targets are still inventoried but
    /// cannot be grouped with worktrees of the same project.
    Unknown,
}

/// A root as supplied by the caller, plus its resolved filesystem identity.
#[derive(Clone, Debug)]
struct RootSpec {
    display: PathBuf,
    canonical: Option<PathBuf>,
}

/// An exclusion with both its lexical spelling and resolved filesystem identity.
#[derive(Clone, Debug)]
struct ExcludeSpec {
    display: PathBuf,
    canonical: Option<PathBuf>,
}

impl RootSpec {
    fn new(path: &Path) -> Self {
        let display = path.to_path_buf();
        let canonical = fs::canonicalize(&display).ok();
        Self { display, canonical }
    }
}

impl ExcludeSpec {
    fn new(path: &Path) -> Self {
        let display = path.to_path_buf();
        let canonical = fs::canonicalize(&display).ok();
        Self { display, canonical }
    }
}

/// Exclusions are checked both lexically and by resolved filesystem identity.
/// The canonical comparison prevents a symlinked ancestor alias (and
/// filesystem-equivalent case spelling) from hiding an excluded subtree, while
/// still allowing platform aliases such as macOS `/var -> /private/var`.
fn root_is_excluded(root: &RootSpec, excludes: &[ExcludeSpec]) -> bool {
    excludes.iter().any(|excluded| {
        root.display.starts_with(&excluded.display)
            || match (&root.canonical, &excluded.canonical) {
                (Some(root), Some(excluded)) => root.starts_with(excluded),
                _ => false,
            }
    })
}

fn effective_excludes(root: &RootSpec, excludes: &[ExcludeSpec]) -> Vec<PathBuf> {
    let mut effective = Vec::new();
    for excluded in excludes {
        effective.push(excluded.display.clone());
        if let (Some(root_canonical), Some(excluded)) = (&root.canonical, &excluded.canonical)
            && let Ok(relative) = excluded.strip_prefix(root_canonical)
            && !relative.as_os_str().is_empty()
        {
            effective.push(root.display.join(relative));
        }
    }
    effective.sort();
    effective.dedup();
    effective
}

/// Explicit roots nested under `root`, mapped into the root's lexical spelling.
/// These are never silently folded into the outer target; they either stay as a
/// separate target or are dropped after proving full coverage.
fn explicit_nested_roots(root: &RootSpec, roots: &[RootSpec]) -> BTreeSet<PathBuf> {
    let mut nested = BTreeSet::new();
    for other in roots {
        if other.display == root.display {
            continue;
        }
        let relative = match (&root.canonical, &other.canonical) {
            (Some(outer_canonical), Some(inner_canonical))
                if inner_canonical != outer_canonical
                    && inner_canonical.starts_with(outer_canonical) =>
            {
                inner_canonical.strip_prefix(outer_canonical).ok()
            }
            _ => other.display.strip_prefix(&root.display).ok(),
        };
        if let Some(relative) = relative
            && !relative.as_os_str().is_empty()
        {
            nested.insert(root.display.join(relative));
        }
    }
    nested
}

fn root_contains(outer: &RootSpec, inner: &RootSpec) -> bool {
    match (&outer.canonical, &inner.canonical) {
        (Some(outer), Some(inner)) => inner != outer && inner.starts_with(outer),
        _ => inner.display != outer.display && inner.display.starts_with(&outer.display),
    }
}

#[cfg(test)]
thread_local! {
    static INSPECTED_ARTIFACTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn record_artifact_inspection() {
    INSPECTED_ARTIFACTS.with(|count| count.set(count.get() + 1));
}

/// Count per-artifact inspections in the current test thread.
#[cfg(test)]
pub(crate) fn inspected_artifact_count() -> usize {
    INSPECTED_ARTIFACTS.with(std::cell::Cell::get)
}

/// Normalize scan inputs and stop at candidate roots.
///
/// Shared by full discovery and the root-only preflight so ancestor expansion,
/// rejection ordering, exclusions, and duplicate collapsing cannot drift.
fn scan_inputs(
    roots: &[PathBuf],
    excludes: &[PathBuf],
    cwd: &Path,
) -> (Vec<RootSpec>, Vec<ExcludeSpec>) {
    let excludes: Vec<ExcludeSpec> = excludes
        .iter()
        .map(|path| ExcludeSpec::new(&absolutize(path, cwd)))
        .collect();

    let roots: Vec<RootSpec> = roots
        .iter()
        .map(|path| RootSpec::new(&absolutize(path, cwd)))
        .filter(|root| !root_is_excluded(root, &excludes))
        .collect();
    // Upper directories are expanded before deduplication so an ancestor and
    // an explicit target spelling resolve to one target, not two.
    let mut roots = expand_ancestor_roots(roots, &excludes);
    // A rejected spelling must not consume the canonical key of a safe one.
    roots.sort_by_cached_key(|root| (root_rejection(root).is_some(), root.display.clone()));

    let mut unique_roots = Vec::with_capacity(roots.len());
    let mut seen_canonical = BTreeSet::new();
    let mut seen_lexical = BTreeSet::new();
    for root in roots {
        if let Some(canonical) = &root.canonical {
            if !seen_canonical.insert(canonical.clone()) {
                continue;
            }
        } else if !seen_lexical.insert(root.display.clone()) {
            continue;
        }
        unique_roots.push(root);
    }
    (unique_roots, excludes)
}

/// Discover Cargo target directories without reading physical file identities.
///
/// * `roots` are target roots or upper directories. Relative paths are resolved
///   against the current working directory and lexically normalized; symbolic
///   links are never followed.
/// * An upper directory is searched recursively for directories carrying
///   Cargo's exact `CACHEDIR.TAG` signature. Untagged profile-shaped caches,
///   foreign cache tags, and caches nested inside a discovered target are not
///   promoted to roots.
/// * `excludes` are absolute or cwd-relative paths. A root or subtree equal to
///   or below an exclusion is omitted. Exclusions take precedence over roots.
/// * An explicit root nested inside another root is collapsed after its files
///   are proven fully covered by the outer target; a split or unresolved nested
///   root is kept separate and made report-only/ambiguous.
/// * Per-root I/O failures do not abort the scan; they are represented by
///   evidence and/or an unscanned target. Only failure to obtain the current
///   working directory is fatal.
pub(crate) fn discover(roots: &[PathBuf], excludes: &[PathBuf]) -> io::Result<Inventory> {
    discover_with_identity_mode(roots, excludes, false, |_| None)
}

/// GC-only discovery with positively recognized nested IDE/triple boundaries
/// removed from profiles, entries, and activity/age computation. Every other
/// consumer keeps the historical census.
pub(crate) fn discover_for_gc(roots: &[PathBuf], excludes: &[PathBuf]) -> io::Result<Inventory> {
    discover_with_identity_mode(roots, excludes, true, |_| None)
}

/// Unfiltered census rooted at the exact checked target, with no ancestor
/// expansion or nested-root substitution. G4 compares this with its plan.
#[allow(dead_code)]
pub(crate) fn inspect_unfiltered_target(root: &Path) -> Target {
    inspect_target(
        &RootSpec::new(root),
        &[],
        &BTreeSet::new(),
        false,
        &mut |_| None,
    )
}

/// GC-only unfiltered census with positively recognized nested IDE/triple
/// boundaries excluded exactly like [`discover_for_gc`]. G4's native
/// eligibility, age, and rejection rules stay unchanged.
pub(crate) fn inspect_unfiltered_target_for_gc(root: &Path) -> Target {
    inspect_target(
        &RootSpec::new(root),
        &[],
        &BTreeSet::new(),
        true,
        &mut |_| None,
    )
}

/// Resolve the candidate target roots a full [`discover`] would inspect,
/// without reading or classifying any target artifact.
///
/// This is the root-only preflight seam for preview resolution. It applies the
/// same normalization, exclusions, ancestor expansion, and duplicate handling
/// as [`discover`], then stops before target inspection. It never stats an
/// artifact, walks a profile, or invokes an identity callback. The returned
/// paths are candidates only: the single authoritative consumer must still run
/// [`discover`] on them so classification, incomplete/exclusion evidence, and
/// nested-root coverage stay in one place. In particular this seam must not be
/// used to authorize mutation.
pub(crate) fn discover_roots(roots: &[PathBuf], excludes: &[PathBuf]) -> io::Result<Vec<PathBuf>> {
    let cwd = std::env::current_dir()?;
    let (roots, _) = scan_inputs(roots, excludes, &cwd);
    Ok(roots.into_iter().map(|root| root.display).collect())
}

/// Same as [`discover`], but invokes `identity` for every regular file.
///
/// The callback is called after metadata has already been read, so callers can
/// use their platform APIs without this module taking a Windows dependency.
#[allow(dead_code)]
pub(crate) fn discover_with_identity<F>(
    roots: &[PathBuf],
    excludes: &[PathBuf],
    identity: F,
) -> io::Result<Inventory>
where
    F: FnMut(&Path) -> Option<Identity>,
{
    discover_with_identity_mode(roots, excludes, false, identity)
}

fn discover_with_identity_mode<F>(
    roots: &[PathBuf],
    excludes: &[PathBuf],
    gc_boundaries: bool,
    mut identity: F,
) -> io::Result<Inventory>
where
    F: FnMut(&Path) -> Option<Identity>,
{
    let cwd = std::env::current_dir()?;
    let (unique_roots, excludes) = scan_inputs(roots, excludes, &cwd);

    let mut inspected = Vec::with_capacity(unique_roots.len());
    for root in &unique_roots {
        let excludes = effective_excludes(root, &excludes);
        let explicit_nested = explicit_nested_roots(root, &unique_roots);
        let target = inspect_target(
            root,
            &excludes,
            &explicit_nested,
            gc_boundaries,
            &mut identity,
        );
        inspected.push((root.clone(), target));
    }

    drop_fully_covered_nested_roots(&mut inspected);

    let mut targets: Vec<Target> = inspected.into_iter().map(|(_, target)| target).collect();
    targets.sort_by(|left, right| left.root.cmp(&right.root));

    Ok(Inventory { targets })
}

/// Whether a supplied root is already a target-like boundary and must not be
/// searched for nested targets. Rejected roots keep their existing diagnostic
/// result; any cache marker (even a foreign or unreadable one) is also a
/// boundary because descending into another cache is never authoritative.
fn is_cargo_target_root(root: &RootSpec) -> bool {
    root_rejection(root).is_some()
        || has_cache_tag(&root.display)
        || looks_like_profile(&root.display, false)
}

/// Replace each plain upper directory with the Cargo-tagged targets below it.
/// A root that is already target-like, or that contains no tagged target, is
/// retained unchanged so its existing diagnostic behavior is preserved.
fn expand_ancestor_roots(roots: Vec<RootSpec>, excludes: &[ExcludeSpec]) -> Vec<RootSpec> {
    let mut expanded = Vec::new();
    for root in roots {
        if is_cargo_target_root(&root) {
            expanded.push(root);
            continue;
        }

        let effective = effective_excludes(&root, excludes);
        let mut found = Vec::new();
        scan_ancestor_children(&root.display, &effective, &mut found, 0);
        if found.is_empty() {
            expanded.push(root);
        } else {
            expanded.extend(found);
        }
    }
    expanded
}

/// A profile-shaped child that is not itself a tagged target root. This marks a
/// tagless target-like boundary without mistaking a workspace parent for a
/// profile merely because it holds a tagged `target` directory.
fn contains_non_target_profile_child(path: &Path) -> bool {
    let (children, _) = read_dir_sorted(path);
    children.into_iter().any(|child| {
        if has_cache_tag(&child) || file_name_eq(&child, "target") {
            return false;
        }
        fs::symlink_metadata(&child)
            .map(|metadata| {
                metadata.is_dir()
                    && !metadata.file_type().is_symlink()
                    && !is_reparse(&metadata)
                    && looks_like_profile(&child, false)
            })
            .unwrap_or(false)
    })
}

/// Find tagged target roots under an upper directory. A tagged directory is a
/// hard boundary: nested caches are never promoted to independent roots here,
/// and symlinks, reparse points, `.git`, and excludes are never followed.
fn scan_ancestor_children(
    directory: &Path,
    excludes: &[PathBuf],
    found: &mut Vec<RootSpec>,
    depth: usize,
) {
    if depth > MAX_ANCESTOR_SCAN_DEPTH {
        return;
    }

    let (children, read_error) = read_dir_sorted(directory);
    if read_error.is_some() {
        return;
    }

    for child in children {
        if is_excluded(&child, excludes) {
            continue;
        }

        let metadata = match fs::symlink_metadata(&child) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => continue,
        };
        if metadata.file_type().is_symlink() || is_reparse(&metadata) {
            continue;
        }
        if !metadata.is_dir() || file_name_eq(&child, ".git") {
            continue;
        }

        // A Cargo-tagged directory is an independent target root. A tagged
        // foreign cache, an unreadable marker, a tagless profile-shaped cache,
        // or a copied `target` directory remains a boundary but is not
        // promoted: only Cargo's exact signature authorizes a discovered root.
        if has_cache_tag(&child) {
            if has_cargo_cache_tag(&child) {
                found.push(RootSpec::new(&child));
            }
            continue;
        }
        // A profile-shaped directory, a tagless target root, or a tagless
        // target-like parent is a cache boundary. Other parents are searched
        // through: a workspace directory may itself sit directly above a
        // locked target root.
        if looks_like_profile(&child, false)
            || (file_name_eq(&child, "target") && contains_profile_child(&child))
            || contains_non_target_profile_child(&child)
        {
            continue;
        }

        scan_ancestor_children(&child, excludes, found, depth + 1);
    }
}

fn entry_identity(root: &RootSpec, entry: &Entry) -> PathBuf {
    match &root.canonical {
        Some(canonical) => canonical.join(&entry.relative_path),
        None => entry.path.clone(),
    }
}

fn drop_fully_covered_nested_roots(inspected: &mut Vec<(RootSpec, Target)>) {
    let mut covered = vec![false; inspected.len()];

    for index in 0..inspected.len() {
        let ancestors: Vec<usize> = (0..inspected.len())
            .filter(|candidate| {
                *candidate != index && root_contains(&inspected[*candidate].0, &inspected[index].0)
            })
            .collect();
        if ancestors.is_empty() {
            continue;
        }

        let mut ancestor_paths = BTreeSet::new();
        for ancestor in &ancestors {
            for entry in inspected[*ancestor].1.entries() {
                ancestor_paths.insert(entry_identity(&inspected[*ancestor].0, entry));
            }
        }

        let nested_paths: Vec<PathBuf> = inspected[index]
            .1
            .entries()
            .map(|entry| entry_identity(&inspected[index].0, entry))
            .collect();
        let nested_known = inspected[index].1.known_layout;
        let fully_covered = nested_paths
            .iter()
            .all(|path| ancestor_paths.contains(path));
        if nested_known && fully_covered {
            covered[index] = true;
            continue;
        }

        let overlaps = nested_paths
            .iter()
            .any(|path| ancestor_paths.contains(path));
        if overlaps {
            let root = inspected[index].0.clone();
            let target = &mut inspected[index].1;
            for profile in &mut target.profiles {
                profile
                    .entries
                    .retain(|entry| !ancestor_paths.contains(&entry_identity(&root, entry)));
                profile.last_build = latest_activity(profile.entries.iter());
            }
            target
                .root_entries
                .retain(|entry| !ancestor_paths.contains(&entry_identity(&root, entry)));
            target.last_build = target_last_build(&target.root_entries, &target.profiles);
        }
        mark_ambiguous(&mut inspected[index].1);

        for ancestor in ancestors {
            mark_ambiguous(&mut inspected[ancestor].1);
        }
    }

    let mut index = 0;
    inspected.retain(|_| {
        let keep = !covered[index];
        index += 1;
        keep
    });
}

fn mark_ambiguous(target: &mut Target) {
    target.known_layout = false;
    target.evidence.push(Evidence::AmbiguousLayout);
    target.evidence.sort();
    target.evidence.dedup();
}

/// State gathered while recognizing profiles before the full file walk.
struct ProfileSeed {
    path: PathBuf,
    name: String,
    target_triple: Option<String>,
}

fn inspect_target<F>(
    root_spec: &RootSpec,
    excludes: &[PathBuf],
    explicit_nested: &BTreeSet<PathBuf>,
    gc_boundaries: bool,
    identity: &mut F,
) -> Target
where
    F: FnMut(&Path) -> Option<Identity>,
{
    let root = root_spec.display.as_path();
    let project = discover_project(root);
    let mut evidence = Vec::new();

    if let Some(rejection) = root_rejection(root_spec) {
        return unscanned_target(root, project, CacheTag::Missing, vec![rejection]);
    }

    let cache_tag = read_cache_tag(root, &mut evidence);
    let trusted = cache_tag.is_cargo();

    let discovery = discover_profile_seeds(
        root,
        trusted,
        excludes,
        explicit_nested,
        gc_boundaries,
        &mut evidence,
    );
    let profile_seeds = discovery.seeds;
    let triple_containers = discovery.containers;
    let read_only_nested = discovery.read_only_nested;
    let excluded_boundaries = discovery.excluded_boundaries;
    let discovery_complete = discovery.complete;
    let ambiguous_nesting = discovery.ambiguous_nesting;

    let mut profiles = Vec::with_capacity(profile_seeds.len());
    for seed in profile_seeds {
        let (entries, profile_layout) = scan_profile(
            &seed.path,
            root,
            excludes,
            explicit_nested,
            gc_boundaries,
            identity,
            &mut evidence,
        );

        match profile_layout {
            LayoutKind::Legacy => evidence.push(Evidence::LegacyProfile(seed.path.clone())),
            LayoutKind::Modern => evidence.push(Evidence::ModernProfile(seed.path.clone())),
            LayoutKind::Mixed => evidence.push(Evidence::MixedProfile(seed.path.clone())),
            LayoutKind::Empty | LayoutKind::Unknown => {}
        }

        let last_build = latest_activity(entries.iter());
        profiles.push(Profile {
            name: seed.name,
            layout: if seed.target_triple.is_some() {
                LayoutKind::Unknown
            } else {
                profile_layout
            },
            target_triple: seed.target_triple,
            path: seed.path,
            entries,
            last_build,
        });
    }
    profiles.sort_by(|left, right| left.path.cmp(&right.path));

    let profile_paths: BTreeSet<PathBuf> = profiles
        .iter()
        .map(|profile| profile.path.clone())
        .collect();

    // If there is either a Cargo marker or a recognizable profile, the tree is
    // a Cargo target for read-only purposes. Ambiguous roots with neither are
    // not descended into: that protects arbitrary user directories from being
    // reported as build output.
    let mut root_entries = Vec::new();
    if trusted || !profiles.is_empty() {
        scan_root_outside_profiles(
            root,
            root,
            excludes,
            &profile_paths,
            &triple_containers,
            &read_only_nested,
            &excluded_boundaries,
            explicit_nested,
            identity,
            &mut evidence,
            &mut root_entries,
            0,
        );
    }
    root_entries.sort_by(|left, right| left.stable_key().cmp(right.stable_key()));

    let layout = aggregate_layout(&profiles, cache_tag, discovery_complete);
    let known_layout =
        trusted && discovery_complete && !ambiguous_nesting && layout != LayoutKind::Unknown;

    if !known_layout && (layout == LayoutKind::Unknown || ambiguous_nesting) {
        evidence.push(Evidence::AmbiguousLayout);
    }

    let last_build = target_last_build(&root_entries, &profiles);

    evidence.sort();
    evidence.dedup();

    Target {
        root: root.to_path_buf(),
        project,
        cache_tag,
        layout,
        known_layout,
        evidence,
        profiles,
        root_entries,
        last_build,
    }
}

fn unscanned_target(
    root: &Path,
    project: Project,
    cache_tag: CacheTag,
    mut evidence: Vec<Evidence>,
) -> Target {
    evidence.sort();
    evidence.dedup();
    Target {
        root: root.to_path_buf(),
        project,
        cache_tag,
        layout: LayoutKind::Unknown,
        known_layout: false,
        evidence,
        profiles: Vec::new(),
        root_entries: Vec::new(),
        last_build: None,
    }
}

/// Root itself must be a real directory without an unresolved equivalence or
/// a redirect through an untrusted spelling.
fn root_rejection(root: &RootSpec) -> Option<Evidence> {
    let metadata = match fs::symlink_metadata(&root.display) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Some(Evidence::MissingRoot);
        }
        Err(_) => return Some(Evidence::RootUnreadable),
    };
    if metadata.file_type().is_symlink() {
        Some(Evidence::SymlinkRoot)
    } else if is_reparse(&metadata) {
        Some(Evidence::ReparseRoot)
    } else if !metadata.is_dir() {
        Some(Evidence::RootNotDirectory)
    } else if path_has_untrusted_symlink_ancestor(&root.display) {
        Some(Evidence::SymlinkRoot)
    } else if root.canonical.is_none() {
        // Without filesystem equivalence a canonical exclusion can be bypassed.
        Some(Evidence::RootUnreadable)
    } else {
        None
    }
}

/// A symlinked/reparse ancestor can map a lexical root onto data owned by an
/// excluded path or by a different Cargo root. Platform prefix translations
/// above the process working directory or temp root (for example macOS
/// `/var -> /private/var`) remain valid; an alias introduced below those trust
/// anchors is rejected.
fn path_has_untrusted_symlink_ancestor(path: &Path) -> bool {
    let trusted_bases: Vec<PathBuf> = [std::env::current_dir().ok(), Some(std::env::temp_dir())]
        .into_iter()
        .flatten()
        .collect();

    for ancestor in path.ancestors().skip(1) {
        let metadata = match fs::symlink_metadata(ancestor) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => return true,
        };
        if !(metadata.file_type().is_symlink() || is_reparse(&metadata)) {
            continue;
        }
        if trusted_bases.iter().any(|base| base.starts_with(ancestor)) {
            continue;
        }
        return true;
    }
    false
}

/// Read and validate `<root>/CACHEDIR.TAG`.
fn read_cache_tag(root: &Path, evidence: &mut Vec<Evidence>) -> CacheTag {
    let path = root.join(CACHEDIR_TAG_NAME);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            evidence.push(Evidence::MissingCacheTag);
            return CacheTag::Missing;
        }
        Err(_) => {
            evidence.push(Evidence::UnreadableCacheTag);
            return CacheTag::Unreadable;
        }
    };

    if metadata.file_type().is_symlink() {
        evidence.push(Evidence::SymlinkCacheTag);
        return CacheTag::Symlink;
    }
    if is_reparse(&metadata) {
        evidence.push(Evidence::ReparseCacheTag);
        return CacheTag::Reparse;
    }
    if !metadata.is_file() {
        evidence.push(Evidence::NonFileCacheTag);
        return CacheTag::NonFile;
    }

    match read_cache_signature(&path) {
        Ok(true) => {
            evidence.push(Evidence::CargoCacheTag);
            CacheTag::Cargo
        }
        Ok(false) => {
            evidence.push(Evidence::ForeignCacheTag);
            CacheTag::Foreign
        }
        Err(_) => {
            evidence.push(Evidence::UnreadableCacheTag);
            CacheTag::Unreadable
        }
    }
}

fn read_cache_signature(path: &Path) -> io::Result<bool> {
    let mut file = File::open(path)?;
    let mut buffer = [0_u8; CACHEDIR_SIGNATURE.len()];
    match file.read_exact(&mut buffer) {
        Ok(()) => Ok(buffer.as_slice() == CACHEDIR_SIGNATURE),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error),
    }
}

/// Find profile directories directly under the root and one level down under
/// target-triple containers.
struct ProfileDiscovery {
    seeds: Vec<ProfileSeed>,
    containers: BTreeSet<PathBuf>,
    read_only_nested: BTreeSet<PathBuf>,
    /// GC-only positively recognized nested IDE/triple boundaries. They are
    /// excluded from profiles, entries, locks, and activity/age.
    excluded_boundaries: BTreeSet<PathBuf>,
    ambiguous_nesting: bool,
    complete: bool,
}

fn discover_profile_seeds(
    root: &Path,
    trusted: bool,
    excludes: &[PathBuf],
    explicit_nested: &BTreeSet<PathBuf>,
    gc_boundaries: bool,
    evidence: &mut Vec<Evidence>,
) -> ProfileDiscovery {
    let mut discovery = ProfileDiscovery {
        seeds: Vec::new(),
        containers: BTreeSet::new(),
        read_only_nested: BTreeSet::new(),
        excluded_boundaries: BTreeSet::new(),
        ambiguous_nesting: false,
        complete: false,
    };
    let (children, read_error) = read_dir_sorted(root);
    discovery.complete = read_error.is_none();
    if read_error.is_some() {
        evidence.push(Evidence::Unreadable(root.to_path_buf()));
        return discovery;
    }

    let mut host_profiles = Vec::new();
    let mut tagged_children = Vec::new();

    for child in children {
        if is_excluded(&child, excludes) {
            continue;
        }

        let metadata = match fs::symlink_metadata(&child) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                evidence.push(Evidence::Unreadable(child));
                continue;
            }
        };
        if metadata.file_type().is_symlink() {
            evidence.push(Evidence::SymlinkPruned(child));
            continue;
        }
        if is_reparse(&metadata) {
            evidence.push(Evidence::ReparsePruned(child));
            continue;
        }
        if !metadata.is_dir() {
            continue;
        }
        if file_name_eq(&child, ".git") {
            evidence.push(Evidence::GitPruned(child));
            continue;
        }

        // Never treat an independently tagged Cargo root as a profile, even if
        // it also contains a lock file directly.
        if has_cargo_cache_tag(&child) {
            tagged_children.push(child);
        } else if looks_like_profile(&child, trusted) {
            if explicit_nested.contains(&child) {
                continue;
            }
            if file_name_eq(&child, "target") && contains_profile_child(&child) {
                // A directly nested target whose own CACHEDIR.TAG was removed
                // still has profile children and a lock. Do not treat it as a
                // profile of the outer target.
                discovery.read_only_nested.insert(child);
                discovery.ambiguous_nesting = true;
            } else {
                host_profiles.push(child);
            }
        }
    }

    let host_build_evidence = !host_profiles.is_empty();
    for profile in host_profiles {
        discovery.seeds.push(ProfileSeed {
            name: display_name(&profile),
            target_triple: None,
            path: profile,
        });
    }

    for child in tagged_children {
        let triple_name = display_name(&child);
        let probable_triple = host_build_evidence
            && !file_name_eq(&child, "target")
            && looks_like_target_triple(&triple_name)
            && is_plain_triple_container(&child, trusted);

        if probable_triple {
            let (grandchildren, read_error) = read_dir_sorted(&child);
            let mut nested_profiles = Vec::new();
            if read_error.is_none() {
                for grandchild in grandchildren {
                    if is_excluded(&grandchild, excludes) {
                        continue;
                    }
                    let metadata = match fs::symlink_metadata(&grandchild) {
                        Ok(metadata) => metadata,
                        Err(_) => continue,
                    };
                    if metadata.is_dir()
                        && !metadata.file_type().is_symlink()
                        && !is_reparse(&metadata)
                        && !file_name_eq(&grandchild, ".git")
                        && !explicit_nested.contains(&grandchild)
                        && looks_like_profile(&grandchild, trusted)
                    {
                        nested_profiles.push(grandchild);
                    }
                }
            }
            if !nested_profiles.is_empty() {
                if gc_boundaries {
                    // A recognized target-triple container is a read-only
                    // boundary for GC. Exclude its profiles and every entry
                    // beneath it: it is not traversed, locked, planned, or
                    // counted in activity/age.
                    discovery.excluded_boundaries.insert(child.clone());
                } else {
                    evidence.push(Evidence::TargetTriple(child.clone()));
                    discovery.containers.insert(child.clone());
                    for profile in nested_profiles {
                        discovery.seeds.push(ProfileSeed {
                            name: display_name(&profile),
                            target_triple: Some(triple_name.clone()),
                            path: profile,
                        });
                    }
                }
                continue;
            }
        }

        if explicit_nested.contains(&child) {
            // The nested root is independently inventoried; the outer scan is
            // pruned at this path and the split is marked report-only later.
            continue;
        }

        if gc_boundaries && is_positive_nested_ide_boundary(&child, trusted) {
            // GC-only positive IDE boundary: a plain tagged container whose
            // exact name identifies rust-analyzer/flycheck and whose only
            // children are profiles. It is excluded entirely. Any direct lock
            // marker or unknown child prevents recognition, so a prefix name
            // can never hide split evidence.
            discovery.excluded_boundaries.insert(child.clone());
            continue;
        }

        // Tagged and profiled is not sufficient evidence of a Cargo target
        // triple. Keep the subtree for historical read-only census, but do not
        // expose its profiles as mutation-safe and do not call it a triple.
        discovery.read_only_nested.insert(child);
        discovery.ambiguous_nesting = true;
    }

    discovery
        .seeds
        .sort_by(|left, right| left.path.cmp(&right.path));
    discovery
        .seeds
        .dedup_by(|left, right| left.path == right.path);
    discovery
}

/// Positively recognized nested IDE boundary for GC only.
///
/// Exact names are required. The directory must carry Cargo's cache tag (the
/// caller already established that), contain profile children, and be a plain
/// container with no lock/rustc-info evidence at its own root. A prefix name
/// alone cannot hide split evidence.
pub(crate) fn is_positive_nested_ide_boundary(path: &Path, trusted: bool) -> bool {
    let name = path.file_name().and_then(OsStr::to_str);
    if !matches!(name, Some("flycheck" | "rust-analyzer" | "rust_analyzer")) {
        return false;
    }
    is_plain_triple_container(path, trusted) && contains_profile_child(path)
}

/// Whether a directory entry is a positively recognized GC boundary at a
/// target root: an exact IDE container or a plain target-triple container.
pub(crate) fn is_positive_gc_boundary(path: &Path, trusted: bool) -> bool {
    let name = display_name(path);
    if is_positive_nested_ide_boundary(path, trusted) {
        return true;
    }
    looks_like_target_triple(&name) && is_plain_triple_container(path, trusted)
}

/// Recognizable Rust target triple spelling, useful for reporting only.
fn looks_like_target_triple(name: &str) -> bool {
    let components: Vec<&str> = name.split('-').collect();
    if components.is_empty()
        || components.len() > 4
        || components.iter().any(|part| part.is_empty())
    {
        return false;
    }
    const ARCHITECTURES: &[&str] = &[
        "x86_64",
        "i686",
        "i586",
        "i386",
        "aarch64",
        "arm",
        "thumb",
        "wasm32",
        "wasm64",
        "riscv",
        "powerpc",
        "ppc",
        "s390x",
        "sparc",
        "mips",
        "avr",
        "nvptx",
        "bpf",
        "loongarch",
        "hexagon",
    ];
    ARCHITECTURES.iter().any(|architecture| {
        components[0] == *architecture || components[0].starts_with(architecture)
    })
}

/// A probable triple contains only profile directories and cache metadata.
/// An independent Cargo root built without the rustc info cache can look identical.
fn is_plain_triple_container(path: &Path, trusted: bool) -> bool {
    if is_real_file(&path.join(".rustc_info.json"))
        || is_real_file(&path.join(".cargo-lock"))
        || is_real_file(&path.join(".cargo-build-lock"))
        || is_real_file(&path.join(".cargo-artifact-lock"))
    {
        return false;
    }

    let (children, read_error) = read_dir_sorted(path);
    if read_error.is_some() {
        return false;
    }
    for child in children {
        let metadata = match fs::symlink_metadata(&child) {
            Ok(metadata) => metadata,
            Err(_) => return false,
        };
        if metadata.file_type().is_symlink() || is_reparse(&metadata) {
            return false;
        }
        if metadata.is_dir() {
            if file_name_eq(&child, ".git") || !looks_like_profile(&child, trusted) {
                return false;
            }
        } else if metadata.is_file() {
            let name = child.file_name().and_then(OsStr::to_str);
            if !matches!(name, Some(CACHEDIR_TAG_NAME) | Some(".DS_Store")) {
                return false;
            }
        } else {
            return false;
        }
    }
    true
}

/// A profile normally has `.cargo-lock`/`.cargo-build-lock`, which is decisive.
/// If an unusual Cargo setup omitted the lock, a trusted root needs one familiar
/// subdirectory and an untrusted root needs two. Nested packaging directories
/// are never treated as profiles because target-triple containers additionally
/// require their own Cargo cache tag.
fn looks_like_profile(path: &Path, trusted: bool) -> bool {
    if is_real_file(&path.join(".cargo-lock")) || is_real_file(&path.join(".cargo-build-lock")) {
        return true;
    }

    let marker_count = [".fingerprint", "deps", "incremental", "build", "examples"]
        .into_iter()
        .filter(|name| is_real_dir(&path.join(name)))
        .count();

    if trusted {
        marker_count >= 1
    } else {
        marker_count >= 2
    }
}

fn scan_profile<F>(
    profile_path: &Path,
    target_root: &Path,
    excludes: &[PathBuf],
    explicit_nested: &BTreeSet<PathBuf>,
    gc_boundaries: bool,
    identity: &mut F,
    evidence: &mut Vec<Evidence>,
) -> (Vec<Entry>, LayoutKind)
where
    F: FnMut(&Path) -> Option<Identity>,
{
    let layout = detect_profile_layout(profile_path, evidence);
    let mut entries = Vec::new();
    walk_profile(
        profile_path,
        profile_path,
        target_root,
        excludes,
        explicit_nested,
        gc_boundaries,
        identity,
        evidence,
        &mut entries,
        0,
    );
    entries.sort_by(|left, right| left.stable_key().cmp(right.stable_key()));
    (entries, layout)
}

#[allow(clippy::too_many_arguments)]
fn walk_profile<F>(
    directory: &Path,
    profile_path: &Path,
    target_root: &Path,
    excludes: &[PathBuf],
    explicit_nested: &BTreeSet<PathBuf>,
    gc_boundaries: bool,
    identity: &mut F,
    evidence: &mut Vec<Evidence>,
    entries: &mut Vec<Entry>,
    depth: usize,
) where
    F: FnMut(&Path) -> Option<Identity>,
{
    if depth > MAX_SCAN_DEPTH {
        evidence.push(Evidence::DepthLimitReached(directory.to_path_buf()));
        return;
    }

    let (children, read_error) = read_dir_sorted(directory);
    if read_error.is_some() {
        evidence.push(Evidence::Unreadable(directory.to_path_buf()));
    }

    for child in children {
        if is_excluded(&child, excludes) {
            continue;
        }

        let metadata = match fs::symlink_metadata(&child) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                evidence.push(Evidence::Unreadable(child));
                continue;
            }
        };

        if metadata.file_type().is_symlink() {
            evidence.push(Evidence::SymlinkPruned(child));
            continue;
        }
        if is_reparse(&metadata) {
            evidence.push(Evidence::ReparsePruned(child));
            continue;
        }
        if file_name_eq(&child, ".git") {
            evidence.push(Evidence::GitPruned(child));
            continue;
        }
        if explicit_nested.contains(&child) {
            evidence.push(Evidence::NestedTargetPruned(child));
            continue;
        }

        if metadata.is_dir() {
            // GC-only known IDE boundary inside a native profile: no entries,
            // no locks, no evidence, and no contribution to age/activity.
            if gc_boundaries && is_positive_nested_ide_boundary(&child, true) {
                continue;
            }
            // A nested target/cache root must never be traversed as ordinary
            // profile data. This also protects against build scripts copying
            // target trees into OUT_DIR.
            if is_nested_target(&child) {
                evidence.push(Evidence::NestedTargetPruned(child));
                continue;
            }
            walk_profile(
                &child,
                profile_path,
                target_root,
                excludes,
                explicit_nested,
                gc_boundaries,
                identity,
                evidence,
                entries,
                depth + 1,
            );
        } else if metadata.is_file() {
            if is_cache_metadata_path(&child) {
                continue;
            }
            let category = classify_profile_file(profile_path, &child);
            entries.push(make_entry(
                target_root,
                &child,
                category,
                &metadata,
                identity,
            ));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_root_outside_profiles<F>(
    root: &Path,
    directory: &Path,
    excludes: &[PathBuf],
    profiles: &BTreeSet<PathBuf>,
    containers: &BTreeSet<PathBuf>,
    read_only_nested: &BTreeSet<PathBuf>,
    excluded_boundaries: &BTreeSet<PathBuf>,
    explicit_nested: &BTreeSet<PathBuf>,
    identity: &mut F,
    evidence: &mut Vec<Evidence>,
    entries: &mut Vec<Entry>,
    depth: usize,
) where
    F: FnMut(&Path) -> Option<Identity>,
{
    if depth > MAX_SCAN_DEPTH {
        evidence.push(Evidence::DepthLimitReached(directory.to_path_buf()));
        return;
    }

    let (children, read_error) = read_dir_sorted(directory);
    if read_error.is_some() {
        evidence.push(Evidence::Unreadable(directory.to_path_buf()));
    }

    for child in children {
        if is_excluded(&child, excludes) {
            continue;
        }
        if profiles.contains(&child) || excluded_boundaries.contains(&child) {
            continue;
        }

        let metadata = match fs::symlink_metadata(&child) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                evidence.push(Evidence::Unreadable(child));
                continue;
            }
        };

        if metadata.file_type().is_symlink() {
            evidence.push(Evidence::SymlinkPruned(child));
            continue;
        }
        if is_reparse(&metadata) {
            evidence.push(Evidence::ReparsePruned(child));
            continue;
        }
        if file_name_eq(&child, ".git") {
            evidence.push(Evidence::GitPruned(child));
            continue;
        }

        if metadata.is_dir() {
            // Explicit nested roots are either separately inventoried or have
            // already been proven fully covered. Never fold them into the
            // outer accounting by accident.
            if explicit_nested.contains(&child) && !containers.contains(&child) {
                evidence.push(Evidence::NestedTargetPruned(child));
                continue;
            }
            // Target-triple containers and ambiguous tagged roots are handled
            // read-only; do not classify their profiles as outer profiles.
            if !containers.contains(&child)
                && !read_only_nested.contains(&child)
                && is_nested_target(&child)
            {
                evidence.push(Evidence::NestedTargetPruned(child));
                continue;
            }
            scan_root_outside_profiles(
                root,
                &child,
                excludes,
                profiles,
                containers,
                read_only_nested,
                excluded_boundaries,
                explicit_nested,
                identity,
                evidence,
                entries,
                depth + 1,
            );
        } else if metadata.is_file() {
            if is_cache_metadata_path(&child) {
                continue;
            }
            let category = classify_root_file(depth, &child);
            entries.push(make_entry(root, &child, category, &metadata, identity));
        }
    }
}

fn make_entry<F>(
    target_root: &Path,
    path: &Path,
    category: Category,
    metadata: &fs::Metadata,
    identity: &mut F,
) -> Entry
where
    F: FnMut(&Path) -> Option<Identity>,
{
    #[cfg(test)]
    record_artifact_inspection();

    let relative_path = path.strip_prefix(target_root).unwrap_or(path).to_path_buf();

    Entry {
        path: path.to_path_buf(),
        relative_path,
        category,
        size: metadata.len(),
        modified: metadata.modified().ok(),
        identity: identity(path),
    }
}

fn classify_profile_file(profile: &Path, path: &Path) -> Category {
    let relative = path.strip_prefix(profile).unwrap_or(path);
    let first = relative.components().find_map(|component| match component {
        Component::Normal(name) => Some(name),
        _ => None,
    });
    let object = is_object_extension(path);

    match first {
        Some(name) if name == OsStr::new("incremental") => Category::Incremental,
        Some(name) if name == OsStr::new("deps") => {
            if object {
                Category::DepsObject
            } else {
                Category::Deps
            }
        }
        Some(name) if name == OsStr::new("build") => {
            if object {
                Category::BuildScriptObject
            } else {
                Category::BuildScript
            }
        }
        _ => {
            if object {
                Category::Object
            } else if relative.components().count() == 1 {
                Category::TopLevel
            } else {
                Category::Other
            }
        }
    }
}

fn classify_root_file(depth: usize, path: &Path) -> Category {
    if is_object_extension(path) {
        Category::Object
    } else if depth == 0 {
        Category::TopLevel
    } else {
        Category::Other
    }
}

fn is_object_extension(path: &Path) -> bool {
    path.extension()
        .and_then(OsStr::to_str)
        .is_some_and(|extension| {
            extension.eq_ignore_ascii_case("o") || extension.eq_ignore_ascii_case("pdb")
        })
}

fn detect_profile_layout(profile: &Path, evidence: &mut Vec<Evidence>) -> LayoutKind {
    let fingerprint = is_real_dir(&profile.join(".fingerprint"));
    let deps = is_real_dir(&profile.join("deps"));
    let build = profile.join("build");
    let probe = probe_build_layout(&build, evidence);
    if !probe.complete {
        // An unreadable build hierarchy can hide either a modern unit or a
        // legacy build-script directory. Never downgrade the unknown remainder
        // to a mutation-safe legacy profile.
        return LayoutKind::Unknown;
    }

    // `incremental/` exists in both layouts. It is only evidence of the legacy
    // family when no modern co-located units exist; otherwise it would turn a
    // pure modern profile into a bogus "mixed" one.
    let legacy_incremental = !probe.modern_units && is_real_dir(&profile.join("incremental"));
    let legacy_root = fingerprint || deps || legacy_incremental;

    match (legacy_root || probe.legacy_scripts, probe.modern_units) {
        (true, true) => LayoutKind::Mixed,
        (true, false) => LayoutKind::Legacy,
        (false, true) => LayoutKind::Modern,
        (false, false) => LayoutKind::Empty,
    }
}

/// The exact non-mutating layout markers of one profile, for a post-removal
/// transition check. `modern_units` is part of the answer so a caller can
/// prove that a profile has no modern unit left.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ProfileLayoutMarkers {
    pub(crate) fingerprint: bool,
    pub(crate) deps: bool,
    pub(crate) incremental: bool,
    pub(crate) legacy_scripts: bool,
    pub(crate) modern_units: bool,
}

pub(crate) fn layout_markers(profile: &Path) -> Result<ProfileLayoutMarkers, String> {
    let fingerprint = is_real_dir(&profile.join(".fingerprint"));
    let deps = is_real_dir(&profile.join("deps"));
    let mut evidence = Vec::new();
    let probe = probe_build_layout(&profile.join("build"), &mut evidence);
    if !probe.complete {
        return Err(format!(
            "build hierarchy under {} is not completely readable",
            profile.display()
        ));
    }
    Ok(ProfileLayoutMarkers {
        fingerprint,
        deps,
        incremental: is_real_dir(&profile.join("incremental")),
        legacy_scripts: probe.legacy_scripts,
        modern_units: probe.modern_units,
    })
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct BuildProbe {
    legacy_scripts: bool,
    modern_units: bool,
    complete: bool,
}

/// Inspect a profile's `build/` area without silently accepting read errors.
///
/// Legacy directories are `build/<name>-<16 hex>` with build-script markers.
/// Modern units are `build/<package>/<16 hex>[/out|/run|/fingerprint]`.
fn probe_build_layout(build: &Path, evidence: &mut Vec<Evidence>) -> BuildProbe {
    let mut probe = BuildProbe::default();
    let metadata = match fs::symlink_metadata(build) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // Older/empty profiles may not have a build directory at all.
            probe.complete = true;
            return probe;
        }
        Err(_) => {
            evidence.push(Evidence::Unreadable(build.to_path_buf()));
            return probe;
        }
    };
    if metadata.file_type().is_symlink() || is_reparse(&metadata) || !metadata.is_dir() {
        evidence.push(Evidence::Unreadable(build.to_path_buf()));
        return probe;
    }

    let (packages, read_error) = read_dir_sorted(build);
    if let Some(error) = read_error {
        if error.kind() == io::ErrorKind::NotFound {
            probe.complete = true;
            return probe;
        }
        evidence.push(Evidence::Unreadable(build.to_path_buf()));
        return probe;
    }

    probe.complete = true;
    for package in packages {
        let metadata = match fs::symlink_metadata(&package) {
            Ok(metadata) => metadata,
            Err(_) => {
                evidence.push(Evidence::Unreadable(package));
                probe.complete = false;
                continue;
            }
        };
        if metadata.file_type().is_symlink() || is_reparse(&metadata) {
            evidence.push(Evidence::Unreadable(package));
            probe.complete = false;
            continue;
        }
        if !metadata.is_dir() {
            continue;
        }

        if package
            .file_name()
            .and_then(OsStr::to_str)
            .and_then(legacy_build_script_suffix)
            .is_some_and(is_unit_hash)
            && has_legacy_build_script_markers(&package)
        {
            probe.legacy_scripts = true;
        }

        let (units, units_error) = read_dir_sorted(&package);
        if let Some(error) = units_error {
            if error.kind() != io::ErrorKind::NotFound {
                evidence.push(Evidence::Unreadable(package.clone()));
            }
            probe.complete = false;
            continue;
        }

        for unit in units {
            let unit_metadata = match fs::symlink_metadata(&unit) {
                Ok(metadata) => metadata,
                Err(_) => {
                    evidence.push(Evidence::Unreadable(unit));
                    probe.complete = false;
                    continue;
                }
            };
            if unit_metadata.file_type().is_symlink() || is_reparse(&unit_metadata) {
                evidence.push(Evidence::Unreadable(unit));
                probe.complete = false;
                continue;
            }
            if !unit_metadata.is_dir() {
                continue;
            }
            if unit
                .file_name()
                .and_then(OsStr::to_str)
                .is_some_and(is_unit_hash)
            {
                probe.modern_units = true;
            }
        }
    }
    probe
}

fn legacy_build_script_suffix(name: &str) -> Option<&str> {
    let (_, suffix) = name.rsplit_once('-')?;
    Some(suffix)
}

fn has_legacy_build_script_markers(package: &Path) -> bool {
    is_real_dir(&package.join("out"))
        || is_real_file(&package.join("output"))
        || is_real_file(&package.join("stderr"))
        || is_real_file(&package.join("root-output"))
}

fn is_unit_hash(value: &str) -> bool {
    value.len() == 16 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn aggregate_layout(
    profiles: &[Profile],
    cache_tag: CacheTag,
    discovery_complete: bool,
) -> LayoutKind {
    if !discovery_complete {
        return LayoutKind::Unknown;
    }
    let mut legacy = false;
    let mut modern = false;
    for profile in profiles.iter().filter(|p| p.target_triple.is_none()) {
        match profile.layout {
            LayoutKind::Legacy => legacy = true,
            LayoutKind::Modern => modern = true,
            LayoutKind::Mixed => {
                legacy = true;
                modern = true;
            }
            LayoutKind::Empty => {}
            LayoutKind::Unknown => return LayoutKind::Unknown,
        }
    }

    match (legacy, modern) {
        (true, true) => LayoutKind::Mixed,
        (true, false) => LayoutKind::Legacy,
        (false, true) => LayoutKind::Modern,
        (false, false) if !profiles.is_empty() => LayoutKind::Empty,
        (false, false) if cache_tag.is_cargo() => LayoutKind::Empty,
        (false, false) => LayoutKind::Unknown,
    }
}

/// Maximum file mtime, excluding volatile cache/lock/editor files.
///
/// Directory mtimes are not available to this function by construction: only
/// regular-file entries are passed in. This makes the value a reliable observed
/// build timestamp rather than a timestamp changed by unrelated directory
/// metadata operations.
fn latest_activity<'a>(entries: impl Iterator<Item = &'a Entry>) -> Option<SystemTime> {
    entries.filter_map(activity_mtime).max()
}

fn target_last_build(root_entries: &[Entry], profiles: &[Profile]) -> Option<SystemTime> {
    // An independent cache must not make the outer target look active for GC.
    let host_entries = profiles
        .iter()
        .filter(|profile| profile.target_triple.is_none())
        .flat_map(|profile| profile.entries.iter());
    latest_activity(root_entries.iter().chain(host_entries))
}

fn activity_mtime(entry: &Entry) -> Option<SystemTime> {
    if is_volatile_entry(entry) {
        None
    } else {
        entry.modified
    }
}

fn is_volatile_entry(entry: &Entry) -> bool {
    is_cache_metadata_path(&entry.path)
}

fn is_cache_metadata_path(path: &Path) -> bool {
    let name = path.file_name().and_then(OsStr::to_str);
    if matches!(
        name,
        Some(".cargo-lock")
            | Some(".cargo-build-lock")
            | Some(".cargo-artifact-lock")
            | Some(CACHEDIR_TAG_NAME)
            | Some(".DS_Store")
    ) {
        return true;
    }

    path.extension()
        .and_then(OsStr::to_str)
        .is_some_and(|extension| extension.eq_ignore_ascii_case("lock"))
}

fn is_nested_target(path: &Path) -> bool {
    if has_cache_tag(path) {
        return true;
    }

    // Also catch a copied/nested target whose tag was removed.
    file_name_eq(path, "target") && contains_profile_child(path)
}

fn contains_profile_child(path: &Path) -> bool {
    let (children, _) = read_dir_sorted(path);
    children.into_iter().any(|child| {
        fs::symlink_metadata(&child)
            .map(|metadata| {
                metadata.is_dir()
                    && !metadata.file_type().is_symlink()
                    && !is_reparse(&metadata)
                    && looks_like_profile(&child, false)
            })
            .unwrap_or(false)
    })
}

fn has_cache_tag(path: &Path) -> bool {
    match fs::symlink_metadata(path.join(CACHEDIR_TAG_NAME)) {
        Ok(_) => true,
        // An unreadable marker still means the directory may be a nested cache
        // root; pruning is safer than descending.
        Err(error) => error.kind() != io::ErrorKind::NotFound,
    }
}

fn has_cargo_cache_tag(path: &Path) -> bool {
    let tag = path.join(CACHEDIR_TAG_NAME);
    let metadata = match fs::symlink_metadata(&tag) {
        Ok(metadata) => metadata,
        Err(_) => return false,
    };
    if metadata.file_type().is_symlink() || is_reparse(&metadata) || !metadata.is_file() {
        return false;
    }
    read_cache_signature(&tag).unwrap_or(false)
}

fn is_real_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|metadata| {
            metadata.is_file() && !metadata.file_type().is_symlink() && !is_reparse(&metadata)
        })
        .unwrap_or(false)
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|metadata| {
            metadata.is_dir() && !metadata.file_type().is_symlink() && !is_reparse(&metadata)
        })
        .unwrap_or(false)
}

fn file_name_eq(path: &Path, expected: &str) -> bool {
    path.file_name()
        .is_some_and(|name| name == OsStr::new(expected))
}

fn display_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Windows reparse points are not guaranteed to be reported by `is_symlink`,
/// so inspect the std metadata attribute directly. No Windows-specific crate is
/// needed.
fn is_reparse(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes() & WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        let _ = metadata;
        false
    }
}

fn read_dir_sorted(path: &Path) -> (Vec<PathBuf>, Option<io::Error>) {
    match fs::read_dir(path) {
        Ok(iterator) => {
            let mut paths = Vec::new();
            let mut first_error = None;
            for entry in iterator {
                match entry {
                    Ok(entry) => paths.push(entry.path()),
                    Err(error) => {
                        if first_error.is_none() {
                            first_error = Some(error);
                        }
                    }
                }
            }
            paths.sort();
            (paths, first_error)
        }
        Err(error) => (Vec::new(), Some(error)),
    }
}

fn is_excluded(path: &Path, excludes: &[PathBuf]) -> bool {
    excludes
        .iter()
        .any(|excluded| path == excluded || path.starts_with(excluded))
}

fn absolutize(path: &Path, cwd: &Path) -> PathBuf {
    if path.is_absolute() {
        lexical_normalize(path)
    } else {
        lexical_normalize(&cwd.join(path))
    }
}

/// Lexically normalize `.`/`..` without resolving symlinks. Resolving links
/// here would hide a symlinked root that must be rejected instead of followed.
fn lexical_normalize(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    if normalized.as_os_str().is_empty() {
        normalized.push(".");
    }
    normalized
}

/// Determine the Git common dir and worktree root without invoking Git.
fn discover_project(root: &Path) -> Project {
    for ancestor in root.ancestors() {
        let dot_git = ancestor.join(".git");
        let metadata = match fs::symlink_metadata(&dot_git) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => continue,
        };

        if metadata.file_type().is_symlink() || is_reparse(&metadata) {
            return Project::Unknown;
        }

        if metadata.is_dir() {
            let common_dir = read_common_dir(&dot_git).unwrap_or(dot_git);
            return Project::Git {
                common_dir: canonical_or_lexical(&common_dir),
                worktree_root: ancestor.to_path_buf(),
            };
        }

        if metadata.is_file() {
            let git_dir = match read_gitdir_pointer(&dot_git, ancestor) {
                Some(git_dir) => git_dir,
                None => return Project::Unknown,
            };
            let common_dir = read_common_dir(&git_dir).unwrap_or(git_dir);
            return Project::Git {
                common_dir: canonical_or_lexical(&common_dir),
                worktree_root: ancestor.to_path_buf(),
            };
        }

        return Project::Unknown;
    }

    Project::Unknown
}

fn read_gitdir_pointer(dot_git: &Path, worktree_root: &Path) -> Option<PathBuf> {
    let text = read_limited_text(dot_git)?;
    let first_line = text.lines().next()?.trim();
    let raw = first_line.strip_prefix("gitdir:")?.trim();
    if raw.is_empty() {
        return None;
    }

    let pointer = PathBuf::from(raw);
    if pointer.is_absolute() {
        Some(lexical_normalize(&pointer))
    } else {
        Some(lexical_normalize(&worktree_root.join(pointer)))
    }
}

fn read_common_dir(git_dir: &Path) -> Option<PathBuf> {
    let text = read_limited_text(&git_dir.join("commondir"))?;
    let raw = text.trim();
    if raw.is_empty() {
        return Some(git_dir.to_path_buf());
    }

    let common = PathBuf::from(raw);
    if common.is_absolute() {
        Some(lexical_normalize(&common))
    } else {
        Some(lexical_normalize(&git_dir.join(common)))
    }
}

fn read_limited_text(path: &Path) -> Option<String> {
    if !is_real_file(path) {
        return None;
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    // The pointer might have been replaced after the path check.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || is_reparse(&metadata) {
        return None;
    }
    let mut text = String::new();
    file.take(MAX_GIT_POINTER_BYTES)
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

fn canonical_or_lexical(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| lexical_normalize(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs::OpenOptions;
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, UNIX_EPOCH};

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let unique = format!(
                "ferun-inventory-{}-{}-{}",
                std::process::id(),
                TEMP_COUNTER.fetch_add(1, Ordering::Relaxed),
                label
            );
            let path = std::env::temp_dir().join(unique);
            fs::create_dir_all(&path).expect("create test directory");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn write_file(path: &Path, contents: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create fixture parent");
        }
        let mut file = File::create(path).expect("create fixture file");
        file.write_all(contents.as_bytes())
            .expect("write fixture file");
    }

    fn write_cargo_tag(root: &Path) {
        write_tag(root, std::str::from_utf8(CACHEDIR_SIGNATURE).unwrap());
    }

    fn write_tag(root: &Path, signature: &str) {
        fs::create_dir_all(root).expect("create tagged root");
        write_file(
            &root.join(CACHEDIR_TAG_NAME),
            &format!("{signature}\n# This file is a cache directory tag created by cargo.\n"),
        );
    }

    fn write_profile(root: &Path, name: &str) {
        write_file(&root.join(name).join(".cargo-lock"), "");
        fs::create_dir_all(root.join(name).join("deps")).expect("create profile deps");
    }

    fn write_incremental_only_profile(root: &Path, name: &str) {
        write_file(&root.join(name).join(".cargo-lock"), "");
        fs::create_dir_all(root.join(name).join("incremental"))
            .expect("create incremental-only profile");
    }

    fn set_mtime(path: &Path, seconds: u64) {
        let file = OpenOptions::new()
            .write(true)
            .open(path)
            .expect("open fixture for mtime");
        let times = fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(seconds));
        file.set_times(times).expect("set fixture mtime");
    }

    fn discover_one(root: &Path) -> Target {
        let inventory = discover(&[root.to_path_buf()], &[]).expect("inventory");
        assert_eq!(inventory.targets.len(), 1, "expected exactly one target");
        inventory.targets.into_iter().next().unwrap()
    }

    fn entry<'a>(target: &'a Target, relative: &str) -> &'a Entry {
        target
            .entries()
            .find(|entry| entry.relative_path == Path::new(relative))
            .unwrap_or_else(|| panic!("missing inventory entry {relative}"))
    }

    fn profile<'a>(target: &'a Target, triple: Option<&str>, name: &str) -> &'a Profile {
        target
            .profiles
            .iter()
            .find(|profile| profile.target_triple.as_deref() == triple && profile.name == name)
            .unwrap_or_else(|| panic!("missing profile {triple:?}/{name}"))
    }

    #[test]
    fn empty_roots_produce_an_empty_inventory() {
        let inventory = discover(&[], &[]).expect("inventory");
        assert!(inventory.targets.is_empty());
        assert_eq!(inventory.total_bytes(), 0);
    }

    #[test]
    fn cargo_signature_is_distinguished_from_other_signatures() {
        let directory = TempDir::new("cargo-tag");
        let root = directory.path().join("target");
        write_cargo_tag(&root);
        write_profile(&root, "debug");
        write_file(&root.join("debug/deps/libdemo.rlib"), "rlib");

        let target = discover_one(&root);
        assert_eq!(target.cache_tag, CacheTag::Cargo);
        assert_eq!(target.layout, LayoutKind::Legacy);
        assert!(target.known_layout);
        assert!(target.evidence.contains(&Evidence::CargoCacheTag));
        assert_eq!(profile(&target, None, "debug").layout, LayoutKind::Legacy);
        assert_eq!(
            entry(&target, "debug/deps/libdemo.rlib").category,
            Category::Deps
        );
    }

    #[test]
    fn foreign_signature_is_inventoried_but_never_known_layout() {
        let directory = TempDir::new("foreign-tag");
        let root = directory.path().join("target");
        write_tag(&root, "Signature: 00000000000000000000000000000000");
        write_profile(&root, "debug");
        write_file(&root.join("debug/deps/libdemo.rlib"), "rlib");

        let target = discover_one(&root);
        assert_eq!(target.cache_tag, CacheTag::Foreign);
        assert_eq!(target.layout, LayoutKind::Legacy);
        assert!(!target.known_layout);
        assert!(target.evidence.contains(&Evidence::ForeignCacheTag));
        assert_eq!(target.profiles.len(), 1);
    }

    #[test]
    fn missing_tag_still_recognizes_profiles_but_blocks_mutation() {
        let directory = TempDir::new("missing-tag");
        let root = directory.path().join("target");
        write_profile(&root, "debug");
        write_file(
            &root.join("debug/incremental/session/query-cache.bin"),
            "state",
        );

        let target = discover_one(&root);
        assert_eq!(target.cache_tag, CacheTag::Missing);
        assert_eq!(target.layout, LayoutKind::Legacy);
        assert!(!target.known_layout);
        assert!(target.evidence.contains(&Evidence::MissingCacheTag));
        assert_eq!(
            entry(&target, "debug/incremental/session/query-cache.bin").category,
            Category::Incremental
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_cache_tag_is_rejected() {
        use std::os::unix::fs::symlink;

        let directory = TempDir::new("symlink-tag");
        let root = directory.path().join("target");
        write_profile(&root, "debug");
        let real_tag = directory.path().join("real-tag");
        write_file(&real_tag, std::str::from_utf8(CACHEDIR_SIGNATURE).unwrap());
        symlink(&real_tag, root.join(CACHEDIR_TAG_NAME)).expect("create tag symlink");

        let target = discover_one(&root);
        assert_eq!(target.cache_tag, CacheTag::Symlink);
        assert!(!target.known_layout);
        assert!(target.evidence.contains(&Evidence::SymlinkCacheTag));
    }

    #[test]
    fn non_file_cache_tag_is_rejected() {
        let directory = TempDir::new("directory-tag");
        let root = directory.path().join("target");
        write_profile(&root, "debug");
        fs::create_dir_all(root.join(CACHEDIR_TAG_NAME)).expect("create tag directory");

        let target = discover_one(&root);
        assert_eq!(target.cache_tag, CacheTag::NonFile);
        assert!(!target.known_layout);
        assert!(target.evidence.contains(&Evidence::NonFileCacheTag));
    }

    #[test]
    fn profile_detection_accepts_custom_profiles_and_rejects_tool_output() {
        let directory = TempDir::new("profiles");
        let root = directory.path().join("target");
        write_cargo_tag(&root);
        write_profile(&root, "debug");
        write_profile(&root, "release");
        write_profile(&root, "custom-profile");
        write_file(&root.join("flycheck0/stdout"), "compiler output");
        write_file(&root.join("package/tmp-registry/.cargo-lock"), "");
        write_file(&root.join("package/tmp-registry/demo-0.2.0.crate"), "crate");

        let target = discover_one(&root);
        let names: Vec<&str> = target
            .profiles
            .iter()
            .map(|profile| profile.name.as_str())
            .collect();
        assert_eq!(names, vec!["custom-profile", "debug", "release"]);
        assert_eq!(entry(&target, "flycheck0/stdout").category, Category::Other);
        assert_eq!(
            entry(&target, "package/tmp-registry/demo-0.2.0.crate").category,
            Category::Other
        );
        assert!(target.known_layout);
    }

    #[test]
    fn triple_shaped_nested_target_is_reported_but_not_mutable_as_an_outer_profile() {
        let directory = TempDir::new("triple");
        let root = directory.path().join("target");
        write_cargo_tag(&root);
        write_profile(&root, "debug");
        let host_artifact = root.join("debug/deps/libhost.rlib");
        write_file(&host_artifact, "host");
        set_mtime(&host_artifact, 1_000);

        // Also the shape of an independent Cargo 1.96 build with
        // CARGO_CACHE_RUSTC_INFO=0: no distinguishing root-level metadata.
        let triple_root = root.join("aarch64-apple-darwin");
        write_cargo_tag(&triple_root);
        write_profile(&triple_root, "debug");
        let nested_artifact = triple_root.join("debug/deps/libguest.rlib");
        write_file(&nested_artifact, "guest");
        set_mtime(&nested_artifact, 2_000);

        let target = discover_one(&root);
        assert_eq!(target.profiles.len(), 2);
        assert!(
            target.known_layout,
            "nested cache must not disable its host sibling"
        );
        assert_eq!(target.layout, LayoutKind::Legacy);
        assert_eq!(profile(&target, None, "debug").layout, LayoutKind::Legacy);
        assert_eq!(
            profile(&target, Some("aarch64-apple-darwin"), "debug").layout,
            LayoutKind::Unknown
        );
        assert_eq!(
            target.last_build,
            Some(UNIX_EPOCH + Duration::from_secs(1_000))
        );
        assert!(
            target
                .evidence
                .contains(&Evidence::TargetTriple(triple_root.clone()))
        );
        assert_eq!(
            entry(&target, "aarch64-apple-darwin/debug/deps/libguest.rlib").category,
            Category::Deps
        );
    }

    #[test]
    fn gc_boundaries_exclude_only_positive_exact_ide_and_triple_work() {
        let directory = TempDir::new("gc-boundaries");
        let root = directory.path().join("target");
        write_cargo_tag(&root);
        write_profile(&root, "debug");
        write_profile(&root, "release");
        let host_artifact = root.join("debug/deps/libhost.rlib");
        write_file(&host_artifact, "host");
        set_mtime(&host_artifact, 1_000);

        let ide = root.join("flycheck");
        write_cargo_tag(&ide);
        write_profile(&ide, "debug");
        let ide_artifact = ide.join("debug/deps/libide.rlib");
        write_file(&ide_artifact, "ide");
        set_mtime(&ide_artifact, 9_000);

        let triple = root.join("aarch64-apple-darwin");
        write_cargo_tag(&triple);
        write_profile(&triple, "debug");
        let triple_artifact = triple.join("debug/deps/libguest.rlib");
        write_file(&triple_artifact, "guest");
        set_mtime(&triple_artifact, 9_000);

        // Historical discovery keeps the existing census: triple profiles and
        // read-only root entries, including their newer activity.
        let historical = discover_one(&root);
        assert!(
            !historical.known_layout,
            "historical discovery keeps the original ambiguous nested-cache rejection"
        );
        assert_eq!(historical.profiles.len(), 3);
        assert_eq!(
            historical.last_build,
            Some(UNIX_EPOCH + Duration::from_secs(9_000))
        );

        // GC-only discovery removes the positively recognized IDE and triple
        // boundaries from profiles, entries, evidence, and activity/age.
        let inventory = discover_for_gc(std::slice::from_ref(&root), &[]).expect("gc inventory");
        let gc = &inventory.targets[0];
        assert!(gc.known_layout);
        assert_eq!(
            gc.profiles
                .iter()
                .map(|profile| profile.path.as_path())
                .collect::<Vec<_>>(),
            vec![root.join("debug").as_path(), root.join("release").as_path()]
        );
        assert!(
            gc.entries().all(|entry| {
                !entry.relative_path.starts_with("flycheck")
                    && !entry.relative_path.starts_with("aarch64-apple-darwin")
            }),
            "nested boundary entries must not be inventoried: {:#?}",
            gc.entries()
                .map(|entry| &entry.relative_path)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            gc.last_build,
            Some(UNIX_EPOCH + Duration::from_secs(1_000)),
            "nested IDE/triple activity must not age the native target"
        );
        assert!(
            !gc.evidence
                .iter()
                .any(|evidence| matches!(evidence, Evidence::TargetTriple(_)))
        );

        // A prefix lookalike is not positively recognized; it stays ambiguous
        // and cannot hide a split/lock marker at its own root.
        let lookalike = root.join("flycheck-evil");
        write_cargo_tag(&lookalike);
        write_profile(&lookalike, "debug");
        write_file(&lookalike.join(".cargo-lock"), "");
        let inventory = discover_for_gc(&[root], &[]).expect("gc lookalike inventory");
        assert!(
            !inventory.targets[0].known_layout,
            "a prefix name alone must never hide split evidence"
        );
    }

    #[test]
    fn modern_co_located_units_are_recognized() {
        let directory = TempDir::new("modern");
        let root = directory.path().join("target");
        write_cargo_tag(&root);
        write_incremental_only_profile(&root, "debug");
        fs::create_dir_all(root.join("debug/build")).expect("create modern build dir");
        write_file(
            &root.join("debug/build/serde/0123456789abcdef/out/generated.rs"),
            "generated",
        );

        let target = discover_one(&root);
        assert_eq!(target.layout, LayoutKind::Modern);
        assert!(target.known_layout);
        assert_eq!(profile(&target, None, "debug").layout, LayoutKind::Modern);
        assert_eq!(
            entry(
                &target,
                "debug/build/serde/0123456789abcdef/out/generated.rs"
            )
            .category,
            Category::BuildScript
        );
    }

    #[test]
    fn legacy_and_modern_build_units_report_mixed_layout() {
        let directory = TempDir::new("mixed");
        let root = directory.path().join("target");
        write_cargo_tag(&root);
        write_profile(&root, "debug");
        write_file(&root.join("debug/deps/libdemo.rlib"), "legacy");
        write_file(
            &root.join("debug/build/serde/0123456789abcdef/out/generated.rs"),
            "modern",
        );

        let target = discover_one(&root);
        assert_eq!(target.layout, LayoutKind::Mixed);
        assert!(target.known_layout);
        assert_eq!(profile(&target, None, "debug").layout, LayoutKind::Mixed);
        assert!(
            target
                .evidence
                .contains(&Evidence::MixedProfile(root.join("debug")))
        );
    }

    #[test]
    fn files_are_classified_at_each_inventory_boundary() {
        let directory = TempDir::new("classification");
        let root = directory.path().join("target");
        write_cargo_tag(&root);
        write_profile(&root, "debug");
        write_file(&root.join(".rustc_info.json"), "{}");
        write_file(&root.join("doc/index.html"), "<html></html>");
        write_file(&root.join("debug/incremental/session/a.o"), "incremental");
        write_file(&root.join("debug/deps/libdemo.rlib"), "rlib");
        write_file(&root.join("debug/deps/demo.o"), "object");
        write_file(&root.join("debug/deps/demo.pdb"), "pdb");
        write_file(
            &root.join("debug/build/demo-0123456789abcdef/out/built.o"),
            "object",
        );
        write_file(
            &root.join("debug/build/demo-0123456789abcdef/output"),
            "build output",
        );
        write_file(&root.join("debug/demo-binary"), "binary");
        write_file(&root.join("debug/loose.o"), "object");
        write_file(&root.join("debug/examples/demo"), "example");
        write_file(&root.join("debug/.fingerprint/demo/hash"), "fingerprint");

        let target = discover_one(&root);
        let expected = [
            (".rustc_info.json", Category::TopLevel),
            ("doc/index.html", Category::Other),
            ("debug/incremental/session/a.o", Category::Incremental),
            ("debug/deps/libdemo.rlib", Category::Deps),
            ("debug/deps/demo.o", Category::DepsObject),
            ("debug/deps/demo.pdb", Category::DepsObject),
            (
                "debug/build/demo-0123456789abcdef/out/built.o",
                Category::BuildScriptObject,
            ),
            (
                "debug/build/demo-0123456789abcdef/output",
                Category::BuildScript,
            ),
            ("debug/demo-binary", Category::TopLevel),
            ("debug/loose.o", Category::Object),
            ("debug/examples/demo", Category::Other),
            ("debug/.fingerprint/demo/hash", Category::Other),
        ];

        for (relative, category) in expected {
            let classified = entry(&target, relative);
            assert_eq!(
                classified.category, category,
                "classification for {relative}"
            );
        }
    }

    #[test]
    fn exclusions_remove_roots_and_subtrees_and_are_lexically_normalized() {
        let directory = TempDir::new("excludes");
        let root = directory.path().join("target");
        write_cargo_tag(&root);
        write_profile(&root, "debug");
        write_file(&root.join("debug/deps/keep.rlib"), "keep");
        write_file(&root.join("debug/incremental/drop.bin"), "drop");
        write_file(&root.join("debug/deps/drop-too.rlib"), "drop");

        let excluded_subtree = root
            .join("debug")
            .join("..")
            .join("debug")
            .join("incremental");
        let inventory =
            discover(std::slice::from_ref(&root), &[excluded_subtree]).expect("inventory");
        assert_eq!(inventory.targets.len(), 1);
        let target = &inventory.targets[0];
        assert!(
            target
                .entries()
                .all(|entry| { !entry.relative_path.starts_with("debug/incremental") })
        );
        assert_eq!(
            entry(target, "debug/deps/keep.rlib").category,
            Category::Deps
        );

        let inventory = discover(
            std::slice::from_ref(&root),
            &[root.join("debug/deps/drop-too.rlib")],
        )
        .expect("inventory");
        assert!(
            inventory.targets[0]
                .entries()
                .all(|entry| !entry.relative_path.ends_with("drop-too.rlib"))
        );

        let inventory =
            discover(std::slice::from_ref(&root), std::slice::from_ref(&root)).expect("inventory");
        assert!(inventory.targets.is_empty());
    }

    #[test]
    fn nested_roots_collapse_into_the_outer_target() {
        let directory = TempDir::new("nested-roots");
        let root = directory.path().join("target");
        write_cargo_tag(&root);
        write_profile(&root, "debug");

        let triple_root = root.join("wasm32-unknown-unknown");
        write_cargo_tag(&triple_root);
        write_profile(&triple_root, "release");
        write_file(&triple_root.join("release/deps/libguest.rlib"), "guest");

        let inventory = discover(&[triple_root, root.clone()], &[]).expect("inventory");
        assert_eq!(inventory.targets.len(), 1);
        assert_eq!(inventory.targets[0].root, root);
        assert_eq!(
            profile(
                &inventory.targets[0],
                Some("wasm32-unknown-unknown"),
                "release"
            )
            .name,
            "release"
        );
    }

    #[test]
    fn entries_profiles_targets_and_evidence_have_stable_order() {
        let directory = TempDir::new("ordering");
        let first = directory.path().join("b-target");
        let second = directory.path().join("a-target");
        for root in [&first, &second] {
            write_cargo_tag(root);
            write_profile(root, "release");
            write_profile(root, "debug");
        }
        write_file(&first.join("debug/deps/z.rlib"), "z");
        write_file(&first.join("debug/deps/a.rlib"), "a");
        write_file(&first.join("debug/deps/m.rlib"), "m");

        let inventory = discover(&[first.clone(), second.clone()], &[]).expect("inventory");
        assert_eq!(inventory.targets.len(), 2);
        assert_eq!(inventory.targets[0].root, second);
        assert_eq!(inventory.targets[1].root, first);

        let target = &inventory.targets[1];
        let debug = profile(target, None, "debug");
        let deps: Vec<&Path> = debug
            .entries
            .iter()
            .filter(|entry| entry.relative_path.starts_with("debug/deps/"))
            .map(|entry| entry.relative_path.as_path())
            .collect();
        assert_eq!(
            deps,
            vec![
                Path::new("debug/deps/a.rlib"),
                Path::new("debug/deps/m.rlib"),
                Path::new("debug/deps/z.rlib"),
            ]
        );
        assert!(target.evidence.windows(2).all(|pair| pair[0] <= pair[1]));
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_directories_are_never_followed() {
        use std::os::unix::fs::symlink;

        let directory = TempDir::new("symlink-dir");
        let root = directory.path().join("target");
        let outside = directory.path().join("outside");
        write_cargo_tag(&root);
        write_profile(&root, "debug");
        write_file(&root.join("debug/deps/inside.rlib"), "inside");
        write_file(&outside.join("secret.rlib"), "secret");
        symlink(&outside, root.join("debug/deps/linked")).expect("create directory symlink");

        let target = discover_one(&root);
        assert!(target.known_layout);
        assert!(
            target
                .entries()
                .all(|entry| !entry.path.ends_with("secret.rlib"))
        );
        assert!(
            target
                .evidence
                .contains(&Evidence::SymlinkPruned(root.join("debug/deps/linked")))
        );
    }

    #[test]
    fn nested_targets_and_git_directories_are_pruned() {
        let directory = TempDir::new("prune");
        let root = directory.path().join("target");
        write_cargo_tag(&root);
        write_profile(&root, "debug");
        write_file(&root.join("debug/deps/normal.rlib"), "normal");

        let nested = root.join("debug/deps/nested-target");
        write_cargo_tag(&nested);
        write_file(&nested.join("debug/deps/hidden.rlib"), "hidden");
        write_file(&root.join("debug/deps/.git/config"), "git data");
        write_file(&root.join("debug/.git"), "gitdir: elsewhere");

        let target = discover_one(&root);
        assert!(
            target
                .entries()
                .all(|entry| !entry.relative_path.to_string_lossy().contains("hidden"))
        );
        assert!(
            target
                .entries()
                .all(|entry| !entry.relative_path.to_string_lossy().contains(".git"))
        );
        assert!(
            target
                .evidence
                .contains(&Evidence::NestedTargetPruned(nested))
        );
        assert!(
            target
                .evidence
                .contains(&Evidence::GitPruned(root.join("debug/deps/.git")))
        );
        assert!(
            target
                .evidence
                .contains(&Evidence::GitPruned(root.join("debug/.git")))
        );
    }

    #[test]
    fn last_build_uses_observed_build_files_not_root_or_lock_times() {
        let directory = TempDir::new("age");
        let root = directory.path().join("target");
        write_cargo_tag(&root);
        write_profile(&root, "debug");
        let first = root.join("debug/deps/first.rlib");
        let second = root.join("debug/deps/second.rlib");
        write_file(&first, "first");
        write_file(&second, "second");

        set_mtime(&first, 1_000);
        set_mtime(&second, 1_500);
        set_mtime(&root.join("debug/.cargo-lock"), 9_000);
        set_mtime(&root.join(CACHEDIR_TAG_NAME), 9_500);
        write_file(&root.join("debug/incremental/session.lock"), "lock");
        set_mtime(&root.join("debug/incremental/session.lock"), 10_000);

        let target = discover_one(&root);
        let expected = UNIX_EPOCH + Duration::from_secs(1_500);
        assert_eq!(target.last_build, Some(expected));
        assert_eq!(profile(&target, None, "debug").last_build, Some(expected));
    }

    #[test]
    fn git_worktrees_share_a_common_project_directory() {
        let directory = TempDir::new("projects");
        let repo = directory.path().join("repo");
        fs::create_dir_all(repo.join(".git/worktrees/wt1")).expect("create wt1 git dir");
        fs::create_dir_all(repo.join(".git/worktrees/wt2")).expect("create wt2 git dir");
        write_file(&repo.join(".git/worktrees/wt1/commondir"), "../..\n");
        write_file(&repo.join(".git/worktrees/wt2/commondir"), "../..\n");

        let repo_target = repo.join("target");
        write_cargo_tag(&repo_target);
        write_profile(&repo_target, "debug");

        let worktree1 = directory.path().join("wt1");
        let worktree2 = directory.path().join("wt2");
        for name in ["wt1", "wt2"] {
            let worktree = directory.path().join(name);
            fs::create_dir_all(worktree.join("target")).expect("create worktree target");
            write_file(
                &worktree.join(".git"),
                &format!(
                    "gitdir: {}\n",
                    repo.join(format!(".git/worktrees/{name}")).display()
                ),
            );
            write_cargo_tag(&worktree.join("target"));
            write_profile(&worktree.join("target"), "debug");
        }

        let plain_target = directory.path().join("plain/target");
        write_cargo_tag(&plain_target);
        write_profile(&plain_target, "debug");

        let inventory = discover(
            &[
                repo_target.clone(),
                worktree1.join("target"),
                worktree2.join("target"),
                plain_target,
            ],
            &[],
        )
        .expect("inventory");

        let expected_common = fs::canonicalize(repo.join(".git")).expect("canonical common dir");
        let mut git_targets = Vec::new();
        let mut unknown = 0;
        for target in &inventory.targets {
            match &target.project {
                Project::Git {
                    common_dir,
                    worktree_root,
                } => {
                    assert_eq!(*common_dir, expected_common);
                    git_targets.push(worktree_root.clone());
                }
                Project::Unknown => unknown += 1,
            }
        }
        assert_eq!(unknown, 1);
        git_targets.sort();
        let mut expected_worktrees = vec![repo.clone(), worktree1, worktree2];
        expected_worktrees.sort();
        assert_eq!(git_targets, expected_worktrees);
    }

    #[test]
    fn optional_identity_callback_attaches_stable_physical_ids() {
        let directory = TempDir::new("identity");
        let root = directory.path().join("target");
        write_cargo_tag(&root);
        write_profile(&root, "debug");
        write_file(&root.join("debug/deps/demo.o"), "object");

        let inventory = discover_with_identity(std::slice::from_ref(&root), &[], |path| {
            if path.file_name() == Some(OsStr::new("demo.o")) {
                Some(Identity { device: 7, file: 9 })
            } else {
                None
            }
        })
        .expect("inventory");

        let target = &inventory.targets[0];
        assert_eq!(
            entry(target, "debug/deps/demo.o").identity,
            Some(Identity { device: 7, file: 9 })
        );
        assert!(
            target
                .entries()
                .filter(|entry| entry.relative_path != Path::new("debug/deps/demo.o"))
                .all(|entry| entry.identity.is_none())
        );
    }

    #[test]
    fn missing_roots_are_reported_without_failing_the_scan() {
        let directory = TempDir::new("missing-root");
        let root = directory.path().join("does-not-exist/target");

        let inventory = discover(std::slice::from_ref(&root), &[]).expect("inventory");
        assert_eq!(inventory.targets.len(), 1);
        let target = &inventory.targets[0];
        assert!(!target.known_layout);
        assert_eq!(target.layout, LayoutKind::Unknown);
        assert!(target.evidence.contains(&Evidence::MissingRoot));
        assert!(target.entries().next().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_roots_are_not_followed() {
        use std::os::unix::fs::symlink;

        let directory = TempDir::new("symlink-root");
        let real_root = directory.path().join("real-target");
        write_cargo_tag(&real_root);
        write_profile(&real_root, "debug");
        write_file(&real_root.join("debug/deps/demo.rlib"), "demo");

        let link_root = directory.path().join("linked-target");
        symlink(&real_root, &link_root).expect("create root symlink");

        let target = discover_one(&link_root);
        assert!(!target.known_layout);
        assert_eq!(target.layout, LayoutKind::Unknown);
        assert!(target.evidence.contains(&Evidence::SymlinkRoot));
        assert!(target.entries().next().is_none());
    }

    #[test]
    fn empty_cargo_root_is_known_but_has_no_profiles() {
        let directory = TempDir::new("empty-cargo");
        let root = directory.path().join("target");
        write_cargo_tag(&root);
        write_file(&root.join(".rustc_info.json"), "{}");

        let target = discover_one(&root);
        assert_eq!(target.cache_tag, CacheTag::Cargo);
        assert_eq!(target.layout, LayoutKind::Empty);
        assert!(target.known_layout);
        assert!(target.profiles.is_empty());
        assert_eq!(
            entry(&target, ".rustc_info.json").category,
            Category::TopLevel
        );
    }

    #[test]
    fn ambiguous_root_is_not_descended_into() {
        let directory = TempDir::new("ambiguous");
        let root = directory.path().join("not-a-target");
        write_file(&root.join("private/data.bin"), "private");

        let target = discover_one(&root);
        assert_eq!(target.layout, LayoutKind::Unknown);
        assert!(!target.known_layout);
        assert!(target.evidence.contains(&Evidence::AmbiguousLayout));
        assert!(target.entries().next().is_none());
    }

    // ---------------------------------------------------------------------
    // Regression tests for the interim review.
    // ---------------------------------------------------------------------

    #[cfg(unix)]
    #[test]
    fn exclusions_cannot_be_bypassed_through_symlinked_root_ancestors() {
        use std::os::unix::fs::symlink;

        let directory = TempDir::new("exclusion-alias");
        let real = directory.path().join("real");
        let target = real.join("target");
        write_cargo_tag(&target);
        write_profile(&target, "debug");
        write_file(&target.join("debug/deps/secret.rlib"), "secret");

        let alias = directory.path().join("alias");
        symlink(&real, &alias).expect("create directory alias");

        // The whole target resolves beneath the exclusion.
        let inventory =
            discover(&[alias.join("target")], std::slice::from_ref(&target)).expect("inventory");
        assert!(
            inventory.targets.is_empty(),
            "symlinked root alias bypassed an exclusion: {:#?}",
            inventory
        );

        // A canonical subtree exclusion must also apply through the alias.
        let inventory =
            discover(&[alias.join("target")], &[target.join("debug/deps")]).expect("inventory");
        assert_eq!(inventory.targets.len(), 1);
        assert!(
            inventory.targets[0]
                .entries()
                .all(|entry| !entry.relative_path.starts_with("debug/deps")),
            "alias scan ignored a canonical subtree exclusion: {:#?}",
            inventory.targets[0]
        );

        // A symlinked ancestor cannot be trusted as a scan root even when no
        // exclusion happens to match it.
        let inventory = discover(&[alias.join("target")], &[]).expect("inventory");
        assert_eq!(inventory.targets.len(), 1);
        assert!(
            !inventory.targets[0].known_layout,
            "symlinked ancestor root was treated as trusted: {:#?}",
            inventory.targets[0]
        );
        assert!(
            inventory.targets[0]
                .evidence
                .contains(&Evidence::SymlinkRoot),
            "symlinked ancestor root was not rejected: {:#?}",
            inventory.targets[0].evidence
        );
        assert!(inventory.targets[0].entries().next().is_none());

        // Valid temp roots must continue to work despite platform symlink
        // prefixes such as macOS /var -> /private/var.
        let inventory = discover(std::slice::from_ref(&target), &[]).expect("inventory");
        assert_eq!(inventory.targets.len(), 1);
        assert!(
            inventory.targets[0].known_layout,
            "platform prefix translation broke a valid temp root: {:#?}",
            inventory.targets[0]
        );
    }

    #[test]
    fn filesystem_equivalent_case_spelling_cannot_bypass_exclusion() {
        let directory = TempDir::new("exclusion-case");
        let target = directory.path().join("CaseTarget");
        write_cargo_tag(&target);
        write_profile(&target, "debug");
        write_file(&target.join("debug/deps/secret.rlib"), "secret");

        let variant = directory.path().join("casetarget");
        let target_canonical = fs::canonicalize(&target).expect("canonical target");
        let variant_canonical = match fs::canonicalize(&variant) {
            Ok(path) => path,
            // The host filesystem is case-sensitive; there is no equivalent
            // spelling to exercise here.
            Err(_) => return,
        };
        if variant_canonical != target_canonical {
            return;
        }

        let inventory = discover(&[target], &[variant]).expect("inventory");
        assert!(
            inventory.targets.is_empty(),
            "case-equivalent exclusion was bypassed: {:#?}",
            inventory
        );
    }

    #[cfg(unix)]
    #[test]
    fn root_deduplication_prefers_the_safe_spelling_over_a_symlinked_ancestor() {
        use std::os::unix::fs::symlink;

        let directory = TempDir::new("dedupe-root-alias");
        let real = directory.path().join("z-real");
        let root = real.join("target");
        write_cargo_tag(&root);
        write_profile(&root, "debug");
        write_file(&root.join("debug/deps/demo.rlib"), "demo");
        let alias = directory.path().join("a-alias");
        symlink(&real, &alias).expect("create directory alias");
        let roots = [alias.join("target"), root.clone()];

        let inventory = discover(&roots, &[]).expect("inventory");
        assert_eq!(inventory.targets.len(), 1);
        let target = &inventory.targets[0];
        assert_eq!(target.root, root);
        assert!(target.known_layout);
        assert_eq!(entry(target, "debug/deps/demo.rlib").size, 4);

        let inventory = discover(&roots, &[alias]).expect("inventory with alias exclusion");
        assert!(inventory.targets.is_empty());
    }

    #[test]
    fn nested_tagged_cargo_roots_are_not_triples_and_are_report_only() {
        let directory = TempDir::new("nested-independent");
        let outer = directory.path().join("outer");
        write_cargo_tag(&outer);
        write_profile(&outer, "debug");
        write_file(&outer.join("debug/incremental/host.bin"), "host");

        let private_cache = outer.join("private-cache");
        write_cargo_tag(&private_cache);
        write_profile(&private_cache, "debug");
        write_file(&private_cache.join("debug/deps/libprivate.rlib"), "private");

        let nested_target = outer.join("target");
        write_cargo_tag(&nested_target);
        write_file(&nested_target.join(".cargo-lock"), "");
        write_profile(&nested_target, "debug");

        let target = discover_one(&outer);
        assert!(
            !target.known_layout,
            "ambiguous nested Cargo roots must not be mutation-safe: {target:#?}"
        );
        assert!(target.evidence.contains(&Evidence::AmbiguousLayout));
        assert!(
            target
                .profiles
                .iter()
                .all(|profile| profile.target_triple.is_none()),
            "nested tagged Cargo root was misclassified as a target triple: {:#?}",
            target.profiles
        );
        assert!(
            !target
                .profiles
                .iter()
                .any(|profile| profile.name == "target"),
            "directly nested target was misclassified as a profile: {:#?}",
            target.profiles
        );
        // Read-only census remains useful, without claiming mutation safety.
        assert!(
            target.entries().any(|entry| {
                entry.relative_path == Path::new("private-cache/debug/deps/libprivate.rlib")
            }),
            "nested Cargo root bytes disappeared from the read-only census: {:#?}",
            target
        );
    }

    #[test]
    fn tagless_nested_target_with_lock_is_not_a_profile() {
        let directory = TempDir::new("tagless-nested-target");
        let outer = directory.path().join("outer");
        write_cargo_tag(&outer);
        write_profile(&outer, "debug");

        let nested = outer.join("target");
        write_file(&nested.join(".cargo-lock"), "");
        write_profile(&nested, "debug");
        write_file(&nested.join("debug/deps/libnested.rlib"), "nested");

        let target = discover_one(&outer);
        assert!(
            !target.known_layout,
            "tagless nested target was treated as a profile: {target:#?}"
        );
        assert!(target.evidence.contains(&Evidence::AmbiguousLayout));
        assert!(
            !target
                .profiles
                .iter()
                .any(|profile| profile.name == "target"),
            "directly nested target was misclassified as a profile: {:#?}",
            target.profiles
        );
        assert!(
            target.entries().any(|entry| {
                entry.relative_path == Path::new("target/debug/deps/libnested.rlib")
            }),
            "tagless nested target disappeared from the read-only census: {target:#?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_modern_hierarchy_makes_the_profile_unknown() {
        use std::os::unix::fs::PermissionsExt;

        struct RestoreMode {
            path: PathBuf,
            mode: u32,
        }

        impl Drop for RestoreMode {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.mode));
            }
        }

        let directory = TempDir::new("unreadable-modern");
        let root = directory.path().join("target");
        write_cargo_tag(&root);
        write_profile(&root, "debug");
        write_file(&root.join("debug/deps/legacy.rlib"), "legacy");

        let locked = root.join("debug/build/demo");
        write_file(
            &locked.join("0123456789abcdef/out/generated.rs"),
            "generated",
        );
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000))
            .expect("lock modern package directory");
        let restore = RestoreMode {
            path: locked.clone(),
            mode: 0o700,
        };

        if fs::read_dir(&locked).is_ok() {
            // Running with privileges that bypass permission bits; the
            // unreadable-hierarchy condition cannot be reproduced.
            drop(restore);
            return;
        }

        let target = discover_one(&root);
        drop(restore);

        let debug = profile(&target, None, "debug");
        assert_eq!(
            debug.layout,
            LayoutKind::Unknown,
            "unreadable modern hierarchy was silently downgraded to legacy: {debug:#?}"
        );
        assert!(
            !target.known_layout,
            "unreadable modern hierarchy left the target mutation-safe: {target:#?}"
        );
        assert!(
            target.evidence.contains(&Evidence::Unreadable(locked)),
            "unreadable modern hierarchy was not recorded: {:#?}",
            target.evidence
        );
    }

    #[test]
    fn explicit_nested_build_root_is_not_collapsed_away() {
        let directory = TempDir::new("split-roots");
        let outer = directory.path().join("build-cache");
        write_cargo_tag(&outer);
        write_profile(&outer, "debug");
        write_file(&outer.join("debug/incremental/host.bin"), "host");

        let artifacts = outer.join("worktree/artifacts");
        write_cargo_tag(&artifacts);
        write_profile(&artifacts, "debug");
        write_file(&artifacts.join("debug/probe"), "probe");

        let inventory = discover(&[outer.clone(), artifacts.clone()], &[]).expect("inventory");
        assert_eq!(
            inventory.targets.len(),
            2,
            "explicit nested build root was collapsed and then pruned: {inventory:#?}"
        );

        let outer_target = inventory
            .targets
            .iter()
            .find(|target| target.root == outer)
            .expect("outer target");
        let nested_target = inventory
            .targets
            .iter()
            .find(|target| target.root == artifacts)
            .expect("nested target");

        assert!(
            !outer_target.known_layout,
            "split nested accounting must be report-only: {outer_target:#?}"
        );
        assert!(
            outer_target
                .entries()
                .all(|entry| !entry.path.starts_with(&artifacts)),
            "outer target double-counted an explicit nested root: {outer_target:#?}"
        );
        assert!(
            nested_target
                .entries()
                .any(|entry| entry.relative_path == Path::new("debug/probe")),
            "nested root accounting disappeared: {nested_target:#?}"
        );
    }

    #[test]
    fn explicit_unresolved_nested_root_is_not_dropped_as_covered() {
        let directory = TempDir::new("nested-missing");
        let outer = directory.path().join("outer");
        write_cargo_tag(&outer);
        write_profile(&outer, "debug");

        let missing = outer.join("missing-target");
        let inventory = discover(&[outer.clone(), missing.clone()], &[]).expect("inventory");
        assert_eq!(
            inventory.targets.len(),
            2,
            "unresolved nested root disappeared during coverage collapse: {inventory:#?}"
        );
        let unresolved = inventory
            .targets
            .iter()
            .find(|target| target.root == missing)
            .expect("nested unresolved target");
        assert!(unresolved.evidence.contains(&Evidence::MissingRoot));
    }

    #[test]
    fn directory_backed_git_commondir_matches_pointer_worktree() {
        let directory = TempDir::new("git-dir-commondir");
        let common = directory.path().join("common");
        fs::create_dir_all(common.join(".git/worktrees/wt-pointer"))
            .expect("create pointer gitdir");
        write_file(
            &common.join(".git/worktrees/wt-pointer/commondir"),
            "../..\n",
        );

        let common_target = common.join("target");
        write_cargo_tag(&common_target);
        write_profile(&common_target, "debug");

        let pointer = directory.path().join("wt-pointer");
        fs::create_dir_all(pointer.join("target")).expect("create pointer worktree");
        write_file(
            &pointer.join(".git"),
            &format!(
                "gitdir: {}\n",
                common.join(".git/worktrees/wt-pointer").display()
            ),
        );
        write_cargo_tag(&pointer.join("target"));
        write_profile(&pointer.join("target"), "debug");

        let directory_worktree = directory.path().join("wt-directory");
        fs::create_dir_all(directory_worktree.join(".git"))
            .expect("create directory-backed gitdir");
        write_file(
            &directory_worktree.join(".git/commondir"),
            "../../common/.git\n",
        );
        write_cargo_tag(&directory_worktree.join("target"));
        write_profile(&directory_worktree.join("target"), "debug");

        let inventory = discover(
            &[
                common_target,
                pointer.join("target"),
                directory_worktree.join("target"),
            ],
            &[],
        )
        .expect("inventory");

        let expected_common = fs::canonicalize(common.join(".git")).expect("canonical common");
        let mut worktrees = Vec::new();
        for target in &inventory.targets {
            match &target.project {
                Project::Git {
                    common_dir,
                    worktree_root,
                } => {
                    assert_eq!(
                        *common_dir, expected_common,
                        "directory-backed .git ignored commondir: {target:#?}"
                    );
                    worktrees.push(worktree_root.clone());
                }
                Project::Unknown => panic!("expected a Git project: {target:#?}"),
            }
        }
        worktrees.sort();
        let mut expected = vec![common, pointer, directory_worktree];
        expected.sort();
        assert_eq!(worktrees, expected);
    }

    #[cfg(unix)]
    #[test]
    fn git_commondir_fifo_does_not_block_project_discovery() {
        let directory = TempDir::new("git-fifo-commondir");
        let git_dir = directory.path().join(".git");
        fs::create_dir(&git_dir).expect("create gitdir");
        let status = std::process::Command::new("mkfifo")
            .arg(git_dir.join("commondir"))
            .status()
            .expect("run mkfifo");
        assert!(status.success());
        let target = directory.path().join("target");
        write_cargo_tag(&target);

        let (send, receive) = std::sync::mpsc::channel();
        std::thread::spawn(move || send.send(discover_one(&target)).unwrap());
        let target = receive
            .recv_timeout(Duration::from_secs(5))
            .expect("scan blocked on a commondir FIFO with no writer");
        assert_eq!(
            target.project,
            Project::Git {
                common_dir: fs::canonicalize(git_dir).unwrap(),
                worktree_root: directory.path().to_path_buf(),
            }
        );
    }

    #[cfg(unix)]
    #[test]
    fn git_commondir_symlink_is_not_followed_in_pointer_worktree() {
        use std::os::unix::fs::symlink;

        let directory = TempDir::new("git-symlink-commondir");
        let git_dir = directory.path().join("gitdir");
        write_file(&directory.path().join(".git"), "gitdir: gitdir\n");
        write_file(&git_dir.join("fake-pointer"), "../different-gitdir\n");
        symlink("fake-pointer", git_dir.join("commondir")).expect("symlink commondir");
        let target = directory.path().join("target");
        write_cargo_tag(&target);
        assert_eq!(
            discover_one(&target).project,
            Project::Git {
                common_dir: fs::canonicalize(git_dir).unwrap(),
                worktree_root: directory.path().to_path_buf(),
            }
        );
    }

    // ---------------------------------------------------------------------
    // Ancestor (upper-directory) discovery.
    // ---------------------------------------------------------------------

    #[test]
    fn root_candidates_stop_before_target_and_artifact_inspection() {
        let directory = TempDir::new("root-candidates");
        let workspace = directory.path().join("workspace");
        let target = workspace.join("app/target");
        write_cargo_tag(&target);
        write_profile(&target, "debug");
        write_file(&target.join("debug/deps/libapp.rlib"), "app");

        let before = inspected_artifact_count();
        let candidates =
            discover_roots(std::slice::from_ref(&workspace), &[]).expect("root candidates");
        assert_eq!(candidates, vec![target.clone()], "{candidates:?}");
        assert_eq!(
            inspected_artifact_count(),
            before,
            "root-only candidate discovery must not execute the per-artifact stat path"
        );

        // The same fixture still needs exactly the one authoritative pass the
        // command performs after resolution.
        let inventory = discover(std::slice::from_ref(&target), &[]).expect("inventory");
        assert_eq!(inventory.targets.len(), 1);
        assert_eq!(
            inspected_artifact_count(),
            before + 1,
            "the authoritative inventory must inspect the fixture artifact exactly once"
        );
    }

    #[test]
    fn root_candidates_match_the_roots_full_discovery_inspects() {
        let directory = TempDir::new("root-candidates-parity");
        let workspace = directory.path().join("workspace");
        for name in ["app/target", "tools/bench/target"] {
            let target = workspace.join(name);
            write_cargo_tag(&target);
            write_profile(&target, "debug");
            write_file(&target.join("debug/deps/libfixture.rlib"), "fixture");
        }
        let foreign = workspace.join("vendor/foreign-cache");
        write_tag(&foreign, "Signature: 00000000000000000000000000000000");
        let tagless = workspace.join("legacy/output");
        write_profile(&tagless, "debug");

        let candidates =
            discover_roots(std::slice::from_ref(&workspace), &[]).expect("root candidates");
        let inventory = discover(std::slice::from_ref(&workspace), &[]).expect("inventory");
        let inspected: Vec<PathBuf> = inventory
            .targets
            .iter()
            .map(|target| target.root.clone())
            .collect();
        assert_eq!(
            candidates, inspected,
            "the preflight seam must expose exactly the roots the authoritative inventory inspects"
        );
        assert_eq!(candidates.len(), 2, "{candidates:?}");
    }

    #[test]
    fn ancestor_roots_discover_tagged_targets_and_deduplicate_overlaps() {
        let directory = TempDir::new("ancestor-discovery");
        let workspace = directory.path().join("workspace");
        write_file(&workspace.join("Cargo.toml"), "[workspace]");
        let target = workspace.join("crates/app/target");
        write_cargo_tag(&target);
        // Cargo 1.96+ writes root locks here; they must not make the workspace
        // look like a profile and hide the tagged target.
        write_file(&target.join(".cargo-lock"), "");
        write_profile(&target, "debug");
        write_file(&target.join("debug/deps/libapp.rlib"), "app");

        let second = workspace.join("tools/bench/target");
        write_cargo_tag(&second);
        write_file(&second.join(".cargo-build-lock"), "");
        write_profile(&second, "release");
        write_file(&second.join("release/deps/libbench.rlib"), "bench");

        let inventory = discover(std::slice::from_ref(&workspace), &[]).expect("inventory");
        assert_eq!(inventory.targets.len(), 2, "{inventory:#?}");
        assert_eq!(inventory.targets[0].root, target);
        assert_eq!(inventory.targets[1].root, second);
        assert!(inventory.targets[0].known_layout);
        assert!(inventory.targets[1].known_layout);
        assert_eq!(inventory.targets[0].layout, LayoutKind::Legacy);
        assert_eq!(
            entry(&inventory.targets[0], "debug/deps/libapp.rlib").size,
            3
        );

        let inventory = discover(&[workspace.clone(), target.clone()], &[]).expect("inventory");
        assert_eq!(
            inventory.targets.len(),
            2,
            "ancestor and explicit roots must deduplicate: {inventory:#?}"
        );
        assert_eq!(inventory.targets[0].root, target);
        assert!(inventory.targets[0].known_layout);

        let inventory = discover(&[workspace.clone(), workspace, target], &[]).expect("inventory");
        assert_eq!(
            inventory.targets.len(),
            2,
            "duplicate ancestor spellings must deduplicate: {inventory:#?}"
        );
    }

    #[test]
    fn ancestor_scan_skips_foreign_and_tagless_caches_and_honors_exclusions() {
        let directory = TempDir::new("ancestor-caches");
        let workspace = directory.path().join("workspace");
        let valid = workspace.join("app/target");
        write_cargo_tag(&valid);
        write_profile(&valid, "debug");
        write_file(&valid.join("debug/deps/libapp.rlib"), "app");

        let foreign = workspace.join("vendor/foreign-cache");
        write_tag(&foreign, "Signature: 00000000000000000000000000000000");
        write_profile(&foreign, "debug");
        write_file(&foreign.join("debug/deps/foreign.rlib"), "foreign");

        let tagless = workspace.join("legacy/output");
        write_profile(&tagless, "debug");
        write_file(&tagless.join("debug/deps/tagless.rlib"), "tagless");
        let tagless_inner = tagless.join("nested");
        write_cargo_tag(&tagless_inner);
        write_profile(&tagless_inner, "debug");
        write_file(&tagless_inner.join("debug/deps/libnested.rlib"), "nested");

        let git_cache = workspace.join(".git/objects/target");
        write_cargo_tag(&git_cache);
        write_profile(&git_cache, "debug");
        write_file(&git_cache.join("debug/deps/libgit.rlib"), "git");

        let inventory = discover(std::slice::from_ref(&workspace), &[]).expect("inventory");
        assert_eq!(inventory.targets.len(), 1, "{inventory:#?}");
        assert_eq!(inventory.targets[0].root, valid);
        assert!(inventory.targets[0].known_layout);
        assert!(
            inventory.targets.iter().all(|target| {
                target.root != foreign
                    && target.root != tagless
                    && target.root != tagless_inner
                    && target.root != git_cache
            }),
            "foreign, untagged, or Git-internal caches were discovered as Cargo targets: \
             {inventory:#?}"
        );

        let inventory = discover(std::slice::from_ref(&workspace), &[workspace.join("app")])
            .expect("inventory");
        assert_eq!(inventory.targets.len(), 1, "{inventory:#?}");
        assert_eq!(inventory.targets[0].root, workspace);
        assert!(!inventory.targets[0].known_layout);
        assert!(
            inventory.targets.iter().all(|target| target.root != valid),
            "an excluded target was returned by the ancestor scan: {inventory:#?}"
        );
    }

    #[test]
    fn ancestor_scan_keeps_nested_targets_inside_a_target_out_of_scope() {
        let directory = TempDir::new("ancestor-nested-target");
        let workspace = directory.path().join("workspace");
        let outer = workspace.join("app/target");
        write_cargo_tag(&outer);
        write_profile(&outer, "debug");
        write_file(&outer.join("debug/deps/libouter.rlib"), "outer");

        let inner = outer.join("private-cache");
        write_cargo_tag(&inner);
        write_profile(&inner, "debug");
        write_file(&inner.join("debug/deps/libinner.rlib"), "inner");

        let inventory = discover(std::slice::from_ref(&workspace), &[]).expect("inventory");
        assert_eq!(
            inventory.targets.len(),
            1,
            "a cache nested inside a discovered target must not become a root: {inventory:#?}"
        );
        let target = &inventory.targets[0];
        assert_eq!(target.root, outer);
        assert!(!target.known_layout);
        assert!(target.evidence.contains(&Evidence::AmbiguousLayout));
        assert!(
            target
                .profiles
                .iter()
                .all(|profile| profile.target_triple.is_none()),
            "nested cache was exposed as a profile: {target:#?}"
        );
        assert!(
            !target
                .profiles
                .iter()
                .any(|profile| profile.name == "private-cache"),
            "nested cache was exposed as a profile: {target:#?}"
        );
        assert!(
            target.entries().any(|entry| {
                entry.relative_path == Path::new("private-cache/debug/deps/libinner.rlib")
            }),
            "nested cache bytes disappeared from the read-only census: {target:#?}"
        );
    }

    #[test]
    fn ancestor_scan_preserves_triple_layouts() {
        let directory = TempDir::new("ancestor-triples");
        let workspace = directory.path().join("workspace");
        let target = workspace.join("app/target");
        write_cargo_tag(&target);
        write_profile(&target, "debug");
        write_file(&target.join("debug/deps/libhost.rlib"), "host");

        let triple = target.join("aarch64-apple-darwin");
        write_cargo_tag(&triple);
        write_profile(&triple, "release");
        write_file(&triple.join("release/deps/libguest.rlib"), "guest");

        let inventory = discover(std::slice::from_ref(&workspace), &[]).expect("inventory");
        assert_eq!(
            inventory.targets.len(),
            1,
            "a target triple container must stay part of its host: {inventory:#?}"
        );
        let target_entry = &inventory.targets[0];
        assert_eq!(target_entry.root, target);
        assert!(target_entry.known_layout);
        assert_eq!(target_entry.layout, LayoutKind::Legacy);
        assert_eq!(target_entry.profiles.len(), 2);
        assert_eq!(
            profile(target_entry, None, "debug").layout,
            LayoutKind::Legacy
        );
        assert_eq!(
            profile(target_entry, Some("aarch64-apple-darwin"), "release").layout,
            LayoutKind::Unknown
        );
        assert!(
            target_entry
                .evidence
                .contains(&Evidence::TargetTriple(triple.clone()))
        );
        assert!(target_entry.entries().any(|entry| {
            entry.relative_path == Path::new("aarch64-apple-darwin/release/deps/libguest.rlib")
        }));

        let direct = discover_one(&target);
        assert_eq!(direct.layout, target_entry.layout);
        assert_eq!(direct.known_layout, target_entry.known_layout);
        assert_eq!(direct.profiles, target_entry.profiles);
    }

    #[cfg(unix)]
    #[test]
    fn ancestor_scan_does_not_follow_symlinked_caches() {
        use std::os::unix::fs::symlink;

        let directory = TempDir::new("ancestor-symlink");
        let workspace = directory.path().join("workspace");
        let real = workspace.join("real/target");
        write_cargo_tag(&real);
        write_profile(&real, "debug");
        write_file(&real.join("debug/deps/libreal.rlib"), "real");

        let linked = workspace.join("linked/target");
        fs::create_dir_all(linked.parent().unwrap()).expect("create link parent");
        symlink(&real, &linked).expect("create target symlink");

        let inventory = discover(std::slice::from_ref(&workspace), &[]).expect("inventory");
        assert_eq!(
            inventory.targets.len(),
            1,
            "a symlinked cache must not add a scan root: {inventory:#?}"
        );
        assert_eq!(inventory.targets[0].root, real);
        assert!(inventory.targets[0].known_layout);
    }
}
