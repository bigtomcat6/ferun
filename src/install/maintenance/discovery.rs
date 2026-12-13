//! Registered linked-worktree discovery for default maintenance.
//!
//! The owner-controlled inputs remain the only source of explicit targets and
//! Cargo binaries. For each explicit worktree that is a real Git worktree, this
//! module additionally discovers the *registered* linked worktrees of the same
//! repository and classifies their local `<worktree>/target` directories. It
//! never runs Git. A valid discovery forms the same in-memory maintenance entry
//! as an explicit target; the entry's target identity and registered binding are
//! rechecked once immediately before that entry enters the ordinary flow.
//!
//! Git metadata is read through anchored, bounded, no-follow descriptors:
//!
//! * the explicit worktree's `.git` (directory or pointer record) and its
//!   `commondir` locate the common Git directory;
//! * `common/worktrees` is opened and enumerated by held directory handles;
//! * each `worktrees/<id>` record directory is opened by `openat` without
//!   following links and must be owned by the effective user (or root) with no
//!   group/other write grant and no extended ACL that grants access;
//! * only the strict Git records `gitdir` and `commondir` are read, size-
//!   bounded with a stable before/after identity (device, inode, owner, mode,
//!   link count, size, nanosecond mtime and ctime);
//! * `locked` is inspected as presence only; its contents are never parsed.
//!
//! The registered record's `gitdir` must name exactly the worktree's `.git`
//! pointer, and the worktree's `.git` record must point back to exactly the
//! admin record directory. A missing worktree or `.git` is the benign
//! prunable/missing skip Git itself would prune; a *changed* record, a live
//! identity mismatch, or an unsafe path is a typed refusal. The binding is
//! re-established before the final disposition, so a worktree removed during
//! the run is skipped without failing other targets.
//!
//! Admission deliberately reuses the existing controls instead of inventing a
//! parallel policy: configured paths must already satisfy the inputs trust
//! walk; the discovered target must be exactly `<worktree>/target`, pass the
//! ordinary strict apply-root resolver (`CACHEDIR.TAG`, no symlink spelling),
//! be a trusted directory. The same proof, G4, ordinary GC, dedupe, held-lock,
//! outcome, and exit code paths then run for the discovered entry as for an
//! explicit one, with no additional post-handoff guard.

use super::{DiscoveryReason, DiscoveryReport, DiscoveryStatus};
#[cfg(target_os = "linux")]
use crate::audit::MountBacking;
use crate::install::MaintenanceInputs;
#[cfg(unix)]
use crate::install::MaintenanceTarget;
#[cfg(unix)]
use crate::install::inputs;
#[cfg(unix)]
use std::collections::{BTreeMap, BTreeSet};
#[cfg(unix)]
use std::ffi::OsString;
#[cfg(unix)]
use std::fs;
use std::path::{Path, PathBuf};

/// Maximum accepted bytes for one Git pointer record (`gitdir`/`commondir`).
#[cfg(unix)]
pub(super) const MAX_GIT_RECORD_BYTES: u64 = 16 * 1024;
/// Maximum number of registered worktree admin directories considered in one
/// common Git directory. This is an explicit resource bound, not an inventory.
#[cfg(unix)]
const MAX_ADMIN_RECORDS: usize = 4096;
/// Hex digits of the canonical target-path digest in a discovered audit name.
#[cfg(unix)]
const AUDIT_DIGEST_HEX: usize = 24;
/// Conservative cap for a derived audit basename; common filesystems allow 255
/// bytes per name and the sidecar appends `".maintenance.jsonl"`.
#[cfg(unix)]
const MAX_DERIVED_NAME_BYTES: usize = 200;

/// One discovered target whose binding can be rechecked without writing.
#[cfg(unix)]
pub(super) struct Candidate {
    pub(super) target: MaintenanceTarget,
    entry: usize,
    binding: Binding,
}

/// Recheck outcome immediately before actual use.
#[cfg(unix)]
pub(super) enum Recheck {
    Valid,
    Skip {
        reason: DiscoveryReason,
        detail: String,
    },
    Refuse {
        reason: DiscoveryReason,
        detail: String,
    },
}

/// Discovery entries plus admitted candidates and the paths report
/// publication must not write over.
pub(super) struct PlannedDiscovery {
    entries: Vec<Entry>,
    #[cfg(unix)]
    candidates: Vec<Candidate>,
    #[cfg(unix)]
    evidence_directories: Vec<PathBuf>,
    #[cfg(target_os = "macos")]
    report_directories: Vec<PathBuf>,
    /// Derived audit files that maintenance must never write over.
    #[cfg_attr(not(unix), allow(dead_code))]
    protected_audit_files: Vec<PathBuf>,
    /// Derived evidence sidecars reserved for report publication.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    protected_files: Vec<PathBuf>,
}

impl PlannedDiscovery {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
            #[cfg(unix)]
            candidates: Vec::new(),
            #[cfg(unix)]
            evidence_directories: Vec::new(),
            #[cfg(target_os = "macos")]
            report_directories: Vec::new(),
            protected_audit_files: Vec::new(),
            protected_files: Vec::new(),
        }
    }

    #[cfg(not(unix))]
    pub(super) fn empty() -> Self {
        Self::new()
    }

    #[cfg(all(test, unix))]
    pub(super) fn candidates(&self) -> impl Iterator<Item = &Candidate> {
        self.candidates.iter()
    }

    #[cfg(target_os = "macos")]
    pub(super) fn report_directories(&self) -> &[PathBuf] {
        &self.report_directories
    }

    #[cfg(unix)]
    pub(super) fn discovered_evidence_protections(&self) -> impl Iterator<Item = &PathBuf> {
        self.evidence_directories
            .iter()
            .chain(&self.protected_audit_files)
    }

    #[cfg(target_os = "macos")]
    pub(super) fn protected_audit_files(&self) -> &[PathBuf] {
        &self.protected_audit_files
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(super) fn protected_files(&self) -> &[PathBuf] {
        &self.protected_files
    }

    /// The final discovery ledger. Hidden explicit-priority duplicates are not
    /// reported, and a candidate that never reached execution fails closed.
    pub(super) fn reports(&self) -> Vec<DiscoveryReport> {
        self.entries
            .iter()
            .filter(|entry| entry.visible)
            .map(|entry| {
                let (status, reason, detail) = match &entry.status {
                    EntryStatus::Maintained => (DiscoveryStatus::Maintained, None, None),
                    EntryStatus::Pending => (
                        DiscoveryStatus::Refused,
                        Some(DiscoveryReason::NotProcessed),
                        Some("discovery candidate was not processed".to_owned()),
                    ),
                    EntryStatus::Skipped(reason, detail) => (
                        DiscoveryStatus::Skipped,
                        Some(*reason),
                        Some(detail.clone()),
                    ),
                    EntryStatus::Refused(reason, detail) => (
                        DiscoveryStatus::Refused,
                        Some(*reason),
                        Some(detail.clone()),
                    ),
                };
                DiscoveryReport {
                    worktree: entry.worktree.clone(),
                    target: entry.target.clone(),
                    audit: entry.audit.clone(),
                    status,
                    reason,
                    detail,
                }
            })
            .collect()
    }

    /// Number of admitted discoveries, in deterministic discovery order.
    #[cfg(unix)]
    pub(super) fn candidate_count(&self) -> usize {
        self.candidates.len()
    }

    /// The exact in-memory maintenance entry formed from the discovered
    /// worktree, target, configured Cargo spelling, and derived audit.
    #[cfg(unix)]
    pub(super) fn candidate_target(&self, index: usize) -> &MaintenanceTarget {
        &self.candidates[index].target
    }

    /// One immediate recheck of the target identity and the complete
    /// registered binding. The caller must not add another guard after this
    /// point; the target enters the same explicit-target flow.
    #[cfg(unix)]
    pub(super) fn candidate_recheck(&self, index: usize) -> Recheck {
        self.candidates[index].recheck()
    }

    #[cfg(unix)]
    pub(super) fn mark_candidate_maintained(&mut self, index: usize) {
        self.entries[self.candidates[index].entry].status = EntryStatus::Maintained;
    }

    #[cfg(unix)]
    pub(super) fn mark_candidate_skipped(
        &mut self,
        index: usize,
        reason: DiscoveryReason,
        detail: String,
    ) {
        self.entries[self.candidates[index].entry].status = EntryStatus::Skipped(reason, detail);
    }

    #[cfg(unix)]
    pub(super) fn mark_candidate_refused(
        &mut self,
        index: usize,
        reason: DiscoveryReason,
        detail: String,
    ) {
        self.entries[self.candidates[index].entry].status = EntryStatus::Refused(reason, detail);
    }

    #[cfg(unix)]
    fn push_refusal(&mut self, worktree: Option<PathBuf>, failure: Failure) {
        let mut entry = Entry::new();
        entry.worktree = worktree;
        entry.status = EntryStatus::Refused(failure.reason, failure.detail);
        self.entries.push(entry);
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
struct Entry {
    worktree: Option<PathBuf>,
    target: Option<PathBuf>,
    audit: Option<PathBuf>,
    status: EntryStatus,
    /// Explicit entries take priority and are not repeated in the discovery
    /// ledger; the flag keeps indices stable.
    visible: bool,
}

#[cfg_attr(not(unix), allow(dead_code))]
enum EntryStatus {
    Maintained,
    Pending,
    Skipped(DiscoveryReason, String),
    Refused(DiscoveryReason, String),
}

impl Entry {
    #[cfg(unix)]
    fn new() -> Self {
        Self {
            worktree: None,
            target: None,
            audit: None,
            status: EntryStatus::Pending,
            visible: true,
        }
    }
}

#[cfg(unix)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct DirIdentity {
    dev: u64,
    ino: u64,
}

#[cfg(unix)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct FileIdentity {
    dev: u64,
    ino: u64,
    uid: u32,
    mode: u32,
    nlink: u64,
    size: u64,
    mtime_ns: i128,
    ctime_ns: i128,
}

/// The complete registered binding a discovered target depends on. Every
/// identity is re-established before the target is used.
#[cfg(unix)]
struct Binding {
    common: PathBuf,
    common_ident: DirIdentity,
    worktrees: PathBuf,
    worktrees_ident: DirIdentity,
    admin_name: OsString,
    admin: PathBuf,
    admin_ident: DirIdentity,
    commondir_bytes: Vec<u8>,
    commondir_ident: FileIdentity,
    gitdir_bytes: Vec<u8>,
    gitdir_ident: FileIdentity,
    worktree: PathBuf,
    worktree_ident: DirIdentity,
    dot_git_bytes: Vec<u8>,
    dot_git_ident: FileIdentity,
    target: PathBuf,
    target_ident: DirIdentity,
}

#[derive(Debug)]
#[cfg(unix)]
struct Failure {
    reason: DiscoveryReason,
    detail: String,
}

#[cfg(unix)]
impl Failure {
    fn new(reason: DiscoveryReason, detail: impl Into<String>) -> Self {
        Self {
            reason,
            detail: detail.into(),
        }
    }
}

#[cfg(unix)]
struct Record {
    bytes: Vec<u8>,
    identity: FileIdentity,
}

#[cfg(unix)]
struct Anchor {
    common: PathBuf,
    common_ident: DirIdentity,
}

#[cfg(unix)]
struct Group {
    common: PathBuf,
    common_ident: DirIdentity,
    /// Exact configured Cargo spelling from the first explicit target in this
    /// repository. It is never canonicalized and is passed to the ordinary
    /// GC/dedupe admission exactly like an explicit target's Cargo.
    cargo: PathBuf,
    anchor_index: usize,
    /// First conflicting explicit Cargo spelling in the same repository.
    conflict: Option<PathBuf>,
}

#[cfg(unix)]
struct Draft {
    worktree: PathBuf,
    worktree_ident: DirIdentity,
    target: PathBuf,
    target_ident: DirIdentity,
    cargo: PathBuf,
    anchor_audit: PathBuf,
    binding: Binding,
}

#[cfg(unix)]
enum AdminScan {
    Draft(Box<Draft>),
    Hidden,
    Skipped(DiscoveryReason, String),
}

#[cfg(unix)]
fn benign_skip(reason: DiscoveryReason) -> bool {
    matches!(
        reason,
        DiscoveryReason::Locked
            | DiscoveryReason::Prunable
            | DiscoveryReason::Unbuilt
            | DiscoveryReason::Disappeared
            | DiscoveryReason::DuplicateTarget
    )
}

/// Plan linked-worktree discovery for every explicit worktree. Non-Git
/// worktrees and Git worktrees without a `worktrees` registry are a no-op.
#[cfg(unix)]
pub(super) fn plan(inputs: &MaintenanceInputs, inputs_path: &Path) -> PlannedDiscovery {
    use std::os::unix::fs::MetadataExt as _;

    let mut planned = PlannedDiscovery::new();
    let mut explicit_worktrees = BTreeSet::new();
    let mut explicit_targets = BTreeSet::new();
    let mut explicit_worktree_ids = BTreeSet::new();
    let mut explicit_target_ids = BTreeSet::new();
    for target in &inputs.targets {
        if let Ok(worktree) = fs::canonicalize(&target.worktree) {
            explicit_worktrees.insert(worktree);
        }
        if let Ok(target_root) = fs::canonicalize(&target.target) {
            explicit_targets.insert(target_root);
        }
        if let Ok(metadata) = fs::metadata(&target.worktree) {
            explicit_worktree_ids.insert((metadata.dev(), metadata.ino()));
        }
        if let Ok(metadata) = fs::metadata(&target.target) {
            explicit_target_ids.insert((metadata.dev(), metadata.ino()));
        }
    }

    let mut groups: BTreeMap<DirIdentity, Group> = BTreeMap::new();
    for (index, target) in inputs.targets.iter().enumerate() {
        let anchor = match resolve_anchor(target) {
            Ok(Some(anchor)) => anchor,
            Ok(None) => continue,
            Err(failure) => {
                planned.push_refusal(Some(target.worktree.clone()), failure);
                continue;
            }
        };
        match groups.get_mut(&anchor.common_ident) {
            Some(group) => {
                if group.cargo != target.cargo && group.conflict.is_none() {
                    group.conflict = Some(target.cargo.clone());
                }
            }
            None => {
                groups.insert(
                    anchor.common_ident,
                    Group {
                        common: anchor.common,
                        common_ident: anchor.common_ident,
                        cargo: target.cargo.clone(),
                        anchor_index: index,
                        conflict: None,
                    },
                );
            }
        }
    }

    let mut drafts = Vec::new();
    let mut groups = groups.into_values().collect::<Vec<_>>();
    groups.sort_by(|left, right| left.common.cmp(&right.common));
    for group in &groups {
        if let Some(second) = &group.conflict {
            planned.push_refusal(
                Some(group.common.clone()),
                Failure::new(
                    DiscoveryReason::ConflictingCargo,
                    format!(
                        "explicit targets for {} name conflicting Cargo binaries {} and {}; \
                         linked-worktree discovery for this repository is refused",
                        group.common.display(),
                        group.cargo.display(),
                        second.display()
                    ),
                ),
            );
            continue;
        }
        drafts.extend(planned.scan_group(
            group,
            &inputs.targets[group.anchor_index].audit,
            &explicit_worktrees,
            &explicit_targets,
            &explicit_worktree_ids,
            &explicit_target_ids,
        ));
    }
    planned.finalize(
        drafts,
        inputs,
        inputs_path,
        &explicit_worktrees,
        &explicit_targets,
        &explicit_worktree_ids,
        &explicit_target_ids,
    );
    planned
}

#[cfg(not(unix))]
pub(super) fn plan(_inputs: &MaintenanceInputs, _inputs_path: &Path) -> PlannedDiscovery {
    // The inputs loader already refuses a non-Unix host before this point.
    PlannedDiscovery::empty()
}

impl PlannedDiscovery {
    #[cfg(unix)]
    #[allow(clippy::too_many_arguments)]
    fn scan_group(
        &mut self,
        group: &Group,
        anchor_audit: &Path,
        explicit_worktrees: &BTreeSet<PathBuf>,
        explicit_targets: &BTreeSet<PathBuf>,
        explicit_worktree_ids: &BTreeSet<(u64, u64)>,
        explicit_target_ids: &BTreeSet<(u64, u64)>,
    ) -> Vec<(usize, Draft)> {
        let worktrees_path = group.common.join("worktrees");
        let records = match scan_registry(group, &worktrees_path) {
            Ok(records) => records,
            Err(failure) => {
                self.push_refusal(Some(group.common.clone()), failure);
                return Vec::new();
            }
        };

        let mut pending: Vec<(usize, Draft)> = Vec::new();
        for record in records {
            let index = self.entries.len();
            self.entries.push(Entry::new());
            let entry = &mut self.entries[index];
            match classify_admin(
                group,
                record,
                entry,
                explicit_worktrees,
                explicit_targets,
                explicit_worktree_ids,
                explicit_target_ids,
                anchor_audit,
            ) {
                Ok(AdminScan::Draft(draft)) => pending.push((index, *draft)),
                Ok(AdminScan::Hidden) => entry.visible = false,
                Ok(AdminScan::Skipped(reason, detail)) => {
                    entry.status = EntryStatus::Skipped(reason, detail);
                }
                Err(failure) => {
                    entry.status = if benign_skip(failure.reason) {
                        EntryStatus::Skipped(failure.reason, failure.detail)
                    } else {
                        EntryStatus::Refused(failure.reason, failure.detail)
                    };
                }
            }
        }
        pending
    }

    /// Reserve audit and sidecar names for the complete run before any write.
    /// Every explicit and discovered worktree/target participates, not only
    /// the repository group that produced the candidate.
    #[cfg(unix)]
    #[allow(clippy::too_many_arguments)]
    fn finalize(
        &mut self,
        drafts: Vec<(usize, Draft)>,
        inputs: &MaintenanceInputs,
        inputs_path: &Path,
        explicit_worktrees: &BTreeSet<PathBuf>,
        explicit_targets: &BTreeSet<PathBuf>,
        explicit_worktree_ids: &BTreeSet<(u64, u64)>,
        explicit_target_ids: &BTreeSet<(u64, u64)>,
    ) {
        let mut claimed_worktrees = explicit_worktree_ids.clone();
        let mut claimed_targets = explicit_target_ids.clone();
        let mut unique = Vec::with_capacity(drafts.len());
        for (entry, draft) in drafts {
            let duplicate = !claimed_worktrees
                .insert((draft.worktree_ident.dev, draft.worktree_ident.ino))
                || !claimed_targets.insert((draft.target_ident.dev, draft.target_ident.ino));
            if duplicate {
                self.entries[entry].status = EntryStatus::Skipped(
                    DiscoveryReason::DuplicateTarget,
                    format!(
                        "worktree {} or target {} is already maintained by another configured \
                         target",
                        draft.worktree.display(),
                        draft.target.display()
                    ),
                );
            } else {
                unique.push((entry, draft));
            }
        }

        for (_, draft) in &unique {
            self.evidence_directories.push(draft.worktree.clone());
            self.evidence_directories.push(draft.target.clone());
        }
        // Reservations see every discovered tree, including locked,
        // prunable, unbuilt, duplicate, or refused entries that never became a
        // candidate. This prevents an audit of one repository from landing
        // inside another discovered repository.
        let mut reservation = self.evidence_directories.clone();
        reservation.extend(explicit_worktrees.iter().cloned());
        reservation.extend(explicit_targets.iter().cloned());
        for entry in &self.entries {
            if let Some(worktree) = &entry.worktree {
                reservation.push(worktree.clone());
            }
            if let Some(target) = &entry.target {
                reservation.push(target.clone());
            }
        }
        reservation.sort();
        reservation.dedup();
        // Protect bounded trees even when we never made a draft. A path that
        // does not pass the inputs trust walk is not itself a trusted report
        // ancestor; the report writer separately checks its own entire path.
        let bounded_trees = reservation
            .iter()
            .filter(|directory| inputs::trusted_directory_allow_missing(directory).is_ok())
            .cloned()
            .collect::<Vec<_>>();
        let directory_ids = self.directory_identities(&bounded_trees);
        #[cfg(target_os = "macos")]
        {
            self.report_directories = bounded_trees;
        }

        let protected_files = planned_protected_files(inputs, inputs_path);
        #[cfg(target_os = "linux")]
        let mount_backing = std::cell::LazyCell::new(MountBacking::current);
        let mut accepted: Vec<(PathBuf, PathBuf)> = Vec::new();
        for (entry, draft) in unique {
            // Ordinary GC removes directories inside the target root. A
            // discovered target that contains a configured inputs, audit, or
            // evidence file would therefore delete a protected configured
            // file even though the derived audit itself is elsewhere.
            let target_identity = (draft.target_ident.dev, draft.target_ident.ino);
            #[cfg(target_os = "linux")]
            let mounts = match &*mount_backing {
                Ok(mounts) => mounts,
                Err(error) => {
                    self.entries[entry].status = EntryStatus::Refused(
                        DiscoveryReason::AuditUnavailable,
                        format!(
                            "cannot verify mount topology for {}: {error}",
                            draft.target.display()
                        ),
                    );
                    continue;
                }
            };
            if let Some(protected) = protected_files.iter().find(|protected| {
                target_contains_protected(
                    &draft.target,
                    target_identity,
                    protected,
                    #[cfg(target_os = "linux")]
                    mounts,
                )
            }) {
                self.entries[entry].status = EntryStatus::Refused(
                    DiscoveryReason::AuditCollision,
                    format!(
                        "discovered target {} contains configured path {}",
                        draft.target.display(),
                        protected.display()
                    ),
                );
                continue;
            }
            let (audit, sidecar) = match derive_audits(&draft.anchor_audit, &draft.target) {
                Ok(paths) => paths,
                Err(error) => {
                    self.entries[entry].status =
                        EntryStatus::Refused(DiscoveryReason::AuditUnavailable, error);
                    continue;
                }
            };
            let mut collision = None;
            for candidate in [&audit, &sidecar] {
                if reservation
                    .iter()
                    .any(|directory| candidate.starts_with(directory))
                    || directory_ids
                        .iter()
                        .any(|id| path_has_ancestor_identity(candidate, *id))
                {
                    collision = Some(format!(
                        "discovered audit {} is inside a configured worktree or target",
                        candidate.display()
                    ));
                    break;
                }
                if let Some(previous) =
                    accepted
                        .iter()
                        .find_map(|(previous_audit, previous_sidecar)| {
                            if aliases(candidate, previous_audit)
                                || aliases(candidate, previous_sidecar)
                            {
                                Some(previous_audit.clone())
                            } else {
                                None
                            }
                        })
                {
                    collision = Some(format!(
                        "discovered audit {} aliases {}",
                        candidate.display(),
                        previous.display()
                    ));
                    break;
                }
                if let Some(protected) = protected_files
                    .iter()
                    .find(|protected| aliases(candidate, protected))
                {
                    collision = Some(format!(
                        "discovered audit {} aliases configured path {}",
                        candidate.display(),
                        protected.display()
                    ));
                    break;
                }
            }
            if let Some(detail) = collision {
                self.entries[entry].status =
                    EntryStatus::Refused(DiscoveryReason::AuditCollision, detail);
                continue;
            }
            accepted.push((audit.clone(), sidecar.clone()));
            self.entries[entry].audit = Some(audit.clone());
            self.protected_audit_files.push(audit.clone());
            self.protected_files.push(audit.clone());
            self.protected_files.push(sidecar);
            self.candidates.push(Candidate {
                target: MaintenanceTarget {
                    worktree: draft.worktree,
                    target: draft.target,
                    cargo: draft.cargo,
                    audit,
                },
                entry,
                binding: draft.binding,
            });
        }
    }

    #[cfg(unix)]
    fn directory_identities(&self, directories: &[PathBuf]) -> Vec<(u64, u64)> {
        use std::os::unix::fs::MetadataExt as _;

        let mut identities = Vec::new();
        for directory in directories {
            let Ok(canonical) = inputs::trusted_directory(directory) else {
                continue;
            };
            if let Ok(metadata) = fs::symlink_metadata(&canonical) {
                identities.push((metadata.dev(), metadata.ino()));
            }
        }
        identities
    }
}

#[cfg(unix)]
fn scan_registry(group: &Group, worktrees_path: &Path) -> Result<Vec<AdminRecord>, Failure> {
    use std::os::fd::AsRawFd as _;

    let common = open_dir_path(&group.common)?;
    if check_directory(&group.common, &fstat_fd(common.as_raw_fd())?)? != group.common_ident {
        return Err(Failure::new(
            DiscoveryReason::LiveBindingMismatch,
            format!(
                "Git common directory {} changed before discovery",
                group.common.display()
            ),
        ));
    }
    let worktrees = match open_dir_at(common.as_raw_fd(), std::ffi::OsStr::new("worktrees")) {
        Ok(dir) => dir,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(Failure::new(
                DiscoveryReason::UnsafeAnchor,
                format!(
                    "cannot open {} without following links: {error}",
                    worktrees_path.display()
                ),
            ));
        }
    };
    let worktrees_ident = check_directory(worktrees_path, &fstat_fd(worktrees.as_raw_fd())?)?;
    let names = super::proof::read_directory_entries(worktrees.as_raw_fd()).map_err(|error| {
        Failure::new(
            DiscoveryReason::UnsafeGitRecord,
            format!("cannot read common Git worktree registry: {error}"),
        )
    })?;
    if names.len() > MAX_ADMIN_RECORDS {
        return Err(Failure::new(
            DiscoveryReason::TooManyRecords,
            format!(
                "{} contains {} registered worktrees, over the bound {MAX_ADMIN_RECORDS}",
                worktrees_path.display(),
                names.len()
            ),
        ));
    }
    Ok(names
        .into_iter()
        .map(|admin_name| AdminRecord {
            worktrees_ident,
            admin_name,
        })
        .collect())
}

#[cfg(unix)]
struct AdminRecord {
    worktrees_ident: DirIdentity,
    admin_name: OsString,
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn classify_admin(
    group: &Group,
    record: AdminRecord,
    entry: &mut Entry,
    explicit_worktrees: &BTreeSet<PathBuf>,
    explicit_targets: &BTreeSet<PathBuf>,
    explicit_worktree_ids: &BTreeSet<(u64, u64)>,
    explicit_target_ids: &BTreeSet<(u64, u64)>,
    anchor_audit: &Path,
) -> Result<AdminScan, Failure> {
    use std::os::fd::AsRawFd as _;

    let name = record.admin_name.as_os_str();
    if !valid_component(name) {
        return Err(Failure::new(
            DiscoveryReason::InvalidGitRecord,
            format!(
                "registered worktree name {:?} is not a single path component",
                name
            ),
        ));
    }
    let worktrees_path = group.common.join("worktrees");
    let common = open_dir_path(&group.common)?;
    if check_directory(&group.common, &fstat_fd(common.as_raw_fd())?)? != group.common_ident {
        return Err(Failure::new(
            DiscoveryReason::LiveBindingMismatch,
            format!(
                "Git common directory {} was replaced",
                group.common.display()
            ),
        ));
    }
    let worktrees = match open_dir_at(common.as_raw_fd(), std::ffi::OsStr::new("worktrees")) {
        Ok(dir) => dir,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(Failure::new(
                DiscoveryReason::Prunable,
                format!("{} disappeared", worktrees_path.display()),
            ));
        }
        Err(error) => {
            return Err(Failure::new(
                DiscoveryReason::UnsafeGitRecord,
                format!("cannot reopen {}: {error}", worktrees_path.display()),
            ));
        }
    };
    if check_directory(&worktrees_path, &fstat_fd(worktrees.as_raw_fd())?)?
        != record.worktrees_ident
    {
        return Err(Failure::new(
            DiscoveryReason::LiveBindingMismatch,
            format!("{} was replaced", worktrees_path.display()),
        ));
    }
    let admin = worktrees_path.join(name);
    let admin_fd = match open_dir_at(worktrees.as_raw_fd(), name) {
        Ok(dir) => dir,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(Failure::new(
                DiscoveryReason::Prunable,
                format!("admin record {} disappeared", admin.display()),
            ));
        }
        Err(error) => {
            return Err(Failure::new(
                DiscoveryReason::UnsafeGitRecord,
                format!(
                    "cannot open admin record {} without following links: {error}",
                    admin.display()
                ),
            ));
        }
    };
    let admin_ident = check_directory(&admin, &fstat_fd(admin_fd.as_raw_fd())?)?;

    let commondir_path = admin.join("commondir");
    let commondir = read_record(
        &admin_fd,
        std::ffi::OsStr::new("commondir"),
        &commondir_path,
        true,
    )?
    .expect("required record");
    let resolved_common =
        resolve_common_dir(&admin_fd, &admin, &commondir.bytes, "admin commondir")?;
    if resolved_common.path != group.common || resolved_common.identity != group.common_ident {
        return Err(Failure::new(
            DiscoveryReason::InvalidGitRecord,
            format!(
                "{} names common directory {} instead of {}",
                commondir_path.display(),
                resolved_common.path.display(),
                group.common.display()
            ),
        ));
    }

    let gitdir_path = admin.join("gitdir");
    let gitdir = read_record(
        &admin_fd,
        std::ffi::OsStr::new("gitdir"),
        &gitdir_path,
        true,
    )?
    .expect("required record");
    let worktree_dot_git = parse_admin_gitdir_record(&gitdir.bytes, "admin gitdir")?;
    let (worktree_path, dot_git_name) = split_file_path(&worktree_dot_git, "admin gitdir")?;
    if dot_git_name != std::ffi::OsStr::new(".git") {
        return Err(Failure::new(
            DiscoveryReason::InvalidGitRecord,
            format!(
                "{} does not name a worktree .git file",
                gitdir_path.display()
            ),
        ));
    }
    entry.worktree = Some(worktree_path.clone());
    let worktree_dir = match open_validated_dir(&worktree_path) {
        Ok(dir) => dir,
        Err(failure) if failure.reason == DiscoveryReason::Prunable => {
            return Ok(AdminScan::Skipped(
                DiscoveryReason::Prunable,
                format!("registered worktree {} is missing", worktree_path.display()),
            ));
        }
        Err(failure) => return Err(failure),
    };
    let worktree = worktree_dir.path.clone();
    let worktree_ident = worktree_dir.identity;

    let locked_path = admin.join("locked");
    if record_present(&admin_fd, std::ffi::OsStr::new("locked"), &locked_path)? {
        return Ok(AdminScan::Skipped(
            DiscoveryReason::Locked,
            format!("Git worktree {} is locked", worktree.display()),
        ));
    }

    let dot_git_path = worktree.join(".git");
    let dot_git = match read_record(
        &worktree_dir.file,
        std::ffi::OsStr::new(".git"),
        &dot_git_path,
        true,
    ) {
        Ok(record) => record.expect("required record"),
        Err(failure) if failure.reason == DiscoveryReason::Prunable => {
            return Ok(AdminScan::Skipped(
                DiscoveryReason::Prunable,
                format!("worktree .git {} is missing", dot_git_path.display()),
            ));
        }
        Err(failure) => return Err(failure),
    };
    let backref = parse_gitdir_record(&dot_git.bytes, "worktree .git")?;
    let backref_dir = match open_validated_dir(&backref) {
        Ok(dir) => dir,
        Err(failure) if failure.reason == DiscoveryReason::Prunable => {
            return Err(Failure::new(
                DiscoveryReason::LiveBindingMismatch,
                format!(
                    "worktree .git {} names missing admin record {}",
                    dot_git_path.display(),
                    backref.display()
                ),
            ));
        }
        Err(failure) => return Err(failure),
    };
    if backref_dir.identity != admin_ident || backref_dir.path != admin {
        return Err(Failure::new(
            DiscoveryReason::LiveBindingMismatch,
            format!(
                "worktree {} binds {} instead of registered admin record {}",
                worktree.display(),
                backref_dir.path.display(),
                admin.display()
            ),
        ));
    }

    // Explicit worktrees are the configured authority: silently omit the
    // registry duplicate so no canonical target object is reported twice.
    if explicit_worktree_ids.contains(&(worktree_ident.dev, worktree_ident.ino))
        || explicit_worktrees.contains(&worktree)
    {
        return Ok(AdminScan::Hidden);
    }

    let target_path = worktree.join("target");
    let target_dir = match open_dir_at(
        worktree_dir.file.as_raw_fd(),
        std::ffi::OsStr::new("target"),
    ) {
        Ok(dir) => dir,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            entry.target = Some(target_path);
            return Ok(AdminScan::Skipped(
                DiscoveryReason::Unbuilt,
                format!(
                    "{} has no built local Cargo target",
                    worktree.join("target").display()
                ),
            ));
        }
        Err(error) => {
            return Err(Failure::new(
                DiscoveryReason::UnsafePath,
                format!(
                    "target {} is not a symlink-free directory: {error}",
                    target_path.display()
                ),
            ));
        }
    };
    let target_ident = check_directory(&target_path, &fstat_fd(target_dir.as_raw_fd())?)?;
    match crate::roots::resolve_for_apply(std::slice::from_ref(&target_path)) {
        Ok(resolved) if resolved.targets.len() == 1 && resolved.targets[0] == target_path => {}
        Ok(_) => {
            return Err(Failure::new(
                DiscoveryReason::UnsafePath,
                format!(
                    "target {} resolved to an unexpected root",
                    target_path.display()
                ),
            ));
        }
        Err(_) => {
            entry.target = Some(target_path);
            return Ok(AdminScan::Skipped(
                DiscoveryReason::Unbuilt,
                format!(
                    "{} is not a tagged direct Cargo target",
                    worktree.join("target").display()
                ),
            ));
        }
    }
    entry.target = Some(target_path.clone());
    if explicit_target_ids.contains(&(target_ident.dev, target_ident.ino))
        || explicit_targets.contains(&target_path)
    {
        return Ok(AdminScan::Skipped(
            DiscoveryReason::DuplicateTarget,
            format!(
                "target {} is already explicitly configured",
                target_path.display()
            ),
        ));
    }

    Ok(AdminScan::Draft(Box::new(Draft {
        worktree: worktree.clone(),
        worktree_ident,
        target: target_path.clone(),
        target_ident,
        cargo: group.cargo.clone(),
        anchor_audit: anchor_audit.to_path_buf(),
        binding: Binding {
            common: group.common.clone(),
            common_ident: group.common_ident,
            worktrees: worktrees_path,
            worktrees_ident: record.worktrees_ident,
            admin_name: name.to_os_string(),
            admin,
            admin_ident,
            commondir_bytes: commondir.bytes,
            commondir_ident: commondir.identity,
            gitdir_bytes: gitdir.bytes,
            gitdir_ident: gitdir.identity,
            worktree,
            worktree_ident,
            dot_git_bytes: dot_git.bytes,
            dot_git_ident: dot_git.identity,
            target: target_path,
            target_ident,
        },
    })))
}

#[cfg(unix)]
fn derive_audits(anchor_audit: &Path, target: &Path) -> Result<(PathBuf, PathBuf), String> {
    use std::os::unix::ffi::OsStrExt as _;

    let parent = anchor_audit
        .parent()
        .ok_or_else(|| format!("configured audit {} has no parent", anchor_audit.display()))?;
    let parent = inputs::trusted_directory(parent).map_err(|error| {
        format!(
            "configured audit directory {} is not trusted: {error}",
            parent.display()
        )
    })?;
    let stem = anchor_audit
        .file_stem()
        .and_then(std::ffi::OsStr::to_str)
        .filter(|stem| !stem.is_empty())
        .unwrap_or("ferun");
    let digest = blake3::hash(target.as_os_str().as_bytes()).to_hex();
    let name = format!(
        "{stem}.discovered-{}.jsonl",
        &digest.as_str()[..AUDIT_DIGEST_HEX]
    );
    if name.len() > MAX_DERIVED_NAME_BYTES {
        return Err(format!(
            "derived audit name for {} exceeds {MAX_DERIVED_NAME_BYTES} bytes",
            target.display()
        ));
    }
    let audit = parent.join(&name);
    let canonical = inputs::trusted_path(&audit, true)
        .map_err(|error| format!("derived audit {} is not trusted: {error}", audit.display()))?;
    if canonical != audit {
        return Err(format!(
            "derived audit {} is aliased to {}",
            audit.display(),
            canonical.display()
        ));
    }
    let sidecar_name = format!("{name}.maintenance.jsonl");
    let sidecar = parent.join(&sidecar_name);
    let sidecar_canonical = inputs::trusted_path(&sidecar, true).map_err(|error| {
        format!(
            "derived maintenance evidence {} is not trusted: {error}",
            sidecar.display()
        )
    })?;
    if sidecar_canonical != sidecar {
        return Err(format!(
            "derived maintenance evidence {} is aliased to {}",
            sidecar.display(),
            sidecar_canonical.display()
        ));
    }
    Ok((audit, sidecar))
}

#[cfg(unix)]
fn planned_protected_files(inputs: &MaintenanceInputs, inputs_path: &Path) -> Vec<PathBuf> {
    let mut files = vec![canonical_or_self(inputs_path)];
    for target in &inputs.targets {
        files.push(target.audit.clone());
        let mut sidecar = target.audit.file_name().unwrap_or_default().to_os_string();
        sidecar.push(".maintenance.jsonl");
        if let Some(parent) = target.audit.parent() {
            files.push(parent.join(sidecar));
        }
    }
    files
}

#[cfg(unix)]
fn canonical_or_self(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Whether one configured inputs/audit/evidence file lives inside the anchored
/// discovered target directory. The target is already the trusted canonical
/// spelling and its identity was captured during discovery; the protected leaf
/// may still be absent, so resolve its existing prefix through the inputs trust
/// walk and fold aliases onto the held target identity.
#[cfg(unix)]
fn target_contains_protected(
    target: &Path,
    identity: (u64, u64),
    protected: &Path,
    #[cfg(target_os = "linux")] mounts: &MountBacking,
) -> bool {
    let resolved =
        inputs::trusted_path(protected, true).unwrap_or_else(|_| canonical_or_self(protected));
    let named_containment = resolved.starts_with(target)
        || path_has_ancestor_identity(&resolved, identity)
        || path_has_ancestor_identity(protected, identity);
    #[cfg(target_os = "linux")]
    {
        named_containment
            || mounts.contains_path(target, protected)
            || (resolved != protected && mounts.contains_path(target, &resolved))
    }
    #[cfg(not(target_os = "linux"))]
    named_containment
}

#[cfg(unix)]
fn aliases(left: &Path, right: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::MetadataExt as _;

    if left.as_os_str().as_bytes() == right.as_os_str().as_bytes() {
        return true;
    }
    // Two existing entries are aliases only when they are the exact same
    // inode; on a case-sensitive volume distinct spellings stay distinct.
    let left_meta = fs::symlink_metadata(left);
    let right_meta = fs::symlink_metadata(right);
    match (&left_meta, &right_meta) {
        (Ok(left), Ok(right)) => return (left.dev(), left.ino()) == (right.dev(), right.ino()),
        _ if [&left_meta, &right_meta].iter().any(|result| {
            result
                .as_ref()
                .is_err_and(|e| e.kind() != std::io::ErrorKind::NotFound)
        }) =>
        {
            return true;
        }
        _ => {}
    }
    // At least one entry is missing. Use the actual parents, not their
    // spellings, before applying the fail-closed basename folding rules.
    let (Some(left_id), Some(right_id)) = (parent_identity(left), parent_identity(right)) else {
        // An unresolvable parent is ambiguous for reservation purposes.
        return true;
    };
    if left_id != right_id {
        return false;
    }
    let (Some(left_name), Some(right_name)) = (left.file_name(), right.file_name()) else {
        return true;
    };
    if left_name == right_name {
        return true;
    }
    // Do not approximate Unicode folding with ASCII-only rules. A missing
    // non-ASCII name on the same parent is ambiguous and must fail closed.
    let ascii = |name: &std::ffi::OsStr| {
        name.to_str()
            .is_some_and(|name| name.is_ascii() && !name.is_empty())
    };
    if !ascii(left_name) || !ascii(right_name) {
        return true;
    }
    left_name
        .to_str()
        .unwrap()
        .eq_ignore_ascii_case(right_name.to_str().unwrap())
}

#[cfg(unix)]
fn parent_identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;

    let metadata = fs::metadata(path.parent()?).ok()?;
    metadata
        .is_dir()
        .then_some((metadata.dev(), metadata.ino()))
}

#[cfg(unix)]
fn resolve_anchor(target: &MaintenanceTarget) -> Result<Option<Anchor>, Failure> {
    use std::os::fd::AsRawFd as _;

    // The configured worktree is owner-controlled and already passed the
    // inputs trust walk, including any platform alias the user spelled. The
    // canonical trusted directory is the authority; every path taken from a
    // Git record is still traversed below without following aliases.
    let configured = match fs::symlink_metadata(&target.worktree) {
        Ok(_) => inputs::trusted_directory(&target.worktree).map_err(|error| {
            Failure::new(
                DiscoveryReason::UnsafeAnchor,
                format!(
                    "configured worktree {} is not trusted: {error}",
                    target.worktree.display()
                ),
            )
        })?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(Failure::new(
                DiscoveryReason::UnsafeAnchor,
                format!(
                    "cannot inspect configured worktree {}: {error}",
                    target.worktree.display()
                ),
            ));
        }
    };
    let worktree_file = open_dir_path(&configured)?;
    let worktree = OpenedDir {
        identity: check_directory(&configured, &fstat_fd(worktree_file.as_raw_fd())?)?,
        file: worktree_file,
        path: configured,
    };
    let dot_git_path = worktree.path.join(".git");
    let dot_git_stat = match fstatat(worktree.file.as_raw_fd(), std::ffi::OsStr::new(".git")) {
        Ok(stat) => stat,
        Err(failure) if failure.reason == DiscoveryReason::InvalidGitRecord => return Ok(None),
        Err(failure) => return Err(failure),
    };
    let common = if stat_is_dir(&dot_git_stat) {
        let git_dir = open_dir_at(worktree.file.as_raw_fd(), std::ffi::OsStr::new(".git"))
            .map_err(|error| {
                Failure::new(
                    DiscoveryReason::UnsafeAnchor,
                    format!(
                        "cannot open {} without following links: {error}",
                        dot_git_path.display()
                    ),
                )
            })?;
        let identity = check_directory(&dot_git_path, &fstat_fd(git_dir.as_raw_fd())?)?;
        let git_dir = OpenedDir {
            file: git_dir,
            path: dot_git_path,
            identity,
        };
        let commondir = read_record(
            &git_dir.file,
            std::ffi::OsStr::new("commondir"),
            &git_dir.path.join("commondir"),
            false,
        )?;
        match commondir {
            Some(record) => resolve_common_dir(
                &git_dir.file,
                &git_dir.path,
                &record.bytes,
                "anchor commondir",
            )?,
            None => git_dir,
        }
    } else if stat_is_file(&dot_git_stat) {
        let dot_git = read_record(
            &worktree.file,
            std::ffi::OsStr::new(".git"),
            &dot_git_path,
            true,
        )?
        .expect("required record");
        let admin_path = parse_gitdir_record(&dot_git.bytes, "configured worktree .git")?;
        let admin = open_validated_dir(&admin_path)
            .map_err(|failure| Failure::new(DiscoveryReason::UnsafeAnchor, failure.detail))?;
        let commondir = read_record(
            &admin.file,
            std::ffi::OsStr::new("commondir"),
            &admin.path.join("commondir"),
            true,
        )?
        .expect("required record");
        let common = resolve_common_dir(
            &admin.file,
            &admin.path,
            &commondir.bytes,
            "configured commondir",
        )?;
        let expected_parent = common.path.join("worktrees");
        if admin.path.parent() != Some(expected_parent.as_path()) {
            return Err(Failure::new(
                DiscoveryReason::UnsafeAnchor,
                format!(
                    "configured Git directory {} is not registered beneath {}",
                    admin.path.display(),
                    expected_parent.display()
                ),
            ));
        }
        let backref = read_record(
            &admin.file,
            std::ffi::OsStr::new("gitdir"),
            &admin.path.join("gitdir"),
            true,
        )?
        .expect("required record");
        let backref = parse_admin_gitdir_record(&backref.bytes, "configured admin gitdir")?;
        let (backref_parent, backref_name) = split_file_path(&backref, "configured admin gitdir")?;
        if backref_name != std::ffi::OsStr::new(".git") {
            return Err(Failure::new(
                DiscoveryReason::UnsafeAnchor,
                format!(
                    "configured admin gitdir {} does not name a worktree .git file",
                    backref.display()
                ),
            ));
        }
        let worktree_dir = open_validated_dir(&backref_parent)
            .map_err(|failure| Failure::new(DiscoveryReason::UnsafeAnchor, failure.detail))?;
        if worktree_dir.identity != worktree.identity || worktree_dir.path != worktree.path {
            return Err(Failure::new(
                DiscoveryReason::UnsafeAnchor,
                format!(
                    "configured admin gitdir {} does not bind this exact worktree",
                    backref.display()
                ),
            ));
        }
        let rebound = read_record(
            &worktree_dir.file,
            std::ffi::OsStr::new(".git"),
            &backref,
            true,
        )?
        .expect("required record");
        if rebound.identity != dot_git.identity {
            return Err(Failure::new(
                DiscoveryReason::UnsafeAnchor,
                format!(
                    "configured worktree .git {} changed while its admin record was read",
                    dot_git_path.display()
                ),
            ));
        }
        common
    } else if stat_is_symlink(&dot_git_stat) {
        return Err(Failure::new(
            DiscoveryReason::UnsafeAnchor,
            format!("{} is a symlink", dot_git_path.display()),
        ));
    } else {
        return Err(Failure::new(
            DiscoveryReason::UnsafeAnchor,
            format!(
                "{} is not a Git directory or pointer file",
                dot_git_path.display()
            ),
        ));
    };
    finish_anchor(common)
}

#[cfg(unix)]
fn finish_anchor(common: OpenedDir) -> Result<Option<Anchor>, Failure> {
    let reopened = open_validated_dir(&common.path)
        .map_err(|failure| Failure::new(DiscoveryReason::UnsafeAnchor, failure.detail))?;
    if reopened.identity != common.identity {
        return Err(Failure::new(
            DiscoveryReason::LiveBindingMismatch,
            format!(
                "Git common directory {} changed while verifying the anchor",
                common.path.display()
            ),
        ));
    }
    Ok(Some(Anchor {
        common: reopened.path,
        common_ident: reopened.identity,
    }))
}

#[cfg(unix)]
impl Candidate {
    /// Re-establish the complete registered binding through fresh anchored
    /// descriptors. A worktree/target that is simply gone is a benign
    /// skip; any changed identity or record is a refusal.
    pub(super) fn recheck(&self) -> Recheck {
        match recheck_binding(&self.binding) {
            Ok(()) => Recheck::Valid,
            Err(failure) => {
                if benign_skip(failure.reason) {
                    Recheck::Skip {
                        reason: failure.reason,
                        detail: failure.detail,
                    }
                } else {
                    Recheck::Refuse {
                        reason: failure.reason,
                        detail: failure.detail,
                    }
                }
            }
        }
    }
}

#[cfg(unix)]
fn recheck_binding(binding: &Binding) -> Result<(), Failure> {
    use std::os::fd::AsRawFd as _;

    let common = match open_validated_dir(&binding.common) {
        Ok(dir) => dir,
        Err(failure) if failure.reason == DiscoveryReason::Prunable => {
            return Err(Failure::new(
                DiscoveryReason::Disappeared,
                format!(
                    "Git common directory {} disappeared",
                    binding.common.display()
                ),
            ));
        }
        Err(failure) => return Err(failure),
    };
    if common.identity != binding.common_ident || common.path != binding.common {
        return Err(Failure::new(
            DiscoveryReason::LiveBindingMismatch,
            format!(
                "Git common directory {} was replaced",
                binding.common.display()
            ),
        ));
    }
    let worktrees = match open_dir_at(common.file.as_raw_fd(), std::ffi::OsStr::new("worktrees")) {
        Ok(dir) => dir,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(Failure::new(
                DiscoveryReason::Prunable,
                format!("{} disappeared", binding.worktrees.display()),
            ));
        }
        Err(error) => {
            return Err(Failure::new(
                DiscoveryReason::LiveBindingMismatch,
                format!("cannot reopen {}: {error}", binding.worktrees.display()),
            ));
        }
    };
    if check_directory(&binding.worktrees, &fstat_fd(worktrees.as_raw_fd())?)?
        != binding.worktrees_ident
    {
        return Err(Failure::new(
            DiscoveryReason::LiveBindingMismatch,
            format!("{} was replaced", binding.worktrees.display()),
        ));
    }
    let admin_fd = match open_dir_at(worktrees.as_raw_fd(), &binding.admin_name) {
        Ok(dir) => dir,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(Failure::new(
                DiscoveryReason::Prunable,
                format!("admin record {} disappeared", binding.admin.display()),
            ));
        }
        Err(error) => {
            return Err(Failure::new(
                DiscoveryReason::LiveBindingMismatch,
                format!(
                    "cannot reopen admin record {}: {error}",
                    binding.admin.display()
                ),
            ));
        }
    };
    let admin_ident = check_directory(&binding.admin, &fstat_fd(admin_fd.as_raw_fd())?)?;
    if admin_ident != binding.admin_ident {
        return Err(Failure::new(
            DiscoveryReason::LiveBindingMismatch,
            format!("admin record {} was replaced", binding.admin.display()),
        ));
    }
    let commondir = read_record(
        &admin_fd,
        std::ffi::OsStr::new("commondir"),
        &binding.admin.join("commondir"),
        true,
    )?
    .expect("required record");
    if commondir.bytes != binding.commondir_bytes || commondir.identity != binding.commondir_ident {
        return Err(Failure::new(
            DiscoveryReason::LiveBindingMismatch,
            format!(
                "admin commondir {} changed",
                binding.admin.join("commondir").display()
            ),
        ));
    }
    let resolved_common = resolve_common_dir(
        &admin_fd,
        &binding.admin,
        &commondir.bytes,
        "admin commondir",
    )?;
    if resolved_common.path != binding.common || resolved_common.identity != binding.common_ident {
        return Err(Failure::new(
            DiscoveryReason::LiveBindingMismatch,
            format!(
                "admin commondir {} no longer names {}",
                binding.admin.join("commondir").display(),
                binding.common.display()
            ),
        ));
    }
    let gitdir = read_record(
        &admin_fd,
        std::ffi::OsStr::new("gitdir"),
        &binding.admin.join("gitdir"),
        true,
    )?
    .expect("required record");
    if gitdir.bytes != binding.gitdir_bytes || gitdir.identity != binding.gitdir_ident {
        return Err(Failure::new(
            DiscoveryReason::LiveBindingMismatch,
            format!(
                "admin gitdir {} changed",
                binding.admin.join("gitdir").display()
            ),
        ));
    }
    if record_present(
        &admin_fd,
        std::ffi::OsStr::new("locked"),
        &binding.admin.join("locked"),
    )? {
        return Err(Failure::new(
            DiscoveryReason::Locked,
            format!("Git worktree {} became locked", binding.worktree.display()),
        ));
    }
    let worktree_dot_git = parse_admin_gitdir_record(&gitdir.bytes, "admin gitdir")?;
    let (worktree_path, dot_git_name) = split_file_path(&worktree_dot_git, "admin gitdir")?;
    if dot_git_name != std::ffi::OsStr::new(".git") {
        return Err(Failure::new(
            DiscoveryReason::LiveBindingMismatch,
            format!(
                "admin gitdir {} does not name a worktree .git file",
                binding.admin.join("gitdir").display()
            ),
        ));
    }
    let worktree = match open_validated_dir(&worktree_path) {
        Ok(dir) => dir,
        Err(failure) if failure.reason == DiscoveryReason::Prunable => {
            return Err(Failure::new(
                DiscoveryReason::Disappeared,
                format!(
                    "worktree {} disappeared before use",
                    binding.worktree.display()
                ),
            ));
        }
        Err(failure) => return Err(failure),
    };
    if worktree.identity != binding.worktree_ident || worktree.path != binding.worktree {
        return Err(Failure::new(
            DiscoveryReason::LiveBindingMismatch,
            format!("worktree {} was replaced", binding.worktree.display()),
        ));
    }
    let dot_git = match read_record(
        &worktree.file,
        std::ffi::OsStr::new(".git"),
        &binding.worktree.join(".git"),
        true,
    ) {
        Ok(record) => record.expect("required record"),
        Err(failure) if failure.reason == DiscoveryReason::Prunable => {
            return Err(Failure::new(
                DiscoveryReason::Disappeared,
                format!(
                    "worktree .git {} disappeared",
                    binding.worktree.join(".git").display()
                ),
            ));
        }
        Err(failure) => return Err(failure),
    };
    if dot_git.bytes != binding.dot_git_bytes || dot_git.identity != binding.dot_git_ident {
        return Err(Failure::new(
            DiscoveryReason::LiveBindingMismatch,
            format!(
                "worktree .git {} changed",
                binding.worktree.join(".git").display()
            ),
        ));
    }
    let backref = parse_gitdir_record(&dot_git.bytes, "worktree .git")?;
    let backref_dir = match open_validated_dir(&backref) {
        Ok(dir) => dir,
        Err(failure) if failure.reason == DiscoveryReason::Prunable => {
            return Err(Failure::new(
                DiscoveryReason::LiveBindingMismatch,
                format!(
                    "worktree .git {} names missing admin record {}",
                    binding.worktree.join(".git").display(),
                    backref.display()
                ),
            ));
        }
        Err(failure) => return Err(failure),
    };
    if backref_dir.identity != binding.admin_ident || backref_dir.path != binding.admin {
        return Err(Failure::new(
            DiscoveryReason::LiveBindingMismatch,
            format!(
                "worktree .git {} no longer binds {}",
                binding.worktree.join(".git").display(),
                binding.admin.display()
            ),
        ));
    }
    let target = match open_dir_at(worktree.file.as_raw_fd(), std::ffi::OsStr::new("target")) {
        Ok(dir) => dir,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(Failure::new(
                DiscoveryReason::Disappeared,
                format!("target {} disappeared before use", binding.target.display()),
            ));
        }
        Err(error) => {
            return Err(Failure::new(
                DiscoveryReason::UnsafePath,
                format!(
                    "cannot reopen target {} without following links: {error}",
                    binding.target.display()
                ),
            ));
        }
    };
    let target_ident = check_directory(&binding.target, &fstat_fd(target.as_raw_fd())?)?;
    if target_ident != binding.target_ident {
        // A different trusted target identity is stale admission, not a trust
        // violation: skip this entry rather than write through the old entry.
        // An unsafe replacement (owner/mode/ACL) already refused above.
        return Err(Failure::new(
            DiscoveryReason::Disappeared,
            format!(
                "target {} changed after admission; skipping this entry",
                binding.target.display()
            ),
        ));
    }
    Ok(())
}

// ---- Unix record and descriptor helpers ---------------------------------

#[cfg(unix)]
fn read_record(
    dir: &fs::File,
    name: &std::ffi::OsStr,
    path: &Path,
    required: bool,
) -> Result<Option<Record>, Failure> {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;

    let file = match open_file_at(dir.as_raw_fd(), name) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !required => {
            return Ok(None);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(Failure::new(
                DiscoveryReason::Prunable,
                format!("Git record {} is missing", path.display()),
            ));
        }
        Err(error) => {
            return Err(Failure::new(
                DiscoveryReason::UnsafeGitRecord,
                format!(
                    "cannot open Git record {} without following links: {error}",
                    path.display()
                ),
            ));
        }
    };
    let before = stat_identity(&fstat_fd(file.as_raw_fd())?);
    check_record_file(path, &before)?;
    let named = stat_identity(&fstatat(dir.as_raw_fd(), name)?);
    if named != before {
        return Err(Failure::new(
            DiscoveryReason::InvalidGitRecord,
            format!(
                "Git record {} was replaced before it was read",
                path.display()
            ),
        ));
    }
    let mut bytes = Vec::new();
    (&file)
        .take(MAX_GIT_RECORD_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            Failure::new(
                DiscoveryReason::UnsafeGitRecord,
                format!("cannot read Git record {}: {error}", path.display()),
            )
        })?;
    if bytes.len() as u64 > MAX_GIT_RECORD_BYTES {
        return Err(Failure::new(
            DiscoveryReason::GitRecordTooLarge,
            format!(
                "Git record {} is larger than {MAX_GIT_RECORD_BYTES} bytes",
                path.display()
            ),
        ));
    }
    let after = stat_identity(&fstat_fd(file.as_raw_fd())?);
    let current = stat_identity(&fstatat(dir.as_raw_fd(), name)?);
    if after != before || current != before || bytes.len() as u64 != after.size {
        return Err(Failure::new(
            DiscoveryReason::InvalidGitRecord,
            format!("Git record {} changed while it was read", path.display()),
        ));
    }
    Ok(Some(Record {
        bytes,
        identity: before,
    }))
}

#[cfg(unix)]
fn record_present(dir: &fs::File, name: &std::ffi::OsStr, path: &Path) -> Result<bool, Failure> {
    use std::os::fd::AsRawFd as _;

    let file = match open_file_at(dir.as_raw_fd(), name) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(Failure::new(
                DiscoveryReason::UnsafeGitRecord,
                format!(
                    "cannot open Git marker {} without following links: {error}",
                    path.display()
                ),
            ));
        }
    };
    let before = stat_identity(&fstat_fd(file.as_raw_fd())?);
    check_record_file(path, &before)?;
    let named = stat_identity(&fstatat(dir.as_raw_fd(), name)?);
    if named != before {
        return Err(Failure::new(
            DiscoveryReason::InvalidGitRecord,
            format!("Git marker {} was replaced while inspected", path.display()),
        ));
    }
    Ok(true)
}

#[cfg(unix)]
fn check_record_file(path: &Path, identity: &FileIdentity) -> Result<(), Failure> {
    if (identity.mode & S_IFMT_BITS) != S_IFREG_BITS
        || identity.nlink != 1
        || identity.uid != unsafe { libc::geteuid() }
        || identity.mode & 0o022 != 0
    {
        return Err(Failure::new(
            DiscoveryReason::UnsafeGitRecord,
            format!(
                "{} must be a regular, singly-linked owner file not writable by group or others",
                path.display()
            ),
        ));
    }
    inputs::check_acl(path).map_err(|error| {
        Failure::new(
            DiscoveryReason::UnsafeGitRecord,
            format!("{} has an untrusted ACL: {error}", path.display()),
        )
    })
}

#[cfg(unix)]
fn single_record_line<'a>(bytes: &'a [u8], role: &str) -> Result<&'a str, Failure> {
    let text = std::str::from_utf8(bytes).map_err(|_| {
        Failure::new(
            DiscoveryReason::InvalidGitRecord,
            format!("{role} is not valid UTF-8"),
        )
    })?;
    let line = text.strip_suffix('\n').ok_or_else(|| {
        Failure::new(
            DiscoveryReason::InvalidGitRecord,
            format!("{role} does not end with exactly one newline"),
        )
    })?;
    if line.contains('\n') || line.contains('\r') {
        return Err(Failure::new(
            DiscoveryReason::InvalidGitRecord,
            format!("{role} must be one line"),
        ));
    }
    Ok(line)
}

/// Strict `gitdir: <absolute normalized UTF-8 path>\n` worktree pointer.
#[cfg(unix)]
fn parse_gitdir_record(bytes: &[u8], role: &str) -> Result<PathBuf, Failure> {
    let line = single_record_line(bytes, role)?;
    let raw = line.strip_prefix("gitdir: ").ok_or_else(|| {
        Failure::new(
            DiscoveryReason::InvalidGitRecord,
            format!("{role} does not start with `gitdir: `"),
        )
    })?;
    validated_absolute(raw, role)
}

/// Strict bare `<absolute normalized UTF-8 path>\n` admin `gitdir` record.
/// Git stores the registered worktree pointer in the admin directory as a
/// plain path (the `gitdir:` prefix appears only in the worktree's `.git`
/// pointer file).
#[cfg(unix)]
fn parse_admin_gitdir_record(bytes: &[u8], role: &str) -> Result<PathBuf, Failure> {
    let line = single_record_line(bytes, role)?;
    validated_absolute(line, role)
}

/// Strict one-line `commondir` record. Git writes a relative record such as
/// `../..`; absolute records are used when the common directory is separate.
#[cfg(unix)]
fn validated_absolute(raw: &str, role: &str) -> Result<PathBuf, Failure> {
    use std::path::Component;

    let path = Path::new(raw);
    let invalid = || {
        Failure::new(
            DiscoveryReason::InvalidGitRecord,
            format!("{role} path {raw:?} is not an absolute normalized UTF-8 path"),
        )
    };
    if !path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::CurDir | Component::Prefix(_)
            )
        })
    {
        return Err(invalid());
    }
    if raw.len() > 1 && (raw.ends_with('/') || raw.contains("//")) {
        return Err(invalid());
    }
    Ok(path.to_path_buf())
}

#[cfg(unix)]
fn valid_component(name: &std::ffi::OsStr) -> bool {
    use std::os::unix::ffi::OsStrExt as _;

    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes != b"."
        && bytes != b".."
        && !bytes.contains(&b'/')
        && !bytes.contains(&0)
}

#[cfg(unix)]
fn open_dir_path(path: &Path) -> Result<fs::File, Failure> {
    use std::os::fd::FromRawFd as _;
    use std::os::unix::ffi::OsStrExt as _;

    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        Failure::new(
            DiscoveryReason::UnsafePath,
            format!("{} contains NUL", path.display()),
        )
    })?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let error = std::io::Error::last_os_error();
        let reason = if error.kind() == std::io::ErrorKind::NotFound {
            DiscoveryReason::Prunable
        } else {
            DiscoveryReason::UnsafePath
        };
        return Err(Failure::new(
            reason,
            format!(
                "cannot open {} without following links: {error}",
                path.display()
            ),
        ));
    }
    Ok(unsafe { fs::File::from_raw_fd(fd) })
}

#[cfg(unix)]
fn open_dir_at(dir: std::os::fd::RawFd, name: &std::ffi::OsStr) -> std::io::Result<fs::File> {
    use std::os::fd::FromRawFd as _;

    let c_name = cstring(name)?;
    let fd = unsafe {
        libc::openat(
            dir,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(unsafe { fs::File::from_raw_fd(fd) })
    }
}

#[cfg(unix)]
fn open_file_at(dir: std::os::fd::RawFd, name: &std::ffi::OsStr) -> std::io::Result<fs::File> {
    use std::os::fd::FromRawFd as _;

    let c_name = cstring(name)?;
    let fd = unsafe {
        libc::openat(
            dir,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(unsafe { fs::File::from_raw_fd(fd) })
    }
}

#[cfg(unix)]
fn cstring(name: &std::ffi::OsStr) -> std::io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt as _;

    std::ffi::CString::new(name.as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path name contains NUL")
    })
}

#[cfg(unix)]
fn fstat_fd(fd: std::os::fd::RawFd) -> Result<libc::stat, Failure> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
        return Err(Failure::new(
            DiscoveryReason::UnsafeGitRecord,
            format!(
                "cannot fstat held descriptor: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    Ok(unsafe { stat.assume_init() })
}

#[cfg(unix)]
fn fstatat(dir: std::os::fd::RawFd, name: &std::ffi::OsStr) -> Result<libc::stat, Failure> {
    let c_name = cstring(name)
        .map_err(|error| Failure::new(DiscoveryReason::InvalidGitRecord, error.to_string()))?;
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe {
        libc::fstatat(
            dir,
            c_name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(Failure::new(
            DiscoveryReason::InvalidGitRecord,
            format!(
                "cannot re-inspect held entry {:?}: {}",
                name,
                std::io::Error::last_os_error()
            ),
        ));
    }
    Ok(unsafe { stat.assume_init() })
}

#[cfg(all(unix, target_os = "macos"))]
const S_IFMT_BITS: u32 = libc::S_IFMT as u32;
#[cfg(all(unix, target_os = "macos"))]
const S_IFREG_BITS: u32 = libc::S_IFREG as u32;
#[cfg(all(unix, target_os = "macos"))]
const S_IFDIR_BITS: u32 = libc::S_IFDIR as u32;
#[cfg(all(unix, target_os = "macos"))]
const S_IFLNK_BITS: u32 = libc::S_IFLNK as u32;
#[cfg(all(unix, target_os = "macos"))]
const S_ISVTX_BIT: u32 = libc::S_ISVTX as u32;
#[cfg(all(unix, not(target_os = "macos")))]
const S_IFMT_BITS: u32 = libc::S_IFMT;
#[cfg(all(unix, not(target_os = "macos")))]
const S_IFREG_BITS: u32 = libc::S_IFREG;
#[cfg(all(unix, not(target_os = "macos")))]
const S_IFDIR_BITS: u32 = libc::S_IFDIR;
#[cfg(all(unix, not(target_os = "macos")))]
const S_IFLNK_BITS: u32 = libc::S_IFLNK;
#[cfg(all(unix, not(target_os = "macos")))]
const S_ISVTX_BIT: u32 = libc::S_ISVTX;

#[cfg(unix)]
fn stat_identity(stat: &libc::stat) -> FileIdentity {
    FileIdentity {
        dev: stat_dev(stat),
        ino: stat_ino(stat),
        uid: stat_uid(stat),
        mode: stat_mode(stat),
        nlink: stat_nlink(stat),
        size: stat_size(stat),
        mtime_ns: i128::from(stat.st_mtime) * 1_000_000_000 + i128::from(stat.st_mtime_nsec),
        ctime_ns: i128::from(stat.st_ctime) * 1_000_000_000 + i128::from(stat.st_ctime_nsec),
    }
}

#[cfg(all(unix, target_os = "macos"))]
fn stat_dev(stat: &libc::stat) -> u64 {
    stat.st_dev as u64
}
#[cfg(all(unix, not(target_os = "macos")))]
fn stat_dev(stat: &libc::stat) -> u64 {
    stat.st_dev
}

#[cfg(unix)]
fn stat_ino(stat: &libc::stat) -> u64 {
    stat.st_ino
}

#[cfg(unix)]
fn stat_uid(stat: &libc::stat) -> u32 {
    stat.st_uid
}

#[cfg(all(unix, target_os = "macos"))]
fn stat_mode(stat: &libc::stat) -> u32 {
    stat.st_mode as u32
}
#[cfg(all(unix, not(target_os = "macos")))]
fn stat_mode(stat: &libc::stat) -> u32 {
    stat.st_mode
}

#[cfg(all(unix, target_os = "macos"))]
fn stat_nlink(stat: &libc::stat) -> u64 {
    u64::from(stat.st_nlink)
}
#[cfg(all(unix, not(target_os = "macos")))]
fn stat_nlink(stat: &libc::stat) -> u64 {
    stat.st_nlink
}

#[cfg(unix)]
fn stat_size(stat: &libc::stat) -> u64 {
    if stat.st_size < 0 {
        0
    } else {
        stat.st_size as u64
    }
}

#[cfg(unix)]
fn stat_is_dir(stat: &libc::stat) -> bool {
    (stat_mode(stat) & S_IFMT_BITS) == S_IFDIR_BITS
}

#[cfg(unix)]
fn check_directory(path: &Path, stat: &libc::stat) -> Result<DirIdentity, Failure> {
    if !stat_is_dir(stat) {
        return Err(Failure::new(
            DiscoveryReason::UnsafePath,
            format!("{} is not a directory", path.display()),
        ));
    }
    let uid = unsafe { libc::geteuid() };
    let mode = stat_mode(stat);
    let sticky = stat_uid(stat) == 0 && mode & S_ISVTX_BIT != 0;
    if (stat_uid(stat) != uid && stat_uid(stat) != 0) || (mode & 0o022 != 0 && !sticky) {
        return Err(Failure::new(
            DiscoveryReason::UnsafePath,
            format!(
                "{} is not owned by the effective user/root or is group/other writable",
                path.display()
            ),
        ));
    }
    inputs::check_acl(path).map_err(|error| {
        Failure::new(
            DiscoveryReason::UnsafePath,
            format!("{} has an untrusted ACL: {error}", path.display()),
        )
    })?;
    Ok(DirIdentity {
        dev: stat_dev(stat),
        ino: stat_ino(stat),
    })
}

/// One directory opened and validated without following any symlink component.
#[cfg(unix)]
struct OpenedDir {
    file: fs::File,
    path: PathBuf,
    identity: DirIdentity,
}

/// Open an absolute directory path from `/` one no-follow component at a
/// time. Every intermediate directory gets the same owner/mode/ACL check the
/// inputs trust walk applies, but a symlink component is refused rather than
/// canonicalized away. `..` is resolved as the kernel parent of the currently
/// held directory, never through a pathname alias.
#[cfg(unix)]
fn open_validated_dir(path: &Path) -> Result<OpenedDir, Failure> {
    use std::os::fd::AsRawFd as _;
    use std::path::Component;

    if !path.is_absolute() {
        return Err(Failure::new(
            DiscoveryReason::InvalidGitRecord,
            format!("directory {} is not absolute", path.display()),
        ));
    }
    let mut file = open_dir_path(Path::new("/"))?;
    let mut current = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                if !current.pop() {
                    return Err(Failure::new(
                        DiscoveryReason::InvalidGitRecord,
                        format!("directory {} escapes the filesystem root", path.display()),
                    ));
                }
                file =
                    open_dir_at(file.as_raw_fd(), std::ffi::OsStr::new("..")).map_err(|error| {
                        Failure::new(
                            DiscoveryReason::UnsafePath,
                            format!(
                                "cannot traverse parent of {} without following links: {error}",
                                current.display()
                            ),
                        )
                    })?;
                check_directory(&current, &fstat_fd(file.as_raw_fd())?)?;
            }
            Component::Normal(name) => {
                current.push(name);
                file = match open_dir_at(file.as_raw_fd(), name) {
                    Ok(child) => child,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        return Err(Failure::new(
                            DiscoveryReason::Prunable,
                            format!("directory {} is missing", current.display()),
                        ));
                    }
                    Err(error) => {
                        return Err(Failure::new(
                            DiscoveryReason::UnsafePath,
                            format!(
                                "directory {} is not a symlink-free directory: {error}",
                                current.display()
                            ),
                        ));
                    }
                };
                check_directory(&current, &fstat_fd(file.as_raw_fd())?)?;
            }
            Component::Prefix(_) => {
                return Err(Failure::new(
                    DiscoveryReason::InvalidGitRecord,
                    format!("directory {} has an unsupported prefix", path.display()),
                ));
            }
        }
    }
    let identity = check_directory(&current, &fstat_fd(file.as_raw_fd())?)?;
    Ok(OpenedDir {
        file,
        path: current,
        identity,
    })
}

/// Resolve a strict one-line `commondir` record from an already-held directory
/// descriptor. Relative records are walked component by component with
/// `openat`; a symlink component is refused instead of canonicalized.
#[cfg(unix)]
fn resolve_common_dir(
    base: &fs::File,
    base_path: &Path,
    bytes: &[u8],
    role: &str,
) -> Result<OpenedDir, Failure> {
    use std::os::fd::AsRawFd as _;
    use std::path::Component;

    let line = single_record_line(bytes, role)?;
    if line.is_empty() {
        return Err(Failure::new(
            DiscoveryReason::InvalidGitRecord,
            format!("{role} is empty"),
        ));
    }
    let raw = Path::new(line);
    if raw.is_absolute() {
        return open_validated_dir(raw);
    }
    let mut file = base.try_clone().map_err(|error| {
        Failure::new(
            DiscoveryReason::UnsafeGitRecord,
            format!("cannot duplicate held directory for {role}: {error}"),
        )
    })?;
    let mut current = base_path.to_path_buf();
    for component in raw.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !current.pop() {
                    return Err(Failure::new(
                        DiscoveryReason::InvalidGitRecord,
                        format!("{role} escapes the filesystem root"),
                    ));
                }
                file =
                    open_dir_at(file.as_raw_fd(), std::ffi::OsStr::new("..")).map_err(|error| {
                        Failure::new(
                            DiscoveryReason::InvalidGitRecord,
                            format!("cannot traverse {role} parent: {error}"),
                        )
                    })?;
                check_directory(&current, &fstat_fd(file.as_raw_fd())?)?;
            }
            Component::Normal(name) => {
                current.push(name);
                file = match open_dir_at(file.as_raw_fd(), name) {
                    Ok(child) => child,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        return Err(Failure::new(
                            DiscoveryReason::InvalidGitRecord,
                            format!("{role} directory {} is missing", current.display()),
                        ));
                    }
                    Err(error) => {
                        return Err(Failure::new(
                            DiscoveryReason::UnsafeGitRecord,
                            format!(
                                "{role} component {} is not symlink-free: {error}",
                                current.display()
                            ),
                        ));
                    }
                };
                check_directory(&current, &fstat_fd(file.as_raw_fd())?)?;
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(Failure::new(
                    DiscoveryReason::InvalidGitRecord,
                    format!("{role} is not a relative or absolute directory path"),
                ));
            }
        }
    }
    let identity = check_directory(&current, &fstat_fd(file.as_raw_fd())?)?;
    Ok(OpenedDir {
        file,
        path: current,
        identity,
    })
}

#[cfg(unix)]
fn stat_is_file(stat: &libc::stat) -> bool {
    (stat_mode(stat) & S_IFMT_BITS) == S_IFREG_BITS
}

#[cfg(unix)]
fn stat_is_symlink(stat: &libc::stat) -> bool {
    (stat_mode(stat) & S_IFMT_BITS) == S_IFLNK_BITS
}

#[cfg(unix)]
fn split_file_path(path: &Path, role: &str) -> Result<(PathBuf, OsString), Failure> {
    let name = path.file_name().ok_or_else(|| {
        Failure::new(
            DiscoveryReason::InvalidGitRecord,
            format!("{role} {} has no basename", path.display()),
        )
    })?;
    let parent = path.parent().ok_or_else(|| {
        Failure::new(
            DiscoveryReason::InvalidGitRecord,
            format!("{role} {} has no parent", path.display()),
        )
    })?;
    Ok((parent.to_path_buf(), name.to_os_string()))
}

#[cfg(unix)]
fn path_has_ancestor_identity(path: &Path, identity: (u64, u64)) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    let mut current = path.parent();
    while let Some(directory) = current {
        if let Ok(metadata) = fs::metadata(directory)
            && (metadata.dev(), metadata.ino()) == identity
        {
            return true;
        }
        current = directory.parent();
    }
    false
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::PermissionsExt as _;

    fn set_mode(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    struct FakeRepo {
        repo: PathBuf,
        cargo: PathBuf,
        audit: PathBuf,
    }

    impl FakeRepo {
        fn new(root: &Path) -> Self {
            let repo = root.join("repo");
            fs::create_dir_all(repo.join(".git/worktrees")).unwrap();
            for path in [&repo, &repo.join(".git"), &repo.join(".git/worktrees")] {
                set_mode(path, 0o755);
            }
            let cargo = root.join("cargo");
            fs::write(&cargo, "#!/bin/sh\n").unwrap();
            set_mode(&cargo, 0o755);
            let audit = root.join("audit.jsonl");
            Self { repo, cargo, audit }
        }

        fn add(&self, root: &Path, name: &str, built: bool) -> FakeWorktree {
            let admin = self.repo.join(".git/worktrees").join(name);
            fs::create_dir_all(&admin).unwrap();
            let worktree = root.join(name);
            fs::create_dir_all(worktree.join("src")).unwrap();
            fs::write(
                worktree.join("Cargo.toml"),
                format!(
                    "[package]\nname = \"fixture-{name}\"\nversion = \"0.0.0\"\nedition = \"2021\"\n"
                ),
            )
            .unwrap();
            fs::write(worktree.join("src/main.rs"), "fn main() {}\n").unwrap();
            fs::write(
                admin.join("commondir"),
                format!("{}\n", ["..", ".."].join("/")),
            )
            .unwrap();
            fs::write(
                admin.join("gitdir"),
                format!("{}\n", worktree.join(".git").display()),
            )
            .unwrap();
            fs::write(
                worktree.join(".git"),
                format!("gitdir: {}\n", admin.display()),
            )
            .unwrap();
            if built {
                let target = worktree.join("target");
                fs::create_dir_all(&target).unwrap();
                fs::write(
                    target.join("CACHEDIR.TAG"),
                    b"Signature: 8a477f597d28d172789f06886806bc55\n",
                )
                .unwrap();
            }
            for path in [
                &admin,
                &worktree,
                &worktree.join("src"),
                &worktree.join("target"),
            ] {
                if path.exists() {
                    set_mode(path, 0o755);
                }
            }
            FakeWorktree { admin, worktree }
        }

        fn inputs(&self, root: &Path) -> (MaintenanceInputs, PathBuf) {
            let inputs = MaintenanceInputs {
                schema: crate::install::inputs::SCHEMA.to_owned(),
                targets: vec![MaintenanceTarget {
                    worktree: self.repo.clone(),
                    target: self.repo.join("target"),
                    cargo: self.cargo.clone(),
                    audit: self.audit.clone(),
                }],
            };
            let path = root.join("inputs.json");
            write_inputs(&path, &inputs);
            (inputs, path)
        }
    }

    struct FakeWorktree {
        admin: PathBuf,
        worktree: PathBuf,
    }

    fn write_inputs(path: &Path, inputs: &MaintenanceInputs) {
        fs::write(
            path,
            serde_json::to_vec(&serde_json::json!({
                "schema": inputs.schema,
                "targets": inputs.targets.iter().map(|target| serde_json::json!({
                    "worktree": target.worktree,
                    "target": target.target,
                    "cargo": target.cargo,
                    "audit": target.audit,
                })).collect::<Vec<_>>(),
            }))
            .unwrap(),
        )
        .unwrap();
    }

    fn entry_for(plan: &PlannedDiscovery, worktree: &Path) -> DiscoveryReport {
        plan.reports()
            .into_iter()
            .find(|report| report.worktree.as_deref() == Some(worktree))
            .unwrap_or_else(|| panic!("no discovery report for {}", worktree.display()))
    }

    #[test]
    fn strict_gitdir_record_requires_one_absolute_normalized_line() {
        assert_eq!(
            parse_gitdir_record(b"gitdir: /tmp/wt/.git\n", "gitdir").unwrap(),
            Path::new("/tmp/wt/.git")
        );
        assert_eq!(
            parse_admin_gitdir_record(b"/tmp/wt/.git\n", "gitdir").unwrap(),
            Path::new("/tmp/wt/.git")
        );
        for bytes in [
            b"/tmp/wt/.git".as_slice(),
            b"gitdir: /tmp/wt/.git\n",
            b"/tmp/wt/.git\nextra\n",
            b"../wt/.git\n",
            b"/tmp//wt/.git\n",
        ] {
            assert!(
                parse_admin_gitdir_record(bytes, "admin gitdir").is_err(),
                "accepted {bytes:?}"
            );
        }
        for bytes in [
            b"gitdir: /tmp/wt/.git".as_slice(),
            b"gitdir: /tmp/wt/.git\nextra\n",
            b"gitdir:  /tmp/wt/.git\n",
            b"gitdir: ../wt/.git\n",
            b"gitdir: /tmp//wt/.git\n",
            b"gitdir: /tmp/wt/.git/\n",
            b"gitdir: /tmp/wt/../wt/.git\n",
            b"\n",
            b"\xff\n",
        ] {
            assert!(
                parse_gitdir_record(bytes, "gitdir").is_err(),
                "accepted {bytes:?}"
            );
        }
    }

    #[test]
    fn strict_commondir_record_accepts_git_relative_and_rejects_malformed() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let base = root.join("repo/.git/worktrees/admin");
        fs::create_dir_all(&base).unwrap();
        let fd = open_dir_path(&base).unwrap();
        let resolved = resolve_common_dir(&fd, &base, b"../..\n", "commondir").unwrap();
        assert_eq!(resolved.path, root.join("repo/.git"));
        assert_eq!(
            resolved.identity,
            check_directory(
                &resolved.path,
                &fstat_fd(std::os::fd::AsRawFd::as_raw_fd(&resolved.file)).unwrap()
            )
            .unwrap()
        );
        for bytes in [
            b"".as_slice(),
            b"\n",
            b"../..",
            b"../..\nextra\n",
            b"../missing\n",
            b"/repo/../elsewhere\n",
        ] {
            assert!(
                resolve_common_dir(&fd, &base, bytes, "commondir").is_err(),
                "accepted {bytes:?}"
            );
        }
    }

    #[test]
    fn built_worktree_reserves_a_stable_distinct_audit() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let repo = FakeRepo::new(&root);
        let built = repo.add(&root, "built", true);
        let (inputs, inputs_path) = repo.inputs(&root);
        let planned = plan(&inputs, &inputs_path);
        assert_eq!(planned.candidate_count(), 1);
        let audit = {
            let candidate = planned.candidates().next().unwrap();
            assert_eq!(candidate.target.worktree, built.worktree);
            assert_eq!(candidate.target.target, built.worktree.join("target"));
            assert_eq!(candidate.target.cargo, repo.cargo);
            match planned.candidate_recheck(0) {
                Recheck::Valid => {}
                other => panic!(
                    "fresh binding must recheck: {:?}",
                    matches!(other, Recheck::Valid)
                ),
            }
            candidate.target.audit.clone()
        };
        assert!(audit.starts_with(root.join("")));
        assert_eq!(
            audit.file_name().unwrap().to_string_lossy(),
            format!(
                "audit.discovered-{}.jsonl",
                &blake3::hash(built.worktree.join("target").as_os_str().as_bytes())
                    .to_hex()
                    .as_str()[..AUDIT_DIGEST_HEX]
            )
        );
        let second = plan(&inputs, &inputs_path);
        assert_eq!(
            second.candidates().next().unwrap().target.audit,
            audit,
            "the audit name must be stable across runs"
        );
    }

    #[test]
    fn locked_prunable_unbuilt_and_unsafe_are_distinct_outcomes() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let repo = FakeRepo::new(&root);
        let built = repo.add(&root, "built", true);
        let locked = repo.add(&root, "locked", true);
        fs::write(locked.admin.join("locked"), "hold\n").unwrap();
        let missing = repo.add(&root, "missing", true);
        fs::remove_dir_all(&missing.worktree).unwrap();
        let unbuilt = repo.add(&root, "unbuilt", false);
        let unsafe_parent = root.join("unsafe");
        fs::create_dir(&unsafe_parent).unwrap();
        set_mode(&unsafe_parent, 0o770);
        let unsafe_worktree = repo.add(&unsafe_parent, "unsafe", true);

        let (inputs, inputs_path) = repo.inputs(&root);
        let mut planned = plan(&inputs, &inputs_path);
        assert_eq!(planned.candidate_count(), 1);
        assert_eq!(
            planned.candidates().next().unwrap().target.worktree,
            built.worktree
        );
        assert!(matches!(planned.candidate_recheck(0), Recheck::Valid));
        planned.mark_candidate_maintained(0);
        assert_eq!(
            entry_for(&planned, &built.worktree).status,
            DiscoveryStatus::Maintained
        );
        assert_eq!(entry_for(&planned, &built.worktree).reason, None);
        assert_eq!(
            entry_for(&planned, &locked.worktree).reason,
            Some(DiscoveryReason::Locked)
        );
        assert_eq!(
            entry_for(&planned, &unbuilt.worktree).reason,
            Some(DiscoveryReason::Unbuilt)
        );
        assert_eq!(
            entry_for(&planned, &missing.worktree).reason,
            Some(DiscoveryReason::Prunable)
        );
        let unsafe_entry = entry_for(&planned, &unsafe_worktree.worktree);
        assert_eq!(unsafe_entry.status, DiscoveryStatus::Refused);
        assert_eq!(unsafe_entry.reason, Some(DiscoveryReason::UnsafePath));
        assert!(
            !planned
                .protected_files()
                .iter()
                .any(|path| path.starts_with(&unsafe_worktree.worktree)),
            "an unsigned worktree must never receive a derived audit"
        );
    }

    #[test]
    fn explicit_priority_is_silent_and_duplicate_targets_are_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let repo = FakeRepo::new(&root);
        let linked = repo.add(&root, "linked", true);
        let mut inputs = MaintenanceInputs {
            schema: crate::install::inputs::SCHEMA.to_owned(),
            targets: vec![
                MaintenanceTarget {
                    worktree: repo.repo.clone(),
                    target: repo.repo.join("target"),
                    cargo: repo.cargo.clone(),
                    audit: repo.audit.clone(),
                },
                MaintenanceTarget {
                    worktree: linked.worktree.clone(),
                    target: linked.worktree.join("target"),
                    cargo: repo.cargo.clone(),
                    audit: root.join("explicit.jsonl"),
                },
            ],
        };
        let inputs_path = root.join("inputs.json");
        write_inputs(&inputs_path, &inputs);
        let planned = plan(&inputs, &inputs_path);
        assert_eq!(planned.candidates().count(), 0);
        assert_eq!(planned.reports().len(), 0, "explicit priority is silent");

        // A registry target that is already an explicit canonical target
        // object is a typed duplicate skip, never a second maintained target.
        inputs.targets = vec![MaintenanceTarget {
            worktree: repo.repo.clone(),
            target: linked.worktree.join("target"),
            cargo: repo.cargo.clone(),
            audit: root.join("shared.jsonl"),
        }];
        write_inputs(&inputs_path, &inputs);
        let planned = plan(&inputs, &inputs_path);
        assert_eq!(planned.candidates().count(), 0);
        let report = entry_for(&planned, &linked.worktree);
        assert_eq!(report.status, DiscoveryStatus::Skipped);
        assert_eq!(report.reason, Some(DiscoveryReason::DuplicateTarget));
    }

    #[test]
    fn conflicting_explicit_cargos_fail_closed_before_discovery() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let repo = FakeRepo::new(&root);
        let _ = repo.add(&root, "built", true);
        let linked = repo.add(&root, "linked", true);
        let other_cargo = root.join("other-cargo");
        fs::write(&other_cargo, "#!/bin/sh\n").unwrap();
        set_mode(&other_cargo, 0o755);
        let inputs = MaintenanceInputs {
            schema: crate::install::inputs::SCHEMA.to_owned(),
            targets: vec![
                MaintenanceTarget {
                    worktree: repo.repo.clone(),
                    target: repo.repo.join("target"),
                    cargo: repo.cargo.clone(),
                    audit: repo.audit.clone(),
                },
                MaintenanceTarget {
                    worktree: linked.worktree.clone(),
                    target: linked.worktree.join("target"),
                    cargo: other_cargo,
                    audit: root.join("other-audit.jsonl"),
                },
            ],
        };
        let inputs_path = root.join("inputs.json");
        write_inputs(&inputs_path, &inputs);
        let planned = plan(&inputs, &inputs_path);
        assert_eq!(planned.candidates().count(), 0);
        let report = planned
            .reports()
            .into_iter()
            .find(|report| report.reason == Some(DiscoveryReason::ConflictingCargo))
            .unwrap_or_else(|| {
                panic!(
                    "a same-repository Cargo conflict must refuse only that repository: {:?}",
                    planned.reports()
                )
            });
        assert_eq!(report.status, DiscoveryStatus::Refused);
        assert!(
            report
                .detail
                .as_deref()
                .is_some_and(|detail| { detail.contains("conflicting Cargo binaries") }),
            "{report:?}"
        );
    }

    #[test]
    fn recheck_skips_a_removed_worktree_and_refuses_a_changed_pointer() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let repo = FakeRepo::new(&root);
        let gone = repo.add(&root, "gone", true);
        let changed = repo.add(&root, "changed", true);
        let replaced_target = repo.add(&root, "replaced-target", true);
        let (inputs, inputs_path) = repo.inputs(&root);
        let planned = plan(&inputs, &inputs_path);
        let gone_candidate = planned
            .candidates()
            .find(|candidate| candidate.target.worktree == gone.worktree)
            .unwrap();
        match gone_candidate.recheck() {
            Recheck::Valid => {}
            _ => panic!("fresh binding must recheck"),
        }
        fs::remove_dir_all(&gone.worktree).unwrap();
        match gone_candidate.recheck() {
            Recheck::Skip {
                reason: DiscoveryReason::Disappeared,
                ..
            } => {}
            _ => panic!("a removed worktree must be a disappeared skip"),
        }
        let changed_candidate = planned
            .candidates()
            .find(|candidate| candidate.target.worktree == changed.worktree)
            .unwrap();
        fs::write(changed.worktree.join(".git"), b"gitdir: /elsewhere\n").unwrap();
        match changed_candidate.recheck() {
            Recheck::Refuse {
                reason: DiscoveryReason::LiveBindingMismatch,
                ..
            } => {}
            _ => panic!("a changed worktree pointer must be a refused binding mismatch"),
        }
        let target_candidate = planned
            .candidates()
            .find(|candidate| candidate.target.worktree == replaced_target.worktree)
            .unwrap();
        fs::rename(
            replaced_target.worktree.join("target"),
            replaced_target.worktree.join("old-target"),
        )
        .unwrap();
        let target = replaced_target.worktree.join("target");
        fs::create_dir(&target).unwrap();
        set_mode(&target, 0o755);
        fs::write(
            target.join("CACHEDIR.TAG"),
            b"Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        match target_candidate.recheck() {
            Recheck::Skip {
                reason: DiscoveryReason::Disappeared,
                detail,
            } => assert!(
                detail.contains("changed after admission"),
                "unexpected detail: {detail}"
            ),
            _ => panic!("a replaced target identity must be a per-target skip"),
        }
    }

    #[test]
    fn audit_alias_and_oversized_record_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let repo = FakeRepo::new(&root);
        let built = repo.add(&root, "built", true);
        let (inputs, inputs_path) = repo.inputs(&root);
        fs::write(&repo.audit, b"{}\n").unwrap();
        let derived = root.join(format!(
            "audit.discovered-{}.jsonl",
            &blake3::hash(built.worktree.join("target").as_os_str().as_bytes())
                .to_hex()
                .as_str()[..AUDIT_DIGEST_HEX]
        ));
        fs::hard_link(&repo.audit, &derived).unwrap();
        let planned = plan(&inputs, &inputs_path);
        assert_eq!(planned.candidates().count(), 0);
        let report = entry_for(&planned, &built.worktree);
        assert_eq!(report.status, DiscoveryStatus::Refused);
        assert_eq!(report.reason, Some(DiscoveryReason::AuditUnavailable));

        fs::remove_file(&derived).unwrap();
        fs::write(
            built.admin.join("gitdir"),
            format!(
                "gitdir: {}\n{}",
                built.worktree.join(".git").display(),
                "x".repeat(MAX_GIT_RECORD_BYTES as usize)
            ),
        )
        .unwrap();
        let planned = plan(&inputs, &inputs_path);
        assert_eq!(planned.candidates().count(), 0);
        let report = planned
            .reports()
            .into_iter()
            .find(|report| report.reason == Some(DiscoveryReason::GitRecordTooLarge))
            .unwrap_or_else(|| panic!("oversized record was not refused: {:?}", planned.reports()));
        assert_eq!(report.status, DiscoveryStatus::Refused);
    }

    #[test]
    fn exact_configured_cargo_spelling_is_carried_to_discovered_targets() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let repo = FakeRepo::new(&root);
        let constructed = repo.add(&root, "built", true);
        let alias = root.join("cargo-alias");
        std::os::unix::fs::symlink(&repo.cargo, &alias).unwrap();
        let inputs = MaintenanceInputs {
            schema: crate::install::inputs::SCHEMA.to_owned(),
            targets: vec![MaintenanceTarget {
                worktree: repo.repo.clone(),
                target: repo.repo.join("target"),
                cargo: alias.clone(),
                audit: repo.audit.clone(),
            }],
        };
        let inputs_path = root.join("inputs.json");
        write_inputs(&inputs_path, &inputs);
        let planned = plan(&inputs, &inputs_path);
        let candidate = planned.candidates().next().expect("candidate");
        assert_eq!(candidate.target.worktree, constructed.worktree);
        assert_eq!(
            candidate.target.cargo, alias,
            "discovery must pass the configured Cargo spelling through unchanged"
        );
    }

    #[test]
    fn one_repository_cargo_conflict_does_not_block_other_repos_or_explicit_targets() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let first = FakeRepo::new(&root);
        let linked = first.add(&root, "linked", true);
        let second_root = root.join("second");
        fs::create_dir(&second_root).unwrap();
        let second = FakeRepo::new(&second_root);
        let second_linked = second.add(&second_root, "linked", true);
        let other_cargo = root.join("other-cargo");
        fs::write(&other_cargo, "#!/bin/sh\n").unwrap();
        set_mode(&other_cargo, 0o755);
        let inputs = MaintenanceInputs {
            schema: crate::install::inputs::SCHEMA.to_owned(),
            targets: vec![
                MaintenanceTarget {
                    worktree: first.repo.clone(),
                    target: first.repo.join("target"),
                    cargo: first.cargo.clone(),
                    audit: first.audit.clone(),
                },
                MaintenanceTarget {
                    worktree: linked.worktree.clone(),
                    target: linked.worktree.join("target"),
                    cargo: other_cargo,
                    audit: root.join("linked-audit.jsonl"),
                },
                MaintenanceTarget {
                    worktree: second.repo.clone(),
                    target: second.repo.join("target"),
                    cargo: second.cargo.clone(),
                    audit: second.audit.clone(),
                },
            ],
        };
        let inputs_path = root.join("inputs.json");
        write_inputs(&inputs_path, &inputs);
        let planned = plan(&inputs, &inputs_path);
        assert_eq!(
            planned.candidates().count(),
            1,
            "the unaffected repository must still be discovered: {:?}",
            planned.reports()
        );
        assert_eq!(
            planned.candidates().next().unwrap().target.worktree,
            second_linked.worktree
        );
        let refusal = planned
            .reports()
            .into_iter()
            .find(|report| report.reason == Some(DiscoveryReason::ConflictingCargo))
            .expect("first repository Cargo conflict refusal");
        assert_eq!(refusal.status, DiscoveryStatus::Refused);
    }

    #[test]
    fn git_pointer_ancestry_symlinks_and_relative_commondirs_are_strict() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let repo = FakeRepo::new(&root);
        let built = repo.add(&root, "built", true);
        let alias = root.join("alias");
        std::os::unix::fs::symlink(&built.worktree, &alias).unwrap();
        fs::write(
            built.admin.join("gitdir"),
            format!("{}\n", alias.join(".git").display()),
        )
        .unwrap();
        let (inputs, inputs_path) = repo.inputs(&root);
        let planned = plan(&inputs, &inputs_path);
        assert_eq!(planned.candidates().count(), 0);
        let report = planned
            .reports()
            .into_iter()
            .find(|report| report.worktree.as_deref() == Some(alias.as_path()))
            .or_else(|| {
                planned
                    .reports()
                    .into_iter()
                    .find(|report| report.status == DiscoveryStatus::Refused)
            })
            .expect("symlinked pointer ancestry refusal");
        assert_eq!(report.status, DiscoveryStatus::Refused);
        assert_eq!(report.reason, Some(DiscoveryReason::UnsafePath));

        // A commondir record through a symlinked absolute alias is equally
        // refused instead of being canonicalized back to the real .git.
        fs::write(
            built.admin.join("gitdir"),
            format!("{}\n", built.worktree.join(".git").display()),
        )
        .unwrap();
        let git_alias = root.join("git-alias");
        std::os::unix::fs::symlink(repo.repo.join(".git"), &git_alias).unwrap();
        fs::write(
            built.admin.join("commondir"),
            format!("{}\n", git_alias.display()),
        )
        .unwrap();
        let planned = plan(&inputs, &inputs_path);
        assert_eq!(planned.candidates().count(), 0);
        assert!(
            planned
                .reports()
                .iter()
                .any(|report| report.status == DiscoveryStatus::Refused),
            "symlinked commondir ancestry must be refused: {:?}",
            planned.reports()
        );
    }

    #[test]
    fn run_wide_audit_reservation_sees_other_repositories() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let first = FakeRepo::new(&root);
        let first_linked = first.add(&root, "first-linked", true);
        let second_root = root.join("second");
        fs::create_dir(&second_root).unwrap();
        let second = FakeRepo::new(&second_root);
        let second_linked = second.add(&second_root, "second-linked", true);
        let inputs = MaintenanceInputs {
            schema: crate::install::inputs::SCHEMA.to_owned(),
            targets: vec![
                MaintenanceTarget {
                    worktree: first.repo.clone(),
                    target: first.repo.join("target"),
                    cargo: first.cargo.clone(),
                    // The first repository's derived audit lands inside the
                    // second repository's discovered worktree.
                    audit: second_linked.worktree.join("audit.jsonl"),
                },
                MaintenanceTarget {
                    worktree: second.repo.clone(),
                    target: second.repo.join("target"),
                    cargo: second.cargo.clone(),
                    audit: second.audit.clone(),
                },
            ],
        };
        let inputs_path = root.join("inputs.json");
        write_inputs(&inputs_path, &inputs);
        let planned = plan(&inputs, &inputs_path);
        assert_eq!(
            planned.candidates().count(),
            1,
            "only the repository whose audit stays outside every tree may proceed: {:?}",
            planned.reports()
        );
        assert_eq!(
            planned.candidates().next().unwrap().target.worktree,
            second_linked.worktree
        );
        let refused = planned
            .reports()
            .into_iter()
            .find(|report| report.worktree.as_deref() == Some(first_linked.worktree.as_path()))
            .expect("first repository audit refusal");
        assert_eq!(refused.status, DiscoveryStatus::Refused);
        assert_eq!(refused.reason, Some(DiscoveryReason::AuditCollision));
    }

    #[test]
    fn discovered_target_containing_configured_files_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let repo = FakeRepo::new(&root);
        let linked = repo.add(&root, "linked", true);
        let target = linked.worktree.join("target");
        let absent_audit = target.join("configured-audit.jsonl");
        let inputs = MaintenanceInputs {
            schema: crate::install::inputs::SCHEMA.to_owned(),
            targets: vec![
                MaintenanceTarget {
                    worktree: repo.repo.clone(),
                    target: repo.repo.join("target"),
                    cargo: repo.cargo.clone(),
                    audit: repo.audit.clone(),
                },
                MaintenanceTarget {
                    worktree: repo.repo.clone(),
                    target: repo.repo.join("target"),
                    cargo: repo.cargo.clone(),
                    audit: absent_audit.clone(),
                },
            ],
        };

        // The configured inputs file itself lives inside the discovered target.
        // The derived audit for this discovery would stay outside it, so only
        // the protected-file containment check can refuse the candidate.
        let inputs_path = target.join("inputs.json");
        write_inputs(&inputs_path, &inputs);
        let planned = plan(&inputs, &inputs_path);
        assert_eq!(
            planned.candidate_count(),
            0,
            "a target containing the configured inputs file must be refused: {:?}",
            planned.reports()
        );
        let report = entry_for(&planned, &linked.worktree);
        assert_eq!(report.status, DiscoveryStatus::Refused);
        assert_eq!(report.reason, Some(DiscoveryReason::AuditCollision));
        let detail = report.detail.as_deref().expect("containment detail");
        assert!(detail.contains("contains configured path"), "{detail}");
        assert!(detail.contains(inputs_path.to_str().unwrap()), "{detail}");

        // With the inputs file moved outside, the absent configured audit (and
        // its still-absent evidence sidecar) inside the target must refuse it.
        let outside_inputs = root.join("outside-inputs.json");
        write_inputs(&outside_inputs, &inputs);
        fs::remove_file(&inputs_path).unwrap();
        let planned = plan(&inputs, &outside_inputs);
        assert_eq!(planned.candidate_count(), 0, "{:?}", planned.reports());
        let report = entry_for(&planned, &linked.worktree);
        assert_eq!(report.status, DiscoveryStatus::Refused);
        assert_eq!(report.reason, Some(DiscoveryReason::AuditCollision));
        let detail = report.detail.as_deref().expect("containment detail");
        assert!(detail.contains(absent_audit.to_str().unwrap()), "{detail}");
        assert!(!absent_audit.exists(), "planning must not create the audit");

        // A symlinked alias of the target and a missing protect leaf still fold
        // onto the held target identity.
        use std::os::unix::fs::MetadataExt as _;

        let alias = root.join("target-alias");
        std::os::unix::fs::symlink(&target, &alias).unwrap();
        let metadata = fs::metadata(&target).unwrap();
        assert!(target_contains_protected(
            &target,
            (metadata.dev(), metadata.ino()),
            &alias.join("absent-evidence.jsonl.maintenance.jsonl"),
            #[cfg(target_os = "linux")]
            &MountBacking::current().unwrap(),
        ));
    }

    #[test]
    fn alias_reservation_uses_identity_and_fails_closed_for_ambiguous_unicode() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let other = root.join("other");
        fs::create_dir(&other).unwrap();
        assert!(aliases(&root.join("é.jsonl"), &root.join("e\u{301}.jsonl")));
        assert!(aliases(
            &root.join("Audit.JSONL"),
            &root.join("audit.jsonl")
        ));
        assert!(!aliases(&root.join("one.jsonl"), &root.join("two.jsonl")));
        assert!(!aliases(&root.join("one.jsonl"), &other.join("one.jsonl")));
        let existing = root.join("existing.jsonl");
        fs::write(&existing, b"{}\n").unwrap();
        let hardlink = root.join("hardlink.jsonl");
        fs::hard_link(&existing, &hardlink).unwrap();
        assert!(aliases(&existing, &hardlink));
        let lower = root.join("case-parent");
        let upper = root.join("CASE-PARENT");
        fs::create_dir(&lower).unwrap();
        if upper.is_dir() {
            assert!(aliases(
                &lower.join("missing.jsonl"),
                &upper.join("MISSING.JSONL")
            ));
            assert!(aliases(
                &lower.join("é.jsonl"),
                &upper.join("otherwise.jsonl")
            ));
            assert!(!aliases(&lower.join("one.jsonl"), &upper.join("two.jsonl")));
        }
    }

    #[test]
    fn reopened_anchor_common_must_be_the_held_object() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let repo = FakeRepo::new(&root);
        let common = repo.repo.join(".git");
        let held = open_validated_dir(&common).unwrap();
        fs::rename(&common, repo.repo.join("old-git")).unwrap();
        fs::create_dir_all(common.join("worktrees")).unwrap();
        let result = finish_anchor(held);
        assert!(matches!(
            result,
            Err(Failure {
                reason: DiscoveryReason::LiveBindingMismatch,
                ..
            })
        ));
    }

    #[test]
    fn case_aliased_common_directory_cannot_split_a_cargo_conflict() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let repo = FakeRepo::new(&root);
        let alias = repo.repo.join(".GIT");
        if !alias.is_dir() {
            eprintln!("case-sensitive filesystem: no alternate spelling of .git");
            return;
        }
        let linked = repo.add(&root, "linked", true);
        repo.add(&root, "candidate", true);
        fs::write(
            linked.worktree.join(".git"),
            format!("gitdir: {}\n", alias.join("worktrees/linked").display()),
        )
        .unwrap();
        let (mut inputs, inputs_path) = repo.inputs(&root);
        let alternate_cargo = root.join("cargo-hardlink");
        fs::hard_link(&repo.cargo, &alternate_cargo).unwrap();
        inputs.targets.push(MaintenanceTarget {
            worktree: linked.worktree.clone(),
            target: linked.worktree.join("target"),
            cargo: alternate_cargo,
            audit: root.join("other-audit.jsonl"),
        });
        let planned = plan(&inputs, &inputs_path);
        assert_eq!(planned.candidates().count(), 0, "{:?}", planned.reports());
        assert!(
            planned
                .reports()
                .iter()
                .any(|entry| entry.reason == Some(DiscoveryReason::ConflictingCargo)),
            "{:?}",
            planned.reports()
        );
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn report_publication_preflight_protects_locked_and_unbuilt_trees() {
        use super::super::reports::{ReportProtection, validate_destinations};

        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let repo = FakeRepo::new(&root);
        let locked = repo.add(&root, "locked", true);
        fs::write(locked.admin.join("locked"), b"").unwrap();
        let unbuilt = repo.add(&root, "unbuilt", false);
        let (inputs, inputs_path) = repo.inputs(&root);
        let planned = plan(&inputs, &inputs_path);
        let protection = ReportProtection {
            directories: planned.report_directories().to_vec(),
            files: Vec::new(),
        };
        for worktree in [locked.worktree, unbuilt.worktree] {
            assert!(
                validate_destinations(&worktree, &protection).is_err(),
                "report allowed inside {}",
                worktree.display()
            );
            assert!(!worktree.join("Library").exists());
        }
        let home = root.join("disjoint-home");
        fs::create_dir(&home).unwrap();
        assert!(validate_destinations(&home, &protection).is_ok());
    }

    #[test]
    fn explicit_target_identity_wins_even_through_a_filesystem_alias() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let repo = FakeRepo::new(&root);
        let linked = repo.add(&root, "linked", true);
        let target_alias = root.join("target-alias");
        std::os::unix::fs::symlink(linked.worktree.join("target"), &target_alias).unwrap();
        let inputs = MaintenanceInputs {
            schema: crate::install::inputs::SCHEMA.to_owned(),
            targets: vec![MaintenanceTarget {
                worktree: repo.repo.clone(),
                target: target_alias,
                cargo: repo.cargo.clone(),
                audit: repo.audit.clone(),
            }],
        };
        let inputs_path = root.join("inputs.json");
        write_inputs(&inputs_path, &inputs);
        let planned = plan(&inputs, &inputs_path);
        assert_eq!(
            planned.candidates().count(),
            0,
            "the explicit target identity must win: {:?}",
            planned.reports()
        );
        let report = planned
            .reports()
            .into_iter()
            .find(|report| report.reason == Some(DiscoveryReason::DuplicateTarget))
            .expect("identity-based duplicate target skip");
        assert_eq!(report.status, DiscoveryStatus::Skipped);

        // On a case-insensitive APFS fixture the same target reached through a
        // different case is still the same inode.
        let case_alias = linked.worktree.join("TaRgEt");
        if fs::metadata(&case_alias).is_ok() {
            let inputs = MaintenanceInputs {
                schema: crate::install::inputs::SCHEMA.to_owned(),
                targets: vec![MaintenanceTarget {
                    worktree: repo.repo.clone(),
                    target: case_alias,
                    cargo: repo.cargo.clone(),
                    audit: root.join("case-audit.jsonl"),
                }],
            };
            let inputs_path = root.join("case-inputs.json");
            write_inputs(&inputs_path, &inputs);
            let planned = plan(&inputs, &inputs_path);
            assert_eq!(planned.candidates().count(), 0);
            assert!(
                planned
                    .reports()
                    .iter()
                    .any(|report| report.reason == Some(DiscoveryReason::DuplicateTarget)),
                "{:?}",
                planned.reports()
            );
        }
    }

    #[test]
    fn pre_mutation_disappearance_is_an_individual_skip() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let repo = FakeRepo::new(&root);
        let built = repo.add(&root, "built", true);
        let (inputs, inputs_path) = repo.inputs(&root);
        let mut planned = plan(&inputs, &inputs_path);
        assert_eq!(planned.candidate_count(), 1);
        fs::remove_dir_all(&built.worktree).unwrap();
        match planned.candidate_recheck(0) {
            Recheck::Skip {
                reason: DiscoveryReason::Disappeared,
                detail,
            } => planned.mark_candidate_skipped(0, DiscoveryReason::Disappeared, detail),
            other => panic!(
                "a worktree removed before handoff must skip: {:?}",
                matches!(other, Recheck::Valid)
            ),
        }
        let entry = entry_for(&planned, &built.worktree);
        assert_eq!(entry.status, DiscoveryStatus::Skipped);
        assert_eq!(entry.reason, Some(DiscoveryReason::Disappeared));
    }

    #[test]
    fn admitted_candidate_rechecks_and_becomes_the_same_maintenance_entry() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let repo = FakeRepo::new(&root);
        let built = repo.add(&root, "built", true);
        let (inputs, inputs_path) = repo.inputs(&root);
        let mut planned = plan(&inputs, &inputs_path);
        assert_eq!(planned.candidate_count(), 1);
        let target = planned.candidate_target(0).clone();
        assert_eq!(target.worktree, built.worktree);
        assert_eq!(target.target, built.worktree.join("target"));
        assert_eq!(target.cargo, repo.cargo);
        assert!(matches!(planned.candidate_recheck(0), Recheck::Valid));
        planned.mark_candidate_maintained(0);
        let entry = entry_for(&planned, &built.worktree);
        assert_eq!(entry.status, DiscoveryStatus::Maintained);
        assert_eq!(entry.reason, None);
        assert_eq!(entry.audit.as_deref(), Some(target.audit.as_path()));
        assert!(!target.audit.exists());
        assert!(
            !super::super::maintenance_evidence_path(&target.audit)
                .unwrap()
                .exists()
        );
    }

    #[test]
    fn real_git_worktree_registry_is_discovered_without_a_git_subprocess() {
        use std::process::Command;

        fn git(home: &Path, cwd: &Path, args: &[&str]) {
            let output = Command::new("/usr/bin/git")
                .env_clear()
                .current_dir(cwd)
                .env("PATH", "/usr/bin:/bin")
                .env("LC_ALL", "C")
                .env("HOME", home)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_TEMPLATE_DIR", "")
                .env("GIT_AUTHOR_NAME", "Ferun Fixture")
                .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
                .env("GIT_COMMITTER_NAME", "Ferun Fixture")
                .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
                .args(["-c", "core.hooksPath=/dev/null"])
                .args(args)
                .output()
                .unwrap_or_else(|error| panic!("git {args:?}: {error}"));
            assert!(
                output.status.success(),
                "git {args:?} failed\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let home = root.join("home");
        fs::create_dir(&home).unwrap();
        let repo = root.join("repo");
        fs::create_dir(&repo).unwrap();
        git(&home, &repo, &["init", "-q", "-b", "main"]);
        fs::create_dir(repo.join("src")).unwrap();
        fs::write(
            repo.join("Cargo.toml"),
            "[package]\nname = \"real-fixture\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(repo.join("src/main.rs"), "fn main() {}\n").unwrap();
        git(&home, &repo, &["add", "Cargo.toml", "src/main.rs"]);
        git(
            &home,
            &repo,
            &["commit", "-q", "-m", "test(fixture): baseline"],
        );
        let linked = root.join("linked");
        git(
            &home,
            &repo,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "linked",
                linked.to_str().unwrap(),
                "main",
            ],
        );
        let target = linked.join("target");
        fs::create_dir_all(&target).unwrap();
        fs::write(
            target.join("CACHEDIR.TAG"),
            b"Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        let cargo = root.join("cargo");
        fs::write(&cargo, "#!/bin/sh\n").unwrap();
        set_mode(&cargo, 0o755);
        let inputs = MaintenanceInputs {
            schema: crate::install::inputs::SCHEMA.to_owned(),
            targets: vec![MaintenanceTarget {
                worktree: fs::canonicalize(&repo).unwrap(),
                target: repo.join("target"),
                cargo,
                audit: root.join("audit.jsonl"),
            }],
        };
        let inputs_path = root.join("inputs.json");
        write_inputs(&inputs_path, &inputs);
        let mut planned = plan(&inputs, &inputs_path);
        assert_eq!(planned.candidates().count(), 1);
        let worktree = {
            let candidate = planned.candidates().next().unwrap();
            assert_eq!(
                candidate.target.worktree,
                fs::canonicalize(&linked).unwrap()
            );
            match candidate.recheck() {
                Recheck::Valid => {}
                _ => panic!("real Git binding must recheck"),
            }
            candidate.target.worktree.clone()
        };
        assert!(matches!(planned.candidate_recheck(0), Recheck::Valid));
        planned.mark_candidate_maintained(0);
        let report = entry_for(&planned, &worktree);
        assert_eq!(report.status, DiscoveryStatus::Maintained);
        assert_eq!(report.reason, None);
        assert!(report.audit.is_some());
    }
}
