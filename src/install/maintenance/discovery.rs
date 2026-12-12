//! Registered linked-worktree discovery for default maintenance.
//!
//! The owner-controlled inputs remain the only source of explicit targets and
//! Cargo binaries. For each explicit worktree that is a real Git worktree, this
//! module additionally discovers the *registered* linked worktrees of the same
//! repository and admits their local `<worktree>/target` directories to the
//! same maintenance operations. It never runs Git and never scans a directory
//! for a target on its own.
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
//! re-established immediately before the discovered target is maintained, so a
//! worktree removed during the run is skipped without failing other targets.
//!
//! Admission deliberately reuses the existing controls instead of inventing a
//! parallel policy: configured paths must already satisfy the inputs trust
//! walk; the discovered target must be exactly `<worktree>/target`, pass the
//! ordinary strict apply-root resolver (`CACHEDIR.TAG`, no symlink spelling),
//! be a trusted directory, and run through the ordinary GC/dedupe children with
//! their existing Cargo scope, lock, target, and audit checks. Discovered
//! targets never create a second cache or lock.

use super::{DiscoveryReason, DiscoveryReport, DiscoveryStatus};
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
/// Bound for anchor records read through the existing owner-file reader.
#[cfg(unix)]
const MAX_ANCHOR_RECORD_BYTES: u64 = MAX_GIT_RECORD_BYTES;

/// Hard discovery planning failure. Only an ambiguous Cargo binding for one
/// repository aborts the run before any target is maintained; every
/// per-worktree trust or skip condition stays a typed report entry.
#[derive(Debug)]
#[cfg_attr(not(unix), allow(dead_code))]
pub enum DiscoveryError {
    /// Two explicit targets name the same repository with different Cargo
    /// binaries, so a discovered worktree has no unambiguous producer.
    ConflictingCargo {
        common: PathBuf,
        first: PathBuf,
        second: PathBuf,
    },
}

impl std::fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ConflictingCargo {
                common,
                first,
                second,
            } => write!(
                f,
                "cannot discover linked worktrees for {}: conflicting explicit Cargo binaries \
                 {} and {}; every explicit target in one repository must name the same Cargo",
                common.display(),
                first.display(),
                second.display()
            ),
        }
    }
}

impl std::error::Error for DiscoveryError {}

/// One fully validated discovered target admitted to maintenance.
#[cfg(unix)]
pub(super) struct Candidate {
    pub(super) target: MaintenanceTarget,
    pub(super) entry: usize,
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
    protected_directories: Vec<PathBuf>,
    /// Canonical discovered targets already claimed by an earlier repository
    /// group, so one target object is never maintained twice.
    #[cfg(unix)]
    claimed_targets: BTreeSet<PathBuf>,
    /// Derived audit files that maintenance must never write over.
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
            protected_directories: Vec::new(),
            #[cfg(unix)]
            claimed_targets: BTreeSet::new(),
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

    #[cfg(unix)]
    pub(super) fn candidate_count(&self) -> usize {
        self.candidates.len()
    }

    #[cfg(unix)]
    pub(super) fn candidate(&self, index: usize) -> Option<&Candidate> {
        self.candidates.get(index)
    }

    pub(super) fn protected_directories(&self) -> &[PathBuf] {
        &self.protected_directories
    }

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
                    EntryStatus::Pending => (
                        DiscoveryStatus::Refused,
                        Some(DiscoveryReason::NotProcessed),
                        Some("discovery candidate was not processed".to_owned()),
                    ),
                    EntryStatus::Maintained => (DiscoveryStatus::Maintained, None, None),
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

    #[cfg(unix)]
    pub(super) fn mark_maintained(&mut self, entry: usize) {
        self.entries[entry].status = EntryStatus::Maintained;
    }

    #[cfg(unix)]
    pub(super) fn mark_skipped(&mut self, entry: usize, reason: DiscoveryReason, detail: String) {
        self.entries[entry].status = EntryStatus::Skipped(reason, detail);
    }

    #[cfg(unix)]
    pub(super) fn mark_refused(&mut self, entry: usize, reason: DiscoveryReason, detail: String) {
        self.entries[entry].status = EntryStatus::Refused(reason, detail);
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
    Pending,
    Maintained,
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
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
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
    cargo: PathBuf,
    anchor_index: usize,
}

#[cfg(unix)]
struct Draft {
    worktree: PathBuf,
    target: PathBuf,
    cargo: PathBuf,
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
pub(super) fn plan(
    inputs: &MaintenanceInputs,
    inputs_path: &Path,
) -> Result<PlannedDiscovery, DiscoveryError> {
    let mut planned = PlannedDiscovery::new();
    let mut explicit_worktrees = BTreeSet::new();
    let mut explicit_targets = BTreeSet::new();
    for target in &inputs.targets {
        if let Ok(worktree) = fs::canonicalize(&target.worktree) {
            explicit_worktrees.insert(worktree);
        }
        if let Ok(target_root) = fs::canonicalize(&target.target) {
            explicit_targets.insert(target_root);
        }
    }

    let mut groups: BTreeMap<PathBuf, Group> = BTreeMap::new();
    for (index, target) in inputs.targets.iter().enumerate() {
        let anchor = match resolve_anchor(target) {
            Ok(Some(anchor)) => anchor,
            Ok(None) => continue,
            Err(failure) => {
                planned.push_refusal(Some(target.worktree.clone()), failure);
                continue;
            }
        };
        let cargo = canonical_cargo(&target.cargo);
        match groups.get_mut(&anchor.common) {
            Some(group) => {
                if group.cargo != cargo {
                    return Err(DiscoveryError::ConflictingCargo {
                        common: anchor.common,
                        first: group.cargo.clone(),
                        second: cargo,
                    });
                }
            }
            None => {
                groups.insert(
                    anchor.common.clone(),
                    Group {
                        common: anchor.common,
                        common_ident: anchor.common_ident,
                        cargo,
                        anchor_index: index,
                    },
                );
            }
        }
    }

    let protected_files = planned_protected_files(inputs, inputs_path);
    for group in groups.values() {
        planned.scan_group(
            group,
            &inputs.targets[group.anchor_index].audit,
            &explicit_worktrees,
            &explicit_targets,
            &protected_files,
        );
    }
    Ok(planned)
}

#[cfg(not(unix))]
pub(super) fn plan(
    _inputs: &MaintenanceInputs,
    _inputs_path: &Path,
) -> Result<PlannedDiscovery, DiscoveryError> {
    // The inputs loader already refuses a non-Unix host before this point.
    Ok(PlannedDiscovery::empty())
}

impl PlannedDiscovery {
    #[cfg(unix)]
    fn scan_group(
        &mut self,
        group: &Group,
        anchor_audit: &Path,
        explicit_worktrees: &BTreeSet<PathBuf>,
        explicit_targets: &BTreeSet<PathBuf>,
        protected_files: &[PathBuf],
    ) {
        let worktrees_path = group.common.join("worktrees");
        let records = match scan_registry(group, &worktrees_path) {
            Ok(records) => records,
            Err(failure) => {
                self.push_refusal(Some(group.common.clone()), failure);
                return;
            }
        };

        let mut pending: Vec<(usize, Draft)> = Vec::new();
        for record in records {
            let index = self.entries.len();
            self.entries.push(Entry::new());
            let entry = &mut self.entries[index];
            match classify_admin(group, record, entry, explicit_worktrees, explicit_targets) {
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

        // Two admin records (or two repository groups) may name the same
        // canonical target object. Keep exactly one candidate.
        let mut seen_targets = BTreeSet::new();
        let mut unique = Vec::with_capacity(pending.len());
        for (entry, draft) in pending {
            let duplicate = !seen_targets.insert(draft.target.clone())
                || self.claimed_targets.contains(&draft.target);
            if duplicate {
                self.entries[entry].status = EntryStatus::Skipped(
                    DiscoveryReason::DuplicateTarget,
                    format!(
                        "target {} is already maintained through another configured worktree",
                        draft.target.display()
                    ),
                );
            } else {
                unique.push((entry, draft));
            }
        }
        let pending = unique;

        let mut directories = Vec::new();
        for (_, draft) in &pending {
            directories.push(draft.worktree.clone());
            directories.push(draft.target.clone());
        }
        directories.extend(explicit_worktrees.iter().cloned());
        directories.extend(explicit_targets.iter().cloned());
        for directory in &directories {
            if !self.protected_directories.contains(directory) {
                self.protected_directories.push(directory.clone());
            }
        }

        let mut accepted: Vec<(PathBuf, PathBuf)> = Vec::new();
        for (entry, draft) in pending {
            let (audit, sidecar) = match derive_audits(anchor_audit, &draft.target) {
                Ok(paths) => paths,
                Err(error) => {
                    self.entries[entry].status =
                        EntryStatus::Refused(DiscoveryReason::AuditUnavailable, error);
                    continue;
                }
            };
            let mut collision = None;
            for candidate in [&audit, &sidecar] {
                if directories
                    .iter()
                    .any(|directory| candidate.starts_with(directory))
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
            self.claimed_targets.insert(draft.target.clone());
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
fn classify_admin(
    group: &Group,
    record: AdminRecord,
    entry: &mut Entry,
    explicit_worktrees: &BTreeSet<PathBuf>,
    explicit_targets: &BTreeSet<PathBuf>,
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
    let common_record = resolve_common_record(&commondir.bytes, &admin, "admin commondir")?;
    let common_canonical = inputs::trusted_directory(&common_record).map_err(|error| {
        Failure::new(
            DiscoveryReason::UnsafeGitRecord,
            format!(
                "{} is not a trusted Git common directory: {error}",
                common_record.display()
            ),
        )
    })?;
    if common_canonical != group.common {
        return Err(Failure::new(
            DiscoveryReason::InvalidGitRecord,
            format!(
                "{} names common directory {} instead of {}",
                commondir_path.display(),
                common_canonical.display(),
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
    if worktree_dot_git.file_name() != Some(std::ffi::OsStr::new(".git")) {
        return Err(Failure::new(
            DiscoveryReason::InvalidGitRecord,
            format!(
                "{} does not name a worktree .git file",
                gitdir_path.display()
            ),
        ));
    }
    let worktree = match worktree_dot_git.parent() {
        Some(parent) => parent.to_path_buf(),
        None => {
            return Err(Failure::new(
                DiscoveryReason::InvalidGitRecord,
                format!("{} has no worktree root", gitdir_path.display()),
            ));
        }
    };

    entry.worktree = Some(worktree.clone());
    let locked_path = admin.join("locked");
    if record_present(&admin_fd, std::ffi::OsStr::new("locked"), &locked_path)? {
        return Ok(AdminScan::Skipped(
            DiscoveryReason::Locked,
            format!("Git worktree {} is locked", worktree.display()),
        ));
    }

    if fs::symlink_metadata(&worktree).is_err() {
        return Ok(AdminScan::Skipped(
            DiscoveryReason::Prunable,
            format!("registered worktree {} is missing", worktree.display()),
        ));
    }
    let worktree_ident = worktree_directory_identity(&worktree)?;
    let worktree_fd = open_dir_path(&worktree)?;
    let dot_git_path = worktree.join(".git");
    let dot_git = match read_record(
        &worktree_fd,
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
    let backref_canonical = fs::canonicalize(&backref).map_err(|error| {
        Failure::new(
            DiscoveryReason::InvalidGitRecord,
            format!(
                "cannot resolve worktree Git backlink {}: {error}",
                backref.display()
            ),
        )
    })?;
    let admin_canonical = fs::canonicalize(&admin).map_err(|error| {
        Failure::new(
            DiscoveryReason::InvalidGitRecord,
            format!("cannot resolve admin record {}: {error}", admin.display()),
        )
    })?;
    if backref_canonical != admin_canonical {
        return Err(Failure::new(
            DiscoveryReason::LiveBindingMismatch,
            format!(
                "worktree {} binds {} instead of registered admin record {}",
                worktree.display(),
                backref_canonical.display(),
                admin_canonical.display()
            ),
        ));
    }

    // Explicit worktrees are the configured authority: silently omit the
    // registry duplicate so no canonical target object is reported twice.
    if explicit_worktrees.contains(&worktree) {
        return Ok(AdminScan::Hidden);
    }

    let target = match admit_target(&worktree)? {
        Some(target) => target,
        None => {
            entry.target = Some(worktree.join("target"));
            return Ok(AdminScan::Skipped(
                DiscoveryReason::Unbuilt,
                format!(
                    "{} has no built local Cargo target",
                    worktree.join("target").display()
                ),
            ));
        }
    };
    entry.target = Some(target.clone());
    if explicit_targets.contains(&target) {
        return Ok(AdminScan::Skipped(
            DiscoveryReason::DuplicateTarget,
            format!(
                "target {} is already explicitly configured",
                target.display()
            ),
        ));
    }
    let target_ident = target_identity(&target)?;

    Ok(AdminScan::Draft(Box::new(Draft {
        worktree: worktree.clone(),
        target: target.clone(),
        cargo: group.cargo.clone(),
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
            worktree: worktree.clone(),
            worktree_ident,
            dot_git_bytes: dot_git.bytes,
            dot_git_ident: dot_git.identity,
            target: target.clone(),
            target_ident,
        },
    })))
}

// The scan collects admitted drafts before audit names are known; the field is
// part of the planner only and is cleared before the final candidate set.
#[cfg(unix)]
fn target_identity(target: &Path) -> Result<DirIdentity, Failure> {
    let metadata = fs::symlink_metadata(target).map_err(|error| {
        Failure::new(
            DiscoveryReason::UnsafePath,
            format!("cannot inspect target {}: {error}", target.display()),
        )
    })?;
    check_metadata_directory(target, &metadata)
}

/// Operates like the ordinary strict apply-root control: an existing real
// directory with Cargo's exact `CACHEDIR.TAG` signature and no symlink
/// spelling. `Ok(None)` is the benign unbuilt skip.
#[cfg(unix)]
fn admit_target(worktree: &Path) -> Result<Option<PathBuf>, Failure> {
    let target = worktree.join("target");
    let metadata = match fs::symlink_metadata(&target) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(Failure::new(
                DiscoveryReason::UnsafePath,
                format!("cannot inspect target {}: {error}", target.display()),
            ));
        }
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(Failure::new(
            DiscoveryReason::UnsafePath,
            format!("target {} is not a real directory", target.display()),
        ));
    }
    check_metadata_directory(&target, &metadata)?;
    let trusted = inputs::trusted_directory(&target).map_err(|error| {
        Failure::new(
            DiscoveryReason::UnsafePath,
            format!("target {} is not trusted: {error}", target.display()),
        )
    })?;
    if trusted != target {
        return Err(Failure::new(
            DiscoveryReason::UnsafePath,
            format!(
                "target {} is aliased to {}",
                target.display(),
                trusted.display()
            ),
        ));
    }
    match crate::roots::resolve_for_apply(std::slice::from_ref(&target)) {
        Ok(resolved) if resolved.targets.len() == 1 && resolved.targets[0] == target => {
            Ok(Some(target))
        }
        Ok(_) => Err(Failure::new(
            DiscoveryReason::UnsafePath,
            format!("target {} resolved to an unexpected root", target.display()),
        )),
        Err(_) => Ok(None),
    }
}

#[cfg(unix)]
fn worktree_directory_identity(worktree: &Path) -> Result<DirIdentity, Failure> {
    let metadata = match fs::symlink_metadata(worktree) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(Failure::new(
                DiscoveryReason::Prunable,
                format!("registered worktree {} is missing", worktree.display()),
            ));
        }
        Err(error) => {
            return Err(Failure::new(
                DiscoveryReason::UnsafePath,
                format!("cannot inspect worktree {}: {error}", worktree.display()),
            ));
        }
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(Failure::new(
            DiscoveryReason::UnsafePath,
            format!("worktree {} is not a real directory", worktree.display()),
        ));
    }
    let trusted = inputs::trusted_directory(worktree).map_err(|error| {
        Failure::new(
            DiscoveryReason::UnsafePath,
            format!("worktree {} is not trusted: {error}", worktree.display()),
        )
    })?;
    if trusted != worktree {
        return Err(Failure::new(
            DiscoveryReason::UnsafePath,
            format!(
                "worktree {} is aliased to {}",
                worktree.display(),
                trusted.display()
            ),
        ));
    }
    check_metadata_directory(worktree, &metadata)
}

#[cfg(unix)]
fn check_metadata_directory(path: &Path, metadata: &fs::Metadata) -> Result<DirIdentity, Failure> {
    use std::os::unix::fs::MetadataExt as _;

    if !metadata.is_dir() {
        return Err(Failure::new(
            DiscoveryReason::UnsafePath,
            format!("{} is not a directory", path.display()),
        ));
    }
    let uid = unsafe { libc::geteuid() };
    let mode = metadata.mode();
    let sticky = metadata.uid() == 0 && mode & S_ISVTX_BIT != 0;
    if (metadata.uid() != uid && metadata.uid() != 0) || (mode & 0o022 != 0 && !sticky) {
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
        dev: metadata.dev(),
        ino: metadata.ino(),
    })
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

#[cfg(unix)]
fn aliases(left: &Path, right: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::MetadataExt as _;

    let left = canonical_or_self(left);
    let right = canonical_or_self(right);
    if left
        .as_os_str()
        .as_bytes()
        .eq_ignore_ascii_case(right.as_os_str().as_bytes())
    {
        return true;
    }
    match (fs::symlink_metadata(&left), fs::symlink_metadata(&right)) {
        (Ok(left_meta), Ok(right_meta)) => {
            left_meta.dev() == right_meta.dev() && left_meta.ino() == right_meta.ino()
        }
        _ => false,
    }
}

#[cfg(unix)]
fn canonical_cargo(cargo: &Path) -> PathBuf {
    fs::canonicalize(cargo).unwrap_or_else(|_| cargo.to_path_buf())
}

#[cfg(unix)]
fn resolve_anchor(target: &MaintenanceTarget) -> Result<Option<Anchor>, Failure> {
    use std::os::fd::AsRawFd as _;

    let metadata = match fs::symlink_metadata(&target.worktree) {
        Ok(metadata) => metadata,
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
    if metadata.file_type().is_symlink() {
        return Err(Failure::new(
            DiscoveryReason::UnsafeAnchor,
            format!(
                "configured worktree {} is a symlink",
                target.worktree.display()
            ),
        ));
    }
    let worktree = inputs::trusted_directory(&target.worktree).map_err(|error| {
        Failure::new(
            DiscoveryReason::UnsafeAnchor,
            format!(
                "configured worktree {} is not trusted: {error}",
                target.worktree.display()
            ),
        )
    })?;
    let dot_git = worktree.join(".git");
    let metadata = match fs::symlink_metadata(&dot_git) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(Failure::new(
                DiscoveryReason::UnsafeAnchor,
                format!("cannot inspect {}: {error}", dot_git.display()),
            ));
        }
    };
    if metadata.file_type().is_symlink() {
        return Err(Failure::new(
            DiscoveryReason::UnsafeAnchor,
            format!("{} is a symlink", dot_git.display()),
        ));
    }
    let common = if metadata.is_dir() {
        let git_dir = inputs::trusted_directory(&dot_git).map_err(|error| {
            Failure::new(
                DiscoveryReason::UnsafeAnchor,
                format!(
                    "configured Git directory {} is not trusted: {error}",
                    dot_git.display()
                ),
            )
        })?;
        match read_anchor_record(&git_dir.join("commondir"))? {
            Some(bytes) => resolve_common_record(&bytes, &git_dir, "anchor commondir")?,
            None => git_dir,
        }
    } else if metadata.is_file() {
        let (_, bytes) =
            inputs::read_owned_file(&dot_git, MAX_ANCHOR_RECORD_BYTES).map_err(|error| {
                Failure::new(
                    DiscoveryReason::UnsafeAnchor,
                    format!(
                        "cannot read configured Git pointer {}: {error}",
                        dot_git.display()
                    ),
                )
            })?;
        let admin = parse_gitdir_record(&bytes, "configured worktree .git")?;
        let git_dir = inputs::trusted_directory(&admin).map_err(|error| {
            Failure::new(
                DiscoveryReason::UnsafeAnchor,
                format!(
                    "configured Git directory {} is not trusted: {error}",
                    admin.display()
                ),
            )
        })?;
        let common_bytes =
            inputs::read_owned_file(&git_dir.join("commondir"), MAX_ANCHOR_RECORD_BYTES)
                .map_err(|error| {
                    Failure::new(
                        DiscoveryReason::UnsafeAnchor,
                        format!(
                            "cannot read {}: {error}",
                            git_dir.join("commondir").display()
                        ),
                    )
                })?
                .1;
        let common = resolve_common_record(&common_bytes, &git_dir, "configured commondir")?;
        let Some(admin_name) = git_dir.file_name() else {
            return Err(Failure::new(
                DiscoveryReason::UnsafeAnchor,
                format!(
                    "configured Git directory {} has no admin name",
                    git_dir.display()
                ),
            ));
        };
        if git_dir.parent() != Some(common.join("worktrees").as_path())
            || !valid_component(admin_name)
        {
            return Err(Failure::new(
                DiscoveryReason::UnsafeAnchor,
                format!(
                    "configured Git directory {} is not registered beneath {}",
                    git_dir.display(),
                    common.join("worktrees").display()
                ),
            ));
        }
        let backref = inputs::read_owned_file(&git_dir.join("gitdir"), MAX_ANCHOR_RECORD_BYTES)
            .map_err(|error| {
                Failure::new(
                    DiscoveryReason::UnsafeAnchor,
                    format!("cannot read {}: {error}", git_dir.join("gitdir").display()),
                )
            })?
            .1;
        let backref = parse_admin_gitdir_record(&backref, "configured admin gitdir")?;
        let backref = fs::canonicalize(&backref).map_err(|error| {
            Failure::new(
                DiscoveryReason::UnsafeAnchor,
                format!(
                    "cannot resolve configured admin backlink {}: {error}",
                    backref.display()
                ),
            )
        })?;
        let dot_git_canonical = fs::canonicalize(&dot_git).map_err(|error| {
            Failure::new(
                DiscoveryReason::UnsafeAnchor,
                format!("cannot resolve {}: {error}", dot_git.display()),
            )
        })?;
        if backref != dot_git_canonical {
            return Err(Failure::new(
                DiscoveryReason::UnsafeAnchor,
                format!(
                    "configured worktree Git pointer {} does not bind back from {}",
                    dot_git.display(),
                    git_dir.display()
                ),
            ));
        }
        common
    } else {
        return Err(Failure::new(
            DiscoveryReason::UnsafeAnchor,
            format!(
                "{} is not a Git directory or pointer file",
                dot_git.display()
            ),
        ));
    };
    let common = inputs::trusted_directory(&common).map_err(|error| {
        Failure::new(
            DiscoveryReason::UnsafeAnchor,
            format!(
                "Git common directory {} is not trusted: {error}",
                common.display()
            ),
        )
    })?;
    let common_fd = open_dir_path(&common)?;
    let common_ident = check_directory(&common, &fstat_fd(common_fd.as_raw_fd())?)?;
    Ok(Some(Anchor {
        common,
        common_ident,
    }))
}

#[cfg(unix)]
fn read_anchor_record(path: &Path) -> Result<Option<Vec<u8>>, Failure> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(Failure::new(
                DiscoveryReason::UnsafeAnchor,
                format!("cannot inspect {}: {error}", path.display()),
            ));
        }
    }
    match inputs::read_owned_file(path, MAX_ANCHOR_RECORD_BYTES) {
        Ok((_, bytes)) => Ok(Some(bytes)),
        Err(error) => Err(Failure::new(
            DiscoveryReason::UnsafeAnchor,
            format!("cannot read {}: {error}", path.display()),
        )),
    }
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

    let common = inputs::trusted_directory(&binding.common).map_err(|error| {
        Failure::new(
            DiscoveryReason::LiveBindingMismatch,
            format!(
                "Git common directory {} is no longer trusted: {error}",
                binding.common.display()
            ),
        )
    })?;
    if common != binding.common {
        return Err(Failure::new(
            DiscoveryReason::LiveBindingMismatch,
            format!(
                "Git common directory {} is aliased to {}",
                binding.common.display(),
                common.display()
            ),
        ));
    }
    let common_fd = open_dir_path(&binding.common)?;
    if check_directory(&binding.common, &fstat_fd(common_fd.as_raw_fd())?)? != binding.common_ident
    {
        return Err(Failure::new(
            DiscoveryReason::LiveBindingMismatch,
            format!(
                "Git common directory {} was replaced",
                binding.common.display()
            ),
        ));
    }
    let worktrees = match open_dir_at(common_fd.as_raw_fd(), std::ffi::OsStr::new("worktrees")) {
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
    if check_directory(&binding.admin, &fstat_fd(admin_fd.as_raw_fd())?)? != binding.admin_ident {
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

    let worktree_metadata = match fs::symlink_metadata(&binding.worktree) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(Failure::new(
                DiscoveryReason::Disappeared,
                format!(
                    "worktree {} disappeared before use",
                    binding.worktree.display()
                ),
            ));
        }
        Err(error) => {
            return Err(Failure::new(
                DiscoveryReason::UnsafePath,
                format!(
                    "cannot inspect worktree {}: {error}",
                    binding.worktree.display()
                ),
            ));
        }
    };
    if !worktree_metadata.is_dir() || worktree_metadata.file_type().is_symlink() {
        return Err(Failure::new(
            DiscoveryReason::LiveBindingMismatch,
            format!("worktree {} changed type", binding.worktree.display()),
        ));
    }
    if check_metadata_directory(&binding.worktree, &worktree_metadata)? != binding.worktree_ident {
        return Err(Failure::new(
            DiscoveryReason::LiveBindingMismatch,
            format!("worktree {} was replaced", binding.worktree.display()),
        ));
    }
    let worktree_fd = open_dir_path(&binding.worktree)?;
    let dot_git = match read_record(
        &worktree_fd,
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

    let target_metadata = match fs::symlink_metadata(&binding.target) {
        Ok(metadata) => metadata,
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
                    "cannot inspect target {}: {error}",
                    binding.target.display()
                ),
            ));
        }
    };
    if !target_metadata.is_dir() || target_metadata.file_type().is_symlink() {
        return Err(Failure::new(
            DiscoveryReason::LiveBindingMismatch,
            format!("target {} changed type", binding.target.display()),
        ));
    }
    if check_metadata_directory(&binding.target, &target_metadata)? != binding.target_ident {
        return Err(Failure::new(
            DiscoveryReason::LiveBindingMismatch,
            format!("target {} was replaced", binding.target.display()),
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
fn resolve_common_record(bytes: &[u8], base: &Path, role: &str) -> Result<PathBuf, Failure> {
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
    if line.is_empty() || line.contains('\n') || line.contains('\r') || line.contains('\0') {
        return Err(Failure::new(
            DiscoveryReason::InvalidGitRecord,
            format!("{role} is not one non-empty line"),
        ));
    }
    let raw = Path::new(line);
    let joined = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        base.join(raw)
    };
    let normalized = lexical_normalize(&joined).ok_or_else(|| {
        Failure::new(
            DiscoveryReason::InvalidGitRecord,
            format!("{role} escapes its base directory"),
        )
    })?;
    let canonical = fs::canonicalize(&normalized).map_err(|error| {
        Failure::new(
            DiscoveryReason::InvalidGitRecord,
            format!("cannot resolve {role} {}: {error}", normalized.display()),
        )
    })?;
    if canonical != normalized {
        return Err(Failure::new(
            DiscoveryReason::InvalidGitRecord,
            format!(
                "{role} {} is not a canonical real directory",
                normalized.display()
            ),
        ));
    }
    Ok(canonical)
}

#[cfg(unix)]
fn lexical_normalize(path: &Path) -> Option<PathBuf> {
    use std::path::Component;

    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir => normalized.push("/"),
            Component::CurDir => {}
            Component::Normal(name) => normalized.push(name),
            Component::ParentDir => {
                if !normalized.pop() {
                    return None;
                }
                if normalized.as_os_str().is_empty() {
                    normalized.push("/");
                }
            }
            Component::Prefix(_) => return None,
        }
    }
    Some(normalized)
}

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
const S_ISVTX_BIT: u32 = libc::S_ISVTX as u32;
#[cfg(all(unix, not(target_os = "macos")))]
const S_IFMT_BITS: u32 = libc::S_IFMT;
#[cfg(all(unix, not(target_os = "macos")))]
const S_IFREG_BITS: u32 = libc::S_IFREG;
#[cfg(all(unix, not(target_os = "macos")))]
const S_IFDIR_BITS: u32 = libc::S_IFDIR;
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
        assert_eq!(
            resolve_common_record(b"../..\n", &base, "commondir").unwrap(),
            root.join("repo/.git")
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
                resolve_common_record(bytes, &base, "commondir").is_err(),
                "accepted {bytes:?}"
            );
        }
    }

    #[test]
    fn built_worktree_is_admitted_and_reports_a_stable_distinct_audit() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let repo = FakeRepo::new(&root);
        let built = repo.add(&root, "built", true);
        let (inputs, inputs_path) = repo.inputs(&root);
        let mut planned = plan(&inputs, &inputs_path).unwrap();
        assert_eq!(planned.candidates().count(), 1);
        let (audit, entry) = {
            let candidate = planned.candidates().next().unwrap();
            assert_eq!(candidate.target.worktree, built.worktree);
            assert_eq!(candidate.target.target, built.worktree.join("target"));
            assert_eq!(candidate.target.cargo, repo.cargo);
            match candidate.recheck() {
                Recheck::Valid => {}
                other => panic!(
                    "fresh binding must recheck: {:?}",
                    matches!(other, Recheck::Valid)
                ),
            }
            (candidate.target.audit.clone(), candidate.entry)
        };
        planned.mark_maintained(entry);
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
        let first = entry_for(&planned, &built.worktree).clone();
        assert_eq!(first.status, DiscoveryStatus::Maintained);
        let second = plan(&inputs, &inputs_path).unwrap();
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
        let mut planned = plan(&inputs, &inputs_path).unwrap();
        assert_eq!(planned.candidates().count(), 1);
        assert_eq!(
            planned.candidates().next().unwrap().target.worktree,
            built.worktree
        );
        let entry = planned.candidates().next().unwrap().entry;
        planned.mark_maintained(entry);
        assert_eq!(
            entry_for(&planned, &built.worktree).status,
            DiscoveryStatus::Maintained
        );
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
        let planned = plan(&inputs, &inputs_path).unwrap();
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
        let planned = plan(&inputs, &inputs_path).unwrap();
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
        let Err(conflict) = plan(&inputs, &inputs_path) else {
            panic!("conflicting Cargo must fail closed before discovery");
        };
        assert!(
            conflict.to_string().contains("conflicting explicit Cargo"),
            "{conflict}"
        );
    }

    #[test]
    fn recheck_skips_a_removed_worktree_and_refuses_a_changed_pointer() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let repo = FakeRepo::new(&root);
        let gone = repo.add(&root, "gone", true);
        let changed = repo.add(&root, "changed", true);
        let (inputs, inputs_path) = repo.inputs(&root);
        let planned = plan(&inputs, &inputs_path).unwrap();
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
        let planned = plan(&inputs, &inputs_path).unwrap();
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
        let planned = plan(&inputs, &inputs_path).unwrap();
        assert_eq!(planned.candidates().count(), 0);
        let report = planned
            .reports()
            .into_iter()
            .find(|report| report.reason == Some(DiscoveryReason::GitRecordTooLarge))
            .unwrap_or_else(|| panic!("oversized record was not refused: {:?}", planned.reports()));
        assert_eq!(report.status, DiscoveryStatus::Refused);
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
        let mut planned = plan(&inputs, &inputs_path).unwrap();
        assert_eq!(planned.candidates().count(), 1);
        let (worktree, entry) = {
            let candidate = planned.candidates().next().unwrap();
            assert_eq!(
                candidate.target.worktree,
                fs::canonicalize(&linked).unwrap()
            );
            match candidate.recheck() {
                Recheck::Valid => {}
                _ => panic!("real Git binding must recheck"),
            }
            (candidate.target.worktree.clone(), candidate.entry)
        };
        planned.mark_maintained(entry);
        let report = entry_for(&planned, &worktree);
        assert_eq!(report.status, DiscoveryStatus::Maintained);
        assert!(report.audit.is_some());
    }
}
