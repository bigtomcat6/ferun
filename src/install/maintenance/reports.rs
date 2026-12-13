//! Private full-report publication for default `maintain`.
//!
//! The ordinary `maintain` contract keeps stdout/stderr to one short summary and
//! publishes the complete `ferun.maintenance/v1` report below the app's existing
//! state directory:
//!
//! `<state>/maintenance-reports/maintenance-HH.json`
//!
//! `HH` is the current **local** hour, so repeated runs within one hour replace
//! the same reserved slot and a day naturally covers at most 24 slots. There is
//! no registry, no retention, and no unlink: logs, older reports, `.store`
//! entries, and unexpected files are never inspected for deletion. Only a
//! verified `.maintenance-HH.tmp` is reused (after interruption) or, when it was
//! just written by this invocation, consumed by the final rename.
//!
//! Destinations are validated before any write, including the protected
//! worktree/target ancestor surface and the actual configured inputs file and
//! audit paths (fixed temporary/final collisions, existing inode aliases, and
//! ambiguous missing names in the report directory). The report directory is
//! opened/created through held no-follow descriptors, must be owned by the
//! effective user with owner-only mode, and is serialized with an exclusive
//! nonblocking `flock` on its verified directory descriptor. The stored entry
//! spelling is read back through that held descriptor: only the exact fixed
//! basename may be opened/replaced, while a casefold alias is preserved and
//! fails reporting. An existing final slot may be replaced only when a fresh
//! no-follow descriptor proves it is the same private, singly-linked regular
//! file; directories, symlinks, hardlinks, non-owned or public entries, and
//! immutable slots are refused untouched.

use super::MaintenanceError;
use crate::install::inputs;
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Private report subdirectory below the existing Ferun state directory.
pub(super) const SUBDIR: &str = "maintenance-reports";

fn failure(message: impl Into<String>) -> MaintenanceError {
    MaintenanceError::Reports {
        message: message.into(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LeafIdentity {
    dev: u64,
    ino: u64,
}

impl LeafIdentity {
    fn from_metadata(metadata: &fs::Metadata) -> Self {
        Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
        }
    }

    fn from_stat(stat: &libc::stat) -> Self {
        Self {
            dev: stat_dev(stat),
            ino: stat.st_ino,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DirIdentity {
    dev: u64,
    ino: u64,
}

impl DirIdentity {
    fn from_metadata(metadata: &fs::Metadata) -> Self {
        Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
        }
    }
}

/// A verified report directory, its absolute path, and the held directory
/// descriptor that carries the exclusive serialization lock.
struct ReportDir {
    dir: File,
    dir_path: PathBuf,
}

/// A published report whose final entry and held descriptor are the same inode.
#[derive(Debug)]
pub(super) struct PublishedReport {
    path: PathBuf,
    dir: File,
    report: File,
    identity: LeafIdentity,
}

impl PublishedReport {
    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    /// Recheck the final entry through the held directory and the held report
    /// descriptor. Any replacement, unlink, or identity change fails closed.
    pub(super) fn recheck(&self) -> Result<(), MaintenanceError> {
        let name = self
            .path
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .ok_or_else(|| failure("published maintenance report has no usable name"))?;
        let stat = fstatat_leaf(self.dir.as_raw_fd(), name).map_err(|error| {
            failure(format!(
                "cannot re-inspect published maintenance report {}: {error}",
                self.path.display()
            ))
        })?;
        let held = self.report.metadata().map_err(|error| {
            failure(format!(
                "cannot fstat published maintenance report {}: {error}",
                self.path.display()
            ))
        })?;
        if !stat_is_replaceable_regular(&stat)
            || LeafIdentity::from_stat(&stat) != self.identity
            || LeafIdentity::from_metadata(&held) != self.identity
        {
            return Err(failure(format!(
                "published maintenance report {} was replaced before the summary",
                self.path.display()
            )));
        }
        Ok(())
    }
}

/// The absolute path of the slot for the current local hour. This is only used
/// to keep the best-effort failure summary informative; publication computes
/// the same name again while holding the directory lock.
pub(super) fn expected_report_path(home: &Path) -> PathBuf {
    let hour = local_hour(SystemTime::now()).unwrap_or(0);
    report_dir(home).join(slot_name(hour))
}

fn report_dir(home: &Path) -> PathBuf {
    home.join("Library/Application Support/ferun").join(SUBDIR)
}

/// Paths that report publication must never write over. `directories` covers
/// the protected worktree/target ancestor surface; `files` reserves the actual
/// configured inputs file and every configured audit path (including missing
/// named entries that maintenance may create during the run).
#[derive(Debug, Clone, Default)]
pub(super) struct ReportProtection {
    pub directories: Vec<PathBuf>,
    pub files: Vec<PathBuf>,
}

/// Validate report destinations, fixed temporary/final collisions, and their
/// separation from every protected worktree/target before the first write.
/// Nothing is created here.
pub(crate) fn validate_destinations(
    home: &Path,
    protection: &ReportProtection,
) -> Result<(), MaintenanceError> {
    let hour = local_hour(SystemTime::now())?;
    validate_destinations_at(home, protection, hour)
}

fn validate_destinations_at(
    home: &Path,
    protection: &ReportProtection,
    hour: u8,
) -> Result<(), MaintenanceError> {
    if !home.is_absolute()
        || home.to_str().is_none()
        || home.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
    {
        return Err(failure(format!(
            "user home {} is not an absolute normalized UTF-8 path",
            home.display()
        )));
    }
    let home = inputs::trusted_directory(home).map_err(|error| {
        failure(format!(
            "user home {} is not trusted: {error}",
            home.display()
        ))
    })?;
    let state = home.join("Library/Application Support/ferun");
    let reports = state.join(SUBDIR);
    for path in [&state, &reports] {
        inputs::trusted_directory_allow_missing(path).map_err(|error| {
            failure(format!(
                "maintenance report destination {} is not trusted: {error}",
                path.display()
            ))
        })?;
    }
    let canonical_reports = inputs::trusted_directory_allow_missing(&reports).map_err(|error| {
        failure(format!(
            "maintenance report directory is not trusted: {error}"
        ))
    })?;
    let report_exists = fs::symlink_metadata(&canonical_reports)
        .map(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink())
        .unwrap_or(false);
    let report_chain = identity_chain(&reports)?;

    for path in &protection.directories {
        let canonical = inputs::trusted_directory_allow_missing(path).map_err(|error| {
            failure(format!(
                "protected maintenance path {} is not trusted: {error}",
                path.display()
            ))
        })?;
        // The canonical spellings cover absent leaves, where the nearest
        // existing ancestors are not the paths that will eventually be created.
        if canonical_reports.starts_with(&canonical) || canonical.starts_with(&canonical_reports) {
            return Err(overlap(&canonical_reports, &canonical));
        }
        let protected_exists = fs::symlink_metadata(&canonical)
            .map(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink())
            .unwrap_or(false);
        let protected_chain = identity_chain(path)?;
        if report_exists {
            let report_identity = *report_chain
                .last()
                .ok_or_else(|| failure("maintenance report directory has no anchored identity"))?;
            if protected_chain.contains(&report_identity) {
                // A case- or symlink-alias spelling of the report directory, or
                // a protected path below it, resolves to the same anchored inode.
                return Err(overlap(&canonical_reports, &canonical));
            }
        }
        if protected_exists {
            let protected_identity = protected_chain.last().copied().ok_or_else(|| {
                failure(format!(
                    "protected maintenance path {} has no anchored directory identity",
                    path.display()
                ))
            })?;
            if report_chain.contains(&protected_identity) {
                // The protected worktree/target is an ancestor of the report
                // directory (or is the directory itself).
                return Err(overlap(&canonical_reports, &canonical));
            }
        }
    }

    // Every entry publication may create or replace: the state directories,
    // the report directory itself, and the fixed local-hour temporary/final.
    let destinations = [
        home.join("Library"),
        home.join("Library/Application Support"),
        state,
        reports.clone(),
        reports.join(slot_name(hour)),
        reports.join(temp_name(hour)),
    ];
    for candidate in &destinations {
        for protected in &protection.files {
            if report_file_collides(candidate, protected, candidate.parent() == Some(&reports))? {
                return Err(failure(format!(
                    "maintenance report destination {} collides with configured path {}",
                    candidate.display(),
                    protected.display()
                )));
            }
        }
    }
    Ok(())
}

/// A report destination may not alias a configured input/audit path.
fn report_file_collides(
    candidate: &Path,
    protected: &Path,
    slot: bool,
) -> Result<bool, MaintenanceError> {
    let candidate = canonical_file_allow_missing(candidate).map_err(|error| {
        failure(format!(
            "maintenance report destination {} is not trusted: {error}",
            candidate.display()
        ))
    })?;
    let protected = canonical_file_allow_missing(protected).map_err(|error| {
        failure(format!(
            "configured maintenance path {} is not trusted: {error}",
            protected.display()
        ))
    })?;
    if candidate
        .as_os_str()
        .as_bytes()
        .eq_ignore_ascii_case(protected.as_os_str().as_bytes())
    {
        return Ok(true);
    }
    match (
        metadata_if_present(&candidate)?,
        metadata_if_present(&protected)?,
    ) {
        (Some(candidate), Some(protected)) => {
            Ok(LeafIdentity::from_metadata(&candidate) == LeafIdentity::from_metadata(&protected))
        }
        (None, None) if slot => {
            let (Some(candidate_parent), Some(protected_parent)) =
                (candidate.parent(), protected.parent())
            else {
                return Err(failure(
                    "maintenance report collision check has no parent directory",
                ));
            };
            if let (Some(left), Some(right)) = (
                metadata_if_present(candidate_parent)?,
                metadata_if_present(protected_parent)?,
            ) && DirIdentity::from_metadata(&left) == DirIdentity::from_metadata(&right)
            {
                // With no entries for the kernel to resolve, only distinct ASCII
                // basenames can prove separation; don't approximate APFS Unicode folding.
                let fixed = candidate.file_name().unwrap_or_default().as_bytes();
                let configured = protected.file_name().unwrap_or_default().as_bytes();
                return Ok(!configured.is_ascii() || fixed.eq_ignore_ascii_case(configured));
            }
            Ok(false)
        }
        _ => Ok(false),
    }
}

fn metadata_if_present(path: &Path) -> Result<Option<fs::Metadata>, MaintenanceError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(failure(format!(
            "cannot inspect {}: {error}",
            path.display()
        ))),
    }
}

/// Resolve a file candidate while allowing its entire parent suffix to be
/// missing. Inputs files and audits may be created by maintenance after the
/// preflight, so the nearest existing trusted ancestor plus the remaining
/// components is the comparison spelling.
fn canonical_file_allow_missing(path: &Path) -> Result<PathBuf, String> {
    let parent = path
        .parent()
        .ok_or_else(|| "file path has no parent".to_owned())?;
    let name = path
        .file_name()
        .ok_or_else(|| "file path has no basename".to_owned())?;
    let parent =
        inputs::trusted_directory_allow_missing(parent).map_err(|error| error.to_string())?;
    let candidate = parent.join(name);
    match fs::symlink_metadata(&candidate) {
        Ok(_) => fs::canonicalize(&candidate).or(Ok(candidate)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(candidate),
        Err(error) => Err(format!("cannot inspect {}: {error}", candidate.display())),
    }
}

fn overlap(reports: &Path, protected: &Path) -> MaintenanceError {
    failure(format!(
        "maintenance report directory {} overlaps protected path {}",
        reports.display(),
        protected.display()
    ))
}

/// Ancestor identities of the nearest existing prefix of an absolute path.
/// `inputs::trusted_directory_allow_missing` has already followed/validated
/// aliases and appended a missing suffix; walking canonical components here
/// therefore sees only real, trusted directories for the existing prefix.
fn identity_chain(path: &Path) -> Result<Vec<DirIdentity>, MaintenanceError> {
    let canonical = inputs::trusted_directory_allow_missing(path).map_err(|error| {
        failure(format!(
            "maintenance path {} is not trusted: {error}",
            path.display()
        ))
    })?;
    let mut chain = Vec::new();
    let mut current = PathBuf::new();
    for component in canonical.components() {
        match component {
            Component::RootDir => current.push("/"),
            Component::CurDir => continue,
            Component::Normal(name) => current.push(name),
            Component::ParentDir | Component::Prefix(_) => {
                return Err(failure(format!(
                    "maintenance path {} is not absolute and normalized",
                    canonical.display()
                )));
            }
        }
        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if !metadata.is_dir() || metadata.file_type().is_symlink() {
                    return Err(failure(format!(
                        "maintenance path ancestor {} is not a real directory",
                        current.display()
                    )));
                }
                chain.push(DirIdentity::from_metadata(&metadata));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => break,
            Err(error) => {
                return Err(failure(format!(
                    "cannot inspect maintenance path ancestor {}: {error}",
                    current.display()
                )));
            }
        }
    }
    if chain.is_empty() {
        return Err(failure(format!(
            "maintenance path {} has no anchored ancestor",
            canonical.display()
        )));
    }
    Ok(chain)
}

/// Serialize one complete report, validate destinations, then publish atomically
/// to the reserved local-hour slot. The returned report keeps the held file
/// descriptor and identity for the caller's final summary recheck.
pub(super) fn publish_report(
    report: &super::MaintenanceReport,
    home: &Path,
    protection: &ReportProtection,
) -> Result<PublishedReport, MaintenanceError> {
    publish_report_at(report, home, protection, SystemTime::now())
}

fn publish_report_at(
    report: &super::MaintenanceReport,
    home: &Path,
    protection: &ReportProtection,
    now: SystemTime,
) -> Result<PublishedReport, MaintenanceError> {
    let hour = local_hour(now)?;
    validate_destinations_at(home, protection, hour)?;
    let bytes =
        serde_json::to_vec_pretty(report).map_err(|source| MaintenanceError::Report { source })?;
    let final_name = slot_name(hour);
    let temp_name = temp_name(hour);

    let store = open_report_dir(home)?;
    // Recheck after creation: the report directory now has its real anchored
    // identity, and no report file has been written yet.
    validate_destinations_at(home, protection, hour)?;
    let existing = validate_final_slot(store.dir.as_raw_fd(), &final_name)?;
    let (temp, temp_identity) = prepare_temp(store.dir.as_raw_fd(), &temp_name)?;
    write_temp(
        &temp,
        &temp_name,
        store.dir.as_raw_fd(),
        temp_identity,
        &bytes,
    )?;

    // Narrow the foreign-replacement race to the last moment before rename.
    let current = validate_final_slot(store.dir.as_raw_fd(), &final_name)?;
    if current != existing {
        return Err(failure(format!(
            "maintenance report slot {} changed during publication",
            store.dir_path.join(&final_name).display()
        )));
    }
    let named_temp = fstatat_leaf(store.dir.as_raw_fd(), &temp_name).map_err(|error| {
        failure(format!(
            "cannot re-inspect maintenance report temporary {}: {error}",
            store.dir_path.join(&temp_name).display()
        ))
    })?;
    if !stat_is_replaceable_regular(&named_temp)
        || LeafIdentity::from_stat(&named_temp) != temp_identity
        || !stat_is_private_regular(&named_temp)
    {
        return Err(failure(format!(
            "maintenance report temporary {} changed during publication",
            store.dir_path.join(&temp_name).display()
        )));
    }
    rename_at(
        store.dir.as_raw_fd(),
        &temp_name,
        store.dir.as_raw_fd(),
        &final_name,
    )
    .map_err(|error| {
        failure(format!(
            "cannot publish maintenance report as {}: {error}",
            store.dir_path.join(&final_name).display()
        ))
    })?;
    fsync_dir(store.dir.as_raw_fd()).map_err(|error| {
        failure(format!(
            "cannot sync the maintenance report directory: {error}"
        ))
    })?;

    let (report, identity) =
        open_verified_final(store.dir.as_raw_fd(), &final_name, &store.dir_path)?;
    if identity != temp_identity {
        return Err(failure(format!(
            "published maintenance report {} does not resolve to the written inode",
            store.dir_path.join(&final_name).display()
        )));
    }
    let path = store.dir_path.join(&final_name);
    if !path.is_absolute() {
        return Err(failure(format!(
            "published maintenance report path {} is not absolute",
            path.display()
        )));
    }
    let published = PublishedReport {
        path,
        dir: store.dir,
        report,
        identity,
    };
    published.recheck()?;
    Ok(published)
}

fn open_report_dir(home: &Path) -> Result<ReportDir, MaintenanceError> {
    let home = inputs::trusted_directory(home).map_err(|error| {
        failure(format!(
            "user home {} is not trusted: {error}",
            home.display()
        ))
    })?;
    let mut dir = open_dir_path(&home).map_err(|error| {
        failure(format!(
            "cannot open user home {} without following links: {error}",
            home.display()
        ))
    })?;
    let mut current = home.clone();
    for (name, private) in [
        ("Library", false),
        ("Application Support", false),
        ("ferun", true),
        (SUBDIR, true),
    ] {
        current.push(name);
        dir = open_or_create_child(&dir, name, &current, private)?;
    }
    lock_dir(&dir)?;
    Ok(ReportDir {
        dir,
        dir_path: current,
    })
}

fn open_dir_path(path: &Path) -> io::Result<File> {
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn open_or_create_child(
    parent: &File,
    name: &str,
    path: &Path,
    private: bool,
) -> Result<File, MaintenanceError> {
    match mkdirat(parent.as_raw_fd(), name) {
        Ok(()) => {}
        Err(error) if error.raw_os_error() == Some(libc::EEXIST) => {}
        Err(error) => {
            return Err(failure(format!(
                "cannot create maintenance state directory {}: {error}",
                path.display()
            )));
        }
    }
    let resolved = inputs::trusted_directory(path)
        .or_else(|_| inputs::trusted_directory_allow_missing(path))
        .map_err(|error| {
            failure(format!(
                "maintenance state directory {} is not trusted: {error}",
                path.display()
            ))
        })?;
    if resolved != path {
        return Err(failure(format!(
            "maintenance state directory {} is aliased to {}",
            path.display(),
            resolved.display()
        )));
    }
    let dir = open_directory_at(parent.as_raw_fd(), name).map_err(|error| {
        failure(format!(
            "cannot open maintenance state directory {} without following links: {error}",
            path.display()
        ))
    })?;
    let metadata = dir
        .metadata()
        .map_err(|error| failure(format!("cannot fstat {}: {error}", path.display())))?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != unsafe { libc::geteuid() }
        || (private && metadata.mode() & 0o077 != 0)
    {
        return Err(failure(format!(
            "maintenance state directory {} must be a {}-owned real directory{}",
            path.display(),
            unsafe { libc::geteuid() },
            if private { " with owner-only mode" } else { "" }
        )));
    }
    Ok(dir)
}

fn open_directory_at(dir_fd: std::os::fd::RawFd, name: &str) -> io::Result<File> {
    let c_name = cstring(name)?;
    let fd = unsafe {
        libc::openat(
            dir_fd,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn mkdirat(dir_fd: std::os::fd::RawFd, name: &str) -> io::Result<()> {
    let c_name = cstring(name)?;
    if unsafe { libc::mkdirat(dir_fd, c_name.as_ptr(), 0o700) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn open_leaf_ro(dir_fd: std::os::fd::RawFd, name: &str) -> io::Result<File> {
    let c_name = cstring(name)?;
    let fd = unsafe {
        libc::openat(
            dir_fd,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Open a temporary for overwrite without truncating before the existing entry
/// has passed every ownership/link/type and anchored-identity check.
fn open_leaf_rw(dir_fd: std::os::fd::RawFd, name: &str) -> io::Result<File> {
    let c_name = cstring(name)?;
    let fd = unsafe {
        libc::openat(
            dir_fd,
            c_name.as_ptr(),
            libc::O_WRONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn create_exclusive(dir_fd: std::os::fd::RawFd, name: &str) -> io::Result<File> {
    let c_name = cstring(name)?;
    let fd = unsafe {
        libc::openat(
            dir_fd,
            c_name.as_ptr(),
            libc::O_WRONLY
                | libc::O_CREAT
                | libc::O_EXCL
                | libc::O_NOFOLLOW
                | libc::O_NONBLOCK
                | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn fstatat_lookup(dir_fd: std::os::fd::RawFd, name: &str) -> io::Result<libc::stat> {
    let c_name = cstring(name)?;
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe {
        libc::fstatat(
            dir_fd,
            c_name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { stat.assume_init() })
}

fn fstatat_leaf(dir_fd: std::os::fd::RawFd, name: &str) -> io::Result<libc::stat> {
    fstatat_optional(dir_fd, name)?.ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT))
}

/// A positive kernel lookup can be a Unicode alias. Require a directory entry
/// with both the exact stored bytes and the looked-up inode in this held dir.
fn fstatat_optional(dir_fd: std::os::fd::RawFd, name: &str) -> io::Result<Option<libc::stat>> {
    let lookup = match fstatat_lookup(dir_fd, name) {
        Ok(stat) => Some(stat),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    let entries = super::proof::read_directory_entries_with(dir_fd, |bytes, ino| {
        (
            bytes == name.as_bytes(),
            bytes.eq_ignore_ascii_case(name.as_bytes()),
            ino,
        )
    })?;
    let mut exact_inode = None;
    for (exact, ascii_alias, ino) in entries {
        if exact {
            exact_inode = Some(ino);
        } else if ascii_alias {
            // Preserve the existing refusal even on a case-sensitive volume.
            return Err(io::Error::other(format!(
                "report entry {name} has a different spelling"
            )));
        }
    }
    if lookup.as_ref().map(|stat| stat.st_ino) != exact_inode {
        return Err(io::Error::other(format!(
            "report entry {name} has a different spelling or changed during lookup"
        )));
    }
    Ok(lookup)
}

fn stat_dev(stat: &libc::stat) -> u64 {
    #[cfg(target_os = "macos")]
    {
        stat.st_dev as u64
    }
    #[cfg(not(target_os = "macos"))]
    {
        stat.st_dev
    }
}

fn stat_mode(stat: &libc::stat) -> u32 {
    u32::from(stat.st_mode)
}

fn stat_is_private_regular(stat: &libc::stat) -> bool {
    (stat_mode(stat) & u32::from(libc::S_IFMT)) == u32::from(libc::S_IFREG)
        && u32::from(stat.st_nlink) == 1
        && stat.st_uid == unsafe { libc::geteuid() }
        && stat_mode(stat) & 0o077 == 0
}

/// The final slot may lose only a private, owner-only, singly-linked regular
/// file. Immutable entries are refused so repeated attempts cannot grow the
/// report directory while the OS keeps rejecting the replacement.
fn stat_is_replaceable_regular(stat: &libc::stat) -> bool {
    stat_is_private_regular(stat) && !stat_is_immutable(stat)
}

#[cfg(target_os = "macos")]
fn stat_is_immutable(stat: &libc::stat) -> bool {
    stat.st_flags & (libc::UF_IMMUTABLE | libc::SF_IMMUTABLE) != 0
}

#[cfg(not(target_os = "macos"))]
fn stat_is_immutable(_stat: &libc::stat) -> bool {
    true
}

fn validate_final_slot(
    dir_fd: std::os::fd::RawFd,
    name: &str,
) -> Result<Option<LeafIdentity>, MaintenanceError> {
    let Some(stat) = fstatat_optional(dir_fd, name).map_err(|error| {
        failure(format!(
            "cannot inspect existing maintenance report slot {name}: {error}"
        ))
    })?
    else {
        return Ok(None);
    };
    if !stat_is_private_regular(&stat) {
        return Err(failure(format!(
            "existing maintenance report slot {name} is not a private, singly-linked regular file"
        )));
    }
    if stat_is_immutable(&stat) {
        return Err(failure(format!(
            "existing maintenance report slot {name} is immutable"
        )));
    }
    let identity = LeafIdentity::from_stat(&stat);
    let file = open_leaf_ro(dir_fd, name).map_err(|error| {
        failure(format!(
            "cannot open existing maintenance report slot {name} without following links: {error}"
        ))
    })?;
    let held = file
        .metadata()
        .map_err(|error| failure(format!("cannot fstat existing report slot {name}: {error}")))?;
    if !held.is_file()
        || held.nlink() != 1
        || held.uid() != unsafe { libc::geteuid() }
        || held.mode() & 0o077 != 0
        || LeafIdentity::from_metadata(&held) != identity
    {
        return Err(failure(format!(
            "existing maintenance report slot {name} changed while it was opened"
        )));
    }
    let named = fstatat_leaf(dir_fd, name).map_err(|error| {
        failure(format!(
            "cannot re-inspect existing report slot {name}: {error}"
        ))
    })?;
    if !stat_is_replaceable_regular(&named) || LeafIdentity::from_stat(&named) != identity {
        return Err(failure(format!(
            "existing maintenance report slot {name} was replaced"
        )));
    }
    Ok(Some(identity))
}

fn prepare_temp(
    dir_fd: std::os::fd::RawFd,
    name: &str,
) -> Result<(File, LeafIdentity), MaintenanceError> {
    let (file, expected) = match fstatat_optional(dir_fd, name).map_err(|error| {
        failure(format!(
            "cannot inspect maintenance report temporary {name}: {error}"
        ))
    })? {
        Some(stat) => {
            if !stat_is_private_regular(&stat) {
                return Err(failure(format!(
                    "existing maintenance report temporary {name} is not a private, singly-linked regular file"
                )));
            }
            if stat_is_immutable(&stat) {
                return Err(failure(format!(
                    "existing maintenance report temporary {name} is immutable"
                )));
            }
            let expected = LeafIdentity::from_stat(&stat);
            let file = open_leaf_rw(dir_fd, name).map_err(|error| {
                failure(format!(
                    "cannot reopen maintenance report temporary {name} without following links: {error}"
                ))
            })?;
            (file, Some(expected))
        }
        None => {
            let file = create_exclusive(dir_fd, name).map_err(|error| {
                failure(format!(
                    "cannot create exclusive maintenance report temporary {name}: {error}"
                ))
            })?;
            (file, None)
        }
    };
    let identity = verify_temp_identity(dir_fd, name, &file, expected)?;
    Ok((file, identity))
}

fn verify_temp_identity(
    dir_fd: std::os::fd::RawFd,
    name: &str,
    file: &File,
    expected: Option<LeafIdentity>,
) -> Result<LeafIdentity, MaintenanceError> {
    let metadata = file
        .metadata()
        .map_err(|error| failure(format!("cannot fstat report temporary {name}: {error}")))?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(failure(format!(
            "maintenance report temporary {name} is not a private, singly-linked regular file"
        )));
    }
    let named = fstatat_leaf(dir_fd, name).map_err(|error| {
        failure(format!(
            "cannot inspect maintenance report temporary {name}: {error}"
        ))
    })?;
    if !stat_is_private_regular(&named) {
        return Err(failure(format!(
            "maintenance report temporary {name} is not a private, singly-linked regular file"
        )));
    }
    let identity = LeafIdentity::from_metadata(&metadata);
    if LeafIdentity::from_stat(&named) != identity
        || expected.is_some_and(|expected| expected != identity)
    {
        return Err(failure(format!(
            "maintenance report temporary {name} was replaced before writing"
        )));
    }
    Ok(identity)
}

fn write_temp(
    file: &File,
    name: &str,
    dir_fd: std::os::fd::RawFd,
    identity: LeafIdentity,
    bytes: &[u8],
) -> Result<(), MaintenanceError> {
    verify_temp_identity(dir_fd, name, file, Some(identity))?;
    file.set_len(0)
        .and_then(|()| {
            use std::io::Write as _;
            let mut writer = file;
            writer.write_all(bytes)?;
            writer.flush()
        })
        .and_then(|()| file.sync_all())
        .map_err(|error| failure(format!("cannot write report temporary {name}: {error}")))?;
    let after = file
        .metadata()
        .map_err(|error| failure(format!("cannot fstat report temporary {name}: {error}")))?;
    let named = fstatat_leaf(dir_fd, name).map_err(|error| {
        failure(format!(
            "cannot re-inspect report temporary {name}: {error}"
        ))
    })?;
    if !stat_is_private_regular(&named)
        || LeafIdentity::from_metadata(&after) != identity
        || LeafIdentity::from_stat(&named) != identity
        || after.len() != bytes.len() as u64
    {
        return Err(failure(format!(
            "maintenance report temporary {name} changed while it was written"
        )));
    }
    Ok(())
}

fn open_verified_final(
    dir_fd: std::os::fd::RawFd,
    name: &str,
    dir_path: &Path,
) -> Result<(File, LeafIdentity), MaintenanceError> {
    let stat = fstatat_leaf(dir_fd, name).map_err(|error| {
        failure(format!(
            "cannot inspect published maintenance report {}: {error}",
            dir_path.join(name).display()
        ))
    })?;
    let file = open_leaf_ro(dir_fd, name).map_err(|error| {
        failure(format!(
            "cannot open published maintenance report {}: {error}",
            dir_path.join(name).display()
        ))
    })?;
    let metadata = file
        .metadata()
        .map_err(|error| failure(format!("cannot fstat published report: {error}")))?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(failure(format!(
            "published maintenance report {} is not a private, singly-linked regular file",
            dir_path.join(name).display()
        )));
    }
    if !stat_is_replaceable_regular(&stat) {
        return Err(failure(format!(
            "published maintenance report {} is not replaceable",
            dir_path.join(name).display()
        )));
    }
    let identity = LeafIdentity::from_metadata(&metadata);
    if LeafIdentity::from_stat(&stat) != identity {
        return Err(failure(format!(
            "published maintenance report {} does not resolve to the held inode",
            dir_path.join(name).display()
        )));
    }
    Ok((file, identity))
}

fn rename_at(
    from_fd: std::os::fd::RawFd,
    from: &str,
    to_fd: std::os::fd::RawFd,
    to: &str,
) -> io::Result<()> {
    let from = cstring(from)?;
    let to = cstring(to)?;
    if unsafe { libc::renameat(from_fd, from.as_ptr(), to_fd, to.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn fsync_dir(dir_fd: std::os::fd::RawFd) -> io::Result<()> {
    if unsafe { libc::fsync(dir_fd) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn cstring(name: &str) -> io::Result<std::ffi::CString> {
    std::ffi::CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains NUL"))
}

fn lock_dir(dir: &File) -> Result<(), MaintenanceError> {
    // Serialize publication on the verified report directory itself; no
    // separate lock file can be replaced or raced into a different inode. The
    // lock is nonblocking: a concurrent scheduled run fails closed instead of
    // waiting past its maintenance window. A bounded retry absorbs a duplicate
    // file description inherited by a just-forked child before its exec closes
    // O_CLOEXEC descriptors; a real concurrent holder still fails quickly.
    const ATTEMPTS: usize = 100;
    for attempt in 0..ATTEMPTS {
        if unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EWOULDBLOCK)
            && error.raw_os_error() != Some(libc::EAGAIN)
        {
            return Err(failure(format!(
                "cannot lock the maintenance report directory: {error}"
            )));
        }
        if attempt + 1 < ATTEMPTS {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
    Err(failure("maintenance report publication is busy"))
}

fn local_hour(now: SystemTime) -> Result<u8, MaintenanceError> {
    let seconds = now
        .duration_since(UNIX_EPOCH)
        .map_err(|error| failure(format!("system clock is before the Unix epoch: {error}")))?
        .as_secs();
    let seconds = libc::time_t::try_from(seconds)
        .map_err(|_| failure("system clock is outside the supported local-time range"))?;
    let mut tm = unsafe { std::mem::zeroed::<libc::tm>() };
    if unsafe { libc::localtime_r(&seconds, &mut tm) }.is_null() {
        return Err(failure("cannot resolve the current local hour"));
    }
    u8::try_from(tm.tm_hour)
        .ok()
        .filter(|hour| *hour < 24)
        .ok_or_else(|| failure("local time returned an invalid hour"))
}

fn slot_name(hour: u8) -> String {
    format!("maintenance-{hour:02}.json")
}

fn temp_name(hour: u8) -> String {
    format!(".maintenance-{hour:02}.tmp")
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::time::Duration;

    fn fixture() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(dir.path()).unwrap();
        (dir, home)
    }

    fn report() -> super::super::MaintenanceReport {
        super::super::MaintenanceReport {
            schema: super::super::SCHEMA,
            discovered: Vec::new(),
            targets: Vec::new(),
        }
    }

    fn reports_dir(home: &Path) -> PathBuf {
        report_dir(home)
    }

    fn create_private_reports_dir(home: &Path) -> PathBuf {
        let dir = reports_dir(home);
        fs::create_dir_all(&dir).unwrap();
        let state = home.join("Library/Application Support/ferun");
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn write_private(path: &Path, bytes: &[u8]) {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        file.write_all(bytes).unwrap();
    }

    fn entry_names(dir: &Path) -> Vec<String> {
        let mut names = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect::<Vec<_>>();
        names.sort();
        names
    }

    fn local_timestamp(hour: u8) -> SystemTime {
        let mut tm = unsafe { std::mem::zeroed::<libc::tm>() };
        tm.tm_year = 2026 - 1900;
        tm.tm_mon = 5; // June
        tm.tm_mday = 1;
        tm.tm_hour = libc::c_int::from(hour);
        tm.tm_min = 0;
        tm.tm_sec = 0;
        tm.tm_isdst = -1;
        let seconds = unsafe { libc::mktime(&mut tm) };
        assert!(seconds >= 0, "mktime failed for local hour {hour}");
        UNIX_EPOCH + Duration::from_secs(seconds as u64)
    }

    fn publish_at(home: &Path, hour: u8) -> Result<PublishedReport, MaintenanceError> {
        publish_report_at(
            &report(),
            home,
            &ReportProtection::default(),
            local_timestamp(hour),
        )
    }

    fn directories(paths: &[&Path]) -> ReportProtection {
        ReportProtection {
            directories: paths.iter().map(|path| path.to_path_buf()).collect(),
            files: Vec::new(),
        }
    }

    #[test]
    fn injected_clock_covers_the_24_local_hour_slots() {
        let (_dir, home) = fixture();
        for hour in 0..24_u8 {
            assert_eq!(local_hour(local_timestamp(hour)).unwrap(), hour);
            let published = publish_at(&home, hour).unwrap();
            assert_eq!(
                published
                    .path()
                    .file_name()
                    .and_then(std::ffi::OsStr::to_str),
                Some(format!("maintenance-{hour:02}.json").as_str())
            );
            assert_eq!(
                published.path().parent(),
                Some(reports_dir(&home).as_path())
            );
        }
        let names = entry_names(&reports_dir(&home));
        assert_eq!(names.len(), 24, "{names:?}");
        for hour in 0..24_u8 {
            assert!(
                names.contains(&format!("maintenance-{hour:02}.json")),
                "missing local hour {hour}: {names:?}"
            );
        }
    }

    #[test]
    fn repeated_publication_replaces_only_the_reserved_local_hour_slot() {
        let (_dir, home) = fixture();
        publish_at(&home, 7).unwrap();
        publish_at(&home, 7).unwrap();
        let dir = reports_dir(&home);
        assert_eq!(
            entry_names(&dir),
            vec!["maintenance-07.json".to_owned()],
            "the same local hour must reuse its exact slot and temporary"
        );
        let metadata = fs::symlink_metadata(dir.join("maintenance-07.json")).unwrap();
        assert_eq!(metadata.mode() & 0o077, 0);
        assert_eq!(metadata.nlink(), 1);
        let text = fs::read_to_string(dir.join("maintenance-07.json")).unwrap();
        assert_eq!(text, serde_json::to_string_pretty(&report()).unwrap());
    }

    #[test]
    fn publication_preserves_logs_old_reports_store_and_unexpected_entries() {
        let (_dir, home) = fixture();
        let dir = create_private_reports_dir(&home);
        fs::create_dir_all(dir.join(".store")).unwrap();
        let old_report = dir.join("maintenance-00.json");
        let log = home
            .join("Library/Application Support/ferun")
            .join("job.stdout.log");
        fs::write(&log, b"launchd log\n").unwrap();
        write_private(&old_report, b"old report\n");
        write_private(&dir.join(".store/published.jsonl"), b"old registry\n");
        write_private(&dir.join("unexpected.bin"), b"unexpected\n");
        let old = fs::symlink_metadata(&old_report).unwrap();

        publish_at(&home, 23).unwrap();

        assert_eq!(fs::read(&log).unwrap(), b"launchd log\n");
        let still_old = fs::symlink_metadata(&old_report).unwrap();
        assert_eq!((still_old.dev(), still_old.ino()), (old.dev(), old.ino()));
        assert_eq!(fs::read(&old_report).unwrap(), b"old report\n");
        assert_eq!(
            fs::read(dir.join(".store/published.jsonl")).unwrap(),
            b"old registry\n"
        );
        assert_eq!(
            fs::read(dir.join("unexpected.bin")).unwrap(),
            b"unexpected\n"
        );
        assert!(dir.join("maintenance-23.json").is_file());
    }

    #[test]
    fn symlinked_directory_or_hardlinked_final_slots_are_refused_untouched() {
        let (_dir, home) = fixture();
        let dir = create_private_reports_dir(&home);
        let slot = dir.join("maintenance-09.json");
        let target = home.join("target.txt");
        fs::write(&target, b"target\n").unwrap();
        std::os::unix::fs::symlink(&target, &slot).unwrap();
        assert!(publish_at(&home, 9).is_err());
        assert!(
            fs::symlink_metadata(&slot)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(&target).unwrap(), b"target\n");
        fs::remove_file(&slot).unwrap();

        let directory_slot = dir.join("maintenance-09.json");
        fs::create_dir(&directory_slot).unwrap();
        assert!(publish_at(&home, 9).is_err());
        assert!(directory_slot.is_dir());

        let hard_target = home.join("hard.txt");
        fs::write(&hard_target, b"hard\n").unwrap();
        fs::remove_dir(&directory_slot).unwrap();
        std::fs::hard_link(&hard_target, &slot).unwrap();
        assert_eq!(fs::symlink_metadata(&slot).unwrap().nlink(), 2);
        assert!(publish_at(&home, 9).is_err());
        assert_eq!(fs::symlink_metadata(&slot).unwrap().nlink(), 2);
        assert_eq!(fs::read(&hard_target).unwrap(), b"hard\n");
    }

    #[test]
    fn public_final_slots_are_refused_untouched() {
        let (_dir, home) = fixture();
        let dir = create_private_reports_dir(&home);
        let slot = dir.join("maintenance-10.json");
        write_private(&slot, b"public\n");
        let mut permissions = fs::metadata(&slot).unwrap().permissions();
        permissions.set_mode(0o644);
        fs::set_permissions(&slot, permissions).unwrap();
        let before = fs::symlink_metadata(&slot).unwrap();
        assert!(publish_at(&home, 10).is_err());
        let after = fs::symlink_metadata(&slot).unwrap();
        assert_eq!((after.dev(), after.ino()), (before.dev(), before.ino()));
        assert_eq!(after.mode() & 0o077, 0o044);
        assert_eq!(fs::read(&slot).unwrap(), b"public\n");
    }

    #[test]
    fn immutable_slot_fails_without_repeat_growth_and_other_hours_still_update() {
        let (_dir, home) = fixture();
        let dir = reports_dir(&home);
        let published = publish_at(&home, 10).unwrap();
        let slot = published.path().to_path_buf();
        drop(published);
        let c_path = std::ffi::CString::new(slot.as_os_str().as_bytes()).unwrap();
        assert_eq!(
            unsafe { libc::chflags(c_path.as_ptr(), libc::UF_IMMUTABLE) },
            0,
            "chflags failed: {}",
            io::Error::last_os_error()
        );
        let baseline = entry_names(&dir);
        for attempt in 0..30 {
            let error = publish_at(&home, 10).unwrap_err().to_string();
            assert!(error.contains("immutable"), "attempt {attempt}: {error}");
            assert_eq!(entry_names(&dir), baseline, "attempt {attempt}");
        }
        // The same-hour immutable slot does not block another local-hour slot.
        let other = publish_at(&home, 11).unwrap();
        assert!(other.path().is_file());
        assert_eq!(entry_names(&dir).len(), baseline.len() + 1);
        let c_path = std::ffi::CString::new(slot.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::chflags(c_path.as_ptr(), 0) }, 0);
    }

    #[test]
    fn interrupted_valid_temporary_is_reused_after_validation() {
        let (_dir, home) = fixture();
        let dir = create_private_reports_dir(&home);
        let temp = dir.join(".maintenance-12.tmp");
        write_private(&temp, b"partial before interruption");
        let published = publish_at(&home, 12).unwrap();
        assert!(!temp.exists());
        assert_eq!(
            fs::read_to_string(published.path()).unwrap(),
            serde_json::to_string_pretty(&report()).unwrap()
        );
    }

    #[test]
    fn invalid_temporary_is_refused_without_cleanup() {
        let (_dir, home) = fixture();
        let dir = create_private_reports_dir(&home);
        let temp = dir.join(".maintenance-13.tmp");
        let target = home.join("foreign.txt");
        fs::write(&target, b"foreign\n").unwrap();
        std::os::unix::fs::symlink(&target, &temp).unwrap();
        assert!(publish_at(&home, 13).is_err());
        assert!(
            fs::symlink_metadata(&temp)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(&target).unwrap(), b"foreign\n");
    }

    #[test]
    fn report_directory_is_private_and_publication_keeps_the_lock_identity() {
        let (_dir, home) = fixture();
        let published = publish_at(&home, 14).unwrap();
        let dir = reports_dir(&home);
        assert_eq!(fs::symlink_metadata(&dir).unwrap().mode() & 0o077, 0);
        let metadata = fs::symlink_metadata(published.path()).unwrap();
        assert_eq!(metadata.mode() & 0o077, 0);
        assert_eq!(metadata.nlink(), 1);
        assert!(published.path().is_absolute());
        published.recheck().unwrap();
        fs::remove_file(published.path()).unwrap();
        write_private(published.path(), b"replacement");
        assert!(published.recheck().is_err());
    }

    #[test]
    fn publication_fails_closed_when_the_report_directory_is_not_a_real_directory() {
        let (_dir, home) = fixture();
        let state = home.join("Library/Application Support/ferun");
        fs::create_dir_all(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        let real = home.join("real-reports");
        fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, state.join(SUBDIR)).unwrap();
        assert!(publish_at(&home, 15).is_err());
        assert_eq!(fs::read_dir(&real).unwrap().count(), 0);
    }

    #[test]
    fn target_overlap_is_refused_in_both_directions_before_writing() {
        let (_dir, home) = fixture();
        let reports = create_private_reports_dir(&home);
        // Report directory is an ancestor of the protected target.
        let below = reports.join("repo/target");
        fs::create_dir_all(&below).unwrap();
        assert!(validate_destinations(&home, &directories(&[below.as_path()])).is_err());
        assert!(!reports.join("maintenance-16.json").exists());
        // Protected worktree is an ancestor of the report directory.
        let ancestor = home.clone();
        assert!(validate_destinations(&home, &directories(&[ancestor.as_path()])).is_err());
        // A directory adjacent under the same state parent is not an overlap.
        let adjacent = home.join("Library/Application Support/ferun/repo/target");
        fs::create_dir_all(&adjacent).unwrap();
        assert!(validate_destinations(&home, &directories(&[adjacent.as_path()])).is_ok());
    }

    #[test]
    fn case_spelling_alias_of_the_report_directory_is_refused() {
        let (_dir, home) = fixture();
        let reports = create_private_reports_dir(&home);
        let alias = PathBuf::from(reports.to_string_lossy().to_uppercase());
        if fs::symlink_metadata(&alias).is_err() {
            eprintln!("skipping case-spelling alias check on a case-sensitive filesystem");
            return;
        }
        assert!(validate_destinations(&home, &directories(&[alias.as_path()])).is_err());
        assert!(!reports.join("maintenance-17.json").exists());
    }

    #[test]
    fn publication_is_serialized_by_a_nonblocking_directory_lock() {
        let (_dir, home) = fixture();
        publish_at(&home, 18).unwrap();
        let dir = reports_dir(&home);
        let held = open_dir_path(&dir).unwrap();
        lock_dir(&held).unwrap();
        let error = publish_at(&home, 18).unwrap_err().to_string();
        assert!(error.contains("busy"), "{error}");
        assert_eq!(unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_UN) }, 0);
        publish_at(&home, 18).unwrap();
    }

    #[test]
    fn casefold_final_alias_is_refused_before_any_open_or_truncate() {
        let (_dir, home) = fixture();
        let dir = create_private_reports_dir(&home);
        let alias = dir.join("Maintenance-09.JSON");
        write_private(&alias, b"foreign alias content\n");
        let before = fs::symlink_metadata(&alias).unwrap();
        let error = publish_at(&home, 9).unwrap_err().to_string();
        assert!(error.contains("different spelling"), "{error}");
        let after = fs::symlink_metadata(&alias).unwrap();
        assert_eq!((after.dev(), after.ino()), (before.dev(), before.ino()));
        assert_eq!(fs::read(&alias).unwrap(), b"foreign alias content\n");
        assert_eq!(entry_names(&dir), vec!["Maintenance-09.JSON".to_owned()]);
    }

    #[test]
    fn unicode_folded_final_alias_is_preserved_without_writing() {
        let (_root, home) = fixture();
        let dir = create_private_reports_dir(&home);
        let name = "maintenance-07.jſon";
        let alias = dir.join(name);
        write_private(&alias, b"foreign alias content\n");
        let before = fs::symlink_metadata(&alias).unwrap();
        match fs::symlink_metadata(dir.join("maintenance-07.json")) {
            Ok(lookup) => assert_eq!((lookup.dev(), lookup.ino()), (before.dev(), before.ino())),
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    && std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true") =>
            {
                return;
            }
            Err(error) => panic!("default APFS must resolve the Unicode alias: {error}"),
        }
        assert_eq!(entry_names(&dir), [name]);

        assert!(publish_at(&home, 7).is_err());
        assert_eq!(entry_names(&dir), [name]);
        let after = fs::symlink_metadata(&alias).unwrap();
        assert_eq!((after.dev(), after.ino()), (before.dev(), before.ino()));
        assert_eq!(fs::read(&alias).unwrap(), b"foreign alias content\n");
    }

    #[test]
    fn casefold_temporary_alias_is_refused_before_any_open_or_truncate() {
        let (_dir, home) = fixture();
        let dir = create_private_reports_dir(&home);
        let alias = dir.join(".Maintenance-12.TMP");
        write_private(&alias, b"foreign temporary content\n");
        let before = fs::symlink_metadata(&alias).unwrap();
        if std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true") {
            let lookup = fs::symlink_metadata(dir.join(".maintenance-12.tmp")).unwrap();
            assert_eq!((lookup.dev(), lookup.ino()), (before.dev(), before.ino()));
        }
        let error = publish_at(&home, 12).unwrap_err().to_string();
        assert!(error.contains("different spelling"), "{error}");
        let after = fs::symlink_metadata(&alias).unwrap();
        assert_eq!((after.dev(), after.ino()), (before.dev(), before.ino()));
        assert_eq!(fs::read(&alias).unwrap(), b"foreign temporary content\n");
        assert_eq!(entry_names(&dir), vec![".Maintenance-12.TMP".to_owned()]);
    }

    #[test]
    fn casefold_rename_of_a_published_final_fails_the_summary_recheck() {
        let (_dir, home) = fixture();
        let published = publish_at(&home, 19).unwrap();
        let final_path = published.path().to_path_buf();
        let alias = reports_dir(&home).join("Maintenance-19.JSON");
        fs::rename(&final_path, &alias).unwrap();
        assert!(published.recheck().is_err());
        assert_eq!(
            fs::read(&alias).unwrap(),
            serde_json::to_string_pretty(&report())
                .unwrap()
                .into_bytes()
        );
    }

    #[test]
    fn fixed_final_collision_with_casefold_audit_alias_preserves_content() {
        let (_dir, home) = fixture();
        let dir = create_private_reports_dir(&home);
        let audit_alias = dir.join("Maintenance-10.JSON");
        write_private(&audit_alias, b"audit sentinel\n");
        let protection = ReportProtection {
            directories: Vec::new(),
            files: vec![audit_alias.clone()],
        };
        let error = validate_destinations_at(&home, &protection, 10)
            .unwrap_err()
            .to_string();
        assert!(error.contains("collides"), "{error}");
        assert_eq!(fs::read(&audit_alias).unwrap(), b"audit sentinel\n");
        assert_eq!(entry_names(&dir), vec!["Maintenance-10.JSON".to_owned()]);
    }

    #[test]
    fn absent_unicode_audit_in_the_report_directory_blocks_publication() {
        let (_root, home) = fixture();
        let dir = create_private_reports_dir(&home);
        let alias_dir = home.join("alias");
        std::os::unix::fs::symlink(&dir, &alias_dir).unwrap();
        let mut protection = ReportProtection {
            directories: Vec::new(),
            files: vec![alias_dir.join("maintenance-07.jſon")],
        };
        let now = local_timestamp(7);
        assert!(!dir.join("maintenance-07.json").exists());
        assert!(!protection.files[0].exists());
        assert!(publish_report_at(&report(), &home, &protection, now).is_err());
        assert!(entry_names(&dir).is_empty(), "preflight must not write");

        protection.files[0] = alias_dir.join("audit.jsonl");
        let published = publish_report_at(&report(), &home, &protection, now).unwrap();
        assert_eq!(entry_names(&dir), ["maintenance-07.json"]);
        assert_eq!(published.path(), dir.join("maintenance-07.json"));
    }

    #[test]
    fn fixed_temporary_collision_with_configured_input_preserves_content() {
        let (_dir, home) = fixture();
        let dir = create_private_reports_dir(&home);
        let input = dir.join(".maintenance-11.tmp");
        write_private(&input, b"inputs sentinel\n");
        let protection = ReportProtection {
            directories: Vec::new(),
            files: vec![input.clone()],
        };
        let error = validate_destinations_at(&home, &protection, 11)
            .unwrap_err()
            .to_string();
        assert!(error.contains("collides"), "{error}");
        assert_eq!(fs::read(&input).unwrap(), b"inputs sentinel\n");
        assert_eq!(entry_names(&dir), vec![".maintenance-11.tmp".to_owned()]);
    }

    #[test]
    fn fixed_final_collision_with_existing_audit_inode_preserves_content() {
        let (_dir, home) = fixture();
        let dir = create_private_reports_dir(&home);
        let final_path = dir.join("maintenance-13.json");
        write_private(&final_path, b"audit inode sentinel\n");
        let protection = ReportProtection {
            directories: Vec::new(),
            files: vec![final_path.clone()],
        };
        let error = validate_destinations_at(&home, &protection, 13)
            .unwrap_err()
            .to_string();
        assert!(error.contains("collides"), "{error}");
        assert_eq!(fs::read(&final_path).unwrap(), b"audit inode sentinel\n");
    }

    #[test]
    fn fixed_final_collision_with_hardlinked_audit_identity_preserves_content() {
        let (_dir, home) = fixture();
        let dir = create_private_reports_dir(&home);
        let final_path = dir.join("maintenance-14.json");
        write_private(&final_path, b"hardlink audit sentinel\n");
        let audit = home.join("audit.jsonl");
        fs::hard_link(&final_path, &audit).unwrap();
        let protection = ReportProtection {
            directories: Vec::new(),
            files: vec![audit.clone()],
        };
        let error = validate_destinations_at(&home, &protection, 14)
            .unwrap_err()
            .to_string();
        assert!(error.contains("collides"), "{error}");
        assert_eq!(fs::read(&final_path).unwrap(), b"hardlink audit sentinel\n");
        assert_eq!(fs::read(&audit).unwrap(), b"hardlink audit sentinel\n");
        assert_eq!(fs::symlink_metadata(&final_path).unwrap().nlink(), 2);
    }
}
