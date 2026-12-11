//! Private full-report publication and bounded retention for default `maintain`.
//!
//! The ordinary `maintain` contract keeps stdout/stderr to one short summary and
//! publishes the complete `ferun.maintenance/v1` report below the app's existing
//! state directory:
//!
//! `<state>/maintenance-reports/` plus a private `.store/` containing a lock and
//! the publication registry.
//!
//! Ownership is explicit, never inferred from a report-like name, mode, owner,
//! or envelope. Each successful publication records its exact `(name, dev,
//! ino)` in the registry under the store lock, and retention reopens the entry
//! through a no-follow descriptor bound to the held directory before unlink.
//! Any entry whose device/inode identity changed, or that was never registered,
//! is preserved.
//!
//! Destinations and protected worktree/target separation are validated before
//! any write. Creation, verification, publication, and unlink are anchored to
//! held no-follow parent descriptors; no `create_dir_all`, recursive chmod, or
//! path reopen is used after validation.

use super::MaintenanceError;
use crate::install::inputs;
use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Private report subdirectory below the existing Ferun state directory.
pub(super) const SUBDIR: &str = "maintenance-reports";
/// Private store directory (lock and registry) below the report directory.
pub(super) const STORE_DIR: &str = ".store";
const REGISTRY_NAME: &str = "published.jsonl";
const REGISTRY_SCHEMA: &str = "ferun.maintenance.report-registry/v1";
/// Newest reports retained for complete runs.
pub(super) const KEEP: usize = 24;

const REPORT_PREFIX: &[u8] = b"maintenance-";
const REPORT_SUFFIX: &[u8] = b".json";
const TEMP_PREFIX: &str = ".maintenance-report-";
const NONCE_HEX_LEN: usize = 32;
const MAX_REGISTRY_BYTES: u64 = 1024 * 1024;
static PUBLISH_COUNTER: AtomicU64 = AtomicU64::new(0);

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
}

/// One publication recorded in the private registry.
#[derive(Debug, Clone)]
struct Entry {
    name: String,
    identity: LeafIdentity,
}

/// Verified report directory and its private store.
struct Store {
    dir: File,
    dir_path: PathBuf,
    store: File,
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
                "published maintenance report {} is no longer present: {error}",
                self.path.display()
            ))
        })?;
        let held = self.report.metadata().map_err(|error| {
            failure(format!(
                "cannot fstat published maintenance report {}: {error}",
                self.path.display()
            ))
        })?;
        if !stat_is_private_regular(&stat)
            || identity_from_stat(&stat) != self.identity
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

/// Validate report destinations and their separation from every protected
/// worktree/target before the first write. Nothing is created here.
pub(crate) fn validate_destinations(
    home: &Path,
    protected: &[PathBuf],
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
    let state = home.join("Library/Application Support/ferun");
    let reports = state.join(SUBDIR);
    let store = reports.join(STORE_DIR);
    for path in [&state, &reports, &store] {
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
    for path in protected {
        let canonical = inputs::trusted_directory_allow_missing(path).map_err(|error| {
            failure(format!(
                "protected maintenance path {} is not trusted: {error}",
                path.display()
            ))
        })?;
        if canonical_reports.starts_with(&canonical) || canonical.starts_with(&canonical_reports) {
            return Err(failure(format!(
                "maintenance report directory {} overlaps protected path {}",
                canonical_reports.display(),
                canonical.display()
            )));
        }
    }
    Ok(())
}

/// Serialize one complete report, validate destinations, then publish atomically
/// under a unique name. The returned report keeps the held file descriptor and
/// identity for the caller's final summary recheck.
pub(super) fn publish_report(
    report: &super::MaintenanceReport,
    home: &Path,
    protected: &[PathBuf],
) -> Result<PublishedReport, MaintenanceError> {
    validate_destinations(home, protected)?;
    let bytes =
        serde_json::to_vec_pretty(report).map_err(|source| MaintenanceError::Report { source })?;
    let store = open_store(home)?;
    let mut entries = read_registry(&store.store)?;
    let published = publish_locked(&store, &mut entries, &bytes, KEEP)?;
    rewrite_registry(&store.store, &entries)?;
    published.recheck()?;
    Ok(published)
}

fn publish_locked(
    store: &Store,
    entries: &mut Vec<Entry>,
    bytes: &[u8],
    keep: usize,
) -> Result<PublishedReport, MaintenanceError> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let temp_nonce = nonce();
    let temp_name = format!("{TEMP_PREFIX}{}-{temp_nonce}", std::process::id());
    let temp = create_exclusive(store.dir.as_raw_fd(), &temp_name, bytes)?;
    // Bind the written inode before it is linked: a successful link does not
    // change the inode, so this is the identity the final name must resolve to.
    let identity = LeafIdentity::from_metadata(
        &temp
            .metadata()
            .map_err(|error| failure(format!("cannot fstat report temporary: {error}")))?,
    );
    drop(temp);

    let mut published = None;
    for _attempt in 0..8_u64 {
        let name = format!("maintenance-{nanos:019}-{}.json", nonce());
        match link_into_place(store.dir.as_raw_fd(), &temp_name, &name) {
            Ok(()) => {
                published = Some(name);
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                let _ = unlink_at(store.dir.as_raw_fd(), &temp_name);
                return Err(failure(format!(
                    "cannot publish maintenance report as {}: {error}",
                    store.dir_path.join(&name).display()
                )));
            }
        }
    }
    let Some(name) = published else {
        let _ = unlink_at(store.dir.as_raw_fd(), &temp_name);
        return Err(failure(format!(
            "cannot choose a unique maintenance report name below {}",
            store.dir_path.display()
        )));
    };
    let report = open_leaf_file(store.dir.as_raw_fd(), &name).map_err(|error| {
        failure(format!(
            "cannot open published maintenance report {}: {error}",
            store.dir_path.join(&name).display()
        ))
    })?;
    let held = LeafIdentity::from_metadata(
        &report
            .metadata()
            .map_err(|error| failure(format!("cannot fstat published report: {error}")))?,
    );
    if held != identity {
        return Err(failure(format!(
            "published maintenance report {} does not resolve to the written inode",
            store.dir_path.join(&name).display()
        )));
    }
    entries.push(Entry {
        name: name.clone(),
        identity,
    });
    // The temporary name shares the inode with the final name; dropping it does
    // not change the final entry's identity.
    let _ = unlink_at(store.dir.as_raw_fd(), &temp_name);
    retain(store, entries, keep, &name)?;
    let path = store.dir_path.join(&name);
    let published = PublishedReport {
        path,
        dir: store
            .dir
            .try_clone()
            .map_err(|error| failure(format!("cannot retain the report directory: {error}")))?,
        report,
        identity,
    };
    published.recheck()?;
    Ok(published)
}

enum Removal {
    Removed,
    Missing,
    Preserved,
}

/// Keep only the newest `keep` owned publications. The just-published name is
/// never a removal candidate. Foreign/replaced/missing entries are left on disk,
/// but all other owned publications (even ones that could not be unlinked) are
/// kept in the registry so retention never leaks an unbounded set of rows.
fn retain(
    store: &Store,
    entries: &mut Vec<Entry>,
    keep: usize,
    published: &str,
) -> Result<(), MaintenanceError> {
    entries.sort_by(|left, right| left.name.cmp(&right.name));
    entries.dedup_by(|left, right| left.name == right.name);
    let mut live = 0_usize;
    for entry in entries.iter().filter(|entry| entry.name != published) {
        match fstatat_leaf(store.dir.as_raw_fd(), &entry.name) {
            Ok(stat) if identity_from_stat(&stat) == entry.identity => live += 1,
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(failure(format!(
                    "cannot inspect a registered maintenance publication: {error}"
                )));
            }
        }
    }
    let excess = (live + 1).saturating_sub(keep);
    let mut kept = Vec::new();
    let mut removed = 0_usize;
    for entry in entries.drain(..) {
        if entry.name == published || removed >= excess {
            kept.push(entry);
            continue;
        }
        match unlink_owned(store, &entry) {
            Ok(Removal::Removed) => removed += 1,
            Ok(Removal::Missing | Removal::Preserved) => kept.push(entry),
            Err(error) => {
                return Err(failure(format!(
                    "cannot retain the current maintenance publication set: {error}"
                )));
            }
        }
    }
    kept.sort_by(|left, right| left.name.cmp(&right.name));
    *entries = kept;
    Ok(())
}

/// Unlink one owned publication only when the current entry resolves through a
/// no-follow descriptor to the exact recorded identity.
fn unlink_owned(store: &Store, entry: &Entry) -> io::Result<Removal> {
    let stat = match fstatat_leaf(store.dir.as_raw_fd(), &entry.name) {
        Ok(stat) => stat,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Removal::Missing),
        Err(error) => return Err(error),
    };
    if !stat_is_private_regular(&stat) || identity_from_stat(&stat) != entry.identity {
        return Ok(Removal::Preserved);
    }
    let file = match open_leaf_file(store.dir.as_raw_fd(), &entry.name) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Removal::Missing),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || LeafIdentity::from_metadata(&metadata) != entry.identity
    {
        return Ok(Removal::Preserved);
    }
    // Final named identity check immediately before the one unlink.
    let named = fstatat_leaf(store.dir.as_raw_fd(), &entry.name)?;
    if !stat_is_private_regular(&named) || identity_from_stat(&named) != entry.identity {
        return Ok(Removal::Preserved);
    }
    unlink_at(store.dir.as_raw_fd(), &entry.name)?;
    Ok(Removal::Removed)
}

fn open_store(home: &Path) -> Result<Store, MaintenanceError> {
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
    for name in ["Library", "Application Support", "ferun"] {
        current.push(name);
        dir = open_or_create_child(&dir, name, &current, false)?;
    }
    let state = dir;
    let reports = home.join("Library/Application Support/ferun").join(SUBDIR);
    let report_dir = open_or_create_child(&state, SUBDIR, &reports, true)?;
    let store_path = reports.join(STORE_DIR);
    let store = open_or_create_child(&report_dir, STORE_DIR, &store_path, true)?;
    lock_store(&store)?;
    Ok(Store {
        dir: report_dir,
        dir_path: reports,
        store,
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

fn open_leaf_file(dir_fd: std::os::fd::RawFd, name: &str) -> io::Result<File> {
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

fn fstatat_leaf(dir_fd: std::os::fd::RawFd, name: &str) -> io::Result<libc::stat> {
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

fn identity_from_stat(stat: &libc::stat) -> LeafIdentity {
    LeafIdentity {
        dev: {
            #[cfg(target_os = "macos")]
            {
                stat.st_dev as u64
            }
            #[cfg(not(target_os = "macos"))]
            {
                stat.st_dev
            }
        },
        // libc ino widths differ across Unix targets; `From` is identity on the
        // wider ones, like the proof identity.
        #[allow(clippy::useless_conversion)]
        ino: u64::from(stat.st_ino),
    }
}

fn stat_is_private_regular(stat: &libc::stat) -> bool {
    (u64::from(stat.st_mode) & u64::from(libc::S_IFMT)) == u64::from(libc::S_IFREG)
        && u64::from(stat.st_nlink) == 1
        && stat.st_uid == unsafe { libc::geteuid() }
        && u64::from(stat.st_mode) & 0o077 == 0
}

fn create_exclusive(
    dir_fd: std::os::fd::RawFd,
    name: &str,
    bytes: &[u8],
) -> Result<File, MaintenanceError> {
    let c_name = cstring(name)
        .map_err(|error| failure(format!("invalid report temporary name: {error}")))?;
    let fd = unsafe {
        libc::openat(
            dir_fd,
            c_name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(failure(format!(
            "cannot create exclusive maintenance report temporary: {}",
            io::Error::last_os_error()
        )));
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    let metadata = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| file.metadata())
        .map_err(|error| failure(format!("cannot write report temporary: {error}")))?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(failure(
            "maintenance report temporary is not a private, singly-linked regular file",
        ));
    }
    Ok(file)
}

fn link_into_place(dir_fd: std::os::fd::RawFd, temp: &str, final_name: &str) -> io::Result<()> {
    let temp = cstring(temp)?;
    let final_name = cstring(final_name)?;
    if unsafe { libc::linkat(dir_fd, temp.as_ptr(), dir_fd, final_name.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fsync(dir_fd) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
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

fn unlink_at(dir_fd: std::os::fd::RawFd, name: &str) -> io::Result<()> {
    let name = cstring(name)?;
    if unsafe { libc::unlinkat(dir_fd, name.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn cstring(name: &str) -> io::Result<std::ffi::CString> {
    std::ffi::CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains NUL"))
}

fn lock_store(store: &File) -> Result<(), MaintenanceError> {
    // Serialize publication and retention on the private store directory itself;
    // no separate lock file can be replaced or raced into a different inode.
    if unsafe { libc::flock(store.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(failure(format!(
            "cannot lock the publication store: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn read_registry(store: &File) -> Result<Vec<Entry>, MaintenanceError> {
    let file = match open_leaf_file(store.as_raw_fd(), REGISTRY_NAME) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(failure(format!(
                "cannot open the private publication registry: {error}"
            )));
        }
    };
    let metadata = file
        .metadata()
        .map_err(|error| failure(format!("cannot fstat the publication registry: {error}")))?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.len() > MAX_REGISTRY_BYTES
    {
        return Err(failure(
            "the private publication registry is not a private, singly-linked regular file",
        ));
    }
    let mut text = String::new();
    file.take(MAX_REGISTRY_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|error| failure(format!("cannot read the publication registry: {error}")))?;
    let mut entries = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let value: serde_json::Value = serde_json::from_str(line).map_err(|error| {
            failure(format!("the publication registry line is invalid: {error}"))
        })?;
        if value["schema"].as_str() != Some(REGISTRY_SCHEMA) {
            return Err(failure("the publication registry schema is not recognized"));
        }
        let name = value["name"]
            .as_str()
            .filter(|name| is_report_name(name.as_bytes()))
            .ok_or_else(|| failure("the publication registry has an invalid report name"))?
            .to_owned();
        let identity = LeafIdentity {
            dev: value["dev"]
                .as_u64()
                .ok_or_else(|| failure("the publication registry has an invalid dev"))?,
            ino: value["ino"]
                .as_u64()
                .ok_or_else(|| failure("the publication registry has an invalid ino"))?,
        };
        if seen.insert(name.clone()) {
            entries.push(Entry { name, identity });
        }
    }
    Ok(entries)
}

fn rewrite_registry(store: &File, entries: &[Entry]) -> Result<(), MaintenanceError> {
    let mut bytes = Vec::new();
    for entry in entries {
        let line = serde_json::json!({
            "schema": REGISTRY_SCHEMA,
            "name": entry.name,
            "dev": entry.identity.dev,
            "ino": entry.identity.ino,
        });
        serde_json::to_writer(&mut bytes, &line)
            .map_err(|source| MaintenanceError::Report { source })?;
        bytes.push(b'\n');
    }
    let temp_name = format!(".registry-{}-{}", std::process::id(), nonce());
    let temp = create_exclusive(store.as_raw_fd(), &temp_name, &bytes)?;
    drop(temp);
    if let Err(error) = rename_at(
        store.as_raw_fd(),
        &temp_name,
        store.as_raw_fd(),
        REGISTRY_NAME,
    ) {
        let _ = unlink_at(store.as_raw_fd(), &temp_name);
        return Err(failure(format!(
            "cannot replace the publication registry: {error}"
        )));
    }
    if unsafe { libc::fsync(store.as_raw_fd()) } != 0 {
        return Err(failure(format!(
            "cannot sync the publication registry directory: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn nonce() -> String {
    let counter = PUBLISH_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seed = format!("{nanos}:{}:{counter}", std::process::id());
    let hash = blake3::hash(seed.as_bytes()).to_hex().to_string();
    hash[..NONCE_HEX_LEN].to_owned()
}

/// Exact report name shape: `maintenance-<19 digits>-<32 lowercase hex>.json`.
fn is_report_name(name: &[u8]) -> bool {
    let Some(body) = name.strip_prefix(REPORT_PREFIX) else {
        return false;
    };
    let Some(body) = body.strip_suffix(REPORT_SUFFIX) else {
        return false;
    };
    if body.len() != 19 + 1 + NONCE_HEX_LEN {
        return false;
    }
    let (timestamp, nonce) = body.split_at(19);
    timestamp.iter().all(u8::is_ascii_digit)
        && nonce[0] == b'-'
        && nonce[1..]
            .iter()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}
#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    fn fixture() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(dir.path()).unwrap();
        (dir, home)
    }

    fn report(_home: &Path) -> super::super::MaintenanceReport {
        super::super::MaintenanceReport {
            schema: super::super::SCHEMA,
            targets: Vec::new(),
        }
    }

    fn reports_dir(home: &Path) -> PathBuf {
        home.join("Library/Application Support/ferun").join(SUBDIR)
    }

    fn publish_n(home: &Path, count: u32) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        for _ in 0..count {
            let published = publish_report(&report(home), home, &[]).unwrap();
            paths.push(published.path().to_path_buf());
        }
        paths
    }

    fn foreign_report_content() -> Vec<u8> {
        br#"{"schema":"ferun.maintenance/v1","targets":[]}"#.to_vec()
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

    #[test]
    fn retention_keeps_the_newest_24_and_leaves_foreign_files_untouched() {
        let (_dir, home) = fixture();
        let first = publish_n(&home, 30);
        let dir = reports_dir(&home);
        let names = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| is_report_name(name.as_bytes()))
            .collect::<Vec<_>>();
        assert_eq!(names.len(), KEEP);
        // The last published file always survives.
        assert!(first.last().unwrap().is_file());

        // A foreign envelope-shaped file that is NOT registered must survive
        // even when its name sorts before every owned report.
        let foreign = dir.join(format!(
            "maintenance-{:019}-{}.json",
            0_u128,
            "a".repeat(NONCE_HEX_LEN)
        ));
        write_private(&foreign, &foreign_report_content());
        let log = home
            .join("Library/Application Support/ferun")
            .join("job.stdout.log");
        fs::write(&log, b"launchd log\n").unwrap();
        let notes = dir.join("notes.txt");
        fs::write(&notes, b"notes\n").unwrap();

        let removed = first[0].clone();
        publish_n(&home, 1);
        assert!(
            !removed.exists(),
            "the oldest owned publication must be evicted"
        );
        assert!(
            foreign.exists(),
            "an unregistered foreign report-like file must be preserved"
        );
        assert_eq!(fs::read(&log).unwrap(), b"launchd log\n");
        assert_eq!(fs::read(&notes).unwrap(), b"notes\n");
    }

    #[test]
    fn retention_never_removes_a_replaced_entry_with_a_stale_registry_row() {
        let (_dir, home) = fixture();
        let mut paths = publish_n(&home, u32::try_from(KEEP).unwrap());
        let oldest = paths.remove(0);
        // Replace the oldest owned report with a foreign inode of the same name.
        fs::remove_file(&oldest).unwrap();
        write_private(&oldest, &foreign_report_content());
        let replacement = fs::symlink_metadata(&oldest).unwrap();
        // A full generation must not delete the replacement even though its stale
        // registry row still names the old identity.
        paths.extend(publish_n(&home, 3));
        let now = fs::symlink_metadata(&oldest).unwrap();
        assert_eq!(now.ino(), replacement.ino());
        assert_eq!(now.dev(), replacement.dev());
        assert_eq!(fs::read(&oldest).unwrap(), foreign_report_content());
    }

    #[test]
    fn retention_never_removes_symlinks_directories_or_hardlinks() {
        let (_dir, home) = fixture();
        let mut paths = publish_n(&home, u32::try_from(KEEP).unwrap());
        let dir = reports_dir(&home);
        let target = home.join("target.txt");
        fs::write(&target, b"target\n").unwrap();
        let oldest = paths.remove(0);
        fs::remove_file(&oldest).unwrap();
        std::os::unix::fs::symlink(&target, &oldest).unwrap();

        let dir_name = dir.join(format!(
            "maintenance-{:019}-{}.json",
            1_u128,
            "b".repeat(NONCE_HEX_LEN)
        ));
        fs::create_dir(&dir_name).unwrap();
        publish_n(&home, 2);
        assert!(
            fs::symlink_metadata(&oldest)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(dir_name.is_dir());
        assert_eq!(fs::read(&target).unwrap(), b"target\n");
    }

    #[test]
    fn retention_never_removes_hardlinks() {
        let (_dir, home) = fixture();
        let paths = publish_n(&home, u32::try_from(KEEP).unwrap());
        let oldest = paths[0].clone();
        let target = home.join("hard.txt");
        fs::write(&target, b"hard\n").unwrap();
        fs::remove_file(&oldest).unwrap();
        fs::hard_link(&target, &oldest).unwrap();
        publish_n(&home, 1);
        let hard = fs::symlink_metadata(&oldest).unwrap();
        assert_eq!(hard.nlink(), 2);
        assert_eq!(fs::read(&target).unwrap(), b"hard\n");
    }

    #[test]
    fn retention_never_removes_public_entries() {
        let (_dir, home) = fixture();
        let paths = publish_n(&home, u32::try_from(KEEP).unwrap());
        let oldest = paths[0].clone();
        let mut permissions = fs::metadata(&oldest).unwrap().permissions();
        permissions.set_mode(0o644);
        fs::set_permissions(&oldest, permissions).unwrap();
        publish_n(&home, 1);
        let metadata = fs::symlink_metadata(&oldest).unwrap();
        assert_eq!(metadata.mode() & 0o077, 0o044);
    }

    #[test]
    fn registry_is_serialized_under_the_store_lock() {
        let (_dir, home) = fixture();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..6 {
                        publish_report(&report(&home), &home, &[]).unwrap();
                    }
                });
            }
        });
        let dir = reports_dir(&home);
        let count = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| is_report_name(name.as_bytes()))
            .count();
        assert_eq!(count, KEEP);
        let store = dir.join(STORE_DIR);
        let registry = fs::read_to_string(store.join(REGISTRY_NAME)).unwrap();
        let rows = registry
            .lines()
            .filter(|line| !line.trim().is_empty())
            .count();
        assert_eq!(rows, KEEP);
    }

    #[test]
    fn report_inside_a_protected_tree_is_refused_before_writing() {
        let (_dir, home) = fixture();
        let protected = home.join("Library/Application Support/ferun").join(SUBDIR);
        std::fs::create_dir_all(&protected).unwrap();
        assert!(validate_destinations(&home, std::slice::from_ref(&protected)).is_err());
        assert!(!reports_dir(&home).join(STORE_DIR).exists());
    }

    #[test]
    fn symlinked_report_directory_is_refused_without_writing() {
        let (_dir, home) = fixture();
        let state = home.join("Library/Application Support/ferun");
        fs::create_dir_all(&state).unwrap();
        let real = home.join("real-reports");
        fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, state.join(SUBDIR)).unwrap();
        assert!(publish_report(&report(&home), &home, &[]).is_err());
        assert_eq!(fs::read_dir(&real).unwrap().count(), 0);
    }

    #[test]
    fn fresh_publication_rechecks_its_held_identity() {
        let (_dir, home) = fixture();
        let published = publish_report(&report(&home), &home, &[]).unwrap();
        published.recheck().unwrap();
        // Replace the final entry; the held descriptor no longer matches.
        let path = published.path().to_path_buf();
        fs::remove_file(&path).unwrap();
        write_private(&path, &foreign_report_content());
        assert!(published.recheck().is_err());
    }

    #[test]
    fn publications_stay_private_under_owner_only_directories() {
        let (_dir, home) = fixture();
        let published = publish_report(&report(&home), &home, &[]).unwrap();
        let metadata = fs::symlink_metadata(published.path()).unwrap();
        assert_eq!(metadata.mode() & 0o077, 0);
        assert_eq!(metadata.nlink(), 1);
        let dir = reports_dir(&home);
        assert_eq!(fs::symlink_metadata(&dir).unwrap().mode() & 0o077, 0);
        assert_eq!(
            fs::symlink_metadata(dir.join(STORE_DIR)).unwrap().mode() & 0o077,
            0
        );
    }
}
