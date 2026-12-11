//! Private full-report publication and bounded retention for default `maintain`.
//!
//! The ordinary `maintain` contract (the same argv the launchd plist records
//! and a bare manual invocation) keeps stdout/stderr to one short summary. The
//! complete `ferun.maintenance/v1` report is written to a private owner-only
//! directory below the existing Ferun state directory:
//!
//! `<HOME>/Library/Application Support/ferun/maintenance-reports/`
//!
//! Publication is atomic and unique: bytes are written and synced on an exclusive
//! temporary descriptor, verified through that descriptor, linked to a unique
//! final name, and the directory is synced. Retention keeps the newest 24 exact
//! report names and never removes logs, unrelated names, non-regular entries, or
//! symlinks. Every retention check and unlink is relative to the already-held
//! directory descriptor.

use super::MaintenanceError;
use crate::install::inputs;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Private report subdirectory below the existing Ferun state directory.
pub(super) const SUBDIR: &str = "maintenance-reports";
/// Newest reports retained for complete runs.
pub(super) const KEEP: usize = 24;

const REPORT_PREFIX: &[u8] = b"maintenance-";
const REPORT_SUFFIX: &[u8] = b".json";
const TEMP_PREFIX: &str = ".maintenance-report-";
const NONCE_HEX_LEN: usize = 32;
static PUBLISH_COUNTER: AtomicU64 = AtomicU64::new(0);

fn failure(message: impl Into<String>) -> MaintenanceError {
    MaintenanceError::Reports {
        message: message.into(),
    }
}

/// Validate or create the private report directory and open it without following
/// links. The returned handle is the anchor for every publication and retention
/// operation.
pub(super) fn open_report_dir(state_dir: &Path) -> Result<(File, PathBuf), MaintenanceError> {
    if !state_dir.is_absolute()
        || state_dir.to_str().is_none()
        || state_dir.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
    {
        return Err(failure(format!(
            "Ferun state directory {} is not an absolute normalized UTF-8 path",
            state_dir.display()
        )));
    }
    let existed = fs::symlink_metadata(state_dir).is_ok();
    if !existed {
        fs::create_dir_all(state_dir).map_err(|error| {
            failure(format!(
                "cannot create Ferun state directory {}: {error}",
                state_dir.display()
            ))
        })?;
        fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700)).map_err(|error| {
            failure(format!(
                "cannot make Ferun state directory {} private: {error}",
                state_dir.display()
            ))
        })?;
    }
    let resolved_state = inputs::trusted_directory(state_dir).map_err(|error| {
        failure(format!(
            "Ferun state directory {} is not trusted: {error}",
            state_dir.display()
        ))
    })?;
    // macOS spells the user temp directory as /var/... while the canonical
    // form is /private/var/...; accept that spelling and use the trusted
    // canonical path for everything published below it.
    let state_dir = resolved_state;

    let report_dir = state_dir.join(SUBDIR);
    match fs::symlink_metadata(&report_dir) {
        Ok(metadata) => {
            require_private_report_dir(&report_dir, &metadata)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            builder.create(&report_dir).map_err(|error| {
                failure(format!(
                    "cannot create private report directory {}: {error}",
                    report_dir.display()
                ))
            })?;
            let metadata = fs::symlink_metadata(&report_dir).map_err(|error| {
                failure(format!(
                    "cannot inspect private report directory {}: {error}",
                    report_dir.display()
                ))
            })?;
            require_private_report_dir(&report_dir, &metadata)?;
        }
        Err(error) => {
            return Err(failure(format!(
                "cannot inspect private report directory {}: {error}",
                report_dir.display()
            )));
        }
    }
    let resolved = inputs::trusted_directory(&report_dir).map_err(|error| {
        failure(format!(
            "private report directory {} is not trusted: {error}",
            report_dir.display()
        ))
    })?;
    if resolved != report_dir {
        return Err(failure(format!(
            "private report directory {} is aliased to {}",
            report_dir.display(),
            resolved.display()
        )));
    }
    let named = fs::symlink_metadata(&report_dir).map_err(|error| {
        failure(format!(
            "cannot inspect private report directory {}: {error}",
            report_dir.display()
        ))
    })?;
    require_private_report_dir(&report_dir, &named)?;
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&report_dir)
        .map_err(|error| {
            failure(format!(
                "cannot open private report directory {} without following links: {error}",
                report_dir.display()
            ))
        })?;
    let opened = dir.metadata().map_err(|error| {
        failure(format!(
            "cannot fstat private report directory {}: {error}",
            report_dir.display()
        ))
    })?;
    if opened.dev() != named.dev() || opened.ino() != named.ino() {
        return Err(failure(format!(
            "private report directory {} was replaced while opening",
            report_dir.display()
        )));
    }
    require_private_report_dir(&report_dir, &opened)?;
    Ok((dir, report_dir))
}

fn require_private_report_dir(
    path: &Path,
    metadata: &fs::Metadata,
) -> Result<(), MaintenanceError> {
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(failure(format!(
            "private report directory {} must be an owner-only real directory",
            path.display()
        )));
    }
    Ok(())
}

/// Serialize one complete report and publish it atomically under a unique name.
pub(super) fn publish_report(
    report: &super::MaintenanceReport,
    state_dir: &Path,
) -> Result<PathBuf, MaintenanceError> {
    let bytes =
        serde_json::to_vec_pretty(report).map_err(|source| MaintenanceError::Report { source })?;
    let (dir, dir_path) = open_report_dir(state_dir)?;
    publish(&dir, &dir_path, &bytes, KEEP)
}

/// Publish already-serialized report bytes. Exposed for concurrency/retention
/// tests; the path returned is the exact final absolute path.
pub(super) fn publish(
    dir: &File,
    dir_path: &Path,
    bytes: &[u8],
    keep: usize,
) -> Result<PathBuf, MaintenanceError> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let temp_nonce = nonce();
    let temp_name = format!("{TEMP_PREFIX}{}-{temp_nonce}", std::process::id());
    let file = create_exclusive(dir, &temp_name, bytes)?;
    drop(file);

    let mut published = None;
    for _attempt in 0..8_u64 {
        let name = format!("maintenance-{nanos:019}-{}.json", nonce());
        match link_into_place(dir, &temp_name, &name) {
            Ok(()) => {
                published = Some(dir_path.join(&name));
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                let _ = unlink_at(dir.as_raw_fd(), &temp_name);
                return Err(failure(format!(
                    "cannot publish maintenance report as {}: {error}",
                    dir_path.join(&name).display()
                )));
            }
        }
    }
    // The temporary name is always removed; the final linked name keeps its own
    // inode. A failure here leaves the complete final report in place, and the
    // extra temporary link is ignored by retention because it is not a report
    // name.
    let _ = unlink_at(dir.as_raw_fd(), &temp_name);
    let Some(path) = published else {
        return Err(failure(format!(
            "cannot choose a unique maintenance report name below {}",
            dir_path.display()
        )));
    };
    if let Err(error) = retain(dir, keep) {
        return Err(failure(format!(
            "cannot retain maintenance reports below {}: {error}",
            dir_path.display()
        )));
    }
    Ok(path)
}

fn create_exclusive(dir: &File, name: &str, bytes: &[u8]) -> Result<File, MaintenanceError> {
    let name = std::ffi::CString::new(name).expect("report temp name has no NUL");
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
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
    let write = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| file.metadata())
        .map_err(|error| {
            failure(format!(
                "cannot write maintenance report temporary: {error}"
            ))
        });
    let metadata = match write {
        Ok(metadata) => metadata,
        Err(error) => {
            let _ = unlink_at(dir.as_raw_fd(), &name.to_string_lossy());
            return Err(error);
        }
    };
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

fn link_into_place(dir: &File, temp: &str, final_name: &str) -> io::Result<()> {
    let temp = std::ffi::CString::new(temp).expect("report temp name has no NUL");
    let final_name = std::ffi::CString::new(final_name).expect("report name has no NUL");
    let result = unsafe {
        libc::linkat(
            dir.as_raw_fd(),
            temp.as_ptr(),
            dir.as_raw_fd(),
            final_name.as_ptr(),
            0,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    // The final name is complete before it is visible; syncing the directory
    // makes the publication durable without exposing a partial report.
    let synced = unsafe { libc::fsync(dir.as_raw_fd()) };
    if synced != 0 {
        let error = io::Error::last_os_error();
        // A failed directory sync does not make the published bytes partial;
        // report it so the caller fails closed.
        return Err(error);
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

/// Keep only the newest `keep` exact report files. Everything else, including
/// logs, unrelated files, directories, hard links, and symlinks, is left alone.
fn retain(dir: &File, keep: usize) -> io::Result<()> {
    for _ in 0..8 {
        let names = super::proof::read_directory_entries(dir.as_raw_fd())?;
        let mut reports = Vec::new();
        for name in names {
            if is_report_name(name.as_os_str().as_bytes())
                && safe_regular_report(dir.as_raw_fd(), &name)?
            {
                reports.push(name);
            }
        }
        reports.sort_by(|left, right| {
            left.as_os_str()
                .as_bytes()
                .cmp(right.as_os_str().as_bytes())
        });
        if reports.len() <= keep {
            return Ok(());
        }
        let remove = reports.len() - keep;
        let mut removed = 0_usize;
        for name in &reports[..remove] {
            // Re-verify on the anchored descriptor immediately before unlink;
            // a concurrent replacement is skipped rather than followed.
            if !safe_regular_report(dir.as_raw_fd(), name)? {
                continue;
            }
            match unlink_at(dir.as_raw_fd(), &name.to_string_lossy()) {
                Ok(()) => removed += 1,
                Err(error) if error.kind() == io::ErrorKind::NotFound => removed += 1,
                Err(error) => return Err(error),
            }
        }
        if removed == 0 {
            return Ok(());
        }
        // Concurrent publishers may add a report after our listing. Their own
        // prune handles it, but a second anchored pass here tightens the bound
        // without ever removing anything that is not one of our exact names.
    }
    Ok(())
}

fn safe_regular_report(dir_fd: std::os::fd::RawFd, name: &std::ffi::OsStr) -> io::Result<bool> {
    let c_name = std::ffi::CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "report name contains NUL"))?;
    let fd = unsafe {
        libc::openat(
            dir_fd,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let error = io::Error::last_os_error();
        return match error.kind() {
            io::ErrorKind::NotFound => Ok(false),
            _ if error.raw_os_error() == Some(libc::ELOOP) => Ok(false),
            _ => Err(error),
        };
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let metadata = file.metadata()?;
    Ok(metadata.is_file()
        && metadata.nlink() == 1
        && metadata.uid() == unsafe { libc::geteuid() }
        && metadata.mode() & 0o077 == 0)
}

fn unlink_at(dir_fd: std::os::fd::RawFd, name: &str) -> io::Result<()> {
    let name = std::ffi::CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "report name contains NUL"))?;
    let result = unsafe { libc::unlinkat(dir_fd, name.as_ptr(), 0) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    fn fixture() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let state = root.join("Library/Application Support/ferun");
        (dir, state)
    }

    #[cfg(target_os = "macos")]
    fn report_names(dir_path: &Path) -> Vec<PathBuf> {
        let mut names = fs::read_dir(dir_path)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.file_name()
                    .is_some_and(|name| is_report_name(name.as_bytes()))
                    && fs::symlink_metadata(path).unwrap().is_file()
            })
            .collect::<Vec<_>>();
        names.sort();
        names
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn publication_is_private_atomic_and_keeps_the_newest_24_report_files() {
        let (_dir, state) = fixture();
        let (dir, report_dir) = open_report_dir(&state).unwrap();
        let log = state.join("job.stdout.log");
        fs::write(&log, b"launchd log bytes\n").unwrap();
        let receipt = state.join("install-receipt.json");
        fs::write(&receipt, b"{}\n").unwrap();
        let unrelated = state.join("notes.txt");
        fs::write(&unrelated, b"unrelated\n").unwrap();
        let symlink_name = format!(
            "maintenance-{:019}-{}.json",
            0_u128,
            "a".repeat(NONCE_HEX_LEN)
        );
        std::os::unix::fs::symlink(&log, report_dir.join(&symlink_name)).unwrap();
        let dir_name = format!(
            "maintenance-{:019}-{}.json",
            1_u128,
            "b".repeat(NONCE_HEX_LEN)
        );
        fs::create_dir(report_dir.join(&dir_name)).unwrap();

        for index in 0..30_u32 {
            let bytes = serde_json::json!({"index": index}).to_string();
            publish(&dir, &report_dir, bytes.as_bytes(), KEEP).unwrap();
        }
        let names = report_names(&report_dir);
        assert_eq!(names.len(), KEEP);
        for name in &names {
            let bytes = fs::read(name).unwrap();
            let row: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert!(row["index"].is_u64(), "{row}");
        }
        assert_eq!(fs::read(&log).unwrap(), b"launchd log bytes\n");
        assert_eq!(fs::read(&receipt).unwrap(), b"{}\n");
        assert_eq!(fs::read(&unrelated).unwrap(), b"unrelated\n");
        assert!(
            fs::symlink_metadata(report_dir.join(&symlink_name))
                .unwrap()
                .file_type()
                .is_symlink(),
            "retention must never remove a symlink"
        );
        assert!(report_dir.join(&dir_name).is_dir());
        for name in report_names(&report_dir) {
            let metadata = fs::symlink_metadata(&name).unwrap();
            assert_eq!(metadata.nlink(), 1);
            assert_eq!(metadata.mode() & 0o077, 0);
        }
        let report_metadata = fs::symlink_metadata(&report_dir).unwrap();
        assert_eq!(report_metadata.mode() & 0o077, 0);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn concurrent_publication_and_retention_never_exceed_the_bound() {
        let (_dir, state) = fixture();
        let (dir, report_dir) = open_report_dir(&state).unwrap();
        let dir = &dir;
        let report_dir = &report_dir;
        std::thread::scope(|scope| {
            for thread_index in 0..8_u64 {
                scope.spawn(move || {
                    for iteration in 0..8_u64 {
                        let bytes =
                            format!("{{\"thread\":{thread_index},\"iteration\":{iteration}}}");
                        publish(dir, report_dir, bytes.as_bytes(), KEEP).unwrap();
                    }
                });
            }
        });
        let names = report_names(report_dir);
        assert_eq!(names.len(), KEEP);
        for name in names {
            serde_json::from_slice::<serde_json::Value>(&fs::read(&name).unwrap()).unwrap();
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_symlinked_or_public_report_directory_is_refused() {
        let (_dir, state) = fixture();
        fs::create_dir_all(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        let real = state.join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&real, state.join(SUBDIR)).unwrap();
        assert!(open_report_dir(&state).is_err());

        fs::remove_file(state.join(SUBDIR)).unwrap();
        let public = state.join(SUBDIR);
        fs::create_dir(&public).unwrap();
        fs::set_permissions(&public, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(open_report_dir(&state).is_err());
    }
}
