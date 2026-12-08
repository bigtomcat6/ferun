//! Trusted default location for the Ferun audit log.
//!
//! This module resolves only the path. It never creates a directory, changes
//! permissions, or opens a file, so callers may use it for read-only checks and
//! previews. Resolution is not authorization: [`crate::audit::AuditLog::open`]
//! still performs the platform-specific ownership, ACL, and handle checks.
//!
//! The state root is derived from the account record (or the platform's
//! LocalAppData known folder), never from `HOME`, `FERUN_STATE_DIR`,
//! `XDG_STATE_HOME`, or another inherited path. Windows path resolution is
//! implemented, but writing remains blocked until the audit writer has an
//! equivalent DACL proof.

use std::io;
use std::path::{Component, Path, PathBuf};

/// Directory under the platform state root that owns Ferun state.
pub const STATE_APP_DIR: &str = "ferun";
/// File name of the append-only audit log.
pub const AUDIT_FILE_NAME: &str = "audit.jsonl";

/// Failure to derive a trustworthy default audit path.
#[derive(Debug)]
pub enum AuditStateError {
    /// The account database could not be queried.
    AccountLookup { uid: u32, source: io::Error },
    /// No account record exists for the effective user.
    MissingAccount { uid: u32 },
    /// A candidate path is not an absolute, unambiguous directory.
    InvalidPath { path: PathBuf, reason: &'static str },
    /// The LocalAppData known folder could not be resolved.
    KnownFolder { code: i32 },
    /// The LocalAppData known folder resolved to an empty path.
    KnownFolderEmpty,
    /// Default-path resolution is not implemented for this operating system.
    UnsupportedPlatform { target: &'static str },
}

impl std::fmt::Display for AuditStateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AccountLookup { uid, source } => {
                write!(f, "cannot look up account {uid}: {source}")
            }
            Self::MissingAccount { uid } => write!(f, "account {uid} has no passwd entry"),
            Self::InvalidPath { path, reason } => {
                write!(f, "refusing unsafe state path {}: {reason}", path.display())
            }
            Self::KnownFolder { code } => {
                write!(
                    f,
                    "cannot resolve LocalAppData known folder (HRESULT {code:#010x})"
                )
            }
            Self::KnownFolderEmpty => {
                write!(f, "LocalAppData known folder resolved to an empty path")
            }
            Self::UnsupportedPlatform { target } => {
                write!(f, "default audit path is not implemented for {target}")
            }
        }
    }
}

impl std::error::Error for AuditStateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::AccountLookup { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Append Ferun's relative audit path to an already trustworthy state root.
///
/// The root must be absolute and must not contain a NUL byte, a `.`/`..`
/// segment, a repeated separator, or a trailing separator. The root itself
/// must not be a filesystem root. On Windows it must use a local drive prefix
/// and unambiguous segment spellings. No filesystem operation is performed.
pub fn audit_path_in_state_root(state_root: &Path) -> Result<PathBuf, AuditStateError> {
    validate_absolute_path(state_root)?;
    Ok(state_root.join(STATE_APP_DIR).join(AUDIT_FILE_NAME))
}

/// Linux audit path derived from the account's real home directory.
#[cfg(unix)]
pub fn linux_audit_path(account_home: &Path) -> Result<PathBuf, AuditStateError> {
    validate_absolute_path(account_home)?;
    audit_path_in_state_root(&account_home.join(".local").join("state"))
}

/// macOS audit path derived from the account's real home directory.
#[cfg(unix)]
pub fn macos_audit_path(account_home: &Path) -> Result<PathBuf, AuditStateError> {
    validate_absolute_path(account_home)?;
    audit_path_in_state_root(&account_home.join("Library").join("Application Support"))
}

/// Windows audit path derived from the current account's LocalAppData.
#[cfg(windows)]
pub fn windows_audit_path(local_app_data: &Path) -> Result<PathBuf, AuditStateError> {
    audit_path_in_state_root(local_app_data)
}

/// Query the effective account's real home from the account database.
///
/// This never consults process environment variables.
#[cfg(unix)]
pub fn account_home() -> Result<PathBuf, AuditStateError> {
    use std::ffi::{CStr, OsStr};
    use std::os::unix::ffi::OsStrExt;
    use std::ptr;

    const INITIAL_BUFFER: usize = 1024;
    const MAX_BUFFER: usize = 1024 * 1024;

    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let mut buffer_size = INITIAL_BUFFER;
    loop {
        let mut buffer = vec![0u8; buffer_size];
        let mut passwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = ptr::null_mut();
        let capacity = buffer.len();
        let buffer_ptr = buffer.as_mut_ptr();
        // SAFETY: the buffer is writable for `capacity` bytes, `passwd` and
        // `result` are valid out-parameters, and the uid came from geteuid.
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                &mut passwd,
                buffer_ptr.cast::<libc::c_char>(),
                capacity,
                &mut result,
            )
        };
        if rc == 0 {
            if result.is_null() {
                return Err(AuditStateError::MissingAccount { uid });
            }
            if passwd.pw_uid != uid {
                return Err(AuditStateError::MissingAccount { uid });
            }
            if passwd.pw_dir.is_null() {
                return Err(invalid_path(
                    Path::new(""),
                    "account home directory is missing",
                ));
            }
            // SAFETY: pw_dir points at a NUL-terminated string in `buffer`,
            // which is still alive for this read.
            let home_bytes = unsafe { CStr::from_ptr(passwd.pw_dir) }.to_bytes();
            if home_bytes.is_empty() {
                return Err(invalid_path(Path::new(""), "account home is empty"));
            }
            let home = PathBuf::from(OsStr::from_bytes(home_bytes));
            validate_absolute_path(&home)?;
            return Ok(home);
        }
        if rc == libc::ERANGE && buffer_size < MAX_BUFFER {
            buffer_size = buffer_size.saturating_mul(2).min(MAX_BUFFER);
            continue;
        }
        return Err(AuditStateError::AccountLookup {
            uid,
            source: io::Error::from_raw_os_error(rc),
        });
    }
}

/// Resolve the platform default audit path for an already-queried account
/// home without touching the filesystem.
///
/// This is the injected-account variant used by tests and by
/// [`default_audit_path`]. Callers must pass a path that
/// [`validate_absolute_path`] accepts; the returned path is still only a
/// candidate and must be opened by the audit writer.
#[cfg(unix)]
pub(crate) fn default_audit_path_for_account_home(
    account_home: &Path,
) -> Result<PathBuf, AuditStateError> {
    #[cfg(target_os = "linux")]
    {
        linux_audit_path(account_home)
    }
    #[cfg(target_os = "macos")]
    {
        macos_audit_path(account_home)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = account_home;
        Err(AuditStateError::UnsupportedPlatform {
            target: std::env::consts::OS,
        })
    }
}

/// Resolve the platform default audit path without touching the filesystem.
#[cfg(target_os = "linux")]
pub fn default_audit_path() -> Result<PathBuf, AuditStateError> {
    default_audit_path_for_account_home(&account_home()?)
}

/// Resolve the platform default audit path without touching the filesystem.
#[cfg(target_os = "macos")]
pub fn default_audit_path() -> Result<PathBuf, AuditStateError> {
    default_audit_path_for_account_home(&account_home()?)
}

/// Resolve the platform default audit path without touching the filesystem.
///
/// This only resolves a path. The audit writer still refuses Windows writes
/// until it can prove an equivalent DACL.
///
/// This branch needs the `windows-sys` features `Win32_UI_Shell` (for
/// `SHGetKnownFolderPath` and `FOLDERID_LocalAppData`) and `Win32_System_Com`
/// (for `CoTaskMemFree`). `Win32_Foundation` is already enabled in the crate.
#[cfg(windows)]
pub fn default_audit_path() -> Result<PathBuf, AuditStateError> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::ptr;
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{FOLDERID_LocalAppData, SHGetKnownFolderPath};

    let mut raw: *mut u16 = ptr::null_mut();
    // SAFETY: the known-folder id is a static GUID, a null token means the
    // current process user, and `raw` is a valid out-pointer.
    let code =
        unsafe { SHGetKnownFolderPath(&FOLDERID_LocalAppData, 0, ptr::null_mut(), &mut raw) };
    if code < 0 {
        if !raw.is_null() {
            // SAFETY: the API contract requires releasing any returned
            // allocation even when it reports failure.
            unsafe { CoTaskMemFree(raw.cast()) };
        }
        return Err(AuditStateError::KnownFolder { code });
    }
    if raw.is_null() {
        return Err(AuditStateError::KnownFolderEmpty);
    }

    let mut len = 0usize;
    // SAFETY: SHGetKnownFolderPath returned a NUL-terminated allocation.
    while unsafe { *raw.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `raw` points at `len` initialized UTF-16 code units.
    let path = PathBuf::from(OsString::from_wide(unsafe {
        std::slice::from_raw_parts(raw, len)
    }));
    // SAFETY: the path was allocated by SHGetKnownFolderPath and must be
    // released with CoTaskMemFree exactly once.
    unsafe { CoTaskMemFree(raw.cast()) };
    windows_audit_path(&path)
}

/// Resolve the platform default audit path without touching the filesystem.
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn default_audit_path() -> Result<PathBuf, AuditStateError> {
    Err(AuditStateError::UnsupportedPlatform {
        target: std::env::consts::OS,
    })
}

fn invalid_path(path: &Path, reason: &'static str) -> AuditStateError {
    AuditStateError::InvalidPath {
        path: path.to_path_buf(),
        reason,
    }
}

fn is_separator(byte: u8) -> bool {
    byte == b'/' || (cfg!(windows) && byte == b'\\')
}

// State roots come from the account database or a platform known folder, but
// they are still validated lexically. Reject spellings that different layers
// can interpret differently before any later open canonicalizes them.
fn validate_absolute_path(path: &Path) -> Result<(), AuditStateError> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.is_empty() {
        return Err(invalid_path(path, "path is empty"));
    }
    if bytes.contains(&0) {
        return Err(invalid_path(path, "path contains a NUL byte"));
    }
    if !path.is_absolute() {
        return Err(invalid_path(path, "path is not absolute"));
    }
    if bytes.last().copied().is_some_and(is_separator) {
        return Err(invalid_path(path, "path has a trailing separator"));
    }
    if bytes
        .windows(2)
        .any(|pair| is_separator(pair[0]) && is_separator(pair[1]))
    {
        return Err(invalid_path(path, "path has repeated separators"));
    }
    // `Path::components()` drops `.` in the middle of an absolute path, so
    // inspect the raw segments as well as the parsed components.
    if bytes
        .split(|byte| is_separator(*byte))
        .any(|segment| segment == b".")
    {
        return Err(invalid_path(path, "path contains a '.' segment"));
    }
    if bytes
        .split(|byte| is_separator(*byte))
        .any(|segment| segment == b"..")
    {
        return Err(invalid_path(path, "path contains a '..' segment"));
    }

    let mut has_root = false;
    let mut normal_components = 0usize;
    #[cfg(windows)]
    let mut has_disk_prefix = false;
    for component in path.components() {
        match component {
            Component::Prefix(_prefix) => {
                #[cfg(windows)]
                match _prefix.kind() {
                    std::path::Prefix::Disk(_) => has_disk_prefix = true,
                    _ => {
                        return Err(invalid_path(
                            path,
                            "path must start with a local drive prefix",
                        ));
                    }
                }
                #[cfg(not(windows))]
                return Err(invalid_path(path, "path has an unsupported prefix"));
            }
            Component::RootDir => {
                if has_root {
                    return Err(invalid_path(path, "path has more than one root"));
                }
                has_root = true;
            }
            Component::CurDir => {
                return Err(invalid_path(path, "path contains a '.' segment"));
            }
            Component::ParentDir => {
                return Err(invalid_path(path, "path contains a '..' segment"));
            }
            Component::Normal(_segment) => {
                #[cfg(windows)]
                if windows_segment_is_ambiguous(_segment) {
                    return Err(invalid_path(path, "path has an ambiguous Windows segment"));
                }
                normal_components += 1;
            }
        }
    }
    if !has_root || normal_components == 0 {
        return Err(invalid_path(
            path,
            "path is a filesystem root, not an account directory",
        ));
    }
    #[cfg(windows)]
    if !has_disk_prefix {
        return Err(invalid_path(
            path,
            "path must start with a local drive prefix",
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn windows_segment_is_ambiguous(segment: &std::ffi::OsStr) -> bool {
    use std::os::windows::ffi::OsStrExt;

    let units: Vec<u16> = segment.encode_wide().collect();
    if units.is_empty()
        || units.iter().any(|unit| {
            matches!(
                *unit,
                0x0000
                    ..=0x001f
                    | 0x0022 // "
                    | 0x002a // *
                    | 0x002f // /
                    | 0x003a // :
                    | 0x003c // <
                    | 0x003e // >
                    | 0x003f // ?
                    | 0x005c // \
                    | 0x007c // |
                    | 0x007f // DEL
            )
        })
        || units
            .last()
            .copied()
            .is_some_and(|unit| unit == u16::from(b'.') || unit == u16::from(b' '))
    {
        return true;
    }

    let stem: Vec<u16> = units
        .iter()
        .copied()
        .take_while(|unit| *unit != u16::from(b'.'))
        .collect();
    let name = String::from_utf16_lossy(&stem).to_ascii_uppercase();
    if matches!(
        name.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    let name = name.as_bytes();
    name.len() == 4
        && (name.starts_with(b"COM") || name.starts_with(b"LPT"))
        && name[3].is_ascii_digit()
        && name[3] != b'0'
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[cfg(unix)]
    const TEMP_FIXTURE_NAME: &str = "ferun-audit-state-fixture";
    #[cfg(unix)]
    const BAD_ROOT_FIXTURES: &[&str] = &[
        "",
        "/",
        "relative/state",
        "/tmp/../ferun-audit-state-fixture",
        "/tmp/./ferun-audit-state-fixture",
        "//tmp/ferun-audit-state-fixture",
        "/tmp//ferun-audit-state-fixture",
        "/tmp/ferun-audit-state-fixture/",
    ];

    #[cfg(unix)]
    #[test]
    fn linux_and_macos_paths_are_account_scoped() {
        let linux_home = Path::new("/home/ferun-test");
        assert_eq!(
            linux_audit_path(linux_home).unwrap(),
            PathBuf::from("/home/ferun-test/.local/state/ferun/audit.jsonl")
        );

        let mac_home = Path::new("/Users/ferun-test");
        assert_eq!(
            macos_audit_path(mac_home).unwrap(),
            PathBuf::from("/Users/ferun-test/Library/Application Support/ferun/audit.jsonl")
        );
    }

    #[cfg(unix)]
    #[test]
    fn bad_roots_fail_closed() {
        for root in BAD_ROOT_FIXTURES {
            let error = audit_path_in_state_root(Path::new(root)).unwrap_err();
            assert!(
                matches!(error, AuditStateError::InvalidPath { .. }),
                "{root:?} unexpectedly resolved: {error:?}"
            );
        }

        for root in ["/", "/tmp/../ferun-audit-state-fixture"] {
            let error = linux_audit_path(Path::new(root)).unwrap_err();
            assert!(
                matches!(error, AuditStateError::InvalidPath { .. }),
                "invalid account home {root:?} unexpectedly resolved: {error:?}"
            );
            let error = macos_audit_path(Path::new(root)).unwrap_err();
            assert!(
                matches!(error, AuditStateError::InvalidPath { .. }),
                "invalid account home {root:?} unexpectedly resolved: {error:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn nul_bytes_and_raw_ambiguous_segments_fail_closed() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        for root in [
            OsStr::from_bytes(b"/tmp/ferun\0fixture"),
            OsStr::from_bytes(b"/tmp//ferun"),
            OsStr::from_bytes(b"/tmp/./ferun"),
        ] {
            let error = audit_path_in_state_root(Path::new(root)).unwrap_err();
            assert!(
                matches!(error, AuditStateError::InvalidPath { .. }),
                "{root:?} unexpectedly resolved: {error:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn resolution_does_not_create_or_chmod_state() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        let fixture = TempDir::new().unwrap();
        let root = fixture.path().join(TEMP_FIXTURE_NAME);
        let expected = root.join("ferun").join("audit.jsonl");
        let path = audit_path_in_state_root(&root).unwrap();
        assert_eq!(path, expected);
        assert!(!root.exists(), "resolver created its state root");
        assert!(!path.exists(), "resolver created its audit file");

        let existing = fixture.path().join("existing-state");
        fs::create_dir(&existing).unwrap();
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o755)).unwrap();
        let mode_before = fs::metadata(&existing).unwrap().permissions().mode() & 0o777;
        let resolved = audit_path_in_state_root(&existing).unwrap();
        let mode_after = fs::metadata(&existing).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode_before, mode_after,
            "resolver changed an existing state root"
        );
        assert!(
            !resolved.parent().unwrap().exists(),
            "resolver created the Ferun state directory"
        );
    }

    #[cfg(unix)]
    #[test]
    fn default_path_ignores_home_and_state_environment() {
        use std::process::Command;

        const PROBE_ENV: &str = "FERUN_AUDIT_STATE_TEST_PROBE";
        const HOSTILE_ENV: &str = "FERUN_AUDIT_STATE_TEST_HOSTILE";

        if std::env::var_os(PROBE_ENV).is_some() {
            return;
        }

        let fixture = TempDir::new().unwrap();
        let hostile_home = fixture.path().join("hostile-home");
        let hostile_state = fixture.path().join("hostile-state");
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["default_audit_path_child_probe", "--nocapture"])
            .env("HOME", &hostile_home)
            .env("FERUN_STATE_DIR", &hostile_state)
            .env("XDG_STATE_HOME", &hostile_state)
            .env(HOSTILE_ENV, &hostile_state)
            .env(PROBE_ENV, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "default path probe failed:\nstdout: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!hostile_home.exists(), "resolver used HOME");
        assert!(
            !hostile_state.exists(),
            "resolver used FERUN_STATE_DIR or XDG_STATE_HOME"
        );
    }

    #[cfg(unix)]
    #[test]
    fn default_audit_path_child_probe() {
        const PROBE_ENV: &str = "FERUN_AUDIT_STATE_TEST_PROBE";
        const HOSTILE_ENV: &str = "FERUN_AUDIT_STATE_TEST_HOSTILE";

        if std::env::var_os(PROBE_ENV).as_deref() != Some(std::ffi::OsStr::new("1")) {
            return;
        }

        let path = default_audit_path().expect("the test account has a trustworthy home");
        assert!(path.is_absolute());
        assert_eq!(
            path.file_name(),
            Some(std::ffi::OsStr::new(AUDIT_FILE_NAME)),
            "{path:?}"
        );

        let home = account_home().expect("the test account home is readable");
        assert!(path.starts_with(&home), "{path:?} is not below {home:?}");
        #[cfg(target_os = "linux")]
        assert_eq!(path, linux_audit_path(&home).unwrap());
        #[cfg(target_os = "macos")]
        assert_eq!(path, macos_audit_path(&home).unwrap());

        if let Some(hostile) = std::env::var_os(HOSTILE_ENV) {
            assert!(
                !path.starts_with(Path::new(&hostile)),
                "resolved path used inherited environment: {path:?}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_paths_are_local_app_data_scoped() {
        let root = Path::new(r"C:\Users\ferun-test\AppData\Local");
        assert_eq!(
            windows_audit_path(root).unwrap(),
            PathBuf::from(r"C:\Users\ferun-test\AppData\Local\ferun\audit.jsonl")
        );

        let fixture = TempDir::new().unwrap();
        let absent = fixture.path().join("ferun-audit-state-fixture");
        let path = windows_audit_path(&absent).unwrap();
        assert_eq!(path, absent.join("ferun").join("audit.jsonl"));
        assert!(!absent.exists(), "resolver created its state root");
        assert!(!path.exists(), "resolver created its audit file");

        let path = default_audit_path().expect("LocalAppData is a known folder");
        assert!(path.is_absolute(), "{path:?}");
        assert!(path.ends_with(Path::new("ferun").join("audit.jsonl")));
    }

    #[cfg(windows)]
    #[test]
    fn bad_windows_roots_fail_closed() {
        for root in [
            r"C:\",
            r"C:relative",
            r"\Users\ferun",
            r"C:\Users\..\ferun",
            r"C:\Users\ferun\",
            r"C:\Users\\ferun",
            r"C:\Users\ferun\.",
            r"\\server\share\ferun",
            r"C:\Users\CON\AppData\Local",
            r"C:\Users\ferun.\AppData\Local",
            r"C:\Users\ferun \AppData\Local",
            r"C:\Users\ferun:stream\AppData\Local",
        ] {
            let error = windows_audit_path(Path::new(root)).unwrap_err();
            assert!(
                matches!(error, AuditStateError::InvalidPath { .. }),
                "{root:?} unexpectedly resolved: {error:?}"
            );
        }
    }
}
