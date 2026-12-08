//! Native hourly maintenance definitions and registration.
//!
//! Every definition runs exactly the fixed shared argv
//! `[ABSOLUTE_FERUN, "maintain", "--inputs", ABSOLUTE_JSON]`. Rendering is
//! pure; [`SystemScheduler`] performs the real user-level registration on the
//! host. Tests inject a fake scheduler through the installer seam.

use super::sha256;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Path, PathBuf};

/// Prefix of the receipt-specific launchd job label.
pub const LAUNCHD_LABEL: &str = "io.github.ferun.maintenance";
/// Fixed launchd definition file name.
pub const LAUNCHD_FILE_NAME: &str = "io.github.ferun.maintenance.plist";
/// Fixed systemd service unit file name for a pre-validation partial receipt.
pub const SYSTEMD_SERVICE_FILE_NAME: &str = "ferun-maintenance.service";
/// Fixed systemd timer unit file name for a pre-validation partial receipt.
pub const SYSTEMD_TIMER_FILE_NAME: &str = "ferun-maintenance.timer";
/// Prefix of the receipt-specific systemd unit names used by the validated
/// backend. The nonce makes the service, timer, and wants link exclusively
/// owned instead of adopting a fixed user name.
pub const SYSTEMD_UNIT_PREFIX: &str = "ferun-maintenance";
/// Directory below the manager-verified unit path that owns the enable link.
pub const SYSTEMD_WANTS_DIR: &str = "timers.target.wants";
/// Explicit service start timeout rendered into the validated systemd service.
pub const SYSTEMD_START_TIMEOUT: &str = "10min";
/// Fixed Windows task definition file name.
pub const WINDOWS_TASK_FILE_NAME: &str = "FerunMaintenance.xml";
/// Fixed hourly launchd interval.
pub const LAUNCHD_HOURLY_SECONDS: u64 = 3600;
/// Fixed Windows hourly repetition interval.
pub const WINDOWS_HOURLY_INTERVAL: &str = "PT1H";
const WINDOWS_START_BOUNDARY: &str = "2026-01-01T00:00:00";
const MAINTENANCE_DESCRIPTION: &str = "Ferun build-space maintenance";

/// Native scheduler family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    Launchd,
    SystemdUser,
    WindowsTaskScheduler,
}

impl Platform {
    /// Scheduler family for the compiled host.
    #[must_use]
    pub const fn host() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::Launchd
        }
        #[cfg(target_os = "linux")]
        {
            Self::SystemdUser
        }
        #[cfg(windows)]
        {
            Self::WindowsTaskScheduler
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
        {
            Self::SystemdUser
        }
    }

    /// Fixed definition file names for this platform.
    #[must_use]
    pub const fn definition_names(self) -> &'static [&'static str] {
        match self {
            Self::Launchd => &[LAUNCHD_FILE_NAME],
            Self::SystemdUser => &[SYSTEMD_SERVICE_FILE_NAME, SYSTEMD_TIMER_FILE_NAME],
            Self::WindowsTaskScheduler => &[WINDOWS_TASK_FILE_NAME],
        }
    }
}

/// One allowlisted environment entry captured at install for launchd.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LaunchdEnvVar {
    pub name: String,
    pub value: String,
}

/// Launchd-only evidence stored with the receipt and rendered into the plist.
///
/// Only the fixed allowlist is ever accepted; the receipt cannot be edited to
/// add a wrapper, `RUSTFLAGS`, or a secret-bearing variable.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LaunchdEvidence {
    pub service_target: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub environment: Vec<LaunchdEnvVar>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr_path: Option<PathBuf>,
    /// Exact created-file identities, bound before a receipt is written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout_log: Option<LaunchdLog>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr_log: Option<LaunchdLog>,
}

/// Receipt-bound identity for one append-only launchd stream artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LaunchdLog {
    pub path: PathBuf,
    pub device: u64,
    pub inode: u64,
    pub mode: u32,
}

/// Environment names the install flow may capture for a launchd job.
pub(crate) const LAUNCHD_ENV_ALLOWLIST: &[&str] = &[
    "HOME",
    "CARGO_HOME",
    "TMPDIR",
    "CI",
    "CARGO_INCREMENTAL",
    "PATH",
    "CARGO_CACHE_RUSTC_INFO",
    "CARGO_NET_OFFLINE",
    "RUSTC",
    "RUSTDOC",
];

/// One receipt-bound native scheduler symlink.
///
/// The validated systemd backend owns the exact enable link
/// `<unit-path>/timers.target.wants/<timer> -> ../<timer>`. Recording the
/// link's own filesystem identity means cleanup can distinguish the bytes we
/// created from a replacement that merely points at the same unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchedulerLink {
    pub path: PathBuf,
    pub target: PathBuf,
    pub device: u64,
    pub inode: u64,
}

/// One unrecorded launchd plist found while no primary receipt can authorize
/// cleanup. It is reported, never adopted, stopped, or removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchdOrphan {
    pub path: PathBuf,
    /// Exact `gui/<uid>/<label>` derived only from a valid receipt-nonce file
    /// name. The file body is never parsed.
    pub target: String,
    pub status: String,
}

/// What the last registration call actually owns.
///
/// The installer must never infer progress from `registration_attempted`.
/// A pre-existing same-target link, a partial registration already cleaned up,
/// and an ambiguous partial registration are deliberately distinct so rollback
/// cannot stop an unverified unit or remove a link it did not create.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RegistrationState {
    /// The call may have left a live registration; the installer must verify
    /// and unregister the exact receipt-bound identity.
    #[default]
    Attempted,
    /// The call failed before creating any owned registration or link.
    NotOwned,
    /// The call failed after creating owned state and exactly cleaned it up.
    Cleaned,
    /// The call failed and exact cleanup could not be verified. Keep the
    /// pending receipt and touch nothing further.
    Ambiguous,
}

/// One rendered definition file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchedulerFile {
    pub path: PathBuf,
    pub sha256: String,
    /// Exact bytes. Small enough to keep in the receipt for exact undo.
    pub contents: Vec<u8>,
    /// launchd label nonce, or the receipt-specific systemd unit nonce.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    launchd_nonce: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    launchd_argv: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    launchd_evidence: Option<LaunchdEvidence>,
}

impl SchedulerFile {
    fn new(path: PathBuf, contents: Vec<u8>) -> Self {
        let sha256 = sha256::digest_hex(&contents);
        Self {
            path,
            sha256,
            contents,
            launchd_nonce: String::new(),
            launchd_argv: Vec::new(),
            launchd_evidence: None,
        }
    }

    fn new_launchd(
        path: PathBuf,
        contents: Vec<u8>,
        nonce: &str,
        argv: &[String],
        evidence: LaunchdEvidence,
    ) -> Self {
        let mut file = Self::new(path, contents);
        file.launchd_nonce = nonce.to_owned();
        file.launchd_argv = argv.to_vec();
        file.launchd_evidence = Some(evidence);
        file
    }

    fn new_systemd(path: PathBuf, contents: Vec<u8>, nonce: &str) -> Self {
        let mut file = Self::new(path, contents);
        file.launchd_nonce = nonce.to_owned();
        file
    }

    pub fn verify(&self) -> bool {
        sha256::digest_hex(&self.contents) == self.sha256
    }

    pub(super) fn launchd_nonce(&self) -> &str {
        &self.launchd_nonce
    }

    pub(super) fn launchd_evidence(&self) -> Option<&LaunchdEvidence> {
        self.launchd_evidence.as_ref()
    }

    /// Bind the exact created log identity and re-render the final plist.
    pub(super) fn bind_launchd_logs(
        &mut self,
        stdout: LaunchdLog,
        stderr: LaunchdLog,
    ) -> Result<(), SchedulerError> {
        let Some(evidence) = self.launchd_evidence.as_mut() else {
            return Err(SchedulerError(
                "launchd log identity requires launchd evidence".to_owned(),
            ));
        };
        if evidence.stdout_path.as_deref() != Some(stdout.path.as_path())
            || evidence.stderr_path.as_deref() != Some(stderr.path.as_path())
        {
            return Err(SchedulerError(
                "launchd log identity path differs from the receipt path".to_owned(),
            ));
        }
        evidence.stdout_log = Some(stdout);
        evidence.stderr_log = Some(stderr);
        self.contents = render_launchd(&self.launchd_argv, &self.launchd_nonce, evidence);
        self.sha256 = sha256::digest_hex(&self.contents);
        Ok(())
    }
}

/// Scheduler registration failure.
#[derive(Debug)]
pub struct SchedulerError(pub String);

impl fmt::Display for SchedulerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SchedulerError {}
impl From<String> for SchedulerError {
    fn from(value: String) -> Self {
        Self(value)
    }
}
impl From<&str> for SchedulerError {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

/// Typed reason a platform intentionally leaves the native scheduler unregistered.
///
/// This is distinct from a general scheduler failure: it is a deliberate
/// non-registration decision, not an error. Install proceeds with hook/profile
/// and receipt only; no native scheduler entry is created.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NonRegistration {
    /// The platform's native scheduler is not validated in this release.
    UnvalidatedNativeScheduler,
}

/// Scheduler refusal returned by `Scheduler::non_registration`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchedulerRefusal {
    pub platform: Platform,
    pub reason: NonRegistration,
}

/// Registration seam used by the transactional installer.
pub trait Scheduler {
    /// Refuse unsupported native operations before changing disk state.
    fn preflight(&mut self, _platform: Platform) -> Result<(), SchedulerError> {
        Ok(())
    }

    /// Prepare a fresh registration before install writes any artifacts.
    fn prepare_registration(
        &mut self,
        _platform: Platform,
        _environment: &super::InstallEnvironment,
    ) -> Result<(), SchedulerError> {
        Ok(())
    }

    /// Verify rendered files against the live manager before any artifact is
    /// written or activation is attempted.
    fn preflight_files(
        &mut self,
        _platform: Platform,
        _files: &[SchedulerFile],
    ) -> Result<(), SchedulerError> {
        Ok(())
    }

    /// Read-only uninstall preflight: confirm every recorded scheduler leaf is
    /// either the exact receipt-owned artifact or absent before any stop or
    /// delete is attempted.
    fn preflight_unregistration(
        &mut self,
        _platform: Platform,
        _files: &[SchedulerFile],
    ) -> Result<(), SchedulerError> {
        Ok(())
    }

    /// Check that the receipt still describes a live registration.
    fn verify_live(
        &mut self,
        _platform: Platform,
        _files: &[SchedulerFile],
    ) -> Result<(), SchedulerError> {
        Ok(())
    }

    /// Report an intentional, typed non-registration decision for this platform.
    /// `None` means the installer should register normally.
    fn non_registration(&self, _platform: Platform) -> Option<SchedulerRefusal> {
        None
    }

    /// Register the owned entry. Implementations must not touch unrelated
    /// registrations.
    fn register(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
    ) -> Result<(), SchedulerError>;

    /// Register and return the exact symlink identities bound into the receipt.
    fn register_bound(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
    ) -> Result<Vec<SchedulerLink>, SchedulerError> {
        self.register(platform, files)?;
        Ok(Vec::new())
    }

    /// Remove only the owned entry. Missing entries are not an error.
    fn unregister(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
    ) -> Result<(), SchedulerError>;

    /// Remove only the owned entry and its receipt-bound symlinks.
    fn unregister_bound(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
        _links: &[SchedulerLink],
    ) -> Result<(), SchedulerError> {
        self.unregister(platform, files)
    }

    /// Verify the live registration, including receipt-bound symlinks.
    fn verify_live_bound(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
        _links: &[SchedulerLink],
    ) -> Result<(), SchedulerError> {
        self.verify_live(platform, files)
    }

    /// Reconfirm exact absence after owned definition files were removed.
    fn verify_absent(
        &mut self,
        _platform: Platform,
        _files: &[SchedulerFile],
        _links: &[SchedulerLink],
    ) -> Result<(), SchedulerError> {
        Ok(())
    }

    /// Ownership recorded by the most recent register call. The default keeps
    /// existing launchd/fake rollback behavior; the validated systemd backend
    /// distinguishes pre-existing conflicts from owned state.
    fn registration_state(&self) -> RegistrationState {
        RegistrationState::Attempted
    }

    /// Reconfirm exact absence when retrying launchd cleanup, without bootout.
    fn verify_launchd_absent(&mut self, _files: &[SchedulerFile]) -> Result<(), SchedulerError> {
        Err(SchedulerError("cannot verify launchd absence".into()))
    }

    /// Report unrecorded launchd plist candidates without adopting or touching
    /// them. Used only when no valid primary receipt can authorize cleanup and
    /// to report unrelated candidates beside a successful cleanup.
    fn inspect_launchd_orphans(
        &mut self,
        _home: &Path,
    ) -> Result<Vec<LaunchdOrphan>, SchedulerError> {
        Ok(Vec::new())
    }

    /// Reload native definitions after files were removed.
    fn reload(
        &mut self,
        _platform: Platform,
        _files: &[SchedulerFile],
    ) -> Result<(), SchedulerError> {
        Ok(())
    }
}

/// Render the exact definition set for `platform`.
///
/// `launchd` is required exactly on launchd and forbidden elsewhere, so a
/// non-macOS definition can never silently acquire a launchd environment.
pub fn render_definitions(
    platform: Platform,
    argv: &[String],
    definition_dir: &Path,
    nonce: &str,
    launchd: Option<&LaunchdEvidence>,
) -> Result<Vec<SchedulerFile>, SchedulerError> {
    validate_argv(platform, argv)?;
    let definition_dir = definition_dir
        .to_str()
        .ok_or_else(|| SchedulerError("definition directory must be UTF-8".to_owned()))?;

    match platform {
        Platform::Launchd if valid_nonce(nonce) => {
            let path = join_posix(definition_dir, LAUNCHD_FILE_NAME);
            if let Some(evidence) = launchd {
                validate_launchd_evidence(evidence, nonce)?;
                let file = SchedulerFile::new_launchd(
                    path,
                    render_launchd(argv, nonce, evidence),
                    nonce,
                    argv,
                    evidence.clone(),
                );
                Ok(vec![file])
            } else {
                // Exact support for a receipt written before launchd evidence
                // existed: reproduce its bytes and never claim new evidence.
                let mut file = SchedulerFile::new(path, render_launchd_legacy(argv, nonce));
                file.launchd_nonce = nonce.to_owned();
                file.launchd_argv = argv.to_vec();
                Ok(vec![file])
            }
        }
        Platform::SystemdUser if launchd.is_none() => {
            if nonce.is_empty() {
                // Exact bytes for a pre-validation partial receipt. Ordinary
                // releases still use this branch only to inspect such a
                // receipt; they do not register it.
                Ok(vec![
                    SchedulerFile::new(
                        join_posix(definition_dir, SYSTEMD_SERVICE_FILE_NAME),
                        render_systemd_service(argv),
                    ),
                    SchedulerFile::new(
                        join_posix(definition_dir, SYSTEMD_TIMER_FILE_NAME),
                        render_systemd_timer(),
                    ),
                ])
            } else if valid_nonce(nonce) {
                let (service, timer, _) = systemd_unit_names(nonce);
                Ok(vec![
                    SchedulerFile::new_systemd(
                        join_posix(definition_dir, &service),
                        render_systemd_service_unique(argv, nonce),
                        nonce,
                    ),
                    SchedulerFile::new_systemd(
                        join_posix(definition_dir, &timer),
                        render_systemd_timer_unique(nonce),
                        nonce,
                    ),
                ])
            } else {
                Err(SchedulerError("invalid systemd unit identity".to_owned()))
            }
        }
        Platform::WindowsTaskScheduler if nonce.is_empty() && launchd.is_none() => {
            Ok(vec![SchedulerFile::new(
                join_windows(definition_dir, WINDOWS_TASK_FILE_NAME),
                render_windows_task(argv),
            )])
        }
        _ => Err(SchedulerError(
            "invalid scheduler registration nonce".to_owned(),
        )),
    }
}

fn validate_launchd_evidence(
    evidence: &LaunchdEvidence,
    nonce: &str,
) -> Result<(), SchedulerError> {
    let suffix = format!("/{LAUNCHD_LABEL}.{nonce}");
    if !evidence.service_target.starts_with("gui/") || !evidence.service_target.ends_with(&suffix) {
        return Err(SchedulerError(
            "launchd service target is not gui/<uid>/<receipt label>".to_owned(),
        ));
    }
    let stdout = evidence
        .stdout_path
        .as_ref()
        .ok_or_else(|| SchedulerError("launchd stdout path is missing".to_owned()))?;
    let stderr = evidence
        .stderr_path
        .as_ref()
        .ok_or_else(|| SchedulerError("launchd stderr path is missing".to_owned()))?;
    for path in [stdout, stderr] {
        if !path.is_absolute()
            || path.components().any(|c| {
                matches!(
                    c,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            })
        {
            return Err(SchedulerError(
                "launchd log paths must be absolute and lexically normalized".to_owned(),
            ));
        }
    }
    if stdout == stderr {
        return Err(SchedulerError(
            "launchd stdout and stderr paths must differ".to_owned(),
        ));
    }
    if evidence.stdout_log.is_some() != evidence.stderr_log.is_some() {
        return Err(SchedulerError(
            "launchd stdout and stderr identities must be recorded together".to_owned(),
        ));
    }
    for (path, log) in [
        (stdout, &evidence.stdout_log),
        (stderr, &evidence.stderr_log),
    ] {
        if let Some(log) = log
            && (&log.path != path || log.mode & 0o077 != 0)
        {
            return Err(SchedulerError(
                "launchd log identity must match its path and stay private".to_owned(),
            ));
        }
    }
    let mut previous: Option<&str> = None;
    let mut home = false;
    let mut cargo_home = false;
    for var in &evidence.environment {
        if !LAUNCHD_ENV_ALLOWLIST.contains(&var.name.as_str()) {
            return Err(SchedulerError(format!(
                "launchd environment variable {} is not allowlisted",
                var.name
            )));
        }
        if var.name.is_empty()
            || var.name.contains(['\0', '\n', '\r'])
            || var.value.contains(['\0', '\n', '\r'])
        {
            return Err(SchedulerError(
                "launchd environment names and values must be non-empty and control-free"
                    .to_owned(),
            ));
        }
        if previous.is_some_and(|previous| previous >= var.name.as_str()) {
            return Err(SchedulerError(
                "launchd environment must be sorted by unique name".to_owned(),
            ));
        }
        previous = Some(&var.name);
        home |= var.name == "HOME";
        cargo_home |= var.name == "CARGO_HOME";
    }
    if !home || !cargo_home {
        return Err(SchedulerError(
            "launchd environment must capture HOME and CARGO_HOME".to_owned(),
        ));
    }
    Ok(())
}

/// Stable `gui/<uid>/<unique_label>` service target for the receipt.
pub fn launchd_service_target(nonce: &str) -> Result<String, SchedulerError> {
    #[cfg(target_os = "macos")]
    {
        let uid = unsafe { libc::geteuid() };
        if uid == 0 || uid != unsafe { libc::getuid() } {
            return Err(SchedulerError(
                "launchd requires a non-elevated GUI user".to_owned(),
            ));
        }
        Ok(format!("gui/{uid}/{LAUNCHD_LABEL}.{nonce}"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = nonce;
        Err(SchedulerError(
            "a launchd service target is only available on macOS".to_owned(),
        ))
    }
}

fn valid_nonce(nonce: &str) -> bool {
    nonce.len() == 32
        && nonce
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

pub(super) fn new_nonce(platform: Platform) -> Result<String, SchedulerError> {
    if platform == Platform::SystemdUser {
        #[cfg(target_os = "linux")]
        {
            return random_nonce();
        }
        #[cfg(not(target_os = "linux"))]
        {
            return Ok(String::new());
        }
    }
    if platform != Platform::Launchd {
        return Ok(String::new());
    }
    random_nonce()
}

fn random_nonce() -> Result<String, SchedulerError> {
    #[cfg(unix)]
    {
        use std::io::Read as _;
        let mut bytes = [0; 16];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut bytes))
            .map_err(|error| {
                SchedulerError(format!("cannot generate scheduler identity: {error}"))
            })?;
        Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
    }
    #[cfg(not(unix))]
    Err(SchedulerError(
        "cannot generate a launchd identity on this host".to_owned(),
    ))
}

/// Native definition directory under an explicit home.
#[must_use]
pub fn definition_dir(platform: Platform, home: &Path) -> PathBuf {
    match platform {
        Platform::Launchd => home.join("Library").join("LaunchAgents"),
        Platform::SystemdUser => home.join(".config").join("systemd").join("user"),
        Platform::WindowsTaskScheduler => home
            .join("AppData")
            .join("Local")
            .join("ferun")
            .join("scheduler"),
    }
}

fn validate_argv(platform: Platform, argv: &[String]) -> Result<(), SchedulerError> {
    if argv.is_empty() {
        return Err(SchedulerError(
            "scheduler argv must not be empty".to_owned(),
        ));
    }
    for value in argv {
        if value.is_empty() || value.contains('\0') {
            return Err(SchedulerError(
                "scheduler argv values must be non-empty and NUL-free".to_owned(),
            ));
        }
        if platform != Platform::WindowsTaskScheduler {
            if !value.starts_with('/') && value != "maintain" && value != "--inputs" {
                return Err(SchedulerError(format!(
                    "scheduler argv value {value:?} must be an absolute POSIX path"
                )));
            }
            if value.contains('\n') || value.contains('\r') {
                return Err(SchedulerError(
                    "scheduler argv values must not contain newlines".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn join_posix(directory: &str, name: &str) -> PathBuf {
    PathBuf::from(format!("{}/{}", directory.trim_end_matches('/'), name))
}

fn join_windows(directory: &str, name: &str) -> PathBuf {
    PathBuf::from(format!(r"{}\{}", directory.trim_end_matches('\\'), name))
}

fn render_launchd(argv: &[String], nonce: &str, evidence: &LaunchdEvidence) -> Vec<u8> {
    use std::fmt::Write as _;
    let mut definition = String::new();
    definition.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    definition.push_str(
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
    );
    definition.push_str("<plist version=\"1.0\">\n<dict>\n");
    definition.push_str("  <key>Label</key>\n");
    let _ = writeln!(definition, "  <string>{LAUNCHD_LABEL}.{nonce}</string>");
    definition.push_str("  <key>ProgramArguments</key>\n  <array>\n");
    for value in argv {
        let _ = writeln!(definition, "    <string>{}</string>", escape_xml(value));
    }
    definition.push_str("  </array>\n");
    definition.push_str("  <key>EnvironmentVariables</key>\n  <dict>\n");
    for var in &evidence.environment {
        let _ = writeln!(definition, "    <key>{}</key>", escape_xml(&var.name));
        let _ = writeln!(
            definition,
            "    <string>{}</string>",
            escape_xml(&var.value)
        );
    }
    definition.push_str("  </dict>\n");
    if let Some(path) = &evidence.stdout_path {
        definition.push_str("  <key>StandardOutPath</key>\n");
        let _ = writeln!(
            definition,
            "  <string>{}</string>",
            escape_xml(&path.to_string_lossy())
        );
    }
    if let Some(path) = &evidence.stderr_path {
        definition.push_str("  <key>StandardErrorPath</key>\n");
        let _ = writeln!(
            definition,
            "  <string>{}</string>",
            escape_xml(&path.to_string_lossy())
        );
    }
    definition.push_str("  <key>StartInterval</key>\n");
    let _ = writeln!(definition, "  <integer>{LAUNCHD_HOURLY_SECONDS}</integer>");
    definition.push_str("</dict>\n</plist>\n");
    definition.into_bytes()
}

/// Exact pre-evidence launchd bytes for receipt compatibility.
fn render_launchd_legacy(argv: &[String], nonce: &str) -> Vec<u8> {
    use std::fmt::Write as _;
    let mut definition = String::new();
    definition.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    definition.push_str(
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
    );
    definition.push_str("<plist version=\"1.0\">\n<dict>\n");
    definition.push_str("  <key>Label</key>\n");
    let _ = writeln!(definition, "  <string>{LAUNCHD_LABEL}.{nonce}</string>");
    definition.push_str("  <key>ProgramArguments</key>\n  <array>\n");
    for value in argv {
        let _ = writeln!(definition, "    <string>{}</string>", escape_xml(value));
    }
    definition.push_str("  </array>\n");
    definition.push_str("  <key>StartInterval</key>\n");
    let _ = writeln!(definition, "  <integer>{LAUNCHD_HOURLY_SECONDS}</integer>");
    definition.push_str("</dict>\n</plist>\n");
    definition.into_bytes()
}

fn render_systemd_service(argv: &[String]) -> Vec<u8> {
    let command = argv
        .iter()
        .map(|value| quote_systemd(value))
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "[Unit]\n\
         Description={MAINTENANCE_DESCRIPTION}\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         ExecStart=:{command}\n"
    )
    .into_bytes()
}

fn render_systemd_timer() -> Vec<u8> {
    format!(
        "[Unit]\n\
         Description={MAINTENANCE_DESCRIPTION} timer\n\
         \n\
         [Timer]\n\
         OnCalendar=hourly\n\
         Persistent=false\n\
         \n\
         [Install]\n\
         WantedBy=timers.target\n"
    )
    .into_bytes()
}

/// Exact unique unit names derived from the receipt nonce.
///
/// The third value is the filename of the owned `timers.target.wants` link.
pub(super) fn systemd_unit_names(nonce: &str) -> (String, String, String) {
    let service = format!("{SYSTEMD_UNIT_PREFIX}.{nonce}.service");
    let timer = format!("{SYSTEMD_UNIT_PREFIX}.{nonce}.timer");
    (service.clone(), timer.clone(), timer)
}

fn render_systemd_service_unique(argv: &[String], nonce: &str) -> Vec<u8> {
    let command = argv
        .iter()
        .map(|value| quote_systemd(value))
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "# Generated by ferun for receipt unit {nonce}.\n\
         [Unit]\n\
         Description={MAINTENANCE_DESCRIPTION}\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         ExecStart=:{command}\n\
         TimeoutStartSec={SYSTEMD_START_TIMEOUT}\n"
    )
    .into_bytes()
}

fn render_systemd_timer_unique(nonce: &str) -> Vec<u8> {
    format!(
        "# Generated by ferun for receipt unit {nonce}.\n\
         [Unit]\n\
         Description={MAINTENANCE_DESCRIPTION} timer\n\
         \n\
         [Timer]\n\
         OnCalendar=hourly\n\
         Persistent=false\n\
         \n\
         [Install]\n\
         WantedBy=timers.target\n"
    )
    .into_bytes()
}

fn render_windows_task(argv: &[String]) -> Vec<u8> {
    use std::fmt::Write as _;
    let command = argv.first().expect("validate_argv rejected an empty argv");
    let arguments = argv
        .iter()
        .skip(1)
        .map(|value| quote_windows_argument(value))
        .collect::<Vec<_>>()
        .join(" ");
    let mut definition = String::new();
    definition.push_str("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n");
    definition.push_str(
        "<Task version=\"1.3\" \
         xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n",
    );
    definition.push_str("  <RegistrationInfo>\n");
    let _ = writeln!(
        definition,
        "    <Description>{}</Description>",
        escape_xml(MAINTENANCE_DESCRIPTION)
    );
    definition.push_str("  </RegistrationInfo>\n  <Triggers>\n    <TimeTrigger>\n");
    definition.push_str("      <Enabled>true</Enabled>\n");
    let _ = writeln!(
        definition,
        "      <StartBoundary>{WINDOWS_START_BOUNDARY}</StartBoundary>"
    );
    definition.push_str("      <Repetition>\n");
    let _ = writeln!(
        definition,
        "        <Interval>{WINDOWS_HOURLY_INTERVAL}</Interval>"
    );
    definition.push_str("        <StopAtDurationEnd>false</StopAtDurationEnd>\n");
    definition.push_str("      </Repetition>\n    </TimeTrigger>\n  </Triggers>\n");
    definition.push_str("  <Principals>\n    <Principal id=\"Author\">\n");
    definition.push_str("      <LogonType>InteractiveToken</LogonType>\n");
    definition.push_str("      <RunLevel>LeastPrivilege</RunLevel>\n");
    definition.push_str("    </Principal>\n  </Principals>\n  <Settings>\n");
    definition.push_str("    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n");
    definition.push_str("    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n");
    definition.push_str("    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n");
    definition.push_str("    <StartWhenAvailable>false</StartWhenAvailable>\n");
    definition.push_str("    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n");
    definition.push_str("    <Enabled>true</Enabled>\n  </Settings>\n");
    definition.push_str("  <Actions Context=\"Author\">\n    <Exec>\n");
    let _ = writeln!(
        definition,
        "      <Command>{}</Command>",
        escape_xml(command)
    );
    let _ = writeln!(
        definition,
        "      <Arguments>{}</Arguments>",
        escape_xml(&arguments)
    );
    definition.push_str("    </Exec>\n  </Actions>\n</Task>\n");
    encode_utf16le_with_bom(&definition)
}

fn encode_utf16le_with_bom(text: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(2 + text.len() * 2);
    bytes.extend_from_slice(&[0xFF, 0xFE]);
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

fn escape_xml(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            _ => escaped.push(character),
        }
    }
    escaped
}

fn quote_systemd(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 4);
    quoted.push('"');
    for character in value.chars() {
        match character {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            '%' => quoted.push_str("%%"),
            _ => quoted.push(character),
        }
    }
    quoted.push('"');
    quoted
}

fn quote_windows_argument(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    let mut backslashes = 0usize;
    for character in value.chars() {
        match character {
            '\\' => {
                backslashes += 1;
                quoted.push('\\');
            }
            '"' => {
                for _ in 0..=backslashes {
                    quoted.push('\\');
                }
                quoted.push('"');
                backslashes = 0;
            }
            _ => {
                backslashes = 0;
                quoted.push(character);
            }
        }
    }
    for _ in 0..backslashes {
        quoted.push('\\');
    }
    quoted.push('"');
    quoted
}

/// Real host scheduler registration.
#[derive(Debug, Default)]
pub struct SystemScheduler {
    #[cfg(target_os = "macos")]
    launchd_diagnostics: Option<launchd::Diagnostics>,
    #[cfg(target_os = "macos")]
    launchd_registration: RegistrationState,
    #[cfg(target_os = "linux")]
    systemd_registration: RegistrationState,
}

#[cfg(target_os = "macos")]
mod launchd;
#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod systemd_user;

impl SystemScheduler {
    fn check_platform(platform: Platform) -> Result<(), SchedulerError> {
        let supported = match platform {
            Platform::Launchd => cfg!(target_os = "macos"),
            Platform::SystemdUser => cfg!(target_os = "linux"),
            Platform::WindowsTaskScheduler => cfg!(windows),
        };
        if supported {
            Ok(())
        } else {
            Err(SchedulerError(format!(
                "{platform:?} live scheduler identity is unsupported on this host; refusing native registration or removal"
            )))
        }
    }
}

#[cfg(target_os = "linux")]
fn systemd_backend_files(files: &[SchedulerFile]) -> bool {
    let [service, timer] = files else {
        return false;
    };
    let nonce = service.launchd_nonce();
    valid_nonce(nonce) && timer.launchd_nonce() == nonce
}

impl Scheduler for SystemScheduler {
    fn preflight(&mut self, platform: Platform) -> Result<(), SchedulerError> {
        Self::check_platform(platform)?;
        #[cfg(target_os = "macos")]
        if platform == Platform::Launchd {
            launchd::user_domain()?;
        }
        #[cfg(target_os = "linux")]
        if platform == Platform::SystemdUser {
            systemd_user::preflight_environment()?;
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn prepare_registration(
        &mut self,
        platform: Platform,
        environment: &super::InstallEnvironment,
    ) -> Result<(), SchedulerError> {
        if platform == Platform::Launchd {
            self.launchd_diagnostics = launchd::Diagnostics::from_environment(environment)?;
        }
        Ok(())
    }

    fn preflight_files(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
    ) -> Result<(), SchedulerError> {
        let _ = platform;
        #[cfg(target_os = "linux")]
        if platform == Platform::SystemdUser {
            return systemd_user::preflight_files(files);
        }
        let _ = files;
        Ok(())
    }

    fn preflight_unregistration(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
    ) -> Result<(), SchedulerError> {
        #[cfg(target_os = "macos")]
        if platform == Platform::Launchd {
            return launchd::preflight_unregistration(files);
        }
        let _ = (platform, files);
        Ok(())
    }

    fn non_registration(&self, platform: Platform) -> Option<SchedulerRefusal> {
        match platform {
            Platform::Launchd => None,
            Platform::WindowsTaskScheduler if cfg!(windows) => Some(SchedulerRefusal {
                platform,
                reason: NonRegistration::UnvalidatedNativeScheduler,
            }),
            _ => None,
        }
    }

    fn register(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
    ) -> Result<(), SchedulerError> {
        self.register_bound(platform, files).map(|_| ())
    }

    fn register_bound(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
    ) -> Result<Vec<SchedulerLink>, SchedulerError> {
        #[cfg(target_os = "linux")]
        if platform == Platform::SystemdUser {
            self.systemd_registration = RegistrationState::NotOwned;
        }
        #[cfg(target_os = "macos")]
        if platform == Platform::Launchd {
            self.launchd_registration = RegistrationState::NotOwned;
        }
        self.preflight(platform)?;
        #[cfg(target_os = "macos")]
        if platform == Platform::Launchd {
            let (state, result) =
                launchd::register(files, self.launchd_diagnostics.take().as_ref());
            self.launchd_registration = state;
            return result.map(|_| Vec::new());
        }
        #[cfg(target_os = "linux")]
        if platform == Platform::SystemdUser {
            let (result, state) = systemd_user::register(files);
            self.systemd_registration = state;
            return result;
        }
        let _ = files;
        Err(SchedulerError(format!(
            "{platform:?} native registration is not validated in this release; refusing native registration"
        )))
    }

    fn unregister(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
    ) -> Result<(), SchedulerError> {
        self.unregister_bound(platform, files, &[])
    }

    fn unregister_bound(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
        links: &[SchedulerLink],
    ) -> Result<(), SchedulerError> {
        self.preflight(platform)?;
        #[cfg(target_os = "macos")]
        if platform == Platform::Launchd {
            return launchd::unregister(files);
        }
        #[cfg(target_os = "linux")]
        if platform == Platform::SystemdUser {
            if systemd_backend_files(files) {
                return systemd_user::unregister(files, links);
            }
            // A typed non-registration or pre-validation partial receipt never
            // had a validated native entry; removing its exact files below is
            // its whole cleanup, so do not require a live manager.
            let _ = links;
            return Ok(());
        }
        // No non-macOS native entry was ever registered by the supported
        // transaction. A receipt that still claims registration must fail
        // closed instead of being discarded while the entry could remain live.
        let _ = (files, links);
        Err(SchedulerError(format!(
            "{platform:?} has no validated native scheduler that can be safely unregistered; refusing to remove the install receipt while a registration may remain"
        )))
    }

    fn verify_live(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
    ) -> Result<(), SchedulerError> {
        self.verify_live_bound(platform, files, &[])
    }

    fn verify_live_bound(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
        links: &[SchedulerLink],
    ) -> Result<(), SchedulerError> {
        self.preflight(platform)?;
        #[cfg(target_os = "macos")]
        if platform == Platform::Launchd {
            return launchd::verify_live(files);
        }
        #[cfg(target_os = "linux")]
        if platform == Platform::SystemdUser {
            return systemd_user::verify_live(files, links);
        }
        let _ = (files, links);
        Err(SchedulerError(format!(
            "{platform:?} has no validated live native registration to verify"
        )))
    }

    fn verify_absent(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
        links: &[SchedulerLink],
    ) -> Result<(), SchedulerError> {
        #[cfg(target_os = "macos")]
        if platform == Platform::Launchd {
            return launchd::verify_absent(files);
        }
        let _ = platform;
        #[cfg(target_os = "linux")]
        if platform == Platform::SystemdUser {
            if systemd_backend_files(files) {
                return systemd_user::verify_absent(files, links);
            }
            let _ = links;
            return Ok(());
        }
        let _ = (files, links);
        Ok(())
    }

    fn registration_state(&self) -> RegistrationState {
        #[cfg(target_os = "linux")]
        {
            self.systemd_registration
        }
        #[cfg(target_os = "macos")]
        {
            self.launchd_registration
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            RegistrationState::Attempted
        }
    }

    #[cfg(target_os = "macos")]
    fn verify_launchd_absent(&mut self, files: &[SchedulerFile]) -> Result<(), SchedulerError> {
        launchd::verify_launchd_absent(files)
    }

    #[cfg(target_os = "macos")]
    fn inspect_launchd_orphans(
        &mut self,
        home: &Path,
    ) -> Result<Vec<LaunchdOrphan>, SchedulerError> {
        launchd::inspect_launchd_orphans(home)
    }

    fn reload(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
    ) -> Result<(), SchedulerError> {
        #[cfg(target_os = "linux")]
        if platform == Platform::SystemdUser && systemd_backend_files(files) {
            return systemd_user::reload();
        }
        let _ = (platform, files);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv() -> Vec<String> {
        vec![
            "/opt/ferun's bin/ferun".to_owned(),
            "maintain".to_owned(),
            "--inputs".to_owned(),
            "/home/test/inputs & <x>.json".to_owned(),
        ]
    }

    fn native_absolute(name: &str) -> PathBuf {
        std::env::temp_dir().join(name)
    }

    fn evidence() -> LaunchdEvidence {
        LaunchdEvidence {
            service_target: format!("gui/501/{LAUNCHD_LABEL}.12345678123456781234567812345678"),
            environment: vec![
                LaunchdEnvVar {
                    name: "CARGO_HOME".to_owned(),
                    value: "/home/me/.cargo".to_owned(),
                },
                LaunchdEnvVar {
                    name: "HOME".to_owned(),
                    value: "/home/me".to_owned(),
                },
                LaunchdEnvVar {
                    name: "TMPDIR".to_owned(),
                    value: "/tmp/".to_owned(),
                },
            ],
            stdout_path: Some(native_absolute("ferun-job.stdout.log")),
            stderr_path: Some(native_absolute("ferun-job.stderr.log")),
            stdout_log: None,
            stderr_log: None,
        }
    }

    #[test]
    fn launchd_has_exact_program_arguments_and_hourly_interval() {
        let evidence = evidence();
        let files = render_definitions(
            Platform::Launchd,
            &argv(),
            Path::new("/home/me/Library/LaunchAgents"),
            "12345678123456781234567812345678",
            Some(&evidence),
        )
        .unwrap();
        assert_eq!(files.len(), 1);
        let text = String::from_utf8(files[0].contents.clone()).unwrap();
        assert!(
            text.contains("<string>/opt/ferun&apos;s bin/ferun</string>")
                || text.contains("<string>/opt/ferun's bin/ferun</string>")
        );
        assert!(text.contains("<string>maintain</string>"));
        assert!(text.contains("<string>--inputs</string>"));
        assert!(text.contains("&amp;"));
        assert!(text.contains("<integer>3600</integer>"));
        assert!(text.contains("<key>EnvironmentVariables</key>"));
        assert!(text.contains("<key>HOME</key>\n    <string>/home/me</string>"));
        let stdout = evidence.stdout_path.as_ref().unwrap().to_string_lossy();
        let stderr = evidence.stderr_path.as_ref().unwrap().to_string_lossy();
        assert!(text.contains("<key>StandardOutPath</key>"));
        assert!(text.contains(&escape_xml(stdout.as_ref())), "{text}");
        assert!(text.contains("<key>StandardErrorPath</key>"));
        assert!(text.contains(&escape_xml(stderr.as_ref())), "{text}");
        assert_eq!(files[0].launchd_evidence(), Some(&evidence));
        assert!(files[0].verify());
    }

    #[test]
    fn launchd_rejects_non_allowlisted_or_unsorted_environment() {
        let nonce = "12345678123456781234567812345678";
        let mut evidence = evidence();
        evidence.environment.push(LaunchdEnvVar {
            name: "RUSTFLAGS".to_owned(),
            value: "-C target-cpu=native".to_owned(),
        });
        assert!(
            render_definitions(
                Platform::Launchd,
                &argv(),
                Path::new("/home/me/Library/LaunchAgents"),
                nonce,
                Some(&evidence),
            )
            .is_err()
        );
        let mut evidence = self::evidence();
        evidence.environment.reverse();
        assert!(
            render_definitions(
                Platform::Launchd,
                &argv(),
                Path::new("/home/me/Library/LaunchAgents"),
                nonce,
                Some(&evidence),
            )
            .is_err()
        );
        let legacy = render_definitions(
            Platform::Launchd,
            &argv(),
            Path::new("/home/me/Library/LaunchAgents"),
            nonce,
            None,
        )
        .unwrap();
        assert!(legacy[0].launchd_evidence().is_none());
        assert!(
            !String::from_utf8(legacy[0].contents.clone())
                .unwrap()
                .contains("EnvironmentVariables")
        );
    }

    #[test]
    fn systemd_quotes_each_argument_and_uses_hourly_timer() {
        let files = render_definitions(
            Platform::SystemdUser,
            &argv(),
            Path::new("/home/me/.config/systemd/user"),
            "",
            None,
        )
        .unwrap();
        assert_eq!(files.len(), 2);
        let service = String::from_utf8(files[0].contents.clone()).unwrap();
        assert!(
            service.contains("ExecStart=:\"/opt/ferun's bin/ferun\" \"maintain\" \"--inputs\"")
        );
        let timer = String::from_utf8(files[1].contents.clone()).unwrap();
        assert!(timer.contains("OnCalendar=hourly"));
        assert!(timer.contains("WantedBy=timers.target"));
    }

    #[test]
    fn windows_xml_is_utf16le_with_bom_and_quoted_argv() {
        let files = render_definitions(
            Platform::WindowsTaskScheduler,
            &argv(),
            Path::new(r"C:\Users\me\AppData\Local\ferun\scheduler"),
            "",
            None,
        )
        .unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(&files[0].contents[..2], &[0xFF, 0xFE]);
        let (units, _) = files[0].contents[2..].as_chunks::<2>();
        let text = String::from_utf16(
            &units
                .iter()
                .map(|chunk| u16::from_le_bytes(*chunk))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert!(text.contains("<Command>/opt/ferun's bin/ferun</Command>"));
        assert!(text.contains("\"maintain\" \"--inputs\""));
        assert!(text.contains("<Interval>PT1H</Interval>"));
        assert!(text.contains("&amp;"));
    }

    #[cfg(all(not(target_os = "macos"), not(target_os = "linux")))]
    #[test]
    fn unvalidated_native_unregister_refuses_instead_of_discarding_the_receipt() {
        let platform = Platform::host();
        let mut scheduler = SystemScheduler::default();
        assert_eq!(
            scheduler
                .non_registration(platform)
                .map(|refusal| refusal.reason),
            Some(NonRegistration::UnvalidatedNativeScheduler)
        );
        assert!(
            scheduler.unregister(platform, &[]).is_err(),
            "a receipt claiming registration must fail closed on unvalidated platforms"
        );
    }

    #[test]
    fn systemd_nonce_renders_unique_owned_units_and_wants_name() {
        let nonce = "12345678123456781234567812345678";
        let files = render_definitions(
            Platform::SystemdUser,
            &argv(),
            Path::new("/home/me/.config/systemd/user"),
            nonce,
            None,
        )
        .unwrap();
        assert_eq!(files.len(), 2);
        assert_eq!(
            files[0].path,
            Path::new("/home/me/.config/systemd/user")
                .join(format!("ferun-maintenance.{nonce}.service"))
        );
        assert_eq!(
            files[1].path,
            Path::new("/home/me/.config/systemd/user")
                .join(format!("ferun-maintenance.{nonce}.timer"))
        );
        assert!(
            String::from_utf8(files[0].contents.clone())
                .unwrap()
                .contains(&format!("receipt unit {nonce}"))
        );
        assert!(
            String::from_utf8(files[1].contents.clone())
                .unwrap()
                .contains(&format!("receipt unit {nonce}"))
        );
        assert!(files.iter().all(SchedulerFile::verify));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn validated_linux_backend_is_the_default_and_removes_the_typed_refusal() {
        let scheduler = SystemScheduler::default();
        assert!(scheduler.non_registration(Platform::SystemdUser).is_none());
        assert!(
            !new_nonce(Platform::SystemdUser).unwrap().is_empty(),
            "the default Linux backend must bind a fresh receipt identity"
        );
    }
}
