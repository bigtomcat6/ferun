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
/// Fixed systemd service unit file name.
pub const SYSTEMD_SERVICE_FILE_NAME: &str = "ferun-maintenance.service";
/// Fixed systemd timer unit file name.
pub const SYSTEMD_TIMER_FILE_NAME: &str = "ferun-maintenance.timer";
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

/// One rendered definition file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchedulerFile {
    pub path: PathBuf,
    pub sha256: String,
    /// Exact bytes. Small enough to keep in the receipt for exact undo.
    pub contents: Vec<u8>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    launchd_nonce: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    launchd_argv: Vec<String>,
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
        }
    }

    pub fn verify(&self) -> bool {
        sha256::digest_hex(&self.contents) == self.sha256
    }

    pub(super) fn launchd_nonce(&self) -> &str {
        &self.launchd_nonce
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

/// Registration seam used by the transactional installer.
pub trait Scheduler {
    /// Refuse unsupported native operations before changing disk state.
    fn preflight(&mut self, _platform: Platform) -> Result<(), SchedulerError> {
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

    /// Register the owned entry. Implementations must not touch unrelated
    /// registrations.
    fn register(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
    ) -> Result<(), SchedulerError>;

    /// Remove only the owned entry. Missing entries are not an error.
    fn unregister(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
    ) -> Result<(), SchedulerError>;

    /// Reload native definitions after files were removed.
    fn reload(&mut self, _platform: Platform) -> Result<(), SchedulerError> {
        Ok(())
    }
}

/// Render the exact definition set for `platform`.
pub fn render_definitions(
    platform: Platform,
    argv: &[String],
    definition_dir: &Path,
    nonce: &str,
) -> Result<Vec<SchedulerFile>, SchedulerError> {
    validate_argv(platform, argv)?;
    let definition_dir = definition_dir
        .to_str()
        .ok_or_else(|| SchedulerError("definition directory must be UTF-8".to_owned()))?;

    match platform {
        Platform::Launchd if valid_nonce(nonce) => {
            let mut file = SchedulerFile::new(
                join_posix(definition_dir, LAUNCHD_FILE_NAME),
                render_launchd(argv, nonce),
            );
            file.launchd_nonce = nonce.to_owned();
            file.launchd_argv = argv.to_vec();
            Ok(vec![file])
        }
        Platform::SystemdUser if nonce.is_empty() => Ok(vec![
            SchedulerFile::new(
                join_posix(definition_dir, SYSTEMD_SERVICE_FILE_NAME),
                render_systemd_service(argv),
            ),
            SchedulerFile::new(
                join_posix(definition_dir, SYSTEMD_TIMER_FILE_NAME),
                render_systemd_timer(),
            ),
        ]),
        Platform::WindowsTaskScheduler if nonce.is_empty() => Ok(vec![SchedulerFile::new(
            join_windows(definition_dir, WINDOWS_TASK_FILE_NAME),
            render_windows_task(argv),
        )]),
        _ => Err(SchedulerError(
            "invalid scheduler registration nonce".to_owned(),
        )),
    }
}

fn valid_nonce(nonce: &str) -> bool {
    nonce.len() == 32
        && nonce
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

pub(super) fn new_nonce(platform: Platform) -> Result<String, SchedulerError> {
    if platform != Platform::Launchd {
        return Ok(String::new());
    }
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

fn render_launchd(argv: &[String], nonce: &str) -> Vec<u8> {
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
pub struct SystemScheduler;

#[cfg(target_os = "macos")]
mod launchd;

impl SystemScheduler {
    fn check_platform(platform: Platform) -> Result<(), SchedulerError> {
        if cfg!(target_os = "macos") && platform == Platform::Launchd {
            Ok(())
        } else {
            Err(SchedulerError(format!(
                "{platform:?} live scheduler identity is unsupported; refusing native registration or removal"
            )))
        }
    }
}

impl Scheduler for SystemScheduler {
    fn preflight(&mut self, platform: Platform) -> Result<(), SchedulerError> {
        Self::check_platform(platform)?;
        #[cfg(target_os = "macos")]
        launchd::user_domain()?;
        Ok(())
    }

    fn register(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
    ) -> Result<(), SchedulerError> {
        self.preflight(platform)?;
        #[cfg(target_os = "macos")]
        return launchd::register(files);
        #[cfg(not(target_os = "macos"))]
        {
            let _ = files;
            unreachable!()
        }
    }

    fn unregister(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
    ) -> Result<(), SchedulerError> {
        self.preflight(platform)?;
        #[cfg(target_os = "macos")]
        return launchd::unregister(files);
        #[cfg(not(target_os = "macos"))]
        {
            let _ = files;
            unreachable!()
        }
    }

    fn verify_live(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
    ) -> Result<(), SchedulerError> {
        self.preflight(platform)?;
        #[cfg(target_os = "macos")]
        return launchd::verify_live(files);
        #[cfg(not(target_os = "macos"))]
        {
            let _ = files;
            unreachable!()
        }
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

    #[test]
    fn launchd_has_exact_program_arguments_and_hourly_interval() {
        let files = render_definitions(
            Platform::Launchd,
            &argv(),
            Path::new("/home/me/Library/LaunchAgents"),
            "12345678123456781234567812345678",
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
        assert!(files[0].verify());
    }

    #[test]
    fn systemd_quotes_each_argument_and_uses_hourly_timer() {
        let files = render_definitions(
            Platform::SystemdUser,
            &argv(),
            Path::new("/home/me/.config/systemd/user"),
            "",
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
}
