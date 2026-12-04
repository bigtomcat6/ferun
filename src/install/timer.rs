//! Pure per-user hourly maintenance scheduler definitions.
//!
//! This module renders the three native definition shapes Ferun can hand to a
//! platform installer:
//!
//! * macOS launchd: one LaunchAgent plist.
//! * Linux systemd user: a `.service` plus a `.timer` unit.
//! * Windows Task Scheduler: one task XML file.
//!
//! Every definition runs one explicit, trusted, absolute maintenance launcher
//! with one explicit, trusted, absolute config path and a fixed `--config`
//! argument. The launcher is responsible for running `gc --apply` and
//! `dedupe --apply` sequentially with its configured roots and for the existing
//! unsafe-refusal diagnostics. Scheduler definitions never embed roots, a shell,
//! a working directory, environment values, a user home, a login/boot trigger,
//! or an elevation request. systemd uses its `:` command prefix so a literal `$`
//! cannot trigger environment substitution; launchd and Task Scheduler execute
//! the launcher directly with platform-specific escaping.
//!
//! This module only renders and compares bytes. It never reads or writes a
//! file, reads an environment variable, starts a process, or registers, enables,
//! loads, unloads, or removes a scheduler job. The caller owns the definition
//! directory, atomic write, file modes, receipt storage, and the eventual
//! native registration (`launchctl bootstrap`, `systemctl --user enable --now`,
//! or `schtasks /Create /XML`). Native registration is deliberately not
//! performed or claimed by this slice.
//!
//! Collision handling is exact: an existing definition is accepted only when
//! its bytes are exactly the desired bytes. A different existing file is refused
//! and never adopted, overwritten, or removed. Drift checks compare every current
//! byte to a re-rendered receipt; there is no uninstall path for an unknown job.
//!
//! On Windows the task XML deliberately omits `UserId`: registration is performed
//! by the target user, so no SID, home path, or credential is embedded.
//! `InteractiveToken` plus `LeastPrivilege` keep the task in the caller's existing
//! session without elevation. Windows task XML is emitted as UTF-16LE with a BOM
//! and an `encoding="UTF-16"` declaration, the form `schtasks /Create /XML`
//! expects on localized Windows.
//!
//! The slice is intentionally not declared from `lib.rs` yet; the parent install
//! entrypoint will own the module and its filesystem transaction.

use std::fmt;
use std::path::{Path, PathBuf};

/// Fixed launchd job label.
pub const LAUNCHD_LABEL: &str = "io.github.ferun.maintenance";
/// Fixed launchd definition file name.
pub const LAUNCHD_FILE_NAME: &str = "io.github.ferun.maintenance.plist";
/// Fixed systemd service unit file name.
pub const SYSTEMD_SERVICE_FILE_NAME: &str = "ferun-maintenance.service";
/// Fixed systemd timer unit file name.
pub const SYSTEMD_TIMER_FILE_NAME: &str = "ferun-maintenance.timer";
/// Fixed Windows Task Scheduler task name.
pub const WINDOWS_TASK_NAME: &str = "FerunMaintenance";
/// Fixed Windows task definition file name.
pub const WINDOWS_TASK_FILE_NAME: &str = "FerunMaintenance.xml";

/// Fixed argument name that receives the explicit config path.
pub const CONFIG_ARGUMENT: &str = "--config";
/// Fixed hourly launchd interval, in seconds.
pub const LAUNCHD_HOURLY_SECONDS: u64 = 3600;
/// Fixed systemd hourly calendar expression.
pub const SYSTEMD_HOURLY_CALENDAR: &str = "hourly";
/// Fixed Windows hourly repetition interval.
pub const WINDOWS_HOURLY_INTERVAL: &str = "PT1H";
/// Fixed Windows trigger anchor. A past anchor plus indefinite hourly repetition
/// produces hourly runs without a boot or logon trigger.
pub const WINDOWS_START_BOUNDARY: &str = "2026-01-01T00:00:00";
/// Fixed human-readable description used by systemd and Task Scheduler.
pub const MAINTENANCE_DESCRIPTION: &str = "Ferun build-space maintenance";

/// Native scheduler family represented by a definition set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    /// macOS launchd LaunchAgent.
    Launchd,
    /// Linux systemd user service and timer.
    SystemdUser,
    /// Windows Task Scheduler task XML.
    WindowsTaskScheduler,
}

impl Platform {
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

/// All explicit inputs needed to render a scheduler definition set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimerSpec {
    /// Native scheduler family to render.
    pub platform: Platform,
    /// Trusted, absolute maintenance launcher executable.
    pub launcher: PathBuf,
    /// Trusted, absolute maintenance config passed as `--config`.
    pub config: PathBuf,
    /// Explicit absolute directory that receives the fixed definition names.
    /// This is supplied by the caller; the module never discovers a home.
    pub definition_dir: PathBuf,
}

/// One rendered definition file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimerFile {
    /// Absolute definition path.
    pub path: PathBuf,
    /// Exact complete file bytes, including the final newline.
    pub contents: Vec<u8>,
}

/// Exact rendered definition set used as an installer receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimerReceipt {
    /// Inputs that produced this receipt.
    pub spec: TimerSpec,
    /// Exact expected paths and bytes.
    pub files: Vec<TimerFile>,
}

impl TimerReceipt {
    /// Re-render the receipt's own spec and require exact file paths and bytes.
    pub fn verify(&self) -> Result<(), TimerError> {
        let expected = render(&self.spec).map_err(|_| TimerError::InvalidReceipt)?;
        if expected != self.files {
            return Err(TimerError::InvalidReceipt);
        }
        Ok(())
    }
}

/// Whether the caller must write the definition set or can leave it untouched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallAction {
    /// At least one definition is absent; write the complete exact set.
    Create,
    /// Every definition already contains exactly the desired bytes.
    NoChange,
}

/// A planned exact write or idempotent no-op.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimerPlan {
    /// Exact expected files.
    pub files: Vec<TimerFile>,
    /// Receipt for those exact bytes.
    pub receipt: TimerReceipt,
    /// Whether the caller should write.
    pub action: InstallAction,
}

/// Receipt-backed state of one definition file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileState {
    /// No file exists at the expected path.
    Absent,
    /// The file is byte-identical to the receipt.
    Intact,
    /// Something exists at the expected path but does not match the receipt.
    Drifted,
}

/// A refused or invalid timer definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimerError {
    /// A path role is not absolute, normalized, UTF-8, or safely encodable.
    InvalidPath {
        /// Which input was rejected.
        role: &'static str,
        /// Stable short reason.
        reason: &'static str,
    },
    /// The current-bytes slice does not correspond to the definition file count.
    CurrentCount {
        /// Expected file count.
        expected: usize,
        /// Provided file count.
        actual: usize,
    },
    /// An existing definition contains different bytes; nothing was adopted.
    DestinationOccupied(PathBuf),
    /// The receipt does not describe this module's exact rendered files.
    InvalidReceipt,
}

impl fmt::Display for TimerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath { role, reason } => write!(f, "invalid {role}: {reason}"),
            Self::CurrentCount { expected, actual } => write!(
                f,
                "expected {expected} definition files but received {actual} current byte sets"
            ),
            Self::DestinationOccupied(path) => write!(
                f,
                "destination {} already contains a different scheduler definition; refusing to overwrite it",
                path.display()
            ),
            Self::InvalidReceipt => {
                write!(
                    f,
                    "receipt does not describe the exact rendered definitions"
                )
            }
        }
    }
}

impl std::error::Error for TimerError {}

/// Render the fixed definition set for `spec` without touching any state.
pub fn render(spec: &TimerSpec) -> Result<Vec<TimerFile>, TimerError> {
    let valid = validate_spec(spec)?;
    let files = match spec.platform {
        Platform::Launchd => vec![TimerFile {
            path: join_posix(&valid.definition_dir, LAUNCHD_FILE_NAME),
            contents: render_launchd(&valid.launcher, &valid.config),
        }],
        Platform::SystemdUser => vec![
            TimerFile {
                path: join_posix(&valid.definition_dir, SYSTEMD_SERVICE_FILE_NAME),
                contents: render_systemd_service(&valid.launcher, &valid.config),
            },
            TimerFile {
                path: join_posix(&valid.definition_dir, SYSTEMD_TIMER_FILE_NAME),
                contents: render_systemd_timer(),
            },
        ],
        Platform::WindowsTaskScheduler => vec![TimerFile {
            path: join_windows(&valid.definition_dir, WINDOWS_TASK_FILE_NAME),
            contents: render_windows_task(&valid.launcher, &valid.config),
        }],
    };
    Ok(files)
}

/// Plan an exact write, an idempotent no-op, or a collision refusal.
///
/// `current` aligns with [`render`]'s file order. Any present file that differs
/// from the desired bytes refuses the whole plan. A missing file is created
/// together with the rest of the exact set.
pub fn plan_install(spec: &TimerSpec, current: &[Option<&[u8]>]) -> Result<TimerPlan, TimerError> {
    let files = render(spec)?;
    require_count(files.len(), current.len())?;

    let mut any_absent = false;
    for (file, current) in files.iter().zip(current) {
        match current {
            None => any_absent = true,
            Some(bytes) if *bytes != file.contents.as_slice() => {
                return Err(TimerError::DestinationOccupied(file.path.clone()));
            }
            Some(_) => {}
        }
    }

    Ok(TimerPlan {
        action: if any_absent {
            InstallAction::Create
        } else {
            InstallAction::NoChange
        },
        receipt: TimerReceipt {
            spec: spec.clone(),
            files: files.clone(),
        },
        files,
    })
}

/// Validate a receipt and classify every current definition.
pub fn check_drift(
    current: &[Option<&[u8]>],
    receipt: &TimerReceipt,
) -> Result<Vec<FileState>, TimerError> {
    receipt.verify()?;
    require_count(receipt.files.len(), current.len())?;

    Ok(receipt
        .files
        .iter()
        .zip(current)
        .map(|(file, current)| match current {
            None => FileState::Absent,
            Some(bytes) if *bytes == file.contents.as_slice() => FileState::Intact,
            Some(_) => FileState::Drifted,
        })
        .collect())
}

fn require_count(expected: usize, actual: usize) -> Result<(), TimerError> {
    if expected != actual {
        return Err(TimerError::CurrentCount { expected, actual });
    }
    Ok(())
}

struct ValidatedSpec {
    launcher: String,
    config: String,
    definition_dir: String,
}

fn validate_spec(spec: &TimerSpec) -> Result<ValidatedSpec, TimerError> {
    let launcher = validate_path(&spec.launcher, spec.platform, "maintenance launcher")?;
    if spec.platform == Platform::SystemdUser {
        validate_systemd_executable(&launcher, "maintenance launcher")?;
    }
    Ok(ValidatedSpec {
        launcher,
        config: validate_path(&spec.config, spec.platform, "maintenance config")?,
        definition_dir: validate_path(&spec.definition_dir, spec.platform, "definition directory")?,
    })
}

/// systemd runs `string_is_safe()` on the executable name and refuses quotes,
/// backslashes, and control characters even when the value is quoted. The same
/// characters are accepted in a quoted argument, so only the executable path is
/// restricted. Spaces, `%`, `$`, and other metacharacters remain supported.
fn validate_systemd_executable(text: &str, role: &'static str) -> Result<(), TimerError> {
    if text
        .chars()
        .any(|character| matches!(character, '\'' | '"' | '\\'))
    {
        return Err(TimerError::InvalidPath {
            role,
            reason: "systemd executable paths must not contain quotes or backslashes",
        });
    }
    Ok(())
}

fn validate_path(
    path: &Path,
    platform: Platform,
    role: &'static str,
) -> Result<String, TimerError> {
    let text = path.to_str().ok_or(TimerError::InvalidPath {
        role,
        reason: "must be UTF-8",
    })?;
    if text.chars().any(char::is_control) {
        return Err(TimerError::InvalidPath {
            role,
            reason: "must not contain control characters",
        });
    }

    match platform {
        Platform::Launchd | Platform::SystemdUser => validate_posix_path(text, role),
        Platform::WindowsTaskScheduler => validate_windows_path(text, role),
    }
}

fn validate_posix_path(text: &str, role: &'static str) -> Result<String, TimerError> {
    if !text.starts_with('/') {
        return Err(TimerError::InvalidPath {
            role,
            reason: "must be an absolute POSIX path",
        });
    }
    if text == "/" {
        return Err(TimerError::InvalidPath {
            role,
            reason: "must not be the filesystem root",
        });
    }
    if text.ends_with('/') || text.contains("//") {
        return Err(TimerError::InvalidPath {
            role,
            reason: "must be lexically normalized",
        });
    }
    for segment in text.split('/') {
        if segment == "." || segment == ".." {
            return Err(TimerError::InvalidPath {
                role,
                reason: "must be lexically normalized",
            });
        }
    }
    Ok(text.to_owned())
}

/// Windows definitions are rendered on any host, so this validator is a pure
/// native-spelling check rather than a host filesystem lookup. Drive-letter
/// absolute paths are required; UNC and POSIX spellings are refused so the
/// Task Scheduler command line has one unambiguous form. `%` is refused because
/// Task Scheduler can expand environment-style `%NAME%` in an action, and `$(`
/// is refused because it can expand action variables; both would not preserve
/// the caller's explicit path.
fn validate_windows_path(text: &str, role: &'static str) -> Result<String, TimerError> {
    let bytes = text.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err(TimerError::InvalidPath {
            role,
            reason: "must be a drive-letter absolute path",
        });
    }

    let rest = &text[3..];
    if rest.is_empty() {
        return Err(TimerError::InvalidPath {
            role,
            reason: "must not be the filesystem root",
        });
    }
    if text.encode_utf16().count() > 260 {
        return Err(TimerError::InvalidPath {
            role,
            reason: "must be at most 260 UTF-16 code units",
        });
    }
    if rest.starts_with('\\') || rest.ends_with('\\') || rest.contains("\\\\") {
        return Err(TimerError::InvalidPath {
            role,
            reason: "must be lexically normalized",
        });
    }
    for segment in rest.split('\\') {
        if segment == "." || segment == ".." {
            return Err(TimerError::InvalidPath {
                role,
                reason: "must be lexically normalized",
            });
        }
        if segment.ends_with('.') || segment.ends_with(' ') {
            return Err(TimerError::InvalidPath {
                role,
                reason: "path segments must not end with a dot or space",
            });
        }
    }

    for (index, character) in text.chars().enumerate() {
        if character == '%' {
            return Err(TimerError::InvalidPath {
                role,
                reason: "must not contain '%' (scheduler expansion is not modeled)",
            });
        }
        if index == 1 && character == ':' {
            continue;
        }
        if matches!(character, '<' | '>' | '"' | '/' | '|' | '?' | '*' | ':') {
            return Err(TimerError::InvalidPath {
                role,
                reason: "must not contain Windows-reserved characters",
            });
        }
    }
    if text.contains("$(") {
        return Err(TimerError::InvalidPath {
            role,
            reason: "must not contain Task Scheduler action variables",
        });
    }

    Ok(text.to_owned())
}

fn join_posix(directory: &str, name: &str) -> PathBuf {
    PathBuf::from(format!("{directory}/{name}"))
}

fn join_windows(directory: &str, name: &str) -> PathBuf {
    PathBuf::from(format!("{directory}\\{name}"))
}

fn render_launchd(launcher: &str, config: &str) -> Vec<u8> {
    use std::fmt::Write as _;

    let mut definition = String::new();
    definition.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    definition.push_str(
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
    );
    definition.push_str("<plist version=\"1.0\">\n");
    definition.push_str("<dict>\n");
    definition.push_str("  <key>Label</key>\n");
    let _ = writeln!(
        definition,
        "  <string>{}</string>",
        escape_xml(LAUNCHD_LABEL)
    );
    definition.push_str("  <key>ProgramArguments</key>\n");
    definition.push_str("  <array>\n");
    let _ = writeln!(definition, "    <string>{}</string>", escape_xml(launcher));
    let _ = writeln!(
        definition,
        "    <string>{}</string>",
        escape_xml(CONFIG_ARGUMENT)
    );
    let _ = writeln!(definition, "    <string>{}</string>", escape_xml(config));
    definition.push_str("  </array>\n");
    definition.push_str("  <key>StartInterval</key>\n");
    let _ = writeln!(definition, "  <integer>{LAUNCHD_HOURLY_SECONDS}</integer>");
    definition.push_str("</dict>\n");
    definition.push_str("</plist>\n");
    definition.into_bytes()
}

fn render_systemd_service(launcher: &str, config: &str) -> Vec<u8> {
    format!(
        "[Unit]\n\
         Description={MAINTENANCE_DESCRIPTION}\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         ExecStart=:{} {CONFIG_ARGUMENT} {}\n",
        quote_systemd(launcher),
        quote_systemd(config)
    )
    .into_bytes()
}

fn render_systemd_timer() -> Vec<u8> {
    format!(
        "[Unit]\n\
         Description={MAINTENANCE_DESCRIPTION} timer\n\
         \n\
         [Timer]\n\
         OnCalendar={SYSTEMD_HOURLY_CALENDAR}\n\
         Persistent=false\n\
         \n\
         [Install]\n\
         WantedBy=timers.target\n"
    )
    .into_bytes()
}

fn render_windows_task(launcher: &str, config: &str) -> Vec<u8> {
    use std::fmt::Write as _;

    let arguments = format!("{CONFIG_ARGUMENT} {}", quote_windows_argument(config));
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
    definition.push_str("  </RegistrationInfo>\n");
    definition.push_str("  <Triggers>\n");
    definition.push_str("    <TimeTrigger>\n");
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
    definition.push_str("      </Repetition>\n");
    definition.push_str("    </TimeTrigger>\n");
    definition.push_str("  </Triggers>\n");
    definition.push_str("  <Principals>\n");
    definition.push_str("    <Principal id=\"Author\">\n");
    definition.push_str("      <LogonType>InteractiveToken</LogonType>\n");
    definition.push_str("      <RunLevel>LeastPrivilege</RunLevel>\n");
    definition.push_str("    </Principal>\n");
    definition.push_str("  </Principals>\n");
    definition.push_str("  <Settings>\n");
    definition.push_str("    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n");
    definition.push_str("    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n");
    definition.push_str("    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n");
    definition.push_str("    <StartWhenAvailable>false</StartWhenAvailable>\n");
    definition.push_str("    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n");
    definition.push_str("    <Enabled>true</Enabled>\n");
    definition.push_str("  </Settings>\n");
    definition.push_str("  <Actions Context=\"Author\">\n");
    definition.push_str("    <Exec>\n");
    let _ = writeln!(
        definition,
        "      <Command>{}</Command>",
        escape_xml(launcher)
    );
    let _ = writeln!(
        definition,
        "      <Arguments>{}</Arguments>",
        escape_xml(&arguments)
    );
    definition.push_str("    </Exec>\n");
    definition.push_str("  </Actions>\n");
    definition.push_str("</Task>\n");
    encode_utf16le_with_bom(&definition)
}

/// `schtasks /Create /XML` expects UTF-16LE with a BOM and a matching
/// declaration. The BOM also makes the byte order unambiguous.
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

/// systemd performs percent-specifier expansion inside a unit command line and
/// uses backslash escapes inside double quotes. The `ExecStart=:` prefix turns
/// off environment-variable substitution for the whole line, so a literal `$`
/// stays literal in both the launcher and the config argument. Percent signs are
/// doubled and quotes/backslashes are escaped; no shell is involved.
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

/// Task Scheduler passes the action to `CreateProcess`, not to a shell. The
/// config is always quoted with CommandLineToArgvW backslash rules so spaces
/// and metacharacters remain one argument.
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

#[cfg(test)]
mod tests {
    use super::*;

    fn launchd_spec() -> TimerSpec {
        TimerSpec {
            platform: Platform::Launchd,
            launcher: PathBuf::from("/Users/a b/Apps/Ferun & Co/ferun"),
            config: PathBuf::from("/Users/a b/Config <safe> & sound/maintenance.toml"),
            definition_dir: PathBuf::from("/Users/a b/Library/LaunchAgents"),
        }
    }

    fn systemd_spec() -> TimerSpec {
        TimerSpec {
            platform: Platform::SystemdUser,
            launcher: PathBuf::from("/opt/Ferun 100%/$bin/ferun"),
            config: PathBuf::from("/home/a b/Config %H/$USER/${HOME}/\"quoted\" \\dir/config.toml"),
            definition_dir: PathBuf::from("/home/a b/.config/systemd/user"),
        }
    }

    fn windows_spec() -> TimerSpec {
        TimerSpec {
            platform: Platform::WindowsTaskScheduler,
            launcher: PathBuf::from(r"C:\Program Files\Ferun & Co\ferun.exe"),
            config: PathBuf::from(r"C:\Users\a b\Config & Notes\maintenance.toml"),
            definition_dir: PathBuf::from(r"C:\Users\a b\AppData\Local\Ferun\scheduler"),
        }
    }

    fn text(file: &TimerFile) -> &str {
        std::str::from_utf8(&file.contents).expect("definition is UTF-8")
    }

    fn windows_text(file: &TimerFile) -> String {
        assert_eq!(file.contents.get(..2), Some(&[0xFF, 0xFE][..]));
        let units: Vec<u16> = file.contents[2..]
            .chunks_exact(2)
            .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
            .collect();
        String::from_utf16(&units).expect("definition is UTF-16")
    }

    fn windows_bytes(text: &str) -> Vec<u8> {
        let mut bytes = vec![0xFF, 0xFE];
        for unit in text.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes
    }

    fn assert_invalid(spec: TimerSpec, role: &'static str, reason: &'static str) {
        assert_eq!(
            render(&spec).unwrap_err(),
            TimerError::InvalidPath { role, reason }
        );
    }

    #[test]
    fn fixed_names_are_exposed_per_platform() {
        assert_eq!(Platform::Launchd.definition_names(), &[LAUNCHD_FILE_NAME]);
        assert_eq!(
            Platform::SystemdUser.definition_names(),
            &[SYSTEMD_SERVICE_FILE_NAME, SYSTEMD_TIMER_FILE_NAME]
        );
        assert_eq!(
            Platform::WindowsTaskScheduler.definition_names(),
            &[WINDOWS_TASK_FILE_NAME]
        );
        assert_eq!(LAUNCHD_LABEL, "io.github.ferun.maintenance");
        assert_eq!(WINDOWS_TASK_NAME, "FerunMaintenance");
    }

    #[test]
    fn launchd_definition_is_minimal_exact_and_injection_safe() {
        let spec = launchd_spec();
        let rendered = render(&spec).unwrap();
        assert_eq!(rendered.len(), 1);
        assert_eq!(
            rendered[0].path,
            PathBuf::from("/Users/a b/Library/LaunchAgents/io.github.ferun.maintenance.plist")
        );
        assert_eq!(
            text(&rendered[0]),
            concat!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
                "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
                "<plist version=\"1.0\">\n",
                "<dict>\n",
                "  <key>Label</key>\n",
                "  <string>io.github.ferun.maintenance</string>\n",
                "  <key>ProgramArguments</key>\n",
                "  <array>\n",
                "    <string>/Users/a b/Apps/Ferun &amp; Co/ferun</string>\n",
                "    <string>--config</string>\n",
                "    <string>/Users/a b/Config &lt;safe&gt; &amp; sound/maintenance.toml</string>\n",
                "  </array>\n",
                "  <key>StartInterval</key>\n",
                "  <integer>3600</integer>\n",
                "</dict>\n",
                "</plist>\n",
            )
        );

        let body = text(&rendered[0]);
        assert!(!body.contains("RunAtLoad"));
        assert!(!body.contains("KeepAlive"));
        assert!(!body.contains("EnvironmentVariables"));
        assert!(!body.contains("WorkingDirectory"));
        assert!(!body.contains("UserName"));
        assert!(!body.contains("LaunchDaemons"));
        assert!(!body.contains("/bin/sh"));
        assert!(!body.contains("sudo"));
    }

    #[test]
    fn systemd_definitions_are_minimal_exact_and_escape_specifiers() {
        let spec = systemd_spec();
        let rendered = render(&spec).unwrap();
        assert_eq!(rendered.len(), 2);

        assert_eq!(
            rendered[0].path,
            PathBuf::from("/home/a b/.config/systemd/user/ferun-maintenance.service")
        );
        assert_eq!(
            text(&rendered[0]),
            concat!(
                "[Unit]\n",
                "Description=Ferun build-space maintenance\n",
                "\n",
                "[Service]\n",
                "Type=oneshot\n",
                "ExecStart=:\"/opt/Ferun 100%%/$bin/ferun\" --config \"/home/a b/Config %%H/$USER/${HOME}/\\\"quoted\\\" \\\\dir/config.toml\"\n",
            )
        );
        assert_eq!(
            rendered[1].path,
            PathBuf::from("/home/a b/.config/systemd/user/ferun-maintenance.timer")
        );
        assert_eq!(
            text(&rendered[1]),
            concat!(
                "[Unit]\n",
                "Description=Ferun build-space maintenance timer\n",
                "\n",
                "[Timer]\n",
                "OnCalendar=hourly\n",
                "Persistent=false\n",
                "\n",
                "[Install]\n",
                "WantedBy=timers.target\n",
            )
        );

        for file in &rendered {
            let body = text(file);
            assert!(!body.contains("User="));
            assert!(!body.contains("Environment="));
            assert!(!body.contains("WorkingDirectory="));
            assert!(!body.contains("ExecStartPre="));
            assert!(!body.contains("/bin/sh"));
            assert!(!body.contains("WantedBy=multi-user.target"));
            assert!(!body.contains("Persistent=true"));
        }
        assert!(text(&rendered[1]).contains("OnCalendar=hourly"));
        assert!(text(&rendered[0]).contains("Type=oneshot"));
        assert!(text(&rendered[0]).contains("ExecStart=:"));
        assert!(!text(&rendered[0]).contains("$$"));
        assert!(text(&rendered[0]).contains("${HOME}"));
    }

    #[test]
    fn windows_definition_is_minimal_exact_and_escaped() {
        let spec = windows_spec();
        let rendered = render(&spec).unwrap();
        assert_eq!(rendered.len(), 1);
        assert_eq!(
            rendered[0].path,
            PathBuf::from(r"C:\Users\a b\AppData\Local\Ferun\scheduler\FerunMaintenance.xml")
        );
        let expected = concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n",
            "<Task version=\"1.3\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n",
            "  <RegistrationInfo>\n",
            "    <Description>Ferun build-space maintenance</Description>\n",
            "  </RegistrationInfo>\n",
            "  <Triggers>\n",
            "    <TimeTrigger>\n",
            "      <Enabled>true</Enabled>\n",
            "      <StartBoundary>2026-01-01T00:00:00</StartBoundary>\n",
            "      <Repetition>\n",
            "        <Interval>PT1H</Interval>\n",
            "        <StopAtDurationEnd>false</StopAtDurationEnd>\n",
            "      </Repetition>\n",
            "    </TimeTrigger>\n",
            "  </Triggers>\n",
            "  <Principals>\n",
            "    <Principal id=\"Author\">\n",
            "      <LogonType>InteractiveToken</LogonType>\n",
            "      <RunLevel>LeastPrivilege</RunLevel>\n",
            "    </Principal>\n",
            "  </Principals>\n",
            "  <Settings>\n",
            "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n",
            "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n",
            "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n",
            "    <StartWhenAvailable>false</StartWhenAvailable>\n",
            "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n",
            "    <Enabled>true</Enabled>\n",
            "  </Settings>\n",
            "  <Actions Context=\"Author\">\n",
            "    <Exec>\n",
            "      <Command>C:\\Program Files\\Ferun &amp; Co\\ferun.exe</Command>\n",
            "      <Arguments>--config \"C:\\Users\\a b\\Config &amp; Notes\\maintenance.toml\"</Arguments>\n",
            "    </Exec>\n",
            "  </Actions>\n",
            "</Task>\n",
        );
        assert_eq!(rendered[0].contents, windows_bytes(expected));

        let body = windows_text(&rendered[0]);
        assert!(!body.contains("BootTrigger"));
        assert!(!body.contains("LogonTrigger"));
        assert!(!body.contains("HighestAvailable"));
        assert!(!body.contains("<UserId>"));
        assert!(!body.contains("<WorkingDirectory>"));
        assert!(!body.contains("%USERPROFILE%"));
        assert!(!body.contains("cmd.exe"));
        assert!(!body.contains("powershell"));
        assert!(body.contains("<RunLevel>LeastPrivilege</RunLevel>"));
        assert!(body.contains("<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"));
        assert!(body.contains("<StartWhenAvailable>false</StartWhenAvailable>"));
        assert!(body.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(body.contains("&amp;"));
    }

    #[test]
    fn plan_install_is_exact_idempotent_and_refuses_collisions() {
        let spec = launchd_spec();
        let plan = plan_install(&spec, &[None]).unwrap();
        assert_eq!(plan.action, InstallAction::Create);
        assert_eq!(plan.files, render(&spec).unwrap());
        assert_eq!(plan.receipt.spec, spec);
        assert_eq!(plan.receipt.files, plan.files);
        plan.receipt.verify().unwrap();

        let noop = plan_install(&spec, &[Some(&plan.files[0].contents)]).unwrap();
        assert_eq!(noop.action, InstallAction::NoChange);
        assert_eq!(noop.files, plan.files);
        assert_eq!(noop.receipt, plan.receipt);

        let mut changed = plan.files[0].contents.clone();
        changed.push(b'#');
        assert_eq!(
            plan_install(&spec, &[Some(&changed)]).unwrap_err(),
            TimerError::DestinationOccupied(plan.files[0].path.clone())
        );

        assert_eq!(
            plan_install(&spec, &[]).unwrap_err(),
            TimerError::CurrentCount {
                expected: 1,
                actual: 0,
            }
        );

        let systemd = systemd_spec();
        let expected = render(&systemd).unwrap();
        let partial = plan_install(&systemd, &[Some(&expected[0].contents), None]).unwrap();
        assert_eq!(partial.action, InstallAction::Create);
        let all_intact = plan_install(
            &systemd,
            &[Some(&expected[0].contents), Some(&expected[1].contents)],
        )
        .unwrap();
        assert_eq!(all_intact.action, InstallAction::NoChange);
    }

    #[test]
    fn drift_checks_are_receipt_backed_and_do_not_remove_unknown_jobs() {
        let spec = launchd_spec();
        let plan = plan_install(&spec, &[None]).unwrap();

        assert_eq!(
            check_drift(&[None], &plan.receipt).unwrap(),
            vec![FileState::Absent]
        );
        assert_eq!(
            check_drift(&[Some(&plan.files[0].contents)], &plan.receipt).unwrap(),
            vec![FileState::Intact]
        );

        let mut changed = plan.files[0].contents.clone();
        changed.push(b'\n');
        assert_eq!(
            check_drift(&[Some(&changed)], &plan.receipt).unwrap(),
            vec![FileState::Drifted]
        );
        assert_eq!(
            check_drift(&[], &plan.receipt).unwrap_err(),
            TimerError::CurrentCount {
                expected: 1,
                actual: 0,
            }
        );

        let mut forged_contents = plan.receipt.clone();
        forged_contents.files[0].contents.push(b'#');
        assert_eq!(
            check_drift(&[Some(&plan.files[0].contents)], &forged_contents).unwrap_err(),
            TimerError::InvalidReceipt
        );

        let mut forged_spec = plan.receipt.clone();
        forged_spec.spec.launcher = PathBuf::from("relative-ferun");
        assert_eq!(
            forged_spec.verify().unwrap_err(),
            TimerError::InvalidReceipt
        );

        let mut forged_path = plan.receipt.clone();
        forged_path.files[0].path = PathBuf::from("/tmp/unknown.plist");
        assert_eq!(
            forged_path.verify().unwrap_err(),
            TimerError::InvalidReceipt
        );

        let mut empty = plan.receipt.clone();
        empty.files.clear();
        assert_eq!(empty.verify().unwrap_err(), TimerError::InvalidReceipt);

        let systemd = systemd_spec();
        let systemd_plan = plan_install(&systemd, &[None, None]).unwrap();
        assert_eq!(
            check_drift(
                &[Some(&systemd_plan.files[0].contents), None],
                &systemd_plan.receipt
            )
            .unwrap(),
            vec![FileState::Intact, FileState::Absent]
        );

        let mut partial = systemd_plan.receipt.clone();
        partial.files.pop();
        assert_eq!(
            check_drift(&[Some(&systemd_plan.files[0].contents), None], &partial).unwrap_err(),
            TimerError::InvalidReceipt
        );
    }

    #[test]
    fn posix_path_constraints_are_explicit() {
        let mut spec = launchd_spec();
        spec.launcher = PathBuf::from("relative/ferun");
        assert_invalid(
            spec,
            "maintenance launcher",
            "must be an absolute POSIX path",
        );

        let mut spec = launchd_spec();
        spec.config = PathBuf::from("/");
        assert_invalid(
            spec,
            "maintenance config",
            "must not be the filesystem root",
        );

        let mut spec = launchd_spec();
        spec.definition_dir = PathBuf::from("/tmp//LaunchAgents");
        assert_invalid(spec, "definition directory", "must be lexically normalized");

        let mut spec = launchd_spec();
        spec.definition_dir = PathBuf::from("/tmp/../LaunchAgents");
        assert_invalid(spec, "definition directory", "must be lexically normalized");

        let mut spec = launchd_spec();
        spec.definition_dir = PathBuf::from("/tmp/LaunchAgents/");
        assert_invalid(spec, "definition directory", "must be lexically normalized");

        let mut spec = launchd_spec();
        spec.launcher = PathBuf::from("/tmp/ferun\nlauncher");
        assert_invalid(
            spec,
            "maintenance launcher",
            "must not contain control characters",
        );

        let mut spec = systemd_spec();
        spec.launcher = PathBuf::from("/opt/ferun's dir/ferun");
        assert_invalid(
            spec,
            "maintenance launcher",
            "systemd executable paths must not contain quotes or backslashes",
        );

        let mut spec = systemd_spec();
        spec.launcher = PathBuf::from("/opt/back\\slash/ferun");
        assert_invalid(
            spec,
            "maintenance launcher",
            "systemd executable paths must not contain quotes or backslashes",
        );

        let mut spec = launchd_spec();
        spec.definition_dir = PathBuf::from(r"C:\Ferun\LaunchAgents");
        assert_invalid(
            spec,
            "definition directory",
            "must be an absolute POSIX path",
        );
    }

    #[test]
    fn windows_path_constraints_are_explicit() {
        let mut spec = windows_spec();
        spec.launcher = PathBuf::from("ferun.exe");
        assert_invalid(
            spec,
            "maintenance launcher",
            "must be a drive-letter absolute path",
        );

        let mut spec = windows_spec();
        spec.launcher = PathBuf::from(r"\\server\share\ferun.exe");
        assert_invalid(
            spec,
            "maintenance launcher",
            "must be a drive-letter absolute path",
        );

        let mut spec = windows_spec();
        spec.launcher = PathBuf::from("C:/Ferun/ferun.exe");
        assert_invalid(
            spec,
            "maintenance launcher",
            "must be a drive-letter absolute path",
        );

        let mut spec = windows_spec();
        spec.config = PathBuf::from(r"C:\");
        assert_invalid(
            spec,
            "maintenance config",
            "must not be the filesystem root",
        );

        let mut spec = windows_spec();
        spec.definition_dir = PathBuf::from(r"C:\Ferun\\scheduler");
        assert_invalid(spec, "definition directory", "must be lexically normalized");

        let mut spec = windows_spec();
        spec.definition_dir = PathBuf::from(r"C:\Ferun\..\scheduler");
        assert_invalid(spec, "definition directory", "must be lexically normalized");

        let mut spec = windows_spec();
        spec.definition_dir = PathBuf::from(r"C:\Ferun\scheduler\");
        assert_invalid(spec, "definition directory", "must be lexically normalized");

        let mut spec = windows_spec();
        spec.launcher = PathBuf::from(r"C:\Ferun\%TEMP%\ferun.exe");
        assert_invalid(
            spec,
            "maintenance launcher",
            "must not contain '%' (scheduler expansion is not modeled)",
        );

        let mut spec = windows_spec();
        spec.config = PathBuf::from(r"C:\Ferun\$(Arg0)\maintenance.toml");
        assert_invalid(
            spec,
            "maintenance config",
            "must not contain Task Scheduler action variables",
        );

        let mut spec = windows_spec();
        spec.config = PathBuf::from(r"C:\Ferun\bad<name.toml");
        assert_invalid(
            spec,
            "maintenance config",
            "must not contain Windows-reserved characters",
        );

        let mut spec = windows_spec();
        spec.config = PathBuf::from(r"C:\Ferun\bad:name.toml");
        assert_invalid(
            spec,
            "maintenance config",
            "must not contain Windows-reserved characters",
        );

        let mut spec = windows_spec();
        spec.launcher = PathBuf::from(r"C:\Ferun.\ferun.exe");
        assert_invalid(
            spec,
            "maintenance launcher",
            "path segments must not end with a dot or space",
        );

        let mut spec = windows_spec();
        spec.launcher = PathBuf::from("C:\\Ferun \\ferun.exe");
        assert_invalid(
            spec,
            "maintenance launcher",
            "path segments must not end with a dot or space",
        );

        let mut spec = windows_spec();
        spec.launcher = PathBuf::from(format!("C:\\{}", "a".repeat(258)));
        assert_invalid(
            spec,
            "maintenance launcher",
            "must be at most 260 UTF-16 code units",
        );

        let mut spec = windows_spec();
        spec.definition_dir = PathBuf::from("/tmp/Ferun/scheduler");
        assert_invalid(
            spec,
            "definition directory",
            "must be a drive-letter absolute path",
        );
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_posix_paths_are_refused() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let mut spec = launchd_spec();
        spec.launcher = PathBuf::from(OsStr::from_bytes(b"/tmp/\xff"));
        assert_invalid(spec, "maintenance launcher", "must be UTF-8");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn generated_xml_passes_host_linters_when_present() {
        use std::fs;
        use std::process::Command;

        let root = std::env::temp_dir().join(format!("ferun-timer-lint-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let launchd = render(&launchd_spec()).unwrap();
        let plist = root.join("maintenance.plist");
        fs::write(&plist, &launchd[0].contents).unwrap();
        match Command::new("plutil").arg("-lint").arg(&plist).output() {
            Ok(output) => assert!(output.status.success(), "plutil: {output:?}"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("spawn plutil: {error}"),
        }

        let windows = render(&windows_spec()).unwrap();
        let xml = root.join("maintenance.xml");
        fs::write(&xml, &windows[0].contents).unwrap();
        match Command::new("xmllint").arg("--noout").arg(&xml).output() {
            Ok(output) => assert!(output.status.success(), "xmllint: {output:?}"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("spawn xmllint: {error}"),
        }

        let _ = fs::remove_dir_all(&root);
    }
}
