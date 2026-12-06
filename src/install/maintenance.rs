//! Execute the fixed scheduler contract
//! `[ABSOLUTE_FERUN, "maintain", "--inputs", ABSOLUTE_JSON]`.
//!
//! Every target comes from the owner-controlled [`MaintenanceInputs`] file,
//! which was already checked for ownership, regular-file shape, absolute
//! normalized paths, uniqueness, and separation from every repository. For each
//! validated target this module re-executes the same running executable through
//! the ordinary CLI, so GC/dedupe keep their exact locking, audit, refusal, and
//! exit behavior. Maintenance never discovers Cargo, a worktree, a target, or an
//! audit destination on its own.

use super::inputs::{InputsError, MaintenanceInputs, MaintenanceTarget};
use serde::Serialize;
use serde_json::Value;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

/// Maintenance report schema.
pub const SCHEMA: &str = "ferun.maintenance/v1";

/// Machine-readable maintenance result.
#[derive(Debug, Clone, Serialize)]
pub struct MaintenanceReport {
    pub schema: &'static str,
    pub targets: Vec<MaintenanceTargetReport>,
}

/// One target's embedded ordinary GC and dedupe reports.
#[derive(Debug, Clone, Serialize)]
pub struct MaintenanceTargetReport {
    pub worktree: PathBuf,
    pub target: PathBuf,
    pub gc: Value,
    pub dedupe: Value,
}

/// Maintenance loading or execution failure.
#[derive(Debug)]
pub enum MaintenanceError {
    Inputs(InputsError),
    Executable(io::Error),
    Spawn {
        command: &'static str,
        worktree: PathBuf,
        source: io::Error,
    },
    Failed {
        command: &'static str,
        worktree: PathBuf,
        status: ExitStatus,
        stdout: String,
        stderr: String,
    },
    InvalidReport {
        command: &'static str,
        worktree: PathBuf,
        stdout: String,
        source: serde_json::Error,
    },
}

impl std::fmt::Display for MaintenanceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Inputs(error) => error.fmt(f),
            Self::Executable(error) => {
                write!(f, "cannot resolve the running ferun executable: {error}")
            }
            Self::Spawn {
                command,
                worktree,
                source,
            } => write!(
                f,
                "cannot run ferun {command} for {}: {source}",
                worktree.display()
            ),
            Self::Failed {
                command,
                worktree,
                status,
                stdout,
                stderr,
            } => {
                let stderr = stderr.trim();
                let stdout = stdout.trim();
                write!(
                    f,
                    "ferun {command} failed for {} ({status})",
                    worktree.display()
                )?;
                if !stderr.is_empty() {
                    write!(f, "; stderr: {stderr}")?;
                }
                if !stdout.is_empty() {
                    write!(f, "; stdout: {stdout}")?;
                }
                Ok(())
            }
            Self::InvalidReport {
                command,
                worktree,
                stdout,
                source,
            } => write!(
                f,
                "ferun {command} returned invalid JSON for {}: {source}; stdout: {stdout}",
                worktree.display()
            ),
        }
    }
}

impl std::error::Error for MaintenanceError {}

impl From<InputsError> for MaintenanceError {
    fn from(value: InputsError) -> Self {
        Self::Inputs(value)
    }
}

/// Load the owner-controlled inputs, validate them, and run every target.
pub fn run(inputs_path: &Path) -> Result<MaintenanceReport, MaintenanceError> {
    let inputs = MaintenanceInputs::load(inputs_path)?;
    let executable = std::env::current_exe().map_err(MaintenanceError::Executable)?;
    run_executable(&inputs, &executable)
}

/// Execute already validated inputs through an explicit Ferun executable.
fn run_executable(
    inputs: &MaintenanceInputs,
    executable: &Path,
) -> Result<MaintenanceReport, MaintenanceError> {
    let mut targets = Vec::with_capacity(inputs.targets.len());
    for target in &inputs.targets {
        let gc = run_one(executable, "gc", &gc_args(target), &target.worktree)?;
        let dedupe = run_one(executable, "dedupe", &dedupe_args(target), &target.worktree)?;
        targets.push(MaintenanceTargetReport {
            worktree: target.worktree.clone(),
            target: target.target.clone(),
            gc,
            dedupe,
        });
    }
    Ok(MaintenanceReport {
        schema: SCHEMA,
        targets,
    })
}

fn gc_args(target: &MaintenanceTarget) -> Vec<OsString> {
    vec![
        "gc".into(),
        target.target.as_os_str().to_owned(),
        "--worktree".into(),
        target.worktree.as_os_str().to_owned(),
        "--cargo".into(),
        target.cargo.as_os_str().to_owned(),
        "--apply".into(),
        "--audit".into(),
        target.audit.as_os_str().to_owned(),
        "--json".into(),
    ]
}

fn dedupe_args(target: &MaintenanceTarget) -> Vec<OsString> {
    vec![
        "dedupe".into(),
        target.target.as_os_str().to_owned(),
        "--apply".into(),
        "--json".into(),
    ]
}

fn run_one(
    executable: &Path,
    command: &'static str,
    args: &[OsString],
    worktree: &Path,
) -> Result<Value, MaintenanceError> {
    let output = Command::new(executable)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|source| MaintenanceError::Spawn {
            command,
            worktree: worktree.to_path_buf(),
            source,
        })?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    // A nonzero ordinary command is authoritative. On Windows this surfaces
    // the existing GC/dedupe --apply refusal (and its stderr) as a visible
    // maintenance error; maintenance never bypasses that policy or pretends a
    // refusal succeeded.
    if !output.status.success() {
        return Err(MaintenanceError::Failed {
            command,
            worktree: worktree.to_path_buf(),
            status: output.status,
            stdout,
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    // A successful ordinary command is authoritative. Its report may still
    // describe a legitimate refusal or a dedupe no-op; only a nonzero child
    // exit or unparseable stdout is a maintenance error.
    serde_json::from_slice(&output.stdout).map_err(|source| MaintenanceError::InvalidReport {
        command,
        worktree: worktree.to_path_buf(),
        stdout: stdout.trim().to_owned(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    struct Fixture {
        _dir: tempfile::TempDir,
        root: PathBuf,
        repo: PathBuf,
        target: PathBuf,
        cargo: PathBuf,
        audit: PathBuf,
        inputs_path: PathBuf,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let repo = root.join("repo");
        let target = repo.join("target");
        fs::create_dir_all(&target).unwrap();
        let cargo = root.join("cargo");
        let audit = root.join("audit.jsonl");
        let inputs_path = root.join("inputs.json");
        let document = format!(
            r#"{{"schema":"{}","targets":[{{"worktree":"{}","target":"{}","cargo":"{}","audit":"{}"}}]}}"#,
            super::super::inputs::SCHEMA,
            repo.display(),
            target.display(),
            cargo.display(),
            audit.display()
        );
        fs::write(&inputs_path, document).unwrap();
        Fixture {
            _dir: dir,
            root,
            repo,
            target,
            cargo,
            audit,
            inputs_path,
        }
    }

    #[cfg(unix)]
    fn fake_executable(path: &Path, body: &str) {
        fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
        let mut permissions = fs::metadata(path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(path, permissions).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn executes_the_exact_argv_and_embeds_both_successful_reports() {
        let fixture = fixture();
        let log = fixture.root.join("argv.log");
        let executable = fixture.root.join("fake-ferun");
        fake_executable(
            &executable,
            &format!(
                r#"printf '%s\n' "$@" >> '{}'
case "$1" in
gc) printf '%s\n' '{{"schema":"ferun.report/v1","command":"gc"}}' ;;
dedupe) printf '%s\n' '{{"schema":"ferun.report/v1","command":"dedupe","complete":false,"status":"no-op"}}' ;;
*) printf '%s\n' 'unexpected command' >&2; exit 9 ;;
esac"#,
                log.display()
            ),
        );

        let inputs = MaintenanceInputs::load(&fixture.inputs_path).unwrap();
        let report = run_executable(&inputs, &executable).unwrap();
        assert_eq!(report.schema, SCHEMA);
        assert_eq!(report.targets.len(), 1);
        assert_eq!(report.targets[0].worktree, fixture.repo);
        assert_eq!(report.targets[0].target, fixture.target);
        assert_eq!(report.targets[0].gc["schema"], "ferun.report/v1");
        assert_eq!(report.targets[0].dedupe["schema"], "ferun.report/v1");
        assert_eq!(report.targets[0].dedupe["status"], "no-op");

        let lines = fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        assert_eq!(
            lines,
            vec![
                "gc".to_owned(),
                fixture.target.to_string_lossy().into_owned(),
                "--worktree".to_owned(),
                fixture.repo.to_string_lossy().into_owned(),
                "--cargo".to_owned(),
                fixture.cargo.to_string_lossy().into_owned(),
                "--apply".to_owned(),
                "--audit".to_owned(),
                fixture.audit.to_string_lossy().into_owned(),
                "--json".to_owned(),
                "dedupe".to_owned(),
                fixture.target.to_string_lossy().into_owned(),
                "--apply".to_owned(),
                "--json".to_owned(),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_nonzero_child_is_an_explicit_error_and_stops_the_target() {
        let fixture = fixture();
        let log = fixture.root.join("argv.log");
        let executable = fixture.root.join("fake-ferun");
        fake_executable(
            &executable,
            &format!(
                r#"printf '%s\n' "$@" >> '{}'
printf '%s\n' 'refused: modern profile changed' >&2
exit 7"#,
                log.display()
            ),
        );

        let inputs = MaintenanceInputs::load(&fixture.inputs_path).unwrap();
        let error = run_executable(&inputs, &executable).unwrap_err();
        let text = error.to_string();
        assert!(text.contains("ferun gc failed"), "{text}");
        assert!(text.contains(&fixture.repo.display().to_string()), "{text}");
        assert!(text.contains("exit status: 7"), "{text}");
        assert!(text.contains("refused: modern profile changed"), "{text}");
        // GC's ten arguments are the only argv written; dedupe was not attempted.
        assert_eq!(fs::read_to_string(&log).unwrap().lines().count(), 10);
    }

    #[cfg(unix)]
    #[test]
    fn successful_unparseable_stdout_is_an_explicit_error() {
        let fixture = fixture();
        let executable = fixture.root.join("fake-ferun");
        fake_executable(&executable, "printf '%s\\n' 'not-json'");

        let inputs = MaintenanceInputs::load(&fixture.inputs_path).unwrap();
        let error = run_executable(&inputs, &executable).unwrap_err();
        assert!(matches!(
            error,
            MaintenanceError::InvalidReport { command: "gc", .. }
        ));
        let text = error.to_string();
        assert!(text.contains("invalid JSON"), "{text}");
        assert!(text.contains("not-json"), "{text}");
    }

    #[test]
    fn invalid_inputs_refuse_before_resolving_or_running_a_child() {
        let fixture = fixture();
        let document = format!(
            r#"{{"schema":"{}","targets":[{{"worktree":"{}","target":"/outside","cargo":"{}","audit":"{}"}}]}}"#,
            super::super::inputs::SCHEMA,
            fixture.repo.display(),
            fixture.cargo.display(),
            fixture.audit.display()
        );
        fs::write(&fixture.inputs_path, document).unwrap();
        let error = run(&fixture.inputs_path).unwrap_err();
        assert!(matches!(error, MaintenanceError::Inputs(_)));
    }
}
