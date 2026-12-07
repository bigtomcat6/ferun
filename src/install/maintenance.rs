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
//!
//! A non-zero ordinary command is never assumed benign from its prose. The
//! child's JSON report must carry a typed [`RefusalReport`] naming the exact
//! operation and target, and maintenance must independently prove the protected
//! target/build tree unchanged (including roots and Cargo locks, with exact file
//! bytes, device/inode/link/mtime identity, directory entries, and raw link
//! targets). Only then is the operation reported as `refused-no-change` rather
//! than `executed`. Unknown lock, audit, write, or proof errors stay non-zero.
//!
//! A positively classified legacy layout is handed from the lock-first modern
//! scope to a target-only ordinary GC run. No other refusal falls back.

mod proof;

use super::inputs::{InputsError, MaintenanceInputs, MaintenanceTarget};
use crate::audit::AuditLog;
use crate::report::{Command, REPORT_SCHEMA, RefusalReason, RefusalReport};
use serde::Serialize;
use serde_json::Value;
use std::ffi::OsString;
use std::fs;
use std::io;
#[cfg(unix)]
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, ExitStatus, Stdio};

/// Maintenance report schema.
pub const SCHEMA: &str = "ferun.maintenance/v1";
/// Append-only maintenance evidence schema for accepted refusals.
pub const EVIDENCE_SCHEMA: &str = "ferun.maintenance.evidence/v1";
/// Suffix appended to the configured operation audit path. The child GC/dedupe
/// audit keeps `ferun.audit/v1`; maintenance evidence is a separate stream.
pub const EVIDENCE_SUFFIX: &str = ".maintenance.jsonl";

/// Machine-readable maintenance result.
#[derive(Debug, Clone, Serialize)]
pub struct MaintenanceReport {
    pub schema: &'static str,
    pub targets: Vec<MaintenanceTargetReport>,
}

/// One target's embedded ordinary GC and dedupe reports, plus additive typed
/// per-operation outcomes.
#[derive(Debug, Clone, Serialize)]
pub struct MaintenanceTargetReport {
    pub worktree: PathBuf,
    pub target: PathBuf,
    pub gc: Value,
    pub dedupe: Value,
    pub outcomes: Vec<OperationOutcome>,
}

/// Distinct disposition for one child operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum OperationStatus {
    /// The ordinary command exited zero.
    Executed,
    /// A typed pre-mutation refusal was accepted because the protected tree was
    /// proven unchanged. This is not `executed`.
    RefusedNoChange,
}

/// One operation's retained outcome and, when applicable, its equality proof.
#[derive(Debug, Clone, Serialize)]
pub struct OperationOutcome {
    pub operation: &'static str,
    pub outcome: OperationStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refusal: Option<RefusalReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zero_change: Option<proof::ZeroChangeProof>,
    /// Exact separate append-only evidence path for a refused-no-change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_path: Option<PathBuf>,
}

/// One append-only evidence line for an accepted `refused-no-change`.
#[derive(Debug, Serialize)]
struct MaintenanceEvidence<'a> {
    pub schema: &'static str,
    pub schema_version: u32,
    pub kind: &'static str,
    pub worktree: &'a Path,
    pub target: &'a Path,
    pub operation: &'static str,
    pub refusal: &'a RefusalReport,
    pub zero_change: &'a proof::ZeroChangeProof,
}

/// Maintenance loading or execution failure.
#[derive(Debug)]
pub enum MaintenanceError {
    Inputs(InputsError),
    Executable(io::Error),
    Target {
        worktree: PathBuf,
        target: PathBuf,
        message: String,
    },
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
    InvalidOutcome {
        command: &'static str,
        worktree: PathBuf,
        message: String,
    },
    Refused {
        command: &'static str,
        worktree: PathBuf,
        reason: RefusalReason,
        detail: String,
    },
    Proof {
        command: &'static str,
        worktree: PathBuf,
        message: String,
    },
}

impl std::fmt::Display for MaintenanceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Inputs(error) => error.fmt(f),
            Self::Executable(error) => {
                write!(f, "cannot resolve the running ferun executable: {error}")
            }
            Self::Target {
                worktree,
                target,
                message,
            } => write!(
                f,
                "cannot scope maintenance target {} in {}: {message}",
                target.display(),
                worktree.display()
            ),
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
            Self::InvalidOutcome {
                command,
                worktree,
                message,
            } => write!(
                f,
                "ferun {command} returned a report for {} that cannot authorize a benign \
                 refusal: {message}",
                worktree.display()
            ),
            Self::Refused {
                command,
                worktree,
                reason,
                detail,
            } => write!(
                f,
                "ferun {command} refused for {} ({reason:?}): {detail}",
                worktree.display()
            ),
            Self::Proof {
                command,
                worktree,
                message,
            } => write!(
                f,
                "ferun {command} zero-change proof failed for {}: {message}",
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

/// One parsed child invocation.
struct ChildOutput {
    value: Value,
    success: bool,
    stdout: String,
    status: ExitStatus,
}

/// Result of one accepted operation.
struct OperationResult {
    value: Value,
    outcome: OperationOutcome,
    /// Snapshot taken after the operation; used as the next operation's fresh
    /// baseline (dedupe is rebaselined after GC).
    after: proof::Snapshot,
}

/// Execute already validated inputs through an explicit Ferun executable.
fn run_executable(
    inputs: &MaintenanceInputs,
    executable: &Path,
) -> Result<MaintenanceReport, MaintenanceError> {
    let protected = inputs
        .targets
        .iter()
        .flat_map(|target| {
            [
                &target.worktree,
                &target.target,
                &target.audit,
                &target.cargo,
            ]
            .into_iter()
            .cloned()
        })
        .chain(std::iter::once(executable.to_owned()))
        .collect::<Vec<_>>();
    let mut targets = Vec::with_capacity(inputs.targets.len());
    for target in &inputs.targets {
        let root = canonical_target(target)?;
        let gc = run_operation(
            executable,
            "gc",
            target,
            &root,
            &gc_args(target),
            Some(&gc_target_only_args(target)),
            None,
            &protected,
        )?;
        // Rebaseline dedupe on the tree as GC left it. GC may have legitimately
        // evicted a complete incremental directory, so the original pre-GC
        // snapshot must never be reused for dedupe's equality proof.
        let dedupe = run_operation(
            executable,
            "dedupe",
            target,
            &root,
            &dedupe_args(target),
            None,
            Some(gc.after.clone()),
            &protected,
        )?;
        targets.push(MaintenanceTargetReport {
            worktree: target.worktree.clone(),
            target: target.target.clone(),
            gc: gc.value,
            dedupe: dedupe.value,
            outcomes: vec![gc.outcome, dedupe.outcome],
        });
    }
    Ok(MaintenanceReport {
        schema: SCHEMA,
        targets,
    })
}

fn canonical_target(target: &MaintenanceTarget) -> Result<PathBuf, MaintenanceError> {
    fs::canonicalize(&target.target).map_err(|error| MaintenanceError::Target {
        worktree: target.worktree.clone(),
        target: target.target.clone(),
        message: format!("cannot canonicalize target without following links: {error}"),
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

/// Positive legacy hand-off: the same ordinary GC surface, but target-only, so
/// it never claims the modern lock-first proof it does not have.
fn gc_target_only_args(target: &MaintenanceTarget) -> Vec<OsString> {
    vec![
        "gc".into(),
        target.target.as_os_str().to_owned(),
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
        "--audit".into(),
        target.audit.as_os_str().to_owned(),
        "--json".into(),
    ]
}

#[allow(clippy::too_many_arguments)]
fn run_operation(
    executable: &Path,
    command: &'static str,
    target: &MaintenanceTarget,
    root: &Path,
    args: &[OsString],
    legacy_fallback: Option<&[OsString]>,
    baseline: Option<proof::Snapshot>,
    protected: &[PathBuf],
) -> Result<OperationResult, MaintenanceError> {
    let mut before = match baseline {
        Some(snapshot) => snapshot,
        None => capture_proof(command, target, root)?,
    };
    let audit_before = audit_version(command, target)?;
    let mut attempt = run_child(executable, command, args, &target.worktree)?;
    if attempt.success {
        validate_success(command, &attempt.value, root, target)?;
        let after = capture_proof(command, target, root)?;
        return Ok(OperationResult {
            value: attempt.value,
            outcome: OperationOutcome {
                operation: command,
                outcome: OperationStatus::Executed,
                refusal: None,
                zero_change: None,
                evidence_path: None,
            },
            after,
        });
    }

    let refusal = typed_refusal(command, target, root, &attempt)?;
    require_unchanged_audit(command, target, audit_before)?;
    if command == "gc"
        && refusal.reason == RefusalReason::LegacyLayout
        && let Some(fallback) = legacy_fallback
    {
        // The lock-first attempt refused before planning. Prove that before
        // handing the same tree to the target-only ordinary surface.
        let after = capture_proof(command, target, root)?;
        proof::Snapshot::prove_equal("gc", root, &before, &after).map_err(|message| {
            MaintenanceError::Proof {
                command,
                worktree: target.worktree.clone(),
                message,
            }
        })?;
        before = after;
        attempt = run_child(executable, command, fallback, &target.worktree)?;
        if attempt.success {
            validate_success(command, &attempt.value, root, target)?;
            let after = capture_proof(command, target, root)?;
            return Ok(OperationResult {
                value: attempt.value,
                outcome: OperationOutcome {
                    operation: command,
                    outcome: OperationStatus::Executed,
                    refusal: None,
                    zero_change: None,
                    evidence_path: None,
                },
                after,
            });
        }
        let refusal = typed_refusal(command, target, root, &attempt)?;
        require_unchanged_audit(command, target, audit_before)?;
        return finish_refusal(command, target, root, attempt, before, refusal, protected);
    }

    finish_refusal(command, target, root, attempt, before, refusal, protected)
}

fn audit_version(
    command: &'static str,
    target: &MaintenanceTarget,
) -> Result<Option<proof::Identity>, MaintenanceError> {
    proof::audit_version(&target.audit).map_err(|error| MaintenanceError::Proof {
        command,
        worktree: target.worktree.clone(),
        message: format!(
            "cannot inspect operation audit {}: {error}",
            target.audit.display()
        ),
    })
}

fn require_unchanged_audit(
    command: &'static str,
    target: &MaintenanceTarget,
    before: Option<proof::Identity>,
) -> Result<(), MaintenanceError> {
    if audit_version(command, target)? != before {
        return Err(MaintenanceError::InvalidOutcome {
            command,
            worktree: target.worktree.clone(),
            message: format!(
                "refused operation changed the configured audit {}",
                target.audit.display()
            ),
        });
    }
    Ok(())
}

/// Exact separate evidence path: `<configured audit>.maintenance.jsonl`.
fn maintenance_evidence_path(audit: &Path) -> Result<PathBuf, MaintenanceError> {
    let parent = audit.parent().ok_or_else(|| MaintenanceError::Proof {
        command: "maintenance",
        worktree: PathBuf::new(),
        message: format!("configured audit {} has no parent", audit.display()),
    })?;
    let mut name = audit.file_name().unwrap_or_default().to_os_string();
    name.push(EVIDENCE_SUFFIX);
    Ok(parent.join(name))
}

fn append_evidence(
    command: &'static str,
    target: &MaintenanceTarget,
    refusal: &RefusalReport,
    zero_change: &proof::ZeroChangeProof,
    protected: &[PathBuf],
) -> Result<PathBuf, MaintenanceError> {
    let path = maintenance_evidence_path(&target.audit)?;
    let record = MaintenanceEvidence {
        schema: EVIDENCE_SCHEMA,
        schema_version: 1,
        kind: "refused-no-change",
        worktree: &target.worktree,
        target: &target.target,
        operation: command,
        refusal,
        zero_change,
    };
    let mut line = serde_json::to_vec(&record).map_err(|error| MaintenanceError::Proof {
        command,
        worktree: target.worktree.clone(),
        message: format!("cannot serialize maintenance evidence: {error}"),
    })?;
    line.push(b'\n');
    write_evidence(&path, protected, &line).map_err(|error| MaintenanceError::Proof {
        command,
        worktree: target.worktree.clone(),
        message: format!(
            "cannot append maintenance evidence {}: {error}",
            path.display()
        ),
    })?;
    Ok(path)
}

fn write_evidence(path: &Path, protected: &[PathBuf], line: &[u8]) -> io::Result<()> {
    // Reuse the audit opener for protected-path, handle, ACL and creation
    // checks. Its writer only accepts AuditRecord, not the evidence schema.
    let _checked = AuditLog::open_explicit(path, protected).map_err(io::Error::other)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

        let unbound = || io::Error::other("maintenance evidence path changed while opening");
        let named = fs::symlink_metadata(path)?;
        let mut file = fs::OpenOptions::new()
            .append(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let trusted = super::inputs::trusted_path(path, false).map_err(io::Error::other)?;
        let current = fs::symlink_metadata(path)?;
        let opened = file.metadata()?;
        let version =
            |meta: &fs::Metadata| (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec());
        if trusted.as_os_str() != path.as_os_str()
            || version(&named) != version(&opened)
            || version(&current) != version(&opened)
            || !opened.is_file()
            || opened.nlink() != 1
            || opened.uid() != unsafe { libc::geteuid() }
            || opened.mode() & 0o077 != 0
        {
            return Err(unbound());
        }
        file.write_all(line)?;
        file.flush()
    }
    #[cfg(not(unix))]
    {
        let _ = line;
        Err(io::ErrorKind::Unsupported.into())
    }
}

fn finish_refusal(
    command: &'static str,
    target: &MaintenanceTarget,
    root: &Path,
    attempt: ChildOutput,
    before: proof::Snapshot,
    refusal: RefusalReport,
    protected: &[PathBuf],
) -> Result<OperationResult, MaintenanceError> {
    if !refusal.reason.is_known_benign_pre_mutation() {
        return Err(MaintenanceError::Refused {
            command,
            worktree: target.worktree.clone(),
            reason: refusal.reason,
            detail: refusal.detail,
        });
    }
    let after = capture_proof(command, target, root)?;
    let zero_change =
        proof::Snapshot::prove_equal(command, root, &before, &after).map_err(|message| {
            MaintenanceError::Proof {
                command,
                worktree: target.worktree.clone(),
                message,
            }
        })?;
    if zero_change.before.locks == 0 {
        return Err(MaintenanceError::Proof {
            command,
            worktree: target.worktree.clone(),
            message: format!(
                "benign refusal proof for {} captured no Cargo lock file; the lock surface is \
                 not covered",
                root.display()
            ),
        });
    }
    let evidence_path = append_evidence(command, target, &refusal, &zero_change, protected)?;
    Ok(OperationResult {
        value: attempt.value,
        outcome: OperationOutcome {
            operation: command,
            outcome: OperationStatus::RefusedNoChange,
            refusal: Some(refusal),
            zero_change: Some(zero_change),
            evidence_path: Some(evidence_path),
        },
        after,
    })
}

fn capture_proof(
    command: &'static str,
    target: &MaintenanceTarget,
    root: &Path,
) -> Result<proof::Snapshot, MaintenanceError> {
    proof::Snapshot::capture(std::slice::from_ref(&root.to_path_buf())).map_err(|message| {
        MaintenanceError::Proof {
            command,
            worktree: target.worktree.clone(),
            message,
        }
    })
}

/// Run one child and parse its JSON from stdout whether or not it exited zero.
fn run_child(
    executable: &Path,
    command: &'static str,
    args: &[OsString],
    worktree: &Path,
) -> Result<ChildOutput, MaintenanceError> {
    let output = ProcessCommand::new(executable)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|source| MaintenanceError::Spawn {
            command,
            worktree: worktree.to_path_buf(),
            source,
        })?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if stdout.trim().is_empty() {
        return Err(MaintenanceError::Failed {
            command,
            worktree: worktree.to_path_buf(),
            status: output.status,
            stdout,
            stderr,
        });
    }
    match serde_json::from_slice::<Value>(&output.stdout) {
        Ok(value) => Ok(ChildOutput {
            value,
            success: output.status.success(),
            stdout,
            status: output.status,
        }),
        Err(source) => {
            if output.status.success() {
                Err(MaintenanceError::InvalidReport {
                    command,
                    worktree: worktree.to_path_buf(),
                    stdout: stdout.trim().to_owned(),
                    source,
                })
            } else {
                Err(MaintenanceError::Failed {
                    command,
                    worktree: worktree.to_path_buf(),
                    status: output.status,
                    stdout,
                    stderr,
                })
            }
        }
    }
}

fn validate_success(
    command: &'static str,
    value: &Value,
    root: &Path,
    target: &MaintenanceTarget,
) -> Result<(), MaintenanceError> {
    let worktree = &target.worktree;
    let expected = expected_command(command);
    if value["schema"].as_str() != Some(REPORT_SCHEMA)
        || value["command"].as_str() != Some(command)
        || value["mode"].as_str() != Some("apply")
        || value["status"].as_str() != Some("applied")
        || value["complete"].as_bool() != Some(true)
    {
        return Err(MaintenanceError::InvalidOutcome {
            command,
            worktree: worktree.to_path_buf(),
            message: format!(
                "successful report must be schema {REPORT_SCHEMA}, command {:?}, mode apply,                  status applied, complete true; got {}",
                expected, value
            ),
        });
    }
    require_single_scope(value, root, command, worktree, "successful")?;
    // Both ordinary apply paths open the configured audit even on a no-op.
    // Inputs already resolved the trusted canonical spelling before the child.
    if value["audit_path"]
        .as_str()
        .map(Path::new)
        .map(Path::as_os_str)
        != Some(target.audit.as_os_str())
    {
        return Err(MaintenanceError::InvalidOutcome {
            command,
            worktree: worktree.clone(),
            message: format!(
                "successful report must name the configured audit {}",
                target.audit.display()
            ),
        });
    }
    report_counts(value).map_err(|message| MaintenanceError::InvalidOutcome {
        command,
        worktree: worktree.to_path_buf(),
        message,
    })?;
    Ok(())
}

/// Require one exact, canonical target root and no wider scope.
fn require_single_scope(
    value: &Value,
    root: &Path,
    command: &'static str,
    worktree: &Path,
    label: &str,
) -> Result<(), MaintenanceError> {
    let invalid = |message: String| MaintenanceError::InvalidOutcome {
        command,
        worktree: worktree.to_path_buf(),
        message,
    };
    let roots = value
        .get("roots")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid(format!("{label} report has no roots scope")))?;
    if roots.len() != 1 {
        return Err(invalid(format!(
            "{label} report must scope exactly one target root, got {}",
            roots.len()
        )));
    }
    let scope_root = roots[0]
        .as_str()
        .map(Path::new)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| invalid(format!("{label} report root is not an absolute path")))?;
    let scope_root = fs::canonicalize(scope_root).map_err(|error| {
        invalid(format!(
            "cannot canonicalize {label} report root {}: {error}",
            scope_root.display()
        ))
    })?;
    if scope_root != root {
        return Err(invalid(format!(
            "{label} report scope {} does not match maintenance target {}",
            scope_root.display(),
            root.display()
        )));
    }
    Ok(())
}

/// Counts must be explicitly present; a missing total is never read as zero.
fn report_counts(value: &Value) -> Result<(u64, u64), String> {
    let evicted = value
        .pointer("/totals/evicted/items")
        .and_then(Value::as_u64)
        .ok_or_else(|| "report is missing numeric totals.evicted.items".to_owned())?;
    let failed = value
        .pointer("/totals/failed/items")
        .and_then(Value::as_u64)
        .ok_or_else(|| "report is missing numeric totals.failed.items".to_owned())?;
    Ok((evicted, failed))
}

/// Validate a non-zero report as a typed, operation/target-scoped pre-mutation
/// refusal. Bare prose, unknown reasons, unscoped roots, or any recorded
/// mutation are rejected rather than assumed benign.
fn typed_refusal(
    command: &'static str,
    target: &MaintenanceTarget,
    root: &Path,
    attempt: &ChildOutput,
) -> Result<RefusalReport, MaintenanceError> {
    let invalid = |message: String| MaintenanceError::InvalidOutcome {
        command,
        worktree: target.worktree.clone(),
        message,
    };
    if attempt.value["schema"].as_str() != Some(REPORT_SCHEMA)
        || attempt.value["command"].as_str() != Some(command)
        || attempt.value["mode"].as_str() != Some("apply")
        || attempt.value["status"].as_str() != Some("refused")
        || attempt.value["complete"].as_bool() != Some(false)
    {
        return Err(invalid(format!(
            "non-zero child must carry a complete:false refused {command} report for apply; got \
             status {} and stdout {}",
            attempt.status, attempt.stdout
        )));
    }
    let refusal_value = attempt
        .value
        .get("refusal")
        .cloned()
        .ok_or_else(|| invalid("non-zero report has no typed refusal".to_owned()))?;
    let refusal: RefusalReport = serde_json::from_value(refusal_value)
        .map_err(|error| invalid(format!("cannot parse typed refusal: {error}")))?;
    if refusal.operation != expected_command(command) {
        return Err(invalid(format!(
            "refusal names operation {:?}, expected {command}",
            refusal.operation
        )));
    }
    if !refusal.target.is_absolute() {
        return Err(invalid("refusal target is not an absolute path".to_owned()));
    }
    let refusal_target = fs::canonicalize(&refusal.target).map_err(|error| {
        invalid(format!(
            "cannot canonicalize refusal target {}: {error}",
            refusal.target.display()
        ))
    })?;
    if refusal_target != root {
        return Err(invalid(format!(
            "refusal target {} does not match maintenance target {}",
            refusal_target.display(),
            root.display()
        )));
    }
    require_single_scope(&attempt.value, root, command, &target.worktree, "refused")?;
    let (evicted, failed) = report_counts(&attempt.value).map_err(invalid)?;
    let no_mutated_items = attempt.value.get("items").is_none_or(|items| {
        items.as_array().is_some_and(|items| {
            items.iter().all(|item| {
                matches!(
                    item["status"].as_str(),
                    Some("planned" | "report-only" | "skipped" | "unsupported")
                )
            })
        })
    });
    let no_reported_bytes = ["evicted", "failed", "reclaimed"].iter().all(|bucket| {
        attempt.value["totals"][bucket]
            .get("bytes")
            .is_none_or(|value| value.as_u64() == Some(0))
    });
    if evicted != 0
        || failed != 0
        || !no_reported_bytes
        || !no_mutated_items
        || attempt.value.get("audit_path").is_some()
    {
        return Err(invalid(
            "refused report records a mutation or failure; zero-change proof cannot apply"
                .to_owned(),
        ));
    }
    Ok(refusal)
}

fn expected_command(command: &'static str) -> Command {
    match command {
        "gc" => Command::Gc,
        "dedupe" => Command::Dedupe,
        _ => Command::Du,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    struct Fixture {
        _dir: tempfile::TempDir,
        #[cfg(unix)]
        root: PathBuf,
        repo: PathBuf,
        #[cfg(unix)]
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
        fs::create_dir_all(target.join("debug")).unwrap();
        fs::write(target.join("artifact"), b"fixture").unwrap();
        fs::write(target.join("debug/.cargo-lock"), b"").unwrap();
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
            #[cfg(unix)]
            root,
            repo,
            #[cfg(unix)]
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
    fn success_report(command: &str, fixture: &Fixture) -> String {
        serde_json::json!({
            "schema": REPORT_SCHEMA, "command": command, "mode": "apply", "status": "applied",
            "complete": true, "roots": [fixture.target], "audit_path": fixture.audit,
            "totals": {"evicted": {"items": 0}, "failed": {"items": 0}}
        })
        .to_string()
    }

    #[cfg(unix)]
    #[test]
    fn review_regression_success_requires_the_configured_audit() {
        let fixture = fixture();
        let inputs = MaintenanceInputs::load(&fixture.inputs_path).unwrap();
        let target = &inputs.targets[0];
        let mut report: Value = serde_json::from_str(&success_report("gc", &fixture)).unwrap();
        assert!(validate_success("gc", &report, &fixture.target, target).is_ok());
        for audit in [None, Some(serde_json::json!(fixture.root.join("other")))] {
            if let Some(audit) = audit {
                report["audit_path"] = audit;
            } else {
                report.as_object_mut().unwrap().remove("audit_path");
            }
            assert!(validate_success("gc", &report, &fixture.target, target).is_err());
        }
    }

    #[cfg(unix)]
    fn refusal_value(fixture: &Fixture) -> Value {
        serde_json::json!({
            "schema": REPORT_SCHEMA, "command": "dedupe", "mode": "apply", "status": "refused",
            "complete": false, "roots": [fixture.target],
            "refusal": {"operation": "dedupe", "target": fixture.target,
                "reason": "report-only-modern-layout", "detail": "report-only"},
            "totals": {"evicted": {"items": 0, "bytes": 0}, "failed": {"items": 0, "bytes": 0}}
        })
    }

    #[cfg(unix)]
    #[test]
    fn review_regression_refusal_cannot_report_cleanup_or_opened_audit() {
        use std::os::unix::process::ExitStatusExt;
        let fixture = fixture();
        let inputs = MaintenanceInputs::load(&fixture.inputs_path).unwrap();
        let target = &inputs.targets[0];
        for (field, value) in [
            (
                "items",
                serde_json::json!([{"status": "cleaned", "path": fixture.target}]),
            ),
            ("audit_path", serde_json::json!(fixture.audit)),
        ] {
            let mut report = refusal_value(&fixture);
            report[field] = value;
            let attempt = ChildOutput {
                stdout: report.to_string(),
                value: report,
                success: false,
                status: ExitStatus::from_raw(1 << 8),
            };
            assert!(
                typed_refusal("dedupe", target, &fixture.target, &attempt).is_err(),
                "{field}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn review_regression_refusal_cannot_write_the_audit_without_reporting_it() {
        let fixture = fixture();
        let executable = fixture.root.join("fake-ferun");
        fake_executable(
            &executable,
            &format!(
                "if [ \"$1\" = gc ]; then printf '%s\\n' '{}'; exit 0; fi\n\
                 printf '%s\\n' changed >> '{}'\n\
                 printf '%s\\n' '{}'; exit 1",
                success_report("gc", &fixture),
                fixture.audit.display(),
                refusal_value(&fixture),
            ),
        );
        let inputs = MaintenanceInputs::load(&fixture.inputs_path).unwrap();
        let error = run_executable(&inputs, &executable).unwrap_err();
        assert!(matches!(
            error,
            MaintenanceError::InvalidOutcome {
                command: "dedupe",
                ..
            }
        ));
        assert!(error.to_string().contains("changed the configured audit"));
        assert!(!maintenance_evidence_path(&fixture.audit).unwrap().exists());
    }

    #[cfg(unix)]
    #[test]
    fn review_regression_evidence_refuses_a_hardlinked_artifact() {
        let fixture = fixture();
        let inputs = MaintenanceInputs::load(&fixture.inputs_path).unwrap();
        let target = &inputs.targets[0];
        let artifact = fixture.target.join("artifact");
        let sidecar = maintenance_evidence_path(&fixture.audit).unwrap();
        fs::hard_link(&artifact, &sidecar).unwrap();
        let before = capture_proof("dedupe", target, &fixture.target).unwrap();
        let proof =
            proof::Snapshot::prove_equal("dedupe", &fixture.target, &before, &before).unwrap();
        let refusal = serde_json::from_value(refusal_value(&fixture)["refusal"].clone()).unwrap();
        let result = append_evidence(
            "dedupe",
            target,
            &refusal,
            &proof,
            std::slice::from_ref(&fixture.target),
        );
        assert_eq!(fs::read(&artifact).unwrap(), b"fixture");
        assert!(matches!(result, Err(MaintenanceError::Proof { .. })));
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
gc) printf '%s\n' '{}' ;;
dedupe) printf '%s\n' '{}' ;;
*) printf '%s\n' 'unexpected command' >&2; exit 9 ;;
esac"#,
                log.display(),
                success_report("gc", &fixture),
                success_report("dedupe", &fixture)
            ),
        );

        let inputs = MaintenanceInputs::load(&fixture.inputs_path).unwrap();
        let report = run_executable(&inputs, &executable).unwrap();
        assert_eq!(report.schema, SCHEMA);
        assert_eq!(report.targets.len(), 1);
        assert_eq!(report.targets[0].worktree, fixture.repo);
        assert_eq!(report.targets[0].target, fixture.target);
        assert_eq!(report.targets[0].gc["schema"], REPORT_SCHEMA);
        assert_eq!(report.targets[0].dedupe["schema"], REPORT_SCHEMA);
        assert_eq!(
            report.targets[0].outcomes[0].outcome,
            OperationStatus::Executed
        );
        assert_eq!(
            report.targets[0].outcomes[1].outcome,
            OperationStatus::Executed
        );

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
                "--audit".to_owned(),
                fixture.audit.to_string_lossy().into_owned(),
                "--json".to_owned(),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_nonzero_child_without_typed_json_is_an_explicit_error_and_stops_the_target() {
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

    #[cfg(unix)]
    #[test]
    fn validated_legacy_layout_falls_through_to_target_only_gc() {
        let fixture = fixture();
        let log = fixture.root.join("argv.log");
        let executable = fixture.root.join("fake-ferun");
        fake_executable(
            &executable,
            &format!(
                r#"printf '%s\n' "$@" >> '{}'
case "$1" in
gc)
  if [ "$3" = "--worktree" ]; then
    printf '%s\n' '{{"schema":"{}","command":"gc","mode":"apply","status":"refused","complete":false,"roots":["{}"],"refusal":{{"operation":"gc","target":"{}","reason":"legacy-layout","detail":"legacy"}},"totals":{{"evicted":{{"items":0}},"failed":{{"items":0}}}}}}'
    exit 1
  fi
  printf '%s\n' '{}'
  ;;
dedupe)
  printf '%s\n' '{}'
  ;;
esac"#,
                log.display(),
                REPORT_SCHEMA,
                fixture.target.display(),
                fixture.target.display(),
                success_report("gc", &fixture),
                success_report("dedupe", &fixture)
            ),
        );

        let inputs = MaintenanceInputs::load(&fixture.inputs_path).unwrap();
        let report = run_executable(&inputs, &executable).unwrap();
        assert_eq!(
            report.targets[0].outcomes[0].outcome,
            OperationStatus::Executed
        );
        let lines = fs::read_to_string(&log).unwrap();
        assert!(lines.lines().any(|line| line == "--worktree"), "{lines}");
        let target_only = lines
            .lines()
            .collect::<Vec<_>>()
            .windows(2)
            .any(|window| window[0] == "gc" && window[1] == fixture.target.to_string_lossy());
        assert!(target_only, "{lines}");
    }

    #[cfg(unix)]
    #[test]
    fn gc_positive_rebaselines_dedupe_before_its_zero_change_proof() {
        let fixture = fixture();
        let executable = fixture.root.join("fake-ferun");
        let artifact = fixture.target.join("artifact").display().to_string();
        fake_executable(
            &executable,
            &format!(
                r#"case "$1" in
gc)
  rm -f '{artifact}'
  printf '%s\n' '{{"schema":"{}","command":"gc","mode":"apply","status":"applied","complete":true,"roots":["{}"],"audit_path":"{}","totals":{{"evicted":{{"items":1}},"failed":{{"items":0}}}}}}'
  ;;
dedupe)
  printf '%s\n' '{{"schema":"{}","command":"dedupe","mode":"apply","status":"refused","complete":false,"roots":["{}"],"refusal":{{"operation":"dedupe","target":"{}","reason":"report-only-modern-layout","detail":"complete locks are report-only"}},"totals":{{"evicted":{{"items":0}},"failed":{{"items":0}}}}}}'
  exit 1
  ;;
esac"#,
                REPORT_SCHEMA,
                fixture.target.display(),
                fixture.audit.display(),
                REPORT_SCHEMA,
                fixture.target.display(),
                fixture.target.display()
            ),
        );

        let inputs = MaintenanceInputs::load(&fixture.inputs_path).unwrap();
        let report = run_executable(&inputs, &executable).unwrap();
        assert_eq!(
            report.targets[0].outcomes[0].outcome,
            OperationStatus::Executed
        );
        let outcome = &report.targets[0].outcomes[1];
        assert_eq!(outcome.outcome, OperationStatus::RefusedNoChange);
        let proof = outcome.zero_change.as_ref().unwrap();
        // GC's legitimate removal is not attributed to dedupe: dedupe was
        // rebaselined after GC, so its proof covers the already-mutated tree.
        assert_eq!(proof.before.entries, 3, "{proof:#?}");
        assert_eq!(proof.before.digest, proof.after.digest);
        assert!(!fixture.target.join("artifact").exists());
    }

    #[cfg(unix)]
    #[test]
    fn typed_refusal_with_unchanged_tree_is_reported_as_refused_no_change() {
        let fixture = fixture();
        let executable = fixture.root.join("fake-ferun");
        fake_executable(
            &executable,
            &format!(
                r#"case "$1" in
gc) printf '%s\n' '{}' ;;
dedupe)
  printf '%s\n' '{{"schema":"{}","command":"dedupe","mode":"apply","status":"refused","complete":false,"roots":["{}"],"refusal":{{"operation":"dedupe","target":"{}","reason":"report-only-modern-layout","detail":"complete locks are report-only"}},"totals":{{"evicted":{{"items":0}},"failed":{{"items":0}}}}}}'
  exit 1
  ;;
esac"#,
                success_report("gc", &fixture),
                REPORT_SCHEMA,
                fixture.target.display(),
                fixture.target.display()
            ),
        );

        let inputs = MaintenanceInputs::load(&fixture.inputs_path).unwrap();
        let report = run_executable(&inputs, &executable).unwrap();
        let outcome = &report.targets[0].outcomes[1];
        assert_eq!(outcome.outcome, OperationStatus::RefusedNoChange);
        let refusal = outcome.refusal.as_ref().unwrap();
        assert_eq!(refusal.reason, RefusalReason::ReportOnlyModernLayout);
        let proof = outcome.zero_change.as_ref().unwrap();
        assert!(proof.equal);
        assert!(proof.includes_roots_and_locks);
        assert_eq!(proof.before.digest, proof.after.digest);
        assert!(proof.before.entries >= 1);
        let evidence = maintenance_evidence_path(&fixture.audit).unwrap();
        assert_eq!(outcome.evidence_path.as_deref(), Some(evidence.as_path()));
        let text = fs::read_to_string(&evidence).unwrap();
        let line: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert_eq!(line["schema"], EVIDENCE_SCHEMA);
        assert_eq!(line["kind"], "refused-no-change");
        assert_eq!(line["operation"], "dedupe");
        assert_eq!(line["refusal"]["reason"], "report-only-modern-layout");
        assert_eq!(line["zero_change"]["equal"], true);
        assert!(!evidence.starts_with(&fixture.target));
    }

    #[cfg(unix)]
    #[test]
    fn typed_refusal_claiming_benign_but_mutating_fails_the_proof() {
        let fixture = fixture();
        let executable = fixture.root.join("fake-ferun");
        fake_executable(
            &executable,
            &format!(
                r#"case "$1" in
gc) printf '%s\n' '{}' ;;
dedupe)
  printf '%s\n' 'mutated' > '{}'
  printf '%s\n' '{{"schema":"{}","command":"dedupe","mode":"apply","status":"refused","complete":false,"roots":["{}"],"refusal":{{"operation":"dedupe","target":"{}","reason":"report-only-modern-layout","detail":"liar"}},"totals":{{"evicted":{{"items":0}},"failed":{{"items":0}}}}}}'
  exit 1
  ;;
esac"#,
                success_report("gc", &fixture),
                fixture.target.join("mutated").display(),
                REPORT_SCHEMA,
                fixture.target.display(),
                fixture.target.display()
            ),
        );

        let inputs = MaintenanceInputs::load(&fixture.inputs_path).unwrap();
        let error = run_executable(&inputs, &executable).unwrap_err();
        assert!(matches!(error, MaintenanceError::Proof { .. }), "{error}");
        assert!(
            error
                .to_string()
                .contains("changed the protected target/build tree"),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn evidence_append_failure_is_nonzero() {
        let mut fixture = fixture();
        let audit_dir = fixture.root.join("audit-dir");
        fs::create_dir(&audit_dir).unwrap();
        let audit = audit_dir.join("audit.jsonl");
        fixture.audit = audit.clone();
        let document = format!(
            r#"{{"schema":"{}","targets":[{{"worktree":"{}","target":"{}","cargo":"{}","audit":"{}"}}]}}"#,
            super::super::inputs::SCHEMA,
            fixture.repo.display(),
            fixture.target.display(),
            fixture.cargo.display(),
            audit.display()
        );
        fs::write(&fixture.inputs_path, document).unwrap();
        let executable = fixture.root.join("fake-ferun");
        fake_executable(
            &executable,
            &format!(
                r#"case "$1" in
gc) printf '%s\n' '{}' ;;
dedupe)
  printf '%s\n' '{{"schema":"{}","command":"dedupe","mode":"apply","status":"refused","complete":false,"roots":["{}"],"refusal":{{"operation":"dedupe","target":"{}","reason":"report-only-modern-layout","detail":"report-only"}},"totals":{{"evicted":{{"items":0}},"failed":{{"items":0}}}}}}'
  exit 1
  ;;
esac"#,
                success_report("gc", &fixture),
                REPORT_SCHEMA,
                fixture.target.display(),
                fixture.target.display()
            ),
        );
        let inputs = MaintenanceInputs::load(&fixture.inputs_path).unwrap();
        let mut permissions = fs::metadata(&audit_dir).unwrap().permissions();
        permissions.set_mode(0o555);
        fs::set_permissions(&audit_dir, permissions).unwrap();

        let error = run_executable(&inputs, &executable).unwrap_err();

        let mut permissions = fs::metadata(&audit_dir).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&audit_dir, permissions).unwrap();
        assert!(matches!(error, MaintenanceError::Proof { .. }), "{error}");
        assert!(
            error.to_string().contains("maintenance evidence"),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unknown_refusal_reason_is_nonzero_even_when_the_tree_is_unchanged() {
        let fixture = fixture();
        let executable = fixture.root.join("fake-ferun");
        fake_executable(
            &executable,
            &format!(
                r#"case "$1" in
gc) printf '%s\n' '{}' ;;
dedupe)
  printf '%s\n' '{{"schema":"{}","command":"dedupe","mode":"apply","status":"refused","complete":false,"roots":["{}"],"refusal":{{"operation":"dedupe","target":"{}","reason":"audit-unavailable","detail":"audit could not be opened"}},"totals":{{"evicted":{{"items":0}},"failed":{{"items":0}}}}}}'
  exit 1
  ;;
esac"#,
                success_report("gc", &fixture),
                REPORT_SCHEMA,
                fixture.target.display(),
                fixture.target.display()
            ),
        );

        let inputs = MaintenanceInputs::load(&fixture.inputs_path).unwrap();
        let error = run_executable(&inputs, &executable).unwrap_err();
        assert!(matches!(
            error,
            MaintenanceError::Refused {
                reason: RefusalReason::AuditUnavailable,
                ..
            }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn gc_audit_failure_stops_before_dedupe() {
        let fixture = fixture();
        let log = fixture.root.join("argv.log");
        let executable = fixture.root.join("fake-ferun");
        fake_executable(
            &executable,
            &format!(
                r#"printf '%s\n' "$@" >> '{}'
printf '%s\n' '{{"schema":"{}","command":"gc","mode":"apply","status":"refused","complete":false,"roots":["{}"],"refusal":{{"operation":"gc","target":"{}","reason":"audit-unavailable","detail":"audit could not be opened"}},"totals":{{"evicted":{{"items":0}},"failed":{{"items":0}}}}}}'
exit 1"#,
                log.display(),
                REPORT_SCHEMA,
                fixture.target.display(),
                fixture.target.display()
            ),
        );

        let inputs = MaintenanceInputs::load(&fixture.inputs_path).unwrap();
        let error = run_executable(&inputs, &executable).unwrap_err();
        assert!(matches!(
            error,
            MaintenanceError::Refused {
                reason: RefusalReason::AuditUnavailable,
                ..
            }
        ));
        let lines = fs::read_to_string(&log).unwrap();
        assert!(!lines.lines().any(|line| line == "dedupe"), "{lines}");
    }
}
