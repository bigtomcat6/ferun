//! Execute the fixed scheduler contract
//! `[ABSOLUTE_FERUN, "maintain", "--inputs", ABSOLUTE_JSON]`.
//!
//! Every written target comes from the owner-controlled [`MaintenanceInputs`] file,
//! which was already checked for ownership, regular-file shape, absolute
//! normalized paths, uniqueness, and separation from every repository. For each
//! validated target this module first applies the filesystem-only G4 rule, then
//! proves the exact resulting mutation before trusting ordinary GC. When G4
//! acquired the complete native top-level profile binding, that exact held lock
//! set is handed to ordinary GC in process, so zero-write admission is
//! continuous across the G4 and ordinary phases. Positive-legacy and untrusted
//! inputs keep the ordinary CLI child path, and dedupe still re-executes the
//! same running executable, so their locking, audit, refusal, and exit behavior
//! are unchanged. Registered linked worktrees are discovered from the explicit
//! target's Git common directory and form the same in-memory maintenance
//! entries as explicit targets; each is rechecked once immediately before the
//! same proof/G4/GC/dedupe flow. Cargo, worktrees, targets, and audit
//! destinations are never discovered by scanning.
//!
//! A non-zero ordinary command is never assumed benign from its prose. The
//! child's JSON report must carry a typed [`RefusalReport`] naming the exact
//! operation and target, and maintenance must independently prove the protected
//! target/build tree unchanged (including roots and Cargo locks, with anchored
//! path/type/device/inode/link/size/ctime identity, directory entries, and raw
//! link targets; no regular-file payload bytes are read) before any refusal is
//! recorded. A positively classified report-only
//! refusal that proves unchanged is `refused-no-change`; every other typed
//! pre-mutation refusal (scope proof unavailable, lock busy, audit failure, ...)
//! is recorded as `refused` on that target, and later operations and targets
//! still run. The run finishes with a complete report and exits non-zero if any
//! target recorded either refusal status. Unknown reasons, malformed child
//! output, changed protected paths, and a changed executable abort the whole
//! run: those cannot be trusted or safely continued.
//!
//! A positively classified legacy layout is handed from the lock-first modern
//! scope to a target-only ordinary GC run. No other refusal falls back.

mod discovery;
mod proof;
#[cfg(target_os = "macos")]
mod reports;

use super::inputs::{InputsError, MaintenanceInputs, MaintenanceTarget};
use crate::audit::AuditLog;
use crate::gc::{G4Admission, GcOptions, HeldTarget, TrustedGcScope};
use crate::report::{
    Command, CommandReport, REPORT_SCHEMA, RefusalReason, RefusalReport, RunStatus,
};
use serde::Serialize;
use serde_json::Value;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read as _, Write};
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, ExitStatus, Stdio};
use std::time::SystemTime;

/// Maintenance report schema.
pub const SCHEMA: &str = "ferun.maintenance/v1";
/// Append-only maintenance evidence schema for accepted refusals.
pub const EVIDENCE_SCHEMA: &str = "ferun.maintenance.evidence/v1";
/// Suffix appended to the configured operation audit path. The child GC/dedupe
/// audit keeps `ferun.audit/v1`; maintenance evidence is a separate stream.
pub const EVIDENCE_SUFFIX: &str = ".maintenance.jsonl";
/// Compact default-mode summary schema. The complete report remains
/// `ferun.maintenance/v1` in its private report file (or on stdout with
/// `--json`).
#[cfg(target_os = "macos")]
pub const SUMMARY_SCHEMA: &str = "ferun.maintenance.summary/v1";
/// Combined default-mode stdout/stderr budget. One summary line is emitted.
#[cfg(target_os = "macos")]
pub const MAX_SUMMARY_BYTES: usize = 1024;

/// Status of one discovered linked-worktree entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiscoveryStatus {
    /// The registered target was admitted and maintained in this run.
    Maintained,
    /// A benign condition (locked, prunable, unbuilt, disappeared, duplicate)
    /// skipped the target without any write to it.
    Skipped,
    /// A trust or live-binding failure kept the target untouched. The run
    /// completes every other target and exits non-zero.
    Refused,
}

/// Typed reason for a discovery skip or refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiscoveryReason {
    /// The admin record carries Git's `locked` marker.
    Locked,
    /// The registered worktree (or its `.git`) is missing, as Git would prune.
    Prunable,
    /// The worktree exists but has no built local Cargo target.
    Unbuilt,
    /// The worktree or target disappeared before it was actually used.
    Disappeared,
    /// Another explicit or discovered target already names the same canonical
    /// target directory.
    DuplicateTarget,
    /// A worktree/target parent, owner, mode, or ACL is not trusted.
    UnsafePath,
    /// The anchor worktree's Git metadata cannot be trusted.
    UnsafeAnchor,
    /// An admin record file is not a private regular owner file.
    UnsafeGitRecord,
    /// A Git record is malformed, unstable, or does not bind exactly.
    InvalidGitRecord,
    /// A Git record exceeds the read bound.
    GitRecordTooLarge,
    /// The registered binding changed after discovery.
    LiveBindingMismatch,
    /// A derived audit destination could not be validated as trusted.
    AuditUnavailable,
    /// A discovered target would contain or a derived audit would alias
    /// another protected configured file or repository path.
    AuditCollision,
    /// Explicit targets for one repository name different Cargo binaries, so
    /// discovery for that repository is refused while other repositories and
    /// every explicit target continue.
    ConflictingCargo,
    /// The common Git directory exceeded the registry bound.
    TooManyRecords,
    /// A discovered candidate never reached execution (internal fallback).
    NotProcessed,
}

/// One discovery outcome retained in the complete maintenance report.
#[derive(Debug, Clone, Serialize)]
pub struct DiscoveryReport {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worktree: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit: Option<PathBuf>,
    pub status: DiscoveryStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<DiscoveryReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Machine-readable maintenance result.
#[derive(Debug, Clone, Serialize)]
pub struct MaintenanceReport {
    pub schema: &'static str,
    /// Registered linked worktrees that were skipped or refused before use.
    /// Maintained discoveries are also present in `targets` with their full
    /// embedded GC/dedupe reports; this ledger keeps every distinct outcome.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub discovered: Vec<DiscoveryReport>,
    pub targets: Vec<MaintenanceTargetReport>,
}

impl MaintenanceReport {
    /// Whether any operation recorded a typed per-target refusal.
    ///
    /// Both `refused-no-change` (policy report-only, proven unchanged) and
    /// `refused` (operational refusal, proven unchanged) mean the requested
    /// operation did not execute. The run still completes every target, but the
    /// process exits non-zero so a scheduled caller can observe the refusal.
    #[must_use]
    pub fn has_refusals(&self) -> bool {
        self.discovered
            .iter()
            .any(|entry| entry.status == DiscoveryStatus::Refused)
            || self
                .targets
                .iter()
                .any(|target| target.g4.as_ref().is_some_and(|report| !report.complete))
            || self
                .targets
                .iter()
                .flat_map(|target| &target.outcomes)
                .any(|outcome| {
                    matches!(
                        outcome.outcome,
                        OperationStatus::Refused | OperationStatus::RefusedNoChange
                    )
                })
    }
}

/// One target's embedded ordinary GC and dedupe reports, plus additive typed
/// per-operation outcomes.
#[derive(Debug, Clone, Serialize)]
pub struct MaintenanceTargetReport {
    pub worktree: PathBuf,
    pub target: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub g4: Option<CommandReport>,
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
    /// proven unchanged. This is not `executed`; it is still a refusal and
    /// makes the completed run non-zero.
    RefusedNoChange,
    /// A typed pre-mutation refusal (scope proof unavailable, lock unavailable,
    /// audit failure, ...) was recorded on this target. The protected tree was
    /// proven unchanged, but the run must finish non-zero.
    Refused,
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
    ExecutableChanged {
        path: PathBuf,
        detail: String,
    },
    RefusedTargets,
    Report {
        source: serde_json::Error,
    },
    /// Default macOS report publication failed.
    Reports {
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
            Self::ExecutableChanged { path, detail } => write!(
                f,
                "refusing to continue: ferun executable {} changed during maintenance \
                 ({detail})",
                path.display()
            ),
            Self::RefusedTargets => write!(
                f,
                "one or more maintenance targets were refused; the complete \
                 ferun.maintenance/v1 report is on stdout"
            ),
            Self::Report { source } => {
                write!(f, "cannot serialize maintenance report: {source}")
            }
            Self::Reports { message } => write!(f, "cannot publish maintenance report: {message}"),
        }
    }
}

impl MaintenanceError {
    /// Short, child-diagnostic-free text for the default-mode one-line summary.
    ///
    /// Child stdout/stderr are deliberately excluded from every arm. The
    /// explicit `--json` path keeps its complete diagnostics on stderr.
    #[cfg(target_os = "macos")]
    fn summary_message(&self) -> String {
        match self {
            Self::Inputs(error) => error.to_string(),
            Self::Executable(_) => "cannot resolve the running ferun executable".to_owned(),
            Self::Target {
                worktree,
                target,
                message,
            } => format!(
                "cannot scope maintenance target {} in {}: {message}",
                target.display(),
                worktree.display()
            ),
            Self::Spawn {
                command, worktree, ..
            } => format!("cannot run ferun {command} for {}", worktree.display()),
            Self::Failed {
                command,
                worktree,
                status,
                ..
            } => format!(
                "ferun {command} failed for {} ({status})",
                worktree.display()
            ),
            Self::InvalidReport {
                command, worktree, ..
            } => format!(
                "ferun {command} returned invalid JSON for {}",
                worktree.display()
            ),
            Self::InvalidOutcome {
                command, worktree, ..
            } => format!(
                "ferun {command} returned an unacceptable report for {}",
                worktree.display()
            ),
            Self::Refused {
                command,
                worktree,
                reason,
                ..
            } => format!(
                "ferun {command} refused for {} ({reason:?})",
                worktree.display()
            ),
            Self::Proof {
                command,
                worktree,
                message,
            } => format!(
                "ferun {command} zero-change proof failed for {}: {message}",
                worktree.display()
            ),
            Self::ExecutableChanged { path, .. } => format!(
                "ferun executable {} changed during maintenance",
                path.display()
            ),
            Self::RefusedTargets => "one or more maintenance targets were refused".to_owned(),
            Self::Report { .. } => "cannot serialize maintenance report".to_owned(),
            Self::Reports { message } => format!("cannot publish maintenance report: {message}"),
        }
    }
}

impl std::error::Error for MaintenanceError {}

impl From<InputsError> for MaintenanceError {
    fn from(value: InputsError) -> Self {
        Self::Inputs(value)
    }
}

/// Load the owner-controlled inputs, validate them, and run every explicit
/// target plus every admitted discovered target through the same flow.
pub fn run(inputs_path: &Path) -> Result<MaintenanceReport, MaintenanceError> {
    let inputs = MaintenanceInputs::load(inputs_path)?;
    let mut plan = discovery::plan(&inputs, inputs_path);
    let executable = std::env::current_exe().map_err(MaintenanceError::Executable)?;
    let report = run_executable(&inputs, &mut plan, &executable)?;
    finish_report(report)
}

/// The CLI only prints an `Ok` report. A completed report with any typed
/// per-target refusal must still be emitted, then surfaced as an error so the
/// process exits non-zero. Printing here keeps the stdout contract exact: one
/// complete `ferun.maintenance/v1` object, including the targets that did
/// execute.
fn finish_report(report: MaintenanceReport) -> Result<MaintenanceReport, MaintenanceError> {
    if !report.has_refusals() {
        return Ok(report);
    }
    let text = serde_json::to_string_pretty(&report)
        .map_err(|source| MaintenanceError::Report { source })?;
    println!("{text}");
    Err(MaintenanceError::RefusedTargets)
}

/// Longest safe report-failure reason embedded in the one-line summary.
#[cfg(target_os = "macos")]
const MAX_REPORT_FAILURE_CHARS: usize = 256;

/// Complete report produced by a default-mode run.
#[cfg(target_os = "macos")]
#[derive(Debug)]
pub struct PublishedMaintenance {
    pub report: MaintenanceReport,
    pub path: PathBuf,
    publication: Option<reports::PublishedReport>,
    report_failure: Option<String>,
}

/// Default macOS `maintain`: validate report destinations and protected-tree
/// separation before any write, run the complete report, then best-effort
/// publish it atomically under the private report subdirectory. Publication
/// failure never changes the operation's own status or exit code.
#[cfg(target_os = "macos")]
pub fn run_with_report(
    inputs_path: &Path,
    home: &Path,
) -> Result<PublishedMaintenance, MaintenanceError> {
    run_with_report_home(inputs_path, Ok(home))
}

#[cfg(target_os = "macos")]
pub(crate) fn run_with_report_home(
    inputs_path: &Path,
    home: Result<&Path, &str>,
) -> Result<PublishedMaintenance, MaintenanceError> {
    let inputs = MaintenanceInputs::load(inputs_path)?;
    let executable = std::env::current_exe().map_err(MaintenanceError::Executable)?;
    run_with_report_for(&inputs, inputs_path, home, &executable)
}

#[cfg(target_os = "macos")]
fn run_with_report_for(
    inputs: &MaintenanceInputs,
    inputs_path: &Path,
    home: Result<&Path, &str>,
    executable: &Path,
) -> Result<PublishedMaintenance, MaintenanceError> {
    let mut plan = discovery::plan(inputs, inputs_path);
    let mut protection = reports::ReportProtection::default();
    for target in &inputs.targets {
        protection.directories.push(target.worktree.clone());
        protection.directories.push(target.target.clone());
        protection.files.push(target.audit.clone());
        protection
            .files
            .push(maintenance_evidence_path(&target.audit)?);
    }
    for directory in plan.report_directories() {
        protection.directories.push(directory.clone());
    }
    for file in plan.protected_audit_files() {
        protection.files.push(file.clone());
    }
    for file in plan.protected_files() {
        protection.files.push(file.clone());
    }
    protection.files.push(inputs_path.to_path_buf());

    // A report-destination failure is carried, never allowed to suppress the
    // maintenance operation or alter its status/exit.
    let mut report_failure = home
        .map_err(|message| MaintenanceError::Reports {
            message: message.to_owned(),
        })
        .and_then(|home| reports::validate_destinations(home, &protection))
        .err()
        .map(summary_report_failure);
    let report = run_executable_with(inputs, &mut plan, executable, &mut io::sink(), false)?;
    let publication = if let Ok(home) = home
        && report_failure.is_none()
    {
        // Revalidate after maintenance: a configured audit may have just been
        // created, and its actual named entry/identity must be reserved before
        // any report write.
        match reports::validate_destinations(home, &protection) {
            Ok(()) => match reports::publish_report(&report, home, &protection) {
                Ok(publication) => Some(publication),
                Err(error) => {
                    report_failure = Some(summary_report_failure(error));
                    None
                }
            },
            Err(error) => {
                report_failure = Some(summary_report_failure(error));
                None
            }
        }
    } else {
        None
    };
    let path = publication
        .as_ref()
        .map(|publication| publication.path().to_path_buf())
        .unwrap_or_else(|| home.map(reports::expected_report_path).unwrap_or_default());
    Ok(PublishedMaintenance {
        report,
        path,
        publication,
        report_failure,
    })
}

#[cfg(target_os = "macos")]
fn summary_report_failure(error: MaintenanceError) -> String {
    truncate_chars(&error.summary_message(), MAX_REPORT_FAILURE_CHARS)
}

/// One compact JSON summary line for a complete run. The final published entry
/// is rechecked against the held descriptor; a lost race or publication failure
/// becomes `report=failed:<safe reason>` without changing the operation result.
#[cfg(target_os = "macos")]
#[must_use]
pub fn summary_line(published: &PublishedMaintenance) -> String {
    let report = if let Some(publication) = &published.publication {
        match publication.recheck() {
            Ok(()) => PublishedReportState::Path {
                path: &published.path,
                relative: false,
            },
            Err(error) => PublishedReportState::Failed(truncate_chars(
                &error.summary_message(),
                MAX_REPORT_FAILURE_CHARS,
            )),
        }
    } else if let Some(failure) = &published.report_failure {
        PublishedReportState::Failed(failure.clone())
    } else {
        PublishedReportState::Path {
            path: &published.path,
            relative: false,
        }
    };
    let mut executed = 0_usize;
    let mut refused = 0_usize;
    let mut refused_no_change = 0_usize;
    for outcome in published
        .report
        .targets
        .iter()
        .flat_map(|target| &target.outcomes)
    {
        match outcome.outcome {
            OperationStatus::Executed => executed += 1,
            OperationStatus::Refused => refused += 1,
            OperationStatus::RefusedNoChange => refused_no_change += 1,
        }
    }
    let status = if published.report.has_refusals() {
        "refused"
    } else {
        "ok"
    };
    let discovered = published
        .report
        .discovered
        .iter()
        .filter(|entry| entry.status == DiscoveryStatus::Maintained)
        .count();
    let summary = match &report {
        PublishedReportState::Path { path, relative } => serde_json::json!({
            "schema": SUMMARY_SCHEMA,
            "status": status,
            "targets": published.report.targets.len(),
            "discovered": discovered,
            "executed": executed,
            "refused": refused,
            "refused_no_change": refused_no_change,
            "report": path,
            "report_relative": relative,
        }),
        PublishedReportState::Failed(reason) => serde_json::json!({
            "schema": SUMMARY_SCHEMA,
            "status": status,
            "targets": published.report.targets.len(),
            "discovered": discovered,
            "executed": executed,
            "refused": refused,
            "refused_no_change": refused_no_change,
            "report": format!("failed:{reason}"),
            "report_relative": false,
        }),
        PublishedReportState::None => serde_json::json!({
            "schema": SUMMARY_SCHEMA,
            "status": status,
            "discovered": discovered,
        }),
    };
    fit_summary(summary, status, &report, &published.report, discovered)
}

/// One compact JSON failure line. It never contains child diagnostics.
#[cfg(target_os = "macos")]
#[must_use]
pub fn failure_summary_line(error: &MaintenanceError) -> String {
    let message = truncate_chars(&error.summary_message(), 512);
    let summary = serde_json::json!({
        "schema": SUMMARY_SCHEMA,
        "status": "failed",
        "discovered": 0,
        "message": message,
    });
    fit_summary(
        summary,
        "failed",
        &PublishedReportState::None,
        &MaintenanceReport {
            schema: SCHEMA,
            discovered: Vec::new(),
            targets: Vec::new(),
        },
        0,
    )
}

#[cfg(target_os = "macos")]
enum PublishedReportState<'a> {
    None,
    Path { path: &'a Path, relative: bool },
    Failed(String),
}

#[cfg(target_os = "macos")]
fn fit_summary(
    summary: serde_json::Value,
    status: &str,
    report_state: &PublishedReportState<'_>,
    report: &MaintenanceReport,
    discovered: usize,
) -> String {
    let line = summary.to_string();
    // The caller prints exactly one line with `println!`; reserve the newline so
    // the combined stdout/stderr summary never exceeds the hard budget.
    if line.len() < MAX_SUMMARY_BYTES {
        return line;
    }
    if let PublishedReportState::Path { path, .. } = report_state {
        // A very long home directory can exceed the one-line budget. Keep the
        // parseable summary and name the report relative to the private report
        // directory; the scenario/parser resolves it from the known state dir.
        let relative = serde_json::json!({
            "schema": SUMMARY_SCHEMA,
            "status": status,
            "targets": report.targets.len(),
            "discovered": discovered,
            "report": path.file_name().and_then(std::ffi::OsStr::to_str).unwrap_or(""),
            "report_relative": true,
        });
        let line = relative.to_string();
        if line.len() < MAX_SUMMARY_BYTES {
            return line;
        }
    }
    if let PublishedReportState::Failed(reason) = report_state {
        let reason = truncate_chars(reason, MAX_REPORT_FAILURE_CHARS / 2);
        let reduced = serde_json::json!({
            "schema": SUMMARY_SCHEMA,
            "status": status,
            "discovered": discovered,
            "report": format!("failed:{reason}"),
            "report_relative": false,
        });
        let line = reduced.to_string();
        if line.len() < MAX_SUMMARY_BYTES {
            return line;
        }
    }
    serde_json::json!({
        "schema": SUMMARY_SCHEMA,
        "status": status,
        "discovered": discovered,
    })
    .to_string()
}

#[cfg(target_os = "macos")]
fn truncate_chars(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        return value.to_owned();
    }
    let mut text = value.chars().take(max).collect::<String>();
    text.push_str("...");
    text
}

/// One parsed child invocation.
struct ChildOutput {
    value: Value,
    success: bool,
    stdout: String,
    status: ExitStatus,
}

/// Identity of the exact executable maintenance re-executes. A changed
/// executable makes every later child and its report untrustworthy, so it
/// aborts the run rather than being treated as a per-target refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ExecutableFingerprint {
    canonical: PathBuf,
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    mode: u32,
    digest: [u8; 32],
}

struct ExecutableGuard {
    path: PathBuf,
    expected: ExecutableFingerprint,
}

impl ExecutableGuard {
    fn capture(path: &Path) -> Result<Self, MaintenanceError> {
        let expected = fingerprint(path).map_err(|error| MaintenanceError::ExecutableChanged {
            path: path.to_path_buf(),
            detail: format!("cannot establish executable identity: {error}"),
        })?;
        Ok(Self {
            path: path.to_path_buf(),
            expected,
        })
    }

    fn recheck(&self) -> Result<(), MaintenanceError> {
        let current =
            fingerprint(&self.path).map_err(|error| MaintenanceError::ExecutableChanged {
                path: self.path.clone(),
                detail: format!("cannot re-establish executable identity: {error}"),
            })?;
        if current != self.expected {
            return Err(MaintenanceError::ExecutableChanged {
                path: self.path.clone(),
                detail: format!("identity changed from {:?} to {:?}", self.expected, current),
            });
        }
        Ok(())
    }
}

fn fingerprint(path: &Path) -> io::Result<ExecutableFingerprint> {
    let canonical = fs::canonicalize(path)?;
    let metadata = fs::metadata(&canonical)?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "executable path is not a regular file",
        ));
    }
    let mut file = fs::File::open(&canonical)?;
    let mut hasher = blake3::Hasher::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let digest = *hasher.finalize().as_bytes();
    Ok(ExecutableFingerprint {
        canonical,
        len: metadata.len(),
        modified: metadata.modified().ok(),
        #[cfg(unix)]
        dev: {
            use std::os::unix::fs::MetadataExt;
            metadata.dev()
        },
        #[cfg(unix)]
        ino: {
            use std::os::unix::fs::MetadataExt;
            metadata.ino()
        },
        #[cfg(unix)]
        mode: {
            use std::os::unix::fs::MetadataExt;
            metadata.mode()
        },
        digest,
    })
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
    plan: &mut discovery::PlannedDiscovery,
    executable: &Path,
) -> Result<MaintenanceReport, MaintenanceError> {
    let mut diagnostics = io::stderr();
    run_executable_with(inputs, plan, executable, &mut diagnostics, true)
}

/// Execute with an explicit diagnostic sink. The default macOS summary path
/// passes a sink so the full G4 JSON diagnostic can never leak into its single
/// capped line; manual `--json` and non-macOS keep the historical stderr text.
fn run_executable_with(
    inputs: &MaintenanceInputs,
    plan: &mut discovery::PlannedDiscovery,
    executable: &Path,
    diagnostics: &mut dyn Write,
    emit_g4_diagnostic: bool,
) -> Result<MaintenanceReport, MaintenanceError> {
    let mut executable_guard = None;
    let explicit_protected = inputs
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
    // A discovery must not block an explicit target's accepted refusal evidence.
    #[cfg(unix)]
    let discovered_protected = explicit_protected
        .iter()
        .chain(plan.discovered_evidence_protections())
        .cloned()
        .collect::<Vec<_>>();
    let mut targets = Vec::with_capacity(inputs.targets.len());
    for target in &inputs.targets {
        targets.push(maintain_target(
            executable,
            target,
            &explicit_protected,
            &mut executable_guard,
            diagnostics,
            emit_g4_diagnostic,
        )?);
    }
    // Registered discoveries form the same in-memory entries as explicit
    // targets. Re-establish the target identity and its registered Git binding
    // once immediately before the identical proof/G4/GC/dedupe flow. A stale
    // or vanished entry is a per-target skip and never starts a writer; a
    // changed binding or untrusted path stays a typed refusal. There is no
    // second guard after this handoff, so ordinary path traversal after it has
    // the same pre-existing TOCTOU surface as any explicitly configured target.
    #[cfg(unix)]
    for index in 0..plan.candidate_count() {
        let target = plan.candidate_target(index).clone();
        match plan.candidate_recheck(index) {
            discovery::Recheck::Valid => {
                let report = maintain_target(
                    executable,
                    &target,
                    &discovered_protected,
                    &mut executable_guard,
                    diagnostics,
                    emit_g4_diagnostic,
                )?;
                plan.mark_candidate_maintained(index);
                targets.push(report);
            }
            discovery::Recheck::Skip { reason, detail } => {
                plan.mark_candidate_skipped(index, reason, detail);
            }
            discovery::Recheck::Refuse { reason, detail } => {
                plan.mark_candidate_refused(index, reason, detail);
            }
        }
    }
    Ok(MaintenanceReport {
        schema: SCHEMA,
        discovered: plan.reports(),
        targets,
    })
}

/// Run the full G4 plus ordinary GC/dedupe sequence for one explicit or
/// discovered target. Discovered entries have already passed their one
/// immediate identity and binding recheck.
fn maintain_target(
    executable: &Path,
    target: &MaintenanceTarget,
    protected: &[PathBuf],
    executable_guard: &mut Option<ExecutableGuard>,
    diagnostics: &mut dyn Write,
    emit_g4_diagnostic: bool,
) -> Result<MaintenanceTargetReport, MaintenanceError> {
    let root = canonical_target(target)?;
    let before = capture_proof("g4", target, &root)?;

    // Resolve the original validated path through the same strict, direct
    // apply-root gate as ordinary GC, never through workspace discovery.
    // G7: Acquire all complete top-level profile locks once via G4's binding,
    // then reuse those held locks for ordinary GC. This ensures zero-write
    // admission is held continuously across both phases so a busy/mismatched
    // sibling cannot interleave between G4 writes and ordinary GC in launchd
    // maintenance.
    let mut held_after_g4: Option<G4Admission> = None;
    let mut ordinary_resolved: Option<crate::roots::ResolvedRoots> = None;
    let options = GcOptions {
        apply: true,
        audit: Some(target.audit.clone()),
    };
    let (g4, ordinary_baseline) =
        match crate::roots::resolve_for_apply(std::slice::from_ref(&target.target)) {
            Ok(mut resolved) => {
                if resolved.targets.len() != 1
                    || fs::canonicalize(&resolved.targets[0]).ok().as_ref() != Some(&root)
                {
                    return Err(MaintenanceError::Proof {
                        command: "g4",
                        worktree: target.worktree.clone(),
                        message: "resolved G4 target differs from the pre-G4 snapshot root"
                            .to_owned(),
                    });
                }
                resolved.targets[0] = root.clone();
                ordinary_resolved = Some(resolved.clone());
                let (report, effects, held_target) = crate::gc::run_g4_with_held(
                    &resolved,
                    &crate::config::Config::default(),
                    &options,
                    &root,
                    &target.worktree,
                )
                .map_err(|error| MaintenanceError::Proof {
                    command: "g4",
                    worktree: target.worktree.clone(),
                    message: error.to_string(),
                })?;
                held_after_g4 = Some(held_target);
                let after = capture_proof("g4", target, &root).and_then(|after| {
                    before.verify_g4(&after, &effects).map_err(|message| {
                        MaintenanceError::Proof {
                            command: "g4",
                            worktree: target.worktree.clone(),
                            message,
                        }
                    })?;
                    Ok(after)
                });
                (Some(report), after)
            }
            // Preserve the ordinary child's refusal/exit contract for inputs
            // that don't pass the strict target gate; G4 did not write.
            Err(_) => (None, Ok(before)),
        };
    let run_ordinary = || -> Result<_, MaintenanceError> {
        let ordinary_baseline = ordinary_baseline?;
        if executable_guard.is_none() {
            *executable_guard = Some(ExecutableGuard::capture(executable)?);
        }
        let guard = executable_guard.as_ref().expect("captured executable");
        guard.recheck()?;
        // G7 phase handoff: when G4 acquired the complete native top-level
        // binding, ordinary GC runs under those exact held locks instead of
        // reacquiring them. A positively recognized legacy target keeps its
        // historical target-only child fallback. Every failed modern admission
        // is terminal and is never retried after G4 has refused: that retry
        // could mutate if the initial busy lock cleared.
        let gc = match held_after_g4.take() {
            Some(G4Admission::Held(held)) => run_gc_with_held(
                ordinary_resolved.as_ref().expect("resolved G4 target"),
                target,
                &root,
                ordinary_baseline,
                protected,
                guard,
                held,
            )?,
            Some(G4Admission::PositiveLegacy) | None => run_operation(
                executable,
                "gc",
                target,
                &root,
                &gc_args(target),
                Some(&gc_target_only_args(target)),
                Some(ordinary_baseline),
                protected,
                guard,
            )?,
            Some(G4Admission::Refused { reason, detail }) => run_gc_admission_refusal(
                ordinary_resolved.as_ref().expect("resolved G4 target"),
                target,
                &root,
                ordinary_baseline,
                protected,
                guard,
                &options,
                reason,
                detail,
            )?,
        };
        // Rebaseline dedupe on the tree as GC left it. GC may have legitimately
        // evicted a complete incremental directory, so the original pre-GC
        // snapshot must never be reused for dedupe's equality proof. This also
        // holds after GC recorded a refusal: the proven tree is the fresh base.
        let dedupe = run_operation(
            executable,
            "dedupe",
            target,
            &root,
            &dedupe_args(target),
            None,
            Some(gc.after.clone()),
            protected,
            guard,
        )?;
        guard.recheck()?;
        Ok((gc, dedupe))
    };
    let (gc, dedupe) = match run_ordinary() {
        Ok(operations) => operations,
        Err(error) => {
            if emit_g4_diagnostic
                && let Some(report) = &g4
                && (report.totals.planned.items != 0 || !report.complete)
                && let Ok(text) = serde_json::to_string(report)
            {
                let _ = writeln!(
                    diagnostics,
                    "ferun maintain: G4 outcome before ordinary maintenance aborted: {text}"
                );
            }
            return Err(error);
        }
    };
    Ok(MaintenanceTargetReport {
        worktree: target.worktree.clone(),
        target: target.target.clone(),
        g4,
        gc: gc.value,
        dedupe: dedupe.value,
        outcomes: vec![gc.outcome, dedupe.outcome],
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

#[cfg(test)]
thread_local! {
    /// Maintenance unit tests inject the same exact invocation replay seam the
    /// GC tests use. Production always observes the ambient invocation.
    static TEST_GC_INVOCATION: std::cell::RefCell<Option<crate::cargo_scope::CargoInvocation>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn test_gc_invocation() -> Option<crate::cargo_scope::CargoInvocation> {
    TEST_GC_INVOCATION.with(|slot| slot.borrow().clone())
}

#[cfg(not(test))]
fn test_gc_invocation() -> Option<crate::cargo_scope::CargoInvocation> {
    None
}

/// Record the ordinary phase's terminal refusal for a failed G4 admission.
///
/// No acquisition or metadata observation is retried. The whole target was
/// already refused by the G4 preflight; this only builds the typed refusal,
/// proves the post-G4 tree unchanged, and keeps the run's report honest.
#[allow(clippy::too_many_arguments)]
fn run_gc_admission_refusal(
    resolved: &crate::roots::ResolvedRoots,
    target: &MaintenanceTarget,
    root: &Path,
    baseline: proof::Snapshot,
    protected: &[PathBuf],
    guard: &ExecutableGuard,
    options: &GcOptions,
    reason: RefusalReason,
    detail: String,
) -> Result<OperationResult, MaintenanceError> {
    let audit_before = audit_version("gc", target)?;
    guard.recheck()?;
    validate_gc_audit(target)?;
    // Preserve the child's usage errors without starting Cargo or retrying
    // the failed lock admission.
    crate::cargo_scope::CargoInvocation::observe_maintenance_child(
        target.cargo.clone(),
        target.worktree.clone(),
    )
    .map_err(|error| gc_without_report(target, error.to_string()))?;
    let report = crate::gc::refused_ordinary_report(
        resolved,
        &crate::config::Config::default(),
        options,
        &target.target,
        reason,
        detail,
    );
    guard.recheck()?;
    let value =
        serde_json::to_value(&report).map_err(|source| MaintenanceError::Report { source })?;
    let stdout = value.to_string();
    let refusal = typed_refusal_value("gc", target, root, &value, "in-process", &stdout)?;
    require_unchanged_audit("gc", target, audit_before)?;
    finish_refusal("gc", target, root, value, baseline, refusal, protected)
}

/// Ordinary GC under the exact locks G4 already acquired.
///
/// This is the maintenance phase handoff: the held binding is moved here, the
/// Cargo metadata proof is observed under the same handles, and no lock is
/// dropped or reacquired between G4 and ordinary GC. Refusal/audit classification
/// is identical to the child path, but the report is produced in process so the
/// admission cannot lapse between the two phases.
#[allow(clippy::too_many_arguments)]
fn run_gc_with_held(
    resolved: &crate::roots::ResolvedRoots,
    target: &MaintenanceTarget,
    root: &Path,
    baseline: proof::Snapshot,
    protected: &[PathBuf],
    guard: &ExecutableGuard,
    held: HeldTarget,
) -> Result<OperationResult, MaintenanceError> {
    let audit_before = audit_version("gc", target)?;
    guard.recheck()?;
    let input = TrustedGcScope {
        cargo: target.cargo.clone(),
        worktree: target.worktree.clone(),
        target_root: target.target.clone(),
    };
    let config = crate::config::Config::default();
    let options = GcOptions {
        apply: true,
        audit: Some(validate_gc_audit(target)?),
    };
    let report = match test_gc_invocation() {
        Some(invocation) => crate::gc::run_trusted_with_invocation_and_held(
            resolved,
            &config,
            &options,
            &input,
            &invocation,
            held,
        ),
        None => {
            crate::gc::run_trusted_ordinary_with_held(resolved, &config, &options, &input, held)
        }
    };
    guard.recheck()?;
    let report = report.map_err(|error| gc_without_report(target, error.to_string()))?;
    let value =
        serde_json::to_value(&report).map_err(|source| MaintenanceError::Report { source })?;
    if report.refusal.is_none() && report.status == RunStatus::Applied && report.complete {
        validate_success("gc", &value, root, target)?;
        let after = capture_proof("gc", target, root)?;
        return Ok(OperationResult {
            value,
            outcome: OperationOutcome {
                operation: "gc",
                outcome: OperationStatus::Executed,
                refusal: None,
                zero_change: None,
                evidence_path: None,
            },
            after,
        });
    }
    let stdout = value.to_string();
    let refusal = typed_refusal_value("gc", target, root, &value, "in-process", &stdout)?;
    require_unchanged_audit("gc", target, audit_before)?;
    finish_refusal("gc", target, root, value, baseline, refusal, protected)
}

fn validate_gc_audit(target: &MaintenanceTarget) -> Result<PathBuf, MaintenanceError> {
    crate::cli::validate_audit_destination(&target.audit, std::slice::from_ref(&target.target))
        .map_err(|message| gc_without_report(target, message))
}

fn gc_without_report(target: &MaintenanceTarget, message: String) -> MaintenanceError {
    // These errors used to exit the GC child without JSON. They must stop
    // maintenance, not become typed zero-change refusals followed by dedupe.
    MaintenanceError::InvalidOutcome {
        command: "gc",
        worktree: target.worktree.clone(),
        message,
    }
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
    guard: &ExecutableGuard,
) -> Result<OperationResult, MaintenanceError> {
    let mut before = match baseline {
        Some(snapshot) => snapshot,
        None => capture_proof(command, target, root)?,
    };
    let audit_before = audit_version(command, target)?;
    guard.recheck()?;
    let mut attempt = run_child(executable, command, args, &target.worktree)?;
    guard.recheck()?;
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
        guard.recheck()?;
        attempt = run_child(executable, command, fallback, &target.worktree)?;
        guard.recheck()?;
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
        return finish_refusal(
            command,
            target,
            root,
            attempt.value,
            before,
            refusal,
            protected,
        );
    }

    finish_refusal(
        command,
        target,
        root,
        attempt.value,
        before,
        refusal,
        protected,
    )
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

#[allow(clippy::too_many_arguments)]
fn finish_refusal(
    command: &'static str,
    target: &MaintenanceTarget,
    root: &Path,
    value: Value,
    before: proof::Snapshot,
    refusal: RefusalReport,
    protected: &[PathBuf],
) -> Result<OperationResult, MaintenanceError> {
    // An unknown reason is not a trustworthy interpretation. It aborts rather
    // than being recorded as a target result. In particular, the scoped GC
    // path currently reports an actual lock-acquisition failure as Unknown;
    // only the typed LockUnavailable reason is recoverable, and prose is never
    // used to reclassify it.
    if refusal.reason == RefusalReason::Unknown {
        return Err(MaintenanceError::Refused {
            command,
            worktree: target.worktree.clone(),
            reason: refusal.reason,
            detail: refusal.detail,
        });
    }
    // Every recordable refusal still has to prove that the child made no
    // change. A mismatch is tampering, not a per-target refusal.
    let after = capture_proof(command, target, root)?;
    let zero_change =
        proof::Snapshot::prove_equal(command, root, &before, &after).map_err(|message| {
            MaintenanceError::Proof {
                command,
                worktree: target.worktree.clone(),
                message,
            }
        })?;
    let benign = refusal.reason.is_known_benign_pre_mutation();
    if benign && zero_change.before.locks == 0 {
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
    let (outcome, evidence_path) = if benign {
        let path = append_evidence(command, target, &refusal, &zero_change, protected)?;
        (OperationStatus::RefusedNoChange, Some(path))
    } else {
        // Operational refusals are retained in the target report. They are not
        // accepted no-change evidence, so no evidence line is appended.
        (OperationStatus::Refused, None)
    };
    Ok(OperationResult {
        value,
        outcome: OperationOutcome {
            operation: command,
            outcome,
            refusal: Some(refusal),
            zero_change: Some(zero_change),
            evidence_path,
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
        .env(crate::gc::ORDINARY_MAINTENANCE_GC, "1")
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
    typed_refusal_value(
        command,
        target,
        root,
        &attempt.value,
        &attempt.status.to_string(),
        &attempt.stdout,
    )
}

fn typed_refusal_value(
    command: &'static str,
    target: &MaintenanceTarget,
    root: &Path,
    value: &Value,
    status: &str,
    stdout: &str,
) -> Result<RefusalReport, MaintenanceError> {
    let invalid = |message: String| MaintenanceError::InvalidOutcome {
        command,
        worktree: target.worktree.clone(),
        message,
    };
    if value["schema"].as_str() != Some(REPORT_SCHEMA)
        || value["command"].as_str() != Some(command)
        || value["mode"].as_str() != Some("apply")
        || value["status"].as_str() != Some("refused")
        || value["complete"].as_bool() != Some(false)
    {
        return Err(invalid(format!(
            "non-zero child must carry a complete:false refused {command} report for apply; got \
             status {status} and stdout {stdout}"
        )));
    }
    let refusal_value = value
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
    require_single_scope(value, root, command, &target.worktree, "refused")?;
    let (evicted, failed) = report_counts(value).map_err(invalid)?;
    let no_mutated_items = value.get("items").is_none_or(|items| {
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
        value["totals"][bucket]
            .get("bytes")
            .is_none_or(|value| value.as_u64() == Some(0))
    });
    // `report_counts` already requires zero evicted/failed items. The
    // reclaimed bucket is optional, but a present nonzero item count is still
    // a recorded mutation claim and cannot authorize a refusal.
    let no_reclaimed_items = value["totals"]["reclaimed"]
        .get("items")
        .is_none_or(|value| value.as_u64() == Some(0));
    if evicted != 0
        || failed != 0
        || !no_reported_bytes
        || !no_reclaimed_items
        || !no_mutated_items
        || value.get("audit_path").is_some()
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
    #[cfg(target_os = "macos")]
    use std::os::unix::fs::MetadataExt;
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
    fn planned_discovery(
        inputs: &MaintenanceInputs,
        inputs_path: &Path,
    ) -> discovery::PlannedDiscovery {
        discovery::plan(inputs, inputs_path)
    }

    #[cfg(unix)]
    fn success_report(command: &str, fixture: &Fixture) -> String {
        success_report_for(command, &fixture.target, &fixture.audit)
    }

    #[cfg(unix)]
    fn success_report_for(command: &str, target: &Path, audit: &Path) -> String {
        serde_json::json!({
            "schema": REPORT_SCHEMA, "command": command, "mode": "apply", "status": "applied",
            "complete": true, "roots": [target], "audit_path": audit,
            "totals": {"evicted": {"items": 0}, "failed": {"items": 0}}
        })
        .to_string()
    }

    #[cfg(unix)]
    fn refusal_report_for(command: &str, target: &Path, reason: &str, detail: &str) -> String {
        serde_json::json!({
            "schema": REPORT_SCHEMA, "command": command, "mode": "apply", "status": "refused",
            "complete": false, "roots": [target],
            "refusal": {
                "operation": command, "target": target, "reason": reason, "detail": detail
            },
            "totals": {"evicted": {"items": 0, "bytes": 0}, "failed": {"items": 0, "bytes": 0}}
        })
        .to_string()
    }

    /// Three independent targets whose inputs keep the documented order.
    #[cfg(unix)]
    struct MultiFixture {
        _dir: tempfile::TempDir,
        root: PathBuf,
        repos: Vec<PathBuf>,
        targets: Vec<PathBuf>,
        audits: Vec<PathBuf>,
        inputs_path: PathBuf,
    }

    #[cfg(unix)]
    fn multi_fixture(count: usize) -> MultiFixture {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let cargo = root.join("cargo");
        let mut repos = Vec::with_capacity(count);
        let mut targets = Vec::with_capacity(count);
        let mut audits = Vec::with_capacity(count);
        for index in 0..count {
            let repo = root.join(format!("repo-{index}"));
            let target = repo.join("target");
            fs::create_dir_all(target.join("debug")).unwrap();
            fs::write(target.join("artifact"), format!("fixture-{index}")).unwrap();
            fs::write(target.join("debug/.cargo-lock"), b"").unwrap();
            audits.push(root.join(format!("audit-{index}.jsonl")));
            repos.push(repo);
            targets.push(target);
        }
        let inputs_path = root.join("inputs.json");
        let targets_json = repos
            .iter()
            .zip(&targets)
            .zip(&audits)
            .map(|((repo, target), audit)| {
                format!(
                    r#"{{"worktree":"{}","target":"{}","cargo":"{}","audit":"{}"}}"#,
                    repo.display(),
                    target.display(),
                    cargo.display(),
                    audit.display()
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        fs::write(
            &inputs_path,
            format!(
                r#"{{"schema":"{}","targets":[{targets_json}]}}"#,
                super::super::inputs::SCHEMA
            ),
        )
        .unwrap();
        MultiFixture {
            _dir: dir,
            root,
            repos,
            targets,
            audits,
            inputs_path,
        }
    }

    /// One explicit anchor plus one real registered linked worktree. The
    /// fixture intentionally does not create a Cargo binary; these tests only
    /// exercise planning, evidence, and the fake child contract.
    #[cfg(unix)]
    struct LinkedFixture {
        _dir: tempfile::TempDir,
        root: PathBuf,
        repo: PathBuf,
        target: PathBuf,
        inputs_path: PathBuf,
        linked: PathBuf,
    }

    #[cfg(unix)]
    fn linked_fixture() -> LinkedFixture {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let repo = root.join("repo");
        let target = repo.join("target");
        fs::create_dir_all(target.join("debug")).unwrap();
        fs::write(target.join("artifact"), b"fixture").unwrap();
        fs::write(target.join("debug/.cargo-lock"), b"").unwrap();

        let admin = repo.join(".git/worktrees/linked");
        fs::create_dir_all(&admin).unwrap();
        let linked = root.join("linked");
        fs::create_dir_all(linked.join("src")).unwrap();
        fs::write(
            linked.join("Cargo.toml"),
            "[package]\nname = \"fixture-linked\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(linked.join("src/main.rs"), "fn main() {}\n").unwrap();
        fs::write(admin.join("commondir"), "../..\n").unwrap();
        fs::write(
            admin.join("gitdir"),
            format!("{}\n", linked.join(".git").display()),
        )
        .unwrap();
        fs::write(
            linked.join(".git"),
            format!("gitdir: {}\n", admin.display()),
        )
        .unwrap();
        let linked_target = linked.join("target");
        fs::create_dir_all(&linked_target).unwrap();
        fs::write(
            linked_target.join("CACHEDIR.TAG"),
            b"Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        for path in [
            &repo,
            &repo.join(".git"),
            &repo.join(".git/worktrees"),
            &admin,
            &linked,
            &linked.join("src"),
            &linked_target,
        ] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let audit = root.join("audit.jsonl");
        let inputs_path = root.join("inputs.json");
        let document = format!(
            r#"{{"schema":"{}","targets":[{{"worktree":"{}","target":"{}","cargo":"{}","audit":"{}"}}]}}"#,
            super::super::inputs::SCHEMA,
            repo.display(),
            target.display(),
            root.join("cargo").display(),
            audit.display()
        );
        fs::write(&inputs_path, document).unwrap();
        LinkedFixture {
            _dir: dir,
            root,
            repo,
            target,
            inputs_path,
            linked,
        }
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
        let error = run_executable(
            &inputs,
            &mut planned_discovery(&inputs, &fixture.inputs_path),
            &executable,
        )
        .unwrap_err();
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
        let report = run_executable(
            &inputs,
            &mut planned_discovery(&inputs, &fixture.inputs_path),
            &executable,
        )
        .unwrap();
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
    fn a_nonzero_child_without_typed_json_is_an_explicit_error_and_aborts_the_run() {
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
        let error = run_executable(
            &inputs,
            &mut planned_discovery(&inputs, &fixture.inputs_path),
            &executable,
        )
        .unwrap_err();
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
        let error = run_executable(
            &inputs,
            &mut planned_discovery(&inputs, &fixture.inputs_path),
            &executable,
        )
        .unwrap_err();
        assert!(matches!(
            error,
            MaintenanceError::InvalidReport { command: "gc", .. }
        ));
        let text = error.to_string();
        assert!(text.contains("invalid JSON"), "{text}");
        assert!(text.contains("not-json"), "{text}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn default_summary_lines_fit_budget_without_child_diagnostics() {
        let long = PathBuf::from("/")
            .join("a".repeat(500))
            .join("b".repeat(500))
            .join("maintenance-1234567890123456789-0123456789abcdef0123456789abcdef.json");
        let report = MaintenanceReport {
            schema: SCHEMA,
            discovered: Vec::new(),
            targets: vec![MaintenanceTargetReport {
                worktree: PathBuf::from("/repo"),
                target: PathBuf::from("/repo/target"),
                g4: None,
                gc: Value::Null,
                dedupe: Value::Null,
                outcomes: vec![
                    OperationOutcome {
                        operation: "gc",
                        outcome: OperationStatus::Executed,
                        refusal: None,
                        zero_change: None,
                        evidence_path: None,
                    },
                    OperationOutcome {
                        operation: "dedupe",
                        outcome: OperationStatus::RefusedNoChange,
                        refusal: None,
                        zero_change: None,
                        evidence_path: None,
                    },
                ],
            }],
        };
        let short_line = summary_line(&PublishedMaintenance {
            report: report.clone(),
            path: PathBuf::from("/reports/x.json"),
            publication: None,
            report_failure: None,
        });
        assert!(short_line.len() < MAX_SUMMARY_BYTES, "{short_line}");
        let short: Value = serde_json::from_str(&short_line).unwrap();
        assert_eq!(short["refused_no_change"], 1);
        assert_eq!(short["discovered"], 0);
        assert_eq!(short["report_relative"], false);

        let line = summary_line(&PublishedMaintenance {
            report: report.clone(),
            path: long.clone(),
            publication: None,
            report_failure: None,
        });
        assert!(line.len() < MAX_SUMMARY_BYTES, "{line}");
        let value: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["schema"], SUMMARY_SCHEMA);
        assert_eq!(value["status"], "refused");
        assert_eq!(value["discovered"], 0, "{line}");
        assert_eq!(value["report_relative"], true, "{line}");
        // The reduced record keeps the schema, status, and bound.
        assert!(value.get("refused_no_change").is_none(), "{line}");

        use std::os::unix::process::ExitStatusExt;
        for error in [
            MaintenanceError::Failed {
                command: "gc",
                worktree: PathBuf::from("/repo"),
                status: ExitStatus::from_raw(1 << 8),
                stdout: "CHILD_STDOUT_SENTINEL".into(),
                stderr: "CHILD_STDERR_SENTINEL".into(),
            },
            MaintenanceError::InvalidOutcome {
                command: "dedupe",
                worktree: PathBuf::from("/repo"),
                message: "CHILD_STDOUT_SENTINEL".into(),
            },
            MaintenanceError::Refused {
                command: "gc",
                worktree: PathBuf::from("/repo"),
                reason: RefusalReason::Unknown,
                detail: "CHILD_STDERR_SENTINEL".into(),
            },
        ] {
            let line = failure_summary_line(&error);
            assert!(line.len() < MAX_SUMMARY_BYTES, "{line}");
            assert_eq!(line.lines().count(), 1, "{line}");
            assert!(!line.contains("CHILD_STDOUT_SENTINEL"), "{line}");
            assert!(!line.contains("CHILD_STDERR_SENTINEL"), "{line}");
            let value: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(value["schema"], SUMMARY_SCHEMA);
            assert_eq!(value["status"], "failed");
            assert_eq!(value["discovered"], 0);
        }

        // Even the final minimal fallback retains the numeric discovered count.
        let discovered_report = MaintenanceReport {
            schema: SCHEMA,
            discovered: vec![DiscoveryReport {
                worktree: Some(PathBuf::from("/repo/linked")),
                target: Some(PathBuf::from("/repo/linked/target")),
                audit: Some(PathBuf::from("/audit/linked.jsonl")),
                status: DiscoveryStatus::Maintained,
                reason: None,
                detail: None,
            }],
            targets: Vec::new(),
        };
        let extreme = PathBuf::from("/")
            .join("x".repeat(1000))
            .join("maintenance-00.json");
        let minimal = summary_line(&PublishedMaintenance {
            report: discovered_report,
            path: extreme,
            publication: None,
            report_failure: None,
        });
        assert!(minimal.len() < MAX_SUMMARY_BYTES, "{minimal}");
        let value: Value = serde_json::from_str(&minimal).unwrap();
        assert_eq!(value["schema"], SUMMARY_SCHEMA);
        assert_eq!(value["status"], "ok");
        assert_eq!(value["discovered"], 1, "{minimal}");

        // A publication failure is best effort and never turns a successful
        // operation into a fatal summary or a non-zero exit.
        let failed = summary_line(&PublishedMaintenance {
            report: report_with_refusal(),
            path: PathBuf::from("/reports/x.json"),
            publication: None,
            report_failure: Some("cannot publish maintenance report: immutable slot".into()),
        });
        assert!(failed.len() < MAX_SUMMARY_BYTES, "{failed}");
        let value: Value = serde_json::from_str(&failed).unwrap();
        assert_eq!(value["schema"], SUMMARY_SCHEMA);
        assert_eq!(value["status"], "refused");
        assert!(
            value["report"]
                .as_str()
                .unwrap_or_default()
                .starts_with("failed:"),
            "{failed}"
        );
    }

    #[cfg(target_os = "macos")]
    fn report_with_refusal() -> MaintenanceReport {
        MaintenanceReport {
            schema: SCHEMA,
            discovered: Vec::new(),
            targets: vec![MaintenanceTargetReport {
                worktree: PathBuf::from("/repo"),
                target: PathBuf::from("/repo/target"),
                g4: None,
                gc: Value::Null,
                dedupe: Value::Null,
                outcomes: vec![OperationOutcome {
                    operation: "dedupe",
                    outcome: OperationStatus::RefusedNoChange,
                    refusal: None,
                    zero_change: None,
                    evidence_path: None,
                }],
            }],
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn default_summary_ok_status_reflects_executed_completion() {
        let report = MaintenanceReport {
            schema: SCHEMA,
            discovered: Vec::new(),
            targets: Vec::new(),
        };
        let line = summary_line(&PublishedMaintenance {
            report,
            path: PathBuf::from("/reports/x.json"),
            publication: None,
            report_failure: None,
        });
        let value: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["status"], "ok");
        assert_eq!(value["targets"], 0);
        assert_eq!(value["discovered"], 0);
    }

    #[cfg(target_os = "macos")]
    fn local_hour_now() -> u8 {
        let seconds = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as libc::time_t;
        let mut tm = unsafe { std::mem::zeroed::<libc::tm>() };
        assert!(!unsafe { libc::localtime_r(&seconds, &mut tm) }.is_null());
        u8::try_from(tm.tm_hour).unwrap()
    }

    #[cfg(target_os = "macos")]
    fn private_home(root: &Path, name: &str) -> PathBuf {
        let home = root.join(name);
        fs::create_dir_all(home.join("Library/Application Support")).unwrap();
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
        fs::canonicalize(home).unwrap()
    }

    #[cfg(target_os = "macos")]
    fn fake_success_executable(fixture: &Fixture, executable: &Path, audit: &Path) {
        fake_executable(
            executable,
            &format!(
                r#"case "$1" in
gc) printf '%s\n' '{}' ;;
dedupe) printf '%s\n' '{}' ;;
esac"#,
                success_report_for("gc", &fixture.target, audit),
                success_report_for("dedupe", &fixture.target, audit)
            ),
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn report_destination_failure_does_not_suppress_successful_maintenance() {
        let fixture = fixture();
        let home = private_home(&fixture.root, "home");
        let state = home.join("Library/Application Support/ferun");
        fs::create_dir_all(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        let reports = state.join("maintenance-reports");
        fs::write(&reports, b"foreign report destination\n").unwrap();
        let executable = fixture.root.join("fake-ferun");
        fake_success_executable(&fixture, &executable, &fixture.audit);
        let inputs = MaintenanceInputs::load(&fixture.inputs_path).unwrap();

        let published = run_with_report_for(&inputs, &fixture.inputs_path, Ok(&home), &executable)
            .expect("maintenance must still complete");
        assert!(published.publication.is_none());
        assert_eq!(
            published.report.targets[0].outcomes[0].outcome,
            OperationStatus::Executed
        );
        assert_eq!(
            published.report.targets[0].outcomes[1].outcome,
            OperationStatus::Executed
        );
        let summary = summary_line(&published);
        let value: Value = serde_json::from_str(&summary).unwrap();
        assert_eq!(value["status"], "ok", "{summary}");
        assert!(
            value["report"]
                .as_str()
                .unwrap_or_default()
                .starts_with("failed:"),
            "{summary}"
        );
        assert_eq!(fs::read(&reports).unwrap(), b"foreign report destination\n");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn fatal_maintenance_error_wins_over_a_report_destination_failure() {
        let fixture = fixture();
        let home = private_home(&fixture.root, "home");
        let state = home.join("Library/Application Support/ferun");
        fs::create_dir_all(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(state.join("maintenance-reports"), b"foreign\n").unwrap();
        let executable = fixture.root.join("fake-ferun");
        fake_executable(&executable, "printf '%s\\n' 'not-json'; exit 1");
        let inputs = MaintenanceInputs::load(&fixture.inputs_path).unwrap();

        let error =
            run_with_report_for(&inputs, &fixture.inputs_path, Ok(&home), &executable).unwrap_err();
        assert!(
            matches!(
                error,
                MaintenanceError::Failed { command: "gc", .. }
                    | MaintenanceError::InvalidReport { command: "gc", .. }
            ),
            "the real maintenance error must win: {error:?}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn report_collision_with_configured_input_skips_reporting_without_writing() {
        let fixture = fixture();
        let home = private_home(&fixture.root, "home");
        let state = home.join("Library/Application Support/ferun");
        let reports = state.join("maintenance-reports");
        fs::create_dir_all(&reports).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&reports, fs::Permissions::from_mode(0o700)).unwrap();
        let hour = local_hour_now();
        let reserved_inputs = reports.join(format!(".maintenance-{hour:02}.tmp"));
        let document = format!(
            r#"{{"schema":"{}","targets":[{{"worktree":"{}","target":"{}","cargo":"{}","audit":"{}"}}]}}"#,
            super::super::inputs::SCHEMA,
            fixture.repo.display(),
            fixture.target.display(),
            fixture.cargo.display(),
            fixture.audit.display()
        );
        fs::write(&reserved_inputs, &document).unwrap();
        fs::set_permissions(&reserved_inputs, fs::Permissions::from_mode(0o600)).unwrap();
        let before = fs::read(&reserved_inputs).unwrap();
        let executable = fixture.root.join("fake-ferun");
        fake_success_executable(&fixture, &executable, &fixture.audit);
        let inputs = MaintenanceInputs::load(&reserved_inputs).unwrap();

        let published = run_with_report_for(&inputs, &reserved_inputs, Ok(&home), &executable)
            .expect("maintenance must still complete");
        assert!(published.publication.is_none());
        assert_eq!(fs::read(&reserved_inputs).unwrap(), before);
        assert_eq!(
            fs::read_dir(&reports)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect::<Vec<_>>(),
            vec![std::ffi::OsString::from(format!(
                ".maintenance-{hour:02}.tmp"
            ))]
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn post_maintenance_audit_creation_is_revalidated_before_publication() {
        let fixture = fixture();
        let home = private_home(&fixture.root, "home");
        let state = home.join("Library/Application Support/ferun");
        let reports = state.join("maintenance-reports");
        fs::create_dir_all(&reports).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&reports, fs::Permissions::from_mode(0o700)).unwrap();
        let hour = local_hour_now();
        let final_path = reports.join(format!("maintenance-{hour:02}.json"));
        let executable = fixture.root.join("fake-ferun");
        fake_executable(
            &executable,
            &format!(
                r#"case "$1" in
gc)
  printf 'audit sentinel\n' > '{}'
  ln '{}' '{}'
  printf '%s\n' '{}'
  ;;
dedupe)
  printf '%s\n' '{}'
  ;;
esac"#,
                fixture.audit.display(),
                fixture.audit.display(),
                final_path.display(),
                success_report("gc", &fixture),
                success_report("dedupe", &fixture)
            ),
        );
        let inputs = MaintenanceInputs::load(&fixture.inputs_path).unwrap();

        let published = run_with_report_for(&inputs, &fixture.inputs_path, Ok(&home), &executable)
            .expect("maintenance must still complete");
        assert!(published.publication.is_none());
        assert!(
            published.report_failure.is_some(),
            "the newly created audit/final inode collision must be carried"
        );
        assert_eq!(fs::read(&fixture.audit).unwrap(), b"audit sentinel\n");
        assert_eq!(fs::symlink_metadata(&final_path).unwrap().nlink(), 2);
        assert_eq!(
            fs::symlink_metadata(&final_path).unwrap().ino(),
            fs::symlink_metadata(&fixture.audit).unwrap().ino()
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn report_collision_with_configured_audit_skips_reporting_without_writing() {
        let fixture = fixture();
        let home = private_home(&fixture.root, "home");
        let state = home.join("Library/Application Support/ferun");
        let reports = state.join("maintenance-reports");
        fs::create_dir_all(&reports).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&reports, fs::Permissions::from_mode(0o700)).unwrap();
        let hour = local_hour_now();
        let reserved_audit = reports.join(format!("maintenance-{hour:02}.json"));
        fs::write(&reserved_audit, b"audit sentinel\n").unwrap();
        fs::set_permissions(&reserved_audit, fs::Permissions::from_mode(0o600)).unwrap();
        let document = format!(
            r#"{{"schema":"{}","targets":[{{"worktree":"{}","target":"{}","cargo":"{}","audit":"{}"}}]}}"#,
            super::super::inputs::SCHEMA,
            fixture.repo.display(),
            fixture.target.display(),
            fixture.cargo.display(),
            reserved_audit.display()
        );
        fs::write(&fixture.inputs_path, document).unwrap();
        let before = fs::read(&reserved_audit).unwrap();
        let executable = fixture.root.join("fake-ferun");
        fake_success_executable(&fixture, &executable, &reserved_audit);
        let inputs = MaintenanceInputs::load(&fixture.inputs_path).unwrap();

        let published = run_with_report_for(&inputs, &fixture.inputs_path, Ok(&home), &executable)
            .expect("maintenance must still complete");
        assert!(published.publication.is_none());
        let after = fs::read(&reserved_audit).unwrap();
        assert!(
            after.starts_with(&before),
            "the audit inode must never be truncated by reporting: {:?}",
            String::from_utf8_lossy(&after)
        );
        assert!(
            !after.starts_with(b"{\"schema\":\"ferun.maintenance/v1\""),
            "the report must not replace the configured audit"
        );
        assert!(!reports.join(format!(".maintenance-{hour:02}.tmp")).exists());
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
        let report = run_executable(
            &inputs,
            &mut planned_discovery(&inputs, &fixture.inputs_path),
            &executable,
        )
        .unwrap();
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
    fn held_gc_pre_json_failures_abort_before_dedupe() {
        for broken_audit in [true, false] {
            let fixture = fixture();
            let profile = fixture.target.join("debug");
            fs::write(
                fixture.target.join("CACHEDIR.TAG"),
                b"Signature: 8a477f597d28d172789f06886806bc55\n",
            )
            .unwrap();
            for name in crate::lock::LOCK_NAMES {
                fs::write(profile.join(name), b"").unwrap();
            }
            fs::create_dir_all(profile.join("build/probe/aaaaaaaaaaaaaaaa/out")).unwrap();
            let executable = fixture.root.join("fake-ferun");
            let ran = fixture.root.join("ran-child");
            fake_executable(
                &executable,
                &format!(
                    "touch '{}'\nprintf '%s\\n' '{}'",
                    ran.display(),
                    success_report("dedupe", &fixture)
                ),
            );
            let mut inputs = MaintenanceInputs::load(&fixture.inputs_path).unwrap();
            let expected = if broken_audit {
                inputs.targets[0].audit = fixture.root.join("absent/audit.jsonl");
                "must already exist"
            } else {
                // The old child fails during invocation observation, before JSON.
                inputs.targets[0].cargo = PathBuf::from("relative-cargo");
                "explicit trusted Cargo invocation refused"
            };
            let mut plan = discovery::plan(&inputs, &fixture.inputs_path);
            let error = run_executable(&inputs, &mut plan, &executable).unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
            assert!(
                !ran.exists(),
                "a pre-JSON GC failure must not permit dedupe"
            );
            assert!(!fixture.audit.exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn g4_rebaselines_a_typed_gc_refusal_and_does_not_trust_an_extra_unlink() {
        let fixture = fixture();
        fs::write(
            fixture.target.join("CACHEDIR.TAG"),
            b"Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        let profile = fixture.target.join("debug");
        for name in crate::lock::LOCK_NAMES {
            fs::write(profile.join(name), b"").unwrap();
        }
        let make_unit = |hash: &str, token: u64, time| {
            let unit = profile.join("build/probe").join(hash);
            fs::create_dir_all(unit.join("fingerprint")).unwrap();
            fs::create_dir_all(unit.join("out")).unwrap();
            for (name, data) in [
                ("fingerprint/lib-probe", hash.to_owned()),
                (
                    "fingerprint/lib-probe.json",
                    format!(r#"{{"rustc":{token},"deps":[]}}"#),
                ),
                ("out/libprobe.rlib", "unit".to_owned()),
            ] {
                let path = unit.join(name);
                fs::write(&path, data).unwrap();
                fs::File::open(path)
                    .unwrap()
                    .set_times(fs::FileTimes::new().set_modified(time))
                    .unwrap();
            }
            fs::File::open(&unit)
                .unwrap()
                .set_times(fs::FileTimes::new().set_modified(time))
                .unwrap();
            unit
        };
        let old = make_unit(
            "1111111111111111",
            44,
            SystemTime::now() - std::time::Duration::from_secs(40 * 86400),
        );
        let newest = make_unit("2222222222222222", 3, SystemTime::now());
        let surviving_link = fixture.target.join("debug/libprobe.rlib");
        fs::hard_link(old.join("out/libprobe.rlib"), &surviving_link).unwrap();
        let executable = fixture.root.join("fake-ferun");
        let inputs = MaintenanceInputs::load(&fixture.inputs_path).unwrap();
        let artifact = fixture.target.join("artifact");
        // The in-process ordinary GC observes a Cargo invocation. Inject the
        // same exact replay seam the GC unit tests use: a script that reports a
        // supported version and then fails metadata, so G4 still performs its
        // real eviction and ordinary GC records a typed refusal.
        let cargo_script = |extra: &str| {
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then printf '%s\\n' 'cargo 1.100.1 (test)'; exit 0; fi\n{}\nexit 1\n",
                extra
            )
        };
        fake_executable(&fixture.cargo, &cargo_script(":"));
        let cargo_home = fixture.root.join("cargo-home");
        fs::create_dir(&cargo_home).unwrap();
        TEST_GC_INVOCATION.with(|slot| {
            *slot.borrow_mut() = Some(
                crate::cargo_scope::CargoInvocation::from_exact(
                    &fixture.cargo,
                    &fixture.repo,
                    Vec::new(),
                    crate::cargo_scope::EnvironmentSnapshot::from_pairs([(
                        "CARGO_HOME",
                        cargo_home.as_os_str(),
                    )])
                    .unwrap(),
                )
                .unwrap(),
            );
        });
        let child = |extra: &str| {
            format!(
                "case \"$1\" in\ngc)\n  test ! -e '{}' && test -d '{}' || exit 58\n  {}\n  printf '%s\\n' '{}'\n  exit 1;;\ndedupe) printf '%s\\n' '{}' ;;\nesac",
                old.display(),
                newest.display(),
                extra,
                refusal_report_for(
                    "gc",
                    &fixture.target,
                    "scope-proof-unavailable",
                    "ordinary Cargo was not trusted",
                ),
                success_report("dedupe", &fixture)
            )
        };
        fake_executable(&executable, &child(":"));
        let report = run_executable(
            &inputs,
            &mut planned_discovery(&inputs, &fixture.inputs_path),
            &executable,
        )
        .unwrap();
        assert!(report.has_refusals());
        assert_eq!(
            report.targets[0].g4.as_ref().unwrap().totals.evicted.items,
            1
        );
        assert_eq!(
            report.targets[0].outcomes[0].outcome,
            OperationStatus::Refused
        );
        assert!(artifact.is_file());
        assert!(!old.exists());
        assert!(newest.exists());
        assert_eq!(fs::read(&surviving_link).unwrap(), b"unit");

        let fail_after_g4 = |diagnostics: &mut dyn Write, emit: bool| {
            fs::write(&artifact, b"fixture").unwrap();
            make_unit(
                "1111111111111111",
                44,
                SystemTime::now() - std::time::Duration::from_secs(40 * 86400),
            );
            fake_executable(
                &fixture.cargo,
                &cargo_script(&format!("rm -f '{}'", artifact.display())),
            );
            fake_executable(
                &executable,
                &child(&format!("rm -f '{}'", artifact.display())),
            );
            run_executable_with(
                &inputs,
                &mut planned_discovery(&inputs, &fixture.inputs_path),
                &executable,
                diagnostics,
                emit,
            )
        };
        let mut manual_diagnostics = Vec::new();
        let error = fail_after_g4(&mut manual_diagnostics, true).unwrap_err();
        assert!(
            matches!(error, MaintenanceError::Proof { command: "gc", .. }),
            "{error}"
        );
        let manual_text = String::from_utf8_lossy(&manual_diagnostics);
        assert!(
            manual_text.contains("G4 outcome before ordinary maintenance aborted"),
            "{manual_text}"
        );
        #[derive(Default)]
        struct CountingSink {
            writes: usize,
        }
        impl Write for CountingSink {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.writes += 1;
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut default_diagnostics = CountingSink::default();
        let error = fail_after_g4(&mut default_diagnostics, false).unwrap_err();
        assert!(
            matches!(error, MaintenanceError::Proof { command: "gc", .. }),
            "{error}"
        );
        assert_eq!(
            default_diagnostics.writes, 0,
            "default summary sink must not receive full G4 JSON"
        );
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
        let report = run_executable(
            &inputs,
            &mut planned_discovery(&inputs, &fixture.inputs_path),
            &executable,
        )
        .unwrap();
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
    fn report_only_refusal_is_recorded_and_makes_the_run_nonzero() {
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
        let report = run_executable(
            &inputs,
            &mut planned_discovery(&inputs, &fixture.inputs_path),
            &executable,
        )
        .unwrap();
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
        assert!(report.has_refusals());
        assert!(matches!(
            finish_report(report),
            Err(MaintenanceError::RefusedTargets)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn refused_discovery_does_not_block_explicit_evidence_append() {
        let fixture = linked_fixture();
        // The explicit audit lives inside the discovered target. The discovery
        // is refused because its target contains that configured path, while
        // the explicit target still hits a benign refusal whose evidence must
        // be appended next to its audit.
        let audit = fixture.linked.join("target/audit.jsonl");
        let document = format!(
            r#"{{"schema":"{}","targets":[{{"worktree":"{}","target":"{}","cargo":"{}","audit":"{}"}}]}}"#,
            super::super::inputs::SCHEMA,
            fixture.repo.display(),
            fixture.target.display(),
            fixture.root.join("cargo").display(),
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
  printf '%s\n' '{}'
  exit 1
  ;;
esac"#,
                success_report_for("gc", &fixture.target, &audit),
                refusal_report_for(
                    "dedupe",
                    &fixture.target,
                    "report-only-modern-layout",
                    "complete locks are report-only"
                )
            ),
        );

        let inputs = MaintenanceInputs::load(&fixture.inputs_path).unwrap();
        let mut plan = planned_discovery(&inputs, &fixture.inputs_path);
        assert_eq!(
            plan.candidate_count(),
            0,
            "the discovery enclosing the configured audit must be refused: {:?}",
            plan.reports()
        );
        let discovered = plan
            .reports()
            .into_iter()
            .find(|report| report.worktree.as_deref() == Some(fixture.linked.as_path()))
            .expect("linked-worktree discovery report");
        assert_eq!(discovered.status, DiscoveryStatus::Refused);
        assert_eq!(discovered.reason, Some(DiscoveryReason::AuditCollision));

        let report = run_executable(&inputs, &mut plan, &executable).unwrap();
        assert_eq!(report.targets.len(), 1, "explicit target still ran");
        let outcomes = &report.targets[0].outcomes;
        assert_eq!(outcomes[0].outcome, OperationStatus::Executed);
        assert_eq!(outcomes[1].outcome, OperationStatus::RefusedNoChange);
        let evidence = maintenance_evidence_path(&audit).unwrap();
        assert_eq!(
            outcomes[1].evidence_path.as_deref(),
            Some(evidence.as_path()),
            "the explicit evidence append must not be blocked by the refused discovery"
        );
        let line: Value = serde_json::from_str(
            fs::read_to_string(&evidence)
                .unwrap()
                .lines()
                .next()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(line["kind"], "refused-no-change");
        assert_eq!(line["operation"], "dedupe");
        assert!(report.has_refusals());
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires a disposable Linux mount namespace with CAP_SYS_ADMIN"]
    fn linked_worktree_bind_mount_guards() {
        use std::process::Command;

        assert_eq!(
            std::env::var("FERUN_HOSTED_BIND_PROBE").as_deref(),
            Ok("true")
        );
        // Keep cleanup from traversing the bind, even on assertion failure.
        struct Bind(PathBuf);
        impl Drop for Bind {
            fn drop(&mut self) {
                let _ = Command::new("umount").arg("-l").arg(&self.0).status();
            }
        }

        let fixture = linked_fixture();
        let state = fixture.root.join("state");
        let mounted = fixture.linked.join("target/probe");
        fs::create_dir(&state).unwrap();
        fs::create_dir(&mounted).unwrap();
        let aliased_inputs = state.join("inputs.json");
        fs::copy(&fixture.inputs_path, &aliased_inputs).unwrap();
        assert!(
            Command::new("mount")
                .args(["--bind", "--"])
                .arg(&state)
                .arg(&mounted)
                .status()
                .unwrap()
                .success()
        );
        let _bind = Bind(mounted);

        let inputs = MaintenanceInputs::load(&aliased_inputs).unwrap();
        let plan = planned_discovery(&inputs, &aliased_inputs);
        assert_eq!(plan.candidate_count(), 0, "{:?}", plan.reports());
        assert_eq!(
            plan.reports()[0].reason,
            Some(DiscoveryReason::AuditCollision)
        );

        let mut aliased_audit = inputs.clone();
        aliased_audit.targets[0].audit = state.join("absent-audit.jsonl");
        let plan = planned_discovery(&aliased_audit, &fixture.inputs_path);
        assert_eq!(plan.candidate_count(), 0, "{:?}", plan.reports());
        assert_eq!(
            plan.reports()[0].reason,
            Some(DiscoveryReason::AuditCollision)
        );
        assert!(!aliased_audit.targets[0].audit.exists());

        // Unrelated configured files don't block planning. Refusal evidence
        // for a discovery must still be kept outside every protected tree.
        let plan = planned_discovery(&inputs, &fixture.inputs_path);
        assert_eq!(plan.candidate_count(), 1, "{:?}", plan.reports());
        let evidence = state.join("probe.maintenance.jsonl");
        let protected = plan
            .discovered_evidence_protections()
            .cloned()
            .collect::<Vec<_>>();
        let error = write_evidence(&evidence, &protected, b"test evidence\n").unwrap_err();
        assert!(
            error
                .to_string()
                .contains("inside a protected managed path"),
            "{error}"
        );
        assert!(!evidence.exists());
        eprintln!(
            "FERUN_HOSTED_G8_BIND_GUARDS inputs=refused absent_audit=refused unrelated=admitted evidence=blocked"
        );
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
        let error = run_executable(
            &inputs,
            &mut planned_discovery(&inputs, &fixture.inputs_path),
            &executable,
        )
        .unwrap_err();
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

        let error = run_executable(
            &inputs,
            &mut planned_discovery(&inputs, &fixture.inputs_path),
            &executable,
        )
        .unwrap_err();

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
    fn unknown_refusal_reason_aborts_even_when_the_tree_is_unchanged() {
        let fixture = fixture();
        let executable = fixture.root.join("fake-ferun");
        fake_executable(
            &executable,
            &format!(
                r#"case "$1" in
gc) printf '%s\n' '{}' ;;
dedupe)
  printf '%s\n' '{{"schema":"{}","command":"dedupe","mode":"apply","status":"refused","complete":false,"roots":["{}"],"refusal":{{"operation":"dedupe","target":"{}","reason":"unknown","detail":"unclassified"}},"totals":{{"evicted":{{"items":0}},"failed":{{"items":0}}}}}}'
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
        let error = run_executable(
            &inputs,
            &mut planned_discovery(&inputs, &fixture.inputs_path),
            &executable,
        )
        .unwrap_err();
        assert!(matches!(
            error,
            MaintenanceError::Refused {
                reason: RefusalReason::Unknown,
                ..
            }
        ));
        assert!(!maintenance_evidence_path(&fixture.audit).unwrap().exists());
    }

    #[cfg(unix)]
    #[test]
    fn refusal_claiming_reclaimed_items_aborts_before_later_spawns() {
        let fixture = multi_fixture(2);
        let log = fixture.root.join("argv.log");
        let executable = fixture.root.join("fake-ferun");
        let refusal = serde_json::json!({
            "schema": REPORT_SCHEMA,
            "command": "gc",
            "mode": "apply",
            "status": "refused",
            "complete": false,
            "roots": [fixture.targets[0]],
            "refusal": {
                "operation": "gc",
                "target": fixture.targets[0],
                "reason": "scope-proof-unavailable",
                "detail": "claimed reclaimed items with zero bytes"
            },
            "totals": {
                "evicted": {"items": 0, "bytes": 0},
                "failed": {"items": 0, "bytes": 0},
                "reclaimed": {"items": 1, "bytes": 0}
            }
        })
        .to_string();
        fake_executable(
            &executable,
            &format!(
                r#"printf '%s %s\n' "$1" "$2" >> '{}'
printf '%s\n' '{}'
exit 1"#,
                log.display(),
                refusal
            ),
        );

        let inputs = MaintenanceInputs::load(&fixture.inputs_path).unwrap();
        let error = run_executable(
            &inputs,
            &mut planned_discovery(&inputs, &fixture.inputs_path),
            &executable,
        )
        .unwrap_err();
        assert!(
            matches!(
                error,
                MaintenanceError::InvalidOutcome { command: "gc", .. }
            ),
            "{error}"
        );
        assert!(
            error.to_string().contains("records a mutation or failure"),
            "{error}"
        );
        let lines = fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        assert_eq!(lines, vec![format!("gc {}", fixture.targets[0].display())]);
    }

    #[cfg(unix)]
    #[test]
    fn gc_audit_refusal_is_recorded_and_dedupe_still_runs() {
        let fixture = fixture();
        let log = fixture.root.join("argv.log");
        let executable = fixture.root.join("fake-ferun");
        fake_executable(
            &executable,
            &format!(
                r#"printf '%s\n' "$1" >> '{}'
case "$1" in
gc)
  printf '%s\n' '{}'
  exit 1
  ;;
dedupe) printf '%s\n' '{}' ;;
esac"#,
                log.display(),
                refusal_report_for(
                    "gc",
                    &fixture.target,
                    "audit-unavailable",
                    "audit could not be opened"
                ),
                success_report("dedupe", &fixture)
            ),
        );

        let inputs = MaintenanceInputs::load(&fixture.inputs_path).unwrap();
        let report = run_executable(
            &inputs,
            &mut planned_discovery(&inputs, &fixture.inputs_path),
            &executable,
        )
        .unwrap();
        assert_eq!(report.targets.len(), 1);
        let gc = &report.targets[0].outcomes[0];
        assert_eq!(gc.outcome, OperationStatus::Refused);
        assert_eq!(
            gc.refusal.as_ref().unwrap().reason,
            RefusalReason::AuditUnavailable
        );
        assert!(gc.zero_change.as_ref().unwrap().equal);
        assert!(gc.evidence_path.is_none());
        assert_eq!(
            report.targets[0].outcomes[1].outcome,
            OperationStatus::Executed
        );
        assert!(report.has_refusals());
        assert!(!maintenance_evidence_path(&fixture.audit).unwrap().exists());
        let lines = fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        assert_eq!(lines, vec!["gc".to_owned(), "dedupe".to_owned()]);
        assert!(matches!(
            finish_report(report),
            Err(MaintenanceError::RefusedTargets)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn middle_refusal_continues_with_full_report_and_nonzero_status() {
        let fixture = multi_fixture(3);
        let log = fixture.root.join("argv.log");
        let executable = fixture.root.join("fake-ferun");
        let mut audit_arms = String::new();
        for (repo, audit) in fixture.repos.iter().zip(&fixture.audits) {
            audit_arms.push_str(&format!(
                "'{}') audit='{}' ;;\n",
                repo.join("target").display(),
                audit.display()
            ));
        }
        fake_executable(
            &executable,
            &format!(
                r#"printf '%s %s\n' "$1" "$2" >> '{}'
case "$1:$2" in
gc:'{}')
  printf '%s\n' '{}'
  exit 1
  ;;
esac
case "$2" in
{audit_arms}esac
printf '{{"schema":"{}","command":"%s","mode":"apply","status":"applied","complete":true,"roots":["%s"],"audit_path":"%s","totals":{{"evicted":{{"items":0}},"failed":{{"items":0}}}}}}\n' "$1" "$2" "$audit""#,
                log.display(),
                fixture.targets[1].display(),
                refusal_report_for(
                    "gc",
                    &fixture.targets[1],
                    "scope-proof-unavailable",
                    "multiple profiles carry the complete three-lock protocol"
                ),
                REPORT_SCHEMA
            ),
        );

        let inputs = MaintenanceInputs::load(&fixture.inputs_path).unwrap();
        let report = run_executable(
            &inputs,
            &mut planned_discovery(&inputs, &fixture.inputs_path),
            &executable,
        )
        .unwrap();
        assert_eq!(report.targets.len(), 3);
        for index in [0, 2] {
            assert_eq!(
                report.targets[index].outcomes[0].outcome,
                OperationStatus::Executed,
                "target {index}: {:#?}",
                report.targets[index]
            );
            assert_eq!(
                report.targets[index].outcomes[1].outcome,
                OperationStatus::Executed,
                "target {index}: {:#?}",
                report.targets[index]
            );
        }
        let middle = &report.targets[1];
        assert_eq!(middle.outcomes[0].outcome, OperationStatus::Refused);
        assert_eq!(
            middle.outcomes[0].refusal.as_ref().unwrap().reason,
            RefusalReason::ScopeProofUnavailable
        );
        assert!(
            middle.outcomes[0].zero_change.as_ref().unwrap().equal,
            "{middle:#?}"
        );
        assert_eq!(middle.outcomes[1].outcome, OperationStatus::Executed);
        assert!(report.has_refusals());
        let value = serde_json::to_value(&report).unwrap();
        assert_eq!(value["schema"], SCHEMA);
        assert_eq!(value["targets"].as_array().unwrap().len(), 3);
        assert_eq!(value["targets"][1]["outcomes"][0]["outcome"], "refused");
        let lines = fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        assert_eq!(
            lines,
            vec![
                format!("gc {}", fixture.targets[0].display()),
                format!("dedupe {}", fixture.targets[0].display()),
                format!("gc {}", fixture.targets[1].display()),
                format!("dedupe {}", fixture.targets[1].display()),
                format!("gc {}", fixture.targets[2].display()),
                format!("dedupe {}", fixture.targets[2].display()),
            ]
        );
        assert!(matches!(
            finish_report(report),
            Err(MaintenanceError::RefusedTargets)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn tampered_protected_tree_aborts_before_later_targets() {
        let fixture = multi_fixture(3);
        let log = fixture.root.join("argv.log");
        let executable = fixture.root.join("fake-ferun");
        let mut audit_arms = String::new();
        for (repo, audit) in fixture.repos.iter().zip(&fixture.audits) {
            audit_arms.push_str(&format!(
                "'{}') audit='{}' ;;\n",
                repo.join("target").display(),
                audit.display()
            ));
        }
        fake_executable(
            &executable,
            &format!(
                r#"printf '%s %s\n' "$1" "$2" >> '{}'
case "$1:$2" in
gc:'{}')
  printf '%s' tampered > '{}/mutated'
  printf '%s\n' '{}'
  exit 1
  ;;
esac
case "$2" in
{audit_arms}esac
printf '{{"schema":"{}","command":"%s","mode":"apply","status":"applied","complete":true,"roots":["%s"],"audit_path":"%s","totals":{{"evicted":{{"items":0}},"failed":{{"items":0}}}}}}\n' "$1" "$2" "$audit""#,
                log.display(),
                fixture.targets[1].display(),
                fixture.targets[1].display(),
                refusal_report_for(
                    "gc",
                    &fixture.targets[1],
                    "scope-proof-unavailable",
                    "multiple profiles carry the complete three-lock protocol"
                ),
                REPORT_SCHEMA
            ),
        );

        let inputs = MaintenanceInputs::load(&fixture.inputs_path).unwrap();
        let error = run_executable(
            &inputs,
            &mut planned_discovery(&inputs, &fixture.inputs_path),
            &executable,
        )
        .unwrap_err();
        assert!(matches!(error, MaintenanceError::Proof { .. }), "{error}");
        assert!(
            error
                .to_string()
                .contains("changed the protected target/build tree"),
            "{error}"
        );
        let lines = fs::read_to_string(&log).unwrap();
        assert!(lines.contains(&format!("gc {}", fixture.targets[0].display())));
        assert!(lines.contains(&format!("dedupe {}", fixture.targets[0].display())));
        assert!(lines.contains(&format!("gc {}", fixture.targets[1].display())));
        assert!(
            !lines.contains(&format!("dedupe {}", fixture.targets[1].display())),
            "{lines}"
        );
        assert!(
            !lines.contains(&format!("gc {}", fixture.targets[2].display())),
            "{lines}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn changed_executable_aborts_before_the_next_operation() {
        let fixture = fixture();
        let log = fixture.root.join("argv.log");
        let executable = fixture.root.join("fake-ferun");
        fake_executable(
            &executable,
            &format!(
                r#"printf '%s\n' "$1" >> '{}'
if [ "$1" = gc ]; then
  printf '# tampered\n' >> "$0"
  printf '%s\n' '{}'
  exit 0
fi
exit 7"#,
                log.display(),
                success_report("gc", &fixture),
            ),
        );

        let inputs = MaintenanceInputs::load(&fixture.inputs_path).unwrap();
        let error = run_executable(
            &inputs,
            &mut planned_discovery(&inputs, &fixture.inputs_path),
            &executable,
        )
        .unwrap_err();
        assert!(
            matches!(error, MaintenanceError::ExecutableChanged { .. }),
            "{error}"
        );
        let lines = fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        assert_eq!(lines, vec!["gc".to_owned()]);
    }
}
