//! Versioned JSON and compact human reports.
//!
//! The JSON shape is public between the CLI, tests, and other Ferun workers.
//! Counters are deliberately named so a caller can never mistake planned work
//! for completed deletion or logical bytes for physically reclaimed blocks.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Stable report schema identifier.
pub const REPORT_SCHEMA: &str = "ferun.report/v1";

/// Command that produced this report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Command {
    Du,
    Gc,
    Dedupe,
}

/// Whether the command was allowed to mutate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    DryRun,
    Apply,
}

impl Mode {
    #[must_use]
    pub fn is_apply(self) -> bool {
        matches!(self, Self::Apply)
    }
}

/// Overall completion state. A partial run is never reported as success.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RunStatus {
    /// Report only; no failures and no mutation requested.
    Ok,
    /// Dry-run completed its plan without mutating.
    DryRun,
    /// Apply completed every planned operation.
    Applied,
    /// Apply refused before touching anything.
    Refused,
    /// Apply attempted work but some operations failed or were skipped.
    Incomplete,
}

/// Closed, machine-readable cause for a pre-mutation refusal.
///
/// A refusal is never inferred from human prose or a bare non-zero exit. Both
/// the operation and target are echoed here so a caller (notably
/// `ferun maintain`) can prove the refusal belongs to the request it made before
/// treating it as benign. Callers must ignore unknown reasons rather than
/// guessing that they are safe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RefusalReason {
    /// The positively recognized modern/complete-lock layout is report-only in
    /// v0.1. Planning completed without a mutation candidate.
    ReportOnlyModernLayout,
    /// The explicit target is a positive legacy layout, so the lock-first modern
    /// scope path withheld it. A target-only ordinary run may still proceed.
    LegacyLayout,
    /// A supplied Cargo scope proof did not bind the requested target root.
    ScopeMismatch,
    /// The complete-lock or Cargo-scope proof could not be established.
    ScopeProofUnavailable,
    /// A profile lock could not be acquired or changed before the write.
    LockUnavailable,
    /// The append-only audit destination could not be opened or written.
    AuditUnavailable,
    /// Carried planning evidence was missing or no longer matched.
    EvidenceMismatch,
    /// Any other refusal cause. Never treated as a known-benign branch.
    Unknown,
}

impl RefusalReason {
    /// Whether this is a pre-mutation, policy-only branch that a maintenance
    /// caller may prove unchanged. Operational failures are never benign.
    #[must_use]
    pub fn is_known_benign_pre_mutation(self) -> bool {
        matches!(self, Self::ReportOnlyModernLayout)
    }
}

/// Structured refusal echoed in the ordinary command report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefusalReport {
    pub operation: Command,
    pub target: PathBuf,
    pub reason: RefusalReason,
    pub detail: String,
}

/// Two-field counter used throughout the schema.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Bucket {
    pub items: u64,
    pub bytes: u64,
}

impl Bucket {
    #[must_use]
    pub fn one(bytes: u64) -> Self {
        Self { items: 1, bytes }
    }

    pub fn add(&mut self, bytes: u64) {
        self.items = self.items.saturating_add(1);
        self.bytes = self.bytes.saturating_add(bytes);
    }

    pub fn merge(&mut self, other: Self) {
        self.items = self.items.saturating_add(other.items);
        self.bytes = self.bytes.saturating_add(other.bytes);
    }
}

/// Effective configuration, without hidden state.
#[derive(Debug, Clone, Serialize)]
pub struct ConfigSummary {
    pub idle_days: u64,
    pub stale_days: u64,
    pub min_file_size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit: Option<PathBuf>,
}

/// One target/profile layout the scanner classified.
#[derive(Debug, Clone, Serialize)]
pub struct LayoutReport {
    pub path: PathBuf,
    pub target_root: PathBuf,
    pub layout: String,
    pub known: bool,
    pub status: String,
    pub stale: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_build_unix_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_triple: Option<String>,
    pub files: u64,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
}

/// One unique physical file in a read-only `du` report.
#[derive(Debug, Clone, Serialize)]
pub struct FileReport {
    pub path: PathBuf,
    pub bytes: u64,
    pub allocated_bytes: u64,
    pub category: String,
    pub layout: PathBuf,
    pub known: bool,
    pub hard_links: u64,
}

/// A path that could not be attributed to a known layout.
#[derive(Debug, Clone, Serialize)]
pub struct UnresolvedReport {
    pub path: PathBuf,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
}

/// One observed loose `.rcgu.o` decision from GC planning.
///
/// This is evidence only, never mutation permission: only a positive `planned`
/// or `evicted` status accompanied by the existing operation plan/audit means
/// Ferun changed anything. `path` is lexical and target-relative as scanned;
/// `dev`, `ino`, and `nlink` are emitted only when that exact identity had
/// already been observed by a selection gate. Missing identity is explicit via
/// an `unresolved` status, not a fabricated default. Numeric fields are JSON
/// integers so Rust, Python, and JavaScript decoders see the same integral
/// value rather than a formatted float.
#[derive(Debug, Clone, Serialize)]
pub struct LooseObjectDecision {
    pub target_root: PathBuf,
    pub path: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dev: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ino: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nlink: Option<u64>,
    pub layout: String,
    pub status: String,
    pub reason_code: String,
    pub reason: String,
}

/// Duplicate-content counters, deliberately separate from storage totals.
#[derive(Debug, Clone, Default, Serialize)]
pub struct RecoverableReport {
    pub floor_bytes: u64,
    pub candidate_files: u64,
    pub candidate_bytes: u64,
    pub reclaimable_files: u64,
    pub reclaimable_bytes: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_category: BTreeMap<String, Bucket>,
}

/// Structured unit identity copied into operation reports and audit logs.
#[derive(Debug, Clone, Serialize)]
pub struct UnitReport {
    pub stable_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crate_name: Option<String>,
    pub layout: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layout_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifact_paths: Vec<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
}

/// Which accounting basis `reclaimed_bytes` uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReclaimBasis {
    /// Removed files had a single hard link, so allocated blocks are expected
    /// to become free. Values are still filesystem estimates.
    PhysicalExclusive,
    /// CoW clone: destination's formerly unique allocated blocks are expected
    /// to stop being charged to it. Values are estimates.
    CowClone,
    /// Logical bytes only (for example a hardlinked file whose other links
    /// remain, or a report-only item).
    Logical,
}

impl ReclaimBasis {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PhysicalExclusive => "physical-exclusive",
            Self::CowClone => "cow-clone",
            Self::Logical => "logical",
        }
    }
}

/// One planned, executed, skipped, or failed operation.
#[derive(Debug, Clone, Serialize)]
pub struct ItemReport {
    pub path: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<PathBuf>,
    pub action: String,
    pub status: String,
    pub bytes: u64,
    pub reclaimable_bytes: u64,
    pub reclaim_basis: ReclaimBasis,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit: Option<UnitReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layout: Option<PathBuf>,
}

/// Aggregated counters with unambiguous names.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Totals {
    /// Recognized, attributable bytes/files.
    pub known: Bucket,
    /// Unattributable bytes/files, reported separately.
    pub unresolved: Bucket,
    /// Candidate operations the plan contains.
    pub planned: Bucket,
    /// Operations whose removal/replacement completed.
    pub evicted: Bucket,
    /// Estimated physically reclaimed allocated bytes.
    pub reclaimed: Bucket,
    /// Operations skipped by policy or lock state.
    pub skipped: Bucket,
    /// Operations attempted and failed.
    pub failed: Bucket,
}

/// A complete command report.
#[derive(Debug, Clone, Serialize)]
pub struct CommandReport {
    pub schema: &'static str,
    pub schema_version: u32,
    pub command: Command,
    pub mode: Mode,
    pub status: RunStatus,
    pub complete: bool,
    pub roots: Vec<PathBuf>,
    pub excludes: Vec<PathBuf>,
    pub generated_at_unix_ms: u64,
    pub config: ConfigSummary,
    pub layouts: Vec<LayoutReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unresolved: Vec<UnresolvedReport>,
    pub totals: Totals,
    /// Known bytes grouped by stable artifact category. Unresolved paths and
    /// recoverable candidates are deliberately not folded in here.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub categories: BTreeMap<String, Bucket>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recoverable: Option<RecoverableReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<FileReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<ItemReport>,
    /// Additive GC-only evidence for every loose `.rcgu.o` object the existing
    /// legacy/modern selection scans observed. It never changes plans, totals,
    /// audit records, or deletion authority. Maintenance embeds this same GC
    /// JSON value unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub loose_object_decisions: Vec<LooseObjectDecision>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_path: Option<PathBuf>,
    /// Typed refusal cause, present only when the command refused before any
    /// mutation. Additive to the v1 schema; existing consumers ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal: Option<RefusalReport>,
    /// Separate filesystem-only GC phase of an explicit scoped apply.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub g4: Option<Box<CommandReport>>,
    /// Ordinary GC refusal when G4 may already have written. The enclosing
    /// report is incomplete, not a pre-mutation refusal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ordinary: Option<Box<CommandReport>>,
}

impl CommandReport {
    #[must_use]
    pub fn new(
        command: Command,
        mode: Mode,
        roots: Vec<PathBuf>,
        excludes: Vec<PathBuf>,
        config: ConfigSummary,
    ) -> Self {
        Self {
            schema: REPORT_SCHEMA,
            schema_version: 1,
            command,
            mode,
            status: if mode.is_apply() {
                RunStatus::Applied
            } else {
                RunStatus::DryRun
            },
            complete: true,
            roots,
            excludes,
            generated_at_unix_ms: crate::audit::now_unix_ms(),
            config,
            layouts: Vec::new(),
            unresolved: Vec::new(),
            totals: Totals::default(),
            categories: BTreeMap::new(),
            recoverable: None,
            files: Vec::new(),
            items: Vec::new(),
            loose_object_decisions: Vec::new(),
            errors: Vec::new(),
            audit_path: None,
            refusal: None,
            g4: None,
            ordinary: None,
        }
    }

    /// Record a typed pre-mutation refusal. Unknown causes remain typed but are
    /// never interpreted as benign by shape alone.
    pub fn refuse(
        &mut self,
        operation: Command,
        target: impl Into<PathBuf>,
        reason: RefusalReason,
        detail: impl Into<String>,
    ) {
        self.status = RunStatus::Refused;
        self.complete = false;
        self.refusal = Some(RefusalReport {
            operation,
            target: target.into(),
            reason,
            detail: detail.into(),
        });
    }

    /// Mark the run incomplete and keep the strongest failure status.
    pub fn mark_incomplete(&mut self, error: impl Into<String>) {
        let error = error.into();
        if !self.errors.iter().any(|existing| existing == &error) {
            self.errors.push(error);
        }
        self.complete = false;
        self.status = match self.status {
            RunStatus::Refused => RunStatus::Refused,
            _ => RunStatus::Incomplete,
        };
    }
}

/// Binary byte formatting used by human reports.
#[must_use]
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Render a compact human report. The JSON report remains authoritative.
#[must_use]
pub fn render_human(report: &CommandReport) -> String {
    let mut out = String::new();
    let command = match report.command {
        Command::Du => "du",
        Command::Gc => "gc",
        Command::Dedupe => "dedupe",
    };
    let mode = match report.mode {
        Mode::DryRun => "dry-run",
        Mode::Apply => "apply",
    };
    out.push_str(&format!("ferun {command} ({mode})\n"));
    if let Some(g4) = &report.g4 {
        if report.ordinary.is_some() {
            out.push_str(&format!(
                "status: {:?}; complete: {}\n",
                report.status, report.complete
            ));
        }
        out.push_str("G4 (filesystem-only):\n");
        out.push_str(&render_human(g4));
        out.push_str("Ordinary GC:\n");
        if let Some(ordinary) = &report.ordinary {
            out.push_str(&render_human(ordinary));
            return out;
        }
    }
    out.push_str(&format!(
        "status: {:?}; complete: {}\n",
        report.status, report.complete
    ));
    if let Some(refusal) = &report.refusal {
        out.push_str(&format!(
            "refused: {:?} {:?} for {}\n",
            refusal.operation,
            refusal.reason,
            refusal.target.display()
        ));
    }
    out.push_str(&format!(
        "known: {} in {} files; unresolved: {} in {} paths\n",
        human_bytes(report.totals.known.bytes),
        report.totals.known.items,
        human_bytes(report.totals.unresolved.bytes),
        report.totals.unresolved.items,
    ));
    if !report.categories.is_empty() {
        out.push_str("categories:\n");
        for (category, bucket) in &report.categories {
            out.push_str(&format!(
                "  {category:20} {} in {} files\n",
                human_bytes(bucket.bytes),
                bucket.items
            ));
        }
    }
    if let Some(recoverable) = &report.recoverable {
        out.push_str(&format!(
            "recoverable candidates (separate): {} across {} files; estimated reclaim {} in {} files\n",
            human_bytes(recoverable.candidate_bytes),
            recoverable.candidate_files,
            human_bytes(recoverable.reclaimable_bytes),
            recoverable.reclaimable_files,
        ));
    }
    if report.command != Command::Du {
        out.push_str(&format!(
            "planned: {} / {}; evicted: {} / {}; reclaimed (estimated): {} / {}; failed: {} / {}\n",
            report.totals.planned.items,
            human_bytes(report.totals.planned.bytes),
            report.totals.evicted.items,
            human_bytes(report.totals.evicted.bytes),
            report.totals.reclaimed.items,
            human_bytes(report.totals.reclaimed.bytes),
            report.totals.failed.items,
            human_bytes(report.totals.failed.bytes),
        ));
        out.push_str(&format!(
            "skipped: {} items / {}\n",
            report.totals.skipped.items,
            human_bytes(report.totals.skipped.bytes)
        ));
    }
    if !report.layouts.is_empty() {
        out.push_str("layouts:\n");
        for layout in &report.layouts {
            let stale = if layout.stale {
                ", stale=report-only"
            } else {
                ""
            };
            out.push_str(&format!(
                "  {} {} known={}{} ({} files, {})\n",
                layout.layout,
                layout.path.display(),
                layout.known,
                stale,
                layout.files,
                human_bytes(layout.bytes)
            ));
        }
    }
    let notable: Vec<&ItemReport> = report
        .items
        .iter()
        .filter(|item| item.status != "planned")
        .take(12)
        .collect();
    if !notable.is_empty() {
        out.push_str("operations:\n");
        for item in &notable {
            out.push_str(&format!(
                "  [{}] {} {} ({}){}\n",
                item.status,
                item.action,
                item.path.display(),
                human_bytes(item.bytes),
                item.reason
                    .as_deref()
                    .map(|reason| format!(" - {reason}"))
                    .unwrap_or_default()
            ));
        }
        if report.items.len() > notable.len() {
            out.push_str(&format!(
                "  ... {} more operation(s)\n",
                report.items.len() - notable.len()
            ));
        }
    }
    for error in &report.errors {
        out.push_str(&format!("error: {error}\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 되는_buckets_add_without_overflow() {
        let mut bucket = Bucket::default();
        bucket.add(10);
        bucket.add(u64::MAX);
        assert_eq!(bucket.bytes, u64::MAX);
        assert_eq!(bucket.items, 2);
    }

    #[test]
    fn report_serializes_versioned_schema_and_skips_empty_arrays() {
        let report = CommandReport::new(
            Command::Du,
            Mode::DryRun,
            vec![PathBuf::from("/t")],
            Vec::new(),
            ConfigSummary {
                idle_days: 7,
                stale_days: 30,
                min_file_size: 16384,
                audit: None,
            },
        );
        let value = serde_json::to_value(&report).unwrap();
        assert_eq!(value["schema"], REPORT_SCHEMA);
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["command"], "du");
        assert_eq!(value["mode"], "dry-run");
        assert_eq!(value["status"], "dry-run");
        assert!(value.get("files").is_none());
        assert!(value.get("unresolved").is_none());
    }

    #[test]
    fn human_bytes_is_binary() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(1024), "1.0 KiB");
        assert_eq!(human_bytes(1536), "1.5 KiB");
    }

    #[test]
    fn refusal_serializes_typed_reason_and_is_additive() {
        let mut report = CommandReport::new(
            Command::Dedupe,
            Mode::Apply,
            vec![PathBuf::from("/t")],
            Vec::new(),
            ConfigSummary {
                idle_days: 7,
                stale_days: 30,
                min_file_size: 16384,
                audit: None,
            },
        );
        report.refuse(
            Command::Dedupe,
            PathBuf::from("/t"),
            RefusalReason::ReportOnlyModernLayout,
            "complete locks are report-only",
        );
        let value = serde_json::to_value(&report).unwrap();
        assert_eq!(value["status"], "refused");
        assert_eq!(value["refusal"]["operation"], "dedupe");
        assert_eq!(value["refusal"]["reason"], "report-only-modern-layout");
        assert_eq!(value["refusal"]["target"], "/t");
        assert!(RefusalReason::ReportOnlyModernLayout.is_known_benign_pre_mutation());
        assert!(!RefusalReason::AuditUnavailable.is_known_benign_pre_mutation());
        assert!(!RefusalReason::Unknown.is_known_benign_pre_mutation());
    }

    #[test]
    fn partial_apply_never_reports_complete() {
        let mut report = CommandReport::new(
            Command::Gc,
            Mode::Apply,
            vec![],
            vec![],
            ConfigSummary {
                idle_days: 0,
                stale_days: 0,
                min_file_size: 16384,
                audit: None,
            },
        );
        report.mark_incomplete("unit failed");
        assert!(!report.complete);
        assert_eq!(report.status, RunStatus::Incomplete);
    }
}
