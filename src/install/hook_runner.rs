//! Hidden hook helper: choose a real donor for a new linked worktree and invoke
//! the existing `ferun seed` command with the pinned absolute Cargo.
//!
//! The generated `post-checkout` wrapper only detects a new linked Rust
//! worktree. This helper reads the owner-controlled inputs, proves the donor is
//! a registered worktree in the same repository with an existing Cargo target,
//! then re-executes the same Ferun binary as `seed`. No donor means the tree
//! stays cold; any seed failure is reported on stderr and never fails checkout.
//!
//! A caller may explicitly opt in to seed-space evidence by setting
//! `FERUN_HOOK_SEED_EVIDENCE` to a non-empty value. In that mode each
//! measurement first runs checked `/bin/sync`, then accepts only a bounded run
//! of identical `/bin/df -kP` used KiB readings from the expected mounted
//! device immediately before and after the real scoped seed, then emits one
//! stderr marker with the actual seed JSON. Interactive hooks are unchanged
//! when the opt-in is absent.

use super::inputs::{MaintenanceInputs, MaintenanceTarget, trusted_directory, trusted_path};
use serde::Serialize;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

/// Opt-in environment variable for the seed-space evidence marker.
pub const HOOK_SEED_EVIDENCE_ENV: &str = "FERUN_HOOK_SEED_EVIDENCE";
const HOOK_SEED_EVIDENCE_MARKER: &str = "FERUN_HOOK_SEED_EVIDENCE";
const HOOK_SEED_EVIDENCE_SCHEMA: &str = "ferun.hook.seed-evidence/v1";
const HOOK_SEED_EVIDENCE_DIAGNOSTIC_MARKER: &str = "FERUN_HOOK_SEED_EVIDENCE_DIAGNOSTIC";
const HOOK_SEED_EVIDENCE_DIAGNOSTIC_SCHEMA: &str = "ferun.hook.seed-evidence-diagnostic/v1";
/// Consecutive identical `/bin/df -kP` used KiB readings required to accept a
/// measurement burst.
const DF_STABLE_READS: usize = 3;
/// Maximum readings in one burst before the measurement is reported unstable.
const DF_MAX_READS: usize = 6;
/// Delay between consecutive readings in one burst.
const DF_SAMPLE_INTERVAL: Duration = Duration::from_millis(50);

#[cfg(target_os = "macos")]
const SEED_REPORT_SCHEMA: &str = crate::seed::entry::SEED_REPORT_SCHEMA;
#[cfg(not(target_os = "macos"))]
const SEED_REPORT_SCHEMA: &str = "ferun.seed/v1";

/// Hook seed outcome.
#[derive(Debug, Clone, Serialize)]
pub struct HookSeedReport {
    pub schema: &'static str,
    pub worktree: PathBuf,
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub donor: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cargo: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seed_exit: Option<i32>,
}

/// One `/bin/df -kP` reading for the expected mounted device.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DfReading {
    device: String,
    used_kib: u64,
}

/// One accepted bounded burst of `/bin/df -kP` readings.
///
/// `device` is the mounted device named by the first reading and required for
/// every later reading; it is intentionally not part of the evidence schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct DfSamples {
    #[serde(skip)]
    device: String,
    samples_used_kib: Vec<u64>,
    used_kib: u64,
    read_count: usize,
    drift_kib: u64,
}

impl DfSamples {
    fn from_readings(readings: &[DfReading]) -> Result<Self, String> {
        let first = readings
            .first()
            .ok_or_else(|| "/bin/df -kP produced no readings".to_owned())?;
        if readings
            .iter()
            .any(|reading| reading.device != first.device)
        {
            return Err("df readings name more than one mounted device".into());
        }
        if readings.len() < DF_STABLE_READS
            || !readings[readings.len() - DF_STABLE_READS..]
                .windows(2)
                .all(|pair| pair[0].used_kib == pair[1].used_kib)
        {
            return Err(format!(
                "df used KiB did not stay identical for {DF_STABLE_READS} consecutive reads"
            ));
        }
        let samples_used_kib: Vec<u64> = readings.iter().map(|reading| reading.used_kib).collect();
        let used_kib = readings.last().expect("readings are non-empty").used_kib;
        let max_used_kib = samples_used_kib
            .iter()
            .max()
            .expect("readings are non-empty");
        let min_used_kib = samples_used_kib
            .iter()
            .min()
            .expect("readings are non-empty");
        let drift_kib = max_used_kib - min_used_kib;
        Ok(Self {
            device: first.device.clone(),
            samples_used_kib,
            used_kib,
            read_count: readings.len(),
            drift_kib,
        })
    }
}

/// Exact stderr marker payload for one successful measured seed.
///
/// `before_df` and `after_df` each serialize exactly as
/// `{"samples_used_kib":[u64],"used_kib":u64,"read_count":usize,"drift_kib":u64}`;
/// `used_before_kib` and `used_after_kib` equal the matching `used_kib`.
#[derive(Debug, Serialize)]
struct HookSeedEvidence<'a> {
    schema: &'static str,
    worktree: &'a str,
    donor: &'a str,
    used_before_kib: u64,
    used_after_kib: u64,
    before_df: DfSamples,
    after_df: DfSamples,
    seed_exit_code: i32,
    /// Exact Cargo home the seed child metadata environment resolves.
    #[serde(skip_serializing_if = "Option::is_none")]
    effective_cargo_home: Option<&'a str>,
    seed: serde_json::Value,
}

/// Stderr diagnostic for an opted-in attempt that could not produce evidence.
#[derive(Debug, Serialize)]
struct HookSeedEvidenceDiagnostic<'a> {
    schema: &'static str,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    worktree: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    donor: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    seed_exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    effective_cargo_home: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<&'a str>,
}

/// Run the best-effort hook seed attempt.
pub fn run_hook_seed(
    inputs_path: &Path,
    worktree: &Path,
    pinned_cargo: Option<&Path>,
    no_local_reuse: bool,
) -> Result<HookSeedReport, String> {
    run_hook_seed_with(
        inputs_path,
        worktree,
        pinned_cargo,
        no_local_reuse,
        &Git::default(),
    )
}

fn run_hook_seed_with(
    inputs_path: &Path,
    worktree: &Path,
    pinned_cargo: Option<&Path>,
    no_local_reuse: bool,
    git: &Git<'_>,
) -> Result<HookSeedReport, String> {
    let worktree = trusted_directory(worktree).map_err(|error| error.to_string())?;
    if let Some(cargo) = pinned_cargo
        && (!cargo.is_absolute() || !cargo.is_file())
    {
        // A missing pinned toolchain is a cold, best-effort seed, never a
        // checkout failure and never an implicit PATH lookup.
        return Ok(report(&worktree, "cold", None, None, None));
    }
    if !worktree.join("Cargo.toml").is_file() {
        return Ok(report(&worktree, "not-rust", None, None, None));
    }
    let (common, linked) = repository_root(git, &worktree)?;
    if !linked {
        return Ok(report(&worktree, "not-linked", None, None, None));
    }

    let inputs = MaintenanceInputs::load(inputs_path).map_err(|error| error.to_string())?;
    if inputs_path.starts_with(&worktree)
        || trusted_path(inputs_path, false)
            .map_err(|error| error.to_string())?
            .starts_with(&worktree)
        || inputs
            .targets
            .iter()
            .any(|target| target.audit.starts_with(&worktree))
    {
        return Err(
            "maintenance inputs and audits must also be outside the recipient worktree".into(),
        );
    }
    let Some(donor) = eligible_donor(git, &inputs, &worktree, &common) else {
        return Ok(report(&worktree, "cold", None, None, None));
    };

    let cargo = pinned_cargo.unwrap_or(&donor.cargo);
    let evidence = evidence_requested();
    let executable = std::env::current_exe()
        .map_err(|error| format!("cannot resolve the running ferun executable: {error}"))?;
    let mut command = Command::new(&executable);
    for key in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_PREFIX",
    ] {
        command.env_remove(key);
    }
    command
        .arg("seed")
        .arg(&worktree)
        .arg("--donor")
        .arg(&donor.worktree)
        .arg("--cargo")
        .arg(cargo)
        .arg("--json")
        .stdin(Stdio::null())
        .stdout(if evidence {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(Stdio::piped());
    if !no_local_reuse {
        // Member reuse is an explicit opt-in; the default child seed is cold.
        command.arg("--reuse-members");
    }
    // Resolve the exact Cargo home this seed child will use before spawn. Only
    // the evidence request observes it; default hook behavior is unchanged.
    let effective_cargo_home = evidence
        .then(|| seed_child_effective_cargo_home(&command))
        .flatten();
    let effective_cargo_home_text = effective_cargo_home.as_deref().and_then(Path::to_str);
    // The recipient is already checked out. Before each burst, flush writes and
    // accept only a bounded run of identical df readings from the expected
    // mounted device, so the host can subtract only seed work, never the
    // worktree commit itself or an unstable reading.
    let before_df = evidence.then(|| measured_df_samples(&worktree));
    let output = command
        .output()
        .map_err(|error| format!("cannot run ferun seed: {error}"))?;
    let after_df = evidence.then(|| measured_df_samples(&worktree));
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        eprintln!(
            "ferun: donor seed from {} failed: {}",
            donor.worktree.display(),
            stderr.trim()
        );
        if evidence {
            emit_evidence_diagnostic(
                "seed-failed",
                &worktree,
                Some(&donor.worktree),
                output.status.code(),
                effective_cargo_home_text,
                "ferun seed exited without successful evidence",
            );
        }
        return Ok(report(
            &worktree,
            "seed-failed",
            Some(donor.worktree.clone()),
            Some(cargo.to_path_buf()),
            output.status.code(),
        ));
    }
    if evidence {
        emit_measured_evidence(
            &worktree,
            &donor.worktree,
            before_df,
            after_df,
            output.status.code().unwrap_or(0),
            effective_cargo_home_text,
            &output.stdout,
        );
    }
    Ok(report(
        &worktree,
        "seeded",
        Some(donor.worktree.clone()),
        Some(cargo.to_path_buf()),
        Some(0),
    ))
}

/// Resolve Cargo home from the exact environment changes on the seed child.
///
/// The child inherits the hook process environment except for the explicit
/// `env_remove` entries above. Relative `CARGO_HOME` or platform-home values are
/// joined to the child's initial working directory, matching Cargo's own
/// resolution.
fn seed_child_effective_cargo_home(command: &Command) -> Option<PathBuf> {
    let explicit: Vec<(&OsStr, Option<&OsStr>)> = command.get_envs().collect();
    let child_value = |key: &str| -> Option<OsString> {
        if let Some((_, value)) = explicit
            .iter()
            .rev()
            .find(|(name, _)| *name == OsStr::new(key))
        {
            return value.map(OsStr::to_os_string);
        }
        std::env::var_os(key)
    };
    let cwd = command
        .get_current_dir()
        .map(Path::to_path_buf)
        .or_else(|| std::env::current_dir().ok())?;
    crate::cargo_scope::effective_cargo_home_from(child_value, &cwd)
}

fn eligible_donor<'a>(
    git: &Git<'_>,
    inputs: &'a MaintenanceInputs,
    worktree: &Path,
    common: &Path,
) -> Option<&'a MaintenanceTarget> {
    inputs.targets.iter().find(|target| {
        if target.worktree.starts_with(worktree)
            || worktree.starts_with(&target.worktree)
            || target.target != target.worktree.join("target")
            || !trusted_directory(&target.target).is_ok_and(|path| path == target.target)
            || !target.cargo.is_file()
            || !target.target.join("CACHEDIR.TAG").is_file()
        {
            return false;
        }
        repository_root(git, &target.worktree).is_ok_and(|(donor_common, _)| donor_common == common)
    })
}

fn report(
    worktree: &Path,
    status: &'static str,
    donor: Option<PathBuf>,
    cargo: Option<PathBuf>,
    seed_exit: Option<i32>,
) -> HookSeedReport {
    HookSeedReport {
        schema: "ferun.hook-seed/v1",
        worktree: worktree.to_path_buf(),
        status,
        donor,
        cargo,
        seed_exit,
    }
}

fn evidence_requested() -> bool {
    std::env::var_os(HOOK_SEED_EVIDENCE_ENV).is_some_and(|value| !value.is_empty())
}

/// Run `/bin/sync` and reject any failure before a measurement burst.
fn checked_sync() -> Result<(), String> {
    let output = Command::new("/bin/sync")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|error| format!("cannot run /bin/sync: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "/bin/sync failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

/// Checked sync followed by one bounded stable `/bin/df -kP` burst.
fn measured_df_samples(path: &Path) -> Result<DfSamples, String> {
    measured_df_samples_with(path, checked_sync, df_reading)
}

fn measured_df_samples_with(
    path: &Path,
    sync: impl FnOnce() -> Result<(), String>,
    read: impl FnMut(&Path) -> Result<DfReading, String>,
) -> Result<DfSamples, String> {
    sync()?;
    sample_stable_df(path, read)
}

/// Sample at a short interval until a bounded run of identical used KiB values
/// is observed on the expected mounted device. Differences are never averaged,
/// minimized, or tolerated: no stable run within the bound is an error.
fn sample_stable_df(
    path: &Path,
    mut read: impl FnMut(&Path) -> Result<DfReading, String>,
) -> Result<DfSamples, String> {
    let mut readings: Vec<DfReading> = Vec::with_capacity(DF_MAX_READS);
    let mut expected_device: Option<String> = None;
    for attempt in 0..DF_MAX_READS {
        if attempt > 0 {
            std::thread::sleep(DF_SAMPLE_INTERVAL);
        }
        let reading = read(path)?;
        match &expected_device {
            Some(device) if reading.device != *device => {
                return Err(format!(
                    "df reported mounted device {} instead of expected mounted device {} for {}",
                    reading.device,
                    device,
                    path.display()
                ));
            }
            Some(_) => {}
            None => expected_device = Some(reading.device.clone()),
        }
        readings.push(reading);
        if readings.len() >= DF_STABLE_READS
            && readings[readings.len() - DF_STABLE_READS..]
                .windows(2)
                .all(|pair| pair[0].used_kib == pair[1].used_kib)
        {
            return DfSamples::from_readings(&readings);
        }
    }
    Err(format!(
        "df used KiB did not stay identical for {DF_STABLE_READS} consecutive reads on {} within {DF_MAX_READS} reads: {:?}",
        path.display(),
        readings
            .iter()
            .map(|reading| reading.used_kib)
            .collect::<Vec<_>>()
    ))
}

/// Exact `/bin/df -kP` used KiB and mounted device for `path`.
fn df_reading(path: &Path) -> Result<DfReading, String> {
    let output = Command::new("/bin/df")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .args(["-kP"])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|error| format!("cannot run /bin/df -kP: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "/bin/df -kP failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let stdout = std::str::from_utf8(&output.stdout)
        .map_err(|error| format!("/bin/df -kP output is not UTF-8: {error}"))?;
    parse_df_reading(stdout)
}

/// Parse the `Filesystem` and `Used` columns of the last `/bin/df -kP` line.
fn parse_df_reading(stdout: &str) -> Result<DfReading, String> {
    let line = stdout
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .ok_or_else(|| "/bin/df -kP produced no filesystem line".to_owned())?;
    let fields: Vec<&str> = line.split_whitespace().collect();
    // POSIX -P has one line per filesystem: Filesystem, 1024-blocks, Used,
    // Available, Capacity, Mounted-on. The mount path may contain spaces, so
    // only the fixed left-hand columns are indexed.
    if fields.len() < 6 {
        return Err(format!(
            "/bin/df -kP did not report the used KiB column: {}",
            line.trim()
        ));
    }
    let used_kib = fields[2].parse::<u64>().map_err(|_| {
        format!(
            "/bin/df -kP used column is not an integer: {} (observed line: {})",
            fields[2],
            line.trim()
        )
    })?;
    Ok(DfReading {
        device: fields[0].to_owned(),
        used_kib,
    })
}

/// Both measurement bursts must describe the same expected mounted device.
fn same_measured_device(before: &DfSamples, after: &DfSamples) -> Result<(), String> {
    if before.device == after.device {
        return Ok(());
    }
    Err(format!(
        "df mounted device changed between before and after: {} vs {}",
        before.device, after.device
    ))
}

fn emit_measured_evidence(
    worktree: &Path,
    donor: &Path,
    before_df: Option<Result<DfSamples, String>>,
    after_df: Option<Result<DfSamples, String>>,
    seed_exit_code: i32,
    effective_cargo_home: Option<&str>,
    seed_stdout: &[u8],
) {
    let (before_df, after_df) = match (before_df, after_df) {
        (Some(Ok(before)), Some(Ok(after))) => (before, after),
        (Some(Err(error)), _) | (_, Some(Err(error))) => {
            emit_evidence_diagnostic(
                "df-unavailable",
                worktree,
                Some(donor),
                Some(0),
                effective_cargo_home,
                &error,
            );
            return;
        }
        _ => {
            emit_evidence_diagnostic(
                "measurement-missing",
                worktree,
                Some(donor),
                Some(0),
                effective_cargo_home,
                "df measurements were not collected",
            );
            return;
        }
    };
    if let Err(error) = same_measured_device(&before_df, &after_df) {
        emit_evidence_diagnostic(
            "df-unavailable",
            worktree,
            Some(donor),
            Some(0),
            effective_cargo_home,
            &error,
        );
        return;
    }
    let seed = match validate_seed_report(seed_stdout, worktree, donor) {
        Ok(seed) => seed,
        Err(error) => {
            emit_evidence_diagnostic(
                "seed-json-invalid",
                worktree,
                Some(donor),
                Some(0),
                effective_cargo_home,
                &error,
            );
            return;
        }
    };
    match seed_evidence_line(
        worktree,
        donor,
        before_df,
        after_df,
        seed_exit_code,
        effective_cargo_home,
        seed,
    ) {
        Ok(line) => eprintln!("{line}"),
        Err(error) => emit_evidence_diagnostic(
            "serialization-failed",
            worktree,
            Some(donor),
            Some(0),
            effective_cargo_home,
            &error,
        ),
    }
}

/// Validate the actual seed JSON against the compiled report contract and the
/// paths this hook scoped for the invocation.
fn validate_seed_report(
    stdout: &[u8],
    worktree: &Path,
    donor: &Path,
) -> Result<serde_json::Value, String> {
    let text = std::str::from_utf8(stdout)
        .map_err(|error| format!("ferun seed JSON is not UTF-8: {error}"))?;
    let seed: serde_json::Value = serde_json::from_str(text)
        .map_err(|error| format!("ferun seed did not emit JSON: {error}"))?;
    let object = seed
        .as_object()
        .ok_or_else(|| "ferun seed JSON is not an object".to_owned())?;
    if object.get("schema").and_then(serde_json::Value::as_str) != Some(SEED_REPORT_SCHEMA) {
        return Err("ferun seed JSON has an unexpected schema".into());
    }
    if object.get("complete").and_then(serde_json::Value::as_bool) != Some(true) {
        return Err("ferun seed JSON does not report a complete seed".into());
    }
    let destination = object
        .get("destination_worktree")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "ferun seed JSON omits destination_worktree".to_owned())?;
    if Path::new(destination) != worktree {
        return Err("ferun seed JSON destination does not match the recipient".into());
    }
    let reported_donor = object
        .get("donor_worktree")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "ferun seed JSON omits donor_worktree".to_owned())?;
    if Path::new(reported_donor) != donor {
        return Err("ferun seed JSON donor does not match the selected donor".into());
    }
    Ok(seed)
}

fn seed_evidence_line(
    worktree: &Path,
    donor: &Path,
    before_df: DfSamples,
    after_df: DfSamples,
    seed_exit_code: i32,
    effective_cargo_home: Option<&str>,
    seed: serde_json::Value,
) -> Result<String, String> {
    let used_before_kib = before_df.used_kib;
    let used_after_kib = after_df.used_kib;
    let evidence = HookSeedEvidence {
        schema: HOOK_SEED_EVIDENCE_SCHEMA,
        worktree: worktree
            .to_str()
            .ok_or_else(|| "recipient path is not UTF-8".to_owned())?,
        donor: donor
            .to_str()
            .ok_or_else(|| "donor path is not UTF-8".to_owned())?,
        used_before_kib,
        used_after_kib,
        before_df,
        after_df,
        seed_exit_code,
        effective_cargo_home,
        seed,
    };
    let json = serde_json::to_string(&evidence)
        .map_err(|error| format!("cannot serialize hook seed evidence: {error}"))?;
    Ok(format!("{HOOK_SEED_EVIDENCE_MARKER} {json}"))
}

fn emit_evidence_diagnostic(
    status: &'static str,
    worktree: &Path,
    donor: Option<&Path>,
    seed_exit_code: Option<i32>,
    effective_cargo_home: Option<&str>,
    detail: &str,
) {
    let diagnostic = HookSeedEvidenceDiagnostic {
        schema: HOOK_SEED_EVIDENCE_DIAGNOSTIC_SCHEMA,
        status,
        worktree: worktree.to_str(),
        donor: donor.and_then(Path::to_str),
        seed_exit_code,
        effective_cargo_home,
        detail: Some(detail),
    };
    match serde_json::to_string(&diagnostic) {
        Ok(json) => eprintln!("{HOOK_SEED_EVIDENCE_DIAGNOSTIC_MARKER} {json}"),
        Err(_) => eprintln!(
            "{HOOK_SEED_EVIDENCE_DIAGNOSTIC_MARKER} {{\"schema\":\"{HOOK_SEED_EVIDENCE_DIAGNOSTIC_SCHEMA}\",\"status\":\"serialization-failed\"}}"
        ),
    }
}

#[derive(Default)]
struct Git<'a> {
    home: Option<&'a Path>,
    global: Option<&'a Path>,
}

impl Git<'_> {
    fn command(&self, worktree: &Path) -> Command {
        let mut command = Command::new("/usr/bin/git");
        command
            .env_clear()
            .current_dir(worktree)
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .env(
                "GIT_CONFIG_GLOBAL",
                self.global.unwrap_or(Path::new("/dev/null")),
            )
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TEMPLATE_DIR", "")
            .args(["-c", "core.hooksPath=/dev/null"]);
        if let Some(home) = self.home {
            command
                .env("HOME", home)
                .env("XDG_CONFIG_HOME", home.join(".config"));
        }
        command
    }
}

fn repository_root(git: &Git<'_>, worktree: &Path) -> Result<(PathBuf, bool), String> {
    if trusted_directory(worktree).as_deref().ok() != Some(worktree) {
        return Err("the Git worktree is not a trusted canonical directory".into());
    }
    let dot_git = worktree.join(".git");
    if dot_git.is_dir() {
        if trusted_directory(&dot_git).as_deref().ok() != Some(dot_git.as_path()) {
            return Err("the .git directory is not trusted".into());
        }
    } else {
        trusted_path(&dot_git, false).map_err(|error| error.to_string())?;
    }
    let top = resolve_git_path(git, worktree, &["rev-parse", "--show-toplevel"])?;
    let common = resolve_git_path(git, worktree, &["rev-parse", "--git-common-dir"])?;
    let git_dir = resolve_git_path(git, worktree, &["rev-parse", "--git-dir"])?;
    if top != worktree {
        return Err("the requested directory is not the exact Git worktree root".into());
    }
    if git_dir == common && git_dir == dot_git {
        return Ok((common, false));
    }
    let backlink = git_dir.join("gitdir");
    if git_dir.parent() != Some(common.join("worktrees").as_path()) {
        return Err(
            "the linked worktree is not registered beneath the common Git directory".into(),
        );
    }
    let (_, bytes) =
        super::inputs::read_owned_file(&backlink, 16 * 1024).map_err(|error| error.to_string())?;
    let backlink = std::str::from_utf8(&bytes).map_err(|error| error.to_string())?;
    if Path::new(backlink.strip_suffix('\n').unwrap_or(backlink)) != dot_git {
        return Err(
            "the linked worktree Git backlink does not identify this exact recipient/donor".into(),
        );
    }
    Ok((common, true))
}

fn resolve_git_path(git: &Git<'_>, worktree: &Path, args: &[&str]) -> Result<PathBuf, String> {
    let output = git
        .command(worktree)
        .arg(args[0])
        .arg("--path-format=absolute")
        .args(&args[1..])
        .output()
        .map_err(|error| format!("cannot run git {}: {error}", args.join(" ")))?;
    if !output.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let text = std::str::from_utf8(&output.stdout).map_err(|error| error.to_string())?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    if text.is_empty() {
        return Err(format!("git {} returned an empty path", args.join(" ")));
    }
    let path = PathBuf::from(text);
    let resolved = if path.is_absolute() {
        path
    } else {
        worktree.join(path)
    };
    trusted_directory(&resolved).map_err(|error| error.to_string())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;

    const HOSTED_DF_MACOS: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/hosted-output/macos-26.6.1/df-kp-apfs.txt"
    ));

    #[cfg(unix)]
    fn fixture_git(root: &Path) -> (PathBuf, PathBuf) {
        let home = root.join("home");
        fs::create_dir(&home).unwrap();
        let global = root.join("gitconfig");
        fs::write(&global, "").unwrap();
        (home, global)
    }

    #[cfg(unix)]
    #[test]
    fn a_non_rust_tree_is_cold_without_reading_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let worktree = fs::canonicalize(dir.path()).unwrap();
        let report = run_hook_seed(
            &dir.path().join("missing-inputs.json"),
            &worktree,
            None,
            false,
        )
        .unwrap();
        assert_eq!(report.status, "not-rust");
        assert!(report.donor.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn only_a_same_repository_target_with_a_cargo_target_is_a_donor() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let repo = root.join("repo");
        fs::create_dir_all(&repo).unwrap();
        let (home, gitconfig) = fixture_git(&root);
        let profile = Git {
            home: Some(&home),
            global: Some(&gitconfig),
        };
        let git = |cwd: &Path, args: &[&str]| {
            let output = profile.command(cwd).args(args).output().unwrap();
            assert!(output.status.success(), "{output:?}");
        };
        git(&repo, &["init", "-q", "-b", "main"]);
        git(&repo, &["config", "user.name", "Test"]);
        git(&repo, &["config", "user.email", "test@example.invalid"]);
        fs::write(repo.join("Cargo.toml"), "[package]\nname = \"fixture\"\n").unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-q", "-m", "test(fixture): baseline"]);
        let donor = root.join("donor");
        git(
            &repo,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "fixture-donor",
                donor.to_str().unwrap(),
                "main",
            ],
        );
        let destination = root.join("destination");
        git(
            &repo,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "fixture-destination",
                destination.to_str().unwrap(),
                "main",
            ],
        );
        let destination = fs::canonicalize(destination).unwrap();
        let donor = fs::canonicalize(donor).unwrap();
        let (common, linked) = repository_root(&profile, &destination).unwrap();
        assert!(linked);
        assert_eq!(common, repository_root(&profile, &donor).unwrap().0);

        let imposter = root.join("imposter");
        fs::create_dir(&imposter).unwrap();
        fs::copy(destination.join(".git"), imposter.join(".git")).unwrap();
        assert!(
            repository_root(&profile, &imposter)
                .unwrap_err()
                .contains("backlink")
        );

        let target = donor.join("target");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), b"tag").unwrap();
        let cargo = root.join("cargo");
        fs::write(&cargo, "#!/bin/sh\n").unwrap();
        let inputs = MaintenanceInputs {
            schema: super::super::inputs::SCHEMA.to_owned(),
            targets: vec![
                MaintenanceTarget {
                    worktree: destination.clone(),
                    target: destination.join("target"),
                    cargo: cargo.clone(),
                    audit: root.join("audit.jsonl"),
                },
                MaintenanceTarget {
                    worktree: donor.clone(),
                    target: target.clone(),
                    cargo: cargo.clone(),
                    audit: root.join("audit.jsonl"),
                },
            ],
        };
        let selected = eligible_donor(&profile, &inputs, &destination, &common).unwrap();
        assert_eq!(selected.worktree, donor);

        // A target with no Cargo target directory is not eligible.
        fs::remove_file(target.join("CACHEDIR.TAG")).unwrap();
        assert!(eligible_donor(&profile, &inputs, &destination, &common).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn the_primary_worktree_is_not_linked_and_stays_cold() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let worktree = dir.path().join("repo");
        fs::create_dir_all(&worktree).unwrap();
        let (home, gitconfig) = fixture_git(dir.path());
        let profile = Git {
            home: Some(&home),
            global: Some(&gitconfig),
        };
        // A fixture global config must be selected, but still cannot supply a hook.
        fs::write(
            home.join(".gitconfig"),
            "[fixture]\n\tsentinel = personal\n",
        )
        .unwrap();
        fs::write(&gitconfig, "[fixture]\n\tsentinel = isolated\n").unwrap();
        let value = profile
            .command(&worktree)
            .args(["config", "--get", "fixture.sentinel"])
            .output()
            .unwrap();
        assert_eq!(value.stdout, b"isolated\n");
        let status = profile
            .command(&worktree)
            .args(["init", "-q"])
            .status()
            .unwrap();
        assert!(status.success());
        assert!(!worktree.join(".git/hooks/pre-commit.sample").exists());
        let mut file = fs::File::create(worktree.join("Cargo.toml")).unwrap();
        file.write_all(b"[package]\nname = \"fixture\"\n").unwrap();

        let report = run_hook_seed_with(
            &dir.path().join("missing-inputs.json"),
            &worktree,
            None,
            true,
            &profile,
        )
        .unwrap();
        assert_eq!(report.status, "not-linked");
        assert!(report.donor.is_none());
        assert!(report.cargo.is_none());
    }

    #[test]
    fn df_parser_uses_the_third_column_and_device_of_the_last_filesystem_line() {
        let stdout = "Filesystem 1024-blocks Used Available Capacity Mounted on\n\
                      /dev/disk3s1s1 970000000 100000000 870000000 11% /\n";
        let reading = parse_df_reading(stdout).unwrap();
        assert_eq!(reading.device, "/dev/disk3s1s1");
        assert_eq!(reading.used_kib, 100_000_000);

        // A trailing blank line is not a filesystem line.
        assert_eq!(parse_df_reading(&format!("{stdout}\n")).unwrap(), reading);

        // The mount path may contain spaces; the fixed left columns still win.
        let reading = parse_df_reading(
            "Filesystem 1024-blocks Used Available Capacity Mounted on\n\
                 /dev/disk9 8 7 1 88% /Volumes/Recipient Space\n",
        )
        .unwrap();
        assert_eq!(reading.device, "/dev/disk9");
        assert_eq!(reading.used_kib, 7);
    }

    #[test]
    fn df_parser_handles_boundary_values_and_rejects_short_or_non_numeric_lines() {
        assert_eq!(
            parse_df_reading(
                "Filesystem 1024-blocks Used Available Capacity Mounted on\n\
                 /dev/disk1 0 0 0 100% /r\n"
            )
            .unwrap()
            .used_kib,
            0
        );
        assert_eq!(
            parse_df_reading(
                "Filesystem 1024-blocks Used Available Capacity Mounted on\n\
                 /dev/disk1 18446744073709551615 18446744073709551615 0 100% /r\n"
            )
            .unwrap()
            .used_kib,
            u64::MAX
        );
        assert!(
            parse_df_reading("Filesystem 1024-blocks Used Available Capacity Mounted on\n")
                .is_err()
        );
        assert!(
            parse_df_reading("/dev/disk1 1 2 3 4%\n").is_err(),
            "a line with no mount column is not a POSIX -P record"
        );
        assert!(
            parse_df_reading("/dev/disk1 1 not-a-number 3 4% /r\n").is_err(),
            "the used column must be an integer"
        );
    }

    #[test]
    fn df_parser_accepts_actual_hosted_macos_output() {
        let reading = parse_df_reading(HOSTED_DF_MACOS).unwrap_or_else(|error| {
            panic!(
                "actual hosted macOS df output failed to parse: {error}\nobserved output:\n{HOSTED_DF_MACOS}"
            )
        });
        assert_eq!(
            reading.device, "/dev/disk3s1",
            "observed output:\n{HOSTED_DF_MACOS}"
        );
        assert_eq!(
            reading.used_kib, 3292,
            "observed output:\n{HOSTED_DF_MACOS}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn df_parser_accepts_actual_hosted_linux_output() {
        if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true") {
            eprintln!("skipping: set GITHUB_ACTIONS=true to run the hosted Linux df probe");
            return;
        }
        let output = Command::new("/bin/df")
            .args(["-kP", "/"])
            .output()
            .expect("run /bin/df -kP on the hosted Linux root");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "/bin/df -kP failed with {}\nstdout:\n{stdout}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        let reading = parse_df_reading(&stdout).unwrap_or_else(|error| {
            panic!(
                "actual hosted Linux df output failed to parse: {error}\nobserved output:\n{stdout}"
            )
        });
        assert!(!reading.device.is_empty(), "observed output:\n{stdout}");
        assert!(reading.used_kib > 0, "observed output:\n{stdout}");
    }

    #[test]
    fn git_rev_parse_path_parser_accepts_actual_git_output() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let (home, global) = fixture_git(&root);
        let git = Git {
            home: Some(&home),
            global: Some(&global),
        };
        let status = git.command(&root).args(["init", "-q"]).status().unwrap();
        assert!(status.success(), "git init failed with {status}");
        let top = resolve_git_path(&git, &root, &["rev-parse", "--show-toplevel"]).unwrap_or_else(
            |error| panic!("actual git rev-parse --show-toplevel output was not accepted: {error}"),
        );
        assert_eq!(top, root);
        let common = resolve_git_path(&git, &root, &["rev-parse", "--git-common-dir"])
            .unwrap_or_else(|error| {
                panic!("actual git rev-parse --git-common-dir failed: {error}")
            });
        assert_eq!(common, root.join(".git"));
    }

    #[test]
    fn seed_report_validation_requires_the_actual_contract_and_scoped_paths() {
        let recipient = Path::new("/recipient");
        let donor = Path::new("/donor");
        let valid = serde_json::json!({
            "schema": SEED_REPORT_SCHEMA,
            "complete": true,
            "destination_worktree": "/recipient",
            "donor_worktree": "/donor",
        });
        let bytes = serde_json::to_vec(&valid).unwrap();
        assert_eq!(
            validate_seed_report(&bytes, recipient, donor).unwrap()["schema"],
            SEED_REPORT_SCHEMA
        );

        let mut wrong_schema = valid.clone();
        wrong_schema["schema"] = serde_json::json!("ferun.seed/other");
        assert!(
            validate_seed_report(
                &serde_json::to_vec(&wrong_schema).unwrap(),
                recipient,
                donor
            )
            .is_err()
        );

        let mut incomplete = valid.clone();
        incomplete["complete"] = serde_json::json!(false);
        assert!(
            validate_seed_report(&serde_json::to_vec(&incomplete).unwrap(), recipient, donor)
                .is_err()
        );

        let mut wrong_recipient = valid.clone();
        wrong_recipient["destination_worktree"] = serde_json::json!("/other");
        assert!(
            validate_seed_report(
                &serde_json::to_vec(&wrong_recipient).unwrap(),
                recipient,
                donor
            )
            .is_err()
        );

        let mut wrong_donor = valid;
        wrong_donor["donor_worktree"] = serde_json::json!("/other");
        assert!(
            validate_seed_report(&serde_json::to_vec(&wrong_donor).unwrap(), recipient, donor)
                .is_err()
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn seed_schema_constant_is_the_compiled_seed_report_source() {
        assert_eq!(SEED_REPORT_SCHEMA, crate::seed::entry::SEED_REPORT_SCHEMA);
    }

    fn samples(device: &str, values: &[u64]) -> DfSamples {
        let readings: Vec<DfReading> = values
            .iter()
            .map(|used_kib| DfReading {
                device: device.to_owned(),
                used_kib: *used_kib,
            })
            .collect();
        DfSamples::from_readings(&readings).unwrap()
    }

    #[test]
    fn evidence_line_matches_scalars_to_exact_before_and_after_df_objects() {
        let seed = serde_json::json!({
            "schema": SEED_REPORT_SCHEMA,
            "complete": true,
            "destination_worktree": "/recipient",
            "donor_worktree": "/donor",
        });
        let line = seed_evidence_line(
            Path::new("/recipient"),
            Path::new("/donor"),
            samples("/dev/disk9", &[0, 0, 0]),
            samples("/dev/disk9", &[u64::MAX, u64::MAX, u64::MAX]),
            0,
            Some("/exact/cargo-home"),
            seed,
        )
        .unwrap();
        assert!(line.starts_with("FERUN_HOOK_SEED_EVIDENCE "));
        assert!(
            !line.contains('\n'),
            "the marker must stay on one stderr line"
        );
        let json = line.strip_prefix("FERUN_HOOK_SEED_EVIDENCE ").unwrap();
        let value: serde_json::Value = serde_json::from_str(json).unwrap();
        assert_eq!(value["schema"], "ferun.hook.seed-evidence/v1");
        assert_eq!(value["worktree"], "/recipient");
        assert_eq!(value["donor"], "/donor");
        assert_eq!(value["used_before_kib"], value["before_df"]["used_kib"]);
        assert_eq!(value["used_after_kib"], value["after_df"]["used_kib"]);
        assert_eq!(value["used_before_kib"].as_u64(), Some(0));
        assert_eq!(value["used_after_kib"].as_u64(), Some(u64::MAX));
        assert_eq!(
            value["before_df"],
            serde_json::json!({
                "samples_used_kib": [0, 0, 0],
                "used_kib": 0,
                "read_count": 3,
                "drift_kib": 0,
            })
        );
        assert_eq!(
            value["after_df"],
            serde_json::json!({
                "samples_used_kib": [u64::MAX, u64::MAX, u64::MAX],
                "used_kib": u64::MAX,
                "read_count": 3,
                "drift_kib": 0,
            })
        );
        assert_eq!(value["seed_exit_code"].as_i64(), Some(0));
        assert_eq!(value["effective_cargo_home"], "/exact/cargo-home");
        assert_eq!(value["seed"]["schema"], SEED_REPORT_SCHEMA);
        assert_eq!(value["seed"]["destination_worktree"], "/recipient");
    }

    #[test]
    fn stable_sampling_accepts_only_a_bounded_identical_run_on_one_device() {
        use std::cell::Cell;
        let readings = [
            DfReading {
                device: "/dev/disk9".into(),
                used_kib: 100,
            },
            DfReading {
                device: "/dev/disk9".into(),
                used_kib: 101,
            },
            DfReading {
                device: "/dev/disk9".into(),
                used_kib: 101,
            },
            DfReading {
                device: "/dev/disk9".into(),
                used_kib: 101,
            },
        ];
        let reads = Cell::new(0);
        let samples = sample_stable_df(Path::new("/recipient"), |_| {
            reads.set(reads.get() + 1);
            Ok(readings[reads.get() - 1].clone())
        })
        .unwrap();
        assert_eq!(reads.get(), 4);
        assert_eq!(samples.device, "/dev/disk9");
        assert_eq!(samples.samples_used_kib, [100, 101, 101, 101]);
        assert_eq!(samples.used_kib, 101);
        assert_eq!(samples.read_count, 4);
        assert_eq!(samples.drift_kib, 1);
    }

    #[test]
    fn stable_sampling_rejects_a_bounded_unstable_burst_without_min_or_average() {
        use std::cell::Cell;
        let values = [100, 101, 100, 101, 100, 101];
        let reads = Cell::new(0);
        let error = sample_stable_df(Path::new("/recipient"), |_| {
            let used_kib = values[reads.get()];
            reads.set(reads.get() + 1);
            Ok(DfReading {
                device: "/dev/disk9".into(),
                used_kib,
            })
        })
        .unwrap_err();
        assert_eq!(reads.get(), DF_MAX_READS);
        assert!(error.contains("did not stay identical"));
        assert!(error.contains("within 6 reads"));
    }

    #[test]
    fn stable_sampling_rejects_a_changed_mounted_device() {
        use std::cell::Cell;
        let readings = [
            DfReading {
                device: "/dev/disk9".into(),
                used_kib: 100,
            },
            DfReading {
                device: "/dev/disk10".into(),
                used_kib: 100,
            },
        ];
        let reads = Cell::new(0);
        let error = sample_stable_df(Path::new("/recipient"), |_| {
            reads.set(reads.get() + 1);
            Ok(readings[reads.get() - 1].clone())
        })
        .unwrap_err();
        assert_eq!(reads.get(), 2);
        assert!(error.contains("expected mounted device /dev/disk9"));
    }

    #[test]
    fn before_and_after_measurements_require_the_same_mounted_device() {
        let before = samples("/dev/disk9", &[1, 1, 1]);
        assert!(same_measured_device(&before, &samples("/dev/disk9", &[9, 9, 9])).is_ok());
        let error = same_measured_device(&before, &samples("/dev/disk10", &[1, 1, 1])).unwrap_err();
        assert!(error.contains("/dev/disk9"));
        assert!(error.contains("/dev/disk10"));
    }

    #[test]
    fn checked_sync_runs_before_the_first_read_and_reports_its_failure() {
        use std::cell::Cell;
        // Fake sync: unit tests must never execute a real /bin/sync.
        let synced = Cell::new(false);
        let read = Cell::new(false);
        let error = measured_df_samples_with(
            Path::new("/recipient"),
            || {
                synced.set(true);
                Err("checked sync failed".to_owned())
            },
            |_| {
                read.set(true);
                Ok(DfReading {
                    device: "/dev/disk9".into(),
                    used_kib: 1,
                })
            },
        )
        .unwrap_err();
        assert!(synced.get());
        assert!(!read.get());
        assert_eq!(error, "checked sync failed");
    }

    #[test]
    fn read_failure_produces_no_measurement_value() {
        let error = measured_df_samples_with(
            Path::new("/recipient"),
            || Ok(()),
            |_| Err("df read failed".to_owned()),
        )
        .unwrap_err();
        assert_eq!(error, "df read failed");
    }

    #[test]
    fn checked_sync_precedes_every_stable_measurement_burst() {
        use std::cell::RefCell;
        let events = RefCell::new(Vec::new());
        let values = [7, 7, 7];
        let samples = measured_df_samples_with(
            Path::new("/recipient"),
            || {
                events.borrow_mut().push("sync");
                Ok(())
            },
            |_| {
                events.borrow_mut().push("read");
                let used_kib = values[events.borrow().len() - 2];
                Ok(DfReading {
                    device: "/dev/disk9".into(),
                    used_kib,
                })
            },
        )
        .unwrap();
        assert_eq!(*events.borrow(), ["sync", "read", "read", "read"]);
        assert_eq!(samples.used_kib, 7);
        assert_eq!(samples.read_count, 3);
    }
}

#[cfg(test)]
mod home_tests {
    use super::*;
    use std::fs;

    fn resolve_home(
        cargo_home: Option<&OsStr>,
        home: Option<&OsStr>,
        cwd: &Path,
    ) -> Option<PathBuf> {
        crate::cargo_scope::effective_cargo_home_from(
            |key| match key {
                "CARGO_HOME" => cargo_home.map(OsStr::to_os_string),
                "HOME" | "USERPROFILE" => home.map(OsStr::to_os_string),
                _ => None,
            },
            cwd,
        )
    }

    #[test]
    fn effective_cargo_home_honors_absolute_relative_and_home_fallbacks() {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        let cwd = root.join("hook").join("cwd");
        fs::create_dir_all(&cwd).unwrap();
        let absolute = root.join("cargo").join("home");
        assert_eq!(
            resolve_home(Some(absolute.as_os_str()), None, &cwd),
            Some(absolute.clone())
        );
        assert_eq!(
            resolve_home(Some(OsStr::new("relative-cargo")), None, &cwd),
            Some(cwd.join("relative-cargo"))
        );
        assert_eq!(resolve_home(Some(OsStr::new("")), None, &cwd), None);
        let home = root.join("home");
        assert_eq!(
            resolve_home(None, Some(home.as_os_str()), &cwd),
            Some(home.join(".cargo"))
        );
        assert_eq!(
            resolve_home(None, Some(OsStr::new("relative-home")), &cwd),
            Some(cwd.join("relative-home").join(".cargo"))
        );
        assert_eq!(
            resolve_home(Some(OsStr::new("")), Some(home.as_os_str()), &cwd),
            Some(home.join(".cargo"))
        );
        assert_eq!(resolve_home(None, None, &cwd), None);
        assert_eq!(resolve_home(None, Some(OsStr::new("")), &cwd), None);
    }

    #[test]
    fn seed_child_environment_honors_command_removal_and_override() {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        let home = root.join("home");
        fs::create_dir_all(&home).unwrap();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .current_dir(&root)
            .env_remove("CARGO_HOME")
            .env("HOME", &home)
            .env("USERPROFILE", &home);
        assert_eq!(
            seed_child_effective_cargo_home(&command),
            Some(home.join(".cargo"))
        );

        command
            .env("CARGO_HOME", "child-cargo")
            .env_remove("HOME")
            .env_remove("USERPROFILE")
            .env_remove("HOMEDRIVE")
            .env_remove("HOMEPATH");
        assert_eq!(
            seed_child_effective_cargo_home(&command),
            Some(root.join("child-cargo"))
        );
    }
}
