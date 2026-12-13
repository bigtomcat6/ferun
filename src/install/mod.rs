//! Transactional ordinary `ferun install` / `ferun uninstall`.
//!
//! Install owns exactly four things: one global Git `post-checkout` wrapper
//! (with the pre-existing hook preserved and chained), one appended Cargo
//! slim-debuginfo block, one hourly native scheduler entry, and a receipt under
//! the platform Ferun state directory. Every destination is preflighted before
//! the first mutation; a failure rolls the in-process transaction back. A
//! pending receipt makes a crashed transaction fail closed on uninstall.
//!
//! The scheduler command is the fixed shared contract
//! `[ABSOLUTE_FERUN, "maintain", "--inputs", ABSOLUTE_JSON]`. The `maintenance`
//! submodule executes that exact contract; install itself only records it.

mod cargo_profile;
mod git_hook;
mod hook_runner;
mod inputs;
mod maintenance;
mod receipt;
mod scheduler;
mod sha256;

pub use cargo_profile::{MANAGED_BLOCK, MANAGED_BLOCK_SHA256};
/// The maintenance/install ACL trust walk, shared with the macOS seed wrapper
/// check so both accept exactly the same all-deny ACL shape.
#[cfg(target_os = "macos")]
pub(crate) use inputs::check_acl;
pub use inputs::{InputsError, MaintenanceInputs, MaintenanceTarget};
#[cfg(target_os = "macos")]
pub(crate) use maintenance::run_with_report_home as run_maintenance_with_report_home;
pub use maintenance::{
    DiscoveryReason, DiscoveryReport, DiscoveryStatus, MaintenanceError, MaintenanceReport,
    MaintenanceTargetReport, run as run_maintenance,
};
#[cfg(target_os = "macos")]
pub use maintenance::{
    PublishedMaintenance, failure_summary_line, run_with_report as run_maintenance_with_report,
    summary_line as maintenance_summary_line,
};
pub use receipt::ReceiptError;
pub use scheduler::{
    LaunchdOrphan, NonRegistration, Platform, RegistrationState, Scheduler, SchedulerError,
    SchedulerFile, SchedulerLink, SchedulerRefusal,
};

use git_hook::{ChainedHook, HookSpec};
use receipt::{
    ChainedKind, GitReceipt, HookReceipt, InstallReceipt, OriginalHook, ProfileReceipt,
    SchedulerReceipt,
};
use scheduler::{LaunchdEnvVar, LaunchdEvidence, LaunchdLog, SystemScheduler};
use serde::Serialize;
use sha256 as sha;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

/// Install report schema.
pub const INSTALL_SCHEMA: &str = "ferun.install/v1";
/// Uninstall report schema.
pub const UNINSTALL_SCHEMA: &str = "ferun.uninstall/v1";
/// Public slim-debuginfo block digest.
pub const SLIM_DEBUGINFO_SHA256: &str = MANAGED_BLOCK_SHA256;

/// Fully explicit install inputs.
#[derive(Debug, Clone)]
pub struct InstallOptions {
    pub ferun_executable: PathBuf,
    pub inputs: PathBuf,
    pub hook_root: PathBuf,
    pub cargo: PathBuf,
    pub no_local_reuse: bool,
    pub no_slim_debuginfo: bool,
    pub home: PathBuf,
    pub cargo_home: PathBuf,
    pub state_dir: PathBuf,
    pub git_executable: PathBuf,
    pub platform: Platform,
    /// Test seam: explicit `GIT_CONFIG_GLOBAL`, or `None` for the user's real
    /// global config.
    pub git_config_global: Option<PathBuf>,
    /// Test seam: set `GIT_CONFIG_NOSYSTEM=1`.
    pub git_config_no_system: bool,
}

/// Fully explicit uninstall inputs.
#[derive(Debug, Clone)]
pub struct UninstallOptions {
    pub home: PathBuf,
    pub cargo_home: PathBuf,
    pub state_dir: PathBuf,
    pub git_executable: PathBuf,
    pub git_config_global: Option<PathBuf>,
    pub git_config_no_system: bool,
}

/// Install failure.
#[derive(Debug)]
pub enum InstallError {
    Inputs(InputsError),
    Receipt(ReceiptError),
    Hook(git_hook::HookError),
    Profile(cargo_profile::ProfileError),
    Scheduler(SchedulerError),
    Io { path: PathBuf, source: io::Error },
    Invalid(String),
    Drift(String),
}

impl std::fmt::Display for InstallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Inputs(error) => error.fmt(f),
            Self::Receipt(error) => error.fmt(f),
            Self::Hook(error) => error.fmt(f),
            Self::Profile(error) => error.fmt(f),
            Self::Scheduler(error) => error.fmt(f),
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Invalid(message) | Self::Drift(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for InstallError {}

impl From<InputsError> for InstallError {
    fn from(value: InputsError) -> Self {
        Self::Inputs(value)
    }
}
impl From<ReceiptError> for InstallError {
    fn from(value: ReceiptError) -> Self {
        Self::Receipt(value)
    }
}
impl From<git_hook::HookError> for InstallError {
    fn from(value: git_hook::HookError) -> Self {
        Self::Hook(value)
    }
}
impl From<cargo_profile::ProfileError> for InstallError {
    fn from(value: cargo_profile::ProfileError) -> Self {
        Self::Profile(value)
    }
}
impl From<SchedulerError> for InstallError {
    fn from(value: SchedulerError) -> Self {
        Self::Scheduler(value)
    }
}

/// Public scheduler evidence.
#[derive(Debug, Clone, Serialize)]
pub struct SchedulerEvidence {
    pub platform: Platform,
    pub definition_dir: PathBuf,
    pub files: Vec<PathBuf>,
    pub registered: bool,
    /// Typed, intentional non-registration. Absent when an entry was registered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub non_registration: Option<NonRegistration>,
    /// `gui/<uid>/<unique_label>` for the receipt-owned launchd job.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_target: Option<String>,
    /// Private append-only stdout artifact owned by this install.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout_path: Option<PathBuf>,
    /// Private append-only stderr artifact owned by this install.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr_path: Option<PathBuf>,
}

/// Public profile evidence.
#[derive(Debug, Clone, Serialize)]
pub struct ProfileEvidence {
    pub path: PathBuf,
    pub sha256: String,
    pub installed: bool,
}

/// Public hook evidence.
#[derive(Debug, Clone, Serialize)]
pub struct HookEvidence {
    pub hooks_dir: PathBuf,
    pub hook_path: PathBuf,
    pub sha256: String,
    pub chained: Vec<ChainedKind>,
    pub original_backup: Option<PathBuf>,
    pub forwarders: Vec<PathBuf>,
    pub set_global_hooks_path: bool,
}

/// Machine-readable install result.
#[derive(Debug, Clone, Serialize)]
pub struct InstallReport {
    pub schema: &'static str,
    pub action: &'static str,
    pub changed: bool,
    pub argv: Vec<String>,
    pub inputs: PathBuf,
    pub hook: HookEvidence,
    pub profile: Option<ProfileEvidence>,
    pub scheduler: SchedulerEvidence,
    pub receipt: PathBuf,
    /// False on hosts where the product's GC/dedupe apply is unavailable.
    pub maintenance_apply_supported: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maintenance_note: Option<&'static str>,
}

/// Machine-readable uninstall result.
#[derive(Debug, Clone, Serialize)]
pub struct UninstallReport {
    pub schema: &'static str,
    pub action: &'static str,
    pub removed: bool,
    /// True when this run rolled back a receipt left pending by a crash.
    pub recovered_pending: bool,
    pub receipt: PathBuf,
    pub argv: Option<Vec<String>>,
    pub hook_path: Option<PathBuf>,
    pub hook_sha256: Option<String>,
    pub scheduler: Option<SchedulerEvidence>,
    pub profile_path: Option<PathBuf>,
    /// Unrecorded launchd plists reported but never adopted, stopped, or
    /// removed by this uninstall.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub launchd_untouched: Vec<UntouchedLaunchdDefinition>,
}

/// Status-only evidence for an unrelated launchd candidate.
#[derive(Debug, Clone, Serialize)]
pub struct UntouchedLaunchdDefinition {
    pub path: PathBuf,
    pub status: String,
}

/// Isolated process environment observed at install time.
///
/// Only the launchd evidence allowlist is persisted to disk.
#[derive(Debug, Clone, Default)]
pub struct InstallEnvironment {
    vars: BTreeMap<OsString, OsString>,
}

impl InstallEnvironment {
    /// Capture the current process environment.
    #[must_use]
    pub fn capture() -> Self {
        Self {
            vars: std::env::vars_os().collect(),
        }
    }

    /// Capture an explicit environment, for tests and embedders.
    #[must_use]
    pub fn from_vars(vars: impl IntoIterator<Item = (OsString, OsString)>) -> Self {
        Self {
            vars: vars.into_iter().collect(),
        }
    }

    fn get(&self, key: &str) -> Option<&OsStr> {
        self.vars.get(OsStr::new(key)).map(OsString::as_os_str)
    }
}

/// Install with the real host scheduler.
pub fn install(options: &InstallOptions) -> Result<InstallReport, InstallError> {
    let mut scheduler = SystemScheduler::default();
    install_with(options, &mut scheduler)
}

/// Install with an injected scheduler seam and the ambient environment.
pub fn install_with(
    options: &InstallOptions,
    scheduler: &mut dyn Scheduler,
) -> Result<InstallReport, InstallError> {
    install_with_environment(options, scheduler, &InstallEnvironment::capture())
}

/// Install with an injected scheduler and an explicit environment.
pub fn install_with_environment(
    options: &InstallOptions,
    scheduler: &mut dyn Scheduler,
    environment: &InstallEnvironment,
) -> Result<InstallReport, InstallError> {
    if options.platform == Platform::WindowsTaskScheduler {
        // Refuse before path validation, inputs loading, directory creation, or
        // any other potentially failing input. No trust stub is involved.
        return Err(InstallError::Invalid(
            "ferun install is not available on Windows in this release: native Task Scheduler \
             ownership and ancestor trust are deferred to a later version. No files or scheduler \
             entries were created; use a supported host for a real install."
                .to_owned(),
        ));
    }
    validate_install_options(options)?;
    if options.platform == Platform::Launchd {
        validate_launchd_directory(&options.state_dir, true)?;
    }
    scheduler.preflight(options.platform)?;
    MaintenanceInputs::load(&options.inputs)?;
    let receipt_path = receipt_path(&options.state_dir);
    let existing = receipt::load(&receipt_path, options.platform)?;

    if let Some(existing) = existing {
        if existing.launchd_cleanup_started {
            return Err(InstallError::Drift(
                "launchd uninstall is incomplete; run ferun uninstall first".to_owned(),
            ));
        }
        if !existing.matches_request(&receipt::ReceiptRequest {
            ferun_executable: &options.ferun_executable,
            inputs: &options.inputs,
            cargo: &options.cargo,
            no_local_reuse: options.no_local_reuse,
            slim_debuginfo: !options.no_slim_debuginfo,
            hook_root: &options.hook_root,
            platform: options.platform,
        }) {
            return Err(InstallError::Invalid(
                "ferun is already installed with different inputs; run ferun uninstall first"
                    .to_owned(),
            ));
        }
        if options.platform == Platform::Launchd {
            let requested = normalized_launchd_environment(options, environment)?;
            let evidence = launchd_evidence_from(&existing.scheduler.files).ok_or_else(|| {
                InstallError::Invalid(
                    "the existing receipt has no launchd environment evidence; run ferun \
                     uninstall first"
                        .to_owned(),
                )
            })?;
            if evidence.environment != requested {
                return Err(InstallError::Invalid(
                    "ferun is already installed with a different launchd environment; run ferun \
                     uninstall first"
                        .to_owned(),
                ));
            }
        }
        verify_installed_drift(&existing, options)?;
        verify_existing_member_reuse_wrapper(&existing)?;
        if existing.scheduler.registered {
            scheduler.verify_live_bound(
                existing.platform,
                &existing.scheduler.files,
                &existing.scheduler.links,
            )?;
        }
        return Ok(report_from_receipt(&existing, receipt_path, false));
    }

    scheduler.prepare_registration(options.platform, environment)?;
    let argv = maintenance_argv(options);
    let hooks = preflight_hook(options)?;
    let profile = preflight_profile(options)?;
    let non_registration = scheduler
        .non_registration(options.platform)
        .filter(|refusal| {
            refusal.platform == options.platform && options.platform != Platform::Launchd
        });
    let mut scheduler_files = if non_registration.is_some() {
        // Deliberate, typed non-registration: hook/profile and receipt only.
        Vec::new()
    } else {
        preflight_scheduler(options, &argv, environment)?
    };
    scheduler.preflight_files(options.platform, &scheduler_files)?;
    if options.platform == Platform::Launchd {
        validate_launchd_directory(&hooks.hooks_dir, true)?;
        if profile.is_some() {
            validate_launchd_directory(&options.cargo_home, true)?;
        }
        validate_launchd_directory(&options.state_dir, true)?;
    }

    ensure_dir(&options.state_dir, 0o700)?;
    create_launchd_logs(&mut scheduler_files, &options.state_dir)?;

    let pending = InstallReceipt {
        schema: receipt::SCHEMA.to_owned(),
        pending: true,
        launchd_cleanup_started: false,
        version: crate::version().to_owned(),
        argv: argv.clone(),
        inputs: options.inputs.clone(),
        ferun_executable: options.ferun_executable.clone(),
        cargo: options.cargo.clone(),
        no_local_reuse: options.no_local_reuse,
        platform: options.platform,
        hook: hooks.receipt.clone(),
        git: GitReceipt {
            effective_hooks_path: hooks.hooks_dir.clone(),
            set_global: hooks.set_global,
        },
        profile: profile.as_ref().map(|profile| profile.receipt.clone()),
        scheduler: SchedulerReceipt {
            platform: options.platform,
            definition_dir: scheduler::definition_dir(options.platform, &options.home),
            files: scheduler_files.clone(),
            links: Vec::new(),
            registered: false,
            non_registration: non_registration.as_ref().map(|refusal| refusal.reason),
        },
    };
    if let Err(error) = write_json_new(&receipt_path, &pending) {
        for log in launchd_logs(&pending.scheduler.files) {
            let _ = remove_owned_launchd_log(log, &options.state_dir);
        }
        return Err(error);
    }

    let mut applied = Applied::default();
    let result = (|| -> Result<InstallReceipt, InstallError> {
        if options.platform == Platform::Launchd {
            validate_launchd_directory(&hooks.hooks_dir, true)?;
        }
        apply_hook(&hooks, &mut applied)?;
        if hooks.set_global {
            if effective_hooks_path(
                &options.git_executable,
                &options.home,
                options.git_config_global.as_deref(),
                options.git_config_no_system,
            )?
            .is_some()
            {
                return Err(InstallError::Drift(
                    "effective core.hooksPath appeared during install; refusing to overwrite it"
                        .to_owned(),
                ));
            }
            set_global_hooks_path(
                &options.git_executable,
                &options.home,
                options.git_config_global.as_deref(),
                options.git_config_no_system,
                &hooks.hooks_dir,
            )?;
            applied.git = true;
        }
        if let Some(profile) = &profile {
            if options.platform == Platform::Launchd {
                validate_launchd_directory(&options.cargo_home, true)?;
            }
            if read_regular(&profile.receipt_path)? != profile.original {
                return Err(InstallError::Drift(format!(
                    "Cargo config {} changed during install; refusing to overwrite it",
                    profile.receipt_path.display()
                )));
            }
            write_replace(&profile.receipt_path, &profile.contents, 0o644)?;
            applied.profile = true;
        }
        for file in &scheduler_files {
            let parent = file.path.parent().expect("scheduler file has a parent");
            if options.platform == Platform::Launchd {
                validate_launchd_directory(parent, true)?;
            }
            ensure_dir(parent, 0o755)?;
            write_new(&file.path, &file.contents, 0o644)?;
            applied.scheduler_files.push(file.path.clone());
        }

        let mut complete = pending.clone();
        complete.pending = false;
        if non_registration.is_some() {
            complete.scheduler.registered = false;
        } else {
            applied.registration_attempted = true;
            let links = scheduler.register_bound(options.platform, &scheduler_files)?;
            applied.scheduler_links = links.clone();
            complete.scheduler.registered = true;
            complete.scheduler.links = links;
        }
        write_json_replace(&receipt_path, &complete)?;
        Ok(complete)
    })();

    let complete = match result {
        Ok(complete) => complete,
        Err(error) => {
            let clean = rollback(options, &pending, &applied, scheduler);
            if clean {
                let _ = fs::remove_file(&receipt_path);
            } else {
                return Err(InstallError::Drift(format!(
                    "{error}; rollback incomplete, pending receipt retained at {}",
                    receipt_path.display()
                )));
            }
            return Err(error);
        }
    };

    Ok(report_from_receipt(&complete, receipt_path, true))
}

enum ProfileUndo {
    Skip,
    RemoveFile,
    Write(Vec<u8>),
}

/// Uninstall with the real host scheduler.
pub fn uninstall(options: &UninstallOptions) -> Result<UninstallReport, InstallError> {
    let mut scheduler = SystemScheduler::default();
    uninstall_with(options, &mut scheduler)
}

/// Uninstall with an injected scheduler seam.
pub fn uninstall_with(
    options: &UninstallOptions,
    scheduler: &mut dyn Scheduler,
) -> Result<UninstallReport, InstallError> {
    validate_uninstall_options(options)?;
    let path = receipt_path(&options.state_dir);
    // Pick the trust policy from the host, not from an unverified receipt.
    let loaded = receipt::load_including_pending(&path, true, Platform::host())
        .map_err(|error| untrusted_receipt_error(scheduler, &options.home, error.into()))?;
    let Some(mut receipt) = loaded else {
        #[cfg(target_os = "macos")]
        {
            let orphans = scheduler.inspect_launchd_orphans(&options.home)?;
            if !orphans.is_empty() {
                return Err(InstallError::Drift(unavailable_receipt_report(
                    "no install receipt is present; nothing was stopped or removed without one",
                    &orphans,
                )));
            }
        }
        return Ok(UninstallReport {
            schema: UNINSTALL_SCHEMA,
            action: "uninstall",
            removed: false,
            recovered_pending: false,
            receipt: path,
            argv: None,
            hook_path: None,
            hook_sha256: None,
            scheduler: None,
            profile_path: None,
            launchd_untouched: Vec::new(),
        });
    };

    validate_receipt_locations(&receipt, options)
        .map_err(|error| untrusted_receipt_error(scheduler, &options.home, error))?;
    scheduler.preflight(receipt.platform)?;
    // Read-only launchd attestation before the first mutation: a present but
    // drifted plist refuses every stop and delete with exact manual guidance.
    scheduler.preflight_unregistration(receipt.platform, &receipt.scheduler.files)?;
    let launchd_untouched = launchd_untouched(scheduler, &receipt, &options.home)?;

    // Classify every owned artifact before the first mutation. Missing files
    // are accepted only when they are the result of an earlier interrupted
    // uninstall; bytes that differ from the receipt always refuse.
    let mut profile_undo = ProfileUndo::Skip;
    if let Some(profile) = &receipt.profile {
        match read_regular(&profile.path)? {
            None if profile.original_was_absent => {}
            None => {
                return Err(InstallError::Drift(format!(
                    "owned Cargo config {} is missing and the original bytes cannot be restored",
                    profile.path.display()
                )));
            }
            Some(current) => {
                match cargo_profile::uninstall_slim_debuginfo(
                    &current,
                    &cargo_profile::ProfileReceipt {
                        inserted: profile.inserted.clone(),
                        original_was_absent: profile.original_was_absent,
                    },
                ) {
                    Ok(plan) if plan.file_absent_after => {
                        profile_undo = ProfileUndo::RemoveFile;
                    }
                    Ok(plan) => profile_undo = ProfileUndo::Write(plan.contents),
                    Err(cargo_profile::ProfileError::MissingBlock) => {
                        // Our exact block is already gone; the file is restored.
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        }
    }

    let hook_current = read_regular(&receipt.hook.hook_path)?;
    let mut hook_restore = false;
    if let Some(original) = &receipt.hook.original {
        let backup = read_regular(&original.backup_path)?;
        let hook_is_original = hook_current
            .as_ref()
            .is_some_and(|bytes| sha::digest_hex(bytes) == original.sha256);
        let hook_is_owned = hook_current
            .as_deref()
            .is_some_and(|bytes| bytes == receipt.hook.contents.as_slice());
        if hook_current.is_some() && !hook_is_original && !hook_is_owned {
            return Err(InstallError::Drift(format!(
                "installed hook {} changed after install; refusing to replace user edits with \
                 the preserved original",
                receipt.hook.hook_path.display()
            )));
        }
        match (backup, hook_is_original) {
            (Some(bytes), _) if sha::digest_hex(&bytes) != original.sha256 => {
                return Err(InstallError::Drift(format!(
                    "preserved original hook {} changed after install",
                    original.backup_path.display()
                )));
            }
            (Some(_), true) => {
                // A retry after a partial uninstall already restored the hook.
            }
            (Some(_), false) => hook_restore = true,
            (None, true) => {}
            (None, false) => {
                return Err(InstallError::Drift(format!(
                    "preserved original hook {} is missing",
                    original.backup_path.display()
                )));
            }
        }
    } else if let Some(bytes) = &hook_current
        && bytes != &receipt.hook.contents
    {
        return Err(InstallError::Drift(format!(
            "owned hook {} changed after install; refusing to discard user edits",
            receipt.hook.hook_path.display()
        )));
    }

    let mut remove_forwarders = Vec::new();
    for forwarder in &receipt.hook.forwarders {
        match read_regular(&forwarder.path)? {
            None => {}
            Some(bytes) if bytes == forwarder.contents => {
                remove_forwarders.push(forwarder.path.clone())
            }
            Some(_) => {
                return Err(InstallError::Drift(format!(
                    "owned hook forwarder {} changed after install",
                    forwarder.path.display()
                )));
            }
        }
    }
    let mut remove_scheduler = Vec::new();
    for file in &receipt.scheduler.files {
        match read_regular(&file.path)? {
            None => {}
            Some(bytes) if bytes == file.contents => remove_scheduler.push(file.clone()),
            Some(_) => {
                return Err(InstallError::Drift(format!(
                    "owned scheduler definition {} changed after install",
                    file.path.display()
                )));
            }
        }
    }
    let log_presence = launchd_logs(&receipt.scheduler.files)
        .into_iter()
        .map(|log| verify_private_log(log, &options.state_dir, receipt.launchd_cleanup_started))
        .collect::<Result<Vec<_>, _>>()?;
    let global_current = if receipt.git.set_global {
        let current = global_hooks_path(
            &options.git_executable,
            &options.home,
            options.git_config_global.as_deref(),
            options.git_config_no_system,
        )?;
        match &current {
            Some(value) if value == &receipt.git.effective_hooks_path => {}
            None => {}
            Some(value) => {
                return Err(InstallError::Drift(format!(
                    "global core.hooksPath changed to {}; refusing to unset it",
                    value.display()
                )));
            }
        }
        current
    } else {
        None
    };

    // The primary receipt must still be the same owned, private, no-follow,
    // digest-valid receipt at the registered location before any stop or
    // cleanup. A receipt that became unreadable/unowned/damaged goes only to
    // the report-only orphan path.
    #[cfg(target_os = "macos")]
    if receipt.platform == Platform::Launchd {
        recheck_primary_receipt(&path, &receipt, options, scheduler)?;
    }
    if receipt.launchd_cleanup_started {
        scheduler.verify_launchd_absent(&receipt.scheduler.files)?;
    } else if receipt.scheduler.registered
        || receipt.pending
            && (!remove_scheduler.is_empty()
                || !log_presence.is_empty()
                || receipt.platform == Platform::Launchd)
    {
        // A crash may have occurred during registration. For launchd logs,
        // require exact absence even if the definition has since disappeared.
        scheduler.unregister_bound(
            receipt.platform,
            &receipt.scheduler.files,
            &receipt.scheduler.links,
        )?;
    }
    if !log_presence.is_empty() && !receipt.launchd_cleanup_started {
        for log in launchd_logs(&receipt.scheduler.files) {
            verify_private_log(log, &options.state_dir, false)?;
        }
        mark_launchd_cleanup(&path, &mut receipt)?;
    }
    for (log, was_present) in launchd_logs(&receipt.scheduler.files)
        .into_iter()
        .zip(log_presence)
    {
        if was_present {
            remove_owned_launchd_log(log, &options.state_dir)?;
        } else if verify_private_log(log, &options.state_dir, true)? {
            return Err(InstallError::Drift(format!(
                "launchd log {} reappeared during cleanup",
                log.path.display()
            )));
        }
    }
    for file in &remove_scheduler {
        remove_verified_scheduler_file(file)?;
    }
    scheduler.reload(receipt.platform, &receipt.scheduler.files)?;
    scheduler.verify_absent(
        receipt.platform,
        &receipt.scheduler.files,
        &receipt.scheduler.links,
    )?;

    for path in &remove_forwarders {
        remove_file(path)?;
    }
    if let Some(original) = &receipt.hook.original {
        if hook_restore {
            #[cfg(unix)]
            {
                // Atomic replacement: the exact original bytes never stop
                // being addressable at the hook path.
                fs::rename(&original.backup_path, &receipt.hook.hook_path).map_err(|source| {
                    InstallError::Io {
                        path: receipt.hook.hook_path.clone(),
                        source,
                    }
                })?;
            }
            #[cfg(not(unix))]
            {
                remove_file(&receipt.hook.hook_path)?;
                fs::rename(&original.backup_path, &receipt.hook.hook_path).map_err(|source| {
                    InstallError::Io {
                        path: receipt.hook.hook_path.clone(),
                        source,
                    }
                })?;
            }
        } else {
            let backup_exists = fs::symlink_metadata(&original.backup_path).is_ok();
            if backup_exists {
                remove_file(&original.backup_path)?;
            }
        }
    } else if fs::symlink_metadata(&receipt.hook.hook_path).is_ok() {
        remove_file(&receipt.hook.hook_path)?;
    }
    if receipt.git.set_global && global_current.is_some() {
        unset_global_hooks_path(
            &options.git_executable,
            &options.home,
            options.git_config_global.as_deref(),
            options.git_config_no_system,
        )?;
    }
    if let Some(profile) = &receipt.profile {
        match &profile_undo {
            ProfileUndo::Skip => {}
            ProfileUndo::RemoveFile => {
                if fs::symlink_metadata(&profile.path).is_ok() {
                    remove_file(&profile.path)?;
                }
            }
            ProfileUndo::Write(contents) => {
                write_replace(&profile.path, contents, 0o644)?;
            }
        }
    }
    #[cfg(target_os = "macos")]
    if receipt.platform == Platform::Launchd {
        match receipt::load_including_pending(&path, true, receipt.platform)? {
            Some(current) if current == receipt => {}
            Some(_) => {
                return Err(InstallError::Drift(format!(
                    "launchd receipt {} changed before removal; refusing to unlink it",
                    path.display()
                )));
            }
            None => {
                return Err(InstallError::Drift(format!(
                    "launchd receipt {} disappeared before removal; refusing to guess",
                    path.display()
                )));
            }
        }
    }
    remove_file(&path)?;

    Ok(UninstallReport {
        schema: UNINSTALL_SCHEMA,
        action: "uninstall",
        removed: true,
        recovered_pending: receipt.pending,
        receipt: path,
        argv: Some(receipt.argv.clone()),
        hook_path: Some(receipt.hook.hook_path.clone()),
        hook_sha256: Some(receipt.hook.sha256.clone()),
        scheduler: Some(scheduler_evidence(
            receipt.platform,
            &receipt.scheduler.definition_dir,
            &receipt.scheduler.files,
            false,
            None,
        )),
        profile_path: receipt.profile.map(|profile| profile.path),
        launchd_untouched,
    })
}

fn untrusted_receipt_error(
    scheduler: &mut dyn Scheduler,
    home: &Path,
    error: InstallError,
) -> InstallError {
    #[cfg(target_os = "macos")]
    {
        match scheduler.inspect_launchd_orphans(home) {
            Ok(orphans) if orphans.is_empty() => error,
            Ok(orphans) => InstallError::Drift(unavailable_receipt_report(
                &format!(
                    "the install receipt is invalid, so nothing was stopped or removed: {error}"
                ),
                &orphans,
            )),
            Err(inspect_error) => InstallError::Drift(format!(
                "the install receipt is untrusted ({error}); launchd candidate inspection failed: \
                 {inspect_error}; nothing was stopped or removed"
            )),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (scheduler, home);
        error
    }
}

#[cfg(target_os = "macos")]
fn recheck_primary_receipt(
    path: &Path,
    receipt: &InstallReceipt,
    options: &UninstallOptions,
    scheduler: &mut dyn Scheduler,
) -> Result<(), InstallError> {
    let checked = match receipt::load_including_pending(path, true, receipt.platform) {
        Ok(Some(current)) if &current == receipt => validate_receipt_locations(&current, options),
        Ok(_) => Err(ReceiptError::Invalid(
            "receipt changed or disappeared before stop or cleanup".to_owned(),
        )
        .into()),
        Err(error) => Err(error.into()),
    };
    checked.map_err(|error| untrusted_receipt_error(scheduler, &options.home, error))
}

#[cfg(target_os = "macos")]
fn unavailable_receipt_report(summary: &str, orphans: &[LaunchdOrphan]) -> String {
    let mut report = format!(
        "{summary}; {} unrecorded launchd candidate(s) remain",
        orphans.len()
    );
    for orphan in orphans {
        report.push_str(&format!("\n- {}: {}", orphan.path.display(), orphan.status));
        report.push_str(&format!(
            "\n  manual: launchctl bootout {}; rm -f -- {}",
            shell_quote(Path::new(orphan.target.as_str())),
            shell_quote(&orphan.path)
        ));
    }
    report
}

fn launchd_untouched(
    scheduler: &mut dyn Scheduler,
    receipt: &InstallReceipt,
    home: &Path,
) -> Result<Vec<UntouchedLaunchdDefinition>, InstallError> {
    if receipt.platform != Platform::Launchd {
        return Ok(Vec::new());
    }
    #[cfg(target_os = "macos")]
    {
        // Verified launchd receipts have exactly one definition.
        let recorded = &receipt.scheduler.files[0];
        let target = scheduler::launchd_service_target(recorded.launchd_nonce())?;
        let mut untouched = scheduler
            .inspect_launchd_orphans(home)?
            .into_iter()
            .filter(|orphan| orphan.path != recorded.path && orphan.target != target)
            .map(|orphan| UntouchedLaunchdDefinition {
                path: orphan.path,
                status: orphan.status,
            })
            .collect::<Vec<_>>();
        untouched.sort_by(|left, right| left.path.cmp(&right.path));
        Ok(untouched)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (scheduler, home);
        Ok(Vec::new())
    }
}

#[cfg(target_os = "macos")]
fn shell_quote(path: &Path) -> String {
    let text = path.to_string_lossy();
    format!("'{}'", text.replace('\'', "'\\''"))
}

fn maintenance_argv(options: &InstallOptions) -> Vec<String> {
    vec![
        path_string(&options.ferun_executable),
        "maintain".to_owned(),
        "--inputs".to_owned(),
        path_string(&options.inputs),
    ]
}

fn scheduler_evidence(
    platform: Platform,
    definition_dir: &Path,
    files: &[SchedulerFile],
    registered: bool,
    non_registration: Option<NonRegistration>,
) -> SchedulerEvidence {
    let launchd = launchd_evidence_from(files);
    SchedulerEvidence {
        platform,
        definition_dir: definition_dir.to_path_buf(),
        files: files.iter().map(|file| file.path.clone()).collect(),
        registered,
        non_registration,
        service_target: launchd.map(|evidence| evidence.service_target.clone()),
        stdout_path: launchd.and_then(|evidence| evidence.stdout_path.clone()),
        stderr_path: launchd.and_then(|evidence| evidence.stderr_path.clone()),
    }
}

fn report_from_receipt(
    receipt: &InstallReceipt,
    receipt_path: PathBuf,
    changed: bool,
) -> InstallReport {
    InstallReport {
        schema: INSTALL_SCHEMA,
        action: "install",
        changed,
        argv: receipt.argv.clone(),
        inputs: receipt.inputs.clone(),
        hook: HookEvidence {
            hooks_dir: receipt.hook.hooks_dir.clone(),
            hook_path: receipt.hook.hook_path.clone(),
            sha256: receipt.hook.sha256.clone(),
            chained: receipt.hook.chained.clone(),
            original_backup: receipt
                .hook
                .original
                .as_ref()
                .map(|original| original.backup_path.clone()),
            forwarders: receipt
                .hook
                .forwarders
                .iter()
                .map(|forwarder| forwarder.path.clone())
                .collect(),
            set_global_hooks_path: receipt.git.set_global,
        },
        profile: receipt.profile.as_ref().map(|profile| ProfileEvidence {
            path: profile.path.clone(),
            sha256: profile.inserted_sha256.clone(),
            installed: true,
        }),
        scheduler: scheduler_evidence(
            receipt.scheduler.platform,
            &receipt.scheduler.definition_dir,
            &receipt.scheduler.files,
            receipt.scheduler.registered,
            receipt.scheduler.non_registration,
        ),
        receipt: receipt_path,
        maintenance_apply_supported: !cfg!(windows),
        maintenance_note: if receipt.scheduler.non_registration.is_some() {
            Some(
                "the native scheduler integration is not validated on this platform; the hook \
                 and Cargo profile are installed, but no scheduler entry was registered",
            )
        } else if cfg!(windows) {
            Some(
                "the scheduler is registered, but GC/dedupe --apply is unavailable on Windows in \
                 this release",
            )
        } else {
            None
        },
    }
}

struct HookPreflight {
    hooks_dir: PathBuf,
    set_global: bool,
    receipt: HookReceipt,
    original: Option<Vec<u8>>,
    forwarders: Vec<git_hook::Forwarder>,
}

fn preflight_hook(options: &InstallOptions) -> Result<HookPreflight, InstallError> {
    let effective = effective_hooks_path(
        &options.git_executable,
        &options.home,
        options.git_config_global.as_deref(),
        options.git_config_no_system,
    )?;
    let (hooks_dir, set_global) = match effective {
        // A native global spelling is equivalent for Git; render the wrapper
        // with the forward-slash spelling its shell executes.
        Some(path) => (git_shell_spelling(path), false),
        None => (git_shell_spelling(options.hook_root.clone()), true),
    };
    validate_absolute_clean(&hooks_dir, "hooks directory")?;
    if fs::symlink_metadata(&hooks_dir).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
        return Err(InstallError::Invalid(format!(
            "refusing symlinked hooks directory {}",
            hooks_dir.display()
        )));
    }

    let hook_path = hooks_dir.join(git_hook::HOOK_FILE_NAME);
    let existing = read_regular(&hook_path)?;
    // Preserve every previously reachable post-checkout. A pre-existing global
    // hook keeps running; a newly set global value also stops masking the
    // repository default, which runs after the preserved global hook.
    let mut chain = git_hook::Chain::default();
    if existing.is_some() {
        let backup = git_hook::original_backup_path(&hooks_dir);
        if read_regular(&backup)?.is_some() {
            return Err(InstallError::Invalid(format!(
                "refusing to adopt existing backup {}",
                backup.display()
            )));
        }
        chain.entries.push(ChainedHook::Path(backup));
    }
    if set_global {
        chain.entries.push(ChainedHook::RepositoryDefault);
    }
    let spec = HookSpec {
        hooks_dir: hooks_dir.clone(),
        ferun_executable: git_shell_spelling(options.ferun_executable.clone()),
        inputs: git_shell_spelling(options.inputs.clone()),
        cargo: git_shell_spelling(options.cargo.clone()),
        no_local_reuse: options.no_local_reuse,
        chain: chain.clone(),
    };
    let plan = git_hook::plan(&spec)?;
    if let Some(bytes) = &existing
        && bytes == &plan.contents
    {
        return Err(InstallError::Invalid(format!(
            "a ferun wrapper already exists at {} but no install receipt owns it",
            hook_path.display()
        )));
    }
    let original = if let Some(bytes) = &existing {
        let backup = git_hook::original_backup_path(&hooks_dir);
        Some((backup, bytes.clone()))
    } else {
        None
    };
    let mut forwarders = Vec::new();
    if set_global {
        for name in git_hook::FORWARDED_HOOK_NAMES {
            let forwarder = git_hook::forwarder(&hooks_dir, name)?;
            if read_regular(&forwarder.path)?.is_some() {
                // An existing hook in the chosen directory is preserved as-is;
                // Ferun does not adopt or remove files it did not create.
                continue;
            }
            forwarders.push(forwarder);
        }
    }
    let receipt = HookReceipt {
        hooks_dir,
        hook_path: plan.path,
        contents: plan.contents,
        sha256: plan.sha256,
        chained: plan.chain.entries.iter().map(ChainedKind::from).collect(),
        original: original.as_ref().map(|(backup, bytes)| OriginalHook {
            backup_path: backup.clone(),
            sha256: sha::digest_hex(bytes),
            len: bytes.len() as u64,
        }),
        forwarders: forwarders
            .iter()
            .map(|forwarder| receipt::OwnedFile {
                path: forwarder.path.clone(),
                contents: forwarder.contents.clone(),
                sha256: forwarder.sha256.clone(),
            })
            .collect(),
    };
    Ok(HookPreflight {
        hooks_dir: receipt.hooks_dir.clone(),
        set_global,
        receipt,
        original: original.map(|(_, bytes)| bytes),
        forwarders,
    })
}

struct ProfilePreflight {
    receipt_path: PathBuf,
    contents: Vec<u8>,
    receipt: ProfileReceipt,
    original: Option<Vec<u8>>,
}

fn preflight_profile(options: &InstallOptions) -> Result<Option<ProfilePreflight>, InstallError> {
    if options.no_slim_debuginfo {
        return Ok(None);
    }
    if !cargo_profile::verify_public_block() {
        return Err(InstallError::Invalid(
            "internal slim-debuginfo block does not match the pinned SHA-256".to_owned(),
        ));
    }
    let path = options.cargo_home.join("config.toml");
    validate_absolute_clean(&path, "Cargo config")?;
    if let Some(parent) = path.parent()
        && fs::symlink_metadata(parent).is_ok_and(|metadata| metadata.file_type().is_symlink())
    {
        return Err(InstallError::Invalid(format!(
            "refusing symlinked CARGO_HOME {}",
            parent.display()
        )));
    }
    let original = read_regular(&path)?;
    let plan = cargo_profile::install_slim_debuginfo(original.as_deref())?;
    let receipt = ProfileReceipt {
        path: path.clone(),
        inserted: plan.receipt.inserted.clone(),
        inserted_sha256: sha::digest_hex(&plan.receipt.inserted),
        original_was_absent: plan.receipt.original_was_absent,
    };
    Ok(Some(ProfilePreflight {
        receipt_path: path,
        contents: plan.contents,
        receipt,
        original,
    }))
}

fn preflight_scheduler(
    options: &InstallOptions,
    argv: &[String],
    environment: &InstallEnvironment,
) -> Result<Vec<SchedulerFile>, InstallError> {
    let definition_dir = scheduler::definition_dir(options.platform, &options.home);
    validate_absolute_clean(&definition_dir, "scheduler definition directory")?;
    let nonce = scheduler::new_nonce(options.platform)?;
    let launchd = if options.platform == Platform::Launchd {
        validate_launchd_directory(&definition_dir, true)?;
        let service_target = scheduler::launchd_service_target(&nonce)?;
        let (stdout_path, stderr_path) = launchd_log_paths_for(&options.state_dir, &nonce);
        for path in [&stdout_path, &stderr_path] {
            validate_absolute_clean(path, "launchd log path")?;
            if path.parent() != Some(options.state_dir.as_path()) {
                return Err(InstallError::Invalid(format!(
                    "launchd log path {} is not anchored in the Ferun state directory",
                    path.display()
                )));
            }
            if read_regular(path)?.is_some() {
                return Err(InstallError::Invalid(format!(
                    "refusing to adopt existing launchd log {}; no install receipt owns it",
                    path.display()
                )));
            }
        }
        Some(launchd_evidence(
            options,
            environment,
            service_target,
            stdout_path,
            stderr_path,
        )?)
    } else {
        None
    };
    let files = scheduler::render_definitions(
        options.platform,
        argv,
        &definition_dir,
        &nonce,
        launchd.as_ref(),
    )?;
    for file in &files {
        validate_absolute_clean(&file.path, "scheduler definition")?;
        if read_regular(&file.path)?.is_some() {
            return Err(InstallError::Invalid(format!(
                "refusing to adopt existing scheduler definition {}; no install receipt owns it",
                file.path.display()
            )));
        }
    }
    Ok(files)
}

fn launchd_evidence(
    options: &InstallOptions,
    environment: &InstallEnvironment,
    service_target: String,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
) -> Result<LaunchdEvidence, InstallError> {
    Ok(LaunchdEvidence {
        service_target,
        environment: normalized_launchd_environment(options, environment)?,
        stdout_path: Some(stdout_path),
        stderr_path: Some(stderr_path),
        stdout_log: None,
        stderr_log: None,
    })
}

fn normalized_launchd_environment(
    options: &InstallOptions,
    environment: &InstallEnvironment,
) -> Result<Vec<LaunchdEnvVar>, InstallError> {
    let mut vars = BTreeMap::<String, String>::new();
    vars.insert("HOME".to_owned(), path_string(&options.home));
    vars.insert("CARGO_HOME".to_owned(), path_string(&options.cargo_home));
    for key in [
        "TMPDIR",
        "CI",
        "CARGO_INCREMENTAL",
        "PATH",
        "CARGO_CACHE_RUSTC_INFO",
        "CARGO_NET_OFFLINE",
    ] {
        if let Some(value) = environment.get(key) {
            vars.insert(key.to_owned(), environment_value(key, value)?);
        }
    }
    for key in ["RUSTC", "RUSTDOC"] {
        if let Some(value) = environment.get(key).filter(|value| !value.is_empty()) {
            let path = Path::new(value);
            if !path.is_absolute() {
                return Err(InstallError::Invalid(format!(
                    "{key} must be absolute for launchd evidence, got {}",
                    path.display()
                )));
            }
            let canonical = fs::canonicalize(path).map_err(|source| InstallError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            let metadata = fs::metadata(&canonical).map_err(|source| InstallError::Io {
                path: canonical.clone(),
                source,
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if !metadata.is_file() || metadata.permissions().mode() & 0o111 == 0 {
                    return Err(InstallError::Invalid(format!(
                        "{key} must name an executable regular file, got {}",
                        path.display()
                    )));
                }
            }
            #[cfg(not(unix))]
            if !metadata.is_file() {
                return Err(InstallError::Invalid(format!(
                    "{key} must name a regular file, got {}",
                    path.display()
                )));
            }
            vars.insert(key.to_owned(), path_string(&canonical));
        }
    }
    Ok(vars
        .into_iter()
        .map(|(name, value)| LaunchdEnvVar { name, value })
        .collect())
}

fn environment_value(key: &str, value: &OsStr) -> Result<String, InstallError> {
    let value = value.to_str().ok_or_else(|| {
        InstallError::Invalid(format!("{key} must be UTF-8 for launchd evidence"))
    })?;
    if value.contains(['\0', '\n', '\r']) {
        return Err(InstallError::Invalid(format!(
            "{key} must not contain NUL, CR, or LF"
        )));
    }
    Ok(value.to_owned())
}

fn launchd_log_paths_for(state_dir: &Path, nonce: &str) -> (PathBuf, PathBuf) {
    let stem = format!("{}.{nonce}", scheduler::LAUNCHD_LABEL);
    (
        state_dir.join(format!("{stem}.stdout.log")),
        state_dir.join(format!("{stem}.stderr.log")),
    )
}

fn launchd_logs(files: &[SchedulerFile]) -> Vec<&LaunchdLog> {
    let mut logs = Vec::new();
    for file in files {
        if let Some(evidence) = file.launchd_evidence() {
            if let Some(log) = &evidence.stdout_log {
                logs.push(log);
            }
            if let Some(log) = &evidence.stderr_log {
                logs.push(log);
            }
        }
    }
    logs
}

/// Create both append-only artifacts with `create_new`, bind their exact
/// identity into the receipt, and roll back a partial creation.
fn create_launchd_logs(files: &mut [SchedulerFile], state_dir: &Path) -> Result<(), InstallError> {
    let stdout = files
        .iter()
        .find_map(|file| file.launchd_evidence())
        .and_then(|evidence| evidence.stdout_path.clone());
    let Some(stdout) = stdout else {
        return Ok(());
    };
    let stderr = files
        .iter()
        .find_map(|file| file.launchd_evidence())
        .and_then(|evidence| evidence.stderr_path.clone())
        .expect("stdout and stderr paths are recorded together");
    validate_launchd_directory(state_dir, false)?;
    let mut created = Vec::new();
    let result = (|| -> Result<(), InstallError> {
        for path in [&stdout, &stderr] {
            created.push(create_launchd_log(path)?);
        }
        for log in &created {
            verify_private_log(log, state_dir, false)?;
        }
        files
            .iter_mut()
            .find(|file| file.launchd_evidence().is_some())
            .expect("launchd evidence exists")
            .bind_launchd_logs(created[0].clone(), created[1].clone())?;
        Ok(())
    })();
    if result.is_err() {
        for log in &created {
            let _ = remove_owned_launchd_log(log, state_dir);
        }
    }
    result
}

fn create_launchd_log(path: &Path) -> Result<LaunchdLog, InstallError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let metadata = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .and_then(|file| file.metadata())
            .map_err(|source| InstallError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.nlink() != 1
            || metadata.mode() & 0o077 != 0
        {
            return Err(InstallError::Invalid(format!(
                "launchd log {} must be a private, singly-linked regular file",
                path.display()
            )));
        }
        check_owner(path, &metadata)?;
        Ok(LaunchdLog {
            path: path.to_path_buf(),
            device: metadata.dev(),
            inode: metadata.ino(),
            mode: metadata.mode(),
        })
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(InstallError::Invalid(
            "launchd log identity requires a Unix host".to_owned(),
        ))
    }
}

fn validate_launchd_directory(path: &Path, allow_missing: bool) -> Result<(), InstallError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mut existing = path;
        let metadata = loop {
            match fs::symlink_metadata(existing) {
                Ok(metadata) => break metadata,
                Err(error) if allow_missing && error.kind() == io::ErrorKind::NotFound => {
                    existing = existing.parent().ok_or_else(|| InstallError::Io {
                        path: existing.to_path_buf(),
                        source: error,
                    })?;
                }
                Err(source) => {
                    return Err(InstallError::Io {
                        path: existing.to_path_buf(),
                        source,
                    });
                }
            }
        };
        if inputs::trusted_directory(existing)? != existing
            || (existing != path && metadata.mode() & 0o022 != 0)
        {
            return Err(InstallError::Invalid(format!(
                "launchd directory {} has aliased or writable ancestry",
                path.display()
            )));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, allow_missing);
    }
    Ok(())
}

/// Require the exact receipt identity, or the exact absent leaf in a cleanup retry.
fn verify_private_log(
    log: &LaunchdLog,
    state_dir: &Path,
    allow_missing: bool,
) -> Result<bool, InstallError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        validate_launchd_directory(state_dir, false)?;
        let resolved = inputs::trusted_path(&log.path, allow_missing).map_err(|error| {
            InstallError::Drift(format!(
                "owned launchd log {} is not a private, non-aliased regular file: {error}",
                log.path.display()
            ))
        })?;
        if resolved == log.path {
            match fs::symlink_metadata(&log.path) {
                Ok(metadata)
                    if metadata.is_file()
                        && metadata.dev() == log.device
                        && metadata.ino() == log.inode
                        && metadata.mode() == log.mode
                        && metadata.nlink() == 1 =>
                {
                    check_owner(&log.path, &metadata)?;
                    return Ok(true);
                }
                Err(error) if allow_missing && error.kind() == io::ErrorKind::NotFound => {
                    return Ok(false);
                }
                Err(source) => {
                    return Err(InstallError::Io {
                        path: log.path.clone(),
                        source,
                    });
                }
                Ok(_) => {}
            }
        }
        Err(InstallError::Drift(format!(
            "owned launchd log {} is replaced, aliased, or no longer matches the receipt",
            log.path.display()
        )))
    }
    #[cfg(not(unix))]
    {
        let _ = (log, state_dir, allow_missing);
        Err(InstallError::Invalid(
            "launchd log identity requires a Unix host".into(),
        ))
    }
}

fn remove_owned_launchd_log(log: &LaunchdLog, state_dir: &Path) -> Result<(), InstallError> {
    verify_private_log(log, state_dir, false)?;
    remove_file(&log.path)
}

fn mark_launchd_cleanup(path: &Path, receipt: &mut InstallReceipt) -> Result<(), InstallError> {
    validate_launchd_directory(path.parent().expect("receipt parent"), false)?;
    if inputs::trusted_path(path, false)? != path
        || receipt::load_including_pending(path, true, receipt.platform)?.as_ref() != Some(receipt)
    {
        return Err(InstallError::Drift(
            "launchd receipt changed before cleanup; refusing to replace it".to_owned(),
        ));
    }
    receipt.launchd_cleanup_started = true;
    write_json_replace(path, receipt)
}

fn launchd_evidence_from(files: &[SchedulerFile]) -> Option<&LaunchdEvidence> {
    files.iter().find_map(SchedulerFile::launchd_evidence)
}

fn validate_launchd_evidence_paths(
    files: &[SchedulerFile],
    state_dir: &Path,
) -> Result<(), InstallError> {
    let Some(evidence) = launchd_evidence_from(files) else {
        return Ok(());
    };
    let Some(nonce) = files
        .iter()
        .map(SchedulerFile::launchd_nonce)
        .find(|nonce| !nonce.is_empty())
    else {
        return Err(InstallError::Drift(
            "launchd evidence has no receipt nonce".to_owned(),
        ));
    };
    validate_launchd_directory(state_dir, false)?;
    let (stdout_path, stderr_path) = launchd_log_paths_for(state_dir, nonce);
    if evidence.stdout_path.as_deref() != Some(stdout_path.as_path())
        || evidence.stderr_path.as_deref() != Some(stderr_path.as_path())
        || evidence
            .stdout_log
            .as_ref()
            .is_some_and(|log| log.path != stdout_path)
        || evidence
            .stderr_log
            .as_ref()
            .is_some_and(|log| log.path != stderr_path)
    {
        return Err(InstallError::Drift(
            "launchd log paths are not the exact receipt-owned paths".to_owned(),
        ));
    }
    let expected_target = scheduler::launchd_service_target(nonce)?;
    if evidence.service_target != expected_target {
        return Err(InstallError::Drift(
            "launchd service target is not this GUI domain and label".to_owned(),
        ));
    }
    Ok(())
}

fn apply_hook(hooks: &HookPreflight, applied: &mut Applied) -> Result<(), InstallError> {
    ensure_dir(&hooks.hooks_dir, 0o755)?;
    ensure_dir(
        hooks.receipt.hook_path.parent().expect("hook has a parent"),
        0o755,
    )?;
    if hooks.original.is_some() {
        let backup = git_hook::original_backup_path(&hooks.hooks_dir);
        let current = read_regular(&hooks.receipt.hook_path)?;
        if current != hooks.original {
            return Err(InstallError::Drift(format!(
                "existing hook {} changed during install; refusing to replace it",
                hooks.receipt.hook_path.display()
            )));
        }
        fs::rename(&hooks.receipt.hook_path, &backup).map_err(|source| InstallError::Io {
            path: backup.clone(),
            source,
        })?;
        applied.hook_original_moved = true;
    }
    write_new(
        &hooks.receipt.hook_path,
        &hooks.receipt.contents,
        executable_mode(),
    )?;
    applied.hook_wrapper_written = true;
    for forwarder in &hooks.forwarders {
        write_new(&forwarder.path, &forwarder.contents, executable_mode())?;
        applied.hook_forwarders.push(forwarder.path.clone());
    }
    Ok(())
}

#[derive(Default)]
struct Applied {
    hook_original_moved: bool,
    hook_wrapper_written: bool,
    hook_forwarders: Vec<PathBuf>,
    git: bool,
    profile: bool,
    scheduler_files: Vec<PathBuf>,
    scheduler_links: Vec<SchedulerLink>,
    registration_attempted: bool,
}

fn rollback(
    options: &InstallOptions,
    pending: &InstallReceipt,
    applied: &Applied,
    scheduler: &mut dyn Scheduler,
) -> bool {
    let mut clean = true;
    let registration_state = scheduler.registration_state();
    if applied.registration_attempted && registration_state == RegistrationState::Ambiguous {
        // The scheduler cannot prove whether it owns live state. Keep the
        // pending receipt and every artifact rather than guessing.
        return false;
    }
    let scheduler_clean = if !applied.registration_attempted {
        true
    } else if matches!(
        registration_state,
        RegistrationState::NotOwned | RegistrationState::Cleaned
    ) {
        // A pre-existing same-target link was never adopted, or the scheduler
        // already verified cleanup of its own partial state.
        true
    } else {
        let links = if applied.scheduler_links.is_empty() {
            &pending.scheduler.links
        } else {
            &applied.scheduler_links
        };
        scheduler
            .unregister_bound(options.platform, &pending.scheduler.files, links)
            .is_ok()
    };
    if !scheduler_clean {
        clean = false;
    }
    for path in applied
        .scheduler_files
        .iter()
        .rev()
        .filter(|_| scheduler_clean)
    {
        let owned = pending
            .scheduler
            .files
            .iter()
            .find(|file| &file.path == path)
            .is_some();
        if fs::symlink_metadata(path).is_ok() {
            if owned {
                if remove_verified_scheduler_file(
                    pending
                        .scheduler
                        .files
                        .iter()
                        .find(|file| &file.path == path)
                        .expect("owned scheduler file exists"),
                )
                .is_err()
                {
                    clean = false;
                }
            } else {
                clean = false;
            }
        }
    }
    if scheduler_clean && applied.registration_attempted {
        let reload_failed = scheduler
            .reload(options.platform, &pending.scheduler.files)
            .is_err();
        let absent_failed = !reload_failed
            && registration_state == RegistrationState::Attempted
            && scheduler
                .verify_absent(
                    options.platform,
                    &pending.scheduler.files,
                    &pending.scheduler.links,
                )
                .is_err();
        if reload_failed || absent_failed {
            clean = false;
        }
    }
    if applied.profile
        && let Some(profile) = &pending.profile
    {
        match read_regular(&profile.path) {
            Ok(Some(current)) if current.ends_with(&profile.inserted) => {
                let restored = &current[..current.len() - profile.inserted.len()];
                let ok = if profile.original_was_absent && restored.is_empty() {
                    fs::remove_file(&profile.path).is_ok()
                } else {
                    write_replace(&profile.path, restored, 0o644).is_ok()
                };
                if !ok {
                    clean = false;
                }
            }
            _ => clean = false,
        }
    }
    if applied.git {
        // Only remove a value that is still exactly ours.
        let current = global_hooks_path(
            &options.git_executable,
            &options.home,
            options.git_config_global.as_deref(),
            options.git_config_no_system,
        )
        .ok()
        .flatten();
        if current.as_deref() == Some(pending.git.effective_hooks_path.as_path()) {
            if unset_global_hooks_path(
                &options.git_executable,
                &options.home,
                options.git_config_global.as_deref(),
                options.git_config_no_system,
            )
            .is_err()
            {
                clean = false;
            }
        } else {
            clean = false;
        }
    }
    for path in applied.hook_forwarders.iter().rev() {
        let owned = pending
            .hook
            .forwarders
            .iter()
            .find(|forwarder| &forwarder.path == path)
            .is_some_and(|forwarder| {
                read_regular(path)
                    .is_ok_and(|current| current.as_deref() == Some(forwarder.contents.as_slice()))
            });
        if fs::symlink_metadata(path).is_ok() {
            if owned {
                if fs::remove_file(path).is_err() {
                    clean = false;
                }
            } else {
                clean = false;
            }
        }
    }
    if applied.hook_wrapper_written && fs::symlink_metadata(&pending.hook.hook_path).is_ok() {
        let ours = read_regular(&pending.hook.hook_path)
            .is_ok_and(|current| current.as_deref() == Some(pending.hook.contents.as_slice()));
        if !ours || fs::remove_file(&pending.hook.hook_path).is_err() {
            clean = false;
        }
    }
    if applied.hook_original_moved
        && let Some(original) = &pending.hook.original
    {
        if fs::symlink_metadata(&pending.hook.hook_path).is_ok() {
            // A raced file appeared after our backup rename. Never discard it;
            // the pending receipt keeps the backup addressable.
            clean = false;
        } else if fs::rename(&original.backup_path, &pending.hook.hook_path).is_err() {
            clean = false;
        }
    }
    let logs = launchd_logs(&pending.scheduler.files);
    if clean && !logs.is_empty() {
        return (|| -> Result<(), InstallError> {
            for log in &logs {
                verify_private_log(log, &options.state_dir, false)?;
            }
            mark_launchd_cleanup(&receipt_path(&options.state_dir), &mut pending.clone())?;
            for log in logs {
                remove_owned_launchd_log(log, &options.state_dir)?;
            }
            Ok(())
        })()
        .is_ok();
    }
    clean
}

fn verify_installed_drift(
    receipt: &InstallReceipt,
    options: &InstallOptions,
) -> Result<(), InstallError> {
    let hook = read_regular(&receipt.hook.hook_path)?.ok_or_else(|| {
        InstallError::Drift(format!(
            "owned hook {} is missing",
            receipt.hook.hook_path.display()
        ))
    })?;
    if hook != receipt.hook.contents {
        return Err(InstallError::Drift(format!(
            "owned hook {} changed after install",
            receipt.hook.hook_path.display()
        )));
    }
    if let Some(original) = &receipt.hook.original {
        let bytes = read_regular(&original.backup_path)?.ok_or_else(|| {
            InstallError::Drift(format!(
                "preserved original hook {} is missing",
                original.backup_path.display()
            ))
        })?;
        if sha::digest_hex(&bytes) != original.sha256 {
            return Err(InstallError::Drift(format!(
                "preserved original hook {} changed after install",
                original.backup_path.display()
            )));
        }
    }
    if let Some(profile) = &receipt.profile {
        if profile.path != options.cargo_home.join("config.toml") {
            return Err(InstallError::Drift(
                "receipt Cargo config path does not match CARGO_HOME".to_owned(),
            ));
        }
        let current = read_regular(&profile.path)?.ok_or_else(|| {
            InstallError::Drift(format!(
                "owned Cargo config {} is missing",
                profile.path.display()
            ))
        })?;
        cargo_profile::uninstall_slim_debuginfo(
            &current,
            &cargo_profile::ProfileReceipt {
                inserted: profile.inserted.clone(),
                original_was_absent: profile.original_was_absent,
            },
        )?;
    }
    for forwarder in &receipt.hook.forwarders {
        let current = read_regular(&forwarder.path)?.ok_or_else(|| {
            InstallError::Drift(format!(
                "owned hook forwarder {} is missing",
                forwarder.path.display()
            ))
        })?;
        if current != forwarder.contents {
            return Err(InstallError::Drift(format!(
                "owned hook forwarder {} changed after install",
                forwarder.path.display()
            )));
        }
    }
    for file in &receipt.scheduler.files {
        if receipt.scheduler.non_registration.is_none() && receipt.platform != Platform::Launchd {
            let current = read_regular(&file.path)?.ok_or_else(|| {
                InstallError::Drift(format!(
                    "owned scheduler definition {} is missing",
                    file.path.display()
                ))
            })?;
            if current != file.contents {
                return Err(InstallError::Drift(format!(
                    "owned scheduler definition {} changed after install",
                    file.path.display()
                )));
            }
        }
    }
    validate_launchd_evidence_paths(&receipt.scheduler.files, &options.state_dir)?;
    for log in launchd_logs(&receipt.scheduler.files) {
        verify_private_log(log, &options.state_dir, false)?;
    }
    if receipt.git.set_global {
        match global_hooks_path(
            &options.git_executable,
            &options.home,
            options.git_config_global.as_deref(),
            options.git_config_no_system,
        )? {
            Some(value) if value == receipt.git.effective_hooks_path => {}
            _ => {
                return Err(InstallError::Drift(
                    "global core.hooksPath no longer matches the install receipt".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

/// Confirm that the verified existing wrapper actually encodes the receipt's
/// member-reuse choice.
///
/// A pre-A6 receipt with `no_local_reuse: false` is byte-identical to the new
/// explicit opt-in request, but its verified wrapper forwarded no flag and so
/// never passed `--reuse-members`. The receipt is authentic, not drifted; the
/// only safe outcome is an explicit uninstall/reinstall rather than silently
/// reporting an unchanged install whose hook still runs cold. The exact new
/// wrapper is rendered from the receipt's own inputs, so no substring or
/// heuristic comparison is used.
fn verify_existing_member_reuse_wrapper(receipt: &InstallReceipt) -> Result<(), InstallError> {
    let chain = git_hook::Chain {
        entries: receipt
            .hook
            .chained
            .iter()
            .map(|kind| match kind {
                ChainedKind::Path { path } => ChainedHook::Path(path.clone()),
                ChainedKind::RepositoryDefault => ChainedHook::RepositoryDefault,
            })
            .collect(),
    };
    let spec = HookSpec {
        hooks_dir: receipt.hook.hooks_dir.clone(),
        ferun_executable: receipt.ferun_executable.clone(),
        inputs: receipt.inputs.clone(),
        cargo: receipt.cargo.clone(),
        no_local_reuse: receipt.no_local_reuse,
        chain,
    };
    let expected = git_hook::plan(&spec)?;
    if expected.contents == receipt.hook.contents {
        return Ok(());
    }
    if receipt.no_local_reuse {
        return Err(InstallError::Invalid(
            "the existing verified hook does not encode the explicit cold \
             --no-local-reuse choice; run ferun uninstall and then rerun ferun install"
                .to_owned(),
        ));
    }
    Err(InstallError::Invalid(
        "the existing verified hook predates explicit member reuse and does not forward \
         --reuse-members; run ferun uninstall, then rerun ferun install with --reuse-members \
         to opt in. Nothing was modified"
            .to_owned(),
    ))
}

fn validate_receipt_locations(
    receipt: &InstallReceipt,
    options: &UninstallOptions,
) -> Result<(), InstallError> {
    if let Some(profile) = &receipt.profile {
        let expected = options.cargo_home.join("config.toml");
        if profile.path != expected {
            return Err(InstallError::Drift(format!(
                "receipt Cargo config {} is not {}",
                profile.path.display(),
                expected.display()
            )));
        }
    }
    let expected_dir = scheduler::definition_dir(receipt.platform, &options.home);
    if receipt.scheduler.definition_dir != expected_dir {
        return Err(InstallError::Drift(format!(
            "receipt scheduler directory {} is not {}",
            receipt.scheduler.definition_dir.display(),
            expected_dir.display()
        )));
    }
    validate_absolute_clean(&receipt.hook.hooks_dir, "receipt hooks directory")?;
    validate_absolute_clean(&receipt.hook.hook_path, "receipt hook path")?;
    for file in &receipt.scheduler.files {
        validate_absolute_clean(&file.path, "receipt scheduler file")?;
    }
    validate_launchd_evidence_paths(&receipt.scheduler.files, &options.state_dir)?;
    Ok(())
}

fn validate_install_options(options: &InstallOptions) -> Result<(), InstallError> {
    for (path, role) in [
        (&options.ferun_executable, "ferun executable"),
        (&options.inputs, "inputs"),
        (&options.hook_root, "hook root"),
        (&options.cargo, "cargo"),
        (&options.home, "home"),
        (&options.cargo_home, "CARGO_HOME"),
        (&options.state_dir, "state directory"),
        (&options.git_executable, "git executable"),
    ] {
        validate_absolute_clean(path, role)?;
    }
    if !options.ferun_executable.is_file() {
        return Err(InstallError::Invalid(format!(
            "ferun executable {} is not a file",
            options.ferun_executable.display()
        )));
    }
    if !options.cargo.is_file() {
        return Err(InstallError::Invalid(format!(
            "pinned cargo {} is not a file",
            options.cargo.display()
        )));
    }
    Ok(())
}

fn validate_uninstall_options(options: &UninstallOptions) -> Result<(), InstallError> {
    for (path, role) in [
        (&options.home, "home"),
        (&options.cargo_home, "CARGO_HOME"),
        (&options.state_dir, "state directory"),
        (&options.git_executable, "git executable"),
    ] {
        validate_absolute_clean(path, role)?;
    }
    Ok(())
}

fn validate_absolute_clean(path: &Path, role: &str) -> Result<(), InstallError> {
    if !path.is_absolute() {
        return Err(InstallError::Invalid(format!(
            "{role} must be absolute, got {}",
            path.display()
        )));
    }
    if path.to_str().is_none() {
        return Err(InstallError::Invalid(format!("{role} must be UTF-8")));
    }
    for component in path.components() {
        if matches!(component, Component::ParentDir | Component::CurDir) {
            return Err(InstallError::Invalid(format!(
                "{role} must be lexically normalized, got {}",
                path.display()
            )));
        }
    }
    let text = path.to_string_lossy();
    let normalized = if cfg!(windows) {
        text.strip_prefix("//").unwrap_or(&text).to_owned()
    } else {
        text.clone().into_owned()
    };
    if normalized.contains("//") {
        return Err(InstallError::Invalid(format!(
            "{role} must be lexically normalized, got {}",
            path.display()
        )));
    }
    Ok(())
}

/// Forward-slash spelling that Git's POSIX hook shell can execute. Windows
/// accepts both separators in filesystem APIs; the hook script does not.
fn git_shell_spelling(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(text) = path.to_str() {
            return PathBuf::from(windows_git_shell_text(text));
        }
    }
    path
}

/// Strip extended-length Windows prefixes and use the form Git's shell accepts:
/// `C:/...` for drives and `//server/share/...` for UNC paths. An unknown
/// extended namespace is left with backslashes so path validation refuses it
/// rather than emitting a bogus `//?/...` literal.
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_git_shell_text(text: &str) -> String {
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return format!("//{}", rest.replace('\\', "/"));
    }
    if let Some(rest) = text.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/')
        {
            return rest.replace('\\', "/");
        }
        return text.to_owned();
    }
    text.replace('\\', "/")
}

fn receipt_path(state_dir: &Path) -> PathBuf {
    state_dir.join(receipt::RECEIPT_FILE_NAME)
}

fn path_string(path: &Path) -> String {
    path.to_str()
        .unwrap_or_else(|| panic!("validated path is UTF-8"))
        .to_owned()
}

fn executable_mode() -> u32 {
    #[cfg(unix)]
    {
        0o755
    }
    #[cfg(not(unix))]
    {
        0o644
    }
}

fn read_regular(path: &Path) -> Result<Option<Vec<u8>>, InstallError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(InstallError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    if metadata.file_type().is_symlink() {
        return Err(InstallError::Invalid(format!(
            "refusing symlink {}",
            path.display()
        )));
    }
    if !metadata.is_file() {
        return Err(InstallError::Invalid(format!(
            "refusing non-regular file {}",
            path.display()
        )));
    }
    check_owner(path, &metadata)?;
    let bytes = fs::read(path).map_err(|source| InstallError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(Some(bytes))
}

#[cfg(unix)]
fn check_owner(path: &Path, metadata: &fs::Metadata) -> Result<(), InstallError> {
    use std::os::unix::fs::MetadataExt;
    let effective = unsafe { libc::geteuid() };
    if metadata.uid() != effective {
        return Err(InstallError::Invalid(format!(
            "refusing foreign-owned path {}",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_owner(_path: &Path, _metadata: &fs::Metadata) -> Result<(), InstallError> {
    Ok(())
}

fn ensure_dir(path: &Path, mode: u32) -> Result<(), InstallError> {
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() {
            return Err(InstallError::Invalid(format!(
                "refusing symlinked directory {}",
                path.display()
            )));
        }
        if !metadata.is_dir() {
            return Err(InstallError::Invalid(format!(
                "{} is not a directory",
                path.display()
            )));
        }
        check_owner(path, &metadata)?;
        return Ok(());
    }
    fs::create_dir_all(path).map_err(|source| InstallError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = fs::metadata(path)
            .map_err(|source| InstallError::Io {
                path: path.to_path_buf(),
                source,
            })?
            .permissions();
        permissions.set_mode(mode);
        fs::set_permissions(path, permissions).map_err(|source| InstallError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }
    Ok(())
}

fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<(), InstallError> {
    ensure_dir(path.parent().expect("destination has a parent"), 0o755)?;
    if fs::symlink_metadata(path).is_ok() {
        return Err(InstallError::Invalid(format!(
            "refusing to overwrite existing path {}",
            path.display()
        )));
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }
    let mut file = options.open(path).map_err(|source| InstallError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|source| InstallError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    Ok(())
}

fn write_replace(path: &Path, bytes: &[u8], mode: u32) -> Result<(), InstallError> {
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() {
            return Err(InstallError::Invalid(format!(
                "refusing symlink {}",
                path.display()
            )));
        }
        check_owner(path, &metadata)?;
    }
    let parent = path.parent().expect("destination has a parent");
    ensure_dir(parent, 0o755)?;
    let temporary = loop {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let candidate = parent.join(format!(
            ".{}.ferun-tmp-{}-{}",
            path.file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("file"),
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        if fs::symlink_metadata(&candidate).is_err() {
            break candidate;
        }
    };
    write_new(&temporary, bytes, mode)?;
    #[cfg(windows)]
    {
        if path.exists() {
            fs::remove_file(path).map_err(|source| InstallError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        }
    }
    fs::rename(&temporary, path).map_err(|source| InstallError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

fn write_json_replace(path: &Path, receipt: &InstallReceipt) -> Result<(), InstallError> {
    let mut bytes = serde_json::to_vec_pretty(receipt).map_err(|error| {
        InstallError::Invalid(format!("cannot serialize install receipt: {error}"))
    })?;
    bytes.push(b'\n');
    write_replace(path, &bytes, 0o600)
}

fn write_json_new(path: &Path, receipt: &InstallReceipt) -> Result<(), InstallError> {
    let mut bytes = serde_json::to_vec_pretty(receipt).map_err(|error| {
        InstallError::Invalid(format!("cannot serialize install receipt: {error}"))
    })?;
    bytes.push(b'\n');
    write_new(path, &bytes, 0o600)
}

fn remove_file(path: &Path) -> Result<(), InstallError> {
    fs::remove_file(path).map_err(|source| InstallError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// Re-attest one scheduler definition through a trusted no-follow parent
/// descriptor immediately before unlinking it.
///
/// System manager calls happen before this helper, so the earlier
/// classification is only a locator. The leaf is reopened with `O_NOFOLLOW`
/// through the held parent, its bytes and version are compared to the receipt,
/// and `fstatat(..., AT_SYMLINK_NOFOLLOW)` must still name that inode. A
/// substituted file is never deleted.
///
/// Residual gap: a same-UID process can still rename or replace the name
/// between the final `fstatat` and `unlinkat`. POSIX has no atomic
/// "verify-this-inode-then-unlink-this-name" primitive; this code does not
/// claim to defend against that same-UID syscall race.
#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
fn remove_verified_scheduler_file(file: &SchedulerFile) -> Result<(), InstallError> {
    use std::ffi::CString;
    use std::io::Read as _;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    let path = &file.path;
    let parent = path.parent().expect("scheduler file has a parent");
    let name = path
        .file_name()
        .ok_or_else(|| InstallError::Invalid(format!("{} has no file name", path.display())))?;
    let resolved = inputs::trusted_directory(parent).map_err(|error| {
        InstallError::Drift(format!(
            "owned scheduler parent {} is no longer trusted: {error}",
            parent.display()
        ))
    })?;
    if resolved != parent {
        return Err(InstallError::Drift(format!(
            "owned scheduler parent {} is aliased; refusing to unlink",
            parent.display()
        )));
    }
    let parent_c = CString::new(parent.as_os_str().as_bytes()).map_err(|_| {
        InstallError::Invalid(format!(
            "scheduler parent {} contains NUL",
            parent.display()
        ))
    })?;
    let name_c = CString::new(name.as_bytes()).map_err(|_| {
        InstallError::Invalid(format!(
            "scheduler file name {} contains NUL",
            name.to_string_lossy()
        ))
    })?;
    let directory = {
        let raw = unsafe {
            libc::open(
                parent_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(InstallError::Io {
                path: parent.to_path_buf(),
                source: io::Error::last_os_error(),
            });
        }
        unsafe { fs::File::from_raw_fd(raw) }
    };
    let named_parent = fs::symlink_metadata(parent).map_err(|source| InstallError::Io {
        path: parent.to_path_buf(),
        source,
    })?;
    let opened_parent = directory.metadata().map_err(|source| InstallError::Io {
        path: parent.to_path_buf(),
        source,
    })?;
    if !opened_parent.is_dir()
        || opened_parent.uid() != unsafe { libc::geteuid() }
        || opened_parent.dev() != named_parent.dev()
        || opened_parent.ino() != named_parent.ino()
    {
        return Err(InstallError::Drift(format!(
            "owned scheduler parent {} changed before unlink",
            parent.display()
        )));
    }
    let mut opened = {
        let raw = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name_c.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(InstallError::Io {
                path: path.to_path_buf(),
                source: io::Error::last_os_error(),
            });
        }
        unsafe { fs::File::from_raw_fd(raw) }
    };
    let before = opened.metadata().map_err(|source| InstallError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !before.is_file()
        || before.nlink() != 1
        || before.mode() & 0o022 != 0
        || before.uid() != unsafe { libc::geteuid() }
    {
        return Err(InstallError::Drift(format!(
            "owned scheduler definition {} is no longer a private singly-linked file",
            path.display()
        )));
    }
    let mut bytes = Vec::new();
    opened
        .read_to_end(&mut bytes)
        .map_err(|source| InstallError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    let after = opened.metadata().map_err(|source| InstallError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if bytes != file.contents
        || bytes.len() as u64 != before.len()
        || before.len() != after.len()
        || before.dev() != after.dev()
        || before.ino() != after.ino()
        || before.mode() != after.mode()
        || before.nlink() != after.nlink()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
        || before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
    {
        return Err(InstallError::Drift(format!(
            "owned scheduler definition {} changed before unlink",
            path.display()
        )));
    }
    let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
    if unsafe {
        libc::fstatat(
            directory.as_raw_fd(),
            name_c.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(InstallError::Io {
            path: path.to_path_buf(),
            source: io::Error::last_os_error(),
        });
    }
    let stat = unsafe { stat.assume_init() };
    // Residual same-UID syscall gap documented above: the final name check and
    // unlinkat are necessarily separate syscalls.
    if stat.st_dev as u64 != before.dev() || stat.st_ino as u64 != before.ino() {
        return Err(InstallError::Drift(format!(
            "owned scheduler definition {} was substituted before unlink",
            path.display()
        )));
    }
    let current_parent = fs::symlink_metadata(parent).map_err(|source| InstallError::Io {
        path: parent.to_path_buf(),
        source,
    })?;
    if current_parent.dev() != opened_parent.dev() || current_parent.ino() != opened_parent.ino() {
        return Err(InstallError::Drift(format!(
            "owned scheduler parent {} was substituted before unlink",
            parent.display()
        )));
    }
    if unsafe { libc::unlinkat(directory.as_raw_fd(), name_c.as_ptr(), 0) } != 0 {
        return Err(InstallError::Io {
            path: path.to_path_buf(),
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn remove_verified_scheduler_file(file: &SchedulerFile) -> Result<(), InstallError> {
    match read_regular(&file.path)? {
        Some(bytes) if bytes == file.contents => remove_file(&file.path),
        _ => Err(InstallError::Drift(format!(
            "owned scheduler definition {} changed before unlink",
            file.path.display()
        ))),
    }
}

fn effective_hooks_path(
    git: &Path,
    home: &Path,
    global: Option<&Path>,
    no_system: bool,
) -> Result<Option<PathBuf>, InstallError> {
    // A user-level install must not be redirected by a repository-local value
    // in the directory the CLI happens to run from. Global wins over system;
    // both are effective user-level sources independent of cwd.
    if let Some(path) = scoped_hooks_path(git, home, global, no_system, "--global", "global")? {
        return Ok(Some(path));
    }
    if !no_system
        && let Some(path) = scoped_hooks_path(git, home, global, no_system, "--system", "system")?
    {
        return Ok(Some(path));
    }
    Ok(None)
}

fn scoped_hooks_path(
    git: &Path,
    home: &Path,
    global: Option<&Path>,
    no_system: bool,
    scope: &str,
    label: &str,
) -> Result<Option<PathBuf>, InstallError> {
    let output = git_config(
        git,
        home,
        global,
        no_system,
        &[scope, "--get", "core.hooksPath"],
    )?;
    if output.status.code() == Some(1) {
        return Ok(None);
    }
    if !output.status.success() {
        return Err(InstallError::Invalid(format!(
            "cannot read {label} core.hooksPath: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if text.is_empty() {
        return Err(InstallError::Invalid(format!(
            "{label} core.hooksPath is empty"
        )));
    }
    let path = PathBuf::from(text);
    validate_absolute_clean(&path, &format!("{label} core.hooksPath"))?;
    Ok(Some(path))
}

fn global_hooks_path(
    git: &Path,
    home: &Path,
    global: Option<&Path>,
    no_system: bool,
) -> Result<Option<PathBuf>, InstallError> {
    let output = git_config(
        git,
        home,
        global,
        no_system,
        &["--global", "--get", "core.hooksPath"],
    )?;
    if output.status.code() == Some(1) {
        return Ok(None);
    }
    if !output.status.success() {
        return Err(InstallError::Invalid(format!(
            "cannot read global core.hooksPath: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if text.is_empty() {
        Ok(None)
    } else {
        Ok(Some(PathBuf::from(text)))
    }
}

fn set_global_hooks_path(
    git: &Path,
    home: &Path,
    global: Option<&Path>,
    no_system: bool,
    hooks: &Path,
) -> Result<(), InstallError> {
    let output = git_config(
        git,
        home,
        global,
        no_system,
        &["--global", "core.hooksPath", &path_string(hooks)],
    )?;
    if output.status.success() {
        Ok(())
    } else {
        Err(InstallError::Invalid(format!(
            "cannot set global core.hooksPath: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

fn unset_global_hooks_path(
    git: &Path,
    home: &Path,
    global: Option<&Path>,
    no_system: bool,
) -> Result<(), InstallError> {
    let output = git_config(
        git,
        home,
        global,
        no_system,
        &["--global", "--unset", "core.hooksPath"],
    )?;
    if output.status.success() || output.status.code() == Some(5) {
        Ok(())
    } else {
        Err(InstallError::Invalid(format!(
            "cannot unset global core.hooksPath: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

fn git_config(
    git: &Path,
    home: &Path,
    global: Option<&Path>,
    no_system: bool,
    args: &[&str],
) -> Result<std::process::Output, InstallError> {
    let mut command = Command::new(git);
    command.args(["config"]).args(args).current_dir(home);
    if let Some(global) = global {
        command.env("GIT_CONFIG_GLOBAL", global);
    }
    if no_system {
        command.env("GIT_CONFIG_NOSYSTEM", "1");
    }
    command.output().map_err(|source| InstallError::Io {
        path: git.to_path_buf(),
        source,
    })
}

/// Re-export the hidden hook runner used by the generated wrapper.
pub use hook_runner::{HookSeedReport, run_hook_seed};

#[cfg(all(test, unix))]
mod member_reuse_wrapper_tests {
    use super::*;

    fn receipt(plan: &git_hook::HookPlan, no_local_reuse: bool) -> InstallReceipt {
        InstallReceipt {
            schema: receipt::SCHEMA.to_owned(),
            pending: false,
            launchd_cleanup_started: false,
            version: "test".to_owned(),
            argv: Vec::new(),
            inputs: PathBuf::from("/tmp/inputs.json"),
            ferun_executable: PathBuf::from("/usr/bin/ferun"),
            cargo: PathBuf::from("/usr/bin/cargo"),
            no_local_reuse,
            platform: Platform::SystemdUser,
            hook: HookReceipt {
                hooks_dir: plan.path.parent().unwrap().to_path_buf(),
                hook_path: plan.path.clone(),
                contents: plan.contents.clone(),
                sha256: plan.sha256.clone(),
                chained: plan.chain.entries.iter().map(ChainedKind::from).collect(),
                original: None,
                forwarders: Vec::new(),
            },
            git: GitReceipt {
                effective_hooks_path: plan.path.parent().unwrap().to_path_buf(),
                set_global: false,
            },
            profile: None,
            scheduler: SchedulerReceipt {
                platform: Platform::SystemdUser,
                definition_dir: PathBuf::from("/tmp/units"),
                files: Vec::new(),
                links: Vec::new(),
                registered: false,
                non_registration: None,
            },
        }
    }

    fn spec(no_local_reuse: bool) -> HookSpec {
        HookSpec {
            hooks_dir: PathBuf::from("/tmp/hooks"),
            ferun_executable: PathBuf::from("/usr/bin/ferun"),
            inputs: PathBuf::from("/tmp/inputs.json"),
            cargo: PathBuf::from("/usr/bin/cargo"),
            no_local_reuse,
            chain: git_hook::Chain::default(),
        }
    }

    #[test]
    fn explicit_opt_in_wrapper_is_accepted() {
        let plan = git_hook::plan(&spec(false)).unwrap();
        let receipt = receipt(&plan, false);
        verify_existing_member_reuse_wrapper(&receipt).unwrap();
    }

    #[test]
    fn pre_a6_empty_flag_wrapper_is_refused_with_reinstall_guidance() {
        let plan = git_hook::plan(&spec(false)).unwrap();
        let receipt = receipt(&plan, false);
        let current = std::str::from_utf8(&plan.contents).unwrap();
        let legacy = current.replace("local_reuse_flag='--reuse-members'", "local_reuse_flag=''");
        assert_ne!(legacy, current);
        let legacy_bytes = legacy.into_bytes();
        let mut legacy_receipt = receipt;
        legacy_receipt.hook.contents = legacy_bytes.clone();
        legacy_receipt.hook.sha256 = sha::digest_hex(&legacy_bytes);

        let error = verify_existing_member_reuse_wrapper(&legacy_receipt).unwrap_err();
        let message = error.to_string();
        assert!(message.contains("ferun uninstall"), "{message}");
        assert!(message.contains("--reuse-members"), "{message}");
        assert!(message.contains("Nothing was modified"), "{message}");
    }

    #[test]
    fn cold_wrapper_uses_the_legacy_opt_out_and_is_accepted() {
        let plan = git_hook::plan(&spec(true)).unwrap();
        let text = std::str::from_utf8(&plan.contents).unwrap();
        assert!(
            text.contains("local_reuse_flag='--no-local-reuse'"),
            "{text}"
        );
        let receipt = receipt(&plan, true);
        verify_existing_member_reuse_wrapper(&receipt).unwrap();
    }
}

#[cfg(all(test, unix))]
mod scheduler_file_removal_tests {
    use super::*;

    fn definition() -> (tempfile::TempDir, SchedulerFile) {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        let directory = root.join("units");
        fs::create_dir_all(&directory).unwrap();
        let files = scheduler::render_definitions(
            Platform::SystemdUser,
            &[
                root.join("ferun").to_string_lossy().into_owned(),
                "maintain".to_owned(),
                "--inputs".to_owned(),
                root.join("inputs.json").to_string_lossy().into_owned(),
            ],
            &directory,
            "",
            None,
        )
        .unwrap();
        let file = files.into_iter().next().unwrap();
        fs::write(&file.path, &file.contents).unwrap();
        (temp, file)
    }

    #[test]
    fn exact_bytes_are_reverified_and_removed_through_the_parent_descriptor() {
        let (_temp, file) = definition();
        remove_verified_scheduler_file(&file).unwrap();
        assert!(!file.path.exists());
    }

    #[test]
    fn a_substituted_definition_is_never_unlinked() {
        let (_temp, file) = definition();
        fs::write(&file.path, b"substituted scheduler definition\n").unwrap();
        let error = remove_verified_scheduler_file(&file).unwrap_err();
        assert!(
            error.to_string().contains("changed before unlink"),
            "{error}"
        );
        assert!(
            file.path.exists(),
            "substituted bytes must remain untouched"
        );
    }
}

#[cfg(test)]
mod windows_path_tests {
    use super::windows_git_shell_text;

    #[test]
    fn extended_drive_and_unc_paths_become_git_shell_spellings() {
        assert_eq!(
            windows_git_shell_text(r"\\?\C:\Users\me\ferun.exe"),
            "C:/Users/me/ferun.exe"
        );
        assert_eq!(
            windows_git_shell_text(r"\\?\UNC\server\share\ferun.exe"),
            "//server/share/ferun.exe"
        );
        assert_eq!(
            windows_git_shell_text(r"C:\Users\me\ferun.exe"),
            "C:/Users/me/ferun.exe"
        );
        assert_eq!(
            windows_git_shell_text(r"\\?\Volume{0123}\ferun.exe"),
            r"\\?\Volume{0123}\ferun.exe"
        );
    }
}
