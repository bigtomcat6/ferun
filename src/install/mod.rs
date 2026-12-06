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
pub use inputs::{InputsError, MaintenanceInputs, MaintenanceTarget};
pub use maintenance::{
    MaintenanceError, MaintenanceReport, MaintenanceTargetReport, run as run_maintenance,
};
pub use receipt::ReceiptError;
pub use scheduler::{Platform, Scheduler, SchedulerError, SchedulerFile};

use git_hook::{ChainedHook, HookSpec};
use receipt::{
    ChainedKind, GitReceipt, HookReceipt, InstallReceipt, OriginalHook, ProfileReceipt,
    SchedulerReceipt,
};
use scheduler::SystemScheduler;
use serde::Serialize;
use sha256 as sha;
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
}

/// Install with the real host scheduler.
pub fn install(options: &InstallOptions) -> Result<InstallReport, InstallError> {
    let mut scheduler = SystemScheduler;
    install_with(options, &mut scheduler)
}

/// Install with an injected scheduler seam.
pub fn install_with(
    options: &InstallOptions,
    scheduler: &mut dyn Scheduler,
) -> Result<InstallReport, InstallError> {
    validate_install_options(options)?;
    scheduler.preflight(options.platform)?;
    MaintenanceInputs::load(&options.inputs)?;
    let receipt_path = receipt_path(&options.state_dir);
    let existing = receipt::load(&receipt_path)?;

    if let Some(existing) = existing {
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
        verify_installed_drift(&existing, options)?;
        scheduler.verify_live(existing.platform, &existing.scheduler.files)?;
        return Ok(report_from_receipt(&existing, receipt_path, false));
    }

    let argv = maintenance_argv(options);
    let hooks = preflight_hook(options)?;
    let profile = preflight_profile(options)?;
    let scheduler_files = preflight_scheduler(options, &argv)?;

    ensure_dir(&options.state_dir, 0o700)?;
    ensure_dir(
        receipt_path.parent().expect("receipt path has a parent"),
        0o700,
    )?;

    let pending = InstallReceipt {
        schema: receipt::SCHEMA.to_owned(),
        pending: true,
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
            registered: false,
        },
    };
    write_json_new(&receipt_path, &pending)?;

    let mut applied = Applied::default();
    let result = (|| -> Result<InstallReceipt, InstallError> {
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
            ensure_dir(
                file.path.parent().expect("scheduler file has a parent"),
                0o755,
            )?;
            write_new(&file.path, &file.contents, 0o644)?;
            applied.scheduler_files.push(file.path.clone());
        }
        applied.registration_attempted = true;
        scheduler.register(options.platform, &scheduler_files)?;

        let mut complete = pending.clone();
        complete.pending = false;
        complete.scheduler.registered = true;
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
    let mut scheduler = SystemScheduler;
    uninstall_with(options, &mut scheduler)
}

/// Uninstall with an injected scheduler seam.
pub fn uninstall_with(
    options: &UninstallOptions,
    scheduler: &mut dyn Scheduler,
) -> Result<UninstallReport, InstallError> {
    validate_uninstall_options(options)?;
    let path = receipt_path(&options.state_dir);
    let Some(receipt) = receipt::load_including_pending(&path, true)? else {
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
        });
    };

    validate_receipt_locations(&receipt, options)?;
    scheduler.preflight(receipt.platform)?;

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
            Some(bytes) if bytes == file.contents => remove_scheduler.push(file.path.clone()),
            Some(_) => {
                return Err(InstallError::Drift(format!(
                    "owned scheduler definition {} changed after install",
                    file.path.display()
                )));
            }
        }
    }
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

    if receipt.scheduler.registered || (receipt.pending && !remove_scheduler.is_empty()) {
        // A pending receipt that already wrote its exact definitions may have
        // registered the entry just before the crash. A failure before any
        // owned definition existed is not treated as authorization to touch a
        // possibly unrelated fixed-name registration.
        scheduler.unregister(receipt.platform, &receipt.scheduler.files)?;
    }
    for path in &remove_scheduler {
        remove_file(path)?;
    }
    scheduler.reload(receipt.platform)?;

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
        scheduler: Some(SchedulerEvidence {
            platform: receipt.platform,
            definition_dir: receipt.scheduler.definition_dir,
            files: receipt
                .scheduler
                .files
                .iter()
                .map(|file| file.path.clone())
                .collect(),
            registered: false,
        }),
        profile_path: receipt.profile.map(|profile| profile.path),
    })
}

fn maintenance_argv(options: &InstallOptions) -> Vec<String> {
    vec![
        path_string(&options.ferun_executable),
        "maintain".to_owned(),
        "--inputs".to_owned(),
        path_string(&options.inputs),
    ]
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
        scheduler: SchedulerEvidence {
            platform: receipt.scheduler.platform,
            definition_dir: receipt.scheduler.definition_dir.clone(),
            files: receipt
                .scheduler
                .files
                .iter()
                .map(|file| file.path.clone())
                .collect(),
            registered: receipt.scheduler.registered,
        },
        receipt: receipt_path,
        maintenance_apply_supported: !cfg!(windows),
        maintenance_note: if cfg!(windows) {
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
) -> Result<Vec<SchedulerFile>, InstallError> {
    let definition_dir = scheduler::definition_dir(options.platform, &options.home);
    validate_absolute_clean(&definition_dir, "scheduler definition directory")?;
    let nonce = scheduler::new_nonce(options.platform)?;
    let files = scheduler::render_definitions(options.platform, argv, &definition_dir, &nonce)?;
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
    registration_attempted: bool,
}

fn rollback(
    options: &InstallOptions,
    pending: &InstallReceipt,
    applied: &Applied,
    scheduler: &mut dyn Scheduler,
) -> bool {
    let mut clean = true;
    let scheduler_clean = !applied.registration_attempted
        || scheduler
            .unregister(options.platform, &pending.scheduler.files)
            .is_ok();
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
            .is_some_and(|file| {
                read_regular(path)
                    .is_ok_and(|current| current.as_deref() == Some(file.contents.as_slice()))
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
