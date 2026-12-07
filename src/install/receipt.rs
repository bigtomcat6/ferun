//! Transactional install receipt.
//!
//! The receipt is written before external changes with `pending: true`, then
//! rewritten after every owned change succeeds. Recovery re-hashes stored
//! bytes and verifies ownership before undoing any pending changes.

use super::git_hook::ChainedHook;
#[cfg(target_os = "macos")]
use super::inputs;
use super::scheduler::{
    NonRegistration, Platform, SYSTEMD_WANTS_DIR, SchedulerFile, SchedulerLink,
};
use super::sha256;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Receipt schema version.
pub const SCHEMA: &str = "ferun.install.receipt/v1";
/// Receipt file name inside the Ferun state directory.
pub const RECEIPT_FILE_NAME: &str = "install-receipt.json";
/// Hard cap for the small launchd JSON receipt.
#[cfg(target_os = "macos")]
const MAX_RECEIPT_BYTES: u64 = 1024 * 1024;

/// Exact managed hook evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookReceipt {
    pub hooks_dir: PathBuf,
    pub hook_path: PathBuf,
    pub contents: Vec<u8>,
    pub sha256: String,
    pub chained: Vec<ChainedKind>,
    pub original: Option<OriginalHook>,
    /// Repository-hook forwarders owned only when Ferun created the hooks dir.
    pub forwarders: Vec<OwnedFile>,
}

/// One owned hook forwarder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnedFile {
    pub path: PathBuf,
    pub contents: Vec<u8>,
    pub sha256: String,
}

/// Serialized form of [`ChainedHook`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainedKind {
    Path { path: PathBuf },
    RepositoryDefault,
}

impl From<&ChainedHook> for ChainedKind {
    fn from(value: &ChainedHook) -> Self {
        match value {
            ChainedHook::Path(path) => Self::Path { path: path.clone() },
            ChainedHook::RepositoryDefault => Self::RepositoryDefault,
        }
    }
}

/// Backed-up original hook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginalHook {
    pub backup_path: PathBuf,
    pub sha256: String,
    pub len: u64,
}

/// Git configuration state owned by Ferun.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitReceipt {
    pub effective_hooks_path: PathBuf,
    /// True only when Ferun set the global value because it was absent.
    pub set_global: bool,
}

/// Cargo profile state owned by Ferun.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileReceipt {
    pub path: PathBuf,
    pub inserted: Vec<u8>,
    pub inserted_sha256: String,
    pub original_was_absent: bool,
}

impl ProfileReceipt {
    pub fn verify(&self) -> bool {
        sha256::digest_hex(&self.inserted) == self.inserted_sha256
    }
}

/// Scheduler state owned by Ferun.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchedulerReceipt {
    pub platform: Platform,
    pub definition_dir: PathBuf,
    pub files: Vec<SchedulerFile>,
    /// Exact owned enable symlinks. Empty for launchd and for the typed
    /// non-registration partial receipt.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<SchedulerLink>,
    pub registered: bool,
    /// Deliberate typed non-registration. Present only when no native entry was
    /// ever created or claimed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub non_registration: Option<NonRegistration>,
}

/// Complete install receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallReceipt {
    pub schema: String,
    pub pending: bool,
    /// The launchd job was stopped before removing receipt-owned log names.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub launchd_cleanup_started: bool,
    pub version: String,
    pub argv: Vec<String>,
    pub inputs: PathBuf,
    pub ferun_executable: PathBuf,
    pub cargo: PathBuf,
    pub no_local_reuse: bool,
    pub platform: Platform,
    pub hook: HookReceipt,
    pub git: GitReceipt,
    pub profile: Option<ProfileReceipt>,
    pub scheduler: SchedulerReceipt,
}

impl InstallReceipt {
    /// Re-hash every stored sequence and validate the fixed argv shape.
    pub fn verify(&self) -> Result<(), ReceiptError> {
        if self.schema != SCHEMA {
            return Err(ReceiptError::Invalid("schema mismatch".to_owned()));
        }
        if self.argv.len() != 4
            || self.argv[1] != "maintain"
            || self.argv[2] != "--inputs"
            || Path::new(&self.argv[0]) != self.ferun_executable
            || Path::new(&self.argv[3]) != self.inputs
        {
            return Err(ReceiptError::Invalid(
                "argv is not the fixed [ferun, maintain, --inputs, inputs] contract".to_owned(),
            ));
        }
        if sha256::digest_hex(&self.hook.contents) != self.hook.sha256 {
            return Err(ReceiptError::Invalid("hook digest mismatch".to_owned()));
        }
        if self.hook.hook_path != self.hook.hooks_dir.join(super::git_hook::HOOK_FILE_NAME) {
            return Err(ReceiptError::Invalid(
                "hook path is not under hooks_dir".to_owned(),
            ));
        }
        if let Some(original) = &self.hook.original
            && (!original.backup_path.is_absolute() || original.sha256.len() != 64)
        {
            return Err(ReceiptError::Invalid(
                "original hook receipt is invalid".to_owned(),
            ));
        }
        if let Some(profile) = &self.profile
            && !profile.verify()
        {
            return Err(ReceiptError::Invalid("profile digest mismatch".to_owned()));
        }
        if self.scheduler.platform != self.platform {
            return Err(ReceiptError::Invalid(
                "scheduler platform mismatch".to_owned(),
            ));
        }
        if self.scheduler.registered && self.scheduler.non_registration.is_some() {
            return Err(ReceiptError::Invalid(
                "a registered scheduler cannot carry a non-registration reason".to_owned(),
            ));
        }
        if self.scheduler.files.is_empty() {
            if self.scheduler.non_registration.is_none() {
                return Err(ReceiptError::Invalid(
                    "scheduler digest mismatch".to_owned(),
                ));
            }
        } else if self.scheduler.files.iter().any(|file| !file.verify()) {
            return Err(ReceiptError::Invalid(
                "scheduler digest mismatch".to_owned(),
            ));
        }
        if self.scheduler.links.is_empty() {
            if self.scheduler.registered && self.platform == Platform::SystemdUser {
                return Err(ReceiptError::Invalid(
                    "a registered systemd scheduler must carry its exact enable link".to_owned(),
                ));
            }
        } else {
            if !self.scheduler.registered || self.platform != Platform::SystemdUser {
                return Err(ReceiptError::Invalid(
                    "only a registered systemd scheduler may carry enable links".to_owned(),
                ));
            }
            let timer = self
                .scheduler
                .files
                .iter()
                .find(|file| {
                    file.path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.ends_with(".timer"))
                })
                .ok_or_else(|| {
                    ReceiptError::Invalid(
                        "a systemd enable link requires a receipt-owned timer".to_owned(),
                    )
                })?;
            let timer_name = timer.path.file_name().expect("timer path has a file name");
            let expected_path = self
                .scheduler
                .definition_dir
                .join(SYSTEMD_WANTS_DIR)
                .join(timer_name);
            let expected_target = Path::new("..").join(timer_name);
            if self.scheduler.links.len() != 1
                || self.scheduler.links[0].path != expected_path
                || self.scheduler.links[0].target != expected_target
            {
                return Err(ReceiptError::Invalid(
                    "systemd enable link does not match the receipt-owned timer".to_owned(),
                ));
            }
        }
        let launchd = self
            .scheduler
            .files
            .first()
            .and_then(SchedulerFile::launchd_evidence);
        if (self.launchd_cleanup_started && launchd.is_none())
            || launchd.is_some_and(|evidence| {
                evidence.stdout_log.is_none() || evidence.stderr_log.is_none()
            })
        {
            return Err(ReceiptError::Invalid(
                "launchd cleanup requires both receipt-bound log identities".to_owned(),
            ));
        }
        if self.scheduler.non_registration.is_some()
            && (self.platform == Platform::Launchd || !self.scheduler.files.is_empty())
        {
            return Err(ReceiptError::Invalid(
                "a partial receipt cannot claim scheduler files or a launchd job".to_owned(),
            ));
        }
        let expected = if let Some(file) = self.scheduler.files.first() {
            super::scheduler::render_definitions(
                self.platform,
                &self.argv,
                &self.scheduler.definition_dir,
                file.launchd_nonce(),
                launchd,
            )
            .map_err(|error| ReceiptError::Invalid(error.to_string()))?
        } else {
            Vec::new()
        };
        if self.scheduler.files != expected
            || (!self.pending
                && !self.scheduler.registered
                && self.scheduler.non_registration.is_none())
        {
            return Err(ReceiptError::Invalid(
                "scheduler definitions or registration state do not match the receipt".to_owned(),
            ));
        }
        Ok(())
    }

    /// Confirm the receipt still describes the same inputs paths and flags.
    pub fn matches_request(&self, request: &ReceiptRequest<'_>) -> bool {
        self.ferun_executable == request.ferun_executable
            && self.inputs == request.inputs
            && self.cargo == request.cargo
            && self.no_local_reuse == request.no_local_reuse
            && self.profile.is_some() == request.slim_debuginfo
            && (!self.git.set_global || self.hook.hooks_dir == request.hook_root)
            && self.platform == request.platform
    }
}

/// Receipt loading or validation failure.
#[derive(Debug)]
pub enum ReceiptError {
    Io { path: PathBuf, source: io::Error },
    Parse { path: PathBuf, message: String },
    Invalid(String),
    Pending { path: PathBuf },
}

impl std::fmt::Display for ReceiptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(f, "cannot read receipt {}: {source}", path.display())
            }
            Self::Parse { path, message } => {
                write!(f, "invalid receipt {}: {message}", path.display())
            }
            Self::Invalid(message) => write!(f, "invalid receipt: {message}"),
            Self::Pending { path } => write!(
                f,
                "install receipt {} is pending; a previous install did not complete, so                  refusing to guess",
                path.display()
            ),
        }
    }
}

impl std::error::Error for ReceiptError {}

/// Read a completed receipt if it exists. A pending receipt is refused.
pub fn load(path: &Path, platform: Platform) -> Result<Option<InstallReceipt>, ReceiptError> {
    load_including_pending(path, false, platform)
}

/// Read a receipt, optionally accepting a pending one so uninstall can roll a
/// crashed transaction back with the same byte-exact checks.
pub fn load_including_pending(
    path: &Path,
    allow_pending: bool,
    platform: Platform,
) -> Result<Option<InstallReceipt>, ReceiptError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(ReceiptError::Invalid(
                    "receipt must not be a symlink".to_owned(),
                ));
            }
            if !metadata.is_file() {
                return Err(ReceiptError::Invalid(
                    "receipt must be a regular file".to_owned(),
                ));
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(ReceiptError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    }
    let bytes = read_bytes(path, platform)?;
    let receipt: InstallReceipt =
        serde_json::from_slice(&bytes).map_err(|error| ReceiptError::Parse {
            path: path.to_path_buf(),
            message: error.to_string(),
        })?;
    receipt.verify()?;
    if receipt.pending && !allow_pending {
        return Err(ReceiptError::Pending {
            path: path.to_path_buf(),
        });
    }
    Ok(Some(receipt))
}

fn read_bytes(path: &Path, platform: Platform) -> Result<Vec<u8>, ReceiptError> {
    #[cfg(target_os = "macos")]
    if platform == Platform::Launchd {
        let (resolved, bytes) =
            inputs::read_owned_file(path, MAX_RECEIPT_BYTES).map_err(|error| {
                ReceiptError::Invalid(format!(
                    "receipt {} is not an owned, stable regular file: {error}",
                    path.display()
                ))
            })?;
        if resolved != path {
            return Err(ReceiptError::Invalid(format!(
                "receipt {} resolves to {}; refusing an aliased receipt",
                path.display(),
                resolved.display()
            )));
        }
        return Ok(bytes);
    }
    let _ = platform;
    fs::read(path).map_err(|source| ReceiptError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// Borrowed request identity used for idempotence checks.
pub struct ReceiptRequest<'a> {
    pub ferun_executable: &'a Path,
    pub inputs: &'a Path,
    pub cargo: &'a Path,
    pub no_local_reuse: bool,
    pub slim_debuginfo: bool,
    pub hook_root: &'a Path,
    pub platform: Platform,
}
