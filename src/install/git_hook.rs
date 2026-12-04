//! Pure planning for Ferun's global Git `post-checkout` wrapper.
//!
//! The wrapper is a portable POSIX `/bin/sh` script because Git for Windows
//! executes hooks with the shell shipped by Git, not with a native Windows
//! shell. This module only validates facts supplied by the caller, renders the
//! exact script bytes, and keeps a byte-exact receipt. It never reads or writes
//! a file, Git config, or hook directory and it never runs a process. The
//! caller is responsible for the lock, atomic write, executable mode, and the
//! separate global Git configuration transaction.
//!
//! # Deliberate boundaries
//!
//! * The Ferun executable and every chained hook path must be absolute,
//!   lexically normalized, UTF-8, and free of NUL/CR/LF. On Windows the caller
//!   must supply the POSIX spelling Git's shell can execute (for example
//!   `/c/...`), not a native `C:\...` spelling.
//! * The wrapper embeds only quoted path literals and fixed shell syntax. It
//!   never `eval`s, sources, or interpolates an unchecked hook string.
//! * A wrapper file is installed only at `post-checkout` in
//!   `hooks_dir`. An existing file at that path is never overwritten, even if
//!   it resembles a wrapper. The caller must remove it through the receipt
//!   path after proving it is intact.
//! * A global `core.hooksPath` redirect can mask every other hook name. This
//!   module refuses a relative or ambiguous origin, and refuses an absent or
//!   different absolute origin unless the caller explicitly proves that the
//!   redirect preserves every other enabled hook. No global setting is written
//!   here.
//! * At most one pre-existing hook is chained: either an explicit global hook
//!   path or the repository's default common-directory hook resolved at run
//!   time. It is not duplicated when it resolves to this wrapper itself.
//! * Seed is attempted only for a newly created branch checkout (three hook
//!   arguments, a 40- or 64-digit all-zero previous OID, and branch flag `1`)
//!   from the top level of a worktree containing a regular `Cargo.toml`.
//!   The command is exactly `<trusted-ferun> seed <worktree>`. A normal
//!   checkout, a non-Rust tree, a malformed invocation, or a recursive wrapper
//!   invocation does not invoke seed.
//! * The chained hook is executed first with the original arguments. Its
//!   non-zero exit status is returned unchanged and seed is not attempted. If
//!   it succeeds and seed fails, the wrapper reports the seed failure on stderr
//!   but exits zero: seed is best effort and must not turn a successful Git
//!   checkout into a reported checkout failure.
//!
//! The slice is intentionally not declared from `lib.rs` yet; a parent install
//! entrypoint will own the module and its filesystem transaction.

use std::fmt;
use std::path::{Path, PathBuf};

/// Exact hook basename understood by Git.
pub const HOOK_FILE_NAME: &str = "post-checkout";

/// Environment variable that marks a seed invocation already in progress.
pub const RECURSION_ENV: &str = "FERUN_GIT_HOOK_ACTIVE";

/// Opening sentinel of the managed wrapper.
pub const BEGIN_MARKER: &str = "# >>> ferun-managed git post-checkout v1 begin >>>";
/// Closing sentinel of the managed wrapper.
pub const END_MARKER: &str = "# <<< ferun-managed git post-checkout v1 end <<<";

/// The effective user-level `core.hooksPath` value as seen by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HooksPathOrigin {
    /// No effective user-level value exists. A redirect needs explicit proof.
    Unset,
    /// One literal, absolute value.
    Absolute(PathBuf),
    /// A relative literal value. Always refused because its meaning depends on
    /// the repository and the caller cannot prove what it masks.
    Relative(PathBuf),
    /// Includes, multiple values, an unreadable config, or another ambiguity.
    Ambiguous,
}

/// The single pre-existing hook to run before seed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainedHook {
    /// The caller established that no pre-existing hook was selected.
    None,
    /// One explicit absolute global hook path. It is never adopted or edited.
    Global(PathBuf),
    /// Resolve `<git-common-dir>/hooks/post-checkout` at hook run time.
    RepositoryDefault,
}

/// All inputs needed to render and validate a wrapper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookSpec {
    /// Absolute, normalized hooks directory that will contain the wrapper.
    pub hooks_dir: PathBuf,
    /// Absolute, normalized, trusted Ferun executable.
    pub ferun_executable: PathBuf,
    /// The one existing hook to chain, if any.
    pub existing_hook: ChainedHook,
    /// Effective user-level `core.hooksPath` state.
    pub hooks_path: HooksPathOrigin,
    /// The caller's proof that changing `hooks_path` to `hooks_dir` does not
    /// mask any enabled hook. Ignored when `hooks_path` already names
    /// `hooks_dir`; otherwise it is required. A true value means every other
    /// hook name remains reachable (for example through equivalent forwarders
    /// in the new directory), not merely that no hook is known at this moment.
    pub redirect_preserves_other_hooks: bool,
}

impl HookSpec {
    /// Path of the managed wrapper inside [`Self::hooks_dir`].
    ///
    /// The join is textual so a Windows caller's POSIX `/c/...` hooks
    /// directory keeps the spelling Git's hook shell can execute.
    #[must_use]
    pub fn hook_path(&self) -> PathBuf {
        join_posix(&self.hooks_dir, HOOK_FILE_NAME)
    }
}

/// Exact bytes and identity of a managed wrapper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookReceipt {
    /// Absolute wrapper path that was written.
    pub path: PathBuf,
    /// Exact complete file bytes, including the shebang and final newline.
    pub contents: Vec<u8>,
    /// The trusted executable embedded in those bytes.
    pub ferun_executable: PathBuf,
    /// The chained hook selection embedded in those bytes.
    pub chained_hook: ChainedHook,
}

impl HookReceipt {
    /// Re-render the receipt's own fields and require byte identity.
    ///
    /// This rejects an empty, truncated, edited, or forged receipt before it
    /// can authorize a removal or a drift decision.
    pub fn verify(&self) -> Result<(), HookError> {
        validate_receipt(self)
    }
}

/// Whether a planned install writes a new file or changes nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallAction {
    /// The destination is absent and these exact bytes should be created.
    Create,
    /// The destination already contains exactly these bytes.
    NoChange,
}

/// A planned wrapper creation or idempotent no-op.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallPlan {
    /// Absolute destination path.
    pub path: PathBuf,
    /// Complete replacement contents when `action` is [`InstallAction::Create`].
    pub contents: Vec<u8>,
    /// Receipt for the exact bytes.
    pub receipt: HookReceipt,
    /// Whether the caller should write.
    pub action: InstallAction,
}

/// Whether a planned uninstall removes the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UninstallAction {
    /// The destination is absent; there is nothing to remove.
    AlreadyAbsent,
    /// The exact receipt bytes are present and may be removed.
    Remove,
}

/// A planned receipt-backed removal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UninstallPlan {
    /// Absolute path the receipt names.
    pub path: PathBuf,
    /// Whether the caller should remove it.
    pub action: UninstallAction,
}

/// Receipt-backed state of the destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookState {
    /// No file exists at the receipt path.
    Absent,
    /// The file is byte-identical to the receipt.
    Intact,
    /// Something exists at the receipt path but does not match the receipt.
    Drifted,
}

/// A refused or invalid hook plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookError {
    /// A path role is not absolute, normalized, UTF-8, or safely encodable.
    InvalidPath {
        /// Which input was rejected.
        role: &'static str,
        /// Stable short reason.
        reason: &'static str,
    },
    /// A relative user-level `core.hooksPath` cannot be redirected safely.
    RelativeHooksPath(PathBuf),
    /// The user-level `core.hooksPath` origin is not one unambiguous value.
    AmbiguousHooksPath,
    /// A redirect would or might mask other hooks.
    RedirectWouldMaskHooks,
    /// The explicit chained hook is the wrapper path itself.
    ChainedHookIsWrapper,
    /// The destination already contains different bytes; nothing was adopted.
    DestinationOccupied,
    /// The destination no longer matches the receipt.
    Drifted,
    /// The receipt does not describe this module's exact wrapper.
    InvalidReceipt,
}

impl fmt::Display for HookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath { role, reason } => write!(f, "invalid {role}: {reason}"),
            Self::RelativeHooksPath(path) => write!(
                f,
                "refusing relative core.hooksPath {}; its origin is not safe to redirect",
                path.display()
            ),
            Self::AmbiguousHooksPath => {
                write!(f, "refusing ambiguous core.hooksPath origin")
            }
            Self::RedirectWouldMaskHooks => write!(
                f,
                "refusing a global hooksPath redirect that would mask other hooks"
            ),
            Self::ChainedHookIsWrapper => {
                write!(f, "the chained hook is the managed wrapper itself")
            }
            Self::DestinationOccupied => write!(
                f,
                "destination already contains a hook; refusing to overwrite it"
            ),
            Self::Drifted => write!(
                f,
                "managed hook changed after install; leaving the current bytes untouched"
            ),
            Self::InvalidReceipt => {
                write!(f, "receipt does not describe the exact managed hook")
            }
        }
    }
}

impl std::error::Error for HookError {}

/// Validate and render a wrapper without touching the filesystem.
///
/// `current` is the destination file's current bytes (`None` when absent).
/// A different existing file is refused rather than overwritten or adopted.
pub fn plan_install(spec: &HookSpec, current: Option<&[u8]>) -> Result<InstallPlan, HookError> {
    let valid = validate_spec(spec)?;
    let contents = render_script(&valid.ferun_executable, &valid.chained_hook);
    let action = match current {
        None => InstallAction::Create,
        Some(bytes) if bytes == contents.as_slice() => InstallAction::NoChange,
        Some(_) => return Err(HookError::DestinationOccupied),
    };
    Ok(InstallPlan {
        path: valid.hook_path.clone(),
        receipt: HookReceipt {
            path: valid.hook_path,
            contents: contents.clone(),
            ferun_executable: valid.ferun_executable,
            chained_hook: valid.chained_hook,
        },
        contents,
        action,
    })
}

/// Validate a receipt and classify the destination bytes.
pub fn check_drift(current: Option<&[u8]>, receipt: &HookReceipt) -> Result<HookState, HookError> {
    validate_receipt(receipt)?;
    Ok(match current {
        None => HookState::Absent,
        Some(bytes) if bytes == receipt.contents.as_slice() => HookState::Intact,
        Some(_) => HookState::Drifted,
    })
}

/// Plan removal only while the destination is byte-identical to the receipt.
pub fn plan_uninstall(
    current: Option<&[u8]>,
    receipt: &HookReceipt,
) -> Result<UninstallPlan, HookError> {
    validate_receipt(receipt)?;
    let action = match current {
        None => UninstallAction::AlreadyAbsent,
        Some(bytes) if bytes == receipt.contents.as_slice() => UninstallAction::Remove,
        Some(_) => return Err(HookError::Drifted),
    };
    Ok(UninstallPlan {
        path: receipt.path.clone(),
        action,
    })
}

struct ValidSpec {
    hook_path: PathBuf,
    ferun_executable: PathBuf,
    chained_hook: ChainedHook,
}

fn validate_spec(spec: &HookSpec) -> Result<ValidSpec, HookError> {
    let hooks_dir = normalize_path(&spec.hooks_dir, "hooks directory")?;
    let ferun_executable = normalize_path(&spec.ferun_executable, "ferun executable")?;
    let hook_path = join_posix(&hooks_dir, HOOK_FILE_NAME);
    let chained_hook = normalize_chained_hook(&spec.existing_hook, &hook_path)?;

    match &spec.hooks_path {
        HooksPathOrigin::Relative(path) => {
            return Err(HookError::RelativeHooksPath(path.clone()));
        }
        HooksPathOrigin::Ambiguous => return Err(HookError::AmbiguousHooksPath),
        HooksPathOrigin::Absolute(path) => {
            let origin = normalize_path(path, "core.hooksPath")?;
            if origin != hooks_dir && !spec.redirect_preserves_other_hooks {
                return Err(HookError::RedirectWouldMaskHooks);
            }
        }
        HooksPathOrigin::Unset => {
            if !spec.redirect_preserves_other_hooks {
                return Err(HookError::RedirectWouldMaskHooks);
            }
        }
    }

    Ok(ValidSpec {
        hook_path,
        ferun_executable,
        chained_hook,
    })
}

fn normalize_chained_hook(chain: &ChainedHook, hook_path: &Path) -> Result<ChainedHook, HookError> {
    match chain {
        ChainedHook::None => Ok(ChainedHook::None),
        ChainedHook::RepositoryDefault => Ok(ChainedHook::RepositoryDefault),
        ChainedHook::Global(path) => {
            let path = normalize_path(path, "chained hook")?;
            if path == hook_path {
                return Err(HookError::ChainedHookIsWrapper);
            }
            Ok(ChainedHook::Global(path))
        }
    }
}

fn normalize_path(path: &Path, role: &'static str) -> Result<PathBuf, HookError> {
    let text = path.to_str().ok_or(HookError::InvalidPath {
        role,
        reason: "must be UTF-8",
    })?;
    if text.contains(['\0', '\n', '\r']) {
        return Err(HookError::InvalidPath {
            role,
            reason: "must not contain NUL, CR, or LF",
        });
    }
    if !text.starts_with('/') {
        let reason = if path.is_absolute() {
            "must use a POSIX absolute spelling for Git's hook shell"
        } else {
            "must be absolute"
        };
        return Err(HookError::InvalidPath { role, reason });
    }
    if text.len() > 1 && (text.ends_with('/') || text.contains("//")) {
        return Err(HookError::InvalidPath {
            role,
            reason: "must be lexically normalized",
        });
    }

    for segment in text.split('/') {
        if segment == "." || segment == ".." {
            return Err(HookError::InvalidPath {
                role,
                reason: "must be lexically normalized",
            });
        }
    }
    if text == "/" {
        return Err(HookError::InvalidPath {
            role,
            reason: "must not be the filesystem root",
        });
    }
    // Keep the caller's POSIX spelling exactly. Rebuilding from components
    // would turn `/c/...` into `\c\...` on Windows and Git's shell cannot
    // execute that spelling even though the native path is absolute.
    Ok(PathBuf::from(text))
}

fn join_posix(directory: &Path, name: &str) -> PathBuf {
    let directory = directory.to_string_lossy();
    let directory = directory.trim_end_matches('/');
    if directory.is_empty() {
        PathBuf::from(format!("/{name}"))
    } else {
        PathBuf::from(format!("{directory}/{name}"))
    }
}

fn validate_receipt(receipt: &HookReceipt) -> Result<(), HookError> {
    let path = normalize_path(&receipt.path, "receipt path")?;
    let path_text = path.to_str().expect("normalize_path returned a UTF-8 path");
    let (parent, file_name) = path_text
        .rsplit_once('/')
        .ok_or(HookError::InvalidReceipt)?;
    if parent.is_empty() || file_name != HOOK_FILE_NAME {
        return Err(HookError::InvalidReceipt);
    }
    let ferun_executable = normalize_path(&receipt.ferun_executable, "ferun executable")?;
    let chained_hook = normalize_chained_hook(&receipt.chained_hook, &path)?;
    let expected = render_script(&ferun_executable, &chained_hook);
    if expected != receipt.contents {
        return Err(HookError::InvalidReceipt);
    }
    Ok(())
}

fn render_script(ferun_executable: &Path, chained_hook: &ChainedHook) -> Vec<u8> {
    use std::fmt::Write as _;

    let ferun = quote_posix(
        ferun_executable
            .to_str()
            .expect("normalized Ferun executable is UTF-8"),
    );
    let mut script = String::new();
    script.push_str("#!/bin/sh\n");
    writeln!(script, "{BEGIN_MARKER}").unwrap();
    script.push_str("# Managed by ferun install; do not edit this file directly.\n");
    script.push_str(
        "# The executable and any chained hook are fixed, quoted literals. This\n\
         # wrapper never evals, sources, or re-parses a hook path.\n",
    );
    writeln!(script, "ferun_executable={ferun}").unwrap();

    match chained_hook {
        ChainedHook::None => {
            script.push_str("# No pre-existing hook was selected for chaining.\n");
        }
        ChainedHook::Global(path) => {
            let path = quote_posix(path.to_str().expect("normalized hook path is UTF-8"));
            writeln!(script, "existing_global_hook={path}").unwrap();
            script.push_str(
                "# Run the preserved global hook first. Its non-zero status is exact;\n\
                 # a successful hook lets seed continue.\n\
                 if [ -x \"$existing_global_hook\" ] && ! [ \"$existing_global_hook\" -ef \"$0\" ]; then\n\
                 \t\"$existing_global_hook\" \"$@\"\n\
                 \texisting_status=$?\n\
                 \t[ \"$existing_status\" -eq 0 ] || exit \"$existing_status\"\n\
                 fi\n",
            );
        }
        ChainedHook::RepositoryDefault => {
            writeln!(script, "hook_name={}", quote_posix(HOOK_FILE_NAME)).unwrap();
            script.push_str(
                "# Resolve the repository common hook at run time. The -ef guard\n\
                 # prevents a symlink or copied wrapper from invoking itself.\n\
                 common_dir=$(git rev-parse --git-common-dir 2>/dev/null) || exit 0\n\
                 [ -n \"$common_dir\" ] || exit 0\n\
                 common_dir=$(cd \"$common_dir\" 2>/dev/null && pwd -P) || exit 0\n\
                 repository_hook=\"$common_dir/hooks/$hook_name\"\n\
                 if [ -x \"$repository_hook\" ] && ! [ \"$repository_hook\" -ef \"$0\" ]; then\n\
                 \t\"$repository_hook\" \"$@\"\n\
                 \trepository_status=$?\n\
                 \t[ \"$repository_status\" -eq 0 ] || exit \"$repository_status\"\n\
                 fi\n",
            );
        }
    }

    script.push_str(
        "\n# Seed only a newly created branch checkout. Normal checkouts, file checkouts, malformed\n\
         # invocations, and recursive invocations still run the chained hook above\n\
         # but never touch the working tree.\n\
         if [ \"${FERUN_GIT_HOOK_ACTIVE-}\" = \"1\" ]; then\n\
         \texit 0\n\
         fi\n\
         [ \"$#\" -eq 3 ] || exit 0\n\
         [ \"${3-}\" = \"1\" ] || exit 0\n\
         case ${1-} in\n\
         \t'' | *[!0]*) exit 0 ;;\n\
         esac\n\
         [ \"${#1}\" -eq 40 ] || [ \"${#1}\" -eq 64 ] || exit 0\n\
         case ${2-} in\n\
         \t'') exit 0 ;;\n\
         \t*[!0]*) ;;\n\
         \t*) exit 0 ;;\n\
         esac\n\
         [ \"$(git rev-parse --is-inside-work-tree 2>/dev/null)\" = \"true\" ] || exit 0\n\
         worktree_prefix=$(git rev-parse --show-prefix 2>/dev/null) || exit 0\n\
         [ -z \"$worktree_prefix\" ] || exit 0\n\
         worktree_root=$(pwd -P 2>/dev/null) || exit 0\n\
         [ -n \"$worktree_root\" ] || exit 0\n\
         [ -f \"$worktree_root/Cargo.toml\" ] || exit 0\n\
         if ! FERUN_GIT_HOOK_ACTIVE=1 \"$ferun_executable\" seed \"$worktree_root\"; then\n\
         \tprintf '%s\\n' 'ferun: seed after checkout failed; the Git checkout succeeded' >&2\n\
         fi\n\
         exit 0\n\
         \n",
    );
    writeln!(script, "{END_MARKER}").unwrap();
    script.into_bytes()
}

fn quote_posix(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('\'');
    for character in value.chars() {
        if character == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(character);
        }
    }
    quoted.push('\'');
    quoted
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_spec() -> HookSpec {
        HookSpec {
            hooks_dir: PathBuf::from("/home/u/.config/git/hooks"),
            ferun_executable: PathBuf::from("/opt/ferun's bin/ferun"),
            existing_hook: ChainedHook::Global(PathBuf::from(
                "/home/u/.config/git/old hooks/post-checkout",
            )),
            hooks_path: HooksPathOrigin::Absolute(PathBuf::from("/home/u/.config/git/old hooks")),
            redirect_preserves_other_hooks: true,
        }
    }

    #[test]
    fn render_is_receipt_backed_and_drift_is_detected() {
        let spec = base_spec();
        let plan = plan_install(&spec, None).unwrap();
        assert_eq!(plan.path, spec.hook_path());
        assert_eq!(plan.action, InstallAction::Create);
        assert_eq!(plan.receipt.path, plan.path);
        assert_eq!(plan.receipt.contents, plan.contents);
        let text = std::str::from_utf8(&plan.contents).unwrap();
        assert!(text.starts_with("#!/bin/sh\n"));
        assert!(text.contains(BEGIN_MARKER));
        assert!(text.contains(END_MARKER));
        assert!(text.contains(r#"'/opt/ferun'\''s bin/ferun'"#));
        assert!(text.contains(r#"'/home/u/.config/git/old hooks/post-checkout'"#));

        assert_eq!(check_drift(None, &plan.receipt).unwrap(), HookState::Absent);
        assert_eq!(
            check_drift(Some(&plan.contents), &plan.receipt).unwrap(),
            HookState::Intact
        );
        let mut changed = plan.contents.clone();
        changed.push(b'#');
        assert_eq!(
            check_drift(Some(&changed), &plan.receipt).unwrap(),
            HookState::Drifted
        );

        let noop = plan_install(&spec, Some(&plan.contents)).unwrap();
        assert_eq!(noop.action, InstallAction::NoChange);
        assert_eq!(noop.receipt, plan.receipt);
        assert_eq!(
            plan_install(&spec, Some(&changed)).unwrap_err(),
            HookError::DestinationOccupied
        );

        let uninstall = plan_uninstall(Some(&plan.contents), &plan.receipt).unwrap();
        assert_eq!(uninstall.path, plan.path);
        assert_eq!(uninstall.action, UninstallAction::Remove);
        assert_eq!(
            plan_uninstall(None, &plan.receipt).unwrap().action,
            UninstallAction::AlreadyAbsent
        );
        assert_eq!(
            plan_uninstall(Some(&changed), &plan.receipt).unwrap_err(),
            HookError::Drifted
        );
    }

    #[test]
    fn receipt_verification_rejects_forged_or_truncated_receipts() {
        let plan = plan_install(&base_spec(), None).unwrap();
        let mut receipt = plan.receipt.clone();
        receipt.contents.push(b'#');
        assert_eq!(
            check_drift(Some(&plan.contents), &receipt).unwrap_err(),
            HookError::InvalidReceipt
        );

        let mut receipt = plan.receipt.clone();
        receipt.path = PathBuf::from("relative/hook");
        assert_eq!(
            plan_uninstall(Some(&plan.contents), &receipt).unwrap_err(),
            HookError::InvalidPath {
                role: "receipt path",
                reason: "must be absolute",
            }
        );

        let mut receipt = plan.receipt.clone();
        receipt.ferun_executable = PathBuf::from("relative-ferun");
        assert_eq!(
            plan_uninstall(Some(&plan.contents), &receipt).unwrap_err(),
            HookError::InvalidPath {
                role: "ferun executable",
                reason: "must be absolute",
            }
        );

        let mut receipt = plan.receipt.clone();
        receipt.chained_hook = ChainedHook::Global(receipt.path.clone());
        assert_eq!(
            plan_uninstall(Some(&plan.contents), &receipt).unwrap_err(),
            HookError::ChainedHookIsWrapper
        );

        let mut receipt = plan.receipt;
        receipt.contents.clear();
        assert_eq!(
            check_drift(None, &receipt).unwrap_err(),
            HookError::InvalidReceipt
        );
    }

    #[test]
    fn relative_ambiguous_and_unproven_redirects_are_refused() {
        let mut spec = base_spec();
        spec.hooks_path = HooksPathOrigin::Relative(PathBuf::from("../hooks"));
        assert_eq!(
            plan_install(&spec, None).unwrap_err(),
            HookError::RelativeHooksPath(PathBuf::from("../hooks"))
        );

        spec.hooks_path = HooksPathOrigin::Ambiguous;
        assert_eq!(
            plan_install(&spec, None).unwrap_err(),
            HookError::AmbiguousHooksPath
        );

        spec.hooks_path = HooksPathOrigin::Absolute(PathBuf::from("/elsewhere/hooks"));
        spec.redirect_preserves_other_hooks = false;
        assert_eq!(
            plan_install(&spec, None).unwrap_err(),
            HookError::RedirectWouldMaskHooks
        );

        spec.hooks_path = HooksPathOrigin::Unset;
        assert_eq!(
            plan_install(&spec, None).unwrap_err(),
            HookError::RedirectWouldMaskHooks
        );

        spec.redirect_preserves_other_hooks = true;
        assert!(plan_install(&spec, None).is_ok());

        spec.hooks_path = HooksPathOrigin::Absolute(spec.hooks_dir.clone());
        spec.redirect_preserves_other_hooks = false;
        assert!(plan_install(&spec, None).is_ok());

        spec.existing_hook = ChainedHook::Global(spec.hook_path());
        assert_eq!(
            plan_install(&spec, None).unwrap_err(),
            HookError::ChainedHookIsWrapper
        );
    }

    #[test]
    fn unnormalized_or_unencodable_paths_are_refused() {
        let mut spec = base_spec();
        spec.hooks_dir = PathBuf::from("relative");
        assert_eq!(
            plan_install(&spec, None).unwrap_err(),
            HookError::InvalidPath {
                role: "hooks directory",
                reason: "must be absolute",
            }
        );

        spec = base_spec();
        spec.ferun_executable = PathBuf::from("/opt/../ferun");
        assert_eq!(
            plan_install(&spec, None).unwrap_err(),
            HookError::InvalidPath {
                role: "ferun executable",
                reason: "must be lexically normalized",
            }
        );

        spec = base_spec();
        spec.ferun_executable = PathBuf::from("/opt/./ferun");
        assert_eq!(
            plan_install(&spec, None).unwrap_err(),
            HookError::InvalidPath {
                role: "ferun executable",
                reason: "must be lexically normalized",
            }
        );

        spec = base_spec();
        spec.hooks_dir = PathBuf::from("/hooks/");
        assert_eq!(
            plan_install(&spec, None).unwrap_err(),
            HookError::InvalidPath {
                role: "hooks directory",
                reason: "must be lexically normalized",
            }
        );

        spec = base_spec();
        spec.hooks_dir = PathBuf::from("/hooks\nwith-newline");
        assert_eq!(
            plan_install(&spec, None).unwrap_err(),
            HookError::InvalidPath {
                role: "hooks directory",
                reason: "must not contain NUL, CR, or LF",
            }
        );

        spec = base_spec();
        spec.existing_hook = ChainedHook::Global(PathBuf::from("relative-hook"));
        assert_eq!(
            plan_install(&spec, None).unwrap_err(),
            HookError::InvalidPath {
                role: "chained hook",
                reason: "must be absolute",
            }
        );
    }

    #[cfg(unix)]
    mod shell {
        use super::*;
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::process::{Command, Output};
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT: AtomicU64 = AtomicU64::new(0);

        struct Temp {
            path: PathBuf,
        }

        impl Temp {
            fn new(label: &str) -> Self {
                let id = NEXT.fetch_add(1, Ordering::Relaxed);
                let path = std::env::temp_dir().join(format!(
                    "ferun-git-hook-{}-{id}-{label}",
                    std::process::id()
                ));
                let _ = fs::remove_dir_all(&path);
                fs::create_dir_all(&path).unwrap();
                Self {
                    path: fs::canonicalize(path).unwrap(),
                }
            }

            fn path(&self) -> &Path {
                &self.path
            }
        }

        impl Drop for Temp {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.path);
            }
        }

        fn executable(path: &Path, body: &str) {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, body).unwrap();
            let mut permissions = fs::metadata(path).unwrap().permissions();
            permissions.set_mode(0o755);
            fs::set_permissions(path, permissions).unwrap();
        }

        fn fake_ferun(path: &Path, log: &Path, status: i32) {
            let log = quote(log.to_str().unwrap());
            executable(
                path,
                &format!(
                    "#!/bin/sh\n\
                     printf 'arg1=%s\\n' \"${{1-}}\" >> {log}\n\
                     printf 'arg2=%s\\n' \"${{2-}}\" >> {log}\n\
                     printf 'guard=%s\\n' \"${{FERUN_GIT_HOOK_ACTIVE-<unset>}}\" >> {log}\n\
                     printf 'pwd=%s\\n' \"$PWD\" >> {log}\n\
                     exit {status}\n"
                ),
            );
        }

        fn logging_hook(path: &Path, log: &Path, status: i32) {
            let log = quote(log.to_str().unwrap());
            executable(
                path,
                &format!(
                    "#!/bin/sh\n\
                     printf 'hook=%s\\n' \"$*\" >> {log}\n\
                     printf 'hook_pwd=%s\\n' \"$PWD\" >> {log}\n\
                     exit {status}\n"
                ),
            );
        }

        fn quote(value: &str) -> String {
            format!("'{}'", value.replace('\'', "'\\''"))
        }

        fn git_env(command: &mut Command) {
            command
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env_remove("GIT_DIR")
                .env_remove("GIT_WORK_TREE")
                .env_remove(RECURSION_ENV);
        }

        fn git(cwd: &Path, hooks: Option<&Path>, args: &[&str]) -> Output {
            let mut command = Command::new("git");
            let hooks = hooks
                .map(|path| path.to_string_lossy().into_owned())
                .unwrap_or_else(|| "/dev/null".to_owned());
            command
                .arg("-c")
                .arg(format!("core.hooksPath={hooks}"))
                .args(args)
                .current_dir(cwd);
            git_env(&mut command);
            command.output().unwrap()
        }

        fn init_repo(root: &Path, rust: bool) -> PathBuf {
            let repo = root.join("repo dir's");
            fs::create_dir_all(&repo).unwrap();
            let init = git(&repo, None, &["init", "-q"]);
            assert!(init.status.success(), "git init: {init:?}");
            assert!(
                git(&repo, None, &["config", "user.name", "Test"])
                    .status
                    .success()
            );
            assert!(
                git(
                    &repo,
                    None,
                    &["config", "user.email", "test@example.invalid"]
                )
                .status
                .success()
            );
            if rust {
                fs::write(
                    repo.join("Cargo.toml"),
                    "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\n",
                )
                .unwrap();
            } else {
                fs::write(repo.join("README"), "fixture\n").unwrap();
            }
            assert!(git(&repo, None, &["add", "."]).status.success());
            let commit = git(
                &repo,
                None,
                &["commit", "-q", "-m", "test(fixture): initial"],
            );
            assert!(commit.status.success(), "git commit: {commit:?}");
            fs::canonicalize(repo).unwrap()
        }

        fn write_wrapper(spec: &HookSpec) -> (PathBuf, HookReceipt) {
            let plan = plan_install(spec, None).unwrap();
            executable(&plan.path, std::str::from_utf8(&plan.contents).unwrap());
            (plan.path, plan.receipt)
        }

        fn run_hook(hook: &Path, cwd: &Path, args: &[&str], active: bool) -> Output {
            let mut command = Command::new(hook);
            command
                .args(args)
                .current_dir(cwd)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env_remove("GIT_DIR")
                .env_remove("GIT_WORK_TREE");
            if active {
                command.env(RECURSION_ENV, "1");
            } else {
                command.env_remove(RECURSION_ENV);
            }
            command.output().unwrap()
        }

        fn read(path: &Path) -> String {
            fs::read_to_string(path).unwrap_or_default()
        }

        fn local_spec(hooks_dir: &Path, ferun: &Path, existing: ChainedHook) -> HookSpec {
            HookSpec {
                hooks_dir: hooks_dir.to_path_buf(),
                ferun_executable: ferun.to_path_buf(),
                existing_hook: existing,
                hooks_path: HooksPathOrigin::Absolute(hooks_dir.to_path_buf()),
                redirect_preserves_other_hooks: false,
            }
        }

        #[test]
        fn hostile_paths_chain_global_hook_and_preserve_failure_and_seed_errors() {
            let temp = Temp::new("hostile");
            let repo = init_repo(temp.path(), true);
            let hooks_dir = temp.path().join("hooks dir's");
            let ferun = temp.path().join("bin dir's/ferun");
            let old_hook = hooks_dir.join("pre-existing-post-checkout");
            let hook_log = temp.path().join("hook log's");
            let seed_log = temp.path().join("seed log's");
            fake_ferun(&ferun, &seed_log, 0);
            logging_hook(&old_hook, &hook_log, 0);

            let spec = local_spec(&hooks_dir, &ferun, ChainedHook::Global(old_hook.clone()));
            let (hook, receipt) = write_wrapper(&spec);
            assert_eq!(
                check_drift(Some(&fs::read(&hook).unwrap()), &receipt).unwrap(),
                HookState::Intact
            );

            let output = run_hook(
                &hook,
                &repo,
                &[
                    "0000000000000000000000000000000000000000",
                    "1111111111111111111111111111111111111111",
                    "1",
                ],
                false,
            );
            assert!(output.status.success(), "{output:?}");
            let hook_text = read(&hook_log);
            assert!(
                hook_text.contains("0000000000000000000000000000000000000000"),
                "{hook_text}"
            );
            let seed_text = read(&seed_log);
            assert!(seed_text.contains("arg1=seed"), "{seed_text}");
            assert!(
                seed_text.contains(&format!("arg2={}", repo.display())),
                "{seed_text}"
            );
            assert!(seed_text.contains("guard=1"), "{seed_text}");

            // A normal checkout still runs the preserved hook but never seeds.
            let _ = fs::remove_file(&seed_log);
            let normal = run_hook(
                &hook,
                &repo,
                &[
                    "1111111111111111111111111111111111111111",
                    "2222222222222222222222222222222222222222",
                    "1",
                ],
                false,
            );
            assert!(normal.status.success(), "{normal:?}");
            let hook_text = read(&hook_log);
            assert!(
                hook_text.contains("1111111111111111111111111111111111111111"),
                "{hook_text}"
            );
            assert!(!seed_log.exists(), "normal checkout seeded");

            // Git ignores a non-executable hook; the wrapper must do the same.
            let mut permissions = fs::metadata(&old_hook).unwrap().permissions();
            permissions.set_mode(0o644);
            fs::set_permissions(&old_hook, permissions).unwrap();
            let _ = fs::remove_file(&seed_log);
            let ignored = run_hook(
                &hook,
                &repo,
                &[
                    "0000000000000000000000000000000000000000",
                    "2222222222222222222222222222222222222222",
                    "1",
                ],
                false,
            );
            assert!(ignored.status.success(), "{ignored:?}");
            assert!(read(&seed_log).contains("arg1=seed"));

            logging_hook(&old_hook, &hook_log, 42);
            let _ = fs::remove_file(&seed_log);
            let output = run_hook(
                &hook,
                &repo,
                &[
                    "0000000000000000000000000000000000000000",
                    "1111111111111111111111111111111111111111",
                    "1",
                ],
                false,
            );
            assert_eq!(output.status.code(), Some(42), "{output:?}");
            assert!(!seed_log.exists(), "seed ran after a failed existing hook");

            logging_hook(&old_hook, &hook_log, 0);
            fake_ferun(&ferun, &seed_log, 7);
            let output = run_hook(
                &hook,
                &repo,
                &[
                    "0000000000000000000000000000000000000000",
                    "1111111111111111111111111111111111111111",
                    "1",
                ],
                false,
            );
            assert!(
                output.status.success(),
                "seed failure changed checkout status: {output:?}"
            );
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains("seed after checkout failed"), "{stderr}");
        }

        #[test]
        fn normal_non_rust_malformed_and_recursive_calls_do_not_seed() {
            let temp = Temp::new("noops");
            let repo = init_repo(temp.path(), true);
            let hooks_dir = temp.path().join("hooks");
            let ferun = temp.path().join("ferun");
            let seed_log = temp.path().join("seed.log");
            fake_ferun(&ferun, &seed_log, 0);
            let spec = local_spec(&hooks_dir, &ferun, ChainedHook::None);
            let (hook, _) = write_wrapper(&spec);

            let normal = run_hook(
                &hook,
                &repo,
                &[
                    "1111111111111111111111111111111111111111",
                    "2222222222222222222222222222222222222222",
                    "1",
                ],
                false,
            );
            assert!(normal.status.success());
            assert!(!seed_log.exists(), "normal checkout seeded");

            let file_checkout_result = run_hook(
                &hook,
                &repo,
                &[
                    "0000000000000000000000000000000000000000",
                    "2222222222222222222222222222222222222222",
                    "0",
                ],
                false,
            );
            assert!(file_checkout_result.status.success());
            assert!(!seed_log.exists(), "file checkout seeded");

            let all_zero_new = run_hook(
                &hook,
                &repo,
                &[
                    "0000000000000000000000000000000000000000",
                    "0000000000000000000000000000000000000000",
                    "1",
                ],
                false,
            );
            assert!(all_zero_new.status.success());
            assert!(!seed_log.exists(), "all-zero new OID seeded");

            let short_zero = run_hook(
                &hook,
                &repo,
                &[
                    "000000000000000000000000000000000000000",
                    "2222222222222222222222222222222222222222",
                    "1",
                ],
                false,
            );
            assert!(short_zero.status.success());
            assert!(!seed_log.exists(), "malformed zero OID seeded");

            let recursive = run_hook(
                &hook,
                &repo,
                &[
                    "0000000000000000000000000000000000000000",
                    "2222222222222222222222222222222222222222",
                    "1",
                ],
                true,
            );
            assert!(recursive.status.success());
            assert!(!seed_log.exists(), "recursive call seeded");

            let sha256 = run_hook(
                &hook,
                &repo,
                &[
                    "0000000000000000000000000000000000000000000000000000000000000000",
                    "2222222222222222222222222222222222222222222222222222222222222222",
                    "1",
                ],
                false,
            );
            assert!(sha256.status.success());
            let seed_text = read(&seed_log);
            assert!(
                seed_text.contains("arg1=seed"),
                "SHA-256 checkout did not seed: {seed_text}"
            );
            assert!(
                seed_text.contains(&format!("arg2={}", repo.display())),
                "{seed_text}"
            );

            fs::remove_file(repo.join("Cargo.toml")).unwrap();
            let _ = fs::remove_file(&seed_log);
            let non_rust = run_hook(
                &hook,
                &repo,
                &[
                    "0000000000000000000000000000000000000000",
                    "2222222222222222222222222222222222222222",
                    "1",
                ],
                false,
            );
            assert!(non_rust.status.success());
            assert!(!seed_log.exists(), "non-Rust checkout seeded");
        }

        #[test]
        fn subdirectory_cwd_is_a_canonical_boundary_no_op() {
            let temp = Temp::new("boundary");
            let repo = init_repo(temp.path(), true);
            let subdir = repo.join("nested");
            fs::create_dir_all(&subdir).unwrap();
            let hooks_dir = temp.path().join("hooks");
            let ferun = temp.path().join("ferun");
            let seed_log = temp.path().join("seed.log");
            fake_ferun(&ferun, &seed_log, 0);
            let spec = local_spec(&hooks_dir, &ferun, ChainedHook::None);
            let (hook, _) = write_wrapper(&spec);

            let output = run_hook(
                &hook,
                &subdir,
                &[
                    "0000000000000000000000000000000000000000",
                    "2222222222222222222222222222222222222222",
                    "1",
                ],
                false,
            );
            assert!(output.status.success());
            assert!(!seed_log.exists(), "subdirectory invocation seeded");
        }

        #[test]
        fn repository_default_hook_is_chained_and_self_links_do_not_recurse() {
            let temp = Temp::new("repo-hook");
            let repo = init_repo(temp.path(), true);
            let hooks_dir = temp.path().join("global hooks");
            let ferun = temp.path().join("ferun");
            let seed_log = temp.path().join("seed.log");
            let repo_hook_log = temp.path().join("repo-hook.log");
            fake_ferun(&ferun, &seed_log, 0);
            let repo_hook = repo.join(".git/hooks/post-checkout");
            logging_hook(&repo_hook, &repo_hook_log, 0);
            let spec = local_spec(&hooks_dir, &ferun, ChainedHook::RepositoryDefault);
            let (hook, _) = write_wrapper(&spec);

            let output = run_hook(
                &hook,
                &repo,
                &[
                    "0000000000000000000000000000000000000000",
                    "2222222222222222222222222222222222222222",
                    "1",
                ],
                false,
            );
            assert!(output.status.success(), "{output:?}");
            assert!(read(&repo_hook_log).contains("0000000000000000000000000000000000000000"));
            assert!(read(&seed_log).contains("arg1=seed"));

            // A failing repository hook keeps its exact status and prevents seed.
            logging_hook(&repo_hook, &repo_hook_log, 37);
            let _ = fs::remove_file(&seed_log);
            let failed = run_hook(
                &hook,
                &repo,
                &[
                    "0000000000000000000000000000000000000000",
                    "2222222222222222222222222222222222222222",
                    "1",
                ],
                false,
            );
            assert_eq!(failed.status.code(), Some(37), "{failed:?}");
            assert!(
                !seed_log.exists(),
                "repository hook failure did not stop seed"
            );

            let _ = fs::remove_file(&repo_hook_log);
            fs::remove_file(&repo_hook).unwrap();
            std::os::unix::fs::symlink(&hook, &repo_hook).unwrap();
            let _ = fs::remove_file(&seed_log);
            let output = run_hook(
                &hook,
                &repo,
                &[
                    "0000000000000000000000000000000000000000",
                    "2222222222222222222222222222222222222222",
                    "1",
                ],
                false,
            );
            assert!(
                output.status.success(),
                "self-linked repo hook recursed: {output:?}"
            );
            assert!(read(&seed_log).contains("arg1=seed"));
        }

        #[test]
        fn shell_metacharacters_in_paths_are_literals() {
            let temp = Temp::new("metachar");
            let repo = init_repo(temp.path(), true);
            let hooks_dir = temp.path().join("hooks; $(touch pwn)");
            let ferun = temp.path().join("ferun; $(touch pwn)");
            let old_hook = temp.path().join("old; $(touch pwn)/post-checkout");
            let seed_log = temp.path().join("seed; touch pwn");
            fake_ferun(&ferun, &seed_log, 0);
            logging_hook(&old_hook, &seed_log, 0);
            let spec = local_spec(&hooks_dir, &ferun, ChainedHook::Global(old_hook));
            let (hook, _) = write_wrapper(&spec);
            let output = run_hook(
                &hook,
                &repo,
                &[
                    "0000000000000000000000000000000000000000",
                    "2222222222222222222222222222222222222222",
                    "1",
                ],
                false,
            );
            assert!(output.status.success(), "{output:?}");
            assert!(read(&seed_log).contains("arg1=seed"));
            assert!(
                !repo.join("pwn").exists(),
                "shell command substitution executed"
            );
            assert!(
                !temp.path().join("pwn").exists(),
                "shell command substitution executed"
            );
        }

        #[test]
        fn disposable_git_worktree_add_seeds_only_the_new_rust_worktree() {
            let temp = Temp::new("worktree");
            let repo = init_repo(temp.path(), true);
            let hooks_dir = temp.path().join("hooks");
            let ferun = temp.path().join("ferun");
            let seed_log = temp.path().join("seed.log");
            let repo_hook_log = temp.path().join("repo-hook.log");
            fake_ferun(&ferun, &seed_log, 0);
            logging_hook(&repo.join(".git/hooks/post-checkout"), &repo_hook_log, 0);
            let spec = local_spec(&hooks_dir, &ferun, ChainedHook::RepositoryDefault);
            write_wrapper(&spec);

            let worktree = temp.path().join("new worktree");
            let output = git(
                &repo,
                Some(&hooks_dir),
                &[
                    "worktree",
                    "add",
                    "-q",
                    worktree.to_str().unwrap(),
                    "-b",
                    "feature",
                ],
            );
            assert!(output.status.success(), "git worktree add: {output:?}");
            let seed_text = read(&seed_log);
            let worktree = fs::canonicalize(&worktree).unwrap();
            assert!(seed_text.contains("arg1=seed"), "{seed_text}");
            assert!(
                seed_text.contains(&format!("arg2={}", worktree.display())),
                "{seed_text}"
            );
            assert!(seed_text.contains("guard=1"), "{seed_text}");
            assert!(read(&repo_hook_log).contains("0000000000000000000000000000000000000000"));

            let _ = fs::remove_file(&seed_log);
            let non_rust_repo = init_repo(&temp.path().join("non-rust"), false);
            let non_rust_hooks = temp.path().join("non-rust hooks");
            let non_rust_ferun = temp.path().join("non-rust ferun");
            fake_ferun(&non_rust_ferun, &seed_log, 0);
            let non_rust_spec = local_spec(
                &non_rust_hooks,
                &non_rust_ferun,
                ChainedHook::RepositoryDefault,
            );
            write_wrapper(&non_rust_spec);
            let non_rust_worktree = temp.path().join("non-rust worktree");
            let output = git(
                &non_rust_repo,
                Some(&non_rust_hooks),
                &[
                    "worktree",
                    "add",
                    "-q",
                    non_rust_worktree.to_str().unwrap(),
                    "-b",
                    "feature",
                ],
            );
            assert!(
                output.status.success(),
                "git worktree add non-Rust: {output:?}"
            );
            assert!(!seed_log.exists(), "non-Rust worktree seeded");
        }
    }
}
