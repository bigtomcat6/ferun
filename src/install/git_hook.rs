//! Pure rendering and planning for Ferun's global Git `post-checkout` wrapper.
//!
//! The wrapper is portable POSIX `/bin/sh` because Git for Windows executes
//! hooks with its own shell. It never evaluates a path: every executable and
//! path is a fixed single-quoted literal. It runs any preserved original hook
//! first with the original argv, cwd and environment, returns a non-zero
//! original status unchanged, and only then attempts a best-effort seed for a
//! genuinely new linked Rust worktree.
//!
//! This module reads and writes nothing. The installer owns the lock, atomic
//! writes, executable mode, backups and the global Git configuration.

use super::sha256;
use std::fmt;
use std::path::{Path, PathBuf};

/// Exact hook basename understood by Git.
pub const HOOK_FILE_NAME: &str = "post-checkout";
/// Environment variable that marks a seed invocation already in progress.
#[allow(dead_code)]
pub const RECURSION_ENV: &str = "FERUN_GIT_HOOK_ACTIVE";
/// Opening sentinel of the managed wrapper.
pub const BEGIN_MARKER: &str = "# >>> ferun-managed git post-checkout v1 begin >>>";
/// Closing sentinel of the managed wrapper.
pub const END_MARKER: &str = "# <<< ferun-managed git post-checkout v1 end <<<";
/// Owned backup name for a pre-existing global `post-checkout`.
pub const ORIGINAL_BACKUP_FILE_NAME: &str = "post-checkout.ferun-original-v1";

/// Standard Git hook names whose repository implementation must stay
/// reachable when Ferun owns `core.hooksPath`.
pub const FORWARDED_HOOK_NAMES: &[&str] = &[
    "applypatch-msg",
    "pre-applypatch",
    "post-applypatch",
    "pre-commit",
    "pre-merge-commit",
    "prepare-commit-msg",
    "commit-msg",
    "post-commit",
    "pre-rebase",
    "post-merge",
    "pre-push",
    "pre-receive",
    "update",
    "proc-receive",
    "post-receive",
    "post-update",
    "reference-transaction",
    "push-to-checkout",
    "pre-auto-gc",
    "post-rewrite",
    "sendemail-validate",
    "fsmonitor-watchman",
    "p4-changelist",
    "p4-prepare-changelist",
    "p4-post-changelist",
    "p4-pre-submit",
    "post-index-change",
];

/// One hook to run before seed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainedHook {
    /// One preserved absolute path.
    Path(PathBuf),
    /// Resolve `<git-common-dir>/hooks/post-checkout` at run time.
    RepositoryDefault,
}

/// Ordered preserved hooks that run before seed.
///
/// A fresh Ferun hooks directory chains the repository default. A pre-existing
/// global directory chains its own preserved `post-checkout`. When Ferun both
/// adopts a pre-existing directory and takes over an unset global value, both
/// hooks run in that order, so no previously reachable hook is lost.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Chain {
    pub entries: Vec<ChainedHook>,
}

/// All inputs needed to render one wrapper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookSpec {
    /// Absolute hooks directory that will contain the wrapper.
    pub hooks_dir: PathBuf,
    /// Absolute trusted Ferun executable.
    pub ferun_executable: PathBuf,
    /// Absolute owner-controlled maintenance inputs file.
    pub inputs: PathBuf,
    /// Absolute pinned Cargo executable passed to the real seed attempt.
    pub cargo: PathBuf,
    /// Pass `--reuse-members` through to the seed attempt when false.
    ///
    /// Member reuse is explicit opt-in; the default hook seed is cold.
    pub no_local_reuse: bool,
    /// Preserved hooks to chain, in order.
    pub chain: Chain,
}

/// Exact rendered wrapper and its identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookPlan {
    /// Absolute wrapper path.
    pub path: PathBuf,
    /// Exact complete bytes, including shebang and final newline.
    pub contents: Vec<u8>,
    /// SHA-256 of `contents`.
    pub sha256: String,
    /// Chained hook selection embedded in the bytes.
    pub chain: Chain,
}

impl HookPlan {
    /// Recompute and verify the digest.
    pub fn verify(&self) -> Result<(), HookError> {
        if sha256::digest_hex(&self.contents) != self.sha256 {
            return Err(HookError::InvalidReceipt);
        }
        Ok(())
    }
}

/// A refused or invalid hook plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookError {
    InvalidPath {
        role: &'static str,
        reason: &'static str,
    },
    ChainedHookIsWrapper,
    InvalidReceipt,
}

impl fmt::Display for HookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath { role, reason } => write!(f, "invalid {role}: {reason}"),
            Self::ChainedHookIsWrapper => {
                write!(f, "the chained hook is the managed wrapper itself")
            }
            Self::InvalidReceipt => write!(f, "receipt does not describe the exact managed hook"),
        }
    }
}

impl std::error::Error for HookError {}

/// Render a wrapper without touching the filesystem.
pub fn plan(spec: &HookSpec) -> Result<HookPlan, HookError> {
    let hooks_dir = normalize_path(&spec.hooks_dir, "hooks directory")?;
    let ferun_executable = normalize_path(&spec.ferun_executable, "ferun executable")?;
    let inputs = normalize_path(&spec.inputs, "maintenance inputs")?;
    let cargo = normalize_path(&spec.cargo, "pinned cargo")?;
    let path = join_posix(&hooks_dir, HOOK_FILE_NAME);
    let mut chain = Chain::default();
    for entry in &spec.chain.entries {
        match entry {
            ChainedHook::RepositoryDefault => {
                if !chain
                    .entries
                    .iter()
                    .any(|entry| matches!(entry, ChainedHook::RepositoryDefault))
                {
                    chain.entries.push(ChainedHook::RepositoryDefault);
                }
            }
            ChainedHook::Path(path) => {
                let path = normalize_path(path, "chained hook")?;
                if path == join_posix(&hooks_dir, HOOK_FILE_NAME) {
                    return Err(HookError::ChainedHookIsWrapper);
                }
                if !chain
                    .entries
                    .iter()
                    .any(|entry| entry == &ChainedHook::Path(path.clone()))
                {
                    chain.entries.push(ChainedHook::Path(path));
                }
            }
        }
    }
    let contents = render_script(
        &ferun_executable,
        &inputs,
        &cargo,
        spec.no_local_reuse,
        &chain,
    );
    let sha256 = sha256::digest_hex(&contents);
    let plan = HookPlan {
        path,
        contents,
        sha256,
        chain,
    };
    plan.verify()?;
    Ok(plan)
}

/// Exact bytes and identity of one owned hook forwarder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forwarder {
    /// Absolute hook path inside the Ferun hooks directory.
    pub path: PathBuf,
    /// Exact complete script bytes.
    pub contents: Vec<u8>,
    /// SHA-256 of `contents`.
    pub sha256: String,
}

/// Path of the owned original-hook backup in `hooks_dir`.
pub fn original_backup_path(hooks_dir: &Path) -> PathBuf {
    join_posix(hooks_dir, ORIGINAL_BACKUP_FILE_NAME)
}

/// Render one forwarding hook that resolves the repository hook at run time.
pub fn forwarder(hooks_dir: &Path, name: &str) -> Result<Forwarder, HookError> {
    if name == HOOK_FILE_NAME {
        return Err(HookError::ChainedHookIsWrapper);
    }
    if !FORWARDED_HOOK_NAMES.contains(&name) || name.contains('/') || name.contains('.') {
        return Err(HookError::InvalidPath {
            role: "forwarded hook name",
            reason: "must be one standard Git hook name",
        });
    }
    let hooks_dir = normalize_path(hooks_dir, "hooks directory")?;
    let script = format!(
        "#!/bin/sh\n{BEGIN_MARKER}\n\
         # Managed by ferun install; forwards the repository `{name}` hook.\n\
         hook_name='{name}'\n\
         common_dir=$(git rev-parse --git-common-dir 2>/dev/null) || exit 0\n\
         [ -n \"$common_dir\" ] || exit 0\n\
         case $common_dir in\n\
         \t/*) ;;\n\
         \t*) common_dir=$(cd \"$common_dir\" 2>/dev/null && pwd -P) || exit 0 ;;\n\
         esac\n\
         repository_hook=\"$common_dir/hooks/$hook_name\"\n\
         if [ -x \"$repository_hook\" ] && ! [ \"$repository_hook\" -ef \"$0\" ]; then\n\
         \texec \"$repository_hook\" \"$@\"\n\
         fi\n\
         exit 0\n\
         {END_MARKER}\n"
    );
    let contents = script.into_bytes();
    let sha256 = sha256::digest_hex(&contents);
    Ok(Forwarder {
        path: join_posix(&hooks_dir, name),
        contents,
        sha256,
    })
}

fn render_script(
    ferun_executable: &Path,
    inputs: &Path,
    cargo: &Path,
    no_local_reuse: bool,
    chain: &Chain,
) -> Vec<u8> {
    use std::fmt::Write as _;

    let ferun = quote_posix(text(ferun_executable, "ferun executable"));
    let inputs = quote_posix(text(inputs, "maintenance inputs"));
    let cargo = quote_posix(text(cargo, "pinned cargo"));
    // A cold wrapper always forwards the legacy opt-out. That keeps an old
    // binary's default-on behavior from re-enabling member reuse after a
    // binary-only rollback, and it makes the exact wrapper distinguish a new
    // explicit opt-in from a pre-A6 wrapper that forwarded nothing.
    let reuse_flag = if no_local_reuse {
        "'--no-local-reuse'"
    } else {
        "'--reuse-members'"
    };

    let mut script = String::new();
    script.push_str("#!/bin/sh\n");
    writeln!(script, "{BEGIN_MARKER}").unwrap();
    script.push_str(
        "# Managed by ferun install; do not edit this file directly.\n\
         # Every path below is a fixed quoted literal. This wrapper never evals,\n\
         # sources, or re-parses a path.\n",
    );
    writeln!(script, "ferun_executable={ferun}").unwrap();
    writeln!(script, "maintenance_inputs={inputs}").unwrap();
    writeln!(script, "pinned_cargo={cargo}").unwrap();
    writeln!(script, "local_reuse_flag={reuse_flag}").unwrap();

    if chain.entries.is_empty() {
        script.push_str("# No pre-existing hook is chained.\n");
    }
    for (index, entry) in chain.entries.iter().enumerate() {
        match entry {
            ChainedHook::Path(path) => {
                let path = quote_posix(text(path, "chained hook"));
                writeln!(script, "existing_hook_{index}={path}").unwrap();
                writeln!(
                    script,
                    "# Run preserved hook {index} with the original argv, cwd and\n\
                     # environment. Its non-zero status is returned exactly.\n\
                     if [ -x \"$existing_hook_{index}\" ] && ! [ \"$existing_hook_{index}\" -ef \"$0\" ]; then\n\
                     \t\"$existing_hook_{index}\" \"$@\"\n\
                     \tpreserved_status=$?\n\
                     \t[ \"$preserved_status\" -eq 0 ] || exit \"$preserved_status\"\n\
                     fi"
                )
                .unwrap();
            }
            ChainedHook::RepositoryDefault => {
                writeln!(script, "hook_name_{index}={}", quote_posix(HOOK_FILE_NAME)).unwrap();
                writeln!(
                    script,
                    "# A Ferun-owned hooksPath masks repository hooks. Preserve the\n\
                     # repository post-checkout by resolving it at run time. The -ef\n\
                     # guard prevents a copied wrapper from invoking itself.\n\
                     common_dir_{index}=$(git rev-parse --git-common-dir 2>/dev/null) || exit 0\n\
                     [ -n \"$common_dir_{index}\" ] || exit 0\n\
                     case $common_dir_{index} in\n\
                     \t/*) ;;\n\
                     \t*) common_dir_{index}=$(cd \"$common_dir_{index}\" 2>/dev/null && pwd -P) || exit 0 ;;\n\
                     esac\n\
                     repository_hook_{index}=\"$common_dir_{index}/hooks/$hook_name_{index}\"\n\
                     if [ -x \"$repository_hook_{index}\" ] && ! [ \"$repository_hook_{index}\" -ef \"$0\" ]; then\n\
                     \t\"$repository_hook_{index}\" \"$@\"\n\
                     \tpreserved_status=$?\n\
                     \t[ \"$preserved_status\" -eq 0 ] || exit \"$preserved_status\"\n\
                     fi"
                )
                .unwrap();
            }
        }
    }

    script.push_str(
        "\n# Seed only a new linked Rust worktree. A clone or an ordinary checkout\n\
         # leaves the tree cold; a best-effort seed failure never fails the\n\
         # successful Git checkout.\n\
         if [ \"${FERUN_GIT_HOOK_ACTIVE-}\" = \"1\" ]; then\n\
         \texit 0\n\
         fi\n\
         [ \"$#\" -eq 3 ] || exit 0\n\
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
         git_dir=$(git rev-parse --git-dir 2>/dev/null) || exit 0\n\
         common_dir=$(git rev-parse --git-common-dir 2>/dev/null) || exit 0\n\
         case $git_dir in\n\
         \t/*) ;;\n\
         \t*) git_dir=$(cd \"$git_dir\" 2>/dev/null && pwd -P) || exit 0 ;;\n\
         esac\n\
         case $common_dir in\n\
         \t/*) ;;\n\
         \t*) common_dir=$(cd \"$common_dir\" 2>/dev/null && pwd -P) || exit 0 ;;\n\
         esac\n\
         [ \"$git_dir\" != \"$common_dir\" ] || exit 0\n\
         worktree_prefix=$(git rev-parse --show-prefix 2>/dev/null) || exit 0\n\
         [ -z \"$worktree_prefix\" ] || exit 0\n\
         worktree_root=$(pwd -P 2>/dev/null) || exit 0\n\
         [ -n \"$worktree_root\" ] || exit 0\n\
         [ -f \"$worktree_root/Cargo.toml\" ] || exit 0\n\
         [ ! -e \"$worktree_root/target\" ] || exit 0\n\
         if ! FERUN_GIT_HOOK_ACTIVE=1 \"$ferun_executable\" hook-seed \\\n\
         \t--inputs \"$maintenance_inputs\" --worktree \"$worktree_root\" \\\n\
         \t--cargo \"$pinned_cargo\" $local_reuse_flag; then\n\
         \tprintf '%s\\n' 'ferun: seed after checkout failed; the Git checkout succeeded' >&2\n\
         fi\n\
         exit 0\n\n",
    );
    writeln!(script, "{END_MARKER}").unwrap();
    script.into_bytes()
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
    let bytes = text.as_bytes();
    let posix_absolute = text.starts_with('/') && !text.starts_with("//");
    let drive_absolute =
        bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/';
    // Git for Windows uses //server/share for a UNC path. The spelling is also
    // accepted here when rendering on another host so definition bytes are
    // testable; install-level path validation remains platform-specific.
    let unc_absolute = text.starts_with("//") && !text.starts_with("///") && bytes.len() > 2;
    if !posix_absolute && !drive_absolute && !unc_absolute {
        let reason = if path.is_absolute() {
            "must use a forward-slash absolute spelling for Git's hook shell"
        } else {
            "must be absolute"
        };
        return Err(HookError::InvalidPath { role, reason });
    }
    if text.contains('\\') {
        return Err(HookError::InvalidPath {
            role,
            reason: "must use forward slashes for Git's hook shell",
        });
    }
    let normalized = text.strip_prefix("//").unwrap_or(text);
    if normalized.len() > 1 && (normalized.ends_with('/') || normalized.contains("//")) {
        return Err(HookError::InvalidPath {
            role,
            reason: "must be lexically normalized",
        });
    }
    for segment in normalized.split('/') {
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

fn text<'a>(path: &'a Path, role: &'static str) -> &'a str {
    path.to_str()
        .unwrap_or_else(|| panic!("{role} was not normalized to UTF-8"))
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

    fn spec(chain: Chain) -> HookSpec {
        HookSpec {
            hooks_dir: PathBuf::from("/home/test/.config/git/hooks"),
            ferun_executable: PathBuf::from("/opt/ferun's bin/ferun"),
            inputs: PathBuf::from("/home/test/.local/state/ferun/inputs.json"),
            cargo: PathBuf::from("/home/test/.rustup/toolchains/stable/bin/cargo"),
            no_local_reuse: false,
            chain,
        }
    }

    #[test]
    fn render_is_quoted_receipt_backed_and_chains_original() {
        let plan = plan(&spec(Chain {
            entries: vec![ChainedHook::Path(PathBuf::from(
                "/home/test/.config/git/hooks/post-checkout.ferun-original-v1",
            ))],
        }))
        .unwrap();
        plan.verify().unwrap();
        let text = std::str::from_utf8(&plan.contents).unwrap();
        assert!(text.starts_with("#!/bin/sh\n"));
        assert!(text.contains(BEGIN_MARKER));
        assert!(text.contains(END_MARKER));
        assert!(text.contains(r#"'/opt/ferun'\''s bin/ferun'"#));
        assert!(text.contains(
            "existing_hook_0='/home/test/.config/git/hooks/post-checkout.ferun-original-v1'"
        ));
        assert!(text.contains(r#""$existing_hook_0" "$@""#));
        assert!(text.contains("local_reuse_flag='--reuse-members'"));
        assert!(text.contains("$local_reuse_flag"));

        let mut cold_spec = spec(Chain::default());
        cold_spec.no_local_reuse = true;
        let cold_plan = super::plan(&cold_spec).unwrap();
        let cold = std::str::from_utf8(&cold_plan.contents).unwrap();
        assert!(
            cold.contains("local_reuse_flag='--no-local-reuse'"),
            "a cold wrapper must keep the explicit legacy opt-out for rollback safety:\n{cold}"
        );
        assert!(
            !cold.contains("local_reuse_flag=''"),
            "a new cold wrapper must not be indistinguishable from a pre-A6 wrapper:\n{cold}"
        );
    }

    #[test]
    fn repository_default_and_no_chain_shapes_render() {
        let repository = plan(&spec(Chain {
            entries: vec![ChainedHook::RepositoryDefault],
        }))
        .unwrap();
        let text = std::str::from_utf8(&repository.contents).unwrap();
        assert!(text.contains("git rev-parse --git-common-dir"));
        assert!(text.contains("repository_hook_0=\"$common_dir_0/hooks/$hook_name_0\""));

        let no_chain = plan(&spec(Chain::default())).unwrap();
        let text = std::str::from_utf8(&no_chain.contents).unwrap();
        assert!(text.contains("# No pre-existing hook is chained."));
        assert!(!text.contains("existing_hook="));
    }

    #[test]
    fn windows_drive_and_unc_spellings_are_quoted_for_git_shell() {
        let mut spec = spec(Chain::default());
        spec.hooks_dir = PathBuf::from("C:/Git Hooks");
        spec.ferun_executable = PathBuf::from("C:/Program Files/ferun's/ferun.exe");
        spec.inputs = PathBuf::from("C:/state/inputs.json");
        spec.cargo = PathBuf::from("C:/tools/cargo.exe");
        let drive = plan(&spec).unwrap();
        assert_eq!(drive.path, PathBuf::from("C:/Git Hooks/post-checkout"));
        let text = std::str::from_utf8(&drive.contents).unwrap();
        assert!(text.contains(r#"'C:/Program Files/ferun'\''s/ferun.exe'"#));
        assert!(text.contains("'C:/state/inputs.json'"));
        assert!(text.contains("'C:/tools/cargo.exe'"));

        spec.hooks_dir = PathBuf::from("//server/share/Git Hooks");
        let unc = plan(&spec).unwrap();
        assert_eq!(
            unc.path,
            PathBuf::from("//server/share/Git Hooks/post-checkout")
        );
    }

    #[test]
    fn wrapper_self_chain_and_unsafe_paths_are_refused() {
        let mut bad = spec(Chain::default());
        bad.hooks_dir = PathBuf::from("relative");
        assert!(matches!(plan(&bad), Err(HookError::InvalidPath { .. })));

        let mut bad = spec(Chain::default());
        bad.inputs = PathBuf::from("/tmp/../inputs.json");
        assert!(matches!(plan(&bad), Err(HookError::InvalidPath { .. })));

        let mut bad = spec(Chain {
            entries: vec![ChainedHook::Path(PathBuf::from(
                "/home/test/.config/git/hooks/post-checkout",
            ))],
        });
        bad.hooks_dir = PathBuf::from("/home/test/.config/git/hooks");
        assert_eq!(plan(&bad).unwrap_err(), HookError::ChainedHookIsWrapper);
    }

    #[cfg(unix)]
    mod shell {
        use super::*;
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;

        fn executable(path: &Path, body: &str) {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, body).unwrap();
            let mut permissions = fs::metadata(path).unwrap().permissions();
            permissions.set_mode(0o755);
            fs::set_permissions(path, permissions).unwrap();
        }

        fn quote(value: &str) -> String {
            format!("'{}'", value.replace('\'', "'\\''"))
        }

        fn temp_root() -> (tempfile::TempDir, PathBuf) {
            let temp = tempfile::tempdir().unwrap();
            let root = fs::canonicalize(temp.path()).unwrap();
            (temp, root)
        }

        fn isolate_git(command: &mut Command, home: &Path, gitconfig: &Path) {
            command
                .env("HOME", home)
                .env("XDG_CONFIG_HOME", home.join(".config"))
                .env("GIT_CONFIG_GLOBAL", gitconfig)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_SYSTEM", "/dev/null");
            for key in [
                "GIT_DIR",
                "GIT_WORK_TREE",
                "GIT_COMMON_DIR",
                "GIT_INDEX_FILE",
                "GIT_OBJECT_DIRECTORY",
                "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                "GIT_CONFIG_PARAMETERS",
                "GIT_CONFIG_COUNT",
            ] {
                command.env_remove(key);
            }
            for index in 0..32 {
                command.env_remove(format!("GIT_CONFIG_KEY_{index}"));
                command.env_remove(format!("GIT_CONFIG_VALUE_{index}"));
            }
        }

        #[test]
        fn chained_original_runs_first_with_exact_argv_cwd_env_and_exit() {
            let (_temp, root) = temp_root();
            let log = root.join("log");
            let ferun = root.join("ferun");
            executable(
                &ferun,
                &format!(
                    "#!/bin/sh\nprintf 'ferun:%s|%s\\n' \"$*\" \"$PWD\" >> {}\n",
                    quote(log.to_str().unwrap())
                ),
            );
            let original = root.join("original-hook");
            executable(
                &original,
                &format!(
                    "#!/bin/sh\nprintf 'original:%s|%s|%s\\n' \"$*\" \"$PWD\" \"$FERUN_TEST_ENV\" >> {}\nexit 7\n",
                    quote(log.to_str().unwrap())
                ),
            );

            let hooks = root.join("hooks");
            fs::create_dir_all(&hooks).unwrap();
            let home = root.join("home");
            fs::create_dir_all(&home).unwrap();
            let gitconfig = root.join("gitconfig");
            fs::write(&gitconfig, "").unwrap();
            let plan = plan(&HookSpec {
                hooks_dir: hooks.clone(),
                ferun_executable: ferun,
                inputs: root.join("inputs.json"),
                cargo: root.join("cargo"),
                no_local_reuse: true,
                chain: Chain {
                    entries: vec![ChainedHook::Path(original)],
                },
            })
            .unwrap();
            let hook = hooks.join(HOOK_FILE_NAME);
            executable(&hook, std::str::from_utf8(&plan.contents).unwrap());

            let mut command = Command::new(&hook);
            command
                .args(["AAAA", "BBBB", "1"])
                .current_dir(&root)
                .env("FERUN_TEST_ENV", "kept");
            isolate_git(&mut command, &home, &gitconfig);
            let output = command.output().unwrap();
            assert_eq!(output.status.code(), Some(7));
            let log = fs::read_to_string(&log).unwrap();
            assert_eq!(
                log.trim(),
                "original:AAAA BBBB 1|{}|kept".replace("{}", root.to_str().unwrap())
            );
            assert!(
                !log.contains("ferun:"),
                "seed must not run after a failing original hook"
            );
        }

        #[test]
        fn clone_and_normal_checkout_do_not_seed_but_linked_new_worktree_does() {
            let (_repo_temp, repo_root) = temp_root();
            let log = repo_root.join("log");
            let ferun = repo_root.join("ferun");
            executable(
                &ferun,
                &format!(
                    "#!/bin/sh\nprintf 'ferun:%s|%s|%s\\n' \"$*\" \"$PWD\" \"${{FERUN_GIT_HOOK_ACTIVE-}}\" >> {}\n",
                    quote(log.to_str().unwrap())
                ),
            );
            let hooks = repo_root.join("hooks");
            fs::create_dir_all(&hooks).unwrap();
            let plan = plan(&HookSpec {
                hooks_dir: hooks.clone(),
                ferun_executable: ferun,
                inputs: repo_root.join("inputs.json"),
                cargo: repo_root.join("cargo"),
                no_local_reuse: false,
                chain: Chain::default(),
            })
            .unwrap();
            let hook = hooks.join(HOOK_FILE_NAME);
            executable(&hook, std::str::from_utf8(&plan.contents).unwrap());

            let home = repo_root.join("home");
            fs::create_dir_all(&home).unwrap();
            let gitconfig = repo_root.join("gitconfig");
            fs::write(&gitconfig, "").unwrap();
            let repo = repo_root.join("repo");
            fs::create_dir_all(&repo).unwrap();
            git(&repo, &home, &gitconfig, &["init", "-q", "-b", "main"]);
            git(&repo, &home, &gitconfig, &["config", "user.name", "Test"]);
            git(
                &repo,
                &home,
                &gitconfig,
                &["config", "user.email", "test@example.invalid"],
            );
            fs::write(repo.join("Cargo.toml"), "[package]\nname = \"fixture\"\n").unwrap();
            git(&repo, &home, &gitconfig, &["add", "."]);
            git(
                &repo,
                &home,
                &gitconfig,
                &["commit", "-q", "-m", "test(fixture): baseline"],
            );

            // Primary worktree: git-dir == git-common-dir, so a new checkout
            // shape does not seed even though the arguments look new.
            let mut primary = Command::new(&hook);
            primary
                .args([&"0".repeat(40), &"1".repeat(40), "1"])
                .current_dir(&repo);
            isolate_git(&mut primary, &home, &gitconfig);
            let primary = primary.output().unwrap();
            assert!(primary.status.success());
            assert!(!fs::read_to_string(&log).is_ok_and(|text| text.contains("ferun:")));

            // Normal checkout in a linked worktree: previous OID is non-zero.
            let linked = repo_root.join("linked");
            let linked_arg = linked.to_str().unwrap();
            let mut worktree = Command::new("git");
            worktree
                .args([
                    "worktree",
                    "add",
                    "-q",
                    "-b",
                    "fixture-linked",
                    linked_arg,
                    "main",
                ])
                .current_dir(&repo);
            isolate_git(&mut worktree, &home, &gitconfig);
            let output = worktree.output().unwrap();
            assert!(output.status.success(), "{output:?}");
            let mut normal = Command::new(&hook);
            normal
                .args([&"1".repeat(40), &"2".repeat(40), "1"])
                .current_dir(&linked);
            isolate_git(&mut normal, &home, &gitconfig);
            let normal = normal.output().unwrap();
            assert!(normal.status.success());
            assert!(!fs::read_to_string(&log).is_ok_and(|text| text.contains("ferun:")));

            // New linked worktree checkout shape: previous OID is zero.
            let mut seeded = Command::new(&hook);
            seeded
                .args([&"0".repeat(40), &"3".repeat(40), "1"])
                .current_dir(&linked);
            isolate_git(&mut seeded, &home, &gitconfig);
            let seeded = seeded.output().unwrap();
            assert!(seeded.status.success());
            let text = fs::read_to_string(&log).unwrap();
            assert!(text.contains("ferun:hook-seed"));
            assert!(text.contains("--worktree"));
            assert!(text.contains(linked.to_str().unwrap()));
            assert!(
                text.contains("|1"),
                "recursion guard env must be set: {text}"
            );
            assert!(
                text.contains("--reuse-members"),
                "the explicit opt-in wrapper must forward the new flag: {text}"
            );

            // A pre-A6 wrapper forwarded an empty reuse flag. It must stay a
            // cold invocation on the new binary because the new default is
            // cold; it must never acquire an implicit opt-in.
            let legacy = std::str::from_utf8(&plan.contents)
                .unwrap()
                .replace("local_reuse_flag='--reuse-members'", "local_reuse_flag=''");
            assert!(!legacy.contains("--reuse-members"));
            executable(&hook, &legacy);

            // Now let Git itself invoke the wrapper from a real `worktree add`.
            git(
                &repo,
                &home,
                &gitconfig,
                &["config", "core.hooksPath", hooks.to_str().unwrap()],
            );
            let real_linked = repo_root.join("real-linked");
            let mut worktree = Command::new("git");
            worktree
                .args([
                    "worktree",
                    "add",
                    "-q",
                    "-b",
                    "fixture-real-linked",
                    real_linked.to_str().unwrap(),
                    "main",
                ])
                .current_dir(&repo);
            isolate_git(&mut worktree, &home, &gitconfig);
            let output = worktree.output().unwrap();
            assert!(output.status.success(), "{output:?}");
            let text = fs::read_to_string(&log).unwrap();
            let legacy_line = text
                .lines()
                .find(|line| {
                    line.contains("ferun:hook-seed") && line.contains(real_linked.to_str().unwrap())
                })
                .unwrap_or_else(|| {
                    panic!(
                        "real Git hook did not seed a new linked worktree: {text}\nstderr: {}",
                        String::from_utf8_lossy(&output.stderr)
                    )
                });
            assert!(
                !legacy_line.contains("--reuse-members"),
                "a pre-A6 wrapper must stay cold when the flag is absent: {legacy_line}"
            );

            // Detached worktrees are the experiment harness's normal shape.
            let detached = repo_root.join("detached");
            let mut worktree = Command::new("git");
            worktree
                .args([
                    "worktree",
                    "add",
                    "-q",
                    "--detach",
                    detached.to_str().unwrap(),
                    "main",
                ])
                .current_dir(&repo);
            isolate_git(&mut worktree, &home, &gitconfig);
            let output = worktree.output().unwrap();
            assert!(output.status.success(), "{output:?}");
            let text = fs::read_to_string(&log).unwrap();
            assert!(
                text.lines().any(|line| line.contains("ferun:hook-seed")
                    && line.contains(detached.to_str().unwrap())),
                "detached worktree was not seeded: {text}\nstderr: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        fn git(cwd: &Path, home: &Path, gitconfig: &Path, args: &[&str]) {
            let mut command = Command::new("git");
            command.args(args).current_dir(cwd);
            isolate_git(&mut command, home, gitconfig);
            let output = command.output().unwrap();
            assert!(
                output.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}
