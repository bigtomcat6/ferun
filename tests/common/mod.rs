//! Shared command-environment construction for the hosted regression tests.
//!
//! Every fixture Cargo/rustc/Ferun command, including version probes and the
//! `git` process that carries its environment into Ferun's installed hook,
//! must be built here. The parent process may be the experiment harness, an
//! interactive shell, or another CI job; only its measured, non-routing
//! environment is inherited. Target/build directories, compiler selections,
//! wrappers, flags, and Cargo configuration overrides are removed before a
//! test applies its own explicit fixture variables.
//!
//! `tests/hosted_command_env.rs` enforces this from source: a raw
//! `Command::new` call is allowed only for the unrelated system commands
//! named there.

#![allow(dead_code)]

use std::ffi::OsStr;
use std::path::Path;
use std::process::Command;

/// Inherited variables that can redirect or alter a fixture build. The same
/// list covers Cargo, rustc, Cargo's build-script environment, and wrappers.
pub const UNTRUSTED_CARGO_ENV: &[&str] = &[
    "CARGO",
    "CARGO_HOME",
    "CARGO_TARGET_DIR",
    "CARGO_BUILD_BUILD_DIR",
    "CARGO_BUILD_TARGET_DIR",
    "CARGO_BUILD_TARGET",
    "CARGO_BUILD_RUSTC",
    "CARGO_BUILD_RUSTDOC",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTDOC_WRAPPER",
    "CARGO_BUILD_RUSTFLAGS",
    "CARGO_BUILD_RUSTDOCFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_INCREMENTAL",
    "CARGO_NET_OFFLINE",
    "RUSTC",
    "RUSTDOC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTDOC_WRAPPER",
    "RUSTFLAGS",
    "RUSTDOCFLAGS",
    "RUSTUP_HOME",
    "RUSTUP_TOOLCHAIN",
    "RUSTC_BOOTSTRAP",
    "SCCACHE_DIR",
    "SCCACHE_CACHE_SIZE",
    "__CARGO_FORK_DEFAULTS_OPT_OUT",
    "__CARGO_TEMPORARY_BUILD_DIR_NEW_LAYOUT_OPT_OUT",
];

/// Prefix families that Cargo and rustc interpret as configuration. A fixed
/// list cannot name every target-triple or profile spelling, so the sanitizer
/// also removes every inherited key in these families. The double-underscore
/// family covers Cargo's temporary/private build-layout switches.
pub const UNTRUSTED_CARGO_PREFIXES: &[&str] = &[
    "__CARGO_",
    "CARGO_BUILD_",
    "CARGO_TARGET_",
    "CARGO_PROFILE_",
    "CARGO_UNSTABLE_",
    "CARGO_ENCODED_",
    "CARGO_LLVM_",
    "RUSTUP_",
    "SCCACHE_",
];

/// Git routing/configuration that could choose a repository or hook for the
/// fixture, including the environment a real `git worktree add` transmits into
/// Ferun's installed post-commit hook.
pub const UNTRUSTED_GIT_ENV: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_TEMPLATE_DIR",
    "GIT_CEILING_DIRECTORIES",
    "GIT_PREFIX",
];

/// Strip inherited routing/compiler overrides from an already constructed
/// command. Fixed names are always removed even if a caller installed a dirty
/// value on the command itself; prefix families are discovered from the
/// current process environment.
pub fn sanitize(command: &mut Command) {
    for key in UNTRUSTED_CARGO_ENV {
        command.env_remove(key);
    }
    for key in UNTRUSTED_GIT_ENV {
        command.env_remove(key);
    }
    for (key, _) in std::env::vars_os() {
        let Some(key) = key.to_str() else {
            continue;
        };
        if UNTRUSTED_CARGO_PREFIXES
            .iter()
            .any(|prefix| key.starts_with(prefix))
        {
            command.env_remove(key);
        }
    }
}

/// Construct one fixture command with the common sanitization applied. Callers
/// apply their explicit fixture variables afterwards, so fixture-owned values
/// win while inherited overrides never reach the child.
pub fn command(program: impl AsRef<OsStr>) -> Command {
    command_with_inherited(program, &[])
}

/// Construct a fixture command whose preloaded Cargo overrides are installed
/// first and then stripped by the same sanitization pass. The hosted
/// environment probe uses this to prove exact overrides cannot reach a child.
/// The production-style regression instead gives a guarded worker a genuinely
/// inherited environment, so this helper is not a substitute for that proof.
pub fn command_with_inherited(program: impl AsRef<OsStr>, inherited: &[(&str, &Path)]) -> Command {
    let mut command = Command::new(program);
    for (key, value) in inherited {
        command.env(key, value);
    }
    sanitize(&mut command);
    command
}

/// Prove the hosted fixture Cargo is in the product's exact stable supported
/// list, and return the observed identity token. The check uses the same
/// authority as `cargo_scope`, seed, GC, dedupe, and build-space admission;
/// there is no test-only beta or unknown-stable bypass.
pub fn supported_cargo_identity(cargo: &Path) -> String {
    let output = command(cargo)
        .arg("--version")
        .output()
        .unwrap_or_else(|error| panic!("run {} --version: {error}", cargo.display()));
    assert!(
        output.status.success(),
        "{} --version failed with {}\nstdout:\n{}\nstderr:\n{}",
        cargo.display(),
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8_lossy(&output.stdout);
    let observed =
        ferun::cargo_version::cargo_identity_version(&output.stdout).unwrap_or_else(|| {
            panic!(
                "{} --version did not identify Cargo: {:?}",
                cargo.display(),
                text.trim()
            )
        });
    assert!(
        ferun::cargo_version::is_supported_cargo_version(&observed),
        "{} is not a supported stable Cargo ({}); observed cargo {}",
        cargo.display(),
        ferun::cargo_version::supported_cargo_versions(),
        observed
    );
    observed
}
