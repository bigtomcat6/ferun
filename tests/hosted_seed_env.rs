//! Explicit hosted regressions for member seeding of build inputs.
//!
//! This file compiles only on macOS. The explicit member cases are
//! `#[ignore]`d so an ordinary suite run never touches them; the strict
//! user-Cargo-home wrapper case is ordinary and uses the APFS fixture and
//! pinned modern Cargo exported by the existing macOS verify lane, skipping
//! when neither explicit hosted fixture pair is present. An explicit invocation
//! must supply a dedicated APFS mount point and a real Cargo 1.100.1 binary, for
//! example:
//!
//! ```sh
//! FERUN_HOSTED_TEST_VOLUME=/Volumes/FerunSeedEnv \
//! FERUN_TEST_CARGO="$HOME/.rustup/toolchains/1.100.1-aarch64-apple-darwin/bin/cargo" \
//! cargo test --test hosted_seed_env -- --ignored --nocapture
//! ```
//!
//! The fixture creates one Git repository and two disposable linked worktrees
//! at the same commit, then builds the donor. Every fixture Cargo and Ferun
//! command runs with `CARGO_CACHE_RUSTC_INFO=0` so the donor build and the
//! observed metadata probe cannot cache rustc version information in a target
//! root. It invokes the ordinary production interface verbatim:
//!
//! ```text
//! ferun seed DST --donor DONOR --cargo CARGO --reuse-members
//! ```
//!
//! `leaf` is a pure workspace member and must be admitted, so recipient Cargo
//! JSON reports its `compiler-artifact` as `fresh: true`. `env-probe` is a
//! local path package outside workspace membership that bakes
//! `env!("CARGO_MANIFEST_DIR")` into its rlib; Cargo deliberately does not
//! track that Cargo-provided variable across a relocated worktree, so the seed
//! must exclude the whole unit. Recipient Cargo JSON must report every
//! `env-probe` unit as `fresh: false`, and its runtime test must observe the
//! recipient path. Requiring both makes the regression non-vacuous: a seed
//! that reuses nothing fails the `leaf` assertion, and a seed that blindly
//! reuses everything fails the `env-probe` assertion and the runtime check.
//!
//! The seed command must report the explicit `whole_target_clone: true`
//! marker and preserved `CACHEDIR.TAG` evidence. The test also checks that the
//! donor tag content, inode and extended attribute are unchanged, that the
//! recipient tag keeps its extended attribute, that the approved leaf unit
//! survives while rejected local units are pruned, and that no private staging
//! directory remains beside the destination.
//!
//! Further cases use the same fixture and `ferun seed DEST --donor DONOR
//! --cargo CARGO --reuse-members` interface:
//!
//! * A local proc macro expands by reading a consumer-package file that rustc
//!   never records in dep-info. The consumer's raw `.d` and Cargo's encoded
//!   marker must not name the file. The proc macro unit is admitted and reused
//!   fresh, while the file is created untracked and unignored in both worktrees
//!   after checkout with different bytes; the recipient copy is
//!   backdated to the donor input's mtime, so the observable difference is
//!   bytes, not a newer input timestamp. The whole consumer unit must be
//!   omitted because its untracked
//!   input bytes changed (`changed-source`), recipient Cargo must report the
//!   consumer `fresh: false`, the test must read the new expansion, and the
//!   pure leaf must stay `fresh: true` so an all-cold seed cannot pass.
//! * A local unit bakes an ordinary user environment variable through
//!   `option_env!`. Ordinary non-path environment names are Cargo's own
//!   freshness input, not a reason for Ferun to exclude the unit, so the exact
//!   unit directory, its files and its encoded environment marker must survive
//!   the seed verbatim. Recipient Cargo is then run with a different value and
//!   must report the unit recompiled, with the new value observed at runtime.
//! * The ordinary mixed-layout case builds one real donor target first with the
//!   pinned older Cargo and then with the pinned modern Cargo. The old build
//!   includes an independent binary and a build-script package that the modern
//!   command does not rebuild, so old-only outputs and legacy build directories
//!   remain beside modern units. The pure old target is refused; the mixed
//!   donor is accepted, recognized legacy/top-level outputs are never seeded,
//!   and recipient `cargo build -v` reports the admitted modern units `Fresh`.
//!
//! No test runs against an implicit location: without both fixture environment
//! variables a test refuses to start, and it refuses a volume that is not the
//! dedicated APFS mount point itself (or is `/` or another system volume).

#![cfg(target_os = "macos")]

mod common;

use serde_json::Value;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs;
use std::io;
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const VOLUME_ENV: &str = "FERUN_HOSTED_TEST_VOLUME";
const CARGO_ENV: &str = "FERUN_TEST_CARGO";
const BINARY_ENV: &str = "FERUN_HOSTED_BINARY";
const SOURCE_ROOT_ENV: &str = "FERUN_HOSTED_SOURCE_ROOT";
const EXPECTED_ENV: &str = "FERUN_HOSTED_EXPECTED_ENV_PROBE";
const KEEP_ENV: &str = "FERUN_HOSTED_TEST_KEEP";
const TAG_XATTR: &str = "user.ferun.hosted.tag";
const LEGACY_CARGO_ENV: &str = "FERUN_FIXTURE_LEGACY_CARGO";

/// Ordinary user environment variable used by the `option_env!` regression.
/// The donor build and the seed observe one value; the recipient Cargo run
/// observes another. Cargo's encoded dep-info is the component that must carry
/// the donor value through the seed so Cargo itself invalidates the unit.
const ORDINARY_ENV: &str = "FERUN_TEST_X";
const ORDINARY_ENV_DONOR: &str = "donor-value";
const ORDINARY_ENV_RECIPIENT: &str = "recipient-value";

/// Consumer-package file read by the proc macro only at expansion time. It is
/// untracked in both worktrees: the donor gets the first value and the
/// recipient gets the second after checkout.
const PROC_MACRO_INPUT: &str = "donor-expansion\n";
const PROC_MACRO_INPUT_RECIPIENT: &str = "recipient-expansion\n";

/// Mount points that are never acceptable even though they are APFS mount
/// points: the root volume and the host data/system volumes would not be a
/// disposable fixture owned by the caller.
const FORBIDDEN_MOUNTS: &[&str] = &[
    "/",
    "/System/Volumes/Data",
    "/System/Volumes/Preboot",
    "/System/Volumes/Update",
    "/System/Volumes/VM",
    "/System/Volumes/xarts",
    "/System/Volumes/iSCPreboot",
    "/System/Volumes/Hardware",
];

const ROOT_MANIFEST: &str = r#"[package]
name = "app"
version = "0.1.0"
edition = "2021"
publish = false

[workspace]
members = ["leaf"]
# The local path package is deliberately inside the workspace directory but
# outside workspace membership. Cargo still builds it for `app`, and its
# package id stays workspace-relative, so only `CARGO_MANIFEST_DIR` can tell
# the donor invocation from the recipient invocation.
exclude = ["env-probe"]
resolver = "2"

[dependencies]
leaf = { path = "leaf" }
env-probe = { path = "env-probe" }
"#;

const APP_SOURCE: &str = r#"pub fn leaf_value() -> u32 {
    leaf::PURE_LEAF
}

pub fn env_probe_manifest_dir() -> &'static str {
    env_probe::manifest_dir()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_dir_is_recipient() {
        let expected = std::env::var_os("FERUN_HOSTED_EXPECTED_ENV_PROBE")
            .expect("the hosted seed regression must set FERUN_HOSTED_EXPECTED_ENV_PROBE");
        let actual = env_probe::manifest_dir();
        println!(
            "HOSTED_SEED_ENV_EXPECTED={}",
            std::path::Path::new(&expected).display()
        );
        println!("HOSTED_SEED_ENV_ACTUAL={actual}");
        assert_eq!(
            std::path::Path::new(actual),
            std::path::Path::new(&expected),
            "env!(\"CARGO_MANIFEST_DIR\") must name the recipient worktree, not the donor"
        );
        assert_eq!(leaf_value(), 7);
        assert_eq!(env_probe_manifest_dir(), actual);
    }
}
"#;

const LEAF_SOURCE: &str = "pub const PURE_LEAF: u32 = 7;\n";

const ENV_PROBE_SOURCE: &str =
    "pub fn manifest_dir() -> &'static str { env!(\"CARGO_MANIFEST_DIR\") }\n";

const CARGO_LOCK: &str = r#"# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "env-probe",
 "leaf",
]

[[package]]
name = "env-probe"
version = "0.1.0"

[[package]]
name = "leaf"
version = "0.1.0"
"#;

// ---------------------------------------------------------------------------
// Proc-macro consumer case
// ---------------------------------------------------------------------------

/// The proc macro reads `data/macro_input.txt` under the consumer package's
/// `CARGO_MANIFEST_DIR`, observed with `std::env::var` rather than `env!`, so
/// rustc records neither the file nor the environment variable in dep-info.
const PROC_MACRO_ROOT_MANIFEST: &str = r#"[package]
name = "app"
version = "0.1.0"
edition = "2021"
publish = false

[workspace]
members = ["leaf", "macros"]
resolver = "2"

[dependencies]
leaf = { path = "leaf" }
macros = { path = "macros" }
"#;

const PROC_MACRO_APP_SOURCE: &str = r#"pub fn leaf_value() -> u32 {
    leaf::PURE_LEAF
}

pub fn consumer_input() -> &'static str {
    macros::consumer_input!()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consumer_input_is_recipient_bytes() {
        let actual = consumer_input();
        println!("HOSTED_SEED_MACRO_ACTUAL={actual}");
        assert_eq!(
            actual, "recipient-expansion",
            "the proc macro must expand against the edited recipient consumer-package file"
        );
        assert_eq!(leaf_value(), 7);
    }
}
"#;

const MACROS_SOURCE: &str = r#"use proc_macro::TokenStream;

/// Expand to the consumer package's `data/macro_input.txt` as a string literal.
///
/// `CARGO_MANIFEST_DIR` is read from the environment of the rustc process that
/// expands this macro, which Cargo sets for the consumer crate. Reading it with
/// `std::env::var` instead of `env!` keeps the path out of tracked dep-info.
#[proc_macro]
pub fn consumer_input(_input: TokenStream) -> TokenStream {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR")
        .expect("Cargo must set CARGO_MANIFEST_DIR for the consumer crate");
    let path = std::path::Path::new(&manifest_dir).join("data/macro_input.txt");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    format!("{:?}", text.trim())
        .parse()
        .expect("a quoted string literal is a valid token stream")
}
"#;

const MACROS_MANIFEST: &str = r#"[package]
name = "macros"
version = "0.1.0"
edition = "2021"
publish = false

[lib]
proc-macro = true
"#;

const PROC_MACRO_CARGO_LOCK: &str = r#"# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "leaf",
 "macros",
]

[[package]]
name = "leaf"
version = "0.1.0"

[[package]]
name = "macros"
version = "0.1.0"
"#;

// ---------------------------------------------------------------------------
// Ordinary environment case
// ---------------------------------------------------------------------------

/// `option_env!` bakes `FERUN_TEST_X` into the rlib. It is an ordinary
/// non-path environment input that Cargo itself tracks, so the member rules
/// must keep the unit and let recipient Cargo invalidate it on a value change.
const ORDINARY_ENV_ROOT_MANIFEST: &str = r#"[package]
name = "app"
version = "0.1.0"
edition = "2021"
publish = false

[workspace]
members = ["leaf"]
exclude = ["env-unit"]
resolver = "2"

[dependencies]
leaf = { path = "leaf" }
env-unit = { path = "env-unit" }
"#;

const ORDINARY_ENV_APP_SOURCE: &str = r#"pub fn leaf_value() -> u32 {
    leaf::PURE_LEAF
}

pub fn env_unit_value() -> Option<&'static str> {
    env_unit::value()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_env_reaches_the_recipient_runtime() {
        let actual = env_unit_value();
        println!("HOSTED_SEED_ENV_VALUE={}", actual.as_deref().unwrap_or("<unset>"));
        // The same target graph runs twice: once as a donor-value control and
        // once with a changed value. Expect the runtime value of the process,
        // not a fixed recipient spelling, so the control is truthful too.
        let expected = std::env::var("FERUN_TEST_X").ok();
        assert_eq!(
            actual.map(str::to_owned),
            expected,
            "the recipient Cargo run must observe its own FERUN_TEST_X value"
        );
        assert_eq!(leaf_value(), 7);
    }
}
"#;

const ENV_UNIT_SOURCE: &str = r#"pub fn value() -> Option<&'static str> {
    option_env!("FERUN_TEST_X")
}
"#;

const ENV_UNIT_MANIFEST: &str = r#"[package]
name = "env-unit"
version = "0.1.0"
edition = "2021"
publish = false
"#;

const ORDINARY_ENV_CARGO_LOCK: &str = r#"# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "env-unit",
 "leaf",
]

[[package]]
name = "env-unit"
version = "0.1.0"

[[package]]
name = "leaf"
version = "0.1.0"
"#;

// ---------------------------------------------------------------------------
// Common-timestamp case
// ---------------------------------------------------------------------------

/// A pure workspace member and a pure consumer, both admitted. The recipient
/// worktree is created with a real `git worktree add` *after* the donor build,
/// so its source mtimes are newer than every donor artifact. The common
/// timestamp must move all local unit files forward to that source boundary.
const TIMESTAMP_ROOT_MANIFEST: &str = r#"[package]
name = "app"
version = "0.1.0"
edition = "2021"
publish = false

[workspace]
members = ["leaf"]
resolver = "2"

[dependencies]
leaf = { path = "leaf" }
"#;

const TIMESTAMP_APP_SOURCE: &str = r#"pub fn leaf_value() -> u32 {
    leaf::PURE_LEAF
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeded_value_is_visible() {
        let value = leaf_value();
        println!("HOSTED_SEED_TIMESTAMP_VALUE={value}");
        assert_eq!(value, 7);
    }
}
"#;

const TIMESTAMP_APP_SOURCE_EDITED: &str = r#"pub fn leaf_value() -> u32 {
    leaf::PURE_LEAF + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeded_value_is_visible() {
        let value = leaf_value();
        println!("HOSTED_SEED_TIMESTAMP_VALUE={value}");
        assert_eq!(value, 8);
    }
}
"#;

const TIMESTAMP_CARGO_LOCK: &str = r#"# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "leaf",
]

[[package]]
name = "leaf"
version = "0.1.0"
"#;

const GITIGNORE: &str = "/target\n";

/// Dependency-free workspace used by the mixed-layout regression. The same
/// sources are built first by the pinned older Cargo and then by the pinned
/// modern Cargo into the exact same target directory, so both real layouts
/// coexist without any hand-composed target entry. `tool` and `scripted` are
/// deliberately independent old-only workspace members: the modern command
/// builds only `app`, leaving a real old binary and legacy build-script
/// directories beside the modern `app`/`leaf` units.
const MIXED_ROOT_MANIFEST: &str = r#"[package]
name = "app"
version = "0.1.0"
edition = "2021"
publish = false

[workspace]
members = ["leaf", "tool", "scripted"]
resolver = "2"

[dependencies]
leaf = { path = "leaf" }
"#;

const MIXED_APP_SOURCE: &str = r#"pub fn leaf_value() -> u32 {
    leaf::PURE_LEAF
}
"#;

const MIXED_TOOL_MANIFEST: &str = r#"[package]
name = "tool"
version = "0.1.0"
edition = "2021"
publish = false
"#;

const MIXED_TOOL_SOURCE: &str = r#"fn main() {
    println!("old-only tool");
}
"#;

const MIXED_SCRIPTED_MANIFEST: &str = r#"[package]
name = "scripted"
version = "0.1.0"
edition = "2021"
publish = false
build = "build.rs"
"#;

const MIXED_SCRIPTED_BUILD: &str = "fn main() { println!(\"cargo:rerun-if-changed=build.rs\"); }\n";

const MIXED_SCRIPTED_SOURCE: &str = "pub fn scripted_value() -> u32 { 11 }\n";

const MIXED_CARGO_LOCK: &str = r#"# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "leaf",
]

[[package]]
name = "leaf"
version = "0.1.0"

[[package]]
name = "scripted"
version = "0.1.0"

[[package]]
name = "tool"
version = "0.1.0"
"#;

/// A member-seeding regression on one explicitly supplied, disposable APFS
/// volume. No path is derived from the ambient suite or the user's project.
struct HostedFixture {
    root: tempfile::TempDir,
    cargo: PathBuf,
    cargo_home: PathBuf,
    /// Dedicated HOME for wrapper cases. Existing cases leave this absent and
    /// keep their inherited HOME while pinning CARGO_HOME.
    home: Option<PathBuf>,
    /// Owner of the dedicated HOME temp tree.
    user_home: Option<tempfile::TempDir>,
    path_env: OsString,
    rustc: Option<PathBuf>,
    rustdoc: Option<PathBuf>,
    ferun: PathBuf,
}

impl HostedFixture {
    fn prepare() -> Self {
        let volume = required_canonical_dir(
            VOLUME_ENV,
            "point it at the dedicated APFS mount point created for this run",
        );
        let cargo = required_canonical_executable(
            CARGO_ENV,
            "point it at the absolute real Cargo 1.100.1 executable",
        );
        Self::prepare_from(volume, cargo)
    }

    /// Prepare from either the explicit hosted fixture variables or the APFS
    /// fixture and pinned modern Cargo that the existing macOS verify lane
    /// exports. The latter is how the ordinary (non-ignored) wrapper case runs
    /// in hosted CI; a development machine with neither pair skips it.
    fn prepare_optional() -> Option<Self> {
        if std::env::var_os(VOLUME_ENV).is_some() || std::env::var_os(CARGO_ENV).is_some() {
            return Some(Self::prepare());
        }
        let volume = std::env::var_os("FERUN_FIXTURE_ROOT");
        let cargo = std::env::var_os("FERUN_FIXTURE_MODERN_CARGO");
        let (Some(volume), Some(cargo)) = (volume, cargo) else {
            eprintln!(
                "hosted_seed_env: skipping wrapper case: set {VOLUME_ENV}/{CARGO_ENV} or \
                 FERUN_FIXTURE_ROOT/FERUN_FIXTURE_MODERN_CARGO"
            );
            return None;
        };
        Some(Self::prepare_from(
            required_canonical_dir_value("FERUN_FIXTURE_ROOT", volume),
            required_canonical_executable_value("FERUN_FIXTURE_MODERN_CARGO", cargo),
        ))
    }

    /// Prepare the mixed-layout fixture only when a real APFS fixture root and
    /// both pinned era binaries are available. A hosted macOS lane that exports
    /// these values must provide the exact older Cargo too: the mixed donor is
    /// never composed from fabricated target directories.
    fn prepare_optional_mixed() -> Option<(Self, PathBuf)> {
        let (fixture, legacy) = if std::env::var_os(VOLUME_ENV).is_some()
            || std::env::var_os(CARGO_ENV).is_some()
        {
            (
                Self::prepare(),
                required_canonical_executable(
                    LEGACY_CARGO_ENV,
                    "point it at the absolute real older Cargo (1.91.1 or 1.99.0)",
                ),
            )
        } else {
            let volume = std::env::var_os("FERUN_FIXTURE_ROOT");
            let cargo = std::env::var_os("FERUN_FIXTURE_MODERN_CARGO");
            let (Some(volume), Some(cargo)) = (volume, cargo) else {
                eprintln!(
                    "hosted_seed_env: skipping mixed-layout case: set {VOLUME_ENV}/{CARGO_ENV} or \
                     FERUN_FIXTURE_ROOT/FERUN_FIXTURE_MODERN_CARGO"
                );
                return None;
            };
            (
                Self::prepare_from(
                    required_canonical_dir_value("FERUN_FIXTURE_ROOT", volume),
                    required_canonical_executable_value("FERUN_FIXTURE_MODERN_CARGO", cargo),
                ),
                required_canonical_executable(
                    LEGACY_CARGO_ENV,
                    "point it at the absolute real older Cargo (1.91.1 or 1.99.0)",
                ),
            )
        };
        Some((fixture, legacy))
    }

    fn prepare_from(volume: PathBuf, cargo: PathBuf) -> Self {
        require_dedicated_apfs_mount(&volume);
        let ferun = hosted_binary();

        let mut root = tempfile::Builder::new()
            .prefix("ferun-hosted-seed-env-")
            .tempdir_in(&volume)
            .unwrap_or_else(|error| {
                panic!(
                    "create disposable fixture under {}: {error}",
                    volume.display()
                )
            });
        if std::env::var_os(KEEP_ENV).as_deref() == Some(OsStr::new("1")) {
            root.disable_cleanup(true);
            eprintln!(
                "hosted_seed_env: keeping fixture {} ({KEEP_ENV}=1)",
                root.path().display()
            );
        }
        let cargo_home = root.path().join("cargo-home");
        fs::create_dir(&cargo_home)
            .unwrap_or_else(|error| panic!("create {}: {error}", cargo_home.display()));
        eprintln!(
            "hosted_seed_env: disposable fixture {}",
            root.path().display()
        );

        let rustc = sibling_tool(&cargo, "rustc");
        let rustdoc = sibling_tool(&cargo, "rustdoc");
        let path_env = tool_path(&cargo);
        let fixture = Self {
            root,
            cargo,
            cargo_home,
            home: None,
            user_home: None,
            path_env,
            rustc,
            rustdoc,
            ferun,
        };
        fixture.assert_cargo_100_1();
        fixture.assert_seed_surface();
        fixture
    }

    /// Install a dedicated HOME whose actual Cargo home selects one direct-exec
    /// rustc wrapper. This mirrors a real user config at
    /// `$HOME/.cargo/config.toml`; no discovery path is guessed.
    ///
    /// The dedicated HOME explicitly carries the platform default
    /// `group:everyone deny delete` extended ACL. The trust walk must accept an
    /// all-deny ACL (the real default hosted HOME shape) while still rejecting
    /// any allow entry; the positive case must not be hidden behind an
    /// ACL-free alternate path.
    fn enable_user_wrapper(&mut self) -> PathBuf {
        let user_home = tempfile::Builder::new()
            .prefix("ferun-hosted-user-home-")
            .tempdir_in(self.root())
            .unwrap_or_else(|error| {
                panic!("create user HOME in {}: {error}", self.root().display())
            });
        let home = user_home
            .path()
            .canonicalize()
            .unwrap_or_else(|error| panic!("canonicalize {}: {error}", user_home.path().display()));
        // Register cleanup before the deny ACL can exist. A failed chmod or
        // ACL readback assertion must not leave a deny-delete HOME behind.
        self.user_home = Some(user_home);
        self.home = Some(home.clone());
        let cargo_home = home.join(".cargo");
        let bin = cargo_home.join("bin");
        fs::create_dir_all(&bin)
            .unwrap_or_else(|error| panic!("create {}: {error}", bin.display()));
        for directory in [&home, &cargo_home, &bin] {
            fs::set_permissions(directory, fs::Permissions::from_mode(0o755))
                .unwrap_or_else(|error| panic!("chmod {}: {error}", directory.display()));
        }
        let wrapper = bin.join("direct-exec-wrapper");
        fs::write(
            &wrapper,
            "#!/bin/sh\nprintf '%s\\n' \"${CARGO_HOME:-<unset>}\" >> \"${0}.used\"\nexec \"$@\"\n",
        )
        .unwrap_or_else(|error| panic!("write wrapper {}: {error}", wrapper.display()));
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755))
            .unwrap_or_else(|error| panic!("chmod wrapper {}: {error}", wrapper.display()));
        let config = cargo_home.join("config.toml");
        fs::write(
            &config,
            format!(
                "[build]\nrustc-wrapper = \"{}\"\n",
                wrapper.to_str().expect("UTF-8 wrapper path")
            ),
        )
        .unwrap_or_else(|error| panic!("write {}: {error}", config.display()));
        let status = common::command("/bin/chmod")
            .arg("+a")
            .arg("group:everyone deny delete")
            .arg(&home)
            .status()
            .unwrap_or_else(|error| panic!("chmod +a {}: {error}", home.display()));
        assert!(
            status.success(),
            "install default HOME deny ACL on {}: {status:?}",
            home.display()
        );
        assert_acl_text(&home, "group:everyone deny delete");
        // The direct-exec wrapper must be selected from `$HOME/.cargo`, not a
        // runner-global CARGO_HOME. The fixture's own disposable cargo-home
        // cannot hold this HOME-bound config, so pin the protected home.
        self.cargo_home = cargo_home;
        wrapper
    }

    fn root(&self) -> &Path {
        self.root.path()
    }

    fn command(&self, program: &Path) -> Command {
        let mut command = common::command(program);
        if let Some(home) = &self.home {
            command.env("HOME", home);
        }
        if self.home.is_none() {
            // Before the wrapper case installs its dedicated HOME, keep every
            // fixture command in its own disposable Cargo home instead of the
            // runner's global one. The wrapper case then deliberately switches
            // to `$HOME/.cargo` so its user config is the only config in scope.
            command.env("CARGO_HOME", self.root().join("cargo-home"));
        } else {
            command.env("CARGO_HOME", &self.cargo_home);
        }
        command
            .env("CARGO_INCREMENTAL", "0")
            // The donor build and every hosted Ferun seed invocation share
            // this exact observed environment. Cargo metadata otherwise
            // updates the donor target's .rustc_info.json even when the
            // invocation was meant to be read-only.
            .env("CARGO_CACHE_RUSTC_INFO", "0")
            .env("CARGO_NET_OFFLINE", "true")
            .env("PATH", &self.path_env)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0");
        if let Some(rustc) = &self.rustc {
            command.env("RUSTC", rustc);
        }
        if let Some(rustdoc) = &self.rustdoc {
            command.env("RUSTDOC", rustdoc);
        }
        command
    }

    fn assert_cargo_100_1(&self) {
        let observed = common::supported_cargo_identity(&self.cargo);
        eprintln!(
            "hosted_seed_env: supported cargo {observed} at {}",
            self.cargo.display()
        );
    }

    fn assert_seed_surface(&self) {
        let output = self
            .command(&self.ferun)
            .arg("--help")
            .output()
            .unwrap_or_else(|error| panic!("run {} --help: {error}", self.ferun.display()));
        assert_success(&output, "ferun --help");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("seed DEST")
                && stdout.contains("--donor")
                && stdout.contains("--cargo")
                && stdout.contains("--reuse-members")
                && stdout.contains("--no-local-reuse"),
            "{} does not expose the ordinary member seed surface\nstdout:\n{}",
            self.ferun.display(),
            preview(&output.stdout)
        );
        assert!(
            !stdout.contains("--trial-"),
            "{} still exposes the removed hosted trial surface\nstdout:\n{}",
            self.ferun.display(),
            preview(&output.stdout)
        );
    }

    fn git_command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut command = self.command(Path::new("/usr/bin/git"));
        command
            .current_dir(cwd)
            .args(["-c", "core.hooksPath=/dev/null"])
            .args(args)
            .env("GIT_AUTHOR_NAME", "ferun-hosted-seed-env")
            .env("GIT_AUTHOR_EMAIL", "ferun-hosted-seed-env@ferun.invalid")
            .env("GIT_COMMITTER_NAME", "ferun-hosted-seed-env")
            .env("GIT_COMMITTER_EMAIL", "ferun-hosted-seed-env@ferun.invalid");
        command
    }

    fn git(&self, cwd: &Path, args: &[&str]) -> Output {
        let output = self
            .git_command(cwd, args)
            .output()
            .unwrap_or_else(|error| panic!("run /usr/bin/git {}: {error}", args.join(" ")));
        assert_success(
            &output,
            &format!("git {} (cwd {})", args.join(" "), cwd.display()),
        );
        output
    }

    /// Assert Git neither tracks nor ignores `relative` in `worktree`.
    fn assert_untracked_unignored(&self, worktree: &Path, relative: &str) {
        let tracked = self
            .git_command(worktree, &["ls-files", "--", relative])
            .output()
            .unwrap_or_else(|error| panic!("run git ls-files {relative}: {error}"));
        assert_success(&tracked, "git ls-files");
        assert!(
            tracked.stdout.is_empty(),
            "{relative} is tracked in {}: {}",
            worktree.display(),
            String::from_utf8_lossy(&tracked.stdout).trim()
        );
        let ignored = self
            .git_command(worktree, &["check-ignore", "--", relative])
            .output()
            .unwrap_or_else(|error| panic!("run git check-ignore {relative}: {error}"));
        assert_eq!(
            ignored.status.code(),
            Some(1),
            "git check-ignore must report {relative} unignored in {}; status {}\nstdout:\n{}\nstderr:\n{}",
            worktree.display(),
            ignored.status,
            preview(&ignored.stdout),
            preview(&ignored.stderr)
        );
        assert!(
            ignored.stdout.is_empty(),
            "git check-ignore unexpectedly printed {relative} as ignored in {}: {}",
            worktree.display(),
            String::from_utf8_lossy(&ignored.stdout).trim()
        );
    }

    fn cargo_in<'a>(&self, cwd: &Path, args: &'a [&'a str]) -> Command {
        let mut command = self.command(&self.cargo);
        command.current_dir(cwd).args(args);
        command
    }

    /// Run one independently pinned Cargo era with its own sibling rustc and
    /// rustdoc. No rustup selector or global default is changed.
    fn cargo_in_with<'a>(&self, cargo: &Path, cwd: &Path, args: &'a [&'a str]) -> Command {
        let mut command = self.command(cargo);
        command.current_dir(cwd).args(args);
        if cargo != self.cargo.as_path() {
            let rustc = sibling_tool(cargo, "rustc")
                .unwrap_or_else(|| panic!("no sibling rustc beside {}", cargo.display()));
            let rustdoc = sibling_tool(cargo, "rustdoc")
                .unwrap_or_else(|| panic!("no sibling rustdoc beside {}", cargo.display()));
            command
                .env("RUSTC", &rustc)
                .env("RUSTDOC", &rustdoc)
                .env("PATH", tool_path(cargo));
        }
        command
    }

    fn assert_older_cargo(&self, cargo: &Path) -> String {
        let output = self
            .command(cargo)
            .arg("--version")
            .output()
            .unwrap_or_else(|error| panic!("run {} --version: {error}", cargo.display()));
        assert_success(&output, "older cargo --version");
        let identity = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let version = identity
            .strip_prefix("cargo ")
            .and_then(|rest| rest.split_whitespace().next());
        assert!(
            matches!(version, Some("1.91.1" | "1.99.0")),
            "{LEGACY_CARGO_ENV} must name a real older Cargo 1.91.1 or 1.99.0; observed {identity} \
             at {}",
            cargo.display()
        );
        eprintln!(
            "hosted_seed_env: older fixture Cargo {identity} at {}",
            cargo.display()
        );
        identity
    }

    fn run(&self) {
        let repo = self.root().join("repo");
        let donor = self.root().join("donor");
        let destination = self.root().join("dst");
        self.write_fixture(&repo);
        self.git(&repo, &["init", "-q", "-b", "main"]);
        self.git(&repo, &["add", "-A"]);
        self.git(
            &repo,
            &["commit", "-q", "-m", "test(fixture): hosted seed env"],
        );
        self.git(
            &repo,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "donor",
                path_str(&donor),
                "HEAD",
            ],
        );
        self.git(
            &repo,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "dst",
                path_str(&destination),
                "HEAD",
            ],
        );

        // Build the donor in its default target directory. Both worktrees are
        // created first so their sources predate the donor artifacts.
        let output = self
            .cargo_in(&donor, &["build", "-p", "app", "--locked", "--offline"])
            .output()
            .unwrap_or_else(|error| panic!("run donor cargo build: {error}"));
        assert_success(&output, "donor cargo build");
        assert!(
            donor.join("target").is_dir(),
            "donor build did not create {}",
            donor.join("target").display()
        );
        assert!(
            !destination.join("target").exists() && !destination.join("target").is_symlink(),
            "fixture invalid: destination target existed before seed: {}",
            destination.join("target").display()
        );

        // Tag evidence must survive the whole-target clone. Set an extended
        // attribute on the donor tag so a byte-copy or a tag-dropping clone is
        // detected, and snapshot the donor before the seed.
        let donor_tag = donor.join("target").join("CACHEDIR.TAG");
        let donor_tag_bytes =
            fs::read(&donor_tag).unwrap_or_else(|error| panic!("read donor CACHEDIR.TAG: {error}"));
        let donor_tag_identity = fs::symlink_metadata(&donor_tag)
            .unwrap_or_else(|error| panic!("stat donor CACHEDIR.TAG: {error}"));
        let tag_xattr = b"ferun-hosted-seed";
        set_xattr(&donor_tag, TAG_XATTR, tag_xattr);
        let donor_digest = blake3::hash(&donor_tag_bytes).to_string();

        let output = self
            .command(&self.ferun)
            .current_dir(self.root())
            .arg("seed")
            .arg(&destination)
            .arg("--donor")
            .arg(&donor)
            .arg("--cargo")
            .arg(&self.cargo)
            .arg("--reuse-members")
            .output()
            .unwrap_or_else(|error| panic!("run ferun seed: {error}"));
        assert_success(&output, "ferun seed ...");
        eprintln!(
            "hosted_seed_env: seed stdout: {}",
            String::from_utf8_lossy(&output.stdout).trim()
        );
        assert!(
            destination.join("target").is_dir(),
            "seed did not publish a recipient target at {}",
            destination.join("target").display()
        );
        assert_whole_target_evidence(
            &output.stdout,
            &donor,
            &destination,
            &donor_digest,
            donor_tag_bytes.len() as u64,
        );
        // The donor tag and its xattr are unchanged by the seed.
        assert_eq!(
            fs::read(&donor_tag).unwrap_or_else(|error| panic!("re-read donor tag: {error}")),
            donor_tag_bytes,
            "donor CACHEDIR.TAG content changed"
        );
        let donor_after = fs::symlink_metadata(&donor_tag)
            .unwrap_or_else(|error| panic!("re-stat donor CACHEDIR.TAG: {error}"));
        assert_eq!(
            (donor_after.dev(), donor_after.ino(), donor_after.len()),
            (
                donor_tag_identity.dev(),
                donor_tag_identity.ino(),
                donor_tag_identity.len()
            ),
            "donor CACHEDIR.TAG identity changed"
        );
        assert_eq!(
            get_xattr(&donor_tag, TAG_XATTR).expect("donor tag xattr"),
            tag_xattr,
            "donor CACHEDIR.TAG xattr changed"
        );

        let expected = fs::canonicalize(destination.join("env-probe"))
            .unwrap_or_else(|error| panic!("canonicalize recipient env-probe: {error}"));
        let output = self
            .cargo_in(
                &destination,
                &[
                    "test",
                    "-p",
                    "app",
                    "--locked",
                    "--offline",
                    "--message-format=json",
                    "--",
                    "--nocapture",
                ],
            )
            .env(EXPECTED_ENV, &expected)
            .output()
            .unwrap_or_else(|error| panic!("run recipient cargo test: {error}"));
        assert_success(&output, "recipient cargo test");
        assert_recipient_evidence(&output.stdout, &expected);
    }

    fn write_fixture(&self, repo: &Path) {
        for relative in ["src", "leaf/src", "env-probe/src"] {
            fs::create_dir_all(repo.join(relative))
                .unwrap_or_else(|error| panic!("create {}/{relative}: {error}", repo.display()));
        }
        for (relative, contents) in [
            ("Cargo.toml", ROOT_MANIFEST),
            ("Cargo.lock", CARGO_LOCK),
            (".gitignore", GITIGNORE),
            ("src/lib.rs", APP_SOURCE),
            ("leaf/Cargo.toml", leaf_manifest()),
            ("leaf/src/lib.rs", LEAF_SOURCE),
            ("env-probe/Cargo.toml", env_probe_manifest()),
            ("env-probe/src/lib.rs", ENV_PROBE_SOURCE),
        ] {
            let path = repo.join(relative);
            fs::write(&path, contents)
                .unwrap_or_else(|error| panic!("write {}: {error}", path.display()));
        }
    }

    /// Write a complete fixture tree, creating every parent directory.
    fn write_files(&self, repo: &Path, files: &[(&str, &str)]) {
        for (relative, contents) in files {
            let path = repo.join(relative);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)
                    .unwrap_or_else(|error| panic!("create {}: {error}", parent.display()));
            }
            fs::write(&path, contents)
                .unwrap_or_else(|error| panic!("write {}: {error}", path.display()));
        }
    }

    /// Commit one fixture tree and create the donor and destination worktrees
    /// at that commit. Both worktrees exist before the donor build, so their
    /// checkout mtimes predate every donor artifact.
    fn create_repository(&self, files: &[(&str, &str)]) -> (PathBuf, PathBuf, PathBuf) {
        let repo = self.root().join("repo");
        self.write_files(&repo, files);
        self.git(&repo, &["init", "-q", "-b", "main"]);
        self.git(&repo, &["add", "-A"]);
        self.git(
            &repo,
            &["commit", "-q", "-m", "test(fixture): hosted seed env case"],
        );
        let donor = self.root().join("donor");
        let destination = self.root().join("dst");
        self.git(
            &repo,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "donor",
                path_str(&donor),
                "HEAD",
            ],
        );
        self.git(
            &repo,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "dst",
                path_str(&destination),
                "HEAD",
            ],
        );
        (repo, donor, destination)
    }

    /// Build `app` in the donor's default target directory.
    fn build_donor(&self, donor: &Path, extra_env: &[(&str, &str)]) -> PathBuf {
        let mut command = self.cargo_in(donor, &["build", "-p", "app", "--locked", "--offline"]);
        for (key, value) in extra_env {
            command.env(key, value);
        }
        let output = command
            .output()
            .unwrap_or_else(|error| panic!("run donor cargo build: {error}"));
        assert_success(&output, "donor cargo build");
        let target = donor.join("target");
        assert!(
            target.is_dir(),
            "donor build did not create {}",
            target.display()
        );
        target
    }

    /// Run the ordinary member-seed interface without asserting success.
    fn seed_output(&self, donor: &Path, destination: &Path, extra_env: &[(&str, &str)]) -> Output {
        let mut command = self.command(&self.ferun);
        command
            .current_dir(self.root())
            .arg("seed")
            .arg(destination)
            .arg("--donor")
            .arg(donor)
            .arg("--cargo")
            .arg(&self.cargo)
            .arg("--reuse-members");
        for (key, value) in extra_env {
            command.env(key, value);
        }
        command
            .output()
            .unwrap_or_else(|error| panic!("run ferun seed: {error}"))
    }

    /// Invoke the ordinary member-seed interface and return its JSON.
    fn seed_members(&self, donor: &Path, destination: &Path, extra_env: &[(&str, &str)]) -> Value {
        assert!(
            !destination.join("target").exists() && !destination.join("target").is_symlink(),
            "fixture invalid: destination target existed before seed: {}",
            destination.join("target").display()
        );
        let output = self.seed_output(donor, destination, extra_env);
        assert_success(&output, "ferun seed ...");
        eprintln!(
            "hosted_seed_env: seed stdout: {}",
            String::from_utf8_lossy(&output.stdout).trim()
        );
        serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "seed stdout is not one JSON object ({error}): {}",
                preview(&output.stdout)
            )
        })
    }

    /// Run the recipient's real Cargo test with JSON messages and `--nocapture`.
    /// `verbose` adds `-vv`, which prints Cargo's fingerprint dirty reason on
    /// stderr.
    fn recipient_test(
        &self,
        destination: &Path,
        extra_env: &[(&str, &str)],
        verbose: bool,
    ) -> Output {
        let mut args = vec![
            "test",
            "-p",
            "app",
            "--locked",
            "--offline",
            "--message-format=json",
        ];
        if verbose {
            args.push("-vv");
        }
        args.extend(["--", "--nocapture"]);
        let mut command = self.cargo_in(destination, &args);
        for (key, value) in extra_env {
            command.env(key, value);
        }
        command
            .output()
            .unwrap_or_else(|error| panic!("run recipient cargo test: {error}"))
    }

    /// Build one package with Cargo's real JSON artifacts. Freshness is read
    /// from Cargo's own `compiler-artifact` messages, never inferred.
    fn cargo_build_json(&self, destination: &Path, extra_env: &[(&str, &str)]) -> Output {
        let mut command = self.cargo_in(
            destination,
            &[
                "build",
                "-p",
                "app",
                "--locked",
                "--offline",
                "--message-format=json",
            ],
        );
        for (key, value) in extra_env {
            command.env(key, value);
        }
        command
            .output()
            .unwrap_or_else(|error| panic!("run recipient cargo build: {error}"))
    }
}

impl Drop for HostedFixture {
    fn drop(&mut self) {
        // The dedicated HOME intentionally carries a deny-delete ACL for the
        // seed. Remove it before any TempDir drops so fixture cleanup still
        // succeeds after an assertion panic.
        if let Some(home) = &self.home {
            let _ = common::command("/bin/chmod").arg("-N").arg(home).status();
        }
    }
}

fn leaf_manifest() -> &'static str {
    r#"[package]
name = "leaf"
version = "0.1.0"
edition = "2021"
publish = false
"#
}

fn env_probe_manifest() -> &'static str {
    r#"[package]
name = "env-probe"
version = "0.1.0"
edition = "2021"
publish = false
"#
}

#[derive(Clone, Debug)]
struct Artifact {
    target: String,
    kinds: Vec<String>,
    /// Whether this artifact is the test harness rather than the library
    /// compiler output itself. A `cargo test` run emits both for the tested
    /// crate; freshness assertions are about the reusable library unit.
    test: bool,
    fresh: Option<bool>,
}

/// Parse Cargo `--message-format=json` stdout for `compiler-artifact` entries
/// and the `build-finished` signal. Returned vector is ordered as observed.
fn parse_messages(stdout: &[u8]) -> (Vec<Artifact>, Option<bool>) {
    let text = String::from_utf8_lossy(stdout);
    let mut artifacts = Vec::new();
    let mut finished = None;
    for line in text.lines() {
        let Ok(value) = serde_json::from_str::<Value>(line.trim()) else {
            continue;
        };
        match value.get("reason").and_then(Value::as_str) {
            Some("compiler-artifact") => artifacts.push(Artifact {
                target: value
                    .get("target")
                    .and_then(|target| target.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                kinds: value
                    .get("target")
                    .and_then(|target| target.get("kind"))
                    .and_then(Value::as_array)
                    .map(|kinds| {
                        kinds
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default(),
                test: value
                    .get("profile")
                    .and_then(|profile| profile.get("test"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                fresh: value.get("fresh").and_then(Value::as_bool),
            }),
            Some("build-finished") => {
                finished = value.get("success").and_then(Value::as_bool);
            }
            _ => {}
        }
    }
    (artifacts, finished)
}

fn assert_recipient_evidence(stdout: &[u8], expected: &Path) {
    let text = String::from_utf8_lossy(stdout);
    let (artifacts, finished) = parse_messages(stdout);

    assert_eq!(
        finished,
        Some(true),
        "recipient Cargo did not report build-finished.success=true; artifacts:\n{artifacts:#?}"
    );

    let leaf: Vec<&Artifact> = artifacts
        .iter()
        .filter(|artifact| {
            artifact.target == "leaf" && artifact.kinds.iter().any(|kind| kind == "lib")
        })
        .collect();
    assert_eq!(
        leaf.len(),
        1,
        "expected exactly one pure leaf library compiler-artifact; got:\n{artifacts:#?}"
    );
    assert_eq!(
        leaf[0].fresh,
        Some(true),
        "the pure reviewed leaf must be admitted and reused (fresh: true); got:\n{:#?}",
        leaf[0]
    );

    let env_probe: Vec<&Artifact> = artifacts
        .iter()
        .filter(|artifact| {
            artifact.target == "env_probe" && artifact.kinds.iter().any(|kind| kind == "lib")
        })
        .collect();
    assert!(
        !env_probe.is_empty(),
        "expected at least one env-probe library compiler-artifact; got:\n{artifacts:#?}"
    );
    for artifact in &env_probe {
        assert_eq!(
            artifact.fresh,
            Some(false),
            "env-probe must be excluded as a whole unit and actually recompiled \
             (fresh: false) because it embeds the donor CARGO_MANIFEST_DIR; got:\n{artifact:#?}"
        );
    }

    let expected_text = expected.display().to_string();
    let expected_marker = format!("HOSTED_SEED_ENV_EXPECTED={expected_text}");
    let actual_marker = format!("HOSTED_SEED_ENV_ACTUAL={expected_text}");
    assert!(
        text.contains(&expected_marker),
        "recipient test did not print {expected_marker}; stdout:\n{}",
        preview(stdout)
    );
    assert!(
        text.contains(&actual_marker),
        "recipient env-probe artifact still names the donor path (expected runtime output \
         {actual_marker}); stdout:\n{}",
        preview(stdout)
    );
}

#[test]
#[ignore = "explicit owned APFS fixture only: set FERUN_HOSTED_TEST_VOLUME and \
            FERUN_TEST_CARGO, then run with --ignored"]
fn member_seed_rebuilds_manifest_dir_package_and_reuses_pure_leaf() {
    HostedFixture::prepare().run();
}

/// Case (a): a local proc macro reads a consumer-package file that rustc never
/// records. The proc macro is a supported local path unit: the seed must retain
/// it fresh. The changed consumer bytes must omit only the whole consumer unit
/// (`changed-source`, not the old proc-macro veto), and the recipient Cargo test
/// must observe the edited recipient bytes. The independent pure leaf stays
/// fresh.
#[test]
#[ignore = "explicit owned APFS fixture only: set FERUN_HOSTED_TEST_VOLUME and \
            FERUN_TEST_CARGO, then run with --ignored"]
fn member_seed_omits_proc_macro_consumer_after_untracked_consumer_input_edit() {
    let fixture = HostedFixture::prepare();
    let (_repo, donor, destination) = fixture.create_repository(&[
        ("Cargo.toml", PROC_MACRO_ROOT_MANIFEST),
        ("Cargo.lock", PROC_MACRO_CARGO_LOCK),
        (".gitignore", GITIGNORE),
        ("src/lib.rs", PROC_MACRO_APP_SOURCE),
        ("leaf/Cargo.toml", leaf_manifest()),
        ("leaf/src/lib.rs", LEAF_SOURCE),
        ("macros/Cargo.toml", MACROS_MANIFEST),
        ("macros/src/lib.rs", MACROS_SOURCE),
    ]);

    // The macro input is created after the fixture commit in both worktrees,
    // with different bytes, so it is a genuinely untracked and unignored
    // consumer-package input rather than a checked-out tracked file. The
    // recipient copy is backdated to the donor copy's mtime so the observable
    // difference is bytes, never a newer input timestamp.
    let donor_input = donor.join("data/macro_input.txt");
    let recipient_input = destination.join("data/macro_input.txt");
    fixture.write_files(&donor, &[("data/macro_input.txt", PROC_MACRO_INPUT)]);
    fixture.write_files(
        &destination,
        &[("data/macro_input.txt", PROC_MACRO_INPUT_RECIPIENT)],
    );
    let donor_input_mtime = fs::metadata(&donor_input)
        .unwrap_or_else(|error| panic!("stat {}: {error}", donor_input.display()))
        .modified()
        .expect("donor input mtime");
    set_modified(&recipient_input, donor_input_mtime);
    for worktree in [&donor, &destination] {
        fixture.assert_untracked_unignored(worktree, "data/macro_input.txt");
    }
    let donor_target = fixture.build_donor(&donor, &[]);

    // The macro input is read through the consumer's CARGO_MANIFEST_DIR at
    // expansion time with `std::env::var`, so neither rustc's raw `.d` nor
    // Cargo's encoded marker may name the file or the environment variable.
    // If they did, this case would only test ordinary dep-info invalidation.
    let donor_app_unit = single_unit(&donor_target, "app");
    let raw_deps = files_with_extension(&donor_app_unit, "d");
    assert!(
        !raw_deps.is_empty(),
        "expected raw rustc dep-info under {}",
        donor_app_unit.display()
    );
    let mut saw_consumer_source = false;
    for raw_dep in &raw_deps {
        let text = fs::read_to_string(raw_dep)
            .unwrap_or_else(|error| panic!("read {}: {error}", raw_dep.display()));
        saw_consumer_source |= text.contains("src/lib.rs");
        assert!(
            !text.contains("macro_input"),
            "{} must not track the proc macro's runtime input:\n{text}",
            raw_dep.display()
        );
        assert!(
            !text.contains("CARGO_MANIFEST_DIR"),
            "{} must not capture the path-bound consumer environment:\n{text}",
            raw_dep.display()
        );
    }
    assert!(
        saw_consumer_source,
        "the donor app dep-info must name the consumer source, got {raw_deps:#?}"
    );
    let donor_dep_marker = dep_marker(&donor_app_unit);
    let donor_marker_bytes = fs::read(&donor_dep_marker)
        .unwrap_or_else(|error| panic!("read {}: {error}", donor_dep_marker.display()));
    assert!(
        !contains_bytes(&donor_marker_bytes, b"macro_input")
            && !contains_bytes(&donor_marker_bytes, b"CARGO_MANIFEST_DIR"),
        "Cargo's encoded dep-info must not capture the proc macro's runtime input"
    );

    // The untracked donor and recipient inputs were created with different
    // bytes after the fixture commit, and the recipient mtime was backdated to
    // the donor mtime. The timestamp is not newer than any donor output, so a
    // rebuild cannot be blamed on mtime.
    assert_eq!(
        fs::read(&donor_input).expect("donor input bytes"),
        PROC_MACRO_INPUT.as_bytes()
    );
    assert_eq!(
        fs::read(&recipient_input).expect("recipient input bytes"),
        PROC_MACRO_INPUT_RECIPIENT.as_bytes()
    );
    assert!(
        fs::metadata(&recipient_input)
            .expect("recipient input metadata")
            .modified()
            .expect("recipient input mtime")
            < fs::metadata(&donor_dep_marker)
                .expect("donor marker metadata")
                .modified()
                .expect("donor marker mtime"),
        "the edited recipient input must be older than Cargo's donor freshness anchor"
    );

    let seed = fixture.seed_members(&donor, &destination, &[]);
    assert_member_seed_published(&seed, &destination);
    assert_eq!(
        seed["admitted"].as_u64(),
        Some(2),
        "the pure leaf and the proc macro are admitted: {seed}"
    );
    assert_eq!(
        seed["excluded"].as_u64(),
        Some(1),
        "only the consumer app is excluded: {seed}"
    );
    // The proc-macro veto is gone: the macro must not be excluded at all.
    assert_eq!(
        seed["reasons"]["proc-macro"].as_u64().unwrap_or(0),
        0,
        "the proc macro must not be excluded by the proc-macro veto: {seed}"
    );
    // The consumer is omitted as a whole unit because its untracked input
    // bytes changed, not because a dependency was rejected.
    assert_eq!(
        seed["reasons"]["changed-source"].as_u64(),
        Some(1),
        "the consumer must be excluded as changed-source: {seed}"
    );
    assert_eq!(
        seed["reasons"]["unresolved-dependency"]
            .as_u64()
            .unwrap_or(0),
        0,
        "no unit may be excluded by dependency propagation: {seed}"
    );
    admitted_unit(&seed, "leaf");
    admitted_unit(&seed, "macros");
    assert_excluded_package(&seed, "app", "changed-source");

    // The whole consumer unit is pruned; the approved leaf and proc-macro
    // units survive byte-for-byte.
    let destination_target = destination.join("target");
    assert!(
        unit_directories(&destination_target, "app").is_empty(),
        "the whole consumer app unit must be omitted, found {:?}",
        unit_directories(&destination_target, "app")
    );
    assert_eq!(
        unit_directories(&destination_target, "macros").len(),
        1,
        "the proc macro unit must be retained"
    );
    assert_tree_bytes_equal(
        &single_unit(&donor_target, "leaf"),
        &single_unit(&destination_target, "leaf"),
    );
    assert_tree_bytes_equal(
        &single_unit(&donor_target, "macros"),
        &single_unit(&destination_target, "macros"),
    );

    // Recipient Cargo: the pure leaf and the proc macro are reused fresh, the
    // consumer app lib is recompiled, and the runtime reads the edited bytes.
    let output = fixture.recipient_test(&destination, &[], false);
    assert_success(&output, "recipient cargo test");
    let (artifacts, finished) = parse_messages(&output.stdout);
    assert_eq!(
        finished,
        Some(true),
        "recipient Cargo did not report build-finished.success=true; artifacts:\n{artifacts:#?}"
    );
    assert_lib_fresh(&artifacts, "leaf", true);
    let macros_artifacts: Vec<&Artifact> = artifacts
        .iter()
        .filter(|artifact| {
            artifact.target == "macros" && artifact.kinds.iter().any(|kind| kind == "proc-macro")
        })
        .collect();
    assert!(
        !macros_artifacts.is_empty(),
        "expected at least one macros proc-macro compiler-artifact; artifacts:\n{artifacts:#?}"
    );
    for artifact in macros_artifacts {
        assert_eq!(
            artifact.fresh,
            Some(true),
            "the retained local proc macro must be Cargo-fresh; got:\n{artifact:#?}"
        );
    }
    assert_lib_fresh(&artifacts, "app", false);
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        text.contains("HOSTED_SEED_MACRO_ACTUAL=recipient-expansion"),
        "the recipient test did not read the edited expansion; stdout:\n{}",
        preview(&output.stdout)
    );
    assert!(
        !text.contains("HOSTED_SEED_MACRO_ACTUAL=donor-expansion"),
        "the consumer unit was reused with the donor expansion; stdout:\n{}",
        preview(&output.stdout)
    );
}

/// Case (b): an ordinary non-path environment variable baked with
/// `option_env!` is Cargo's own freshness input. The exact unit, its files and
/// its encoded environment marker must survive the seed, and a changed
/// recipient value must make Cargo recompile with the new runtime value.
#[test]
#[ignore = "explicit owned APFS fixture only: set FERUN_HOSTED_TEST_VOLUME and \
            FERUN_TEST_CARGO, then run with --ignored"]
fn member_seed_preserves_ordinary_option_env_and_cargo_recompiles_on_value_change() {
    let fixture = HostedFixture::prepare();
    let (_repo, donor, destination) = fixture.create_repository(&[
        ("Cargo.toml", ORDINARY_ENV_ROOT_MANIFEST),
        ("Cargo.lock", ORDINARY_ENV_CARGO_LOCK),
        (".gitignore", GITIGNORE),
        ("src/lib.rs", ORDINARY_ENV_APP_SOURCE),
        ("leaf/Cargo.toml", leaf_manifest()),
        ("leaf/src/lib.rs", LEAF_SOURCE),
        ("env-unit/Cargo.toml", ENV_UNIT_MANIFEST),
        ("env-unit/src/lib.rs", ENV_UNIT_SOURCE),
    ]);
    let donor_target = fixture.build_donor(&donor, &[(ORDINARY_ENV, ORDINARY_ENV_DONOR)]);

    // The donor unit must really carry the donor value in rustc's raw record
    // and in Cargo's encoded marker; otherwise the later Cargo difference
    // would not be observable.
    let donor_env_unit = single_unit(&donor_target, "env-unit");
    let donor_raw_dep = single_file(
        files_with_extension(&donor_env_unit, "d"),
        "donor env-unit raw dep-info",
    );
    let donor_raw_text = fs::read_to_string(&donor_raw_dep)
        .unwrap_or_else(|error| panic!("read {}: {error}", donor_raw_dep.display()));
    assert!(
        donor_raw_text.contains(&format!("{ORDINARY_ENV}={ORDINARY_ENV_DONOR}")),
        "donor raw dep-info must record the ordinary environment value:\n{donor_raw_text}"
    );
    let donor_dep_marker = dep_marker(&donor_env_unit);
    let donor_marker_bytes = fs::read(&donor_dep_marker)
        .unwrap_or_else(|error| panic!("read {}: {error}", donor_dep_marker.display()));
    assert!(
        contains_bytes(&donor_marker_bytes, ORDINARY_ENV.as_bytes())
            && contains_bytes(&donor_marker_bytes, ORDINARY_ENV_DONOR.as_bytes()),
        "Cargo's donor encoded marker must carry {ORDINARY_ENV}={ORDINARY_ENV_DONOR}"
    );

    let seed = fixture.seed_members(&donor, &destination, &[(ORDINARY_ENV, ORDINARY_ENV_DONOR)]);
    assert_member_seed_published(&seed, &destination);
    admitted_unit(&seed, "leaf");
    let admitted_hash = admitted_unit(&seed, "env-unit");

    // Before recipient Cargo: the exact admitted unit directory, every unit
    // file and the ordinary encoded environment marker survived the seed.
    let destination_target = destination.join("target");
    let recipient_env_unit = single_unit(&destination_target, "env-unit");
    assert_eq!(
        recipient_env_unit.file_name().and_then(OsStr::to_str),
        Some(admitted_hash.as_str()),
        "the admitted env-unit hash must name the surviving recipient unit"
    );
    assert_tree_bytes_equal(&donor_env_unit, &recipient_env_unit);
    let recipient_dep_marker = dep_marker(&recipient_env_unit);
    let recipient_marker_bytes = fs::read(&recipient_dep_marker)
        .unwrap_or_else(|error| panic!("read {}: {error}", recipient_dep_marker.display()));
    assert_eq!(
        recipient_marker_bytes, donor_marker_bytes,
        "the ordinary encoded environment marker must survive verbatim"
    );
    assert!(
        contains_bytes(&recipient_marker_bytes, ORDINARY_ENV_DONOR.as_bytes()),
        "the surviving marker must still carry the donor value; Cargo is the component that \
         compares it with the recipient environment"
    );

    // Control: with the donor value still set, the same seeded env-unit target
    // must be genuinely Cargo-fresh. This proves the later `fresh: false` is
    // not an always-stale unit that would pass for an unrelated reason.
    let control =
        fixture.recipient_test(&destination, &[(ORDINARY_ENV, ORDINARY_ENV_DONOR)], false);
    assert_success(&control, "recipient cargo test (donor value control)");
    let (control_artifacts, control_finished) = parse_messages(&control.stdout);
    assert_eq!(
        control_finished,
        Some(true),
        "control recipient Cargo did not report build-finished.success=true; \
         artifacts:\n{control_artifacts:#?}"
    );
    assert_lib_fresh(&control_artifacts, "leaf", true);
    assert_lib_fresh(&control_artifacts, "env_unit", true);
    let control_text = String::from_utf8_lossy(&control.stdout);
    assert!(
        control_text.contains(&format!("HOSTED_SEED_ENV_VALUE={ORDINARY_ENV_DONOR}")),
        "the control recipient runtime did not observe the donor value; stdout:\n{}",
        preview(&control.stdout)
    );

    // Recipient Cargo then runs with a different ordinary user environment
    // value and unchanged source. `-vv` prints Cargo's fingerprint dirty
    // reason on stderr, so `fresh: false` is tied to FERUN_TEST_X rather than
    // any unrelated staleness. Cargo 1.100.1's presentation for an
    // `option_env!` value change stored in rustc's dep-info is the exact
    // phrase `the environment variable FERUN_TEST_X changed`.
    let output = fixture.recipient_test(
        &destination,
        &[(ORDINARY_ENV, ORDINARY_ENV_RECIPIENT)],
        true,
    );
    assert_success(&output, "recipient cargo test");
    let (artifacts, finished) = parse_messages(&output.stdout);
    assert_eq!(
        finished,
        Some(true),
        "recipient Cargo did not report build-finished.success=true; artifacts:\n{artifacts:#?}"
    );
    assert_lib_fresh(&artifacts, "leaf", true);
    assert_lib_fresh(&artifacts, "env_unit", false);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&format!("the environment variable {ORDINARY_ENV} changed")),
        "the recompiled env-unit was not reported dirty for the changed \
         {ORDINARY_ENV} value; stderr:\n{}",
        preview(&output.stderr)
    );
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        text.contains(&format!("HOSTED_SEED_ENV_VALUE={ORDINARY_ENV_RECIPIENT}")),
        "the recipient runtime did not observe the new ordinary environment value; stdout:\n{}",
        preview(&output.stdout)
    );
    assert!(
        !text.contains(&format!("HOSTED_SEED_ENV_VALUE={ORDINARY_ENV_DONOR}")),
        "the recipient runtime observed the donor value; stdout:\n{}",
        preview(&output.stdout)
    );
}

/// Case (d): the recipient worktree is created with a real `git worktree add`
/// *after* the donor build, so its checked-out sources are newer than every
/// donor unit file. A single common timestamp must move every admitted local
/// unit file, including `invoked.timestamp` and the encoded `dep-*` marker, to
/// exactly the newest recipient source. Cargo must then report both local units
/// Fresh. Editing one source strictly newer than that timestamp must rebuild it
/// with the changed observable value while the untouched leaf stays Fresh.
#[test]
#[ignore = "explicit owned APFS fixture only: set FERUN_HOSTED_TEST_VOLUME and \
            FERUN_TEST_CARGO, then run with --ignored"]
fn member_seed_common_timestamp_reuses_worktree_added_recipient_and_rebuilds_newer_edit() {
    let fixture = HostedFixture::prepare();
    let repo = fixture.root().join("repo");
    fixture.write_files(
        &repo,
        &[
            ("Cargo.toml", TIMESTAMP_ROOT_MANIFEST),
            ("Cargo.lock", TIMESTAMP_CARGO_LOCK),
            (".gitignore", GITIGNORE),
            ("src/lib.rs", TIMESTAMP_APP_SOURCE),
            ("leaf/Cargo.toml", leaf_manifest()),
            ("leaf/src/lib.rs", LEAF_SOURCE),
        ],
    );
    fixture.git(&repo, &["init", "-q", "-b", "main"]);
    fixture.git(&repo, &["add", "-A"]);
    fixture.git(
        &repo,
        &[
            "commit",
            "-q",
            "-m",
            "test(fixture): hosted common timestamp",
        ],
    );
    let donor = fixture.root().join("donor");
    fixture.git(
        &repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "donor",
            path_str(&donor),
            "HEAD",
        ],
    );
    fixture.build_donor(&donor, &[]);

    // The recipient did not exist while the donor was built. Create it with a
    // real Git worktree checkout only now, so its source mtimes are newer than
    // the donor artifacts and the common timestamp must move forward.
    let destination = fixture.root().join("dst");
    assert!(
        !destination.exists() && !destination.is_symlink(),
        "the recipient worktree must not be pre-created: {}",
        destination.display()
    );
    fixture.git(
        &repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "dst",
            path_str(&destination),
            "HEAD",
        ],
    );
    assert!(
        !destination.join("target").exists() && !destination.join("target").is_symlink(),
        "fixture invalid: destination target existed before seed"
    );

    let source_paths = [
        destination.join("src/lib.rs"),
        destination.join("leaf/src/lib.rs"),
    ];
    let source_max = source_paths
        .iter()
        .map(|path| {
            fs::metadata(path)
                .unwrap_or_else(|error| panic!("stat source {}: {error}", path.display()))
                .modified()
                .unwrap_or_else(|error| panic!("source mtime {}: {error}", path.display()))
        })
        .max()
        .expect("two source files");

    // The donor artifacts predate the recipient checkout. Measure the real
    // unit files Cargo reads before seeding: no artificial donor rewrite may
    // manufacture this ordering. Every admitted unit file, including the
    // encoded dep-* marker and invoked.timestamp, must be strictly older.
    let donor_target = donor.join("target");
    let mut newest_donor_artifact = None;
    for package in ["app", "leaf"] {
        let unit = single_unit(&donor_target, package);
        let mut files = Vec::new();
        collect_regular_files(&unit, &mut files);
        assert!(!files.is_empty(), "donor {package} unit has no files");
        for file in files {
            let modified = fs::metadata(&file)
                .unwrap_or_else(|error| panic!("stat donor artifact {}: {error}", file.display()))
                .modified()
                .unwrap_or_else(|error| panic!("donor artifact mtime {}: {error}", file.display()));
            newest_donor_artifact = Some(
                newest_donor_artifact.map_or(modified, |current: SystemTime| current.max(modified)),
            );
        }
    }
    let newest_donor_artifact = newest_donor_artifact.expect("donor units contain files");
    assert!(
        newest_donor_artifact < source_max,
        "preseed donor artifact mtime {newest_donor_artifact:?} must be strictly older than the \
         newest recipient source {source_max:?}"
    );

    let seed = fixture.seed_members(&donor, &destination, &[]);
    assert_member_seed_published(&seed, &destination);
    assert_eq!(
        seed["member"]["report"]["admitted_count"].as_u64(),
        Some(2),
        "the pure app and leaf must both be admitted: {seed}"
    );
    assert_eq!(
        seed["member"]["report"]["excluded_count"].as_u64(),
        Some(0),
        "no local unit may be excluded: {seed}"
    );
    let timestamp = seed["member"]["report"]["timestamp_ns"]
        .as_i64()
        .unwrap_or_else(|| panic!("member report has no timestamp_ns: {seed}"))
        as i128;
    let timestamp_time = system_time_from_unix_nanos(timestamp);
    assert_eq!(
        timestamp_time, source_max,
        "the all-local fixture has no external prerequisite outputs, so the common timestamp \
         must equal the independently measured newest recipient source"
    );
    assert!(
        timestamp_time < SystemTime::now(),
        "common timestamp {timestamp} must not be in the future"
    );

    // Exact filesystem readback: every file of every admitted local unit, and
    // its uplifted output when present, carries the one reported timestamp.
    let destination_target = destination.join("target");
    for package in ["app", "leaf"] {
        let unit = single_unit(&destination_target, package);
        let mut files = Vec::new();
        collect_regular_files(&unit, &mut files);
        assert!(!files.is_empty(), "{package} unit has no files");
        for file in &files {
            assert_eq!(
                fs::metadata(file)
                    .unwrap_or_else(|error| panic!("stat {}: {error}", file.display()))
                    .modified()
                    .expect("unit file mtime"),
                timestamp_time,
                "{} must read back the common timestamp",
                file.display()
            );
        }
        let invoked = unit.join("fingerprint/invoked.timestamp");
        assert!(invoked.is_file(), "{} is missing", invoked.display());
        assert_eq!(
            fs::metadata(&invoked)
                .expect("invoked mtime")
                .modified()
                .expect("mtime"),
            timestamp_time,
            "invoked.timestamp must read back the common timestamp"
        );
        let marker = dep_marker(&unit);
        assert_eq!(
            fs::metadata(&marker)
                .expect("dep marker mtime")
                .modified()
                .expect("mtime"),
            timestamp_time,
            "encoded dep-* marker must read back the common timestamp"
        );
    }
    for uplift in ["libapp.rlib", "libleaf.rlib"] {
        let path = destination_target.join("debug").join(uplift);
        if let Ok(metadata) = fs::metadata(&path) {
            assert_eq!(
                metadata.modified().expect("uplift mtime"),
                timestamp_time,
                "{} must read back the common timestamp",
                path.display()
            );
        }
    }

    // First recipient run: both local units are genuinely Cargo-Fresh, so an
    // all-cold seed cannot pass this case.
    let output = fixture.recipient_test(&destination, &[], false);
    assert_success(&output, "recipient cargo test (seeded)");
    let (artifacts, finished) = parse_messages(&output.stdout);
    assert_eq!(
        finished,
        Some(true),
        "recipient Cargo did not report build-finished.success=true; artifacts:\n{artifacts:#?}"
    );
    assert_lib_fresh(&artifacts, "leaf", true);
    assert_lib_fresh(&artifacts, "app", true);
    let first = String::from_utf8_lossy(&output.stdout);
    assert!(
        first.contains("HOSTED_SEED_TIMESTAMP_VALUE=7"),
        "the seeded recipient test did not observe the original value; stdout:\n{}",
        preview(&output.stdout)
    );

    // Edit one source strictly newer than the common timestamp. This is the
    // real invalidation boundary: Cargo compares inclusively, so an edit at or
    // before the timestamp could legitimately stay Fresh and prove nothing.
    fixture.write_files(&destination, &[("src/lib.rs", TIMESTAMP_APP_SOURCE_EDITED)]);
    let edited = destination.join("src/lib.rs");
    let mut edited_mtime = fs::metadata(&edited)
        .unwrap_or_else(|error| panic!("stat edited source: {error}"))
        .modified()
        .expect("edited source mtime");
    if edited_mtime <= timestamp_time {
        set_modified(&edited, SystemTime::now());
        edited_mtime = fs::metadata(&edited)
            .expect("restat edited source")
            .modified()
            .expect("edited source mtime");
    }
    assert!(
        edited_mtime > timestamp_time,
        "edited source must be strictly newer than the common timestamp"
    );

    let output = fixture.recipient_test(&destination, &[], false);
    assert_success(&output, "recipient cargo test (edited source)");
    let (artifacts, finished) = parse_messages(&output.stdout);
    assert_eq!(
        finished,
        Some(true),
        "recipient Cargo did not report build-finished.success=true; artifacts:\n{artifacts:#?}"
    );
    assert_lib_fresh(&artifacts, "app", false);
    assert_lib_fresh(&artifacts, "leaf", true);
    let edited_output = String::from_utf8_lossy(&output.stdout);
    assert!(
        edited_output.contains("HOSTED_SEED_TIMESTAMP_VALUE=8"),
        "the rebuild did not observe the edited value; stdout:\n{}",
        preview(&output.stdout)
    );
    assert!(
        !edited_output.contains("HOSTED_SEED_TIMESTAMP_VALUE=7"),
        "the stale seeded value survived the strictly newer edit; stdout:\n{}",
        preview(&output.stdout)
    );
}

/// A strict user Cargo-home `config.toml` selects one absolute, direct-exec
/// rustc wrapper. The dedicated HOME explicitly carries the default
/// `group:everyone deny delete` extended ACL, which the seed must accept for
/// the real hosted account shape rather than hiding behind an ACL-free path.
/// Seeding must accept that actual user config, preserve the wrapper selection
/// Cargo reads, and leave the recipient genuinely fresh. Toggling the wrapper
/// off and on again with `CARGO_BUILD_RUSTC_WRAPPER=""` must also leave Cargo's
/// own fingerprint fresh in both directions; Ferun neither strips nor invents
/// the wrapper input.
///
/// The same fixture then proves the refusal boundary: a repository
/// `.cargo/config.toml`, a group-writable or symlinked wrapper, a
/// repository-directory alias to the user config, and a granting extended ACL
/// (on the wrapper or added to the accepted deny-only HOME) all fail with the
/// exact path and reason before any recipient target exists.
#[test]
fn member_seed_accepts_direct_exec_home_wrapper_and_refuses_untrusted_variants() {
    // The existing macOS verify lane exports the APFS fixture root and the
    // pinned modern Cargo, so this ordinary test runs there. A development
    // machine without either explicit hosted fixture pair skips it rather than
    // inventing a volume.
    let Some(mut fixture) = HostedFixture::prepare_optional() else {
        return;
    };
    let wrapper = fixture.enable_user_wrapper();
    let wrapper_used = PathBuf::from(format!("{}.used", wrapper.display()));
    let wrapper_home = fixture.home.clone().expect("wrapper HOME");
    let user_config = wrapper_home.join(".cargo/config.toml");

    let repo = fixture.root().join("repo");
    fixture.write_files(
        &repo,
        &[
            ("Cargo.toml", TIMESTAMP_ROOT_MANIFEST),
            ("Cargo.lock", TIMESTAMP_CARGO_LOCK),
            (".gitignore", GITIGNORE),
            ("src/lib.rs", TIMESTAMP_APP_SOURCE),
            ("leaf/Cargo.toml", leaf_manifest()),
            ("leaf/src/lib.rs", LEAF_SOURCE),
        ],
    );
    fixture.git(&repo, &["init", "-q", "-b", "main"]);
    fixture.git(&repo, &["add", "-A"]);
    fixture.git(
        &repo,
        &["commit", "-q", "-m", "test(fixture): hosted user wrapper"],
    );
    let donor = fixture.root().join("donor");
    fixture.git(
        &repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "donor",
            path_str(&donor),
            "HEAD",
        ],
    );
    // Build the donor first, then create the recipient. Its checked-out
    // sources are newer than every donor artifact, the shape already proven
    // to keep both local units fresh after a member seed.
    fixture.build_donor(&donor, &[]);
    assert_wrapper_used(&wrapper_used, 0, "donor build with the user wrapper");
    let destination = fixture.root().join("dst");
    fixture.git(
        &repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "dst",
            path_str(&destination),
            "HEAD",
        ],
    );

    let before_seed = wrapper_uses(&wrapper_used);
    let seed = fixture.seed_members(&donor, &destination, &[]);
    assert_member_seed_published(&seed, &destination);
    assert_eq!(
        seed["member"]["report"]["admitted_count"].as_u64(),
        Some(2),
        "both pure local units must be admitted with a trusted wrapper: {seed}"
    );
    // The seed's metadata probes legitimately execute the user wrapper under
    // the effective user Cargo home. The package-inventory scratch replaces
    // CARGO_HOME with one empty directory and must stay wrapper-free: no
    // invocation may see that scratch home in its environment.
    assert_wrapper_used(&wrapper_used, before_seed, "seed metadata probes");
    assert!(
        wrapper_homes(&wrapper_used)
            .iter()
            .all(|home| home == fixture.cargo_home.to_str().unwrap()),
        "the seed executed the wrapper outside the effective user Cargo home: {:?}",
        wrapper_homes(&wrapper_used)
    );

    // Real Cargo JSON is the freshness measurement. The wrapper must be in
    // effect for this run, and Cargo must report both libraries fresh.
    let before = wrapper_uses(&wrapper_used);
    let output = fixture.cargo_build_json(&destination, &[]);
    assert_success(&output, "recipient cargo build (wrapper active)");
    let (artifacts, finished) = parse_messages(&output.stdout);
    assert_eq!(finished, Some(true), "{artifacts:#?}");
    assert_lib_fresh(&artifacts, "leaf", true);
    assert_lib_fresh(&artifacts, "app", true);
    assert_wrapper_used(&wrapper_used, before, "recipient build with the wrapper");

    // Empty CARGO_BUILD_RUSTC_WRAPPER is the neutralizer member_trial.rs
    // uses. Real Cargo 1.100.1 must produce zero wrapper calls, and the seeded
    // artifacts stay fresh (Cargo fingerprints compiled inputs, not the
    // wrapper).
    let before = wrapper_uses(&wrapper_used);
    let output = fixture.cargo_build_json(&destination, &[("CARGO_BUILD_RUSTC_WRAPPER", "")]);
    assert_success(&output, "recipient cargo build (wrapper empty)");
    let (artifacts, finished) = parse_messages(&output.stdout);
    assert_eq!(finished, Some(true), "{artifacts:#?}");
    assert_lib_fresh(&artifacts, "leaf", true);
    assert_lib_fresh(&artifacts, "app", true);
    assert_eq!(
        wrapper_uses(&wrapper_used),
        before,
        "an empty CARGO_BUILD_RUSTC_WRAPPER must produce zero wrapper calls"
    );

    // Restore the wrapper: still fresh and the wrapper runs again.
    let before = wrapper_uses(&wrapper_used);
    let output = fixture.cargo_build_json(&destination, &[]);
    assert_success(&output, "recipient cargo build (wrapper restored)");
    let (artifacts, finished) = parse_messages(&output.stdout);
    assert_eq!(finished, Some(true), "{artifacts:#?}");
    assert_lib_fresh(&artifacts, "leaf", true);
    assert_lib_fresh(&artifacts, "app", true);
    assert_wrapper_used(&wrapper_used, before, "restored wrapper build");

    // Toggle empty once more to prove both directions of the same boundary.
    let before = wrapper_uses(&wrapper_used);
    let output = fixture.cargo_build_json(&destination, &[("CARGO_BUILD_RUSTC_WRAPPER", "")]);
    assert_success(&output, "recipient cargo build (wrapper empty again)");
    let (artifacts, finished) = parse_messages(&output.stdout);
    assert_eq!(finished, Some(true), "{artifacts:#?}");
    assert_lib_fresh(&artifacts, "leaf", true);
    assert_lib_fresh(&artifacts, "app", true);
    assert_eq!(
        wrapper_uses(&wrapper_used),
        before,
        "the second empty CARGO_BUILD_RUSTC_WRAPPER build must produce zero wrapper calls"
    );

    // Every refusal below uses a fresh destination with no target.
    let negative = fixture.root().join("dst-negative");
    fixture.git(
        &repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "dst-negative",
            path_str(&negative),
            "HEAD",
        ],
    );

    // 1. Repository Cargo config: identical bytes do not make it user config.
    let repository_config = donor.join(".cargo/config.toml");
    fixture.write_files(
        &donor,
        &[(".cargo/config.toml", &user_config_text(&user_config))],
    );
    assert_seed_refused(
        &fixture,
        &donor,
        &negative,
        &repository_config,
        "outside the trusted user Cargo-home",
        "repository config",
    );
    fs::remove_file(&repository_config).unwrap();
    let _ = fs::remove_dir(donor.join(".cargo"));

    // 2. Repository directory alias to the actual user config: the final leaf
    // is regular, but the alias component is not the trusted user path.
    let repository_alias = donor.join(".cargo");
    std::os::unix::fs::symlink(wrapper_home.join(".cargo"), &repository_alias).unwrap();
    assert_seed_refused(
        &fixture,
        &donor,
        &negative,
        &repository_alias.join("config.toml"),
        "outside the trusted user Cargo-home",
        "repository alias",
    );
    fs::remove_file(&repository_alias).unwrap();

    // 3. Group-writable wrapper directory.
    let bin = wrapper.parent().expect("wrapper parent").to_path_buf();
    let original_mode = fs::metadata(&bin).unwrap().permissions().mode() & 0o7777;
    fs::set_permissions(&bin, fs::Permissions::from_mode(original_mode | 0o020)).unwrap();
    assert_seed_refused(
        &fixture,
        &donor,
        &negative,
        &bin,
        "writable by group or others",
        "group-writable wrapper directory",
    );
    fs::set_permissions(&bin, fs::Permissions::from_mode(original_mode)).unwrap();

    // 4. Symlinked wrapper leaf.
    let real_wrapper = bin.join("real-wrapper");
    fs::rename(&wrapper, &real_wrapper).unwrap();
    std::os::unix::fs::symlink(&real_wrapper, &wrapper).unwrap();
    assert_seed_refused(
        &fixture,
        &donor,
        &negative,
        &wrapper,
        "symlink",
        "symlinked wrapper",
    );
    fs::remove_file(&wrapper).unwrap();
    fs::rename(&real_wrapper, &wrapper).unwrap();

    // 5. Granting extended ACL on the wrapper leaf.
    let status = common::command("/bin/chmod")
        .arg("+a")
        .arg("everyone allow read")
        .arg(&wrapper)
        .status()
        .unwrap();
    assert!(status.success(), "install fixture ACL: {status:?}");
    assert_seed_refused(
        &fixture,
        &donor,
        &negative,
        &wrapper,
        "ACL",
        "wrapper with a granting ACL",
    );
    let status = common::command("/bin/chmod")
        .arg("-N")
        .arg(&wrapper)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "clear the wrapper ACL before the HOME allow case: {status:?}"
    );

    // 6. The accepted HOME deny ACL stops being all-deny as soon as one allow
    // entry is added. The refusal must name HOME as the exact rejected
    // component, not merely a prefix of the wrapper path.
    let status = common::command("/bin/chmod")
        .arg("+a")
        .arg("group:everyone allow read")
        .arg(&wrapper_home)
        .status()
        .unwrap();
    assert!(status.success(), "install fixture ACL: {status:?}");
    let stderr = assert_seed_refused(
        &fixture,
        &donor,
        &negative,
        &wrapper_home,
        "ACL",
        "HOME with a granting ACL",
    );
    let rejected_component = format!("component {} ", wrapper_home.display());
    assert!(
        stderr.contains(&rejected_component),
        "HOME with a granting ACL refusal must name {} as the exact rejected \
         component; stderr:\n{}",
        wrapper_home.display(),
        preview(stderr.as_bytes())
    );
    assert!(
        !negative.join("target").exists() && !negative.join("target").is_symlink(),
        "a refused seed must not create the destination target"
    );
}

/// A real older Cargo builds first, then the pinned modern Cargo builds the
/// exact same target. The donor therefore contains genuine coexisting legacy
/// (`deps`/`.fingerprint` plus profile-level incremental state) and modern
/// whole-unit layouts, not a hand-composed mix.
///
/// The pure old target is refused before publication. After the modern build,
/// the seed must accept the mixed donor, ignore only the recognized legacy
/// content, publish the modern units, and leave every legacy artifact in the
/// donor. Recipient `cargo build -v` must then report the admitted local units
/// `Fresh`. Profile-level `incremental/` is exercised by both real Cargos and
/// must not be mistaken for legacy-only content.
#[test]
fn member_seed_accepts_mixed_legacy_and_modern_donor_and_seeds_only_modern_units() {
    let Some((fixture, legacy_cargo)) = HostedFixture::prepare_optional_mixed() else {
        return;
    };
    let legacy_identity = fixture.assert_older_cargo(&legacy_cargo);
    let (repo, donor, destination) = fixture.create_repository(&[
        ("Cargo.toml", MIXED_ROOT_MANIFEST),
        ("Cargo.lock", MIXED_CARGO_LOCK),
        (".gitignore", GITIGNORE),
        ("src/lib.rs", MIXED_APP_SOURCE),
        ("leaf/Cargo.toml", leaf_manifest()),
        ("leaf/src/lib.rs", LEAF_SOURCE),
        ("tool/Cargo.toml", MIXED_TOOL_MANIFEST),
        ("tool/src/main.rs", MIXED_TOOL_SOURCE),
        ("scripted/Cargo.toml", MIXED_SCRIPTED_MANIFEST),
        ("scripted/build.rs", MIXED_SCRIPTED_BUILD),
        ("scripted/src/lib.rs", MIXED_SCRIPTED_SOURCE),
    ]);
    let old_only_destination = fixture.root().join("dst-old-only");
    fixture.git(
        &repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "dst-old-only",
            path_str(&old_only_destination),
            "HEAD",
        ],
    );

    let output = fixture
        .cargo_in_with(
            &legacy_cargo,
            &donor,
            &[
                "build",
                "--workspace",
                "--all-targets",
                "--locked",
                "--offline",
            ],
        )
        .env("CARGO_INCREMENTAL", "1")
        .output()
        .unwrap_or_else(|error| panic!("run older donor cargo build: {error}"));
    assert_success(&output, "older donor cargo build");
    let donor_debug = donor.join("target/debug");
    assert!(
        donor_debug.join("tool").is_file()
            && donor_debug.join("tool.d").is_file()
            && donor_debug.join("libscripted.rlib").is_file(),
        "the older workspace build must leave an old-only binary and library aliases"
    );
    assert!(
        !legacy_build_directories(&donor.join("target")).is_empty(),
        "the older build must leave a real legacy build-script directory"
    );
    assert!(
        donor_debug.join(".fingerprint").is_dir() && donor_debug.join("deps").is_dir(),
        "the older Cargo build must create the real legacy deps/.fingerprint tree at {}",
        donor_debug.display()
    );
    let donor_deps_count = fs::read_dir(donor_debug.join("deps"))
        .unwrap_or_else(|error| panic!("read older donor deps: {error}"))
        .count();
    assert!(
        donor_deps_count > 0,
        "the older Cargo build must leave real legacy dependency artifacts, observed \
         {donor_deps_count} entries; {legacy_identity}"
    );
    assert!(
        donor_debug.join("incremental").is_dir(),
        "the older Cargo build must create the profile-level incremental directory"
    );

    // Pure legacy has no modern whole unit and must still be refused as today.
    let refusal = fixture.seed_output(&donor, &old_only_destination, &[]);
    assert!(
        !refusal.status.success(),
        "a pure older-Cargo donor must be refused; stdout:\n{}\nstderr:\n{}",
        preview(&refusal.stdout),
        preview(&refusal.stderr)
    );
    let refusal_stderr = String::from_utf8_lossy(&refusal.stderr);
    assert!(
        refusal_stderr.contains("seed plan failed")
            && refusal_stderr.contains("legacy")
            && (refusal_stderr.contains(".fingerprint") || refusal_stderr.contains("deps")),
        "pure legacy refusal must name the recognized layout content; stderr:\n{}",
        preview(&refusal.stderr)
    );
    assert!(
        !refusal_stderr.contains("incremental"),
        "profile-level incremental state must not be treated as legacy evidence; stderr:\n{}",
        preview(&refusal.stderr)
    );
    assert!(
        !old_only_destination.join("target").exists()
            && !old_only_destination.join("target").is_symlink(),
        "a refused pure legacy seed must not create the destination target"
    );

    // Modern Cargo writes its per-unit layout into the exact same target,
    // rebuilding only app/leaf. The old-only binary and build-script package
    // remain beside the modern units.
    let output = fixture
        .cargo_in(&donor, &["build", "-p", "app", "--locked", "--offline"])
        .env("CARGO_INCREMENTAL", "1")
        .output()
        .unwrap_or_else(|error| panic!("run modern donor cargo build: {error}"));
    assert_success(&output, "modern donor cargo build");
    assert!(
        package_has_unit(&donor.join("target"), "app")
            && package_has_unit(&donor.join("target"), "leaf"),
        "the modern build must create real modern whole units for app and leaf"
    );
    assert!(
        donor_debug.join("tool").is_file()
            && donor_debug.join("tool.d").is_file()
            && donor_debug.join("libscripted.rlib").is_file()
            && !legacy_build_directories(&donor.join("target")).is_empty(),
        "the mixed donor must retain the old-only binary, aliases, and build-script directories"
    );
    assert!(
        donor_debug.join(".fingerprint").is_dir()
            && donor_debug.join("deps").is_dir()
            && donor_debug.join("incremental").is_dir(),
        "the mixed donor must retain genuine legacy and incremental content before seeding"
    );

    // Neither a byte-identical copy of a modern output with a non-Cargo
    // name, nor a sidecar naming it, belongs to the admitted member plan.
    let modern_alias = donor_debug.join("libapp.rlib");
    let stray = donor_debug.join("stray-copy");
    fs::copy(&modern_alias, &stray).unwrap();
    let mtime = fs::metadata(&modern_alias).unwrap().modified().unwrap();
    fs::File::open(&stray).unwrap().set_modified(mtime).unwrap();
    fs::write(
        donor_debug.join("stray-copy.d"),
        format!("{}: src/lib.rs\n", stray.display()),
    )
    .unwrap();
    let seed = fixture.seed_members(&donor, &destination, &[]);
    assert_eq!(
        seed["whole_target_clone"].as_bool(),
        Some(true),
        "a mixed donor must use the same whole-target clone as a pure-modern donor: {seed:#}"
    );
    assert_eq!(seed["mode"], "members", "{seed:#}");

    let recipient_debug = destination.join("target/debug");
    assert!(
        package_has_unit(&destination.join("target"), "app")
            && package_has_unit(&destination.join("target"), "leaf"),
        "the recipient must contain the validated modern whole units"
    );
    for old_only in [
        "stray-copy",
        "stray-copy.d",
        "tool",
        "tool.d",
        "libscripted.rlib",
        "libscripted.d",
    ] {
        assert!(
            !recipient_debug.join(old_only).exists()
                && !recipient_debug.join(old_only).is_symlink(),
            "unowned or legacy top-level output {old_only} must not survive the clone"
        );
    }
    for admitted_alias in ["libapp.rlib", "libapp.d", "libleaf.rlib", "libleaf.d"] {
        assert!(
            recipient_debug.join(admitted_alias).is_file(),
            "admitted top-level output {admitted_alias} must survive the clone"
        );
    }
    assert!(
        legacy_build_directories(&destination.join("target")).is_empty(),
        "no legacy build-script directory may be seeded"
    );
    for legacy in [".fingerprint", "deps", "examples"] {
        assert!(
            !recipient_debug.join(legacy).exists() && !recipient_debug.join(legacy).is_symlink(),
            "legacy or examples directory {legacy} must never be seeded; recipient {} exists",
            recipient_debug.join(legacy).display()
        );
    }
    let recipient_incremental_empty = match fs::read_dir(recipient_debug.join("incremental")) {
        Ok(entries) => entries.count() == 0,
        Err(error) if error.kind() == io::ErrorKind::NotFound => true,
        Err(error) => panic!("inspect recipient incremental state: {error}"),
    };
    assert!(
        recipient_incremental_empty,
        "the seed must prune the local incremental sessions without treating the shared profile \
         directory as legacy"
    );

    // The donor is read-only evidence: its legacy artifacts remain after the
    // seed and are never copied into the recipient.
    assert!(
        donor_debug.join(".fingerprint").is_dir() && donor_debug.join("deps").is_dir(),
        "the mixed donor legacy content must remain unchanged after seeding"
    );
    assert!(
        donor_debug.join("tool").is_file()
            && donor_debug.join("tool.d").is_file()
            && donor_debug.join("libscripted.rlib").is_file()
            && !legacy_build_directories(&donor.join("target")).is_empty(),
        "the donor old-only binary/build-script artifacts must remain unchanged after seeding"
    );
    assert!(
        fs::read_dir(donor_debug.join("incremental"))
            .unwrap_or_else(|error| panic!("read donor incremental: {error}"))
            .count()
            > 0,
        "the donor incremental sessions must remain after seeding"
    );

    let output = fixture
        .cargo_in(
            &destination,
            &["build", "-p", "app", "--locked", "--offline", "-v"],
        )
        // Cargo's unit hash includes the incremental setting. The donor modern
        // build deliberately enables incremental state, so the recipient
        // measurement must use the same producer environment to exercise the
        // seeded fingerprints instead of compiling a different unit identity.
        .env("CARGO_INCREMENTAL", "1")
        // The hosted lane exports `CARGO_TERM_COLOR=always`; keep the measured
        // `Fresh` lines free of terminal escapes so the assertion reads the
        // genuine status word and package name.
        .env("CARGO_TERM_COLOR", "never")
        .output()
        .unwrap_or_else(|error| panic!("run recipient cargo build -v: {error}"));
    assert_success(&output, "recipient cargo build -v");
    let observed = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for package in ["app", "leaf"] {
        let line = format!("Fresh {package} v0.1.0");
        assert!(
            observed.contains(&line),
            "recipient Cargo must report `{line}` from the seeded modern unit; observed:\n{}",
            preview(observed.as_bytes())
        );
    }
    eprintln!(
        "hosted_seed_env: mixed layout accepted: older={legacy_identity}; recipient Fresh app+leaf"
    );
}

fn user_config_text(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

/// Assert the exact ACL text `ls -lde` reports; the seed positive case must
/// prove the real deny-only HOME ACL is installed before it runs.
fn assert_acl_text(path: &Path, expected: &str) {
    let output = common::command("/bin/ls")
        .arg("-lde")
        .arg(path)
        .output()
        .unwrap_or_else(|error| panic!("run /bin/ls -lde {}: {error}", path.display()));
    assert_success(&output, "ls -lde ACL inspection");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        text.contains(expected),
        "expected ACL text {expected:?} on {}; got:\n{text}",
        path.display()
    );
}

fn wrapper_uses(path: &Path) -> u64 {
    wrapper_homes(path).len() as u64
}

fn wrapper_homes(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .map(|text| text.lines().map(str::to_owned).collect())
        .unwrap_or_default()
}

fn assert_wrapper_used(path: &Path, before: u64, what: &str) {
    let after = wrapper_uses(path);
    assert!(
        after > before,
        "{what} did not execute the direct-exec wrapper {} (uses {before} -> {after})",
        path.display()
    );
}

fn assert_seed_refused(
    fixture: &HostedFixture,
    donor: &Path,
    destination: &Path,
    expected_path: &Path,
    expected_reason: &str,
    what: &str,
) -> String {
    assert!(
        !destination.join("target").exists() && !destination.join("target").is_symlink(),
        "fixture invalid: {what} destination target existed before seed"
    );
    let output = fixture.seed_output(donor, destination, &[]);
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        !output.status.success(),
        "{what} unexpectedly succeeded\nstdout:\n{}\nstderr:\n{}",
        preview(&output.stdout),
        preview(&output.stderr)
    );
    assert!(
        stderr.contains(expected_reason),
        "{what} refusal did not name the exact reason {expected_reason:?}; stderr:\n{}",
        preview(&output.stderr)
    );
    assert!(
        stderr.contains(&expected_path.display().to_string()),
        "{what} refusal did not name the exact path {}; stderr:\n{}",
        expected_path.display(),
        preview(&output.stderr)
    );
    stderr
}

fn system_time_from_unix_nanos(nanos: i128) -> SystemTime {
    UNIX_EPOCH
        + Duration::from_nanos(
            u64::try_from(nanos)
                .unwrap_or_else(|_| panic!("timestamp {nanos} is not representable")),
        )
}

fn set_xattr(path: &Path, name: &str, value: &[u8]) {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .unwrap_or_else(|_| panic!("xattr path contains NUL: {}", path.display()));
    let c_name = CString::new(name).expect("xattr name");
    let result = unsafe {
        libc::setxattr(
            c_path.as_ptr(),
            c_name.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
            0,
        )
    };
    assert_eq!(
        result,
        0,
        "setxattr {name} on {} failed: {}",
        path.display(),
        io::Error::last_os_error()
    );
}

fn get_xattr(path: &Path, name: &str) -> Option<Vec<u8>> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .unwrap_or_else(|_| panic!("xattr path contains NUL: {}", path.display()));
    let c_name = CString::new(name).expect("xattr name");
    let size = unsafe {
        libc::getxattr(
            c_path.as_ptr(),
            c_name.as_ptr(),
            std::ptr::null_mut(),
            0,
            0,
            0,
        )
    };
    if size < 0 {
        return None;
    }
    let mut value = vec![0_u8; size as usize];
    let read = unsafe {
        libc::getxattr(
            c_path.as_ptr(),
            c_name.as_ptr(),
            value.as_mut_ptr().cast(),
            value.len(),
            0,
            0,
        )
    };
    assert_eq!(
        read,
        size,
        "getxattr {name} on {} changed size",
        path.display()
    );
    Some(value)
}

/// Legacy `target/debug/build/<package>-<16-hex>` directories observed in the
/// donor or recipient.
fn legacy_build_directories(target: &Path) -> Vec<PathBuf> {
    let root = target.join("debug/build");
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Vec::new(),
        Err(error) => panic!("read {}: {error}", root.display()),
    };
    let mut directories = Vec::new();
    for entry in entries {
        let entry = entry.unwrap_or_else(|error| panic!("read {}: {error}", root.display()));
        let name = entry.file_name().to_string_lossy().to_string();
        let Some((_, suffix)) = name.rsplit_once('-') else {
            continue;
        };
        if suffix.len() == 16 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            directories.push(entry.path());
        }
    }
    directories.sort();
    directories
}

/// Whether Cargo's modern unit directory for `package` still exists beneath
/// `target/debug/build`.
fn package_has_unit(target: &Path, package: &str) -> bool {
    fs::read_dir(target.join("debug/build").join(package))
        .map(|mut entries| entries.next().is_some())
        .unwrap_or(false)
}

/// Modern whole-unit directories for one package, sorted.
fn unit_directories(target: &Path, package: &str) -> Vec<PathBuf> {
    let root = target.join("debug/build").join(package);
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Vec::new(),
        Err(error) => panic!("read {}: {error}", root.display()),
    };
    let mut units: Vec<PathBuf> = entries
        .map(|entry| entry.unwrap_or_else(|error| panic!("read {}: {error}", root.display())))
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect();
    units.sort();
    units
}

fn single_unit(target: &Path, package: &str) -> PathBuf {
    let units = unit_directories(target, package);
    assert_eq!(
        units.len(),
        1,
        "expected exactly one {package} unit under {}; got {units:#?}",
        target.display()
    );
    units.into_iter().next().expect("checked length")
}

/// Recursively collect regular files, refusing symlinks and other entries.
fn collect_regular_files(root: &Path, output: &mut Vec<PathBuf>) {
    let metadata = fs::symlink_metadata(root)
        .unwrap_or_else(|error| panic!("stat {}: {error}", root.display()));
    assert!(
        !metadata.file_type().is_symlink(),
        "unexpected symlink at {}",
        root.display()
    );
    if metadata.is_dir() {
        let mut entries: Vec<PathBuf> = fs::read_dir(root)
            .unwrap_or_else(|error| panic!("read {}: {error}", root.display()))
            .map(|entry| {
                entry
                    .unwrap_or_else(|error| panic!("read {}: {error}", root.display()))
                    .path()
            })
            .collect();
        entries.sort();
        for entry in entries {
            collect_regular_files(&entry, output);
        }
    } else if metadata.is_file() {
        output.push(root.to_path_buf());
    } else {
        panic!("unexpected non-regular entry at {}", root.display());
    }
}

fn files_with_extension(root: &Path, extension: &str) -> Vec<PathBuf> {
    let mut files = Vec::new();
    collect_regular_files(root, &mut files);
    files.retain(|path| {
        path.extension()
            .and_then(|value| value.to_str())
            .is_some_and(|value| value == extension)
    });
    files.sort();
    files
}

fn single_file(files: Vec<PathBuf>, what: &str) -> PathBuf {
    assert_eq!(
        files.len(),
        1,
        "expected exactly one {what}; got {files:#?}"
    );
    files.into_iter().next().expect("checked length")
}

/// Cargo's encoded `fingerprint/dep-*` freshness marker for one unit.
fn dep_marker(unit: &Path) -> PathBuf {
    let fingerprint = unit.join("fingerprint");
    let mut markers: Vec<PathBuf> = fs::read_dir(&fingerprint)
        .unwrap_or_else(|error| panic!("read {}: {error}", fingerprint.display()))
        .map(|entry| {
            entry
                .unwrap_or_else(|error| panic!("read {}: {error}", fingerprint.display()))
                .path()
        })
        .filter(|path| {
            path.file_name()
                .and_then(OsStr::to_str)
                .is_some_and(|name| name.starts_with("dep-"))
        })
        .collect();
    markers.sort();
    single_file(markers, "fingerprint dep marker")
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// Set a file's mtime without changing its bytes.
fn set_modified(path: &Path, modified: SystemTime) {
    let file = fs::OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap_or_else(|error| panic!("open {} for mtime: {error}", path.display()));
    file.set_modified(modified)
        .unwrap_or_else(|error| panic!("set mtime on {}: {error}", path.display()));
}

/// Every regular file under `donor` must exist under `recipient` with the same
/// bytes. The seed may shift mtimes but must never rewrite unit content.
fn assert_tree_bytes_equal(donor: &Path, recipient: &Path) {
    let mut donor_files = Vec::new();
    collect_regular_files(donor, &mut donor_files);
    donor_files.sort();
    assert!(
        !donor_files.is_empty(),
        "donor unit {} has no files",
        donor.display()
    );
    for donor_file in &donor_files {
        let relative = donor_file.strip_prefix(donor).expect("walked under root");
        let recipient_file = recipient.join(relative);
        let donor_bytes = fs::read(donor_file)
            .unwrap_or_else(|error| panic!("read {}: {error}", donor_file.display()));
        let recipient_bytes = fs::read(&recipient_file)
            .unwrap_or_else(|error| panic!("read {}: {error}", recipient_file.display()));
        assert_eq!(
            donor_bytes,
            recipient_bytes,
            "seeded unit file {} differs from its donor copy",
            recipient_file.display()
        );
    }
}

/// Assert the exact admitted unit for `package` and return its unit hash.
fn admitted_unit(seed: &Value, package: &str) -> String {
    let admitted = seed["member"]["report"]["admitted"]
        .as_array()
        .unwrap_or_else(|| panic!("seed member report has no admitted array: {seed}"));
    let matches: Vec<&Value> = admitted
        .iter()
        .filter(|member| member["package"] == package)
        .collect();
    assert_eq!(
        matches.len(),
        1,
        "expected exactly one admitted {package} unit; member report:\n{}",
        serde_json::to_string_pretty(&seed["member"]["report"]).unwrap_or_default()
    );
    matches[0]["unit_hash"]
        .as_str()
        .unwrap_or_else(|| panic!("admitted {package} unit has no unit_hash: {seed}"))
        .to_owned()
}

fn assert_excluded_package(seed: &Value, package: &str, reason: &str) {
    let excluded = seed["member"]["report"]["excluded"]
        .as_array()
        .unwrap_or_else(|| panic!("seed member report has no excluded array: {seed}"));
    let matches: Vec<&Value> = excluded
        .iter()
        .filter(|member| member["package"] == package)
        .collect();
    assert!(
        !matches.is_empty(),
        "expected {package} to be excluded; member report:\n{}",
        serde_json::to_string_pretty(&seed["member"]["report"]).unwrap_or_default()
    );
    for member in matches {
        assert_eq!(
            member["reason"], reason,
            "unexpected exclusion reason for {package}: {member}"
        );
    }
}

/// Assert the published member seed evidence shared by all three cases.
fn assert_member_seed_published(seed: &Value, destination: &Path) {
    assert_eq!(seed["schema"], "ferun.seed/v1", "{seed}");
    assert_eq!(seed["complete"], true, "{seed}");
    assert_eq!(seed["mode"], "members", "{seed}");
    assert_eq!(seed["whole_target_clone"], true, "{seed}");
    let published = seed["published_target"]
        .as_str()
        .unwrap_or_else(|| panic!("seed has no published_target: {seed}"));
    assert_eq!(
        fs::canonicalize(published).expect("canonicalize published_target"),
        fs::canonicalize(destination.join("target")).expect("canonicalize recipient target")
    );
    let tag = &seed["preserved_cachedir_tag"];
    assert_eq!(tag["relative"], "CACHEDIR.TAG", "{seed}");
    assert!(tag["bytes"].as_u64().unwrap_or(0) > 0, "{seed}");
    assert!(tag["blake3"].is_string(), "{seed}");
    let member = &seed["member"];
    assert!(member["published_target"].is_string(), "{seed}");
    assert!(
        member["report"]["admitted_count"].is_u64() && member["report"]["excluded_count"].is_u64(),
        "member report counts missing: {seed}"
    );
    let leftovers: Vec<PathBuf> = fs::read_dir(destination.parent().expect("destination parent"))
        .expect("read destination parent")
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(OsStr::to_str)
                .is_some_and(|name| name.starts_with(".ferun-seed-v1."))
        })
        .collect();
    assert!(
        leftovers.is_empty(),
        "private staging residue remains: {leftovers:?}"
    );
}

/// Every library compiler-artifact for `target` must report the expected
/// freshness. A `cargo test` run of the target also emits a test-harness
/// artifact; freshness here means the reusable library unit, so test harnesses
/// are not part of this assertion.
fn assert_lib_fresh(artifacts: &[Artifact], target: &str, expected: bool) {
    let matches: Vec<&Artifact> = artifacts
        .iter()
        .filter(|artifact| {
            !artifact.test
                && artifact.target == target
                && artifact.kinds.iter().any(|kind| kind == "lib")
        })
        .collect();
    assert!(
        !matches.is_empty(),
        "expected at least one {target} library compiler-artifact; artifacts:\n{artifacts:#?}"
    );
    for artifact in matches {
        assert_eq!(
            artifact.fresh,
            Some(expected),
            "{target} must be fresh: {expected}; got:\n{artifact:#?}"
        );
    }
}

/// Assert the explicit whole-target marker, tag evidence and local-only counts.
fn assert_whole_target_evidence(
    stdout: &[u8],
    donor: &Path,
    destination: &Path,
    donor_digest: &str,
    tag_bytes: u64,
) {
    let text = String::from_utf8_lossy(stdout);
    let json: Value = serde_json::from_str(text.trim()).unwrap_or_else(|error| {
        panic!(
            "seed stdout is not one JSON object ({error}): {}",
            preview(stdout)
        )
    });

    assert_eq!(json["whole_target_clone"], Value::Bool(true));
    assert_eq!(json["complete"], Value::Bool(true));
    assert_eq!(json["mode"], "members");
    assert_eq!(json["schema"], "ferun.seed/v1");
    let published = json["published_target"]
        .as_str()
        .expect("published_target string");
    assert_eq!(
        fs::canonicalize(published).expect("canonicalize published_target"),
        fs::canonicalize(destination.join("target")).expect("canonicalize recipient target")
    );
    let tag = &json["preserved_cachedir_tag"];
    assert_eq!(tag["relative"], "CACHEDIR.TAG");
    assert_eq!(tag["bytes"], tag_bytes);
    assert_eq!(tag["blake3"], donor_digest);

    let admitted = json["admitted"].as_u64().expect("admitted count");
    let excluded = json["excluded"].as_u64().expect("excluded count");
    let reasons = json["reasons"].as_object().expect("reasons object");
    let sum: u64 = reasons
        .values()
        .map(|value| value.as_u64().unwrap_or(0))
        .sum();
    assert_eq!(admitted, 1, "only the pure local leaf is admitted: {json}");
    assert_eq!(
        excluded, 2,
        "app and env-probe are local and excluded: {json}"
    );
    assert_eq!(sum, excluded, "reasons must sum to excluded locals: {json}");

    // The clone is the whole donor target: the cache tag is present and the
    // approved local leaf unit survives while rejected local units are pruned.
    let recipient_tag = destination.join("target").join("CACHEDIR.TAG");
    assert_eq!(
        fs::read(&recipient_tag).expect("recipient CACHEDIR.TAG"),
        fs::read(donor.join("target").join("CACHEDIR.TAG")).expect("donor CACHEDIR.TAG"),
        "recipient CACHEDIR.TAG content differs"
    );
    assert_eq!(
        get_xattr(&recipient_tag, TAG_XATTR),
        Some(b"ferun-hosted-seed".to_vec()),
        "recipient CACHEDIR.TAG lost its xattr"
    );
    assert!(
        package_has_unit(&destination.join("target"), "leaf"),
        "approved local leaf unit was not preserved"
    );
    assert!(
        !package_has_unit(&destination.join("target"), "env-probe"),
        "rejected local env-probe unit was not pruned"
    );
    assert!(
        !package_has_unit(&destination.join("target"), "app"),
        "local consumer app unit was not pruned"
    );
    let leftovers: Vec<_> = fs::read_dir(destination.parent().expect("destination parent"))
        .expect("read destination parent")
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(".ferun-seed-v1.")
        })
        .collect();
    assert!(
        leftovers.is_empty(),
        "private staging residue remains: {leftovers:?}"
    );
}

/// Runtime binary for delivered test executables. The compile-time
/// `CARGO_BIN_EXE_ferun` remains the default when the override is absent.
fn hosted_source_root() -> PathBuf {
    match std::env::var_os(SOURCE_ROOT_ENV) {
        Some(value) => {
            let path = PathBuf::from(value);
            assert!(
                path.is_absolute(),
                "{SOURCE_ROOT_ENV} must be an absolute source root, got {}",
                path.display()
            );
            let canonical = fs::canonicalize(&path).unwrap_or_else(|error| {
                panic!(
                    "{SOURCE_ROOT_ENV} must name an existing runtime source root {}: {error}",
                    path.display()
                )
            });
            assert!(
                fs::metadata(&canonical)
                    .unwrap_or_else(|error| panic!(
                        "inspect {SOURCE_ROOT_ENV}={}: {error}",
                        canonical.display()
                    ))
                    .is_dir(),
                "{SOURCE_ROOT_ENV} must name a directory: {}",
                canonical.display()
            );
            canonical
        }
        None => fs::canonicalize(env!("CARGO_MANIFEST_DIR"))
            .expect("canonicalize the local compile-time source root"),
    }
}

fn hosted_binary() -> PathBuf {
    let (path, role) = match std::env::var_os(BINARY_ENV) {
        Some(value) => (PathBuf::from(value), BINARY_ENV),
        None => (
            PathBuf::from(env!("CARGO_BIN_EXE_ferun")),
            "CARGO_BIN_EXE_ferun",
        ),
    };
    assert!(
        path.is_absolute() && path.is_file(),
        "{role} must name an absolute existing Ferun binary, got {}",
        path.display()
    );
    path
}

fn required_canonical_dir(name: &str, hint: &str) -> PathBuf {
    let raw = std::env::var_os(name).unwrap_or_else(|| {
        panic!(
            "{name} is required for this explicit hosted regression: {hint}. Example:\n\
             {VOLUME_ENV}=/Volumes/FerunSeedEnv \\\n\
             {CARGO_ENV}=$HOME/.rustup/toolchains/1.100.1-aarch64-apple-darwin/bin/cargo \\\n\
             cargo test --test hosted_seed_env -- --ignored --nocapture"
        )
    });
    required_canonical_dir_value(name, raw)
}

fn required_canonical_dir_value(name: &str, raw: OsString) -> PathBuf {
    let path = PathBuf::from(raw);
    assert!(
        path.is_absolute(),
        "{name} must be an absolute path, got {}",
        path.display()
    );
    assert!(
        !has_relative_components(&path),
        "{name} must not contain `.` or `..`: {}",
        path.display()
    );
    let canonical = fs::canonicalize(&path)
        .unwrap_or_else(|error| panic!("canonicalize {name}={}: {error}", path.display()));
    let metadata = fs::metadata(&canonical)
        .unwrap_or_else(|error| panic!("inspect {name}={}: {error}", canonical.display()));
    assert!(
        metadata.is_dir(),
        "{name} must be a real directory, got {}",
        canonical.display()
    );
    canonical
}

fn required_canonical_executable(name: &str, hint: &str) -> PathBuf {
    let raw = std::env::var_os(name).unwrap_or_else(|| {
        panic!("{name} is required for this explicit hosted regression: {hint}")
    });
    required_canonical_executable_value(name, raw)
}

fn required_canonical_executable_value(name: &str, raw: OsString) -> PathBuf {
    let path = PathBuf::from(raw);
    assert!(
        path.is_absolute(),
        "{name} must be an absolute path, got {}",
        path.display()
    );
    assert!(
        !has_relative_components(&path),
        "{name} must not contain `.` or `..`: {}",
        path.display()
    );
    let canonical = fs::canonicalize(&path)
        .unwrap_or_else(|error| panic!("canonicalize {name}={}: {error}", path.display()));
    let metadata = fs::metadata(&canonical)
        .unwrap_or_else(|error| panic!("inspect {name}={}: {error}", canonical.display()));
    assert!(
        metadata.is_file(),
        "{name} must be a real regular file, got {}",
        canonical.display()
    );
    assert!(
        metadata.permissions().mode() & 0o111 != 0,
        "{name} must be executable: {}",
        canonical.display()
    );
    canonical
}

fn has_relative_components(path: &Path) -> bool {
    path.components()
        .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
}

fn sibling_tool(cargo: &Path, name: &str) -> Option<PathBuf> {
    let path = cargo.parent()?.join(name);
    path.is_file().then_some(path)
}

fn tool_path(cargo: &Path) -> OsString {
    let mut entries = Vec::new();
    if let Some(parent) = cargo.parent() {
        entries.push(parent.to_path_buf());
    }
    if let Some(existing) = std::env::var_os("PATH") {
        entries.extend(std::env::split_paths(&existing));
    }
    std::env::join_paths(entries).expect("join tool PATH entries")
}

fn require_dedicated_apfs_mount(volume: &Path) {
    let stats = statfs(volume);
    let fstype = c_field(&stats.f_fstypename);
    let mount = c_field(&stats.f_mntonname);
    assert_eq!(
        fstype,
        "apfs",
        "{VOLUME_ENV}={} must be an APFS mount, statfs reports {fstype}",
        volume.display()
    );
    let mount_path = fs::canonicalize(&mount).unwrap_or_else(|_| PathBuf::from(&mount));
    assert_eq!(
        mount_path,
        volume,
        "{VOLUME_ENV} must be the dedicated APFS mount point itself; {} reports mount \
         point {mount}",
        volume.display()
    );
    assert!(
        !FORBIDDEN_MOUNTS
            .iter()
            .any(|forbidden| mount_path == Path::new(forbidden)),
        "{VOLUME_ENV}={} is a system/host volume, not a disposable fixture",
        mount_path.display()
    );
    let repository = hosted_source_root();
    assert!(
        !repository.starts_with(volume),
        "{VOLUME_ENV}={} must not contain the Ferun source root {}",
        volume.display(),
        repository.display()
    );
    assert!(
        !volume.starts_with(&repository),
        "{VOLUME_ENV}={} must not live inside the Ferun source root {}",
        volume.display(),
        repository.display()
    );
    let free_bytes = u128::from(stats.f_bavail) * u128::from(stats.f_bsize);
    assert!(
        free_bytes >= 64 * 1024 * 1024,
        "{VOLUME_ENV}={} has only {free_bytes} free bytes; at least 64 MiB is required",
        volume.display()
    );
}

fn statfs(path: &Path) -> libc::statfs {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .unwrap_or_else(|_| panic!("{VOLUME_ENV} contains an interior NUL: {}", path.display()));
    let mut stats = MaybeUninit::<libc::statfs>::uninit();
    let result = unsafe { libc::statfs(c_path.as_ptr(), stats.as_mut_ptr()) };
    if result != 0 {
        panic!(
            "statfs {} failed: {}",
            path.display(),
            io::Error::last_os_error()
        );
    }
    unsafe { stats.assume_init() }
}

fn c_field(bytes: &[libc::c_char]) -> String {
    unsafe { CStr::from_ptr(bytes.as_ptr()) }
        .to_string_lossy()
        .into_owned()
}

fn path_str(path: &Path) -> &str {
    path.to_str()
        .unwrap_or_else(|| panic!("fixture path is not valid UTF-8: {}", path.display()))
}

fn assert_success(output: &Output, what: &str) {
    assert!(
        output.status.success(),
        "{what} failed with {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        preview(&output.stdout),
        preview(&output.stderr)
    );
}

fn preview(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut preview: String = text.chars().take(12_000).collect();
    if text.chars().count() > 12_000 {
        preview.push_str("\n... truncated ...");
    }
    preview
}
