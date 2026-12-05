//! Explicit hosted regression for member seeding of absolute build inputs.
//!
//! This file compiles only with the opt-in `hosted-trial` feature on macOS.
//! The single test is `#[ignore]`d so an ordinary suite run never touches it.
//! An explicit invocation must supply a dedicated APFS mount point and a real
//! Cargo 1.100.1 binary, for example:
//!
//! ```sh
//! FERUN_HOSTED_TEST_VOLUME=/Volumes/FerunSeedEnv \
//! FERUN_TEST_CARGO="$HOME/.rustup/toolchains/1.100.1-aarch64-apple-darwin/bin/cargo" \
//! cargo test --features hosted-trial --test hosted_seed_env -- \
//!     --ignored --nocapture
//! ```
//!
//! The fixture creates one Git repository and two disposable linked worktrees
//! at the same commit, then builds the donor. Every fixture Cargo and Ferun
//! command runs with `CARGO_CACHE_RUSTC_INFO=0` so the donor build and the
//! observed hosted metadata probe cannot cache rustc version information in a
//! target root. It invokes the settled hosted interface verbatim:
//!
//! ```text
//! FERUN_HOSTED_TRIAL=1 ferun seed DST --donor DONOR --cargo CARGO \
//!     --trial-root ROOT --reuse-members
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
//! The test never runs against an implicit location: without both environment
//! variables it refuses to start, and it refuses a volume that is not the
//! dedicated APFS mount point itself (or is `/` or another system volume).

#![cfg(all(feature = "hosted-trial", target_os = "macos"))]

use serde_json::Value;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs;
use std::io;
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output};

const VOLUME_ENV: &str = "FERUN_HOSTED_TEST_VOLUME";
const CARGO_ENV: &str = "FERUN_TEST_CARGO";
const GUARD_ENV: &str = "FERUN_HOSTED_TRIAL";
const EXPECTED_ENV: &str = "FERUN_HOSTED_EXPECTED_ENV_PROBE";
const KEEP_ENV: &str = "FERUN_HOSTED_TEST_KEEP";
const TAG_XATTR: &str = "user.ferun.hosted.tag";

const CARGO_VERSION: &str = "1.100.1";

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

/// Inherited variables that can redirect or alter Cargo's build state. The
/// fixture owns every target directory and always clears these before spawning
/// Cargo or Ferun.
const UNTRUSTED_CARGO_ENV: &[&str] = &[
    "CARGO_TARGET_DIR",
    "CARGO_BUILD_BUILD_DIR",
    "CARGO_BUILD_TARGET_DIR",
    "CARGO_BUILD_TARGET",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_INCREMENTAL",
    "CARGO_NET_OFFLINE",
    "CARGO_HOME",
    "RUSTC",
    "RUSTDOC",
    "RUSTUP_TOOLCHAIN",
    "RUSTUP_HOME",
];

/// Caller Git routing/config/hook state must not choose a repository for the
/// fixture. This mirrors the disposable seed oracle's scrubbing.
const GIT_ROUTING_ENV: &[&str] = &[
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
    "GIT_TEMPLATE_DIR",
    "GIT_CEILING_DIRECTORIES",
    "GIT_PREFIX",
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

const GITIGNORE: &str = "/target\n";

/// A member-seeding regression on one explicitly supplied, disposable APFS
/// volume. No path is derived from the ambient suite or the user's project.
struct HostedFixture {
    root: tempfile::TempDir,
    cargo: PathBuf,
    cargo_home: PathBuf,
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
        require_dedicated_apfs_mount(&volume);
        let cargo = required_canonical_executable(
            CARGO_ENV,
            "point it at the absolute real Cargo 1.100.1 executable",
        );
        let ferun = PathBuf::from(env!("CARGO_BIN_EXE_ferun"));
        assert!(
            ferun.is_absolute() && ferun.is_file(),
            "CARGO_BIN_EXE_ferun must name the just-built Ferun binary, got {}",
            ferun.display()
        );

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
            path_env,
            rustc,
            rustdoc,
            ferun,
        };
        fixture.assert_cargo_100_1();
        fixture.assert_hosted_trial_surface();
        fixture
    }

    fn root(&self) -> &Path {
        self.root.path()
    }

    fn command(&self, program: &Path) -> Command {
        let mut command = Command::new(program);
        for key in UNTRUSTED_CARGO_ENV {
            command.env_remove(key);
        }
        for key in GIT_ROUTING_ENV {
            command.env_remove(key);
        }
        command
            .env("CARGO_HOME", &self.cargo_home)
            .env("CARGO_INCREMENTAL", "0")
            // The donor build and every hosted Ferun trial invocation share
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
        let output = self
            .command(&self.cargo)
            .arg("--version")
            .output()
            .unwrap_or_else(|error| panic!("run {} --version: {error}", self.cargo.display()));
        assert_success(&output, "FERUN_TEST_CARGO --version");
        let text = String::from_utf8_lossy(&output.stdout);
        let version = text.split_whitespace().nth(1).unwrap_or_default();
        assert_eq!(
            version,
            CARGO_VERSION,
            "{CARGO_ENV} must be a real Cargo {CARGO_VERSION} binary; got {:?}",
            text.trim()
        );
        eprintln!(
            "hosted_seed_env: cargo {} at {}",
            text.trim(),
            self.cargo.display()
        );
    }

    fn assert_hosted_trial_surface(&self) {
        let output = self
            .command(&self.ferun)
            .arg("--help")
            .output()
            .unwrap_or_else(|error| panic!("run {} --help: {error}", self.ferun.display()));
        assert_success(&output, "ferun --help");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("seed DEST") && stdout.contains("--reuse-members"),
            "{} was not built with the hosted-trial feature: --help does not expose the \
             member seed surface\nstdout:\n{}",
            self.ferun.display(),
            preview(&output.stdout)
        );
    }

    fn git(&self, cwd: &Path, args: &[&str]) -> Output {
        let mut command = self.command(Path::new("/usr/bin/git"));
        command
            .current_dir(cwd)
            .args(args)
            .env("GIT_AUTHOR_NAME", "ferun-hosted-seed-env")
            .env("GIT_AUTHOR_EMAIL", "ferun-hosted-seed-env@ferun.invalid")
            .env("GIT_COMMITTER_NAME", "ferun-hosted-seed-env")
            .env("GIT_COMMITTER_EMAIL", "ferun-hosted-seed-env@ferun.invalid");
        let output = command
            .output()
            .unwrap_or_else(|error| panic!("run /usr/bin/git {}: {error}", args.join(" ")));
        assert_success(
            &output,
            &format!("git {} (cwd {})", args.join(" "), cwd.display()),
        );
        output
    }

    fn cargo_in<'a>(&self, cwd: &Path, args: &'a [&'a str]) -> Command {
        let mut command = self.command(&self.cargo);
        command.current_dir(cwd).args(args);
        command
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
            .arg("--trial-root")
            .arg(self.root())
            .arg("--reuse-members")
            .env(GUARD_ENV, "1")
            .output()
            .unwrap_or_else(|error| panic!("run hosted ferun seed: {error}"));
        assert_success(
            &output,
            "FERUN_HOSTED_TRIAL=1 ferun seed ... --reuse-members",
        );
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
    fresh: Option<bool>,
}

fn assert_recipient_evidence(stdout: &[u8], expected: &Path) {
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
                fresh: value.get("fresh").and_then(Value::as_bool),
            }),
            Some("build-finished") => {
                finished = value.get("success").and_then(Value::as_bool);
            }
            _ => {}
        }
    }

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

/// Whether Cargo's modern unit directory for `package` still exists beneath
/// `target/debug/build`.
fn package_has_unit(target: &Path, package: &str) -> bool {
    fs::read_dir(target.join("debug/build").join(package))
        .map(|mut entries| entries.next().is_some())
        .unwrap_or(false)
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

fn required_canonical_dir(name: &str, hint: &str) -> PathBuf {
    let raw = std::env::var_os(name).unwrap_or_else(|| {
        panic!(
            "{name} is required for this explicit hosted regression: {hint}. Example:\n\
             {VOLUME_ENV}=/Volumes/FerunSeedEnv \\\n\
             {CARGO_ENV}=$HOME/.rustup/toolchains/1.100.1-aarch64-apple-darwin/bin/cargo \\\n\
             cargo test --features hosted-trial --test hosted_seed_env -- --ignored --nocapture"
        )
    });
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
    let repository = fs::canonicalize(env!("CARGO_MANIFEST_DIR"))
        .expect("canonicalize the Ferun test repository");
    assert!(
        !repository.starts_with(volume),
        "{VOLUME_ENV}={} must not contain the Ferun repository {}",
        volume.display(),
        repository.display()
    );
    assert!(
        !volume.starts_with(&repository),
        "{VOLUME_ENV}={} must not live inside the Ferun repository {}",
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
