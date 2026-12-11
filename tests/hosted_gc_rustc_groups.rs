//! Explicit hosted G4 regression for obsolete rustc whole-unit groups.
//!
//! This test is `#[ignore]`d and refuses to activate unless `GITHUB_ACTIONS` is
//! exactly `true`. It needs the two real Cargo/rustc toolchains it names and
//! the just-built Ferun binary:
//!
//! ```text
//! FERUN_G4_OLD_CARGO="$HOME/.rustup/toolchains/1.100.0-aarch64-apple-darwin/bin/cargo"
//! FERUN_G4_NEW_CARGO="$HOME/.rustup/toolchains/1.100.1-aarch64-apple-darwin/bin/cargo"
//! GITHUB_ACTIONS=true cargo test --locked --test hosted_gc_rustc_groups \
//!     -- --ignored --nocapture
//! ```
//!
//! The test builds the same dependency-free project debug and release with
//! 1.100.0, then again debug and release with 1.100.1. It ages only the old
//! rustc token units past `stale_days`, proves a young old-token sibling vetoes
//! deletion, then invokes the real CLI to remove the entire old group. It
//! checks the exact audit/count/reclaim report, lock identities, unknown
//! evidence retention, that the new compiler rebuilds all Fresh, and that the
//! old compiler can rebuild and run after the deletion. No test path installs
//! Ferun or runs `install`, `seed`, `maintain`, or a scheduler.

#![cfg(target_os = "macos")]

mod common;

use serde_json::Value;
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::MetadataExt as _;

use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{Duration, SystemTime};

const OLD_CARGO_ENV: &str = "FERUN_G4_OLD_CARGO";
const NEW_CARGO_ENV: &str = "FERUN_G4_NEW_CARGO";
const BINARY_ENV: &str = "FERUN_HOSTED_BINARY";
const KEEP_ENV: &str = "FERUN_HOSTED_TEST_KEEP";

/// Captured 48562648260 x86_64 tokens for the two compiler generations.
///
/// The same 1.100.1 source produces a different `rustc -vV` host line on
/// arm64, so on a non-x86_64 host these captured decimal tokens cannot be
/// inferred from architecture. The suite uses them only to tell the two
/// generations apart, so it keeps an architecture-qualified assertion for
/// x86_64 and otherwise derives the explicit tokens from each generation's
/// own fingerprint JSON on both profiles below.
const X86_64_OLD_TOKEN: u64 = 0xc9d45a740415dd00;
const X86_64_NEW_TOKEN: u64 = 0xd01ec555e4aca906;
const LOCK_NAMES: [&str; 3] = [".cargo-build-lock", ".cargo-lock", ".cargo-artifact-lock"];

const PROJECT_TOML: &str = r#"[package]
name = "g4probe"
version = "0.1.0"
edition = "2024"
publish = false

[lib]
name = "g4probe_lib"
path = "src/lib.rs"

[[bin]]
name = "g4probe"
path = "src/main.rs"
"#;
const PROJECT_LIB: &str = "pub fn add(left: u64, right: u64) -> u64 { left + right }\n";
const PROJECT_BIN: &str = "fn main() { println!(\"{}\", g4probe_lib::add(20, 22)); }\n";

#[test]
#[ignore = "explicit GitHub-hosted regression; requires GITHUB_ACTIONS=true and real Cargo \
            1.100.0/1.100.1"]
fn hosted_g4_rustc_group_vetoes_young_sibling_then_evicts_the_old_group() {
    if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true") {
        eprintln!("skipping: set GITHUB_ACTIONS=true to run the hosted G4 regression");
        return;
    }
    let old_cargo = required_executable(OLD_CARGO_ENV);
    let new_cargo = required_executable(NEW_CARGO_ENV);
    assert_cargo_version(&old_cargo, "1.100.0");
    assert_cargo_version(&new_cargo, "1.100.1");
    let ferun = hosted_binary();

    let mut root = tempfile::Builder::new()
        .prefix("ferun-hosted-g4-")
        .tempdir()
        .expect("create disposable G4 fixture");
    if std::env::var_os(KEEP_ENV).as_deref() == Some(OsStr::new("1")) {
        root.disable_cleanup(true);
        eprintln!(
            "hosted_g4: keeping fixture {} ({KEEP_ENV}=1)",
            root.path().display()
        );
    }
    let workspace = root.path().join("workspace");
    fs::create_dir_all(workspace.join("src")).unwrap();
    fs::write(workspace.join("Cargo.toml"), PROJECT_TOML).unwrap();
    fs::write(workspace.join("src/lib.rs"), PROJECT_LIB).unwrap();
    fs::write(workspace.join("src/main.rs"), PROJECT_BIN).unwrap();
    let target = workspace.join("target");
    let cargo_home = root.path().join("cargo-home");
    fs::create_dir(&cargo_home).unwrap();

    let old_rustc = sibling_tool(&old_cargo, "rustc");
    let new_rustc = sibling_tool(&new_cargo, "rustc");

    // Build the old compiler generation debug then release into one target.
    for release in [false, true] {
        let output = run_cargo(&old_cargo, &old_rustc, &workspace, &cargo_home, release);
        assert_success(&output, "old Cargo 1.100.0 fixture build");
    }
    let old_tokens = target_tokens(&target);
    assert_eq!(
        old_tokens.len(),
        1,
        "the old build must leave exactly one explicit rustc generation: {old_tokens:?}"
    );
    let old_token = *old_tokens.iter().next().expect("one old token");

    // Build the new generation over it. The old units remain on disk.
    for release in [false, true] {
        let output = run_cargo(&new_cargo, &new_rustc, &workspace, &cargo_home, release);
        assert_success(&output, "new Cargo 1.100.1 fixture build");
    }
    let all_tokens = target_tokens(&target);
    let new_tokens: BTreeSet<u64> = all_tokens.difference(&old_tokens).copied().collect();
    assert_eq!(
        new_tokens.len(),
        1,
        "the new build must add exactly one explicit rustc generation: {all_tokens:?}"
    );
    let new_token = *new_tokens.iter().next().expect("one new token");
    if std::env::consts::ARCH == "x86_64" {
        assert_eq!(
            (old_token, new_token),
            (X86_64_OLD_TOKEN, X86_64_NEW_TOKEN),
            "the captured x86_64 tokens must match the observed generations"
        );
    }
    assert_ne!(old_token, new_token, "the two generations must differ");
    let old_units = rustc_units(&target, old_token);
    let new_units = rustc_units(&target, new_token);
    assert!(
        old_units.debug.len() >= 2 && old_units.release.len() >= 2,
        "the old compiler must leave complete debug and release whole units: {old_units:#?}"
    );
    assert!(
        new_units.debug.len() >= 2 && new_units.release.len() >= 2,
        "the new compiler must produce positive debug and release witnesses: {new_units:#?}"
    );

    // Retain one genuine unknown-evidence unit. It must never join a group or
    // be deleted by the new rule.
    let unknown = target.join("debug/build/g4probe/0000000000000000");
    fs::create_dir_all(unknown.join("fingerprint")).unwrap();
    fs::create_dir_all(unknown.join("out")).unwrap();
    fs::write(unknown.join("fingerprint/lib-unknown"), b"0123456789abcdef").unwrap();
    fs::write(
        unknown.join("fingerprint/lib-unknown.json"),
        br#"{"deps":[]}"#,
    )
    .unwrap();
    fs::write(unknown.join("out/libg4probe_lib.rlib"), b"unknown").unwrap();

    let old = SystemTime::now() - Duration::from_secs(40 * 24 * 60 * 60);
    let young = SystemTime::now() - Duration::from_secs(24 * 60 * 60);

    let config = root.path().join("ferun.toml");
    fs::write(&config, "idle_days = 7\nstale_days = 7\n").unwrap();
    let audit = root.path().join("g4-audit.jsonl");
    let locks = lock_identities(&target);

    // The unknown-evidence unit alone must veto the entire target-wide rule
    // while leaving every old group member untouched.
    set_mtime(&unknown, old);
    let unknown_run = run_ferun(
        &ferun,
        &target,
        &workspace,
        &new_cargo,
        &config,
        &audit,
        &cargo_home,
    );
    assert_success(&unknown_run, "unknown-evidence GC");
    let unknown_report = parse_report(&unknown_run);
    assert_eq!(
        unknown_report["totals"]["evicted"]["items"], 0,
        "unknown evidence must veto the entire old group: {unknown_report:#?}"
    );
    assert!(
        old_units.paths().all(|path| path.exists()),
        "no old-group member may be removed while unknown evidence exists"
    );
    fs::remove_dir_all(&unknown).unwrap();

    // With no unknown evidence, a currently recent old group is still young
    // relative to stale_days and must be retained.
    let recent = run_ferun(
        &ferun,
        &target,
        &workspace,
        &new_cargo,
        &config,
        &audit,
        &cargo_home,
    );
    assert_success(&recent, "recent-sibling GC");
    let recent_report = parse_report(&recent);
    assert_eq!(
        recent_report["totals"]["evicted"]["items"], 0,
        "a recent old group must be retained: {recent_report:#?}"
    );
    assert!(
        old_units.paths().all(|path| path.exists()),
        "no old-group member may be removed while the group is recent"
    );

    for path in old_units.paths() {
        set_mtime(&path, old);
    }

    // A young sibling in the same old-token group vetoes the whole group.
    let young_sibling = old_units.release[0].clone();
    set_mtime(&young_sibling, young);
    let first = run_ferun(
        &ferun,
        &target,
        &workspace,
        &new_cargo,
        &config,
        &audit,
        &cargo_home,
    );
    assert_success(&first, "young-sibling GC");
    let first_report = parse_report(&first);
    assert_eq!(
        first_report["totals"]["evicted"]["items"], 0,
        "a young sibling must retain the whole old group: {first_report:#?}"
    );
    assert!(
        old_units.paths().all(|path| path.exists()),
        "no old-group member may be removed by a young-sibling veto"
    );
    eprintln!("young release sibling vetoed all debug+release old units");

    // Restore the sibling's age. The entire old group is now aged and proven.
    set_mtime(&young_sibling, old);
    let second = run_ferun(
        &ferun,
        &target,
        &workspace,
        &new_cargo,
        &config,
        &audit,
        &cargo_home,
    );
    assert_success(&second, "obsolete rustc-group GC");
    let report = parse_report(&second);
    assert_eq!(report["status"], "applied", "{report:#?}");
    assert!(report["complete"].as_bool() == Some(true), "{report:#?}");
    let expected_units = old_units.paths().count() as u64;
    assert_eq!(
        report["totals"]["evicted"]["items"].as_u64(),
        Some(expected_units),
        "explicit scoped GC must independently count every whole-group deletion: {report:#?}"
    );
    assert!(
        report["totals"]["reclaimed"]["items"].as_u64() == Some(expected_units),
        "estimated reclaim is counted only for completed group members: {report:#?}"
    );
    assert!(
        report["totals"]["reclaimed"]["bytes"]
            .as_u64()
            .is_some_and(|bytes| bytes > 0),
        "the completed whole-unit group must report estimated reclaim: {report:#?}"
    );
    assert!(
        old_units.paths().all(|path| !path.exists()),
        "every old-token whole unit in debug and release must be gone"
    );
    assert!(
        new_units.paths().all(|path| path.exists()),
        "the proven current generation must be retained"
    );

    assert_eq!(
        lock_identities(&target),
        locks,
        "all six held lock identities survive"
    );
    eprintln!(
        "aged group: {} debug and {} release units evicted, six lock identities unchanged",
        old_units.debug.len(),
        old_units.release.len()
    );

    let audit_rows: Vec<Value> = fs::read_to_string(&audit)
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let evicted: Vec<&Value> = audit_rows
        .iter()
        .filter(|row| row["action"] == "evict-unit" && row["status"] == "ok")
        .collect();
    assert_eq!(
        evicted.len() as u64,
        expected_units,
        "each completed group member must have its own successful audited deletion: {audit_rows:#?}"
    );
    assert!(
        evicted.iter().all(|row| {
            row["reclaimable_bytes"]
                .as_u64()
                .is_some_and(|bytes| bytes > 0)
        }),
        "each successful audit row must carry its estimated reclaim: {audit_rows:#?}"
    );

    // New compiler over the resulting target must be all Fresh: no recompiles,
    // no old-generation dependency edges resurrected.
    for release in [false, true] {
        let output = run_cargo(&new_cargo, &new_rustc, &workspace, &cargo_home, release);
        assert_success(&output, "new Cargo fresh recheck");
        let combined = format!("{}{}", output.stdout_lossy(), output.stderr_lossy());
        assert!(
            combined.contains("Fresh g4probe") && !combined.contains("Compiling "),
            "new Cargo must report every retained unit Fresh after the old group removal: {combined}"
        );
        eprintln!("new Cargo release={release}: {combined}");
    }

    // The old compiler must be able to rebuild its deleted generation.
    for release in [false, true] {
        let output = run_cargo(&old_cargo, &old_rustc, &workspace, &cargo_home, release);
        assert_success(&output, "old Cargo rebuild after group removal");
        let combined = format!("{}{}", output.stdout_lossy(), output.stderr_lossy());
        assert!(
            combined.contains("Compiling g4probe"),
            "the old compiler must actually rebuild its deleted units: {combined}"
        );
        eprintln!("old Cargo release={release}: {combined}");
    }
    for profile in ["debug", "release"] {
        let binary = target.join(profile).join("g4probe");
        let output = common::command(&binary)
            .output()
            .unwrap_or_else(|error| panic!("run {}: {error}", binary.display()));
        assert_success(&output, "rebuilt old-generation binary");
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            "42",
            "old-generation rebuild stdout must stay correct"
        );
    }
}

fn lock_identities(target: &Path) -> Vec<(u64, u64)> {
    ["debug", "release"]
        .into_iter()
        .flat_map(|profile| {
            LOCK_NAMES.map(|name| {
                let lock = fs::symlink_metadata(target.join(profile).join(name)).unwrap();
                assert!(lock.is_file());
                (lock.dev(), lock.ino())
            })
        })
        .collect()
}

#[derive(Debug)]
struct UnitFamilies {
    debug: Vec<PathBuf>,
    release: Vec<PathBuf>,
}

impl UnitFamilies {
    fn paths(&self) -> impl Iterator<Item = PathBuf> + '_ {
        self.debug.iter().chain(&self.release).cloned()
    }
}

fn target_tokens(target: &Path) -> BTreeSet<u64> {
    let mut tokens = BTreeSet::new();
    for profile_name in ["debug", "release"] {
        let build = target.join(profile_name).join("build");
        for package in std::fs::read_dir(&build).into_iter().flatten().flatten() {
            for unit in std::fs::read_dir(package.path())
                .into_iter()
                .flatten()
                .flatten()
            {
                if let Some(token) = unit_token(&unit.path()) {
                    tokens.insert(token);
                }
            }
        }
    }
    tokens
}

fn rustc_units(target: &Path, token: u64) -> UnitFamilies {
    let mut families = UnitFamilies {
        debug: Vec::new(),
        release: Vec::new(),
    };
    for profile_name in ["debug", "release"] {
        let profile = target.join(profile_name);
        let build = profile.join("build");
        let Ok(packages) = fs::read_dir(&build) else {
            continue;
        };
        for package in packages.flatten() {
            let Ok(units) = fs::read_dir(package.path()) else {
                continue;
            };
            for unit in units.flatten() {
                if unit_token(&unit.path()).is_some_and(|observed| observed == token) {
                    if profile_name == "debug" {
                        families.debug.push(unit.path());
                    } else {
                        families.release.push(unit.path());
                    }
                }
            }
        }
    }
    families
}

fn unit_token(unit: &Path) -> Option<u64> {
    let entries = fs::read_dir(unit.join("fingerprint")).ok()?;
    let mut tokens = BTreeSet::new();
    for entry in entries.flatten() {
        if entry
            .path()
            .extension()
            .is_none_or(|extension| extension != "json")
        {
            continue;
        }
        let text = fs::read_to_string(entry.path()).ok()?;
        let value: Value = serde_json::from_str(&text).ok()?;
        tokens.insert(value.get("rustc")?.as_u64()?);
    }
    (tokens.len() == 1).then(|| *tokens.iter().next().expect("one token"))
}

fn required_executable(variable: &str) -> PathBuf {
    let path = std::env::var_os(variable)
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("{variable} must name an absolute Cargo executable"));
    assert!(
        path.is_absolute() && path.is_file(),
        "{variable} must be a file: {}",
        path.display()
    );
    path
}

fn hosted_binary() -> PathBuf {
    if let Some(path) = std::env::var_os(BINARY_ENV) {
        let path = PathBuf::from(path);
        assert!(
            path.is_file(),
            "{BINARY_ENV} must be a file: {}",
            path.display()
        );
        return path;
    }
    PathBuf::from(env!("CARGO_BIN_EXE_ferun"))
}

fn sibling_tool(cargo: &Path, name: &str) -> PathBuf {
    let path = cargo
        .parent()
        .expect("Cargo executable has a parent")
        .join(name);
    assert!(path.is_file(), "{} must be a file", path.display());
    path
}

fn assert_cargo_version(cargo: &Path, expected: &str) {
    let output = common::command(cargo)
        .arg("--version")
        .output()
        .unwrap_or_else(|error| panic!("run {} --version: {error}", cargo.display()));
    let observed = String::from_utf8_lossy(&output.stdout);
    assert!(
        observed.starts_with(&format!("cargo {expected} ")),
        "observed {} --version:\n{observed}",
        cargo.display()
    );
}

fn run_cargo(
    cargo: &Path,
    rustc: &Path,
    workspace: &Path,
    cargo_home: &Path,
    release: bool,
) -> Output {
    let mut command = common::command(cargo);
    command
        .current_dir(workspace)
        .env_remove("DYLD_FALLBACK_LIBRARY_PATH")
        .env("CARGO_HOME", cargo_home)
        .env("CARGO_INCREMENTAL", "0")
        .env("CARGO_NET_OFFLINE", "true")
        .env("CARGO_TERM_COLOR", "never")
        .env("RUSTC", rustc)
        .env("CARGO_CACHE_RUSTC_INFO", "0")
        .arg("build")
        .arg("--verbose")
        .arg("--offline");
    if release {
        command.arg("--release");
    }
    command
        .output()
        .unwrap_or_else(|error| panic!("run {} build: {error}", cargo.display()))
}

fn run_ferun(
    ferun: &Path,
    target: &Path,
    workspace: &Path,
    cargo: &Path,
    config: &Path,
    audit: &Path,
    cargo_home: &Path,
) -> Output {
    // Carry the same explicit compiler and no-cache selection as the producer.
    common::command(ferun)
        .env_remove("DYLD_FALLBACK_LIBRARY_PATH")
        .env("CARGO_HOME", cargo_home)
        .env("RUSTC", sibling_tool(cargo, "rustc"))
        .env("CARGO_CACHE_RUSTC_INFO", "0")
        .arg("gc")
        .arg(target)
        .arg("--worktree")
        .arg(workspace)
        .arg("--cargo")
        .arg(cargo)
        .arg("--config")
        .arg(config)
        .arg("--audit")
        .arg(audit)
        .arg("--apply")
        .arg("--json")
        .output()
        .unwrap_or_else(|error| panic!("run {} gc: {error}", ferun.display()))
}

fn parse_report(output: &Output) -> Value {
    let text = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&text).unwrap_or_else(|error| {
        panic!(
            "parse ferun gc JSON: {error}\nstdout:\n{text}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn assert_success(output: &Output, role: &str) {
    assert!(
        output.status.success(),
        "{role} failed ({})\nstdout:\n{}\nstderr:\n{}",
        output.status,
        output.stdout_lossy(),
        output.stderr_lossy()
    );
}

trait OutputText {
    fn stdout_lossy(&self) -> String;
    fn stderr_lossy(&self) -> String;
}

impl OutputText for Output {
    fn stdout_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    fn stderr_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

fn set_mtime(path: &Path, time: SystemTime) {
    if fs::symlink_metadata(path).unwrap().is_dir() {
        for entry in fs::read_dir(path).unwrap() {
            set_mtime(&entry.unwrap().path(), time);
        }
    }
    let file = fs::OpenOptions::new().read(true).open(path).unwrap();
    file.set_times(fs::FileTimes::new().set_modified(time))
        .unwrap();
}
