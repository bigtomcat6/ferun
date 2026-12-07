//! Explicit hosted maintenance regression for typed refusal zero-change proofs.
//!
//! `#[ignore]`d and inert unless `GITHUB_ACTIONS` is exactly `true`. It never
//! creates or mounts a volume: the disposable fixture lives under the runner's
//! temporary directory and one real Cargo 1.100.1 binary is supplied by
//! `FERUN_TEST_CARGO`.
//!
//! ```sh
//! FERUN_TEST_CARGO="$HOME/.rustup/toolchains/1.100.1-aarch64-apple-darwin/bin/cargo" \
//! GITHUB_ACTIONS=true cargo test --locked --test hosted_maintenance -- --ignored --nocapture
//! ```
//!
//! It builds two real bin-only workspaces with the supplied Cargo:
//! * one modern fixture (a modern build unit plus Cargo's complete three-lock
//!   protocol) where GC evicts the aged complete incremental session and
//!   dedupe refuses report-only with an equal before/after tree proof;
//! * one legacy fixture (only `.cargo-lock`) where GC is handed to the ordinary
//!   target-only path and dedupe runs through ordinary dedupe.
//!
//! A separate target points its audit at a directory, so the real GC audit
//! failure must remain non-zero and must not be reported as `refused-no-change`.

#![cfg(target_os = "macos")]

use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, SystemTime};

const CARGO_ENV: &str = "FERUN_TEST_CARGO";
const BINARY_ENV: &str = "FERUN_HOSTED_BINARY";
const SOURCE_ROOT_ENV: &str = "FERUN_HOSTED_SOURCE_ROOT";
const CARGO_VERSION: &str = "1.100.1";

#[test]
#[ignore = "explicit GitHub-hosted regression; requires GITHUB_ACTIONS=true and a real Cargo 1.100.1"]
fn maintain_reports_positive_gc_and_proved_dedupe_refusal() {
    if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true") {
        eprintln!("skipping: set GITHUB_ACTIONS=true to run the hosted maintenance regression");
        return;
    }
    let cargo = required_cargo();
    assert_cargo_version(&cargo);
    let ferun = hosted_binary();

    let source_root = hosted_source_root();
    let root = tempfile::tempdir().unwrap();
    let fixture_root = fs::canonicalize(root.path()).expect("canonicalize maintenance fixture");
    assert!(
        !fixture_root.starts_with(&source_root) && !source_root.starts_with(&fixture_root),
        "hosted maintenance fixture {} must be disjoint from the Ferun source root {}",
        fixture_root.display(),
        source_root.display()
    );
    let cargo_home = root.path().join("cargo-home");
    fs::create_dir(&cargo_home).unwrap();
    let modern = root.path().join("modern");
    let legacy = root.path().join("legacy");
    write_workspace(&modern);
    write_workspace(&legacy);
    build(&cargo, &cargo_home, &modern);
    build(&cargo, &cargo_home, &legacy);

    // Modern fixture: a modern build unit removes the legacy profile evidence
    // without disturbing Cargo's complete three-lock protocol.
    let modern_target = modern.join("target");
    let modern_profile = modern_target.join("debug");
    let modern_unit = modern_profile.join("build/probe/0123456789abcdef/out");
    fs::create_dir_all(&modern_unit).unwrap();
    fs::write(modern_unit.join("probe.rlib"), b"fixture").unwrap();
    age_incremental(&modern_profile);
    assert!(modern_profile.join(".cargo-build-lock").is_file());

    // Legacy fixture: retain only Cargo's legacy `.cargo-lock` protocol so the
    // ordinary target-only GC path is positively selected.
    let legacy_target = legacy.join("target");
    let legacy_profile = legacy_target.join("debug");
    fs::remove_file(legacy_profile.join(".cargo-build-lock")).unwrap();
    fs::remove_file(legacy_profile.join(".cargo-artifact-lock")).unwrap();
    if legacy_profile.join("build").exists() {
        fs::remove_dir_all(legacy_profile.join("build")).unwrap();
    }
    // A genuine legacy dedupe candidate pair so the test proves ordinary
    // dedupe executed rather than only returning an empty no-op.
    let deps = legacy_profile.join("deps");
    fs::create_dir_all(&deps).unwrap();
    let duplicate = vec![0xA5_u8; 32 * 1024];
    fs::write(deps.join("duplicate-one.rlib"), &duplicate).unwrap();
    fs::write(deps.join("duplicate-two.rlib"), &duplicate).unwrap();
    age_incremental(&legacy_profile);
    let modern_session = incremental_session(&modern_profile);

    let inputs = root.path().join("inputs.json");
    let modern_audit = root.path().join("modern-audit.jsonl");
    let legacy_audit = root.path().join("legacy-audit.jsonl");
    fs::write(
        &inputs,
        format!(
            r#"{{"schema":"ferun.maintenance.inputs/v1","targets":[
{{"worktree":"{}","target":"{}","cargo":"{}","audit":"{}"}},
{{"worktree":"{}","target":"{}","cargo":"{}","audit":"{}"}}]}}"#,
            modern.display(),
            modern_target.display(),
            cargo.display(),
            modern_audit.display(),
            legacy.display(),
            legacy_target.display(),
            cargo.display(),
            legacy_audit.display()
        ),
    )
    .unwrap();

    let output = run_maintain(&ferun, &cargo_home, &inputs);
    assert_success(&output, "ferun maintain modern+legacy");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema"], "ferun.maintenance/v1");
    let targets = report["targets"].as_array().unwrap();
    assert_eq!(targets.len(), 2);
    let modern_report = targets
        .iter()
        .find(|target| target["worktree"] == modern.to_string_lossy().as_ref())
        .unwrap();
    assert_eq!(
        modern_report["gc"]["status"], "applied",
        "{modern_report:#?}"
    );
    assert_eq!(
        modern_report["dedupe"]["status"], "refused",
        "{modern_report:#?}"
    );
    let dedupe_outcome = modern_report["outcomes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|outcome| outcome["operation"] == "dedupe")
        .unwrap();
    assert_eq!(dedupe_outcome["outcome"], "refused-no-change");
    assert_eq!(
        dedupe_outcome["refusal"]["reason"],
        "report-only-modern-layout"
    );
    assert_eq!(dedupe_outcome["zero_change"]["equal"], true);
    assert_eq!(
        dedupe_outcome["zero_change"]["before"]["digest"],
        dedupe_outcome["zero_change"]["after"]["digest"]
    );
    assert!(
        dedupe_outcome["zero_change"]["before"]["entries"]
            .as_u64()
            .unwrap()
            > 0
    );

    let legacy_report = targets
        .iter()
        .find(|target| target["worktree"] == legacy.to_string_lossy().as_ref())
        .unwrap();
    assert_eq!(
        legacy_report["outcomes"][0]["outcome"], "executed",
        "{legacy_report:#?}"
    );
    let evidence = PathBuf::from(format!("{}.maintenance.jsonl", modern_audit.display()));
    assert!(
        evidence.is_file(),
        "dedupe refused-no-change must append separate evidence at {}",
        evidence.display()
    );
    let rows = audit_rows(&evidence);
    assert_eq!(rows.len(), 1, "{rows:#?}");
    assert_eq!(rows[0]["schema"], "ferun.maintenance.evidence/v1");
    assert_eq!(rows[0]["kind"], "refused-no-change");
    assert_eq!(rows[0]["operation"], "dedupe");
    assert_eq!(rows[0]["zero_change"]["equal"], true);
    assert!(
        !modern_session.exists(),
        "the positive modern GC must remove the aged complete incremental session: {}",
        modern_session.display()
    );
    let rows = audit_rows(&modern_audit);
    assert!(
        rows.iter()
            .any(|row| { row["action"] == "evict-incremental" && row["status"] == "ok" }),
        "the positive modern GC must append an evict-incremental row: {rows:#?}"
    );
    assert_eq!(
        legacy_report["dedupe"]["status"], "applied",
        "{legacy_report:#?}"
    );
    assert_eq!(
        legacy_report["outcomes"][1]["outcome"], "executed",
        "{legacy_report:#?}"
    );
    let legacy_rows = audit_rows(&legacy_audit);
    assert!(
        legacy_rows
            .iter()
            .any(|row| { row["action"] == "dedupe-clone" && row["status"] == "ok" }),
        "ordinary legacy dedupe must append a real clone row: {legacy_rows:#?}"
    );

    // A real unwritable audit destination is an operational failure: non-zero,
    // never `refused-no-change`. Keep the legacy target present so validation
    // succeeds and the failure happens at GC audit open.
    let bad_audit = root.path().join("read-only-audit.jsonl");
    fs::write(&bad_audit, b"{}\n").unwrap();
    let mut permissions = fs::metadata(&bad_audit).unwrap().permissions();
    permissions.set_mode(0o444);
    fs::set_permissions(&bad_audit, permissions).unwrap();
    let bad_inputs = root.path().join("bad-inputs.json");
    fs::write(
        &bad_inputs,
        format!(
            r#"{{"schema":"ferun.maintenance.inputs/v1","targets":[
{{"worktree":"{}","target":"{}","cargo":"{}","audit":"{}"}}]}}"#,
            legacy.display(),
            legacy_target.display(),
            cargo.display(),
            bad_audit.display()
        ),
    )
    .unwrap();
    let output = run_maintain(&ferun, &cargo_home, &bad_inputs);
    assert!(
        !output.status.success(),
        "an unwritable real audit destination must stay non-zero: {output:#?}"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("audit")
            || String::from_utf8_lossy(&output.stdout).contains("audit"),
        "the failure must name the audit destination: {output:#?}"
    );
}

fn run_maintain(ferun: &Path, cargo_home: &Path, inputs: &Path) -> Output {
    Command::new(ferun)
        .arg("maintain")
        .arg("--inputs")
        .arg(inputs)
        .env("CARGO_HOME", cargo_home)
        .env("CARGO_INCREMENTAL", "1")
        .env("CARGO_CACHE_RUSTC_INFO", "0")
        .output()
        .unwrap_or_else(|error| panic!("run {} maintain: {error}", ferun.display()))
}

fn write_workspace(worktree: &Path) {
    fs::create_dir_all(worktree.join("src")).unwrap();
    fs::write(
        worktree.join("Cargo.toml"),
        "[package]\nname = \"maintenance-probe\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        worktree.join("src/main.rs"),
        "fn main() { println!(\"maintenance probe\"); }\n",
    )
    .unwrap();
}

fn build(cargo: &Path, cargo_home: &Path, worktree: &Path) {
    let output = Command::new(cargo)
        .current_dir(worktree)
        .args(["build", "--offline"])
        .env("CARGO_HOME", cargo_home)
        .env("CARGO_INCREMENTAL", "1")
        .env("CARGO_CACHE_RUSTC_INFO", "0")
        .output()
        .unwrap_or_else(|error| panic!("build {}: {error}", worktree.display()));
    assert_success(&output, "fixture Cargo build");
}

/// Force every incremental file and directory older than the default 7-day idle
/// threshold while keeping all bytes and identities stable.
fn age_incremental(profile: &Path) {
    let incremental = profile.join("incremental");
    if !incremental.is_dir() {
        return;
    }
    let old = SystemTime::now() - Duration::from_secs(10 * 24 * 60 * 60);
    fn walk(path: &Path, old: SystemTime) {
        if path.is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                walk(&entry.unwrap().path(), old);
            }
        }
        let file = fs::OpenOptions::new().read(true).open(path).unwrap();
        file.set_times(fs::FileTimes::new().set_modified(old))
            .unwrap();
    }
    walk(&incremental, old);
    let file = fs::OpenOptions::new()
        .read(true)
        .open(&incremental)
        .unwrap();
    file.set_times(fs::FileTimes::new().set_modified(old))
        .unwrap();
}

fn incremental_session(profile: &Path) -> PathBuf {
    for crate_entry in fs::read_dir(profile.join("incremental"))
        .unwrap_or_else(|error| {
            panic!(
                "Cargo must create an incremental directory under {}: {error}",
                profile.display()
            )
        })
        .flatten()
    {
        let crate_dir = crate_entry.path();
        if !crate_dir.is_dir() {
            continue;
        }
        for session_entry in fs::read_dir(&crate_dir).into_iter().flatten().flatten() {
            let session = session_entry.path();
            let is_session = session
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("s-"));
            if is_session && session.is_dir() && session.join("dep-graph.bin").is_file() {
                return session;
            }
        }
    }
    panic!(
        "no complete incremental session under {}",
        profile.display()
    );
}

fn audit_rows(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
        .lines()
        .map(|line| {
            serde_json::from_str(line)
                .unwrap_or_else(|error| panic!("parse audit row {line:?}: {error}"))
        })
        .collect()
}

/// Runtime binary for delivered test executables; the compile-time path stays
/// the default when the runtime override is absent.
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

fn required_cargo() -> PathBuf {
    let raw = std::env::var_os(CARGO_ENV)
        .unwrap_or_else(|| panic!("{CARGO_ENV} must name a real Cargo {CARGO_VERSION} executable"));
    let path = PathBuf::from(raw);
    assert!(path.is_absolute() && path.is_file());
    path
}

fn assert_cargo_version(cargo: &Path) {
    let output = Command::new(cargo).arg("--version").output().unwrap();
    assert_success(&output, "cargo --version");
    let text = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        text.split_whitespace().nth(1),
        Some(CARGO_VERSION),
        "{text}"
    );
}

fn assert_success(output: &Output, what: &str) {
    assert!(
        output.status.success(),
        "{what} failed with {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
