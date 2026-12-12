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
//! A final three-target run inserts a real target with two complete-lock
//! profiles between the legacy and modern fixtures: its GC must be recorded as
//! `refused` with `ScopeProofUnavailable`, the other targets must still execute,
//! and the complete report on stdout must accompany a non-zero exit.
//!
//! A second ignored case spawns the exact test executable as a guarded worker
//! with dirty `CARGO_TARGET_DIR`, `CARGO_BUILD_BUILD_DIR`, and
//! `__CARGO_TEMPORARY_BUILD_DIR_NEW_LAYOUT_OPT_OUT` values in the worker's real
//! process environment. The fixture build and maintained target must stay at
//! the local modern `target` with Cargo's complete three-lock protocol while
//! both parent directories remain byte-for-byte untouched. The outer test
//! verifies the worker exit and local evidence and prints
//! `FERUN_HOSTED_MAINTENANCE_ENV_EVIDENCE ...` only after every assertion.

#![cfg(target_os = "macos")]

mod common;

use serde_json::Value;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

const CARGO_ENV: &str = "FERUN_TEST_CARGO";
const BINARY_ENV: &str = "FERUN_HOSTED_BINARY";
const SOURCE_ROOT_ENV: &str = "FERUN_HOSTED_SOURCE_ROOT";
const WORKER_ENV: &str = "FERUN_HOSTED_MAINTENANCE_ENV_WORKER";
const WORKER_ROOT_ENV: &str = "FERUN_HOSTED_MAINTENANCE_ENV_WORKER_ROOT";
const WORKER_VALUE: &str = "1";
const PARENT_ENV_PREFIX: &str = "ferun-maintenance-env-";
const WORKER_DIR: &str = "worker";
const PARENT_ENV_TEST: &str = "hosted_maintenance_ignores_parent_cargo_target_and_build_dirs";
const PARENT_ENV_MARKER: &str = concat!(
    "FERUN_HOSTED_MAINTENANCE_ENV_EVIDENCE status=passed ",
    "test=hosted_maintenance_ignores_parent_cargo_target_and_build_dirs ",
    "local_target=target locks=3 parent_target_untouched=true ",
    "parent_build_untouched=true ferun_exit=1 test_exit=0"
);

#[test]
fn invalid_home_keeps_real_maintenance_outcomes() {
    let Some(cargo) = std::env::var_os("FERUN_FIXTURE_MODERN_CARGO").map(PathBuf::from) else {
        assert_ne!(
            std::env::var("FERUN_FIXTURE_FS").as_deref(),
            Ok("apfs"),
            "the hosted APFS fixture must supply its pinned Cargo"
        );
        eprintln!("LIMITATION: set FERUN_FIXTURE_MODERN_CARGO for the real maintenance run");
        return;
    };
    assert_cargo_version(&cargo);
    let ferun = hosted_binary();
    let root = tempfile::tempdir().unwrap();
    let root_path = fs::canonicalize(root.path()).unwrap();
    let cargo_home = root_path.join("cargo-home");
    fs::create_dir(&cargo_home).unwrap();
    let worktree = root_path.join("repo");
    write_workspace(&worktree);
    build(&cargo, &cargo_home, &worktree);
    let target = worktree.join("target");
    let debug = target.join("debug");
    // Hand the real target and real Cargo to ordinary GC and dedupe.
    fs::remove_file(debug.join(".cargo-build-lock")).unwrap();
    fs::remove_file(debug.join(".cargo-artifact-lock")).unwrap();
    if debug.join("build").exists() {
        fs::remove_dir_all(debug.join("build")).unwrap();
    }
    let session = incremental_session(&debug);
    age_incremental(&debug);
    let audit = root_path.join("audit.jsonl");
    let inputs = root_path.join("inputs.json");
    fs::write(
        &inputs,
        serde_json::to_vec(&serde_json::json!({
            "schema": "ferun.maintenance.inputs/v1",
            "targets": [{"worktree": worktree, "target": target, "cargo": cargo, "audit": audit}],
        }))
        .unwrap(),
    )
    .unwrap();

    let output = run_maintain_with(&ferun, &cargo, &cargo_home, &inputs, None);
    let summary = assert_failed_report_summary(&output, "ok");
    assert_eq!(output.status.code(), Some(0), "{summary}");
    assert_eq!(summary["executed"], 2, "{summary}");
    assert!(!session.exists(), "real GC must evict the aged session");
    assert!(
        !audit_rows(&audit).is_empty(),
        "real GC must append an audit row"
    );

    let mut permissions = fs::metadata(&audit).unwrap().permissions();
    permissions.set_mode(0o444);
    fs::set_permissions(&audit, permissions).unwrap();
    let relative_home = Path::new("relative-home");
    fs::create_dir(root_path.join(relative_home)).unwrap();
    let output = run_maintain_with(&ferun, &cargo, &cargo_home, &inputs, Some(relative_home));
    let summary = assert_failed_report_summary(&output, "refused");
    assert_eq!(output.status.code(), Some(1), "{summary}");
    assert_eq!(summary["refused"], 2, "{summary}");
    assert_eq!(
        fs::read_dir(root_path.join(relative_home)).unwrap().count(),
        0
    );
}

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

    let home = private_fixture_home(root.path());
    let output = run_maintain_with(&ferun, &cargo, &cargo_home, &inputs, Some(&home));
    assert!(
        !output.status.success(),
        "a report-only dedupe refusal must make the completed run non-zero: {output:#?}"
    );
    let summary = default_summary(&output, &home);
    assert_eq!(summary["status"], "refused", "{summary}");
    let report = published_report(&summary, &home);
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
    assert_eq!(
        dedupe_outcome["zero_change"]["before"]["algorithm"],
        "blake3-anchored-metadata-v1"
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
    let output = run_maintain_with(&ferun, &cargo, &cargo_home, &bad_inputs, Some(&home));
    assert!(
        !output.status.success(),
        "an unwritable real audit destination must stay non-zero: {output:#?}"
    );
    let summary = default_summary(&output, &home);
    assert_eq!(summary["status"], "refused", "{summary}");
    let report = published_report(&summary, &home);
    let target = &report["targets"].as_array().unwrap()[0];
    for operation in ["gc", "dedupe"] {
        let outcome = target["outcomes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|outcome| outcome["operation"] == operation)
            .unwrap_or_else(|| panic!("{operation} outcome missing: {report:#?}"));
        assert_eq!(outcome["outcome"], "refused", "{report:#?}");
        assert_eq!(
            outcome["refusal"]["reason"], "audit-unavailable",
            "{report:#?}"
        );
    }

    // A middle target with two complete-lock profiles is the same real
    // ScopeProofUnavailable refusal the user saw. The run must still complete
    // all three targets, print the full report on stdout, and exit non-zero.
    let refused = root.path().join("refused");
    write_workspace(&refused);
    build(&cargo, &cargo_home, &refused);
    let refused_target = refused.join("target");
    let refused_debug = refused_target.join("debug");
    assert!(
        refused_debug.join(".cargo-build-lock").is_file(),
        "refused fixture must carry the complete three-lock protocol"
    );
    copy_tree(&refused_debug, &refused_target.join("release"));
    let refused_audit = root.path().join("refused-audit.jsonl");
    let refused_inputs = root.path().join("refused-inputs.json");
    fs::write(
        &refused_inputs,
        format!(
            r#"{{"schema":"ferun.maintenance.inputs/v1","targets":[
{{"worktree":"{}","target":"{}","cargo":"{}","audit":"{}"}},
{{"worktree":"{}","target":"{}","cargo":"{}","audit":"{}"}},
{{"worktree":"{}","target":"{}","cargo":"{}","audit":"{}"}}]}}"#,
            modern.display(),
            modern_target.display(),
            cargo.display(),
            modern_audit.display(),
            refused.display(),
            refused_target.display(),
            cargo.display(),
            refused_audit.display(),
            legacy.display(),
            legacy_target.display(),
            cargo.display(),
            legacy_audit.display()
        ),
    )
    .unwrap();
    let output = run_maintain_with(&ferun, &cargo, &cargo_home, &refused_inputs, Some(&home));
    assert!(
        !output.status.success(),
        "a middle ScopeProofUnavailable refusal must make the completed run non-zero: {output:#?}"
    );
    let summary = default_summary(&output, &home);
    assert_eq!(summary["status"], "refused", "{summary}");
    let report = published_report(&summary, &home);
    let targets = report["targets"].as_array().unwrap();
    assert_eq!(targets.len(), 3, "{report:#?}");
    let middle = targets
        .iter()
        .find(|target| target["worktree"] == refused.to_string_lossy().as_ref())
        .unwrap_or_else(|| panic!("middle target missing from report: {report:#?}"));
    let gc = middle["outcomes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|outcome| outcome["operation"] == "gc")
        .unwrap();
    assert_eq!(gc["outcome"], "refused", "{middle:#?}");
    assert_eq!(
        gc["refusal"]["reason"], "scope-proof-unavailable",
        "{middle:#?}"
    );
    assert_eq!(gc["zero_change"]["equal"], true, "{middle:#?}");
    for (label, worktree) in [("first", &modern), ("third", &legacy)] {
        let target = targets
            .iter()
            .find(|target| target["worktree"] == worktree.to_string_lossy().as_ref())
            .unwrap_or_else(|| panic!("{label} target missing from report: {report:#?}"));
        assert!(
            target["outcomes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|outcome| outcome["outcome"] == "executed"),
            "{label} target must still execute: {target:#?}"
        );
    }

    // Report publication is best effort: an immutable reserved slot must keep
    // the real maintained status/exit, stay non-zero for this refused run, and
    // never turn the summary into a fatal failure or a second line.
    let expected_exit = output.status.code();
    let report_path = summary_report_path(&summary, &home);
    let report_dir = report_path.parent().unwrap().to_path_buf();
    let report_before = fs::read(&report_path).unwrap();
    let report_meta_before = fs::symlink_metadata(&report_path).unwrap();
    let entries_before = fs::read_dir(&report_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();
    let c_path = std::ffi::CString::new(report_path.as_os_str().as_bytes()).unwrap();
    assert_eq!(
        unsafe { libc::chflags(c_path.as_ptr(), libc::UF_IMMUTABLE) },
        0,
        "chflags immutable report slot: {}",
        std::io::Error::last_os_error()
    );
    let _clear = ClearImmutable(report_path.clone());
    let failure_output =
        run_maintain_with(&ferun, &cargo, &cargo_home, &refused_inputs, Some(&home));
    let failure_summary = assert_failed_report_summary(&failure_output, "refused");
    assert_eq!(failure_summary["targets"], 3, "{failure_summary}");
    assert_eq!(failure_output.status.code(), expected_exit);
    let report_meta_after = fs::symlink_metadata(&report_path).unwrap();
    assert_eq!(
        (report_meta_after.dev(), report_meta_after.ino()),
        (report_meta_before.dev(), report_meta_before.ino())
    );
    assert_eq!(fs::read(&report_path).unwrap(), report_before);
    let entries_after = fs::read_dir(&report_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();
    assert_eq!(
        entries_after.len(),
        entries_before.len(),
        "{entries_after:?}"
    );

    // A foreign regular file at the report directory is a report-destination
    // failure, not a maintenance failure. The operation must still run, keep
    // its status/exit, and leave the foreign file untouched.
    let foreign_home = private_fixture_home_named(root.path(), "foreign-home");
    let foreign_state = foreign_home.join("Library/Application Support/ferun");
    fs::create_dir_all(&foreign_state).unwrap();
    fs::set_permissions(&foreign_state, fs::Permissions::from_mode(0o700)).unwrap();
    let foreign_report_dir = foreign_state.join("maintenance-reports");
    fs::write(&foreign_report_dir, b"foreign report destination\n").unwrap();
    let foreign_output = run_maintain_with(
        &ferun,
        &cargo,
        &cargo_home,
        &refused_inputs,
        Some(&foreign_home),
    );
    assert_eq!(foreign_output.status.code(), expected_exit);
    let foreign_summary = assert_failed_report_summary(&foreign_output, "refused");
    assert_eq!(foreign_summary["targets"], 3, "{foreign_summary}");
    assert_eq!(
        fs::read(&foreign_report_dir).unwrap(),
        b"foreign report destination\n"
    );
    assert!(fs::symlink_metadata(&foreign_report_dir).unwrap().is_file());
}

/// A parent harness can export dirty Cargo directory overrides. This test
/// spawns the exact test executable as a guarded worker with those values in
/// the worker's real process environment, so the fixture Cargo and Ferun
/// commands must strip inherited state rather than merely overriding a
/// `Command`'s environment. The worker builds and maintains the local modern
/// target; the outer test independently checks the worker exit, proof marker,
/// three local locks, and untouched sentinel directories.
#[test]
#[ignore = "explicit GitHub-hosted regression; requires GITHUB_ACTIONS=true and a real Cargo 1.100.1"]
fn hosted_maintenance_ignores_parent_cargo_target_and_build_dirs() {
    if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true") {
        eprintln!("skipping: set GITHUB_ACTIONS=true to run the hosted maintenance regression");
        return;
    }
    if std::env::var_os(WORKER_ENV).is_some() {
        run_parent_env_worker();
    } else {
        run_parent_env_outer();
    }
}

fn run_parent_env_outer() {
    let _cargo = required_cargo();
    let _ferun = hosted_binary();
    let source_root = hosted_source_root();
    let temp_root = parent_env_temp_root();
    assert!(
        !temp_root.starts_with(&source_root),
        "temporary root is inside the source root"
    );
    let root_dir = tempfile::Builder::new()
        .prefix(PARENT_ENV_PREFIX)
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(&temp_root)
        .expect("create parent-environment fixture");
    let root = root_dir.path();
    assert_private_dir(root);
    assert_disjoint_source(root, &source_root);
    let parent_target = root.join("parent-target");
    let parent_build = root.join("parent-build");
    write_dirty_directory(&parent_target, b"parent-target-sentinel\n");
    write_dirty_directory(&parent_build, b"parent-build-sentinel\n");
    let target_before = tree_entries(&parent_target);
    let build_before = tree_entries(&parent_build);

    // The only test executable used is the resolved absolute current one. The
    // worker gets the poison in its actual environment, plus a recursion guard
    // and the outer-owned fixture root.
    let executable = fs::canonicalize(std::env::current_exe().expect("current test executable"))
        .expect("canonicalize current test executable");
    assert!(
        executable.is_absolute() && executable.is_file(),
        "current test executable must be absolute and real, got {}",
        executable.display()
    );
    let mut command = common::command(&executable);
    command
        .args(["--ignored", "--exact", PARENT_ENV_TEST, "--nocapture"])
        .env(WORKER_ENV, WORKER_VALUE)
        .env(WORKER_ROOT_ENV, root)
        .env("CARGO_TARGET_DIR", &parent_target)
        .env("CARGO_BUILD_BUILD_DIR", &parent_build)
        .env("__CARGO_TEMPORARY_BUILD_DIR_NEW_LAYOUT_OPT_OUT", "1");
    let output = command.output().unwrap_or_else(|error| {
        panic!(
            "spawn guarded maintenance worker {}: {error}",
            executable.display()
        )
    });
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "guarded maintenance worker failed with {}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    assert!(
        !stdout.contains("skipping:"),
        "opted-in worker must not take an environment-skip path:\n{stdout}"
    );
    let marker_count = stdout
        .lines()
        .filter(|line| *line == PARENT_ENV_MARKER)
        .count();
    assert_eq!(
        marker_count, 1,
        "worker must emit exactly one exact parent-environment marker:\n{stdout}"
    );
    let exact_test_line = format!("test {PARENT_ENV_TEST} ... ok");
    assert!(
        stdout.lines().any(|line| line == exact_test_line.as_str()),
        "worker did not report the exact test as ok:\n{stdout}"
    );
    assert!(
        stdout
            .lines()
            .any(|line| line.starts_with("test result: ok. 1 passed; 0 failed;")),
        "worker did not report exactly one passing test:\n{stdout}"
    );

    let modern_profile = local_modern_profile(&root.join(WORKER_DIR).join("modern"));
    assert_modern_locks(&modern_profile);
    assert_parent_dirs_untouched(&parent_target, &parent_build, &target_before, &build_before);
    println!("{PARENT_ENV_MARKER}");
}

fn run_parent_env_worker() {
    assert_eq!(
        std::env::var(WORKER_ENV).as_deref(),
        Ok(WORKER_VALUE),
        "worker guard is malformed"
    );
    assert_eq!(
        std::env::var("GITHUB_ACTIONS").as_deref(),
        Ok("true"),
        "opted-in worker must inherit GITHUB_ACTIONS=true"
    );
    let outer_root = required_worker_root();
    let parent_target = outer_root.join("parent-target");
    let parent_build = outer_root.join("parent-build");
    for (key, expected) in [
        ("CARGO_TARGET_DIR", parent_target.as_path()),
        ("CARGO_BUILD_BUILD_DIR", parent_build.as_path()),
        (
            "__CARGO_TEMPORARY_BUILD_DIR_NEW_LAYOUT_OPT_OUT",
            Path::new("1"),
        ),
    ] {
        let value = std::env::var_os(key).unwrap_or_else(|| {
            panic!("worker must genuinely inherit {key}; command-only overrides are not proof")
        });
        assert_eq!(
            Path::new(&value),
            expected,
            "worker inherited an unexpected {key} value"
        );
    }
    let target_before = tree_entries(&parent_target);
    let build_before = tree_entries(&parent_build);
    let cargo = required_cargo();
    let ferun = hosted_binary();

    // No write uses an existing worker directory or workspace.
    let root = outer_root.join(WORKER_DIR);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .expect("exclusively create private maintenance worker fixture");
    assert_private_dir(&root);
    assert_cargo_version(&cargo);
    let cargo_home = root.join("cargo-home");
    fs::create_dir(&cargo_home).unwrap();
    let modern = root.join("modern");
    write_workspace(&modern);

    build(&cargo, &cargo_home, &modern);
    let modern_profile = local_modern_profile(&modern);
    assert!(
        modern_profile.join("incremental").is_dir(),
        "local modern target must contain Cargo's incremental directory"
    );
    let session = incremental_session(&modern_profile);
    age_incremental(&modern_profile);

    let modern_target = modern.join("target");
    let inputs = root.join("inputs.json");
    let audit = root.join("parent-env-audit.jsonl");
    let home = private_fixture_home(outer_root.as_path());
    let mut file = fs::File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&inputs)
        .expect("exclusively create worker inputs.json");
    write!(
        file,
        r#"{{"schema":"ferun.maintenance.inputs/v1","targets":[
{{"worktree":"{}","target":"{}","cargo":"{}","audit":"{}"}}]}}"#,
        modern.display(),
        modern_target.display(),
        cargo.display(),
        audit.display()
    )
    .unwrap();
    drop(file);
    let output = run_maintain_with(&ferun, &cargo, &cargo_home, &inputs, Some(&home));
    assert_eq!(
        output.status.code(),
        Some(1),
        "a report-only dedupe refusal must make the completed run non-zero: {output:#?}"
    );
    let summary = default_summary(&output, &home);
    assert_eq!(summary["status"], "refused", "{summary}");
    let report = published_report(&summary, &home);
    let targets = report["targets"].as_array().unwrap();
    assert_eq!(targets.len(), 1, "{report:#?}");
    assert_eq!(
        targets[0]["worktree"],
        modern.to_string_lossy().as_ref(),
        "{report:#?}"
    );
    assert_eq!(targets[0]["gc"]["status"], "applied", "{report:#?}");
    assert!(
        targets[0]["outcomes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|outcome| matches!(
                outcome["outcome"].as_str(),
                Some("refused" | "refused-no-change")
            )),
        "the non-zero status must come from a typed refusal: {report:#?}"
    );
    assert!(
        !session.exists(),
        "the local modern GC must remove the aged complete session {}",
        session.display()
    );
    assert_modern_locks(&modern_profile);
    assert_parent_dirs_untouched(&parent_target, &parent_build, &target_before, &build_before);
    println!("{PARENT_ENV_MARKER}");
}

fn required_worker_root() -> PathBuf {
    let raw = std::env::var_os(WORKER_ROOT_ENV).unwrap_or_else(|| {
        panic!("{WORKER_ROOT_ENV} is required by the guarded maintenance worker")
    });
    let path = PathBuf::from(raw);
    let name = path.file_name().and_then(OsStr::to_str).unwrap_or_default();
    assert!(
        path.parent() == Some(parent_env_temp_root().as_path())
            && name.starts_with(PARENT_ENV_PREFIX),
        "{WORKER_ROOT_ENV} must be a direct child fixture of the macOS user temporary directory"
    );
    assert_private_dir(&path);
    assert_disjoint_source(&path, &hosted_source_root());
    // In particular, do not let an inherited parent supply Cargo config.
    assert!(
        fs::read_dir(&path).unwrap().all(|entry| matches!(
            entry.unwrap().file_name().to_str(),
            Some("parent-target" | "parent-build")
        )),
        "unexpected entry in parent-environment fixture"
    );
    path
}

fn parent_env_temp_root() -> PathBuf {
    // Ask macOS rather than trusting an inherited TMPDIR.
    let mut raw = [0u8; libc::PATH_MAX as usize];
    let len = unsafe {
        libc::confstr(
            libc::_CS_DARWIN_USER_TEMP_DIR,
            raw.as_mut_ptr().cast(),
            raw.len(),
        )
    };
    assert!(
        (2..=raw.len()).contains(&len),
        "resolve macOS user temporary directory"
    );
    let path = Path::new(OsStr::from_bytes(&raw[..len - 1]));
    assert!(
        path.is_absolute(),
        "macOS user temporary directory must be absolute"
    );
    let root = fs::canonicalize(path).expect("canonicalize macOS user temporary directory");
    assert_private_dir(&root);
    root
}

fn assert_private_dir(path: &Path) {
    let dir = fs::File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
        .expect("open maintenance fixture directory without following symlinks");
    let meta = dir.metadata().unwrap();
    assert!(
        meta.uid() == unsafe { libc::geteuid() }
            && meta.mode() & 0o7777 == 0o700
            && fs::canonicalize(path).unwrap().as_os_str() == path.as_os_str(),
        "maintenance fixture must be canonical, owner-controlled, and private: {}",
        path.display()
    );
}

fn assert_disjoint_source(fixture: &Path, source: &Path) {
    assert!(
        !fixture.starts_with(source) && !source.starts_with(fixture),
        "hosted maintenance fixture {} must be disjoint from the Ferun source root {}",
        fixture.display(),
        source.display()
    );
}

fn local_modern_profile(modern: &Path) -> PathBuf {
    let modern_target = modern.join("target");
    let modern_profile = modern_target.join("debug");
    let canonical_workspace = fs::canonicalize(modern).unwrap();
    let canonical_target = fs::canonicalize(&modern_target).unwrap_or_else(|error| {
        panic!(
            "fixture Cargo did not create the local modern target {}: {error}",
            modern_target.display()
        )
    });
    assert!(
        canonical_target.starts_with(&canonical_workspace),
        "fixture target {} escaped the disposable workspace {}",
        canonical_target.display(),
        canonical_workspace.display()
    );
    assert!(
        canonical_target.join("CACHEDIR.TAG").is_file(),
        "fixture target {} is not a real Cargo target",
        canonical_target.display()
    );
    assert!(
        modern_profile.join("maintenance-probe").is_file(),
        "local modern target must contain the fixture executable in {}",
        modern_profile.display()
    );
    assert_modern_locks(&modern_profile);
    modern_profile
}

fn assert_modern_locks(profile: &Path) {
    for lock in MODERN_LOCKS {
        let path = profile.join(lock);
        assert!(
            path.is_file(),
            "local modern profile must retain Cargo's complete three-lock protocol missing {}",
            path.display()
        );
    }
}

fn assert_parent_dirs_untouched(
    parent_target: &Path,
    parent_build: &Path,
    target_before: &[TreeEntry],
    build_before: &[TreeEntry],
) {
    assert_eq!(
        tree_entries(parent_target),
        target_before,
        "the dirty parent CARGO_TARGET_DIR was created or modified: {}",
        parent_target.display()
    );
    assert_eq!(
        tree_entries(parent_build),
        build_before,
        "the dirty parent CARGO_BUILD_BUILD_DIR was created or modified: {}",
        parent_build.display()
    );
    assert_eq!(
        fs::read(parent_target.join("nested/keep.txt")).unwrap(),
        b"parent-target-sentinel\n"
    );
    assert_eq!(
        fs::read(parent_build.join("nested/keep.txt")).unwrap(),
        b"parent-build-sentinel\n"
    );
}

const MODERN_LOCKS: [&str; 3] = [".cargo-build-lock", ".cargo-lock", ".cargo-artifact-lock"];

fn write_dirty_directory(path: &Path, sentinel: &[u8]) {
    fs::create_dir_all(path.join("nested")).unwrap();
    fs::write(path.join("nested/keep.txt"), sentinel).unwrap();
    fs::write(path.join("top.txt"), b"parent-top-sentinel\n").unwrap();
}

#[derive(Debug, Eq, PartialEq)]
struct TreeEntry {
    relative: PathBuf,
    is_dir: bool,
    len: u64,
    digest: Option<[u8; 32]>,
}

fn tree_entries(root: &Path) -> Vec<TreeEntry> {
    fn walk(root: &Path, path: &Path, entries: &mut Vec<TreeEntry>) {
        for entry in fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            let child = entry.path();
            let meta = fs::symlink_metadata(&child).unwrap();
            let is_dir = meta.is_dir();
            assert!(
                is_dir || (meta.is_file() && meta.nlink() == 1),
                "unsafe sentinel entry"
            );
            let len = meta.len();
            let digest = if is_dir {
                None
            } else {
                Some(*blake3::hash(&fs::read(&child).unwrap()).as_bytes())
            };
            entries.push(TreeEntry {
                relative: child.strip_prefix(root).unwrap().to_path_buf(),
                is_dir,
                len,
                digest,
            });
            if is_dir {
                walk(root, &child, entries);
            }
        }
    }
    assert!(
        fs::symlink_metadata(root).unwrap().is_dir(),
        "sentinel root must be a real directory"
    );
    let mut entries = Vec::new();
    walk(root, root, &mut entries);
    entries.sort_by(|left, right| left.relative.cmp(&right.relative));
    entries
}

/// Disposable HOME for the private report directory. `Application Support`
/// exists; the report path itself is created by the product.
fn private_fixture_home(root: &Path) -> PathBuf {
    private_fixture_home_named(root, "home")
}

fn private_fixture_home_named(root: &Path, name: &str) -> PathBuf {
    let home = root.join(name);
    if !home.exists() {
        fs::create_dir(&home).unwrap();
    }
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir_all(home.join("Library/Application Support")).unwrap();
    // The macOS user temp spelling (/var/...) canonicalizes to /private/var/...
    // and the product publishes below the canonical state path.
    fs::canonicalize(&home).unwrap()
}

/// Run the exact default `maintain` argv. With `home`, the process HOME points
/// at the disposable fixture so the private report directory is isolated.
fn run_maintain_with(
    ferun: &Path,
    cargo: &Path,
    cargo_home: &Path,
    inputs: &Path,
    home: Option<&Path>,
) -> Output {
    let mut command = common::command(ferun);
    command
        .env_remove(WORKER_ENV)
        .env_remove(WORKER_ROOT_ENV)
        .current_dir(inputs.parent().unwrap())
        .arg("maintain")
        .arg("--inputs")
        .arg(inputs)
        .env("CARGO_HOME", cargo_home)
        .env("CARGO_INCREMENTAL", "1")
        .env("CARGO_CACHE_RUSTC_INFO", "0");
    if let Some(home) = home {
        command.env("HOME", home);
    } else {
        command.env_remove("HOME");
    }
    apply_trusted_toolchain(&mut command, cargo);
    command
        .output()
        .unwrap_or_else(|error| panic!("run {} maintain: {error}", ferun.display()))
}

/// Default-mode contract: exactly one compact `ferun.maintenance.summary/v1`
/// line on stdout, nothing on stderr, and the complete report only in the
/// private report directory. Returns the parsed summary.
fn default_summary(output: &Output, home: &Path) -> Value {
    assert_eq!(
        output.stderr.len(),
        0,
        "default maintain must not leak child diagnostics on stderr: {output:#?}"
    );
    assert!(
        output.stdout.len() <= 1024,
        "default maintain stdout must stay within the 1024-byte summary budget: {} bytes",
        output.stdout.len()
    );
    let text = String::from_utf8_lossy(&output.stdout);
    let lines = text.lines().collect::<Vec<_>>();
    assert_eq!(lines.len(), 1, "exactly one summary line: {text:?}");
    let summary: Value = serde_json::from_str(lines[0]).unwrap_or_else(|error| {
        panic!("default maintain stdout is not one JSON summary: {error}\nstdout:\n{text}")
    });
    assert_eq!(
        summary["schema"], "ferun.maintenance.summary/v1",
        "{summary}"
    );
    assert!(
        summary["report"]
            .as_str()
            .is_some_and(|path| path.ends_with(".json")),
        "summary must name the private report: {summary}"
    );
    if summary["report_relative"].as_bool() != Some(true) {
        let report = summary["report"].as_str().unwrap();
        assert!(
            Path::new(report).starts_with(
                home.join("Library/Application Support/ferun")
                    .join("maintenance-reports")
            ),
            "summary report must be below the private report directory: {summary}"
        );
    }
    summary
}

fn assert_failed_report_summary(output: &Output, expected_status: &str) -> Value {
    assert_eq!(
        output.stderr.len(),
        0,
        "default maintain must keep both streams to one summary even on report failure: {output:#?}"
    );
    assert!(
        output.stdout.len() <= 1024,
        "report-failure summary exceeds the 1024-byte budget: {} bytes",
        output.stdout.len()
    );
    let text = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        text.lines().count(),
        1,
        "exactly one summary line: {text:?}"
    );
    let summary: Value = serde_json::from_str(text.trim()).unwrap_or_else(|error| {
        panic!("report-failure stdout is not one JSON summary: {error}\nstdout:\n{text}")
    });
    assert_eq!(
        summary["schema"], "ferun.maintenance.summary/v1",
        "{summary}"
    );
    assert_eq!(summary["status"], expected_status, "{summary}");
    assert!(
        summary["report"]
            .as_str()
            .is_some_and(|report| report.starts_with("failed:")),
        "publication failure must be visible in the summary: {summary}"
    );
    summary
}

struct ClearImmutable(PathBuf);

impl Drop for ClearImmutable {
    fn drop(&mut self) {
        if let Ok(path) = std::ffi::CString::new(self.0.as_os_str().as_bytes()) {
            let _ = unsafe { libc::chflags(path.as_ptr(), 0) };
        }
    }
}

fn summary_report_path(summary: &Value, home: &Path) -> PathBuf {
    let relative = &summary["report_relative"];
    let name = summary["report"].as_str().expect("summary report path");
    if relative.as_bool() == Some(true) {
        home.join("Library/Application Support/ferun/maintenance-reports")
            .join(name)
    } else {
        PathBuf::from(name)
    }
}

/// Parse and bind the complete private report for one default-mode run.
fn published_report(summary: &Value, home: &Path) -> Value {
    let path = summary_report_path(summary, home);
    let metadata = fs::symlink_metadata(&path)
        .unwrap_or_else(|error| panic!("private report {} is absent: {error}", path.display()));
    assert!(metadata.is_file(), "private report must be a regular file");
    assert_eq!(metadata.mode() & 0o077, 0);
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    let report: Value = serde_json::from_slice(
        &fs::read(&path)
            .unwrap_or_else(|error| panic!("read private report {}: {error}", path.display())),
    )
    .unwrap_or_else(|error| panic!("private report {} is not JSON: {error}", path.display()));
    assert_eq!(report["schema"], "ferun.maintenance/v1", "{report:#?}");
    report
}

fn apply_trusted_toolchain(command: &mut Command, cargo: &Path) {
    if let Some(rustc) = sibling_tool(cargo, "rustc") {
        command.env("RUSTC", rustc);
    }
    if let Some(rustdoc) = sibling_tool(cargo, "rustdoc") {
        command.env("RUSTDOC", rustdoc);
    }
}

fn sibling_tool(cargo: &Path, name: &str) -> Option<PathBuf> {
    let sibling = cargo.parent()?.join(name);
    sibling.is_file().then_some(sibling)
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

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let destination = to.join(entry.file_name());
        let metadata = entry.metadata().unwrap();
        if metadata.is_dir() {
            copy_tree(&entry.path(), &destination);
        } else {
            fs::copy(entry.path(), &destination).unwrap();
        }
    }
}

fn build(cargo: &Path, cargo_home: &Path, worktree: &Path) {
    let mut command = common::command(cargo);
    command
        .env_remove(WORKER_ENV)
        .env_remove(WORKER_ROOT_ENV)
        .current_dir(worktree)
        .args(["build", "--offline"])
        .env("CARGO_HOME", cargo_home)
        .env("CARGO_INCREMENTAL", "1")
        .env("CARGO_CACHE_RUSTC_INFO", "0");
    apply_trusted_toolchain(&mut command, cargo);
    let output = command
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
        .unwrap_or_else(|| panic!("{CARGO_ENV} must name a real supported Cargo executable"));
    let path = PathBuf::from(raw);
    assert!(path.is_absolute() && path.is_file());
    path
}

fn assert_cargo_version(cargo: &Path) {
    let observed = common::supported_cargo_identity(cargo);
    eprintln!(
        "hosted_maintenance: supported cargo {observed} at {}",
        cargo.display()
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

const LINKED_TEST: &str =
    "linked_worktree_discovery_maintains_ten_built_targets_and_skips_the_rest";
const LINKED_MARKER: &str = "FERUN_HOSTED_MAINTENANCE_LINKED_EVIDENCE";
const LINKED_BUILT_TARGETS: usize = 10;

/// Explicit hosted regression for registered linked-worktree discovery through
/// the exact installed launchd argv (`ferun maintain --inputs FILE`).
///
/// The disposable fixture is a real Git repository with one built anchor and
/// fourteen registered linked worktrees: ten built targets that must be
/// maintained, one unbuilt tree, one Git-locked tree, one tree below a
/// group-writable ancestor, and one tree removed while the run is in progress.
/// Every discovered target has its own stable path-digest audit under the
/// configured audit directory. The measured section excludes fixture setup and
/// must stay under fifteen minutes for the single maintain invocation.
#[test]
#[ignore = "explicit GitHub-hosted linked-worktree regression; requires GITHUB_ACTIONS=true and a real Cargo 1.100.1"]
fn linked_worktree_discovery_maintains_ten_built_targets_and_skips_the_rest() {
    if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true") {
        eprintln!("skipping: set GITHUB_ACTIONS=true to run the linked-worktree regression");
        return;
    }
    let cargo = required_cargo();
    assert_cargo_version(&cargo);
    let ferun = hosted_binary();
    let source_root = hosted_source_root();

    let root_dir = tempfile::tempdir().expect("create linked-worktree fixture");
    let root = fs::canonicalize(root_dir.path()).expect("canonicalize linked-worktree fixture");
    assert_disjoint_source(&root, &source_root);
    let home = private_fixture_home(&root);
    let cargo_home = root.join("cargo-home");
    fs::create_dir(&cargo_home).unwrap();

    let repo = root.join("repo");
    write_workspace(&repo);
    linked_git(&home, &repo, &["init", "-q", "-b", "main"]);
    linked_git(&home, &repo, &["add", "Cargo.toml", "src/main.rs"]);
    linked_git(
        &home,
        &repo,
        &["commit", "-q", "-m", "test(fixture): baseline"],
    );
    build(&cargo, &cargo_home, &repo);
    let anchor_profile = repo.join("target/debug");
    assert_modern_locks(&anchor_profile);
    age_incremental(&anchor_profile);

    let mut built = Vec::new();
    for index in 0..LINKED_BUILT_TARGETS {
        let name = format!("aa-built-{index:02}");
        let worktree = root.join(&name);
        add_linked_worktree(&home, &repo, &worktree, &name);
        build(&cargo, &cargo_home, &worktree);
        let profile = worktree.join("target/debug");
        assert_modern_locks(&profile);
        age_incremental(&profile);
        built.push(worktree);
    }

    let unbuilt = root.join("zz-unbuilt");
    add_linked_worktree(&home, &repo, &unbuilt, "zz-unbuilt");

    let locked = root.join("zz-locked");
    add_linked_worktree(&home, &repo, &locked, "zz-locked");
    build(&cargo, &cargo_home, &locked);
    age_incremental(&locked.join("target/debug"));
    fs::write(locked.join("target/sentinel"), b"locked-untouched\n").unwrap();
    linked_git(
        &home,
        &repo,
        &[
            "worktree",
            "lock",
            "--reason",
            "fixture lock",
            locked.to_str().unwrap(),
        ],
    );

    let unsafe_parent = root.join("unsafe-parent");
    fs::create_dir(&unsafe_parent).unwrap();
    fs::set_permissions(&unsafe_parent, fs::Permissions::from_mode(0o770)).unwrap();
    let unsafe_worktree = unsafe_parent.join("zz-unsafe");
    add_linked_worktree(&home, &repo, &unsafe_worktree, "zz-unsafe");
    build(&cargo, &cargo_home, &unsafe_worktree);
    age_incremental(&unsafe_worktree.join("target/debug"));
    fs::write(
        unsafe_worktree.join("target/sentinel"),
        b"unsafe-untouched\n",
    )
    .unwrap();

    let disappearing = root.join("zz-disappear");
    add_linked_worktree(&home, &repo, &disappearing, "zz-disappear");
    build(&cargo, &cargo_home, &disappearing);
    age_incremental(&disappearing.join("target/debug"));

    let audit = root.join("audit.jsonl");
    let inputs = root.join("inputs.json");
    fs::write(
        &inputs,
        serde_json::to_vec(&serde_json::json!({
            "schema": "ferun.maintenance.inputs/v1",
            "targets": [{
                "worktree": repo,
                "target": repo.join("target"),
                "cargo": cargo,
                "audit": audit,
            }],
        }))
        .unwrap(),
    )
    .unwrap();

    // The only measured interval is the single exact launchd argv invocation.
    // The watcher removes one candidate worktree while earlier candidates run,
    // proving the pre-use binding recheck skips it without collateral failure.
    let finished = AtomicBool::new(false);
    let (output, elapsed, removed) = std::thread::scope(|scope| {
        let finished = &finished;
        let root = &root;
        let disappearing = &disappearing;
        let watcher = scope.spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(120);
            let first = loop {
                if finished.load(Ordering::SeqCst) {
                    return false; // maintain finished before a discovered audit appeared
                }
                if let Some(path) = first_discovered_audit(root) {
                    break path;
                }
                assert!(
                    Instant::now() < deadline,
                    "no discovered target audit appeared within two minutes"
                );
                std::thread::sleep(Duration::from_millis(10));
            };
            // Remove only the worktree directory, leaving the registered admin
            // record in place so the recheck sees Disappeared (not Prunable).
            fs::remove_dir_all(disappearing).unwrap_or_else(|error| {
                panic!(
                    "remove worktree {} after first audit {}: {error}",
                    disappearing.display(),
                    first.display()
                )
            });
            true
        });
        let start = Instant::now();
        let output = run_maintain_with(&ferun, &cargo, &cargo_home, &inputs, Some(&home));
        let elapsed = start.elapsed();
        finished.store(true, Ordering::SeqCst);
        let removed = watcher.join().expect("linked-worktree watcher");
        (output, elapsed, removed)
    });

    assert_eq!(
        output.status.code(),
        Some(1),
        "the unsafe discovered worktree must make the completed run non-zero while every other \
         target still runs: {output:#?}"
    );
    let summary = default_summary(&output, &home);
    assert_eq!(summary["status"], "refused", "{summary}");
    assert_eq!(summary["targets"], 11, "{summary}");
    assert_eq!(
        summary["discovered"], LINKED_BUILT_TARGETS,
        "discovered must count the admitted linked targets even in the compact summary: {summary}"
    );
    let report = published_report(&summary, &home);
    assert_eq!(
        report["targets"].as_array().unwrap().len(),
        11,
        "{report:#?}"
    );

    let ledger = report["discovered"].as_array().unwrap();
    assert_eq!(ledger.len(), 14, "{report:#?}");
    let entry = |worktree: &Path| {
        ledger
            .iter()
            .find(|entry| entry["worktree"].as_str() == worktree.to_str())
            .unwrap_or_else(|| panic!("missing discovery entry for {}", worktree.display()))
    };
    for worktree in &built {
        let entry = entry(worktree);
        assert_eq!(entry["status"], "maintained", "{entry:#?}");
        let audit = PathBuf::from(entry["audit"].as_str().expect("discovered audit"));
        assert!(
            audit.starts_with(&root),
            "discovered audit must stay below the validated audit directory: {}",
            audit.display()
        );
        assert!(audit.is_file(), "missing target audit {}", audit.display());
        let rows = audit_rows(&audit);
        assert!(!rows.is_empty(), "no audit rows for {}", audit.display());
        assert!(
            rows.iter().any(|row| row["action"] == "evict-incremental"),
            "expected a real GC eviction row in {}: {rows:#?}",
            audit.display()
        );
        assert!(
            rows.iter().all(|row| row["path"]
                .as_str()
                .is_some_and(|path| Path::new(path).starts_with(worktree))),
            "audit rows must stay inside their own worktree: {rows:#?}"
        );
        assert_ne!(
            audit,
            audit_with_name(&root, "audit.jsonl"),
            "derived audits must never reuse the configured audit"
        );
    }
    assert_eq!(entry(&unbuilt)["status"], "skipped", "{report:#?}");
    assert_eq!(entry(&unbuilt)["reason"], "unbuilt", "{report:#?}");
    assert_eq!(entry(&locked)["status"], "skipped", "{report:#?}");
    assert_eq!(entry(&locked)["reason"], "locked", "{report:#?}");
    let unsafe_entry = entry(&unsafe_worktree);
    assert_eq!(unsafe_entry["status"], "refused", "{report:#?}");
    assert_eq!(unsafe_entry["reason"], "unsafe-path", "{report:#?}");
    let disappearing_entry = entry(&disappearing);
    assert_eq!(disappearing_entry["status"], "skipped", "{report:#?}");
    assert_eq!(disappearing_entry["reason"], "disappeared", "{report:#?}");
    assert!(removed, "the controlled removal watcher did not run");

    // Every built target was maintained exactly once; no canonical target is
    // duplicated by explicit and discovered spellings.
    let targets = report["targets"].as_array().unwrap();
    assert_eq!(
        targets
            .iter()
            .filter(|target| target["worktree"].as_str() == repo.to_str())
            .count(),
        1,
        "{report:#?}"
    );
    for worktree in &built {
        let target = targets
            .iter()
            .find(|target| target["worktree"].as_str() == worktree.to_str())
            .unwrap_or_else(|| panic!("missing maintained target {}", worktree.display()));
        assert_eq!(target["gc"]["status"], "applied", "{target:#?}");
        assert_eq!(target["outcomes"][0]["outcome"], "executed", "{target:#?}");
        let audit_path = target["gc"]["audit_path"]
            .as_str()
            .expect("maintained target audit");
        assert_eq!(
            Path::new(audit_path),
            Path::new(entry(worktree)["audit"].as_str().unwrap()),
            "{target:#?}"
        );
        let rows = audit_rows(Path::new(audit_path));
        assert!(
            rows.iter().all(|row| row["path"]
                .as_str()
                .is_some_and(|path| Path::new(path).starts_with(worktree))),
            "{rows:#?}"
        );
    }

    // Every discovered target audit is distinct, and any benign dedupe
    // refusal sidecar is a stable `<audit>.maintenance.jsonl` sibling.
    let mut audit_paths = std::collections::BTreeSet::new();
    let mut sidecars = std::collections::BTreeSet::new();
    for worktree in &built {
        let audit = PathBuf::from(entry(worktree)["audit"].as_str().unwrap());
        assert!(
            audit_paths.insert(audit.clone()),
            "duplicate audit {}",
            audit.display()
        );
        let target = targets
            .iter()
            .find(|target| target["worktree"].as_str() == worktree.to_str())
            .unwrap();
        let dedupe = &target["outcomes"][1];
        if dedupe["outcome"] == "refused-no-change" {
            let evidence = PathBuf::from(dedupe["evidence_path"].as_str().unwrap());
            let expected = PathBuf::from(format!("{}.maintenance.jsonl", audit.display()));
            assert_eq!(evidence, expected, "{dedupe:#?}");
            assert!(
                evidence.is_file(),
                "missing evidence {}",
                evidence.display()
            );
            assert!(sidecars.insert(evidence.clone()), "duplicate evidence");
            let rows = audit_rows(&evidence);
            assert!(!rows.is_empty(), "empty evidence {}", evidence.display());
            assert_eq!(rows[0]["kind"], "refused-no-change", "{rows:#?}");
        }
    }
    assert!(
        !sidecars.is_empty(),
        "the modern dedupe refusal must publish at least one separate evidence sidecar: {report:#?}"
    );

    // The registered but skipped/refused targets were never touched.
    for (path, expected) in [
        (
            locked.join("target/sentinel"),
            b"locked-untouched\n".as_slice(),
        ),
        (
            unsafe_worktree.join("target/sentinel"),
            b"unsafe-untouched\n".as_slice(),
        ),
    ] {
        assert_eq!(
            fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display())),
            expected,
            "{} was modified",
            path.display()
        );
    }
    assert!(
        !unbuilt.join("target").exists(),
        "unbuilt tree gained a target"
    );
    for worktree in [&unbuilt, &locked, &unsafe_worktree] {
        assert!(
            !audit_paths.iter().any(|audit| audit.starts_with(worktree)),
            "a skipped/refused target received a derived audit: {}",
            worktree.display()
        );
    }

    assert!(
        elapsed < Duration::from_secs(15 * 60),
        "single maintain over {LINKED_BUILT_TARGETS} built linked targets must stay under 15 \
         minutes, measured {elapsed:?}"
    );
    println!(
        "{LINKED_MARKER} status=passed test={LINKED_TEST} built_targets={LINKED_BUILT_TARGETS} \
         discovered={} targets={} elapsed_ms={} setup_excluded=true report={}",
        summary["discovered"],
        summary["targets"],
        elapsed.as_millis(),
        summary_report_path(&summary, &home).display()
    );
}

fn linked_git(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    let mut command = common::command("/usr/bin/git");
    command
        .env_clear()
        .current_dir(cwd)
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .env("HOME", home)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TEMPLATE_DIR", "")
        .env("GIT_AUTHOR_NAME", "Ferun Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Ferun Fixture")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .args(["-c", "core.hooksPath=/dev/null"])
        .args(args);
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("run git {args:?}: {error}"));
    assert!(
        output.status.success(),
        "git {args:?} failed with {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn add_linked_worktree(home: &Path, repo: &Path, worktree: &Path, branch: &str) {
    linked_git(
        home,
        repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            branch,
            worktree.to_str().expect("fixture worktree path"),
            "main",
        ],
    );
}

fn first_discovered_audit(root: &Path) -> Option<PathBuf> {
    fs::read_dir(root)
        .ok()?
        .flatten()
        .map(|entry| entry.path())
        .find(|path| {
            path.file_name()
                .and_then(OsStr::to_str)
                .is_some_and(|name| {
                    name.starts_with("audit.discovered-")
                        && name.ends_with(".jsonl")
                        && !name.ends_with(".maintenance.jsonl")
                })
        })
}

fn audit_with_name(root: &Path, name: &str) -> PathBuf {
    root.join(name)
}
