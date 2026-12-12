//! Hosted APFS regression for G7 multi-profile ordinary GC and maintenance.
//!
//! `#[ignore]`d and inert unless `GITHUB_ACTIONS` is exactly `true`. It builds
//! a real disposable workspace with the pinned 1.100.1 Cargo in both the debug
//! and release profiles, adds true target-triple and nested flycheck artifacts,
//! ages a complete incremental session and an obsolete rustc group in each
//! native profile, then runs the exact scheduled argv
//! `ferun maintain --inputs FILE`.
//!
//! The assertions cover the G7 contract:
//! * one continuous all-profile admission: all six Cargo lock identities stay
//!   unchanged and both native Cargo builds are `Fresh` afterwards;
//! * the G4 group is reclaimed in both profiles and every aged complete
//!   incremental cache is reclaimed in both profiles;
//! * a true target-triple container and a nested flycheck target are never
//!   traversed for mutation, locked, or written, and do not reject the native
//!   profiles;
//! * a release lock held by a real in-progress build prevents every write,
//!   leaves the target/audit unchanged, and records a zero-change refusal.
//!
//! ```sh
//! GITHUB_ACTIONS=true \
//! FERUN_FIXTURE_MODERN_CARGO="$HOME/.rustup/toolchains/1.100.1-aarch64-apple-darwin/bin/cargo" \
//! cargo test --locked --test hosted_gc_multi_profile -- --ignored --nocapture
//! ```

#![cfg(target_os = "macos")]

mod common;

use serde_json::Value;
use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime};

const CARGO_ENV: &str = "FERUN_FIXTURE_MODERN_CARGO";
const BINARY_ENV: &str = "FERUN_HOSTED_BINARY";
const LOCKS: [&str; 3] = [".cargo-build-lock", ".cargo-lock", ".cargo-artifact-lock"];
const OLD_TOKEN: u64 = 1001;
const CURRENT_TOKEN: u64 = 2002;

#[test]
#[ignore = "explicit GitHub-hosted regression; requires GITHUB_ACTIONS=true and a real Cargo 1.100.1"]
fn maintain_reclaims_both_native_profiles_and_excludes_nested_targets() {
    if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true") {
        eprintln!("skipping: set GITHUB_ACTIONS=true to run the hosted G7 regression");
        return;
    }
    let cargo = required_cargo();
    assert_cargo_version(&cargo);
    let ferun = hosted_binary();
    let root = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(root.path()).unwrap();
    let cargo_home = root.join("cargo-home");
    fs::create_dir(&cargo_home).unwrap();
    let workspace = root.join("repo");
    write_workspace(&workspace);
    build(&cargo, &cargo_home, &workspace, false);
    build(&cargo, &cargo_home, &workspace, true);
    let target = workspace.join("target");
    let debug = target.join("debug");
    let release = target.join("release");

    // Real obsolete rustc group in both profiles, protected by a newest write.
    let old = SystemTime::now() - Duration::from_secs(40 * 24 * 60 * 60);
    let current = SystemTime::now();
    let debug_unit = add_unit(&debug, "aaaaaaaaaaaaaaaa", OLD_TOKEN, old);
    let release_unit = add_unit(&release, "bbbbbbbbbbbbbbbb", OLD_TOKEN, old);
    let newest_unit = add_unit(&release, "cccccccccccccccc", CURRENT_TOKEN, current);

    // Aged complete incremental sessions in both native profiles.
    age_incremental(&debug);
    age_incremental(&release);
    // True target-triple and nested flycheck artifacts. Their contents are
    // copied from a real native profile while it still has an aged cache, so
    // an accidental traversal would be observable.
    let triple = target.join("x86_64-apple-darwin");
    copy_tree(&debug, &triple.join("debug"));
    fs::write(
        triple.join("CACHEDIR.TAG"),
        b"Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();
    let flycheck = target.join("flycheck");
    fs::create_dir(&flycheck).unwrap();
    fs::write(
        flycheck.join("CACHEDIR.TAG"),
        b"Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();
    copy_tree(&debug, &flycheck.join("debug"));
    let triple_session = complete_incremental_dir(&triple.join("debug"));
    let flycheck_session = complete_incremental_dir(&flycheck.join("debug"));
    let triple_unit = triple.join("debug/build/g7probe/aaaaaaaaaaaaaaaa");
    let flycheck_unit = flycheck.join("debug/build/g7probe/aaaaaaaaaaaaaaaa");
    assert!(triple_unit.is_dir() && flycheck_unit.is_dir());
    let debug_incremental = complete_incremental_dir(&debug);
    let release_incremental = complete_incremental_dir(&release);

    let lock_ids = six_native_lock_ids(&debug, &release);
    let triple_lock_ids = lock_ids_for(&triple.join("debug"));
    let flycheck_lock_ids = lock_ids_for(&flycheck.join("debug"));
    let audit = root.join("audit.jsonl");
    let inputs = write_inputs(&root, &workspace, &target, &cargo, &audit);
    let home = private_home(&root);

    let output = run_maintain(&ferun, &cargo, &cargo_home, &inputs, &home);
    assert!(
        !output.status.success(),
        "the complete-modern dedupe report-only refusal must stay non-zero: {output:#?}"
    );
    let summary = default_summary(&output, &home);
    assert_eq!(summary["status"], "refused", "{summary}");
    let report = published_report(&summary, &home);
    let target_report = &report["targets"].as_array().unwrap()[0];

    // G4 reclaimed its obsolete group in both native profiles.
    assert_eq!(
        target_report["g4"]["totals"]["evicted"]["items"], 2,
        "{target_report:#?}"
    );
    assert!(!debug_unit.exists(), "{target_report:#?}");
    assert!(!release_unit.exists(), "{target_report:#?}");
    assert!(newest_unit.is_dir(), "{target_report:#?}");
    // Ordinary GC reclaimed the aged complete incremental cache in both.
    assert_eq!(
        target_report["gc"]["status"], "applied",
        "{target_report:#?}"
    );
    assert!(!debug_incremental.exists(), "{target_report:#?}");
    assert!(!release_incremental.exists(), "{target_report:#?}");
    let gc_rows = audit_rows(&audit);
    for path in [&debug_incremental, &release_incremental] {
        assert!(
            gc_rows.iter().any(|row| {
                row["action"] == "evict-incremental"
                    && row["status"] == "ok"
                    && row["path"] == path.to_string_lossy().as_ref()
            }),
            "both profiles must audit their incremental eviction: {gc_rows:#?}"
        );
    }
    assert_eq!(
        gc_rows
            .iter()
            .filter(|row| row["action"] == "evict-unit" && row["status"] == "ok")
            .count(),
        2,
        "{gc_rows:#?}"
    );

    // Nested artifacts are untouched and never locked or audited.
    for (session, unit, locks) in [
        (&triple_session, &triple_unit, &triple_lock_ids),
        (&flycheck_session, &flycheck_unit, &flycheck_lock_ids),
    ] {
        assert!(
            session.is_dir(),
            "nested session must remain: {}",
            session.display()
        );
        assert!(unit.is_dir(), "nested unit must remain: {}", unit.display());
        for (path, expected) in locks {
            assert_eq!(
                lock_identity(path),
                *expected,
                "nested lock must not be acquired or replaced: {}",
                path.display()
            );
        }
    }
    for nested in [&triple, &flycheck] {
        assert!(
            !gc_rows.iter().any(|row| {
                row["path"]
                    .as_str()
                    .is_some_and(|path| Path::new(path).starts_with(nested))
            }),
            "nested artifact must not be audited: {gc_rows:#?}"
        );
    }

    // The single continuous admission did not replace or recreate any lock.
    for (path, expected) in &lock_ids {
        assert_eq!(
            lock_identity(path),
            *expected,
            "the six native lock identities must survive maintenance: {}",
            path.display()
        );
    }
    // Both real Cargo builds are still Fresh: no healthy artifact was removed.
    assert_fresh(&cargo, &cargo_home, &workspace, false);
    assert_fresh(&cargo, &cargo_home, &workspace, true);
}

#[test]
#[ignore = "explicit GitHub-hosted regression; requires GITHUB_ACTIONS=true and a real Cargo 1.100.1"]
fn maintain_holds_zero_writes_when_a_real_release_build_holds_the_lock() {
    if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true") {
        eprintln!("skipping: set GITHUB_ACTIONS=true to run the hosted G7 regression");
        return;
    }
    let cargo = required_cargo();
    assert_cargo_version(&cargo);
    let ferun = hosted_binary();
    let root = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(root.path()).unwrap();
    let cargo_home = root.join("cargo-home");
    fs::create_dir(&cargo_home).unwrap();
    let workspace = root.join("repo");
    write_workspace(&workspace);
    build(&cargo, &cargo_home, &workspace, false);
    build(&cargo, &cargo_home, &workspace, true);
    let target = workspace.join("target");
    let debug = target.join("debug");
    let release = target.join("release");
    let old = SystemTime::now() - Duration::from_secs(40 * 24 * 60 * 60);
    let current = SystemTime::now();
    for profile in [&debug, &release] {
        add_unit(profile, "aaaaaaaaaaaaaaaa", OLD_TOKEN, old);
    }
    add_unit(&release, "cccccccccccccccc", CURRENT_TOKEN, current);
    age_incremental(&debug);
    age_incremental(&release);
    let debug_session = complete_incremental_dir(&debug);
    let release_session = complete_incremental_dir(&release);
    let audit = root.join("busy-audit.jsonl");
    let inputs = write_inputs(&root, &workspace, &target, &cargo, &audit);
    let home = private_home(&root);

    // Start a real Cargo 1.100.1 release build and pause it deterministically
    // at its workspace rustc wrapper. The wrapper child holds the release
    // `.cargo-lock` with the same flock Cargo uses; the target tree is static
    // and the busy lock is verified from outside the build process.
    let pause = root.join("pause");
    let (mut build, release_sentinel) =
        start_paused_release_build(&cargo, &cargo_home, &workspace, &release, &pause);
    let before = tree_identity(&target);
    let output = run_maintain(&ferun, &cargo, &cargo_home, &inputs, &home);
    assert!(
        build.try_wait().unwrap().is_none(),
        "paused release build completed during maintenance"
    );
    let still_paused = tree_identity(&target);
    assert_eq!(
        still_paused, before,
        "maintenance must leave the whole protected target unchanged while the real build is paused"
    );
    fs::write(&release_sentinel, b"release").unwrap();
    let build_output = build.wait_with_output().unwrap();
    assert!(
        build_output.status.success(),
        "paused release build failed: {build_output:#?}\n{}",
        String::from_utf8_lossy(&build_output.stderr)
    );

    assert!(
        !output.status.success(),
        "a busy native sibling must leave the run non-zero: {output:#?}"
    );
    let summary = default_summary(&output, &home);
    assert_eq!(summary["status"], "refused", "{summary}");
    let report = published_report(&summary, &home);
    let target_report = &report["targets"].as_array().unwrap()[0];
    let gc = target_report["outcomes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|outcome| outcome["operation"] == "gc")
        .unwrap();
    assert_eq!(gc["outcome"], "refused", "{target_report:#?}");
    assert_eq!(
        gc["refusal"]["reason"], "lock-unavailable",
        "{target_report:#?}"
    );
    assert_eq!(gc["zero_change"]["equal"], true, "{target_report:#?}");
    assert_eq!(
        gc["zero_change"]["before"]["digest"], gc["zero_change"]["after"]["digest"],
        "{target_report:#?}"
    );
    assert!(
        !audit.exists(),
        "a preflight/refusal path must not create the audit: {}",
        audit.display()
    );
    assert!(debug_session.is_dir(), "{target_report:#?}");
    assert!(release_session.is_dir(), "{target_report:#?}");
}

/// Spawn a real release build and wait until its build script has paused while
/// Cargo holds the release `.cargo-lock`. The returned child is still running;
/// writing to the second path lets the build finish.
fn start_paused_release_build(
    cargo: &Path,
    cargo_home: &Path,
    workspace: &Path,
    release: &Path,
    pause: &Path,
) -> (Child, PathBuf) {
    use std::os::fd::AsRawFd;

    fs::create_dir_all(pause).unwrap();
    for name in ["rustc-paused", "locked", "release"] {
        let _ = fs::remove_file(pause.join(name));
    }
    let wrapper = pause.join("pause-rustc");
    fs::write(
        &wrapper,
        r#"#!/bin/sh
real="$1"
shift
: >"$FERUN_G7_PAUSE_DIR/rustc-paused"
/usr/bin/python3 -c 'import fcntl, os, time
f = open(os.environ["FERUN_G7_PAUSE_LOCK"], "r")
fcntl.flock(f, fcntl.LOCK_EX)
open(os.path.join(os.environ["FERUN_G7_PAUSE_DIR"], "locked"), "w").close()
while not os.path.exists(os.path.join(os.environ["FERUN_G7_PAUSE_DIR"], "release")):
    time.sleep(0.05)
' &
holder=$!
while [ ! -e "$FERUN_G7_PAUSE_DIR/release" ]; do sleep 0.05; done
kill "$holder" 2>/dev/null || true
exec "$real" "$@"
"#,
    )
    .unwrap();
    let mut permissions = fs::metadata(&wrapper).unwrap().permissions();
    use std::os::unix::fs::PermissionsExt;
    permissions.set_mode(0o755);
    fs::set_permissions(&wrapper, permissions).unwrap();
    // Force the package compile so the workspace wrapper is reached even
    // though the fixture was built once already.
    fs::OpenOptions::new()
        .write(true)
        .open(workspace.join("src/main.rs"))
        .unwrap()
        .set_times(fs::FileTimes::new().set_modified(SystemTime::now()))
        .unwrap();
    let mut command = cargo_command(cargo, workspace, cargo_home);
    command
        .args(["build", "--release", "--offline", "--jobs", "1"])
        .env("RUSTC_WORKSPACE_WRAPPER", &wrapper)
        .env("FERUN_G7_PAUSE_DIR", pause)
        .env("FERUN_G7_PAUSE_LOCK", release.join(".cargo-lock"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    use std::os::unix::process::CommandExt;
    unsafe {
        command.pre_exec(|| {
            if libc::setpgid(0, 0) == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        });
    }
    let child = command
        .spawn()
        .unwrap_or_else(|error| panic!("spawn paused release build: {error}"));
    let deadline = Instant::now() + Duration::from_secs(90);
    while !pause.join("rustc-paused").is_file() || !pause.join("locked").is_file() {
        assert!(
            Instant::now() < deadline,
            "release build did not pause with a held Cargo lock within 90s"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    // Verify at least one exact Cargo lock is busy from this process.
    let mut busy = false;
    for name in LOCKS {
        let path = release.join(name);
        let Ok(file) = fs::OpenOptions::new().read(true).open(&path) else {
            continue;
        };
        let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if result != 0 {
            let error = std::io::Error::last_os_error();
            assert!(
                matches!(error.raw_os_error(), Some(code) if code == libc::EWOULDBLOCK || code == libc::EAGAIN),
                "unexpected release lock probe failure for {}: {error}",
                path.display()
            );
            busy = true;
            break;
        }
        let _ = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
    }
    assert!(busy, "paused release build does not hold a Cargo lock");
    (child, pause.join("release"))
}

fn required_cargo() -> PathBuf {
    let raw = std::env::var_os(CARGO_ENV)
        .unwrap_or_else(|| panic!("{CARGO_ENV} must name a real supported Cargo executable"));
    let path = PathBuf::from(raw);
    assert!(path.is_absolute() && path.is_file());
    path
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

fn assert_cargo_version(cargo: &Path) {
    let observed = common::supported_cargo_identity(cargo);
    eprintln!(
        "hosted_gc_multi_profile: supported cargo {observed} at {}",
        cargo.display()
    );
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

fn cargo_command(cargo: &Path, worktree: &Path, cargo_home: &Path) -> Command {
    let mut command = common::command(cargo);
    command
        .current_dir(worktree)
        .env("CARGO_HOME", cargo_home)
        .env("CARGO_INCREMENTAL", "1")
        .env("CARGO_CACHE_RUSTC_INFO", "0");
    apply_trusted_toolchain(&mut command, cargo);
    command
}

fn build(cargo: &Path, cargo_home: &Path, worktree: &Path, release: bool) {
    let mut command = cargo_command(cargo, worktree, cargo_home);
    command.args(["build", "--offline"]);
    if release {
        command.arg("--release");
    }
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("build {}: {error}", worktree.display()));
    assert_success(&output, "fixture Cargo build");
}

fn assert_fresh(cargo: &Path, cargo_home: &Path, worktree: &Path, release: bool) {
    let mut command = cargo_command(cargo, worktree, cargo_home);
    command.args(["build", "--offline", "--verbose"]);
    if release {
        command.arg("--release");
    }
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("freshness build {}: {error}", worktree.display()));
    assert_success(&output, "freshness Cargo build");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stdout.contains("Fresh maintenance-probe") || stderr.contains("Fresh maintenance-probe"),
        "the {} Cargo build is not Fresh after maintenance:\n{stdout}\n{stderr}",
        if release { "release" } else { "debug" },
    );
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

fn run_maintain(
    ferun: &Path,
    cargo: &Path,
    cargo_home: &Path,
    inputs: &Path,
    home: &Path,
) -> Output {
    let mut command = common::command(ferun);
    command
        .current_dir(inputs.parent().unwrap())
        .arg("maintain")
        .arg("--inputs")
        .arg(inputs)
        .env("CARGO_HOME", cargo_home)
        .env("CARGO_INCREMENTAL", "1")
        .env("CARGO_CACHE_RUSTC_INFO", "0")
        .env("HOME", home);
    apply_trusted_toolchain(&mut command, cargo);
    command
        .output()
        .unwrap_or_else(|error| panic!("run {} maintain: {error}", ferun.display()))
}

fn write_inputs(
    root: &Path,
    workspace: &Path,
    target: &Path,
    cargo: &Path,
    audit: &Path,
) -> PathBuf {
    let inputs = root.join("inputs.json");
    let document = serde_json::json!({
        "schema": "ferun.maintenance.inputs/v1",
        "targets": [{
            "worktree": workspace,
            "target": target,
            "cargo": cargo,
            "audit": audit,
        }],
    });
    fs::write(&inputs, serde_json::to_vec(&document).unwrap()).unwrap();
    inputs
}

fn private_home(root: &Path) -> PathBuf {
    let home = root.join("home");
    fs::create_dir(&home).unwrap();
    fs::create_dir_all(home.join("Library/Application Support")).unwrap();
    fs::canonicalize(&home).unwrap()
}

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
        assert!(
            Path::new(summary["report"].as_str().unwrap())
                .starts_with(home.join("Library/Application Support/ferun/maintenance-reports")),
            "summary report must be below the private report directory: {summary}"
        );
    }
    summary
}

fn summary_report_path(summary: &Value, home: &Path) -> PathBuf {
    let name = summary["report"].as_str().expect("summary report path");
    if summary["report_relative"].as_bool() == Some(true) {
        home.join("Library/Application Support/ferun/maintenance-reports")
            .join(name)
    } else {
        PathBuf::from(name)
    }
}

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

fn add_unit(profile: &Path, hash: &str, token: u64, time: SystemTime) -> PathBuf {
    let unit = profile.join("build/g7probe").join(hash);
    fs::create_dir_all(unit.join("fingerprint")).unwrap();
    fs::create_dir_all(unit.join("out")).unwrap();
    fs::write(unit.join("fingerprint/lib-g7probe"), hash.as_bytes()).unwrap();
    fs::write(
        unit.join("fingerprint/lib-g7probe.json"),
        format!(r#"{{"rustc":{token},"deps":[]}}"#),
    )
    .unwrap();
    fs::write(unit.join("out/libg7probe.rlib"), b"rlib").unwrap();
    set_tree_mtime(&unit, time);
    unit
}

fn set_tree_mtime(path: &Path, time: SystemTime) {
    if fs::symlink_metadata(path).unwrap().is_dir() {
        for entry in fs::read_dir(path).unwrap() {
            set_tree_mtime(&entry.unwrap().path(), time);
        }
    }
    fs::OpenOptions::new()
        .read(true)
        .open(path)
        .unwrap()
        .set_times(fs::FileTimes::new().set_modified(time))
        .unwrap();
}

fn age_incremental(profile: &Path) {
    let incremental = profile.join("incremental");
    let old = SystemTime::now() - Duration::from_secs(10 * 24 * 60 * 60);
    if incremental.is_dir() {
        set_tree_mtime(&incremental, old);
    }
}

fn complete_incremental_dir(profile: &Path) -> PathBuf {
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
                return crate_dir;
            }
        }
    }
    panic!(
        "no complete incremental session under {}",
        profile.display()
    );
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let destination = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &destination);
        } else {
            fs::copy(entry.path(), &destination).unwrap();
        }
    }
}

fn lock_identity(path: &Path) -> (u64, u64) {
    let meta = fs::symlink_metadata(path).unwrap();
    assert!(meta.is_file() && !meta.file_type().is_symlink());
    (meta.dev(), meta.ino())
}

fn lock_ids_for(profile: &Path) -> Vec<(PathBuf, (u64, u64))> {
    LOCKS
        .iter()
        .map(|name| {
            let path = profile.join(name);
            (path.clone(), lock_identity(&path))
        })
        .collect()
}

fn six_native_lock_ids(debug: &Path, release: &Path) -> Vec<(PathBuf, (u64, u64))> {
    let mut ids = lock_ids_for(debug);
    ids.extend(lock_ids_for(release));
    assert_eq!(ids.len(), 6);
    ids
}

/// Metadata-only tree identity used to prove maintenance wrote nothing.
fn tree_identity(root: &Path) -> Vec<(PathBuf, u64, u64, u64, i64, i64)> {
    fn walk(root: &Path, path: &Path, entries: &mut Vec<(PathBuf, u64, u64, u64, i64, i64)>) {
        for entry in fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            let child = entry.path();
            let meta = fs::symlink_metadata(&child).unwrap();
            entries.push((
                child.strip_prefix(root).unwrap().to_path_buf(),
                meta.dev(),
                meta.ino(),
                meta.size(),
                meta.mtime(),
                meta.ctime(),
            ));
            if meta.is_dir() && !meta.file_type().is_symlink() {
                walk(root, &child, entries);
            }
        }
    }
    let mut entries = Vec::new();
    walk(root, root, &mut entries);
    entries.sort();
    entries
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

#[allow(dead_code)]
fn write_file(path: &Path, bytes: &[u8]) {
    let mut file = fs::File::create(path).unwrap();
    file.write_all(bytes).unwrap();
}
