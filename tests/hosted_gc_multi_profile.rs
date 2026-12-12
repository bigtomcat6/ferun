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
    for nested in [false, true] {
        check_reclaim(nested);
    }
}

fn check_reclaim(nested: bool) {
    let cargo = required_cargo();
    assert_cargo_version(&cargo);
    let ferun = hosted_binary();
    let root = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(root.path()).unwrap();
    assert_apfs(&root);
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
    let flycheck = target.join("flycheck");
    let nested_before = nested.then(|| {
        [&triple, &flycheck].map(|path| {
            copy_tree(&debug, &path.join("debug"));
            fs::copy(target.join("CACHEDIR.TAG"), path.join("CACHEDIR.TAG")).unwrap();
            tree_identity(path)
        })
    });
    let debug_incremental = complete_incremental_dir(&debug);
    let release_incremental = complete_incremental_dir(&release);

    let lock_ids = six_native_lock_ids(&debug, &release);
    let audit = root.join("audit.jsonl");
    let inputs = write_inputs(&root, &workspace, &target, &cargo, &audit);
    let home = private_home(&root);

    let output = run_maintain(&ferun, &cargo, &cargo_home, &inputs, &home);
    // Historical dedupe refuses complete-modern native scope, but reports an
    // untouched no-op for the ambiguous target containing a nested IDE root.
    assert_eq!(output.status.success(), nested, "{output:#?}");
    let summary = default_summary(&output, &home);
    assert_eq!(
        summary["status"],
        if nested { "ok" } else { "refused" },
        "{summary}"
    );
    let report = published_report(&summary, &home);
    let target_report = &report["targets"].as_array().unwrap()[0];

    // Only ordinary GC ignores these nested roots. G4 reclaims both units on
    // the clean target and withholds the group when the census differs.
    let g4_count = if nested { 0 } else { 2 };
    assert_eq!(
        target_report["g4"]["totals"]["evicted"]["items"], g4_count,
        "{target_report:#?}"
    );
    assert_eq!(debug_unit.is_dir(), nested, "{target_report:#?}");
    assert_eq!(release_unit.is_dir(), nested, "{target_report:#?}");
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
        g4_count as usize,
        "{gc_rows:#?}"
    );

    // Nested artifacts are untouched and never locked or audited.
    if let Some(before) = nested_before {
        assert_eq!(before, [&triple, &flycheck].map(|path| tree_identity(path)));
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
    assert_apfs(&root);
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

    // Pause at the package compilation, not Cargo's early rustc probes. The
    // wrapper only waits; the Cargo process itself must own the busy lock.
    let pause = root.join("pause");
    let mut build = start_paused_release_build(&cargo, &cargo_home, &workspace, &pause);
    let lock = release.join(".cargo-lock");
    assert_cargo_holds_lock(&build.0, &lock);
    let before = tree_identity(&target);
    let output = run_maintain(&ferun, &cargo, &cargo_home, &inputs, &home);
    assert!(
        build.0.try_wait().unwrap().is_none(),
        "paused release build completed during maintenance"
    );
    let still_paused = tree_identity(&target);
    assert_eq!(
        still_paused, before,
        "maintenance must leave the whole protected target unchanged while the real build is paused"
    );
    assert_cargo_holds_lock(&build.0, &lock);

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
    let detail = gc["refusal"]["detail"].as_str().unwrap();
    assert!(
        detail.contains("busy") && detail.contains(release.to_str().unwrap()),
        "{detail}"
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
    fs::write(pause.join("release"), b"release").unwrap();
    assert!(
        build.0.wait().unwrap().success(),
        "release compile failed: {}",
        fs::read_to_string(&build.1).unwrap_or_default()
    );
    assert!(
        !lock_is_busy(&lock),
        "release lock must clear when Cargo exits"
    );
}

struct PausedBuild(Child, PathBuf);

impl Drop for PausedBuild {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            // Only our fixture's process group; also release the wrapper on panic.
            unsafe { libc::kill(-(self.0.id() as libc::pid_t), libc::SIGKILL) };
            let _ = self.0.wait();
        }
    }
}

fn start_paused_release_build(
    cargo: &Path,
    cargo_home: &Path,
    workspace: &Path,
    pause: &Path,
) -> PausedBuild {
    fs::create_dir_all(pause).unwrap();
    let wrapper = pause.join("pause-rustc");
    fs::write(
        &wrapper,
        r#"#!/bin/sh
set -eu
for arg do
    if [ "$arg" = src/main.rs ]; then
        : >"$FERUN_G7_PAUSE_DIR/rustc-paused"
        while [ ! -e "$FERUN_G7_PAUSE_DIR/release" ]; do sleep 0.05; done
        break
    fi
done
exec "$@"
"#,
    )
    .unwrap();
    let mut permissions = fs::metadata(&wrapper).unwrap().permissions();
    use std::os::unix::fs::PermissionsExt;
    permissions.set_mode(0o755);
    fs::set_permissions(&wrapper, permissions).unwrap();
    // Force the package compile so the workspace wrapper is reached even
    // though the fixture was built once already.
    fs::write(
        workspace.join("src/main.rs"),
        "fn main() { println!(\"changed release probe\"); }\n",
    )
    .unwrap();
    let log = pause.join("cargo.stderr");
    let mut command = cargo_command(cargo, workspace, cargo_home);
    command
        .args(["build", "--release", "--offline", "--jobs", "1"])
        .env("RUSTC_WRAPPER", &wrapper)
        .env("FERUN_G7_PAUSE_DIR", pause)
        .stdout(Stdio::null())
        .stderr(fs::File::create(&log).unwrap());
    use std::os::unix::process::CommandExt;
    command.process_group(0);
    let child = command
        .spawn()
        .unwrap_or_else(|error| panic!("spawn paused release build: {error}"));
    let mut build = PausedBuild(child, log);
    let deadline = Instant::now() + Duration::from_secs(90);
    while !pause.join("rustc-paused").is_file() {
        assert!(
            Instant::now() < deadline && build.0.try_wait().unwrap().is_none(),
            "release build did not reach package compilation: {}",
            fs::read_to_string(&build.1).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    build
}

fn assert_cargo_holds_lock(cargo: &Child, lock: &Path) {
    // Intersect an exact file with the actual Cargo PID. lsof's exit status
    // proves it has that file open; the independent flock probe proves busy.
    let output = common::command("/usr/sbin/lsof")
        .args(["-a", "-p", &cargo.id().to_string(), "--"])
        .arg(lock)
        .output()
        .expect("inspect live release Cargo descriptors with lsof");
    assert_success(&output, "live Cargo PID must have the release lock open");
    assert!(
        lock_is_busy(lock),
        "live release Cargo did not hold {}",
        lock.display()
    );
    eprintln!(
        "Cargo PID {} release lock independently verified busy:\n{}",
        cargo.id(),
        String::from_utf8_lossy(&output.stdout)
    );
}

fn lock_is_busy(path: &Path) -> bool {
    use std::os::fd::AsRawFd;
    let file = fs::File::open(path).unwrap();
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return false; // The probe's own handle is closed before any maintenance.
    }
    let error = std::io::Error::last_os_error();
    assert_eq!(
        error.kind(),
        std::io::ErrorKind::WouldBlock,
        "{}: {error}",
        path.display()
    );
    true
}

fn assert_apfs(path: &Path) {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    let mut data = std::mem::MaybeUninit::<libc::statfs>::uninit();
    assert_eq!(unsafe { libc::statfs(path.as_ptr(), data.as_mut_ptr()) }, 0);
    let fs_type = unsafe { std::ffi::CStr::from_ptr(data.assume_init_ref().f_fstypename.as_ptr()) };
    assert_eq!(
        fs_type.to_bytes(),
        b"apfs",
        "hosted fixture must be on APFS"
    );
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
    assert_eq!(observed, "1.100.1");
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

/// Independent whole-tree identity, including the root and regular-file bytes.
fn tree_identity(root: &Path) -> Vec<(PathBuf, [u64; 12], blake3::Hash)> {
    type Entry = (PathBuf, [u64; 12], blake3::Hash);
    fn walk(root: &Path, path: &Path, entries: &mut Vec<Entry>) {
        let meta = fs::symlink_metadata(path).unwrap();
        assert!(
            meta.is_file() || meta.is_dir(),
            "unexpected fixture node: {path:?}"
        );
        let contents = if meta.is_file() {
            fs::read(path).unwrap()
        } else {
            Vec::new()
        };
        entries.push((
            path.strip_prefix(root).unwrap().to_path_buf(),
            [
                meta.dev(),
                meta.ino(),
                meta.size(),
                meta.nlink(),
                meta.blocks(),
                meta.mode() as u64,
                meta.uid() as u64,
                meta.gid() as u64,
                meta.mtime() as u64,
                meta.mtime_nsec() as u64,
                meta.ctime() as u64,
                meta.ctime_nsec() as u64,
            ],
            blake3::hash(&contents),
        ));
        if !meta.is_dir() {
            return;
        }
        for entry in fs::read_dir(path).unwrap() {
            walk(root, &entry.unwrap().path(), entries);
        }
    }
    let mut entries = Vec::new();
    walk(root, root, &mut entries);
    entries.sort_by(|a, b| a.0.cmp(&b.0));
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
