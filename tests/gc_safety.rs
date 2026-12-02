//! GC safety regressions for healthy Cargo output.
//!
//! These tests are deliberately independent of the broad build-space fixture:
//! they build a tiny disposable Cargo project (A/B/A feature toggling) or a
//! synthetic modern Cargo layout, then require `ferun gc --apply` to keep every
//! healthy artifact. A candidate may be reported with its uncertainty, but it
//! must not be planned or claimed as evicted.
//!
//! On Windows the CLI trial refuses all `--apply` operations before any write
//! pending audited-handle privacy, so the e2e apply cases here are Unix-only and
//! a single explicit Windows test records that limitation. Native ReFS/NTFS
//! backend coverage remains in `src/clone_backend/windows.rs`.
#![cfg_attr(windows, allow(dead_code))]

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Stdio;
use std::process::{Command, Output};
#[cfg(not(windows))]
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;
use std::time::SystemTime;

use tempfile::TempDir;

const CACHEDIR_TAG: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

fn cargo_program() -> PathBuf {
    env::var_os("CARGO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("cargo"))
}

fn cargo(dir: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let mut command = Command::new(cargo_program());
    command
        .args(args)
        .current_dir(dir)
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_BUILD_DIR")
        .env_remove("CARGO_BUILD_TARGET_DIR")
        .env_remove("CARGO_BUILD_TARGET")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("CARGO_BUILD_RUSTC_WRAPPER")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("CARGO_INCREMENTAL")
        .env("RUSTC_WRAPPER", "")
        .env("RUSTC_WORKSPACE_WRAPPER", "")
        .env("CARGO_INCREMENTAL", "0")
        .env("CARGO_NET_OFFLINE", "true")
        .env("RUST_BACKTRACE", "1");
    for (key, value) in extra_env {
        command.env(key, value);
    }
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("spawn cargo {}: {error}", args.join(" ")));
    assert!(
        output.status.success(),
        "cargo {} failed with {}\nstdout:\n{}\nstderr:\n{}",
        args.join(" "),
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn cargo_build(dir: &Path, args: &[&str]) -> String {
    let output = cargo(dir, args, &[]);
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[cfg(unix)]
fn cargo_build_extra(dir: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> String {
    let output = cargo(dir, args, extra_env);
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn create_ab_project(dir: &Path) {
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("Cargo.toml"),
        r#"[package]
name = "gc-aba"
version = "0.1.0"
edition = "2024"

[features]
default = ["a"]
a = []
b = []
"#,
    )
    .unwrap();
    fs::write(
        dir.join("src/lib.rs"),
        r#"pub fn selected() -> &'static str {
    #[cfg(feature = "a")]
    {
        "a"
    }
    #[cfg(all(feature = "b", not(feature = "a")))]
    {
        "b"
    }
}
"#,
    )
    .unwrap();
}

fn write_gc_config(root: &Path, idle_days: u64) -> PathBuf {
    let config = root.join("ferun-gc.toml");
    fs::write(
        &config,
        format!("idle_days = {idle_days}\nstale_days = 3650\n"),
    )
    .unwrap();
    config
}

fn ferun_gc_apply(root: &Path, target: &Path) -> Value {
    ferun_gc_apply_with_idle(root, target, 0)
}

fn ferun_gc_apply_with_idle(root: &Path, target: &Path, idle_days: u64) -> Value {
    // The product canonicalizes roots; the tempdir spelling on macOS can be
    // `/var/...` while the canonical path is `/private/var/...`. Compare and
    // drive it with the canonical spelling so audit/provenance assertions are
    // not defeated by an alias.
    let root = fs::canonicalize(root).unwrap_or_else(|error| panic!("canonicalize root: {error}"));
    let target =
        fs::canonicalize(target).unwrap_or_else(|error| panic!("canonicalize target: {error}"));
    let config = write_gc_config(&root, idle_days);
    let audit = root.join("gc-audit.jsonl");
    assert!(
        !audit.starts_with(&target),
        "test audit path must stay outside the managed target"
    );
    let output = ferun_command(&root)
        .args(["gc", "--json", "--apply", "--audit"])
        .arg(&audit)
        .arg("--config")
        .arg(&config)
        .arg(&target)
        .output()
        .unwrap_or_else(|error| panic!("spawn ferun gc: {error}"));
    assert!(
        output.status.success(),
        "ferun gc --apply failed with {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "ferun gc did not emit parseable JSON: {error}\nstdout:\n{}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

/// Ferun child used by the synthetic GC safety fixtures. Inherited Cargo
/// directory overrides are cleared so the product can never be redirected
/// outside the disposable tree, and state defaults stay inside it.
fn ferun_command(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ferun"));
    command
        .current_dir(root)
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_BUILD_DIR")
        .env_remove("CARGO_BUILD_TARGET_DIR")
        .env_remove("CARGO_BUILD_TARGET")
        .env_remove("CARGO_BUILD_RUSTC_WRAPPER")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env("RUST_BACKTRACE", "1");
    command
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Node {
    Dir,
    File(Vec<u8>),
}

/// Snapshot every path and regular-file byte under a disposable target.
fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, Node> {
    let mut result = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        for entry in fs::read_dir(&path).unwrap() {
            let entry = entry.unwrap();
            let child = entry.path();
            let metadata = fs::symlink_metadata(&child).unwrap();
            let relative = child.strip_prefix(root).unwrap().to_path_buf();
            if metadata.file_type().is_symlink() {
                result.insert(relative, Node::File(b"symlink".to_vec()));
                continue;
            }
            if metadata.is_dir() {
                result.insert(relative, Node::Dir);
                stack.push(child);
            } else if metadata.is_file() {
                result.insert(relative, Node::File(fs::read(&child).unwrap()));
            }
        }
    }
    result
}

fn fingerprint_dirs(target: &Path) -> BTreeSet<PathBuf> {
    let root = target.join("debug/.fingerprint");
    fs::read_dir(&root)
        .unwrap()
        .flatten()
        .filter(|entry| entry.path().is_dir())
        .map(|entry| entry.path())
        .collect()
}

fn assert_no_evictions(report: &Value) {
    assert_eq!(
        report["totals"]["evicted"]["items"].as_u64(),
        Some(0),
        "healthy units must never be claimed as evicted:\n{}",
        serde_json::to_string_pretty(report).unwrap()
    );
    assert_eq!(
        report["totals"]["planned"]["items"].as_u64(),
        Some(0),
        "no healthy unit should be planned for deletion:\n{}",
        serde_json::to_string_pretty(report).unwrap()
    );
}

fn item_for<'a>(report: &'a Value, path: &Path) -> &'a Value {
    report["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| {
            item["path"]
                .as_str()
                .map(|candidate| same_path(Path::new(candidate), path))
                .unwrap_or(false)
        })
        .unwrap_or_else(|| {
            panic!(
                "report has no item for {}:\n{}",
                path.display(),
                serde_json::to_string_pretty(report).unwrap()
            )
        })
}

/// Compare a report path with a test path across the macOS `/var` ->
/// `/private/var` alias and other canonicalization differences. The product
/// reports canonical paths; fixture paths may be created under the alias.
fn same_path(left: &Path, right: &Path) -> bool {
    if left == right {
        return true;
    }
    let normalize = |path: &Path| {
        path.to_string_lossy()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_owned()
    };
    if normalize(left) == normalize(right) {
        return true;
    }
    match (fs::canonicalize(left), fs::canonicalize(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

fn set_mtime(path: &Path, time: SystemTime) {
    if fs::symlink_metadata(path)
        .map(|metadata| metadata.is_dir())
        .unwrap_or(false)
    {
        for entry in fs::read_dir(path).unwrap() {
            set_mtime(&entry.unwrap().path(), time);
        }
    }
    let file = fs::OpenOptions::new().read(true).open(path).unwrap();
    file.set_times(fs::FileTimes::new().set_modified(time))
        .unwrap();
}

#[cfg(not(windows))]
#[test]
fn real_cargo_ab_a_keeps_healthy_legacy_units_and_loose_objects() {
    let dir = TempDir::new().unwrap();
    let project = dir.path().join("project");
    create_ab_project(&project);

    cargo_build(&project, &["build", "--offline"]);
    let a_fingerprints = fingerprint_dirs(&project.join("target"));
    cargo_build(&project, &["build", "--offline", "--features", "b"]);
    let b_fingerprints = fingerprint_dirs(&project.join("target"))
        .difference(&a_fingerprints)
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(
        b_fingerprints.len(),
        1,
        "expected exactly one new legacy unit for feature b, found {b_fingerprints:?}"
    );
    let b_fingerprint = b_fingerprints[0].clone();
    let b_hash = b_fingerprint
        .file_name()
        .unwrap()
        .to_string_lossy()
        .rsplit_once('-')
        .map(|(_, hash)| hash.to_owned())
        .expect("legacy fingerprint directory has a hash suffix");
    let b_rlib = project
        .join("target/debug/deps")
        .join(format!("libgc_aba-{b_hash}.rlib"));

    // Finish on feature a. Feature b's unit is older but remains healthy and
    // must stay usable for an alternate feature selection.
    cargo_build(&project, &["build", "--offline"]);

    let target = project.join("target");
    let before = snapshot_tree(&target);
    let report = ferun_gc_apply(dir.path(), &target);
    let after = snapshot_tree(&target);
    assert_eq!(
        before, after,
        "gc --apply must not remove or replace any healthy A/B/A artifact"
    );
    assert!(
        b_fingerprint.is_dir(),
        "the older feature-b fingerprint unit must remain: {}",
        b_fingerprint.display()
    );
    assert!(
        b_rlib.is_file(),
        "the older feature-b rlib must remain: {}",
        b_rlib.display()
    );
    assert_no_evictions(&report);

    let b = cargo_build(&project, &["build", "--offline", "--features", "b"]);
    assert!(
        !b.lines()
            .any(|line| line.trim_start().starts_with("Compiling ")),
        "feature b must still be warm after gc; stderr:\n{b}"
    );
    let a = cargo_build(&project, &["build", "--offline"]);
    assert!(
        !a.lines()
            .any(|line| line.trim_start().starts_with("Compiling ")),
        "feature a must still be warm after gc; stderr:\n{a}"
    );
}

#[cfg(not(windows))]
#[test]
fn modern_old_unit_is_reported_but_never_evicted() {
    let dir = TempDir::new().unwrap();
    let target = dir.path().join("target");
    let profile = target.join("debug");
    let old_hash = "0123456789abcdef";
    let new_hash = "fedcba9876543210";
    let old_dir = profile.join("build/pkg").join(old_hash);
    let new_dir = profile.join("build/pkg").join(new_hash);
    fs::create_dir_all(old_dir.join("fingerprint")).unwrap();
    fs::create_dir_all(new_dir.join("fingerprint")).unwrap();
    fs::write(target.join("CACHEDIR.TAG"), CACHEDIR_TAG).unwrap();
    // Cargo 1.100+ co-located layout: `.cargo-build-lock`, `.cargo-lock`, and
    // `.cargo-artifact-lock` are all present. A subset is ambiguous/split
    // evidence the product correctly refuses to lock.
    fs::write(profile.join(".cargo-build-lock"), b"").unwrap();
    fs::write(profile.join(".cargo-lock"), b"").unwrap();
    fs::write(profile.join(".cargo-artifact-lock"), b"").unwrap();
    fs::write(old_dir.join("fingerprint/lib-pkg"), old_hash.as_bytes()).unwrap();
    fs::write(new_dir.join("fingerprint/lib-pkg"), new_hash.as_bytes()).unwrap();
    fs::write(old_dir.join("fingerprint/lib-pkg.json"), br#"{"deps":[]}"#).unwrap();
    fs::write(new_dir.join("fingerprint/lib-pkg.json"), br#"{"deps":[]}"#).unwrap();
    let old = SystemTime::now() - Duration::from_secs(40 * 24 * 60 * 60);
    set_mtime(&old_dir, old);

    let report = ferun_gc_apply(dir.path(), &target);
    assert!(
        old_dir.is_dir(),
        "a healthy modern unit with no fingerprint edge is not proven dead"
    );
    assert!(new_dir.is_dir(), "the newer modern unit must remain");
    assert_no_evictions(&report);
    let item = item_for(&report, &old_dir);
    assert_eq!(
        item["status"].as_str(),
        Some("report-only"),
        "modern candidate must be report-only:\n{}",
        serde_json::to_string_pretty(&item).unwrap()
    );
    assert_eq!(item["action"].as_str(), Some("evict-modern-unit"));
    let reason = item["reason"].as_str().unwrap_or_default();
    assert!(
        reason.contains("not proof") || reason.contains("uncertain") || reason.contains("no proof"),
        "report must state the uncertainty, not claim safety: {reason}"
    );
}

#[cfg(unix)]
#[test]
fn real_kill_during_quarantine_rename_recovers_without_replaying_source_move() {
    let dir = TempDir::new().unwrap();
    let project = dir.path().join("project");
    create_ab_project(&project);
    cargo_build_extra(
        &project,
        &["build", "--offline"],
        &[("CARGO_INCREMENTAL", "1")],
    );
    let target = project.join("target");
    let profile = target.join("debug");
    let incremental_root = profile.join("incremental");
    let candidate = fs::read_dir(&incremental_root)
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .find(|path| {
            path.is_dir()
                && fs::read_dir(path).is_ok_and(|entries| {
                    entries.flatten().any(|entry| {
                        entry
                            .file_name()
                            .to_str()
                            .is_some_and(|name| name.starts_with("s-"))
                            && entry.path().is_dir()
                    })
                })
        })
        .expect("fixture must produce an incremental cache directory");
    let stress = candidate.join("ferun-kill-stress");
    fs::create_dir_all(&stress).unwrap();
    for index in 0..8_000 {
        fs::write(stress.join(format!("{index:05}")), b"kill-window").unwrap();
    }
    let old = SystemTime::now() - Duration::from_secs(40 * 24 * 60 * 60);
    set_mtime(&candidate, old);

    let config = write_gc_config(dir.path(), 0);
    let audit = dir.path().join("gc-kill-audit.jsonl");
    let stdout_path = dir.path().join("kill.stdout");
    let stderr_path = dir.path().join("kill.stderr");
    let stdout = fs::File::create(&stdout_path).unwrap();
    let stderr = fs::File::create(&stderr_path).unwrap();
    let mut child = ferun_command(dir.path())
        .args(["gc", "--json", "--apply", "--audit"])
        .arg(&audit)
        .arg("--config")
        .arg(&config)
        .arg(&target)
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr))
        .spawn()
        .expect("spawn ferun gc for kill probe");

    let deadline = Instant::now() + Duration::from_secs(60);
    let mut captured = None;
    while Instant::now() < deadline {
        if let Ok(entries) = fs::read_dir(profile.join(".ferun-quarantine")) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.join("manifest.json").is_file() && path.join("payload").is_dir() {
                    captured = Some(path);
                    break;
                }
            }
        }
        if captured.is_some() {
            break;
        }
        if child.try_wait().unwrap().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let Some(entry) = captured else {
        let _ = child.kill();
        let _ = child.wait();
        panic!(
            "did not observe a quarantine payload before gc finished\nstdout:\n{}\nstderr:\n{}",
            fs::read_to_string(&stdout_path).unwrap_or_default(),
            fs::read_to_string(&stderr_path).unwrap_or_default()
        );
    };

    // Freeze the process while the payload is still visible, then SIGKILL it.
    // The manifest is already durable at this point.
    unsafe {
        libc::kill(child.id() as i32, libc::SIGSTOP);
    }
    std::thread::sleep(Duration::from_millis(50));
    let payload_was_present = entry.join("payload").is_dir();
    if payload_was_present {
        // Force the recovery path to treat the payload as altered; it must be
        // retained rather than removed or moved back.
        fs::write(entry.join("payload").join("rewritten"), b"not ferun owned").unwrap();
    }
    unsafe {
        libc::kill(child.id() as i32, libc::SIGKILL);
    }
    let _ = child.wait();
    assert!(
        entry.join("manifest.json").is_file(),
        "SIGKILL must leave the durable manifest for recovery"
    );

    // Cargo may rebuild at the original path before recovery runs. Recovery
    // must never move a quarantine payload back over this rebuilt path.
    let _ = cargo_build_extra(
        &project,
        &["build", "--offline"],
        &[("CARGO_INCREMENTAL", "1")],
    );
    if !candidate.exists() {
        fs::create_dir_all(&candidate).unwrap();
    }
    fs::write(candidate.join("rebuilt"), b"cargo rebuilt").unwrap();

    // Capture real fresh source outputs Cargo rebuilt before recovery. The
    // guard must leave these live artifacts exactly as Cargo wrote them.
    let rebuilt_before = {
        let deps = profile.join("deps");
        let mut paths = fs::read_dir(&deps)
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "rlib")
            })
            .collect::<Vec<_>>();
        paths.sort();
        assert!(
            !paths.is_empty(),
            "Cargo rebuild after the kill must leave fresh rlib outputs"
        );
        paths
            .into_iter()
            .map(|path| {
                let bytes = fs::read(&path).unwrap();
                let modified = fs::metadata(&path).unwrap().modified().unwrap();
                (path, bytes, modified)
            })
            .collect::<Vec<_>>()
    };

    let report = ferun_gc_apply_with_idle(dir.path(), &target, 3650);
    assert!(
        candidate.join("rebuilt").is_file(),
        "recovery must not replay a source-path move over Cargo's rebuilt path"
    );
    // No `if exists` loophole: the settled guard always retains and diagnoses
    // a preexisting (pre-run) quarantine, so the entry must still be there.
    assert!(
        entry.is_dir(),
        "a preexisting quarantine created by a killed earlier process must be retained"
    );
    assert!(
        entry.join("manifest.json").is_file(),
        "the retained quarantine must keep its durable manifest"
    );
    let item = item_for(&report, &entry);
    assert_eq!(
        item["status"].as_str(),
        Some("report-only"),
        "a preexisting post-kill quarantine must be report-only, not deleted:\\n{}",
        serde_json::to_string_pretty(&item).unwrap()
    );
    assert_eq!(item["action"].as_str(), Some("cleanup-quarantine"));
    let reason = item["reason"]
        .as_str()
        .unwrap_or_default()
        .to_ascii_lowercase();
    assert!(
        reason.contains("preexisting") || reason.contains("quarantine"),
        "report must explain why the entry was retained: {reason}"
    );
    if payload_was_present {
        assert!(
            entry.join("payload").join("rewritten").is_file(),
            "an altered quarantine payload must be retained for inspection"
        );
    }
    assert_no_evictions(&report);

    // Actual fresh Cargo outputs must be byte- and mtime-identical after the
    // guarded pass; a retained quarantine must not cost live build data.
    for (path, bytes, modified) in &rebuilt_before {
        assert!(
            path.is_file(),
            "fresh Cargo output {} disappeared during guarded recovery",
            path.display()
        );
        assert_eq!(
            &fs::read(path).unwrap(),
            bytes,
            "fresh Cargo output {} was rewritten during guarded recovery",
            path.display()
        );
        assert_eq!(
            fs::metadata(path).unwrap().modified().unwrap(),
            *modified,
            "fresh Cargo output {} mtime changed during guarded recovery",
            path.display()
        );
    }
    let warm = cargo_build_extra(
        &project,
        &["build", "--offline"],
        &[("CARGO_INCREMENTAL", "1")],
    );
    assert!(
        !warm
            .lines()
            .any(|line| line.trim_start().starts_with("Compiling ")),
        "Cargo must stay warm after guarded recovery; stderr:\n{warm}"
    );
}

#[cfg(not(windows))]
#[cfg(windows)]
#[test]
fn windows_gc_apply_assertions_are_refused_by_the_cli_trial() {
    // The native ReFS/NTFS backend tests live in src/clone_backend/windows.rs and are
    // not replaced here. The synthetic GC safety fixtures above intentionally
    // drive `ferun gc --apply`; the CLI trial refuses every Windows apply before
    // any write, so those e2e assertions cannot run here. tests/cli_safety.rs
    // asserts that fail-closed refusal explicitly.
    eprintln!(
        "SKIP E2E WINDOWS GC APPLY ASSERTIONS: `ferun gc --apply` is refused before any          write pending audited-handle privacy; native ReFS block-clone positive and NTFS          negative backend tests remain in src/clone_backend/windows.rs."
    );
}

#[test]
fn caller_created_quarantine_lookalike_is_never_deleted() {
    let dir = TempDir::new().unwrap();
    let target = dir.path().join("target");
    let profile = target.join("debug");
    fs::create_dir_all(profile.join("deps")).unwrap();
    fs::write(target.join("CACHEDIR.TAG"), CACHEDIR_TAG).unwrap();
    fs::write(profile.join(".cargo-lock"), b"").unwrap();
    let lookalike = profile.join(".ferun-quarantine/ferun-caller-1");
    fs::create_dir_all(&lookalike).unwrap();
    fs::write(lookalike.join("caller-data"), b"not ferun owned").unwrap();

    let report = ferun_gc_apply(dir.path(), &target);
    assert!(
        lookalike.join("caller-data").is_file(),
        "prefix-only quarantine cleanup must not delete a caller-created lookalike"
    );
    assert_no_evictions(&report);
    let item = item_for(&report, &lookalike);
    assert_eq!(item["status"].as_str(), Some("report-only"));
    assert_eq!(item["action"].as_str(), Some("cleanup-quarantine"));
}
