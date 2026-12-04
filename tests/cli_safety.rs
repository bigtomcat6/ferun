//! CLI fail-closed regressions for the mutation trial.
//!
//! The v0.1 trial only permits `--apply` against explicitly named direct Cargo
//! target roots (positional paths or explicit config roots). An explicit
//! `--audit` outside those roots is optional; when omitted, the trusted account
//! state path is used. It must refuse implicit "." scans, project directories,
//! untagged directories, missing/invalid explicit audit paths, audit paths
//! inside a target, and every Windows apply before any config load, lock, audit
//! creation, or filesystem mutation.
//!
//! These tests build no Cargo project. They create a synthetic tagged Cargo
//! target inside a disposable temp directory, snapshot it, and prove the refusal
//! left it and its parent listing byte-for-byte untouched.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tempfile::TempDir;

const CACHEDIR_TAG: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

fn ferun_command(cwd: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ferun"));
    command
        .current_dir(cwd)
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_BUILD_DIR")
        .env_remove("CARGO_BUILD_TARGET_DIR")
        .env_remove("CARGO_BUILD_TARGET")
        .env_remove("CARGO_BUILD_RUSTC_WRAPPER")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("FERUN_STATE_DIR")
        .env_remove("XDG_STATE_HOME")
        .env("RUST_BACKTRACE", "1");
    command
}

fn run(command: &mut Command) -> Output {
    command
        .output()
        .unwrap_or_else(|error| panic!("spawn ferun: {error}"))
}

/// A minimal tagged Cargo target layout with a live profile lock.
fn create_tagged_target(parent: &Path, name: &str) -> PathBuf {
    let target = parent.join(name);
    let profile = target.join("debug");
    fs::create_dir_all(profile.join("deps")).expect("create deps");
    fs::write(target.join("CACHEDIR.TAG"), CACHEDIR_TAG).expect("write CACHEDIR.TAG");
    fs::write(profile.join(".cargo-lock"), b"").expect("write profile lock");
    fs::write(profile.join("deps/artifact.rlib"), b"fixture artifact").expect("write artifact");
    target
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Node {
    Dir,
    File(Vec<u8>),
}

/// Every path and regular-file byte under `root`, excluding nothing.
fn snapshot(root: &Path) -> Vec<(PathBuf, Node)> {
    fn walk(root: &Path, path: &Path, out: &mut Vec<(PathBuf, Node)>) {
        for entry in fs::read_dir(path).expect("read fixture tree") {
            let entry = entry.expect("read fixture entry");
            let child = entry.path();
            let relative = child
                .strip_prefix(root)
                .expect("strip fixture root")
                .to_path_buf();
            let metadata = fs::symlink_metadata(&child).expect("stat fixture entry");
            if metadata.is_dir() {
                out.push((relative, Node::Dir));
                walk(root, &child, out);
            } else if metadata.is_file() {
                out.push((
                    relative,
                    Node::File(fs::read(&child).expect("read fixture file")),
                ));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort_by(|left, right| left.0.cmp(&right.0));
    out
}

fn assert_refused_without_writes(output: &Output, context: &str) {
    assert!(
        !output.status.success(),
        "{context} must fail closed, got success\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
    .to_ascii_lowercase();
    assert!(
        combined.contains("audit")
            || combined.contains("root")
            || combined.contains("target")
            || combined.contains("refus")
            || combined.contains("option"),
        "{context} must explain the refusal, output:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn apply_refuses_implicit_scope_audit_and_untagged_roots() {
    let dir = TempDir::new().expect("create temp fixture root");
    let tagged = create_tagged_target(dir.path(), "target");
    let project = dir.path().join("project");
    fs::create_dir_all(&project).expect("create project directory");
    fs::create_dir_all(project.join("target")).expect("create project target");
    fs::write(project.join("Cargo.toml"), b"[package]\nname = \"p\"\n").expect("write manifest");
    let untagged = dir.path().join("untagged");
    fs::create_dir_all(&untagged).expect("create untagged dir");
    let audit = dir.path().join("ferun-cli-audit.jsonl");
    let audit_inside = tagged.join("debug/audit.jsonl");
    let before = snapshot(dir.path());

    let cases: Vec<(&str, Vec<String>)> = vec![
        (
            "gc --apply without roots or --audit",
            vec!["gc".into(), "--json".into(), "--apply".into()],
        ),
        (
            "gc --apply --audit without roots/config",
            vec![
                "gc".into(),
                "--json".into(),
                "--apply".into(),
                "--audit".into(),
                audit.display().to_string(),
            ],
        ),
        (
            "dedupe --apply with a project path",
            vec![
                "dedupe".into(),
                "--json".into(),
                "--apply".into(),
                "--audit".into(),
                audit.display().to_string(),
                project.display().to_string(),
            ],
        ),
        (
            "gc --apply with an untagged directory",
            vec![
                "gc".into(),
                "--json".into(),
                "--apply".into(),
                "--audit".into(),
                audit.display().to_string(),
                untagged.display().to_string(),
            ],
        ),
        (
            "gc --apply with a profile path",
            vec![
                "gc".into(),
                "--json".into(),
                "--apply".into(),
                "--audit".into(),
                audit.display().to_string(),
                tagged.join("debug").display().to_string(),
            ],
        ),
        (
            "dedupe --apply with audit inside target",
            vec![
                "dedupe".into(),
                "--json".into(),
                "--apply".into(),
                "--audit".into(),
                audit_inside.display().to_string(),
                tagged.display().to_string(),
            ],
        ),
        (
            "gc --apply=false",
            vec![
                "gc".into(),
                "--json".into(),
                "--apply=false".into(),
                "--audit".into(),
                audit.display().to_string(),
                tagged.display().to_string(),
            ],
        ),
    ];
    for (context, args) in cases {
        let mut command = ferun_command(dir.path());
        command.args(&args);
        let output = run(&mut command);
        assert_refused_without_writes(&output, context);
        assert!(
            !audit.exists(),
            "{context} must not create an audit log before refusing"
        );
        assert!(
            !audit_inside.exists(),
            "{context} must not create an in-target audit log"
        );
        assert_eq!(
            before,
            snapshot(dir.path()),
            "{context} must leave the entire fixture tree untouched"
        );
    }
}

#[test]
#[cfg(not(windows))]
fn apply_accepts_an_explicit_config_root() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().expect("create temp fixture root");
    let target = create_tagged_target(dir.path(), "target");
    let config = dir.path().join("ferun.toml");
    fs::write(
        &config,
        "roots = [\"target\"]\nidle_days = 3650\nstale_days = 3650\n",
    )
    .expect("write config");
    let audit = dir.path().join("ferun-cli-config-audit.jsonl");
    let mut command = ferun_command(dir.path());
    command.args([
        "gc",
        "--json",
        "--apply",
        "--audit",
        audit.to_str().expect("UTF-8 audit path"),
        "--config",
        config.to_str().expect("UTF-8 config path"),
    ]);
    let output = run(&mut command);
    assert!(
        output.status.success(),
        "explicit config roots pointing at a direct tagged target must be accepted\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("parse gc report: {error}"));
    assert_eq!(report["complete"].as_bool(), Some(true));
    assert!(
        audit.is_file(),
        "an accepted apply with an explicit audit path must create it"
    );
    assert!(
        !audit.starts_with(&target),
        "audit must remain outside the target"
    );
    assert_eq!(
        fs::metadata(&audit)
            .expect("stat audit")
            .permissions()
            .mode()
            & 0o777,
        0o600,
        "audit file must be private to the current user"
    );
    assert!(
        target.join("debug/.cargo-lock").is_file(),
        "the target fixture must remain intact"
    );
}

#[cfg(windows)]
#[test]
fn windows_apply_refuses_before_any_write() {
    let dir = TempDir::new().expect("create temp fixture root");
    let target = create_tagged_target(dir.path(), "target");
    let audit = dir.path().join("ferun-cli-windows-audit.jsonl");
    let before = snapshot(dir.path());

    for command in ["gc", "dedupe"] {
        let mut invocation = ferun_command(dir.path());
        invocation.args([
            command,
            "--json",
            "--apply",
            "--audit",
            audit.to_str().expect("UTF-8 audit path"),
            target.to_str().expect("UTF-8 target root"),
        ]);
        let output = run(&mut invocation);
        assert!(
            !output.status.success(),
            "{command} --apply must be refused on Windows\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("--apply is unavailable on Windows")
                && stderr.to_ascii_lowercase().contains("no filesystem change"),
            "Windows refusal must explain the fail-closed boundary:\n{stderr}"
        );
        assert!(
            !audit.exists(),
            "Windows refusal must happen before audit creation"
        );
        assert_eq!(
            before,
            snapshot(dir.path()),
            "Windows refusal must leave the fixture tree untouched"
        );
    }
    eprintln!(
        "SKIP E2E WINDOWS APPLY ASSERTIONS: the CLI trial refuses apply pending \
         audited-handle privacy. Native ReFS block-clone positive and NTFS negative \
         backend tests remain in src/clone_backend/windows.rs and are not replaced by this CLI test."
    );
}

#[test]
fn du_is_still_read_only_and_accepts_project_scope() {
    let dir = TempDir::new().expect("create temp fixture root");
    let project = dir.path().join("project");
    fs::create_dir_all(project.join("target/debug/deps")).expect("create project target");
    fs::write(project.join("Cargo.toml"), b"[package]\nname = \"p\"\n").expect("write manifest");
    fs::write(project.join("target/CACHEDIR.TAG"), CACHEDIR_TAG).expect("write tag");
    fs::write(project.join("target/debug/.cargo-lock"), b"").expect("write lock");
    fs::write(project.join("target/debug/deps/libp.rlib"), b"artifact").expect("write artifact");
    let before = snapshot(dir.path());
    let mut command = ferun_command(dir.path());
    command.args([
        "du",
        "--json",
        project.to_str().expect("UTF-8 project path"),
    ]);
    let output = run(&mut command);
    assert!(
        output.status.success(),
        "read-only du must still accept a project path\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(before, snapshot(dir.path()), "du must not write any state");
}
