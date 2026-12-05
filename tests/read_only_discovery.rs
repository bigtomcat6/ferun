//! Explicit ancestor discovery for the read-only CLI surface.
//!
//! `ferun du`, `gc` preview, and `dedupe` preview may start from an explicit
//! ancestor path (a workspace root or a directory containing several projects).
//! The inventory seam expands that path to every Cargo-tagged target below it.
//! The commands stay strictly read-only: no audit log, state directory, lock,
//! or project file may appear. Mutation must not inherit this discovery: the
//! same ancestor path is still refused by `--apply` because it is not a direct,
//! already-tagged Cargo target root.
//!
//! The main fixture uses real Cargo builds in a disposable directory, with an
//! isolated `CARGO_HOME` and every inherited Cargo override removed. No global
//! Cargo, rustup, or project setting is read or written.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tempfile::TempDir;

const CACHEDIR_TAG: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

/// Environment variables that could redirect a nested build elsewhere. They are
/// removed from both Cargo and Ferun child processes; the test owns all state.
const UNTRUSTED_ENV: &[&str] = &[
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
    "FERUN_STATE_DIR",
    "XDG_STATE_HOME",
];

fn sanitized_env(command: &mut Command) {
    for key in UNTRUSTED_ENV {
        command.env_remove(key);
    }
    command.env("RUST_BACKTRACE", "1");
    command.env("NO_COLOR", "1");
    command.env("TERM", "dumb");
}

fn ferun_command(cwd: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ferun"));
    command.current_dir(cwd);
    sanitized_env(&mut command);
    command
}

fn run(command: &mut Command, context: &str) -> Output {
    command
        .output()
        .unwrap_or_else(|error| panic!("spawn {context}: {error}"))
}

fn run_json(command: &mut Command, context: &str) -> serde_json::Value {
    let output = run(command, context);
    assert!(
        output.status.success(),
        "{context} must succeed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "{context} did not emit parseable JSON: {error}\nstdout:\n{}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Node {
    Dir,
    File(Vec<u8>),
}

/// Every path and regular-file byte below `root`, without following links.
fn snapshot(root: &Path) -> Vec<(PathBuf, Node)> {
    fn walk(root: &Path, path: &Path, out: &mut Vec<(PathBuf, Node)>) {
        for entry in fs::read_dir(path)
            .unwrap_or_else(|error| panic!("read fixture tree {}: {error}", path.display()))
        {
            let entry = entry.unwrap_or_else(|error| panic!("read fixture entry: {error}"));
            let child = entry.path();
            let relative = child
                .strip_prefix(root)
                .unwrap_or_else(|_| panic!("strip fixture root {}", root.display()))
                .to_path_buf();
            let metadata = fs::symlink_metadata(&child)
                .unwrap_or_else(|error| panic!("stat fixture entry {}: {error}", child.display()));
            if metadata.file_type().is_symlink() {
                continue;
            }
            if metadata.is_dir() {
                out.push((relative, Node::Dir));
                walk(root, &child, out);
            } else if metadata.is_file() {
                out.push((
                    relative,
                    Node::File(fs::read(&child).unwrap_or_else(|error| {
                        panic!("read fixture file {}: {error}", child.display())
                    })),
                ));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort_by(|left, right| left.0.cmp(&right.0));
    out
}

fn cargo_program() -> PathBuf {
    env::var_os("CARGO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("cargo"))
}

fn build_package(manifest: &Path, cargo_home: &Path) {
    let mut command = Command::new(cargo_program());
    command
        .args(["build", "--offline", "--quiet", "--manifest-path"])
        .arg(manifest)
        .current_dir(manifest.parent().expect("package manifest parent"))
        .env("CARGO_HOME", cargo_home)
        .env("CARGO_NET_OFFLINE", "true")
        .env("CARGO_TERM_COLOR", "never");
    sanitized_env(&mut command);
    let output = run(&mut command, "cargo build");
    assert!(
        output.status.success(),
        "cargo build {} must succeed\nstdout:\n{}\nstderr:\n{}",
        manifest.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn write_package(directory: &Path, name: &str, with_workspace_table: bool) {
    fs::create_dir_all(directory.join("src"))
        .unwrap_or_else(|error| panic!("create {}: {error}", directory.display()));
    let mut manifest =
        format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n");
    if with_workspace_table {
        manifest.push_str("\n[workspace]\n");
    }
    fs::write(directory.join("Cargo.toml"), manifest)
        .unwrap_or_else(|error| panic!("write manifest for {name}: {error}"));
    fs::write(directory.join("src/main.rs"), "fn main() {}\n")
        .unwrap_or_else(|error| panic!("write source for {name}: {error}"));
}

/// A disposable ancestor directory with a real top-level Cargo target and a
/// separate real nested Cargo target.
struct RealFixture {
    dir: TempDir,
    workspace: PathBuf,
    outer_target: PathBuf,
    nested_target: PathBuf,
    cwd: PathBuf,
    audit: PathBuf,
    cargo_home: PathBuf,
}

impl RealFixture {
    fn new() -> Self {
        let dir = TempDir::new().expect("create disposable fixture root");
        let workspace = dir.path().join("workspace");
        let cargo_home = dir.path().join("cargo-home");
        let cwd = dir.path().join("cwd");
        let audit_dir = dir.path().join("audit");
        for path in [&cargo_home, &cwd, &audit_dir] {
            fs::create_dir_all(path)
                .unwrap_or_else(|error| panic!("create {}: {error}", path.display()));
        }

        write_package(&workspace, "outer-fixture", false);
        let nested = workspace.join("nested");
        write_package(&nested, "nested-fixture", true);

        build_package(&workspace.join("Cargo.toml"), &cargo_home);
        build_package(&nested.join("Cargo.toml"), &cargo_home);

        let outer_target = workspace.join("target");
        let nested_target = nested.join("target");
        for target in [&outer_target, &nested_target] {
            let tag = fs::read(target.join("CACHEDIR.TAG")).unwrap_or_else(|error| {
                panic!(
                    "real Cargo target {} has no CACHEDIR.TAG: {error}",
                    target.display()
                )
            });
            assert!(
                tag.starts_with(CACHEDIR_TAG),
                "real Cargo target {} does not carry Cargo's exact cache signature",
                target.display()
            );
        }

        Self {
            dir,
            workspace,
            outer_target,
            nested_target,
            cwd,
            audit: audit_dir.join("apply.jsonl"),
            cargo_home,
        }
    }

    fn canonical(&self, path: &Path) -> PathBuf {
        fs::canonicalize(path)
            .unwrap_or_else(|error| panic!("canonicalize {}: {error}", path.display()))
    }

    fn expected_targets(&self) -> BTreeSet<PathBuf> {
        [
            self.canonical(&self.outer_target),
            self.canonical(&self.nested_target),
        ]
        .into_iter()
        .collect()
    }
}

/// The report `roots` array, canonicalized for platform alias-insensitive
/// comparison.
fn report_roots(report: &serde_json::Value) -> BTreeSet<PathBuf> {
    report
        .get("roots")
        .and_then(serde_json::Value::as_array)
        .unwrap_or_else(|| panic!("report has no roots array: {report}"))
        .iter()
        .map(|value| {
            let path = value
                .as_str()
                .unwrap_or_else(|| panic!("non-string root in report: {value}"));
            fs::canonicalize(path)
                .unwrap_or_else(|error| panic!("canonicalize reported root {path}: {error}"))
        })
        .collect()
}

fn assert_dry_run(report: &serde_json::Value, command: &str) {
    assert_eq!(
        report.get("command").and_then(serde_json::Value::as_str),
        Some(command),
        "{report}"
    );
    assert_eq!(
        report.get("mode").and_then(serde_json::Value::as_str),
        Some("dry-run"),
        "{command} preview must stay a dry-run:\n{report}"
    );
    assert_eq!(
        report.get("complete").and_then(serde_json::Value::as_bool),
        Some(true),
        "{command} preview must be complete:\n{report}"
    );
    for counter in ["evicted", "reclaimed", "failed"] {
        assert_eq!(
            report
                .get("totals")
                .and_then(|totals| totals.get(counter))
                .and_then(|bucket| bucket.get("items"))
                .and_then(serde_json::Value::as_u64),
            Some(0),
            "{command} preview must not report {counter} work:\n{report}"
        );
    }
}

#[test]
fn explicit_ancestor_reaches_nested_real_cargo_targets_read_only() {
    let fixture = RealFixture::new();
    let before = snapshot(fixture.dir.path());

    for command in ["du", "gc", "dedupe"] {
        let mut invocation = ferun_command(&fixture.cwd);
        invocation.args([command, "--json", fixture.workspace.to_str().unwrap()]);
        let report = run_json(&mut invocation, command);
        assert_eq!(
            report.get("schema").and_then(serde_json::Value::as_str),
            Some("ferun.report/v1"),
            "{report}"
        );
        assert_eq!(
            report_roots(&report),
            fixture.expected_targets(),
            "{command} over an explicit ancestor must expose both real Cargo targets:\n{report}"
        );
        assert!(
            report_roots(&report).contains(&fixture.canonical(&fixture.nested_target)),
            "{command} dropped the nested real Cargo target:\n{report}"
        );
        if command != "du" {
            assert_dry_run(&report, command);
        }
    }

    // A real `du` reports artifacts from both trees.
    let mut invocation = ferun_command(&fixture.cwd);
    invocation.args(["du", "--json", fixture.workspace.to_str().unwrap()]);
    let du = run_json(&mut invocation, "du files");
    let files = du
        .get("files")
        .and_then(serde_json::Value::as_array)
        .unwrap_or_else(|| panic!("du report has no files: {du}"));
    assert!(
        files.iter().any(|file| {
            file.get("layout")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|layout| {
                    fs::canonicalize(layout)
                        .map(|path| path == fixture.canonical(&fixture.nested_target))
                        .unwrap_or(false)
                })
        }),
        "du did not attribute a file to the nested real target:\n{du}"
    );

    assert!(
        !fixture.audit.exists(),
        "read-only previews must never create the audit destination"
    );
    assert_eq!(
        before,
        snapshot(fixture.dir.path()),
        "du/gc/dedupe previews must not write any audit, state, lock, or project file"
    );

    // Mutation must not inherit ancestor discovery. The same path is still
    // refused because it is not a direct Cargo target root, and no audit file
    // or project change may appear.
    let mut invocation = ferun_command(&fixture.cwd);
    invocation.args([
        "gc",
        "--json",
        "--apply",
        "--audit",
        fixture.audit.to_str().unwrap(),
        fixture.workspace.to_str().unwrap(),
    ]);
    let output = run(&mut invocation, "gc apply over ancestor");
    assert!(
        !output.status.success(),
        "gc --apply over an ancestor must fail closed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !fixture.audit.exists(),
        "a refused apply over an ancestor must not create the audit log"
    );
    assert_eq!(
        before,
        snapshot(fixture.dir.path()),
        "a refused apply over an ancestor must not mutate the preview targets"
    );

    // The implicit no-argument default keeps its top-level contract: only the
    // workspace's own `target/` is considered, not the nested project target.
    let mut invocation = ferun_command(&fixture.workspace);
    invocation.args(["du", "--json"]);
    let implicit = run_json(&mut invocation, "implicit default du");
    let implicit_roots = report_roots(&implicit);
    assert!(
        implicit_roots.contains(&fixture.canonical(&fixture.outer_target)),
        "the implicit default must still find ./target:\n{implicit}"
    );
    assert!(
        !implicit_roots.contains(&fixture.canonical(&fixture.nested_target)),
        "the implicit default must not recursively scan the current directory:\n{implicit}"
    );
    assert_eq!(
        before,
        snapshot(fixture.dir.path()),
        "the implicit default preview must remain read-only"
    );

    // The isolated Cargo home is never touched after the baseline; keep it
    // referenced so the fixture layout remains self-documenting.
    assert!(fixture.cargo_home.is_dir());
    let _ = &fixture.dir;
}

#[test]
fn config_declared_ancestor_root_discovers_but_apply_stays_refused() {
    let fixture = RealFixture::new();
    let config = fixture.dir.path().join("ferun.toml");
    let workspace_literal = fixture
        .workspace
        .to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    fs::write(
        &config,
        format!("roots = [\"{workspace_literal}\"]\nidle_days = 0\nstale_days = 3650\n"),
    )
    .expect("write config");
    let before = snapshot(fixture.dir.path());

    let mut invocation = ferun_command(&fixture.cwd);
    invocation.args(["du", "--json", "--config", config.to_str().unwrap()]);
    let report = run_json(&mut invocation, "config ancestor du");
    assert_eq!(
        report_roots(&report),
        fixture.expected_targets(),
        "a config-declared ancestor root must expose nested real targets:\n{report}"
    );

    let mut invocation = ferun_command(&fixture.cwd);
    invocation.args([
        "dedupe",
        "--json",
        "--apply",
        "--audit",
        fixture.audit.to_str().unwrap(),
        "--config",
        config.to_str().unwrap(),
    ]);
    let output = run(&mut invocation, "config ancestor dedupe apply");
    assert!(
        !output.status.success(),
        "dedupe --apply must not expand a config ancestor root\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !fixture.audit.exists(),
        "a refused config apply must not create the audit log"
    );
    assert_eq!(
        before,
        snapshot(fixture.dir.path()),
        "read-only config discovery and a refused apply must not mutate anything"
    );
}

#[test]
fn synthetic_tagged_ancestor_preview_never_creates_state() {
    let dir = TempDir::new().expect("create synthetic fixture root");
    let workspace = dir.path().join("workspace");
    for (name, bytes) in [
        ("app/target", b"app".as_slice()),
        ("tools/bench/target", b"bench"),
    ] {
        let target = workspace.join(name);
        fs::create_dir_all(target.join("debug/deps"))
            .unwrap_or_else(|error| panic!("create synthetic target: {error}"));
        fs::write(target.join("CACHEDIR.TAG"), CACHEDIR_TAG).expect("write cache tag");
        fs::write(target.join("debug/.cargo-lock"), b"").expect("write lock");
        fs::write(target.join("debug/deps/fixture.rlib"), bytes).expect("write artifact");
    }
    let cwd = dir.path().join("cwd");
    fs::create_dir_all(&cwd).expect("create cwd");
    let config_without_roots = dir.path().join("ferun-no-roots.toml");
    fs::write(&config_without_roots, "idle_days = 0\n").expect("write rootless config");
    let before = snapshot(dir.path());

    for command in ["du", "gc", "dedupe"] {
        let mut invocation = ferun_command(&cwd);
        invocation.args([command, "--json", workspace.to_str().unwrap()]);
        let report = run_json(&mut invocation, command);
        let roots = report_roots(&report);
        assert_eq!(
            roots.len(),
            2,
            "{command} must expose both tagged targets: {report}"
        );
        assert!(
            roots.contains(
                &fs::canonicalize(workspace.join("app/target")).expect("canonical app target")
            ),
            "{report}"
        );
        assert!(
            roots.contains(
                &fs::canonicalize(workspace.join("tools/bench/target"))
                    .expect("canonical bench target")
            ),
            "{report}"
        );
    }

    // A config that omits `roots` keeps the implicit default. It must not
    // silently authorize recursive discovery from the config directory.
    let mut invocation = ferun_command(&cwd);
    invocation.args([
        "du",
        "--json",
        "--config",
        config_without_roots.to_str().unwrap(),
    ]);
    let implicit = run_json(&mut invocation, "rootless config du");
    assert!(
        report_roots(&implicit).is_empty(),
        "a config without explicit roots must not recurse: {implicit}"
    );
    assert!(
        !implicit
            .get("layouts")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|layouts| layouts.iter().any(|layout| {
                layout
                    .get("path")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|path| path.contains("workspace"))
            })),
        "a config without explicit roots must not report nested targets: {implicit}"
    );

    assert_eq!(
        before,
        snapshot(dir.path()),
        "synthetic read-only previews must not create audit or state files"
    );
}
