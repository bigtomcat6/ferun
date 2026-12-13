//! Hosted G6 validation for a real mixed legacy/modern donor.
//!
//! This regression is opt-in and runs only on the dedicated macOS APFS job.
//! It never composes fake target directories: the donor is the real Leptos
//! workspace at the pinned commit, built first by Cargo 1.91.1 and then by
//! Cargo 1.100.1 into the exact same target. Two independent throwaway
//! manifests with pausable build scripts are also built directly into that
//! same target and killed while their build scripts run, leaving genuine
//! Cargo 1.91.1 legacy-layout and Cargo 1.100.1 modern-layout interruption
//! remnants. The modern manifest deliberately uses a donor member package
//! name so locked Cargo metadata owns every modern unit the planner must
//! attribute; the legacy package-hash shape is recognized without metadata.
//! The run then copies a genuine foreign-worktree artifact/dep-info pair,
//! installs the real managed post-commit hook through an official rustup
//! proxy, and measures the first recipient build.

#![cfg(target_os = "macos")]

mod common;

use ferun::install::{
    InstallOptions, NonRegistration, Platform, Scheduler, SchedulerError, SchedulerFile,
    SchedulerRefusal, install_with,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const LEPTOS_COMMIT: &str = "7f4b5eb4d1f89ab8fadfa1adca6b2acb7557e66d";
const HOSTED_ENV: &str = "FERUN_HOSTED_G6";
const REPO_ENV: &str = "FERUN_G6_LEPTOS_REPO";
const HOME_ENV: &str = "FERUN_G6_HOME";
const LEGACY_ENV: &str = "FERUN_FIXTURE_LEGACY_CARGO";
const MODERN_ENV: &str = "FERUN_FIXTURE_MODERN_CARGO";
/// The legacy interruption package is unused by Cargo metadata. Its
/// `package-<16-hex>` build directory is positively recognized legacy state.
const LEGACY_INTERRUPT_PACKAGE: &str = "g6-interrupt-legacy";
/// A modern build directory must be owned by locked donor metadata: every
/// hash-named unit under a modern package directory is attributed by package
/// name. This throwaway manifest therefore reuses a small, build-script-free
/// Leptos workspace member name/version. Its extra units are genuine local
/// build state, rejected by the member rules, and pruned from the clone.
const MODERN_INTERRUPT_PACKAGE: &str = "const_str_slice_concat";
const MODERN_INTERRUPT_VERSION: &str = "0.1.0";

struct NoopScheduler;

impl Scheduler for NoopScheduler {
    fn non_registration(&self, platform: Platform) -> Option<SchedulerRefusal> {
        Some(SchedulerRefusal {
            platform,
            reason: NonRegistration::UnvalidatedNativeScheduler,
        })
    }

    fn register(
        &mut self,
        _platform: Platform,
        _files: &[SchedulerFile],
    ) -> Result<(), SchedulerError> {
        Ok(())
    }

    fn unregister(
        &mut self,
        _platform: Platform,
        _files: &[SchedulerFile],
    ) -> Result<(), SchedulerError> {
        Ok(())
    }
}

struct Setup {
    root: PathBuf,
    home: PathBuf,
    legacy: PathBuf,
    modern: PathBuf,
    proxy: PathBuf,
    repo: PathBuf,
    ferun: &'static str,
}

struct InterruptedStates {
    /// Exact legacy package-hash directories created by the killed 1.91.1
    /// build, relative to the donor target root.
    legacy_directories: Vec<PathBuf>,
    /// The interrupted legacy build-script run directory, relative to the
    /// donor target root.
    legacy_run: PathBuf,
    /// Exact modern hash-named unit directories created by the killed 1.100.1
    /// build, relative to the donor target root.
    modern_units: Vec<PathBuf>,
    /// The interrupted modern build-script run marker, relative to the donor
    /// target root.
    modern_run: PathBuf,
}

impl Setup {
    fn from_env() -> Self {
        assert_eq!(
            std::env::var("GITHUB_ACTIONS").as_deref(),
            Ok("true"),
            "the hosted G6 regression requires GITHUB_ACTIONS=true"
        );
        let root = required_dir("FERUN_FIXTURE_ROOT");
        let home = required_dir(HOME_ENV);
        let legacy = required_executable(LEGACY_ENV);
        let modern = required_executable(MODERN_ENV);
        let repo = required_dir(REPO_ENV);
        let proxy = home.join(".cargo/bin/cargo");
        required_executable_value(&proxy);
        Self {
            root,
            home,
            legacy,
            modern,
            proxy,
            repo,
            ferun: env!("CARGO_BIN_EXE_ferun"),
        }
    }

    fn case(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    fn gitconfig(&self) -> PathBuf {
        self.home.join("g6-gitconfig")
    }

    fn base_command(&self, program: &Path) -> Command {
        let mut command = common::command(program);
        command
            .env("HOME", &self.home)
            .env("GIT_CONFIG_GLOBAL", self.gitconfig())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env_remove("RUSTUP_HOME")
            .env_remove("RUSTUP_TOOLCHAIN")
            .env_remove("RUSTUP_TOOLCHAIN")
            .env_remove("RUSTC")
            .env_remove("RUSTDOC")
            .env_remove("RUSTC_WRAPPER")
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("CARGO_BUILD_BUILD_DIR")
            .env_remove("CARGO_BUILD_TARGET_DIR")
            .env("CARGO_CACHE_RUSTC_INFO", "0")
            .env("CARGO_INCREMENTAL", "0");
        command
    }

    fn cargo_command(&self, cargo: &Path, cwd: &Path, args: &[&str]) -> Command {
        let bin = cargo.parent().expect("Cargo has a bin parent");
        let rustc = bin.join("rustc");
        let rustdoc = bin.join("rustdoc");
        required_executable_value(&rustc);
        required_executable_value(&rustdoc);
        let path = format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", bin.to_string_lossy());
        let mut command = self.base_command(cargo);
        command
            .current_dir(cwd)
            .args(args)
            .env("PATH", path)
            .env("RUSTC", rustc)
            .env("RUSTDOC", rustdoc);
        command
    }

    fn git(&self, cwd: &Path, args: &[&str]) -> Output {
        let mut command = self.base_command(Path::new("/usr/bin/git"));
        command
            .current_dir(cwd)
            .args(args)
            .env("GIT_AUTHOR_NAME", "ferun-g6")
            .env("GIT_AUTHOR_EMAIL", "ferun-g6@ferun.invalid")
            .env("GIT_COMMITTER_NAME", "ferun-g6")
            .env("GIT_COMMITTER_EMAIL", "ferun-g6@ferun.invalid");
        let output = command
            .output()
            .unwrap_or_else(|error| panic!("run git {}: {error}", args.join(" ")));
        assert_success(&output, &format!("git {}", args.join(" ")));
        output
    }

    fn run(&self, mut command: Command, label: &str) -> Output {
        let output = command
            .output()
            .unwrap_or_else(|error| panic!("{label}: {error}"));
        assert_success(&output, label);
        output
    }

    fn seed(&self, donor: &Path, destination: &Path) -> Value {
        let path_env = format!(
            "{}:/usr/bin:/bin:/usr/sbin:/sbin",
            self.home.join(".cargo/bin").display()
        );
        let output = self
            .base_command(Path::new(self.ferun))
            .current_dir(donor)
            .args([
                "seed",
                path(destination),
                "--donor",
                path(donor),
                "--cargo",
                path(&self.proxy),
                "--reuse-members",
            ])
            .env("PATH", path_env)
            .output()
            .unwrap_or_else(|error| panic!("run hosted seed: {error}"));
        assert_success(&output, "hosted ferun seed");
        let value: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!("parse seed JSON: {error}\n{}", preview(&output.stdout))
        });
        assert_eq!(value["complete"].as_bool(), Some(true), "{value:#}");
        assert_eq!(
            value["whole_target_clone"].as_bool(),
            Some(true),
            "{value:#}"
        );
        assert_eq!(value["mode"], "members", "{value:#}");
        value
    }
}

#[test]
#[ignore = "requires the dedicated hosted macOS APFS G6 fixture"]
fn real_mixed_leptos_donor_seeds_through_the_installed_hook() {
    if std::env::var_os(HOSTED_ENV).as_deref() != Some(std::ffi::OsStr::new("1")) {
        eprintln!("skipping: set {HOSTED_ENV}=1 for the hosted G6 regression");
        return;
    }
    let setup = Setup::from_env();
    fs::write(setup.gitconfig(), b"").unwrap();
    require_apfs(&setup.root);

    let head = setup.git(&setup.repo, &["rev-parse", "HEAD"]);
    assert_eq!(
        String::from_utf8_lossy(&head.stdout).trim(),
        LEPTOS_COMMIT,
        "the prepared Leptos repository is not at the pinned commit"
    );
    assert!(
        !setup.repo.join("target").exists(),
        "the prepared Leptos repository must not contain a target before the run"
    );

    let member_destination = setup.case("member-recipient");
    let hook_destination = setup.case("hook-recipient");
    let foreign = setup.case("foreign-worktree");
    for entry in [&member_destination, &hook_destination, &foreign] {
        assert!(
            !entry.exists(),
            "fixture path {} already exists",
            entry.display()
        );
    }
    setup.git(
        &setup.repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "g6-member",
            path(&member_destination),
            "HEAD",
        ],
    );
    setup.git(
        &setup.repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "g6-foreign",
            path(&foreign),
            "HEAD",
        ],
    );

    build_old_and_new(&setup);
    let interrupted = build_interruption_states(&setup);
    copy_foreign_pair(&setup, &foreign);
    assert_required_donor_states(&setup, &interrupted);
    assert!(!member_destination.join("target").is_dir());
    assert!(!hook_destination.join("target").is_dir());

    // This is the donor timestamp/identity snapshot. Every required old/new
    // build state, both genuine interrupted-era remnants, and the foreign
    // pair must already coexist in the donor target when it is taken.
    let before = snapshot_target(&setup.repo.join("target"));
    let member_report = setup.seed(&setup.repo.clone(), &member_destination);
    assert!(
        member_report["admitted"].as_u64().unwrap_or(0) > 0,
        "the pre-build recipient must admit mixed-donor local members: {member_report:#}"
    );
    // The installed post-commit hook is about to run. Re-prove that the
    // genuine legacy and modern interruption remnants still coexist in the
    // donor target after the member seed and immediately before the hook.
    assert_required_donor_states(&setup, &interrupted);

    let mut evidence = install_and_seed_hook(&setup, &hook_destination);
    let after = snapshot_target(&setup.repo.join("target"));
    assert_donor_unchanged(&before, &after);

    assert_recipient_surface(&setup, &hook_destination, &evidence, &interrupted);
    assert_first_recipient_build(&setup, &hook_destination, &mut evidence);

    eprintln!(
        "FERUN_HOSTED_G6_EVIDENCE {}",
        serde_json::json!({
            "schema": "ferun.hosted.g6-workspace-seed/v1",
            "leptos_commit": LEPTOS_COMMIT,
            "hook_seed_admitted": evidence["seed"]["admitted"],
            "member_seed_admitted": member_report["admitted"],
            "excluded": evidence["seed"]["excluded"],
            "external_units": evidence["seed"]["external_units"],
            "whole_target_clone": evidence["seed"]["whole_target_clone"],
            "donor_entries_unchanged": before.len(),
            "recipient_fresh_external_units": evidence["fresh_external_units"],
            "recipient_reported_external_units": evidence["external_units_reported"],
            "recipient_workspace_units_rebuilt": evidence["workspace_units_rebuilt"],
            "recipient_fresh_proc_macro2": true,
            "modern_check_examples": true,
            "interrupted_legacy_units": interrupted.legacy_directories.len(),
            "interrupted_modern_units": interrupted.modern_units.len(),
            "legacy_examples_and_foreign_pair_absent": true,
            "foreign_original_vanished": true,
            "proc_macro2_compile_and_run_state_present": true,
        })
    );
}

fn build_old_and_new(setup: &Setup) {
    let repo = &setup.repo;
    setup.run(
        setup.cargo_command(&setup.legacy, repo, &["build", "--workspace", "--locked"]),
        "legacy Cargo 1.91.1 build",
    );
    setup.run(
        setup.cargo_command(
            &setup.legacy,
            repo,
            &["test", "--no-run", "--workspace", "--locked"],
        ),
        "legacy Cargo 1.91.1 test --no-run",
    );
    setup.run(
        setup.cargo_command(
            &setup.legacy,
            repo,
            &["build", "--examples", "--workspace", "--locked"],
        ),
        "legacy Cargo 1.91.1 examples",
    );
    let debug = repo.join("target/debug");
    assert!(
        debug.join("deps").is_dir() && debug.join(".fingerprint").is_dir(),
        "the legacy build must leave real deps/.fingerprint state"
    );
    assert!(
        !legacy_build_dirs(&repo.join("target")).is_empty(),
        "the legacy build must leave real package-hash build directories"
    );

    setup.run(
        setup.cargo_command(&setup.modern, repo, &["build", "--workspace", "--locked"]),
        "modern Cargo 1.100.1 build",
    );
    setup.run(
        setup.cargo_command(
            &setup.modern,
            repo,
            &["test", "--no-run", "--workspace", "--locked"],
        ),
        "modern Cargo 1.100.1 test --no-run",
    );
    setup.run(
        setup.cargo_command(
            &setup.modern,
            repo,
            &["check", "--examples", "--workspace", "--locked"],
        ),
        "modern Cargo 1.100.1 check --examples",
    );
    setup.run(
        setup.cargo_command(
            &setup.modern,
            repo,
            &["build", "--examples", "--workspace", "--locked"],
        ),
        "modern Cargo 1.100.1 examples",
    );
    let clippy = setup.run(
        setup.cargo_command(
            &setup.modern,
            repo,
            &[
                "clippy",
                "--workspace",
                "--all-targets",
                "--locked",
                "--message-format=json",
            ],
        ),
        "modern Cargo 1.100.1 clippy",
    );
    assert!(
        count_json_artifacts(&clippy.stdout) > 0,
        "the modern clippy run must report compiler artifacts: {}",
        preview(&clippy.stdout)
    );
}

fn build_interruption_states(setup: &Setup) -> InterruptedStates {
    let target = setup.repo.join("target");
    let legacy_directories = interrupt_legacy_build(setup, &target);
    let legacy_run = legacy_directories
        .iter()
        .find(|path| {
            target.join(path).join("invoked.timestamp").is_file()
                && target.join(path).join("out").is_dir()
        })
        .cloned()
        .expect("the legacy interruption run directory");
    let (modern_units, modern_run) = interrupt_modern_build(setup, &target);
    InterruptedStates {
        legacy_directories,
        legacy_run,
        modern_units,
        modern_run,
    }
}

/// Write a standalone package whose build script blocks for two minutes. It is
/// built with an explicit `--target-dir` naming the exact donor target, so the
/// only state it leaves is genuine Cargo output under that target.
fn write_interrupt_manifest(setup: &Setup, case: &str, package: &str, version: &str) -> PathBuf {
    let root = setup.case(case);
    assert!(
        !root.exists(),
        "interruption fixture path {} already exists",
        root.display()
    );
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        format!(
            r#"[package]
name = "{package}"
version = "{version}"
edition = "2021"
publish = false
build = "build.rs"

[workspace]
"#
        ),
    )
    .unwrap();
    fs::write(
        root.join("build.rs"),
        r#"use std::fs;
use std::io::Write;

fn main() {
    let out = std::env::var("OUT_DIR").unwrap();
    std::fs::create_dir_all(&out).unwrap();
    if let Ok(ms) = std::env::var("FERUN_TEST_BUILD_SLEEP_MS") {
        let ms: u64 = ms.parse().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
    let mut file = fs::File::create(std::path::Path::new(&out).join("generated.txt")).unwrap();
    file.write_all(b"generated\n").unwrap();
    println!("cargo:rerun-if-changed=build.rs");
}
"#,
    )
    .unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "pub fn value() -> &'static str { include_str!(concat!(env!(\"OUT_DIR\"), \"/generated.txt\")) }\n",
    )
    .unwrap();
    root
}

fn spawn_interrupt_cargo(
    setup: &Setup,
    root: &Path,
    cargo: &Path,
    donor_target: &Path,
    log: &Path,
) -> Child {
    let log_file = fs::File::create(log).unwrap();
    let mut command =
        setup.cargo_command(cargo, root, &["build", "--target-dir", path(donor_target)]);
    command
        .env("FERUN_TEST_BUILD_SLEEP_MS", "120000")
        .stdout(Stdio::from(log_file.try_clone().unwrap()))
        .stderr(Stdio::from(log_file))
        .process_group(0);
    command
        .spawn()
        .unwrap_or_else(|error| panic!("spawn interrupted Cargo {}: {error}", cargo.display()))
}

fn await_interruption<F>(child: &mut Child, log: &Path, label: &str, find: F) -> PathBuf
where
    F: Fn() -> Option<PathBuf>,
{
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        if let Some(path) = find() {
            return path;
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                panic!(
                    "{label} Cargo exited with {status} before the interruption appeared; log:\n{}",
                    fs::read_to_string(log).unwrap_or_default()
                )
            }
            Ok(None) => {}
            Err(error) => panic!("inspect {label} Cargo: {error}"),
        }
        if Instant::now() > deadline {
            kill_group(child);
            panic!(
                "no {label} interruption appeared; log:\n{}",
                fs::read_to_string(log).unwrap_or_default()
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn interrupt_legacy_build(setup: &Setup, donor_target: &Path) -> Vec<PathBuf> {
    let root = write_interrupt_manifest(
        setup,
        "interrupt-legacy-src",
        LEGACY_INTERRUPT_PACKAGE,
        "0.1.0",
    );
    let log = setup.case("interrupt-legacy.log");
    let mut child = spawn_interrupt_cargo(setup, &root, &setup.legacy, donor_target, &log);
    let run = await_interruption(&mut child, &log, "legacy", || {
        find_legacy_interruption(donor_target, LEGACY_INTERRUPT_PACKAGE)
    });
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        child.try_wait().unwrap().is_none(),
        "the legacy Cargo build completed before it could be interrupted; log:\n{}",
        fs::read_to_string(&log).unwrap_or_default()
    );
    kill_group(&mut child);

    let run_path = donor_target.join(&run);
    assert!(
        run_path.join("invoked.timestamp").is_file() && run_path.join("out").is_dir(),
        "the real old build-script run must leave invoked.timestamp and out: {}",
        run_path.display()
    );
    assert!(
        !run_path.join("output").exists(),
        "the old run must be genuinely interrupted before output/: {}",
        run_path.display()
    );
    assert!(
        fs::read_to_string(&log)
            .unwrap_or_default()
            .contains("Compiling"),
        "the legacy interruption must come from a real Cargo build; log:\n{}",
        fs::read_to_string(&log).unwrap_or_default()
    );

    let build = donor_target.join("debug/build");
    let mut directories = fs::read_dir(&build)
        .unwrap_or_else(|error| panic!("read {}: {error}", build.display()))
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            let hash = name
                .strip_prefix(LEGACY_INTERRUPT_PACKAGE)?
                .strip_prefix('-')?;
            if hash.len() != 16 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return None;
            }
            entry
                .path()
                .strip_prefix(donor_target)
                .ok()
                .map(Path::to_path_buf)
        })
        .collect::<Vec<_>>();
    directories.sort();
    assert!(
        directories.contains(&run),
        "the interrupted legacy run directory was not retained: {directories:?}"
    );
    directories
}

fn find_legacy_interruption(target: &Path, package: &str) -> Option<PathBuf> {
    let build = target.join("debug/build");
    for entry in fs::read_dir(build).ok()?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(hash) = name
            .strip_prefix(package)
            .and_then(|rest| rest.strip_prefix('-'))
        else {
            continue;
        };
        if hash.len() != 16 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            continue;
        }
        let path = entry.path();
        if path.join("invoked.timestamp").is_file() && path.join("out").is_dir() {
            return path.strip_prefix(target).ok().map(Path::to_path_buf);
        }
    }
    None
}

fn interrupt_modern_build(setup: &Setup, donor_target: &Path) -> (Vec<PathBuf>, PathBuf) {
    let root = write_interrupt_manifest(
        setup,
        "interrupt-modern-src",
        MODERN_INTERRUPT_PACKAGE,
        MODERN_INTERRUPT_VERSION,
    );
    let log = setup.case("interrupt-modern.log");
    let before = modern_unit_dirs(donor_target, MODERN_INTERRUPT_PACKAGE);
    let mut child = spawn_interrupt_cargo(setup, &root, &setup.modern, donor_target, &log);
    let run = await_interruption(&mut child, &log, "modern", || {
        find_modern_interruption(donor_target, MODERN_INTERRUPT_PACKAGE, &before)
    });
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        child.try_wait().unwrap().is_none(),
        "the modern Cargo build completed before it could be interrupted; log:\n{}",
        fs::read_to_string(&log).unwrap_or_default()
    );
    kill_group(&mut child);

    let run_path = donor_target.join(&run);
    let run_directory = run_path.parent().expect("run marker has a parent");
    assert!(
        run_path.is_file(),
        "the real modern build-script run must leave run/invoked.timestamp: {}",
        run_path.display()
    );
    for absent in ["root-output", "output", "stderr"] {
        assert!(
            !run_directory.join(absent).exists(),
            "the modern run must be genuinely interrupted before {absent}: {}",
            run_directory.display()
        );
    }
    let units: Vec<PathBuf> = modern_unit_dirs(donor_target, MODERN_INTERRUPT_PACKAGE)
        .difference(&before)
        .cloned()
        .collect();
    assert!(
        units.iter().any(|unit| {
            donor_target
                .join(unit)
                .join("fingerprint/build-script-build-script-build.json")
                .is_file()
                && donor_target
                    .join(unit)
                    .join("out/build_script_build")
                    .is_file()
        }),
        "the modern interruption must contain genuine completed build-script compile state: {units:?}"
    );
    assert!(
        units.iter().any(|unit| donor_target
            .join(unit)
            .join("run/invoked.timestamp")
            .is_file()),
        "the modern interrupted run unit was not retained: {units:?}"
    );
    assert!(
        fs::read_to_string(&log)
            .unwrap_or_default()
            .contains("Compiling"),
        "the modern interruption must come from a real Cargo build; log:\n{}",
        fs::read_to_string(&log).unwrap_or_default()
    );
    (units, run)
}

fn modern_unit_dirs(target: &Path, package: &str) -> BTreeSet<PathBuf> {
    let root = target.join("debug/build").join(package);
    let mut units = BTreeSet::new();
    let Ok(entries) = fs::read_dir(&root) else {
        return units;
    };
    for entry in entries.flatten() {
        if !entry.path().is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.len() == 16
            && name.bytes().all(|byte| byte.is_ascii_hexdigit())
            && let Ok(relative) = entry.path().strip_prefix(target)
        {
            units.insert(relative.to_path_buf());
        }
    }
    units
}

fn find_modern_interruption(
    target: &Path,
    package: &str,
    before: &BTreeSet<PathBuf>,
) -> Option<PathBuf> {
    let units = modern_unit_dirs(target, package)
        .difference(before)
        .cloned()
        .collect::<Vec<_>>();
    units
        .into_iter()
        .find(|unit| target.join(unit).join("run/invoked.timestamp").is_file())
        .map(|unit| unit.join("run/invoked.timestamp"))
}

fn kill_group(child: &mut Child) {
    let pid = child.id() as i32;
    // The child was spawned as its own process group, so the real build-script
    // process is killed with Cargo instead of finishing the run.
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn copy_foreign_pair(setup: &Setup, foreign: &Path) {
    let foreign_tool = foreign.join("foreign-tool");
    fs::create_dir_all(foreign_tool.join("src")).unwrap();
    fs::write(
        foreign_tool.join("Cargo.toml"),
        r#"[package]
name = "foreign-tool"
version = "0.1.0"
edition = "2021"
publish = false

[workspace]
"#,
    )
    .unwrap();
    fs::write(
        foreign_tool.join("src/main.rs"),
        "fn main() { println!(\"foreign\"); }\n",
    )
    .unwrap();
    setup.run(
        setup.cargo_command(&setup.modern, &foreign_tool, &["build"]),
        "foreign worktree build",
    );
    let donor_debug = setup.repo.join("target/debug");
    fs::copy(
        foreign_tool.join("target/debug/foreign-tool"),
        donor_debug.join("foreign-tool"),
    )
    .unwrap();
    fs::copy(
        foreign_tool.join("target/debug/foreign-tool.d"),
        donor_debug.join("foreign-tool.d"),
    )
    .unwrap();
    // The donor pair must stand on its own. Remove the foreign original (and
    // its sidecar) so a seed that follows the decoded path would fail or leave
    // the executable behind; the anchored donor-only proof must still remove
    // both copied entries.
    fs::remove_file(foreign_tool.join("target/debug/foreign-tool")).unwrap();
    fs::remove_file(foreign_tool.join("target/debug/foreign-tool.d")).unwrap();
}

fn assert_required_donor_states(setup: &Setup, interrupted: &InterruptedStates) {
    let target = setup.repo.join("target");
    let debug = target.join("debug");
    let legacy = legacy_build_dirs(&target);
    assert!(
        !legacy.is_empty(),
        "the donor must retain real legacy package-hash directories before seed"
    );
    for directory in &interrupted.legacy_directories {
        assert!(
            target.join(directory).is_dir(),
            "the donor lost the interrupted legacy directory {}",
            directory.display()
        );
    }
    let legacy_run = target.join(&interrupted.legacy_run);
    assert!(
        legacy.contains(&legacy_run),
        "the interrupted legacy run must be one of the donor's package-hash directories: {}",
        legacy_run.display()
    );
    assert!(
        legacy_run.join("invoked.timestamp").is_file() && legacy_run.join("out").is_dir(),
        "the interrupted legacy run state is incomplete: {}",
        legacy_run.display()
    );
    assert!(
        !legacy_run.join("output").exists(),
        "the legacy interruption was completed before the seed: {}",
        legacy_run.display()
    );

    assert!(
        !interrupted.modern_units.is_empty(),
        "the donor must retain the interrupted modern unit directories"
    );
    for unit in &interrupted.modern_units {
        assert!(
            target.join(unit).is_dir(),
            "the donor lost the interrupted modern unit {}",
            unit.display()
        );
    }
    let modern_run = target.join(&interrupted.modern_run);
    assert!(
        modern_run.is_file(),
        "the interrupted modern run marker is missing: {}",
        modern_run.display()
    );
    let modern_run_directory = modern_run.parent().expect("run marker has a parent");
    for absent in ["root-output", "output", "stderr"] {
        assert!(
            !modern_run_directory.join(absent).exists(),
            "the modern interruption was completed before the seed: {absent}"
        );
    }

    assert!(
        debug.join("deps").is_dir()
            && debug.join(".fingerprint").is_dir()
            && debug.join("examples").is_dir(),
        "the donor must retain real legacy deps/.fingerprint and the examples directory"
    );

    let mut libraries = 0;
    let mut tests = 0;
    let mut build_scripts = 0;
    let build = debug.join("build");
    for package in fs::read_dir(&build)
        .unwrap_or_else(|error| panic!("read {}: {error}", build.display()))
        .flatten()
    {
        let Ok(units) = fs::read_dir(package.path()) else {
            continue;
        };
        for unit in units.flatten() {
            let Ok(fingerprints) = fs::read_dir(unit.path().join("fingerprint")) else {
                continue;
            };
            for fingerprint in fingerprints.flatten() {
                let name = fingerprint.file_name().to_string_lossy().into_owned();
                if !name.ends_with(".json") {
                    continue;
                }
                if name.starts_with("lib-") {
                    libraries += 1;
                } else if name.starts_with("test-") {
                    tests += 1;
                } else if name == "build-script-build-script-build.json" {
                    build_scripts += 1;
                }
            }
        }
    }
    assert!(
        libraries > 0 && tests > 0 && build_scripts > 0,
        "the donor must coexist with modern build/test/check-examples/clippy unit state: \
         libraries={libraries}, tests={tests}, build_scripts={build_scripts}"
    );

    assert!(
        debug.join("foreign-tool").is_file() && debug.join("foreign-tool.d").is_file(),
        "the donor must contain the genuine foreign artifact/dep-info pair"
    );
    let proc_macro2 = debug.join("build/proc-macro2");
    let mut compile = 0;
    let mut run = 0;
    for package in fs::read_dir(&proc_macro2)
        .unwrap_or_else(|error| panic!("read {}: {error}", proc_macro2.display()))
        .flatten()
    {
        let fingerprint = package.path().join("fingerprint");
        if fingerprint
            .join("build-script-build-script-build")
            .is_file()
            && package.path().join("out/build_script_build").is_file()
        {
            compile += 1;
        }
        if package.path().join("run/invoked.timestamp").is_file() {
            run += 1;
        }
    }
    assert!(
        compile > 0 && run > 0,
        "the donor must contain both completed proc-macro2 build-script compile and run state"
    );
}

fn install_and_seed_hook(setup: &Setup, destination: &Path) -> Value {
    let donor = &setup.repo;
    let target = donor.join("target");
    let inputs = setup.case("g6-inputs.json");
    let audit = setup.case("g6-audit.jsonl");
    fs::write(
        &inputs,
        format!(
            r#"{{"schema":"ferun.maintenance.inputs/v1","targets":[{{"worktree":"{}","target":"{}","cargo":"{}","audit":"{}"}}]}}"#,
            path(donor),
            path(&target),
            path(&setup.proxy),
            path(&audit)
        ),
    )
    .unwrap();
    let hook_root = setup.case("g6-hooks");
    let install = InstallOptions {
        ferun_executable: fs::canonicalize(setup.ferun).unwrap(),
        inputs,
        hook_root: hook_root.clone(),
        cargo: setup.proxy.clone(),
        no_local_reuse: false,
        no_slim_debuginfo: true,
        home: setup.home.clone(),
        cargo_home: setup.home.join(".cargo"),
        state_dir: setup.case("g6-state"),
        git_executable: PathBuf::from("/usr/bin/git"),
        platform: Platform::SystemdUser,
        git_config_global: Some(setup.gitconfig()),
        git_config_no_system: true,
    };
    let mut scheduler = NoopScheduler;
    let report = install_with(&install, &mut scheduler)
        .unwrap_or_else(|error| panic!("install hosted post-commit hook: {error}"));
    assert!(report.changed, "the fresh hosted install must change state");
    assert!(
        report.hook.hook_path.is_file(),
        "the managed post-commit hook was not written"
    );

    let output = setup
        .base_command(Path::new("/usr/bin/git"))
        .current_dir(donor)
        .args([
            "worktree",
            "add",
            "-q",
            "-b",
            "g6-hooked",
            path(destination),
            "HEAD",
        ])
        .env("FERUN_HOOK_SEED_EVIDENCE", "1")
        .output()
        .unwrap_or_else(|error| panic!("run hooked git worktree add: {error}"));
    assert_success(&output, "hooked git worktree add");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let marker = stderr
        .lines()
        .rev()
        .find(|line| line.starts_with("FERUN_HOOK_SEED_EVIDENCE "))
        .unwrap_or_else(|| {
            panic!(
                "installed post-commit hook produced no evidence; stderr:\n{}",
                preview(&output.stderr)
            )
        });
    let evidence: Value = serde_json::from_str(
        marker
            .strip_prefix("FERUN_HOOK_SEED_EVIDENCE ")
            .expect("marker prefix"),
    )
    .unwrap_or_else(|error| panic!("parse hook evidence: {error}\n{marker}"));
    assert_eq!(evidence["schema"], "ferun.hook.seed-evidence/v1");
    assert_eq!(evidence["seed_exit_code"].as_i64(), Some(0), "{evidence:#}");
    assert_eq!(
        evidence["seed"]["complete"].as_bool(),
        Some(true),
        "{evidence:#}"
    );
    assert_eq!(
        evidence["seed"]["whole_target_clone"].as_bool(),
        Some(true),
        "{evidence:#}"
    );
    assert_eq!(evidence["seed"]["mode"], "members", "{evidence:#}");
    assert!(
        evidence["seed"]["external_units"].as_u64().unwrap_or(0) > 0,
        "{evidence:#}"
    );
    evidence
}

fn assert_recipient_surface(
    _setup: &Setup,
    destination: &Path,
    evidence: &Value,
    interrupted: &InterruptedStates,
) {
    let target = destination.join("target");
    let mut root: Vec<String> = fs::read_dir(&target)
        .unwrap_or_else(|error| panic!("read recipient target: {error}"))
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    root.sort();
    assert_eq!(
        root,
        vec!["CACHEDIR.TAG".to_owned(), "debug".to_owned()],
        "the recipient target must contain only debug/ and CACHEDIR.TAG before its first build"
    );
    let debug = target.join("debug");
    for absent in [
        "deps",
        ".fingerprint",
        "examples",
        "foreign-tool",
        "foreign-tool.d",
    ] {
        assert!(
            !debug.join(absent).exists() && !debug.join(absent).is_symlink(),
            "recipient must not contain {absent}"
        );
    }
    assert!(
        legacy_build_dirs(&target).is_empty(),
        "recipient retained a legacy package-hash build directory"
    );
    for relative in interrupted
        .legacy_directories
        .iter()
        .chain(interrupted.modern_units.iter())
    {
        assert!(
            !target.join(relative).exists(),
            "recipient retained interrupted donor state {}",
            relative.display()
        );
    }
    assert!(
        !target.join(&interrupted.modern_run).exists(),
        "recipient retained the interrupted modern run marker"
    );
    let proc_macro2 = debug.join("build/proc-macro2");
    let mut compile = 0;
    let mut run = 0;
    for package in fs::read_dir(&proc_macro2)
        .unwrap_or_else(|error| panic!("read recipient {}: {error}", proc_macro2.display()))
        .flatten()
    {
        if package
            .path()
            .join("fingerprint/build-script-build-script-build.json")
            .is_file()
            && package.path().join("out/build_script_build").is_file()
        {
            compile += 1;
        }
        if package.path().join("run/invoked.timestamp").is_file() {
            run += 1;
        }
    }
    assert!(
        compile > 0 && run > 0,
        "recipient must contain completed proc-macro2 compile and run state: {evidence:#}"
    );
    assert!(
        !evidence["seed"]["reasons"].to_string().contains("foreign"),
        "the foreign pair must be excluded, not refused: {evidence:#}"
    );
}

fn assert_first_recipient_build(setup: &Setup, destination: &Path, evidence: &mut Value) {
    let target = destination.join("target");
    let run_timestamp = find_proc_macro2_run(&target).expect("proc-macro2 run state");
    let compile_binary = find_proc_macro2_compile(&target).expect("proc-macro2 compile state");
    let run_before = mtime_ns(&run_timestamp);
    let compile_before = mtime_ns(&compile_binary);

    let output = setup
        .cargo_command(
            &setup.modern,
            destination,
            &[
                "build",
                "-v",
                "--workspace",
                "--locked",
                "--message-format=json",
            ],
        )
        .output()
        .unwrap_or_else(|error| panic!("run first recipient build: {error}"));
    assert_success(&output, "first recipient build");
    let mut external = 0_u64;
    let mut external_fresh = 0_u64;
    let mut workspace = 0_u64;
    let mut workspace_rebuilt = 0_u64;
    let mut proc_macro2_fresh = false;
    let mut dependents_fresh = BTreeSet::new();
    for line in output.stdout.split(|byte| *byte == b'\n') {
        let Ok(message) = serde_json::from_slice::<Value>(line) else {
            continue;
        };
        if message["reason"] != "compiler-artifact" {
            continue;
        }
        let package = message["package_id"].as_str().unwrap_or_default();
        let fresh = message["fresh"].as_bool().unwrap_or(false);
        let external_package = package.starts_with("registry+") || package.starts_with("git+");
        if external_package {
            external += 1;
            assert!(
                fresh,
                "external unit {package} was not Fresh on the first recipient build: {}",
                preview(&output.stdout)
            );
            external_fresh += 1;
            if package.contains("proc-macro2@") {
                proc_macro2_fresh = true;
            }
            for dependent in ["quote@", "unicode-ident@"] {
                if package.contains(dependent) && fresh {
                    dependents_fresh.insert(dependent.to_owned());
                }
            }
        } else if package.contains("/leptos") {
            workspace += 1;
            if !fresh {
                workspace_rebuilt += 1;
            }
        }
    }
    assert_eq!(
        external,
        312,
        "the first recipient build must report all 312 external units: {}",
        preview(&output.stdout)
    );
    assert_eq!(
        external_fresh,
        312,
        "all 312 external units must be Fresh: {}",
        preview(&output.stdout)
    );
    assert_eq!(external, external_fresh, "all external units must be Fresh");
    assert!(
        workspace > 0,
        "the first recipient build must report workspace units"
    );
    assert_eq!(
        workspace_rebuilt,
        workspace,
        "only workspace members may rebuild; {workspace_rebuilt}/{workspace} were non-fresh: {}",
        preview(&output.stdout)
    );
    assert!(
        workspace_rebuilt > 0,
        "test/example/build-script workspace units are expected to recompile"
    );
    assert!(
        proc_macro2_fresh,
        "completed proc-macro2 state must make proc-macro2 Fresh"
    );
    assert!(
        dependents_fresh.contains("quote@") && dependents_fresh.contains("unicode-ident@"),
        "external dependents of proc-macro2 must be Fresh: {dependents_fresh:?}"
    );
    assert_eq!(
        mtime_ns(&run_timestamp),
        run_before,
        "the first recipient build re-ran the preserved proc-macro2 build script"
    );
    assert_eq!(
        mtime_ns(&compile_binary),
        compile_before,
        "the first recipient build recompiled the preserved proc-macro2 build script"
    );
    evidence["fresh_external_units"] = Value::from(external_fresh);
    evidence["external_units_reported"] = Value::from(external);
    evidence["workspace_units_reported"] = Value::from(workspace);
    evidence["workspace_units_rebuilt"] = Value::from(workspace_rebuilt);
}

fn assert_donor_unchanged(
    before: &BTreeMap<PathBuf, (u64, u64, i128, u64, u32)>,
    after: &BTreeMap<PathBuf, (u64, u64, i128, u64, u32)>,
) {
    assert_eq!(
        after.len(),
        before.len(),
        "the donor target gained or lost entries during the member and installed-hook seeds"
    );
    for (relative, entry) in before {
        assert_eq!(
            after.get(relative),
            Some(entry),
            "donor target entry {} changed during the installed-hook seed",
            relative.display()
        );
    }
}

fn snapshot_target(root: &Path) -> BTreeMap<PathBuf, (u64, u64, i128, u64, u32)> {
    let mut entries = BTreeMap::new();
    walk_target(root, Path::new(""), &mut entries);
    entries
}

fn walk_target(
    root: &Path,
    relative: &Path,
    entries: &mut BTreeMap<PathBuf, (u64, u64, i128, u64, u32)>,
) {
    let Ok(read_dir) = fs::read_dir(root.join(relative)) else {
        return;
    };
    for entry in read_dir.flatten() {
        let child = relative.join(entry.file_name());
        let metadata = fs::symlink_metadata(entry.path())
            .unwrap_or_else(|error| panic!("inspect {}: {error}", entry.path().display()));
        entries.insert(
            child.clone(),
            (
                metadata.dev(),
                metadata.ino(),
                mtime_ns(&entry.path()),
                metadata.len(),
                metadata.mode(),
            ),
        );
        if metadata.is_dir() {
            walk_target(root, &child, entries);
        }
    }
}

fn legacy_build_dirs(target: &Path) -> Vec<PathBuf> {
    let build = target.join("debug/build");
    let Ok(entries) = fs::read_dir(build) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            let (_, suffix) = name.rsplit_once('-')?;
            (suffix.len() == 16 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit()))
                .then(|| entry.path())
        })
        .collect()
}

fn count_json_artifacts(stdout: &[u8]) -> usize {
    stdout
        .split(|byte| *byte == b'\n')
        .filter_map(|line| serde_json::from_slice::<Value>(line).ok())
        .filter(|message| message["reason"] == "compiler-artifact")
        .count()
}

fn find_modern_run(target: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let build = target.join("debug/build");
    if let Ok(packages) = fs::read_dir(build) {
        for package in packages.flatten() {
            let Ok(units) = fs::read_dir(package.path()) else {
                continue;
            };
            for unit in units.flatten() {
                let run = unit.path().join("run/invoked.timestamp");
                if run.is_file() {
                    found.push(run);
                }
            }
        }
    }
    found
}

fn find_proc_macro2_run(target: &Path) -> Option<PathBuf> {
    find_modern_run(target)
        .into_iter()
        .find(|path| path.to_string_lossy().contains("/proc-macro2/"))
}

fn find_proc_macro2_compile(target: &Path) -> Option<PathBuf> {
    let root = target.join("debug/build/proc-macro2");
    for package in fs::read_dir(root).ok()?.flatten() {
        let binary = package.path().join("out/build_script_build");
        if binary.is_file() {
            return Some(binary);
        }
    }
    None
}

fn mtime_ns(path: &Path) -> i128 {
    let metadata = fs::symlink_metadata(path)
        .unwrap_or_else(|error| panic!("inspect {}: {error}", path.display()));
    i128::from(metadata.mtime()) * 1_000_000_000 + i128::from(metadata.mtime_nsec())
}

fn require_apfs(root: &Path) {
    let output = common::command("/bin/df")
        .args(["-T", "apfs", path(root)])
        .output()
        .unwrap_or_else(|error| panic!("run df -T apfs: {error}"));
    assert!(
        output.status.success(),
        "the hosted G6 fixture is not APFS: {}",
        preview(&output.stderr)
    );
}

fn required_dir(name: &str) -> PathBuf {
    let value = std::env::var_os(name).unwrap_or_else(|| panic!("{name} must be set"));
    let path = fs::canonicalize(&value)
        .unwrap_or_else(|error| panic!("canonicalize {name}={}: {error}", value.to_string_lossy()));
    assert!(
        path.is_dir(),
        "{name} must name a directory: {}",
        path.display()
    );
    path
}

fn required_executable(name: &str) -> PathBuf {
    let value = std::env::var_os(name).unwrap_or_else(|| panic!("{name} must be set"));
    let path = fs::canonicalize(&value)
        .unwrap_or_else(|error| panic!("canonicalize {name}={}: {error}", value.to_string_lossy()));
    required_executable_value(&path);
    path
}

fn required_executable_value(path: &Path) {
    let metadata =
        fs::metadata(path).unwrap_or_else(|error| panic!("stat {}: {error}", path.display()));
    assert!(
        metadata.is_file() && metadata.mode() & 0o111 != 0,
        "{} is not an executable file",
        path.display()
    );
}

fn assert_success(output: &Output, label: &str) {
    assert!(
        output.status.success(),
        "{label} failed with {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        preview(&output.stdout),
        preview(&output.stderr)
    );
}

fn path(path: &Path) -> &str {
    path.to_str()
        .unwrap_or_else(|| panic!("path is not UTF-8: {}", path.display()))
}

fn preview(bytes: &[u8]) -> String {
    const LIMIT: usize = 12_000;
    let text = String::from_utf8_lossy(bytes);
    if text.len() <= LIMIT {
        return text.into_owned();
    }
    format!("{}\n... truncated ...", &text[..LIMIT])
}
