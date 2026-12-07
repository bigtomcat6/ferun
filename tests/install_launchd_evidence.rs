//! macOS launchd evidence: allowlisted environment, owned log paths, and the
//! unchanged hook-seed routing. Every test injects a fake scheduler and never
//! registers, runs, or removes a real launchd job.

#![cfg(target_os = "macos")]

use ferun::install::{
    InstallEnvironment, InstallOptions, LaunchdOrphan, Platform, Scheduler, SchedulerError,
    SchedulerFile, UninstallOptions, install_with_environment, uninstall_with,
};
use std::cell::{Cell, RefCell};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use tempfile::TempDir;

#[derive(Default)]
struct FakeScheduler {
    events: Rc<RefCell<Vec<String>>>,
    verify_live_calls: Rc<Cell<usize>>,
    verify_live_error: Option<&'static str>,
    prepare_error: Option<&'static str>,
    on_unregister: Option<Box<dyn FnOnce()>>,
    unverifiable_live_job: bool,
    fail_reload: bool,
    preflight_unregistration_calls: Rc<Cell<usize>>,
    preflight_unregistration_error: Option<&'static str>,
    on_preflight_unregistration: Option<Box<dyn FnOnce()>>,
    launchd_orphans: Vec<LaunchdOrphan>,
}

impl Scheduler for FakeScheduler {
    fn prepare_registration(
        &mut self,
        _platform: Platform,
        _environment: &InstallEnvironment,
    ) -> Result<(), SchedulerError> {
        match self.prepare_error {
            Some(message) => Err(SchedulerError(message.to_owned())),
            None => Ok(()),
        }
    }

    fn preflight_unregistration(
        &mut self,
        _platform: Platform,
        _files: &[SchedulerFile],
    ) -> Result<(), SchedulerError> {
        self.preflight_unregistration_calls
            .set(self.preflight_unregistration_calls.get() + 1);
        if let Some(callback) = self.on_preflight_unregistration.take() {
            callback();
        }
        match self.preflight_unregistration_error {
            Some(message) => Err(SchedulerError(message.to_owned())),
            None => Ok(()),
        }
    }

    fn register(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
    ) -> Result<(), SchedulerError> {
        self.events
            .borrow_mut()
            .push(format!("register:{platform:?}:{}", files.len()));
        if self.unverifiable_live_job {
            return Err(SchedulerError("bootstrap verification failed".into()));
        }
        Ok(())
    }

    fn verify_live(
        &mut self,
        _platform: Platform,
        files: &[SchedulerFile],
    ) -> Result<(), SchedulerError> {
        assert_eq!(files.len(), 1, "verify the receipt-bound definition only");
        self.verify_live_calls.set(self.verify_live_calls.get() + 1);
        match self.verify_live_error {
            Some(message) => Err(SchedulerError(message.to_owned())),
            None => Ok(()),
        }
    }

    fn unregister(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
    ) -> Result<(), SchedulerError> {
        self.events
            .borrow_mut()
            .push(format!("unregister:{platform:?}:{}", files.len()));
        if self.unverifiable_live_job {
            return Err(SchedulerError("live job identity differs".into()));
        }
        if let Some(callback) = self.on_unregister.take() {
            callback();
        }
        Ok(())
    }

    fn reload(
        &mut self,
        platform: Platform,
        _files: &[SchedulerFile],
    ) -> Result<(), SchedulerError> {
        self.events
            .borrow_mut()
            .push(format!("reload:{platform:?}"));
        if self.fail_reload {
            Err(SchedulerError(
                "fixture interrupted uninstall after scheduler cleanup".into(),
            ))
        } else {
            Ok(())
        }
    }

    fn verify_launchd_absent(&mut self, _files: &[SchedulerFile]) -> Result<(), SchedulerError> {
        self.events.borrow_mut().push("verify_absent".into());
        Ok(())
    }

    fn inspect_launchd_orphans(
        &mut self,
        _home: &Path,
    ) -> Result<Vec<LaunchdOrphan>, SchedulerError> {
        Ok(self.launchd_orphans.clone())
    }
}

struct Fixture {
    _temp: TempDir,
    root: PathBuf,
    home: PathBuf,
    cargo_home: PathBuf,
    state_dir: PathBuf,
    hook_root: PathBuf,
    gitconfig: PathBuf,
    ferun: PathBuf,
    cargo: PathBuf,
    rustc: PathBuf,
    rustdoc: PathBuf,
    inputs: PathBuf,
    worktree: PathBuf,
    git: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        let home = root.join("home");
        let cargo_home = root.join("cargo-home");
        let state_dir = root.join("state").join("ferun");
        let hook_root = root.join("ferun-hooks");
        let gitconfig = root.join("gitconfig");
        let bin = root.join("bin");
        for directory in [&home, &cargo_home, &bin, &hook_root] {
            fs::create_dir_all(directory).unwrap();
        }
        fs::write(&gitconfig, "").unwrap();
        let ferun = bin.join("ferun");
        let cargo = bin.join("cargo");
        let rustc = bin.join("rustc");
        let rustdoc = bin.join("rustdoc");
        for executable in [&ferun, &cargo, &rustc, &rustdoc] {
            fs::write(executable, "#!/bin/sh\nexit 0\n").unwrap();
            executable_mode(executable);
        }

        let worktree = root.join("repo");
        let target = worktree.join("target");
        fs::create_dir_all(&target).unwrap();
        fs::write(
            worktree.join("Cargo.toml"),
            "[package]\nname = \"fixture\"\n",
        )
        .unwrap();
        fs::write(
            target.join("CACHEDIR.TAG"),
            b"Signature: 8a477f597d28d172789f06886806bc55",
        )
        .unwrap();
        let inputs = root.join("inputs.json");
        fs::write(
            &inputs,
            format!(
                r#"{{"schema":"ferun.maintenance.inputs/v1","targets":[{{"worktree":"{}","target":"{}","cargo":"{}","audit":"{}"}}]}}"#,
                worktree.display(),
                target.display(),
                cargo.display(),
                root.join("audit.jsonl").display()
            ),
        )
        .unwrap();

        let git = find_binary("git");
        Self {
            _temp: temp,
            root,
            home,
            cargo_home,
            state_dir,
            hook_root,
            gitconfig,
            ferun,
            cargo,
            rustc,
            rustdoc,
            inputs,
            worktree,
            git,
        }
    }

    fn options(&self) -> InstallOptions {
        InstallOptions {
            ferun_executable: self.ferun.clone(),
            inputs: self.inputs.clone(),
            hook_root: self.hook_root.clone(),
            cargo: self.cargo.clone(),
            no_local_reuse: true,
            no_slim_debuginfo: false,
            home: self.home.clone(),
            cargo_home: self.cargo_home.clone(),
            state_dir: self.state_dir.clone(),
            git_executable: self.git.clone(),
            platform: Platform::Launchd,
            git_config_global: Some(self.gitconfig.clone()),
            git_config_no_system: true,
        }
    }

    fn uninstall_options(&self) -> UninstallOptions {
        UninstallOptions {
            home: self.home.clone(),
            cargo_home: self.cargo_home.clone(),
            state_dir: self.state_dir.clone(),
            git_executable: self.git.clone(),
            git_config_global: Some(self.gitconfig.clone()),
            git_config_no_system: true,
        }
    }

    fn environment_vars(&self) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
        vec![
            ("TMPDIR".into(), "/tmp/ferun-evidence".into()),
            ("CI".into(), "true".into()),
            ("CARGO_INCREMENTAL".into(), "0".into()),
            ("CARGO_CACHE_RUSTC_INFO".into(), "0".into()),
            ("CARGO_NET_OFFLINE".into(), "true".into()),
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("RUSTC".into(), self.rustc.as_os_str().to_owned()),
            ("RUSTDOC".into(), self.rustdoc.as_os_str().to_owned()),
            ("SECRET_TOKEN".into(), "must-not-be-stored".into()),
            ("RUSTFLAGS".into(), "-C target-cpu=native".into()),
            ("RUSTC_WRAPPER".into(), "/tmp/wrapper".into()),
        ]
    }

    fn environment(&self) -> InstallEnvironment {
        InstallEnvironment::from_vars(self.environment_vars())
    }

    fn receipt_path(&self) -> PathBuf {
        self.state_dir.join("install-receipt.json")
    }

    fn plist_path(&self) -> PathBuf {
        self.home
            .join("Library/LaunchAgents/io.github.ferun.maintenance.plist")
    }
}

fn executable_mode(path: &Path) {
    let mut permissions = fs::metadata(path).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(path, permissions).unwrap();
}

fn find_binary(name: &str) -> PathBuf {
    let path = std::env::var_os("PATH").expect("PATH");
    for directory in std::env::split_paths(&path) {
        let candidate = directory.join(name);
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!("{name} is not on PATH");
}

fn receipt(value: &Path) -> serde_json::Value {
    serde_json::from_slice(&fs::read(value).unwrap()).unwrap()
}

fn label_and_paths(plist: &str) -> (String, PathBuf, PathBuf) {
    let start = plist
        .find("<string>io.github.ferun.maintenance.")
        .expect("label")
        + "<string>".len();
    let end = start + plist[start..].find("</string>").unwrap();
    let label = plist[start..end].to_owned();
    let stdout = plist
        .split("<key>StandardOutPath</key>\n  <string>")
        .nth(1)
        .and_then(|text| text.split("</string>").next())
        .map(PathBuf::from)
        .expect("stdout path");
    let stderr = plist
        .split("<key>StandardErrorPath</key>\n  <string>")
        .nth(1)
        .and_then(|text| text.split("</string>").next())
        .map(PathBuf::from)
        .expect("stderr path");
    (label, stdout, stderr)
}

#[test]
fn plist_carries_only_the_allowlisted_environment_and_owned_logs() {
    let fixture = Fixture::new();
    let mut scheduler = FakeScheduler::default();
    let report =
        install_with_environment(&fixture.options(), &mut scheduler, &fixture.environment())
            .unwrap();

    let plist = fs::read_to_string(fixture.plist_path()).unwrap();
    let (label, stdout, stderr) = label_and_paths(&plist);

    let expected_target = format!("gui/{}/{}", effective_uid(), label);
    assert_eq!(
        report.scheduler.service_target.as_deref(),
        Some(expected_target.as_str())
    );
    assert_eq!(
        report.scheduler.stdout_path.as_deref(),
        Some(stdout.as_path())
    );
    assert_eq!(
        report.scheduler.stderr_path.as_deref(),
        Some(stderr.as_path())
    );
    assert_eq!(stdout.parent(), Some(fixture.state_dir.as_path()));
    assert_eq!(stderr.parent(), Some(fixture.state_dir.as_path()));
    assert_eq!(fs::read(&stdout).unwrap(), b"");
    assert_eq!(fs::read(&stderr).unwrap(), b"");

    for expected in [
        "<key>HOME</key>",
        "<key>CARGO_HOME</key>",
        "<key>TMPDIR</key>",
        "<key>CI</key>",
        "<key>CARGO_INCREMENTAL</key>",
        "<key>PATH</key>",
        "<key>CARGO_CACHE_RUSTC_INFO</key>",
        "<key>CARGO_NET_OFFLINE</key>",
        "<key>RUSTC</key>",
        "<key>RUSTDOC</key>",
    ] {
        assert!(plist.contains(expected), "missing {expected}");
    }
    for forbidden in [
        "SECRET_TOKEN",
        "RUSTFLAGS",
        "RUSTC_WRAPPER",
        "must-not-be-stored",
    ] {
        assert!(!plist.contains(forbidden), "captured {forbidden}");
        assert!(
            !fs::read_to_string(fixture.receipt_path())
                .unwrap()
                .contains(forbidden)
        );
    }

    assert!(plist.contains("<string>maintain</string>"));
    assert!(plist.contains("<string>--inputs</string>"));
    assert_eq!(
        plist.matches("<string>maintain</string>").count(),
        1,
        "argv must stay exactly [ferun, maintain, --inputs, inputs]"
    );

    let receipt = receipt(&fixture.receipt_path());
    let environment = receipt["scheduler"]["files"][0]["launchd_evidence"]["environment"]
        .as_array()
        .unwrap();
    assert!(
        environment
            .iter()
            .all(|entry| entry["name"].as_str().is_some() && entry["value"].as_str().is_some())
    );
    assert_eq!(
        receipt["scheduler"]["files"][0]["launchd_evidence"]["service_target"].as_str(),
        report.scheduler.service_target.as_deref()
    );

    assert_eq!(
        report.hook.hook_path,
        fixture.hook_root.join("post-checkout")
    );
    assert_eq!(
        report.profile.as_ref().unwrap().path,
        fixture.cargo_home.join("config.toml")
    );
    assert_eq!(report.receipt, fixture.receipt_path());
}

fn sweep(root: &Path) -> Vec<(PathBuf, Option<Vec<u8>>)> {
    let mut out = Vec::new();
    fn walk(root: &Path, path: &Path, out: &mut Vec<(PathBuf, Option<Vec<u8>>)>) {
        for entry in fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            let child = entry.path();
            let relative = child.strip_prefix(root).unwrap().to_path_buf();
            let metadata = fs::symlink_metadata(&child).unwrap();
            if metadata.is_dir() {
                out.push((relative, None));
                walk(root, &child, out);
            } else {
                out.push((relative, Some(fs::read(&child).unwrap())));
            }
        }
    }
    walk(root, root, &mut out);
    out.sort();
    out
}

fn orphan_candidate(fixture: &Fixture, nonce: &str) -> LaunchdOrphan {
    let path = fixture
        .home
        .join("Library/LaunchAgents")
        .join(format!("io.github.ferun.maintenance.{nonce}.plist"));
    fs::write(&path, b"unrecorded candidate bytes are never parsed").unwrap();
    LaunchdOrphan {
        path,
        target: format!(
            "gui/{}/io.github.ferun.maintenance.{nonce}",
            effective_uid()
        ),
        status: "file owner=501 mode=644 nlink=1; launchctl print exited Some(0)".to_owned(),
    }
}

#[test]
fn case_a_valid_receipt_preflights_then_removes_only_the_exact_owned_paths() {
    let fixture = Fixture::new();
    let mut scheduler = FakeScheduler::default();
    let report =
        install_with_environment(&fixture.options(), &mut scheduler, &fixture.environment())
            .unwrap();
    let stdout = report.scheduler.stdout_path.unwrap();
    let stderr = report.scheduler.stderr_path.unwrap();
    let removed = uninstall_with(&fixture.uninstall_options(), &mut scheduler).unwrap();
    assert!(removed.removed);
    assert_eq!(scheduler.preflight_unregistration_calls.get(), 1);
    assert!(
        scheduler
            .events
            .borrow()
            .iter()
            .any(|event| event == "unregister:Launchd:1")
    );
    for path in [fixture.plist_path(), stdout, stderr, fixture.receipt_path()] {
        assert!(!path.exists(), "{} must be removed", path.display());
    }
}

#[test]
fn case_b_missing_recorded_plist_is_never_recreated_and_owned_logs_receipt_are_removed() {
    let fixture = Fixture::new();
    let mut scheduler = FakeScheduler::default();
    let report =
        install_with_environment(&fixture.options(), &mut scheduler, &fixture.environment())
            .unwrap();
    let stdout = report.scheduler.stdout_path.unwrap();
    let stderr = report.scheduler.stderr_path.unwrap();
    fs::remove_file(fixture.plist_path()).unwrap();
    let removed = uninstall_with(&fixture.uninstall_options(), &mut scheduler).unwrap();
    assert!(removed.removed);
    assert!(
        !fixture.plist_path().exists(),
        "the missing plist is not recreated"
    );
    assert!(!stdout.exists() && !stderr.exists());
    assert!(!fixture.receipt_path().exists());
    assert!(
        scheduler
            .events
            .borrow()
            .iter()
            .any(|event| event == "unregister:Launchd:1"),
        "the exact recorded label is still offered for stop"
    );
}

#[test]
fn case_c_present_drift_refuses_every_stop_and_delete() {
    let fixture = Fixture::new();
    let mut scheduler = FakeScheduler::default();
    install_with_environment(&fixture.options(), &mut scheduler, &fixture.environment()).unwrap();
    let plist = fixture.plist_path();
    fs::write(&plist, b"user edit").unwrap();
    scheduler.preflight_unregistration_error = Some(
        "launchd plist /fixture/io.github.ferun.maintenance.plist sha256: expected aa, actual bb; nothing was stopped or removed; manual: launchctl bootout 'gui/501/io.github.ferun.maintenance.12345678123456781234567812345678'; rm -f -- '/fixture/io.github.ferun.maintenance.plist'",
    );
    let before = sweep(&fixture.root);
    let error = uninstall_with(&fixture.uninstall_options(), &mut scheduler).unwrap_err();
    let text = error.to_string();
    assert!(text.contains("sha256: expected aa, actual bb"), "{text}");
    assert!(text.contains("nothing was stopped or removed"), "{text}");
    assert!(text.contains("manual: launchctl bootout"), "{text}");
    assert!(text.contains("rm -f --"), "{text}");
    assert_eq!(sweep(&fixture.root), before, "drift must change nothing");
    assert!(
        !scheduler
            .events
            .borrow()
            .iter()
            .any(|event| event.starts_with("unregister:")),
        "no stop is attempted after present drift"
    );
}

#[test]
fn case_d_missing_or_damaged_receipt_reports_candidates_without_touching_them() {
    for variant in [
        "missing", "invalid", "symlink", "writable", "location", "uid", "nonce",
    ] {
        let mut fixture = Fixture::new();
        let home = fixture.root.join("home's $data");
        fs::rename(&fixture.home, &home).unwrap();
        fixture.home = home;
        let mut scheduler = FakeScheduler::default();
        install_with_environment(&fixture.options(), &mut scheduler, &fixture.environment())
            .unwrap();
        let candidate = orphan_candidate(&fixture, "abcdefabcdefabcdefabcdefabcdefab");
        let receipt_path = fixture.receipt_path();
        match variant {
            "missing" => fs::remove_file(&receipt_path).unwrap(),
            "invalid" => fs::write(&receipt_path, b"{ not json").unwrap(),
            "symlink" => {
                let foreign = fixture.root.join("foreign-receipt.json");
                fs::copy(&receipt_path, &foreign).unwrap();
                fs::remove_file(&receipt_path).unwrap();
                std::os::unix::fs::symlink(&foreign, &receipt_path).unwrap();
            }
            "writable" => {
                fs::set_permissions(&receipt_path, fs::Permissions::from_mode(0o666)).unwrap();
            }
            "location" | "uid" | "nonce" => {
                let mut edited = receipt(&receipt_path);
                let file = &mut edited["scheduler"]["files"][0];
                match variant {
                    "location" => {
                        edited["profile"]["path"] =
                            serde_json::json!(fixture.root.join("other.toml"));
                    }
                    "uid" => {
                        let target = file["launchd_evidence"]["service_target"].as_str().unwrap();
                        let label = target.rsplit_once('/').unwrap().1;
                        file["launchd_evidence"]["service_target"] =
                            serde_json::json!(format!("gui/{}/{label}", effective_uid() + 1));
                    }
                    "nonce" => file["launchd_nonce"] = serde_json::json!("not-a-nonce"),
                    _ => unreachable!(),
                }
                fs::write(&receipt_path, serde_json::to_vec(&edited).unwrap()).unwrap();
            }
            _ => unreachable!(),
        }
        scheduler.launchd_orphans = vec![candidate.clone()];
        scheduler.events.borrow_mut().clear();
        let before = sweep(&fixture.root);
        let error = uninstall_with(&fixture.uninstall_options(), &mut scheduler).unwrap_err();
        let text = error.to_string();
        assert!(
            text.contains(&candidate.path.display().to_string()),
            "{variant}: {text}"
        );
        assert!(
            text.contains("nothing was stopped or removed"),
            "{variant}: {text}"
        );
        let expected_command = format!(
            "manual: launchctl bootout '{}'; rm -f -- '{}/home'\\''s $data/Library/LaunchAgents/{}'",
            candidate.target,
            fixture.root.display(),
            candidate.path.file_name().unwrap().to_str().unwrap(),
        );
        assert!(text.contains(&expected_command), "{variant}: {text}");
        assert!(text.contains(&candidate.status), "{variant}: {text}");
        assert_eq!(
            scheduler.preflight_unregistration_calls.get(),
            0,
            "{variant}"
        );
        assert!(
            scheduler.events.borrow().is_empty(),
            "{variant}: no stop or reload"
        );
        assert_eq!(sweep(&fixture.root), before, "{variant}: no changes");
        assert!(candidate.path.exists());
    }
}

#[test]
fn untrusted_receipt_after_load_is_report_only_before_stop_or_cleanup() {
    let fixture = Fixture::new();
    let mut scheduler = FakeScheduler::default();
    let report =
        install_with_environment(&fixture.options(), &mut scheduler, &fixture.environment())
            .unwrap();
    let stdout = report.scheduler.stdout_path.unwrap();
    let stderr = report.scheduler.stderr_path.unwrap();
    let candidate = orphan_candidate(&fixture, "abcdefabcdefabcdefabcdefabcdefab");
    scheduler.launchd_orphans = vec![candidate.clone()];
    let receipt_path = fixture.receipt_path();
    scheduler.on_preflight_unregistration = Some(Box::new(move || {
        fs::write(&receipt_path, b"{ damaged after load").unwrap();
    }));

    let error = uninstall_with(&fixture.uninstall_options(), &mut scheduler).unwrap_err();
    let text = error.to_string();
    assert!(
        text.contains("install receipt is untrusted")
            || text.contains("install receipt is invalid")
            || text.contains("changed before stop or cleanup"),
        "{text}"
    );
    assert!(
        text.contains(&candidate.path.display().to_string()),
        "{text}"
    );
    assert!(text.contains("nothing was stopped or removed"), "{text}");
    assert!(
        !scheduler
            .events
            .borrow()
            .iter()
            .any(|event| event.starts_with("unregister:")),
        "no stop is attempted after the receipt became untrusted"
    );
    assert!(fixture.plist_path().exists());
    assert!(stdout.exists() && stderr.exists());
}

#[test]
fn case_e_unrecorded_prefix_plists_are_reported_untouched() {
    let fixture = Fixture::new();
    let mut scheduler = FakeScheduler::default();
    let installed =
        install_with_environment(&fixture.options(), &mut scheduler, &fixture.environment())
            .unwrap();
    let candidate = orphan_candidate(&fixture, "abcdefabcdefabcdefabcdefabcdefab");
    let target = installed.scheduler.service_target.as_deref().unwrap();
    let same_nonce = orphan_candidate(&fixture, target.rsplit_once('.').unwrap().1);
    scheduler.launchd_orphans = vec![candidate.clone(), same_nonce.clone()];
    scheduler.events.borrow_mut().clear();
    let removed = uninstall_with(&fixture.uninstall_options(), &mut scheduler).unwrap();
    assert!(removed.removed);
    let json = serde_json::to_value(&removed).unwrap();
    assert_eq!(
        json["launchd_untouched"],
        serde_json::json!([{"path": candidate.path, "status": candidate.status}]),
    );
    for path in [candidate.path, same_nonce.path] {
        assert_eq!(
            fs::read(path).unwrap(),
            b"unrecorded candidate bytes are never parsed"
        );
    }
    assert_eq!(
        scheduler.events.borrow().as_slice(),
        ["unregister:Launchd:1", "reload:Launchd"]
    );
    assert!(!fixture.plist_path().exists());
    assert!(!fixture.receipt_path().exists());
}

#[test]
fn pending_live_receipt_uses_the_exact_recorded_label_and_recovers() {
    let fixture = Fixture::new();
    let mut scheduler = FakeScheduler::default();
    install_with_environment(&fixture.options(), &mut scheduler, &fixture.environment()).unwrap();
    let mut value: serde_json::Value =
        serde_json::from_slice(&fs::read(fixture.receipt_path()).unwrap()).unwrap();
    value["pending"] = serde_json::Value::Bool(true);
    value["scheduler"]["registered"] = serde_json::Value::Bool(false);
    fs::write(
        fixture.receipt_path(),
        serde_json::to_vec_pretty(&value).unwrap(),
    )
    .unwrap();
    scheduler.events.borrow_mut().clear();
    let removed = uninstall_with(&fixture.uninstall_options(), &mut scheduler).unwrap();
    assert!(removed.removed);
    assert!(removed.recovered_pending);
    assert_eq!(
        scheduler.events.borrow().as_slice(),
        &[
            "unregister:Launchd:1".to_owned(),
            "reload:Launchd".to_owned()
        ],
        "a pending launchd receipt still stops only its exact recorded label"
    );
    assert!(!fixture.plist_path().exists());
    assert!(!fixture.receipt_path().exists());
}

fn effective_uid() -> u32 {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() }
}

#[test]
fn reinstall_keeps_appended_bytes_and_uninstall_removes_exact_paths() {
    let fixture = Fixture::new();
    let mut scheduler = FakeScheduler::default();
    let report =
        install_with_environment(&fixture.options(), &mut scheduler, &fixture.environment())
            .unwrap();
    let stdout = report.scheduler.stdout_path.clone().unwrap();
    fs::write(&stdout, b"first run\n").unwrap();

    let again =
        install_with_environment(&fixture.options(), &mut scheduler, &fixture.environment())
            .unwrap();
    assert!(!again.changed);
    assert_eq!(
        fs::read(&stdout).unwrap(),
        b"first run\n",
        "install must not truncate"
    );
    assert_eq!(scheduler.events.borrow().len(), 1);

    let removed = uninstall_with(&fixture.uninstall_options(), &mut scheduler).unwrap();
    assert!(removed.removed);
    assert!(!stdout.exists());
    assert!(!report.scheduler.stderr_path.unwrap().exists());
    assert!(!fixture.plist_path().exists());
    assert!(!fixture.receipt_path().exists());
}

#[test]
fn rejected_registration_preparation_never_writes_install_artifacts_or_attempts_rollback() {
    let fixture = Fixture::new();
    let mut scheduler = FakeScheduler {
        prepare_error: Some("diagnostic scratch refused"),
        unverifiable_live_job: true,
        ..FakeScheduler::default()
    };
    let error =
        install_with_environment(&fixture.options(), &mut scheduler, &fixture.environment())
            .unwrap_err();
    assert!(error.to_string().contains("diagnostic scratch refused"));
    assert!(scheduler.events.borrow().is_empty());
    assert!(!fixture.state_dir.exists());
    assert!(!fixture.plist_path().exists());
    assert!(fixture.hook_root.read_dir().unwrap().next().is_none());
    assert!(fixture.cargo_home.read_dir().unwrap().next().is_none());
    assert!(fs::read(&fixture.gitconfig).unwrap().is_empty());
}

#[test]
fn repeat_owned_install_verifies_the_receipt_bound_service_without_re_registering() {
    let fixture = Fixture::new();
    let mut scheduler = FakeScheduler::default();
    install_with_environment(&fixture.options(), &mut scheduler, &fixture.environment()).unwrap();
    let plist = fs::read(fixture.plist_path()).unwrap();
    let receipt = fs::read(fixture.receipt_path()).unwrap();
    assert_eq!(scheduler.verify_live_calls.get(), 0);
    scheduler.prepare_error = Some("repeat must not prepare diagnostic scratch");

    let again =
        install_with_environment(&fixture.options(), &mut scheduler, &fixture.environment())
            .unwrap();
    assert!(!again.changed);
    assert_eq!(scheduler.verify_live_calls.get(), 1);
    assert_eq!(
        scheduler.events.borrow().as_slice(),
        &["register:Launchd:1".to_owned()],
        "a repeated install only verifies; it never registers or unregisters"
    );
    assert_eq!(fs::read(fixture.plist_path()).unwrap(), plist);
    assert_eq!(fs::read(fixture.receipt_path()).unwrap(), receipt);
}

#[test]
fn repeat_install_refuses_an_unknown_live_identity_without_re_registering_or_booting_out() {
    let fixture = Fixture::new();
    let mut scheduler = FakeScheduler::default();
    install_with_environment(&fixture.options(), &mut scheduler, &fixture.environment()).unwrap();
    let plist = fs::read(fixture.plist_path()).unwrap();
    let receipt = fs::read(fixture.receipt_path()).unwrap();

    scheduler.verify_live_error = Some(
        "launchd plist /fixture/io.github.ferun.maintenance.plist sha256: expected 00, actual 11; refusing to touch it",
    );
    let error =
        install_with_environment(&fixture.options(), &mut scheduler, &fixture.environment())
            .unwrap_err();
    assert!(
        error.to_string().contains("sha256: expected 00, actual 11"),
        "{error}"
    );
    assert!(
        error.to_string().contains("refusing to touch it"),
        "{error}"
    );
    assert_eq!(scheduler.verify_live_calls.get(), 1);
    assert_eq!(
        scheduler.events.borrow().as_slice(),
        &["register:Launchd:1".to_owned()],
        "an unknown matching label must not be booted out or re-registered"
    );
    assert_eq!(fs::read(fixture.plist_path()).unwrap(), plist);
    assert_eq!(fs::read(fixture.receipt_path()).unwrap(), receipt);
}

#[test]
fn a_symlinked_log_is_drift_and_uninstall_touches_nothing() {
    let fixture = Fixture::new();
    let mut scheduler = FakeScheduler::default();
    let report =
        install_with_environment(&fixture.options(), &mut scheduler, &fixture.environment())
            .unwrap();
    let stdout = report.scheduler.stdout_path.unwrap();
    let foreign = fixture.root.join("foreign.log");
    fs::write(&foreign, b"foreign\n").unwrap();
    fs::remove_file(&stdout).unwrap();
    std::os::unix::fs::symlink(&foreign, &stdout).unwrap();

    let plans = fs::read(fixture.plist_path()).unwrap();
    let error = uninstall_with(&fixture.uninstall_options(), &mut scheduler).unwrap_err();
    assert!(error.to_string().contains("launchd log"), "{error}");
    assert_eq!(fs::read(&foreign).unwrap(), b"foreign\n");
    assert_eq!(fs::read(fixture.plist_path()).unwrap(), plans);
    assert!(!fs::read(fixture.receipt_path()).unwrap().is_empty());
}

#[test]
fn install_refuses_unsafe_ancestry_before_creating_state_directories() {
    let fixture = Fixture::new();
    let mut scheduler = FakeScheduler::default();
    let mut options = fixture.options();
    let alias = fixture.root.join("state-alias");
    std::os::unix::fs::symlink(&fixture.home, &alias).unwrap();
    options.state_dir = alias.join("new").join("ferun");
    assert!(install_with_environment(&options, &mut scheduler, &fixture.environment()).is_err());
    assert!(!fixture.home.join("new").exists());
    assert!(!fixture.plist_path().exists());
    assert!(scheduler.events.borrow().is_empty());
}

#[test]
fn log_replaced_during_unregistration_is_never_deleted() {
    let fixture = Fixture::new();
    let mut scheduler = FakeScheduler::default();
    let report =
        install_with_environment(&fixture.options(), &mut scheduler, &fixture.environment())
            .unwrap();
    let stdout = report.scheduler.stdout_path.unwrap();
    let name = stdout.clone();
    let replacement = fixture.root.join("replacement");
    fs::write(&replacement, b"unowned bytes").unwrap();
    fs::set_permissions(&replacement, fs::Permissions::from_mode(0o600)).unwrap();
    scheduler.on_unregister = Some(Box::new(move || {
        fs::rename(replacement, name).unwrap();
    }));

    let error = uninstall_with(&fixture.uninstall_options(), &mut scheduler).unwrap_err();
    assert!(error.to_string().contains("launchd log"), "{error}");
    assert_eq!(fs::read(stdout).unwrap(), b"unowned bytes");
    assert!(fixture.receipt_path().exists());
}

#[test]
fn unverifiable_registration_retains_pending_receipt_and_logs() {
    let fixture = Fixture::new();
    let mut scheduler = FakeScheduler {
        unverifiable_live_job: true,
        ..Default::default()
    };
    let error =
        install_with_environment(&fixture.options(), &mut scheduler, &fixture.environment())
            .unwrap_err();
    assert!(
        error.to_string().contains("pending receipt retained"),
        "{error}"
    );
    assert_eq!(receipt(&fixture.receipt_path())["pending"], true);
    let (_, stdout, stderr) = label_and_paths(&fs::read_to_string(fixture.plist_path()).unwrap());
    assert!(stdout.is_file() && stderr.is_file());
}

#[test]
fn only_recorded_interrupted_uninstall_accepts_missing_log_leaves() {
    for interrupted in [false, true] {
        let fixture = Fixture::new();
        let mut scheduler = FakeScheduler::default();
        let report =
            install_with_environment(&fixture.options(), &mut scheduler, &fixture.environment())
                .unwrap();
        if interrupted {
            scheduler.fail_reload = true;
            let error = uninstall_with(&fixture.uninstall_options(), &mut scheduler).unwrap_err();
            assert!(error.to_string().contains("fixture interrupted"), "{error}");
            scheduler.fail_reload = false;
        } else {
            fs::remove_file(report.scheduler.stdout_path.unwrap()).unwrap();
        }
        let retry = uninstall_with(&fixture.uninstall_options(), &mut scheduler);
        if interrupted {
            assert!(retry.unwrap().removed);
            assert!(
                scheduler
                    .events
                    .borrow()
                    .iter()
                    .any(|event| event == "verify_absent")
            );
        } else {
            assert!(retry.unwrap_err().to_string().contains("launchd log"));
            assert_eq!(scheduler.events.borrow().len(), 1);
        }
    }
}

#[test]
fn reinstall_refuses_stale_cargo_overrides_instead_of_reporting_unchanged() {
    let fixture = Fixture::new();
    let mut scheduler = FakeScheduler::default();
    install_with_environment(&fixture.options(), &mut scheduler, &fixture.environment()).unwrap();

    let mut changed = fixture.environment_vars();
    changed.retain(|(name, _)| name != "CARGO_INCREMENTAL");
    let error = install_with_environment(
        &fixture.options(),
        &mut scheduler,
        &InstallEnvironment::from_vars(changed),
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("different launchd environment"),
        "{error}"
    );

    let mut stale_rustc = fixture.environment_vars();
    for (name, value) in &mut stale_rustc {
        if name == "RUSTC" {
            *value = fixture.rustdoc.as_os_str().to_owned();
        }
    }
    let error = install_with_environment(
        &fixture.options(),
        &mut scheduler,
        &InstallEnvironment::from_vars(stale_rustc),
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("different launchd environment"),
        "{error}"
    );
    assert_eq!(scheduler.events.borrow().len(), 1);
}

#[test]
fn replaced_or_nonprivate_logs_never_pass_idempotence_or_delete() {
    let fixture = Fixture::new();
    let mut scheduler = FakeScheduler::default();
    let report =
        install_with_environment(&fixture.options(), &mut scheduler, &fixture.environment())
            .unwrap();
    let stdout = report.scheduler.stdout_path.clone().unwrap();
    fs::remove_file(&stdout).unwrap();
    fs::write(&stdout, b"replacement\n").unwrap();
    let before = fs::read(fixture.plist_path()).unwrap();

    let error =
        install_with_environment(&fixture.options(), &mut scheduler, &fixture.environment())
            .unwrap_err();
    assert!(error.to_string().contains("launchd log"), "{error}");
    let error = uninstall_with(&fixture.uninstall_options(), &mut scheduler).unwrap_err();
    assert!(error.to_string().contains("launchd log"), "{error}");
    assert_eq!(fs::read(&stdout).unwrap(), b"replacement\n");
    assert_eq!(fs::read(fixture.plist_path()).unwrap(), before);
    assert!(fixture.receipt_path().is_file());

    let private = Fixture::new();
    let mut scheduler = FakeScheduler::default();
    let report =
        install_with_environment(&private.options(), &mut scheduler, &private.environment())
            .unwrap();
    let stdout = report.scheduler.stdout_path.unwrap();
    let mut permissions = fs::metadata(&stdout).unwrap().permissions();
    permissions.set_mode(0o644);
    fs::set_permissions(&stdout, permissions).unwrap();
    let error =
        install_with_environment(&private.options(), &mut scheduler, &private.environment())
            .unwrap_err();
    assert!(error.to_string().contains("launchd log"), "{error}");

    fs::remove_file(&stdout).unwrap();
    let error =
        install_with_environment(&private.options(), &mut scheduler, &private.environment())
            .unwrap_err();
    assert!(error.to_string().contains("launchd log"), "{error}");
}

#[test]
fn worktree_add_hook_sees_measured_cargo_environment_and_routes_the_new_tree() {
    let fixture = Fixture::new();
    let record = fixture.root.join("hook-record");
    fs::write(
        &fixture.ferun,
        format!(
            "#!/bin/sh\n\
             printf 'invoked\\n' > '{}'\n\
             for arg in \"$@\"; do printf 'arg=%s\\n' \"$arg\" >> '{}'; done\n\
             printf 'env_CARGO_HOME=%s\\n' \"${{CARGO_HOME-}}\" >> '{}'\n\
             printf 'env_CARGO_INCREMENTAL=%s\\n' \"${{CARGO_INCREMENTAL-}}\" >> '{}'\n\
             printf 'env_CI=%s\\n' \"${{CI-}}\" >> '{}'\n\
             exit 0\n",
            record.display(),
            record.display(),
            record.display(),
            record.display(),
            record.display(),
        ),
    )
    .unwrap();
    executable_mode(&fixture.ferun);

    let mut scheduler = FakeScheduler::default();
    install_with_environment(&fixture.options(), &mut scheduler, &fixture.environment()).unwrap();

    git(&fixture.worktree, &fixture, &["init", "-q", "-b", "main"]);
    git(
        &fixture.worktree,
        &fixture,
        &["config", "user.name", "Test"],
    );
    git(
        &fixture.worktree,
        &fixture,
        &["config", "user.email", "test@example.invalid"],
    );
    git(&fixture.worktree, &fixture, &["add", "Cargo.toml"]);
    git(
        &fixture.worktree,
        &fixture,
        &["commit", "-q", "-m", "test(fixture): baseline"],
    );

    let linked = fixture.root.join("linked");
    let mut command = std::process::Command::new(&fixture.git);
    command
        .args([
            "worktree",
            "add",
            "-q",
            "-b",
            "linked",
            linked.to_str().unwrap(),
            "main",
        ])
        .current_dir(&fixture.worktree);
    isolate_git(&mut command, &fixture);
    command.env("CARGO_HOME", &fixture.cargo_home);
    command.env("CARGO_INCREMENTAL", "0");
    command.env("CI", "true");
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "git worktree add: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let recorded = fs::read_to_string(&record).unwrap();
    assert!(recorded.contains("invoked"));
    assert!(recorded.contains("arg=hook-seed"));
    assert!(recorded.contains(&format!("arg={}", linked.display())));
    assert!(recorded.contains(&format!("env_CARGO_HOME={}", fixture.cargo_home.display())));
    assert!(recorded.contains("env_CARGO_INCREMENTAL=0"));
    assert!(recorded.contains("env_CI=true"));
}

fn git(cwd: &Path, fixture: &Fixture, args: &[&str]) {
    let mut command = std::process::Command::new(&fixture.git);
    command.args(args).current_dir(cwd);
    isolate_git(&mut command, fixture);
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn isolate_git(command: &mut std::process::Command, fixture: &Fixture) {
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .env("HOME", &fixture.home)
        .env("XDG_CONFIG_HOME", fixture.home.join(".config"))
        .env("GIT_CONFIG_GLOBAL", &fixture.gitconfig)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TEMPLATE_DIR", "");
}
