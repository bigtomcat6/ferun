//! Focused ordinary-install regressions.
//!
//! Every test uses a disposable home, CARGO_HOME, state directory, isolated
//! Git global config, and an injected fake scheduler. No test registers a real
//! launchd/systemd/Task Scheduler entry or runs Cargo, seed, or GC.

#![cfg(unix)]

use ferun::install::{
    InstallError, InstallOptions, NonRegistration, Platform, RegistrationState, Scheduler,
    SchedulerError, SchedulerFile, SchedulerLink, SchedulerRefusal, UninstallOptions, install_with,
    uninstall_with,
};
use std::cell::RefCell;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use tempfile::TempDir;

#[derive(Default)]
struct FakeScheduler {
    events: Rc<RefCell<Vec<String>>>,
    fail_register: bool,
    fail_unregister: bool,
    non_registration: Option<SchedulerRefusal>,
    registration_state: RegistrationState,
}

impl Scheduler for FakeScheduler {
    fn registration_state(&self) -> RegistrationState {
        self.registration_state
    }

    fn non_registration(&self, platform: Platform) -> Option<SchedulerRefusal> {
        self.non_registration
            .clone()
            .filter(|refusal| refusal.platform == platform)
    }

    fn register(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
    ) -> Result<(), ferun::install::SchedulerError> {
        if self.fail_register {
            return Err(ferun::install::SchedulerError(
                "fake scheduler refused registration".to_owned(),
            ));
        }
        self.events
            .borrow_mut()
            .push(format!("register:{platform:?}:{}", files.len()));
        Ok(())
    }

    fn unregister(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
    ) -> Result<(), ferun::install::SchedulerError> {
        self.events
            .borrow_mut()
            .push(format!("unregister:{platform:?}:{}", files.len()));
        if self.fail_unregister {
            return Err(ferun::install::SchedulerError(
                "fake scheduler could not establish absence".to_owned(),
            ));
        }
        Ok(())
    }

    fn preflight_files(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
    ) -> Result<(), SchedulerError> {
        for file in files {
            if fs::symlink_metadata(&file.path).is_ok() {
                return Err(SchedulerError(format!(
                    "refusing to adopt existing scheduler definition {}",
                    file.path.display()
                )));
            }
        }
        if platform == Platform::SystemdUser
            && let Some((path, _)) = systemd_link(files)
            && let Some(parent) = path.parent()
            && let Ok(metadata) = fs::symlink_metadata(parent)
            && (metadata.file_type().is_symlink() || !metadata.is_dir())
        {
            return Err(SchedulerError(format!(
                "systemd wants directory {} is not a real directory",
                parent.display()
            )));
        }
        Ok(())
    }

    fn register_bound(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
    ) -> Result<Vec<SchedulerLink>, SchedulerError> {
        self.register(platform, files)?;
        if platform != Platform::SystemdUser {
            return Ok(Vec::new());
        }
        let (path, target) = systemd_link(files).ok_or_else(|| {
            SchedulerError("fake systemd registration requires a timer file".to_owned())
        })?;
        let parent = path.parent().expect("fake enable link has a parent");
        fs::create_dir_all(parent).map_err(|error| {
            SchedulerError(format!(
                "cannot create fake systemd wants directory {}: {error}",
                parent.display()
            ))
        })?;
        std::os::unix::fs::symlink(&target, &path).map_err(|error| {
            SchedulerError(format!(
                "cannot publish fake systemd enable link {}: {error}",
                path.display()
            ))
        })?;
        Ok(vec![inspect_fake_link(&path, &target)?])
    }

    fn unregister_bound(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
        links: &[SchedulerLink],
    ) -> Result<(), SchedulerError> {
        self.events
            .borrow_mut()
            .push(format!("unregister:{platform:?}:{}", files.len()));
        if self.fail_unregister {
            return Err(SchedulerError(
                "fake scheduler could not establish absence".to_owned(),
            ));
        }
        if platform != Platform::SystemdUser {
            return Ok(());
        }
        let Some((path, target)) = systemd_link(files) else {
            return Ok(());
        };
        if links.is_empty() {
            return match fs::symlink_metadata(&path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Ok(_) => Err(SchedulerError(format!(
                    "fake systemd enable link {} appeared without a receipt-bound identity",
                    path.display()
                ))),
                Err(error) => Err(SchedulerError(format!(
                    "cannot inspect fake systemd enable link {}: {error}",
                    path.display()
                ))),
            };
        }
        let expected = inspect_fake_link(&path, &target)?;
        let [link] = links else {
            return Err(SchedulerError(
                "fake systemd receipt must bind exactly one enable link".to_owned(),
            ));
        };
        if link != &expected {
            return Err(SchedulerError(format!(
                "fake systemd enable link {} does not match the receipt-owned identity",
                path.display()
            )));
        }
        fs::remove_file(&path).map_err(|error| {
            SchedulerError(format!(
                "cannot remove fake systemd enable link {}: {error}",
                path.display()
            ))
        })?;
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Ok(_) => Err(SchedulerError(format!(
                "fake systemd enable link {} reappeared during cleanup",
                path.display()
            ))),
            Err(error) => Err(SchedulerError(format!(
                "cannot prove fake systemd enable link {} is absent: {error}",
                path.display()
            ))),
        }
    }

    fn verify_live_bound(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
        links: &[SchedulerLink],
    ) -> Result<(), SchedulerError> {
        if platform != Platform::SystemdUser {
            return Ok(());
        }
        for file in files {
            let current = fs::read(&file.path).map_err(|error| {
                SchedulerError(format!(
                    "cannot read fake scheduler definition {}: {error}",
                    file.path.display()
                ))
            })?;
            if current != file.contents {
                return Err(SchedulerError(format!(
                    "fake scheduler definition {} changed after install",
                    file.path.display()
                )));
            }
        }
        let (path, target) = systemd_link(files).ok_or_else(|| {
            SchedulerError("fake registered scheduler has no timer file".to_owned())
        })?;
        let expected = inspect_fake_link(&path, &target)?;
        if links.len() != 1 || links[0] != expected {
            return Err(SchedulerError(format!(
                "fake systemd enable link {} does not match the receipt-owned identity",
                path.display()
            )));
        }
        Ok(())
    }

    fn verify_absent(
        &mut self,
        platform: Platform,
        files: &[SchedulerFile],
        _links: &[SchedulerLink],
    ) -> Result<(), SchedulerError> {
        if platform != Platform::SystemdUser {
            return Ok(());
        }
        for file in files {
            if fs::symlink_metadata(&file.path).is_ok() {
                return Err(SchedulerError(format!(
                    "fake scheduler definition {} is still present after removal",
                    file.path.display()
                )));
            }
        }
        if let Some((path, _)) = systemd_link(files)
            && fs::symlink_metadata(&path).is_ok()
        {
            return Err(SchedulerError(format!(
                "fake systemd enable link {} reappeared during cleanup",
                path.display()
            )));
        }
        Ok(())
    }

    fn reload(
        &mut self,
        platform: Platform,
        _files: &[ferun::install::SchedulerFile],
    ) -> Result<(), ferun::install::SchedulerError> {
        self.events
            .borrow_mut()
            .push(format!("reload:{platform:?}"));
        Ok(())
    }
}

fn systemd_link(files: &[SchedulerFile]) -> Option<(PathBuf, PathBuf)> {
    let timer = files.iter().find(|file| {
        file.path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.ends_with(".timer"))
    })?;
    let name = timer.path.file_name()?;
    let parent = timer.path.parent()?;
    Some((
        parent.join("timers.target.wants").join(name),
        Path::new("..").join(name),
    ))
}

fn inspect_fake_link(path: &Path, target: &Path) -> Result<SchedulerLink, SchedulerError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        SchedulerError(format!(
            "cannot inspect fake systemd enable link {}: {error}",
            path.display()
        ))
    })?;
    if !metadata.file_type().is_symlink() {
        return Err(SchedulerError(format!(
            "fake systemd path {} is not the owned enable symlink",
            path.display()
        )));
    }
    let actual = fs::read_link(path).map_err(|error| {
        SchedulerError(format!(
            "cannot read fake systemd enable link {}: {error}",
            path.display()
        ))
    })?;
    if actual != target {
        return Err(SchedulerError(format!(
            "fake systemd enable link {} points at {}, not {}",
            path.display(),
            actual.display(),
            target.display()
        )));
    }
    Ok(SchedulerLink {
        path: path.to_path_buf(),
        target: target.to_path_buf(),
        device: metadata.dev(),
        inode: metadata.ino(),
    })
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
    inputs: PathBuf,
    _worktree: PathBuf,
    _target: PathBuf,
    git: PathBuf,
}

impl Fixture {
    fn new(_label: &str, with_existing_hook: bool, with_existing_global: bool) -> Self {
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
        for executable in [&ferun, &cargo] {
            fs::write(executable, "#!/bin/sh\nexit 0\n").unwrap();
            let mut permissions = fs::metadata(executable).unwrap().permissions();
            permissions.set_mode(0o755);
            fs::set_permissions(executable, permissions).unwrap();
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

        if with_existing_hook {
            let hook = hook_root.join("post-checkout");
            fs::write(&hook, "#!/bin/sh\nprintf 'original:%s\\n' \"$*\"\n").unwrap();
            let mut permissions = fs::metadata(&hook).unwrap().permissions();
            permissions.set_mode(0o755);
            fs::set_permissions(&hook, permissions).unwrap();
        }
        if with_existing_global {
            fs::write(
                &gitconfig,
                format!("[core]\n\thooksPath = {}\n", hook_root.display()),
            )
            .unwrap();
        }

        let git = find_git();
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
            inputs,
            _worktree: worktree,
            _target: target,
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
            platform: Platform::host(),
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

    fn global_hooks_path(&self) -> Option<String> {
        let mut command = std::process::Command::new(&self.git);
        command.args(["config", "--global", "--get", "core.hooksPath"]);
        isolate_git(&mut command, &self.home, &self.gitconfig);
        let output = command.output().unwrap();
        if !output.status.success() {
            return None;
        }
        Some(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }

    fn cargo_config(&self) -> PathBuf {
        self.cargo_home.join("config.toml")
    }

    fn hook_path(&self) -> PathBuf {
        self.hook_root.join("post-checkout")
    }

    fn backup_path(&self) -> PathBuf {
        self.hook_root.join("post-checkout.ferun-original-v1")
    }

    fn receipt_path(&self) -> PathBuf {
        self.state_dir.join("install-receipt.json")
    }

    fn receipt_value(&self) -> Option<serde_json::Value> {
        let bytes = fs::read(self.receipt_path()).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    fn scheduler_dir(&self, platform: Platform) -> PathBuf {
        match platform {
            Platform::Launchd => self.home.join("Library/LaunchAgents"),
            Platform::SystemdUser => self.home.join(".config/systemd/user"),
            Platform::WindowsTaskScheduler => self.home.join("AppData/Local/ferun/scheduler"),
        }
    }

    /// Exact scheduler files currently owned by the receipt, or the on-disk
    /// candidates before/after a transaction. The validated systemd backend
    /// names its units from the receipt nonce, so fixed names cannot be used.
    fn scheduler_files(&self) -> Vec<PathBuf> {
        if let Some(receipt) = self.receipt_value() {
            return receipt["scheduler"]["files"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|file| file["path"].as_str().map(PathBuf::from))
                .collect();
        }
        let platform = Platform::host();
        let dir = self.scheduler_dir(platform);
        if platform != Platform::SystemdUser {
            return platform
                .definition_names()
                .iter()
                .map(|name| dir.join(name))
                .collect();
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            return Vec::new();
        };
        let mut files = entries
            .map(|entry| entry.expect("scheduler directory entry").path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| {
                        name.starts_with("ferun-maintenance.")
                            && (name.ends_with(".service") || name.ends_with(".timer"))
                    })
            })
            .collect::<Vec<_>>();
        files.sort();
        files
    }

    fn existing_scheduler_files(&self) -> Vec<PathBuf> {
        self.scheduler_files()
            .into_iter()
            .filter(|path| path.exists())
            .collect()
    }

    fn scheduler_links(&self) -> Vec<PathBuf> {
        self.receipt_value()
            .and_then(|receipt| {
                receipt["scheduler"]["links"].as_array().map(|links| {
                    links
                        .iter()
                        .filter_map(|link| link["path"].as_str().map(PathBuf::from))
                        .collect()
                })
            })
            .unwrap_or_default()
    }

    fn systemd_wants_dir(&self) -> PathBuf {
        self.scheduler_dir(Platform::SystemdUser)
            .join("timers.target.wants")
    }
}

fn isolate_git(command: &mut std::process::Command, home: &Path, gitconfig: &Path) {
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("GIT_CONFIG_GLOBAL", gitconfig)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TEMPLATE_DIR", "");
}

fn find_git() -> PathBuf {
    let path = std::env::var_os("PATH").expect("PATH");
    for directory in std::env::split_paths(&path) {
        let candidate = directory.join("git");
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!("git is not on PATH");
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

#[test]
fn windows_install_refuses_before_inputs_or_writes_and_leaves_state_untouched() {
    let temp = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();
    let before = sweep(&root);
    let options = InstallOptions {
        ferun_executable: root.join("missing-ferun"),
        inputs: root.join("missing-inputs.json"),
        hook_root: root.join("missing-hooks"),
        cargo: root.join("missing-cargo"),
        no_local_reuse: true,
        no_slim_debuginfo: true,
        home: root.join("missing-home"),
        cargo_home: root.join("missing-cargo-home"),
        state_dir: root.join("missing-state/ferun"),
        git_executable: root.join("missing-git"),
        platform: Platform::WindowsTaskScheduler,
        git_config_global: Some(root.join("missing-gitconfig")),
        git_config_no_system: true,
    };
    let mut scheduler = FakeScheduler::default();
    let error = install_with(&options, &mut scheduler).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("native Task Scheduler ownership")
            && error.to_string().contains("deferred to a later version"),
        "{error}"
    );
    assert_eq!(
        sweep(&root),
        before,
        "Windows install refusal must not load inputs or write any owned artifact"
    );
    assert!(scheduler.events.borrow().is_empty());
}

#[test]
fn install_is_real_idempotent_and_exactly_undoable() {
    let fixture = Fixture::new("fresh", false, false);
    let mut scheduler = FakeScheduler::default();
    let report = install_with(&fixture.options(), &mut scheduler).unwrap();
    assert!(report.changed);
    assert_eq!(
        report.argv,
        vec![
            fixture.ferun.to_string_lossy().into_owned(),
            "maintain".to_owned(),
            "--inputs".to_owned(),
            fixture.inputs.to_string_lossy().into_owned(),
        ]
    );
    assert!(report.profile.is_some());
    assert!(report.scheduler.registered);

    // Exact public slim block bytes.
    let cargo = fs::read(fixture.cargo_config()).unwrap();
    assert_eq!(
        ferun::install::MANAGED_BLOCK_SHA256,
        "cb4bf3a38bf1eb7bb19d5a72ea171f2a56ed04652653ff4fe82fa372fa2c1d24"
    );
    assert_eq!(cargo, ferun::install::MANAGED_BLOCK);

    // Hook and global config.
    let hook = fs::read(fixture.hook_path()).unwrap();
    assert!(String::from_utf8_lossy(&hook).contains("ferun-managed git post-checkout v1"));
    assert_eq!(
        fixture.global_hooks_path().as_deref(),
        Some(fixture.hook_root.to_str().unwrap())
    );
    assert!(
        fs::metadata(fixture.hook_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o111
            != 0
    );

    // Scheduler files exist and mention the exact argv.
    let scheduler_files = fixture.scheduler_files();
    let scheduler_links = fixture.scheduler_links();
    for path in &scheduler_files {
        assert!(
            path.is_file(),
            "missing scheduler definition {}",
            path.display()
        );
        assert!(!fs::read(path).unwrap().is_empty());
    }
    if Platform::host() == Platform::SystemdUser {
        assert_eq!(scheduler_links.len(), 1);
        let timer = scheduler_files
            .iter()
            .find(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "timer")
            })
            .expect("installed systemd timer");
        assert_eq!(
            fs::read_link(&scheduler_links[0]).unwrap(),
            Path::new("..").join(timer.file_name().unwrap())
        );
    }
    // A newly created owned hooks directory forwards every standard repository
    // hook, so taking over core.hooksPath cannot disable unrelated hooks.
    let forwarder = fixture.hook_root.join("pre-commit");
    assert!(forwarder.is_file());
    assert!(
        String::from_utf8_lossy(&fs::read(&forwarder).unwrap()).contains("hook_name='pre-commit'")
    );
    let timer_arg = fixture.inputs.to_string_lossy().into_owned();
    let service = fs::read_to_string(&scheduler_files[0]).unwrap_or_default();
    let definitions = scheduler_files
        .iter()
        .map(|path| String::from_utf8_lossy(&fs::read(path).unwrap()).into_owned())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(definitions.contains(&timer_arg));
    assert!(definitions.contains("maintain"));
    let _ = service;

    assert!(fixture.receipt_path().is_file());
    assert_eq!(scheduler.events.borrow().len(), 1);

    // The machine output C consumes names the exact installed scheduler argv
    // and the hook/registration evidence.
    let machine = serde_json::to_value(&report).unwrap();
    assert_eq!(machine["argv"][1], "maintain");
    assert_eq!(machine["argv"][2], "--inputs");
    assert_eq!(machine["hook"]["chained"][0], "repository_default");
    assert!(machine["hook"]["sha256"].is_string());
    assert!(machine["scheduler"]["registered"].as_bool().unwrap());
    assert_eq!(
        machine["scheduler"]["files"].as_array().unwrap().len(),
        scheduler_files.len()
    );
    assert!(machine["profile"]["installed"].as_bool().unwrap());

    // Idempotent install verifies without re-registering.
    let again = install_with(&fixture.options(), &mut scheduler).unwrap();
    assert!(!again.changed);
    assert_eq!(scheduler.events.borrow().len(), 1);

    // Exact undo.
    let removed = uninstall_with(&fixture.uninstall_options(), &mut scheduler).unwrap();
    assert!(removed.removed);
    assert!(!fixture.hook_path().exists());
    assert!(!forwarder.exists());
    assert!(!fixture.cargo_config().exists());
    assert!(!fixture.receipt_path().exists());
    assert_eq!(fixture.global_hooks_path(), None);
    for path in &scheduler_files {
        assert!(
            !path.exists(),
            "scheduler file not removed: {}",
            path.display()
        );
    }
    for link in &scheduler_links {
        assert!(
            !link.exists(),
            "scheduler link not removed: {}",
            link.display()
        );
    }
    assert!(
        scheduler
            .events
            .borrow()
            .iter()
            .any(|event| event.starts_with("unregister:"))
    );
}

#[test]
fn explicit_unvalidated_native_scheduler_installs_only_hook_profile_and_receipt() {
    for platform in [Platform::SystemdUser] {
        let fixture = Fixture::new("partial-native", false, false);
        let mut options = fixture.options();
        options.platform = platform;
        let mut scheduler = FakeScheduler {
            non_registration: Some(SchedulerRefusal {
                platform,
                reason: NonRegistration::UnvalidatedNativeScheduler,
            }),
            ..FakeScheduler::default()
        };

        let report = install_with(&options, &mut scheduler).unwrap();
        assert!(report.changed);
        assert!(
            !report.scheduler.registered,
            "{platform:?} must not claim native registration"
        );
        assert_eq!(
            report.scheduler.non_registration,
            Some(NonRegistration::UnvalidatedNativeScheduler)
        );
        assert!(
            report.scheduler.files.is_empty(),
            "{platform:?} must not write scheduler definition files"
        );
        assert!(scheduler.events.borrow().is_empty());

        // Managed hook/profile exist; the receipt is complete and uninstallable.
        assert!(fixture.hook_path().is_file());
        assert_eq!(
            fs::read(fixture.cargo_config()).unwrap(),
            ferun::install::MANAGED_BLOCK
        );
        let receipt: serde_json::Value =
            serde_json::from_slice(&fs::read(fixture.receipt_path()).unwrap()).unwrap();
        assert_eq!(receipt["scheduler"]["registered"], false);
        assert_eq!(
            receipt["scheduler"]["non_registration"],
            "unvalidated_native_scheduler"
        );
        assert_eq!(receipt["scheduler"]["files"].as_array().unwrap().len(), 0);
        assert!(scheduler.events.borrow().is_empty());
        for name in platform.definition_names() {
            let path = report.scheduler.definition_dir.join(name);
            assert!(!path.exists(), "unexpected scheduler artifact {path:?}");
        }

        // Idempotent reinstall verifies the partial receipt without touching a
        // native scheduler, then uninstall restores the pre-install state.
        let again = install_with(&options, &mut scheduler).unwrap();
        assert!(!again.changed);
        assert!(scheduler.events.borrow().is_empty());
        let removed = uninstall_with(&fixture.uninstall_options(), &mut scheduler).unwrap();
        assert!(removed.removed);
        assert!(!removed.scheduler.unwrap().registered);
        assert!(!fixture.hook_path().exists());
        assert!(!fixture.cargo_config().exists());
        assert!(!fixture.receipt_path().exists());
        assert_eq!(fixture.global_hooks_path(), None);
        assert!(
            scheduler
                .events
                .borrow()
                .iter()
                .all(|event| !event.starts_with("register:") && !event.starts_with("unregister:")),
            "deliberate non-registration must never attempt native registration or unregistration: {:?}",
            scheduler.events.borrow()
        );
    }
}

#[test]
fn systemd_receipt_supports_symlinked_state_home() {
    let mut fixture = Fixture::new("symlinked-state-home", false, false);
    let real = fixture.root.join("real-state-home");
    let alias = fixture.root.join("state-home");
    fs::create_dir(&real).unwrap();
    std::os::unix::fs::symlink(&real, &alias).unwrap();
    fixture.state_dir = alias.join("ferun");
    let mut options = fixture.options();
    options.platform = Platform::SystemdUser;
    let mut scheduler = FakeScheduler {
        non_registration: Some(SchedulerRefusal {
            platform: options.platform,
            reason: NonRegistration::UnvalidatedNativeScheduler,
        }),
        ..FakeScheduler::default()
    };
    assert!(install_with(&options, &mut scheduler).unwrap().changed);
    assert!(!install_with(&options, &mut scheduler).unwrap().changed);
    #[cfg(target_os = "linux")]
    {
        assert!(
            uninstall_with(&fixture.uninstall_options(), &mut scheduler)
                .unwrap()
                .removed
        );
        assert!(!fixture.receipt_path().exists());
    }
}

#[test]
fn partial_receipt_claiming_scheduler_files_or_launchd_fails_closed() {
    let fixture = Fixture::new("partial-tamper", false, false);
    let mut options = fixture.options();
    options.platform = Platform::SystemdUser;
    let mut scheduler = FakeScheduler {
        non_registration: Some(SchedulerRefusal {
            platform: Platform::SystemdUser,
            reason: NonRegistration::UnvalidatedNativeScheduler,
        }),
        ..FakeScheduler::default()
    };
    install_with(&options, &mut scheduler).unwrap();

    let receipt_path = fixture.receipt_path();
    let original = fs::read(&receipt_path).unwrap();
    let mut tampered: serde_json::Value = serde_json::from_slice(&original).unwrap();
    // Empty contents digest, so only the partial-claim rule can reject this.
    tampered["scheduler"]["files"] = serde_json::json!([{
        "path": "/tmp/ferun-owned.service",
        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "contents": [],
    }]);
    fs::write(&receipt_path, serde_json::to_vec_pretty(&tampered).unwrap()).unwrap();
    let error = uninstall_with(&fixture.uninstall_options(), &mut scheduler).unwrap_err();
    assert!(
        error.to_string().contains("cannot claim scheduler files"),
        "{error}"
    );

    fs::write(&receipt_path, &original).unwrap();
    let mut launchd: serde_json::Value = serde_json::from_slice(&original).unwrap();
    launchd["platform"] = serde_json::json!("launchd");
    launchd["scheduler"]["platform"] = serde_json::json!("launchd");
    fs::write(&receipt_path, serde_json::to_vec_pretty(&launchd).unwrap()).unwrap();
    let error = uninstall_with(&fixture.uninstall_options(), &mut scheduler).unwrap_err();
    assert!(error.to_string().contains("or a launchd job"), "{error}");
}

#[test]
fn existing_post_checkout_is_preserved_chained_and_restored_exactly() {
    let fixture = Fixture::new("existing-hook", true, false);
    let original = fs::read(fixture.hook_path()).unwrap();
    let mut scheduler = FakeScheduler::default();
    install_with(&fixture.options(), &mut scheduler).unwrap();

    let backup = fixture
        .backup_path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let wrapper = fs::read_to_string(fixture.hook_path()).unwrap();
    assert!(wrapper.contains(&backup));
    assert!(wrapper.contains("existing_hook_0="));
    assert!(wrapper.contains("hook_name_1="));
    assert_eq!(fs::read(fixture.backup_path()).unwrap(), original);

    uninstall_with(&fixture.uninstall_options(), &mut scheduler).unwrap();
    assert_eq!(fs::read(fixture.hook_path()).unwrap(), original);
    assert!(!fixture.backup_path().exists());
}

#[test]
fn existing_global_hooks_path_is_used_and_not_overwritten() {
    let fixture = Fixture::new("existing-global", true, true);
    let original = fs::read(fixture.hook_path()).unwrap();
    let mut scheduler = FakeScheduler::default();
    install_with(&fixture.options(), &mut scheduler).unwrap();
    assert_eq!(
        fixture.global_hooks_path().as_deref(),
        Some(fixture.hook_root.to_str().unwrap())
    );
    assert_eq!(fs::read(fixture.backup_path()).unwrap(), original);

    uninstall_with(&fixture.uninstall_options(), &mut scheduler).unwrap();
    assert_eq!(fs::read(fixture.hook_path()).unwrap(), original);
    assert_eq!(
        fixture.global_hooks_path().as_deref(),
        Some(fixture.hook_root.to_str().unwrap()),
        "uninstall must not unset a global value it did not set"
    );
}

#[test]
fn existing_cargo_keys_comments_are_preserved_and_restored() {
    let fixture = Fixture::new("cargo-existing", false, false);
    let original = b"[net]\noffline = true\n# keep me\n";
    fs::write(fixture.cargo_config(), original).unwrap();
    let mut scheduler = FakeScheduler::default();
    install_with(&fixture.options(), &mut scheduler).unwrap();
    let installed = fs::read(fixture.cargo_config()).unwrap();
    assert!(installed.starts_with(original));
    assert!(installed.ends_with(ferun::install::MANAGED_BLOCK));

    uninstall_with(&fixture.uninstall_options(), &mut scheduler).unwrap();
    assert_eq!(fs::read(fixture.cargo_config()).unwrap(), original);
}

#[test]
fn no_slim_debuginfo_skips_the_cargo_edit() {
    let fixture = Fixture::new("no-slim", false, false);
    let mut options = fixture.options();
    options.no_slim_debuginfo = true;
    let mut scheduler = FakeScheduler::default();
    let report = install_with(&options, &mut scheduler).unwrap();
    assert!(report.profile.is_none());
    assert!(!fixture.cargo_config().exists());
    uninstall_with(&fixture.uninstall_options(), &mut scheduler).unwrap();
}

#[test]
fn drift_refuses_uninstall_without_touching_other_owned_artifacts() {
    let fixture = Fixture::new("drift", false, false);
    let mut scheduler = FakeScheduler::default();
    install_with(&fixture.options(), &mut scheduler).unwrap();
    let mut hook = fs::read(fixture.hook_path()).unwrap();
    hook.extend_from_slice(b"# user edit\n");
    fs::write(fixture.hook_path(), &hook).unwrap();
    let before = sweep(&fixture.root);

    let error = uninstall_with(&fixture.uninstall_options(), &mut scheduler).unwrap_err();
    assert!(matches!(error, InstallError::Drift(_)));
    assert_eq!(
        sweep(&fixture.root),
        before,
        "drift refusal must make no changes"
    );
}

#[test]
fn scheduler_registration_failure_rolls_the_whole_install_back() {
    let fixture = Fixture::new("rollback", true, false);
    let before = sweep(&fixture.root);
    let mut scheduler = FakeScheduler {
        fail_register: true,
        ..FakeScheduler::default()
    };
    let error = install_with(&fixture.options(), &mut scheduler).unwrap_err();
    assert!(matches!(error, InstallError::Scheduler(_)));
    assert!(!fixture.receipt_path().exists());
    assert!(!fixture.cargo_config().exists());
    assert_eq!(
        fs::read(fixture.hook_path()).unwrap(),
        before_hook(&before, &fixture)
    );
    assert_eq!(fixture.global_hooks_path(), None);
    assert!(
        fixture.existing_scheduler_files().is_empty(),
        "rolled-back install left scheduler definitions: {:?}",
        fixture.existing_scheduler_files()
    );
}

#[test]
fn ambiguous_scheduler_rollback_keeps_pending_receipt_and_definitions() {
    let fixture = Fixture::new("ambiguous-scheduler-rollback", false, false);
    let mut scheduler = FakeScheduler {
        fail_register: true,
        fail_unregister: true,
        ..FakeScheduler::default()
    };
    let error = install_with(&fixture.options(), &mut scheduler).unwrap_err();
    assert!(error.to_string().contains("rollback incomplete"));
    assert!(fixture.receipt_path().is_file());
    let scheduler_files = fixture.scheduler_files();
    assert!(!scheduler_files.is_empty());
    assert!(scheduler_files.iter().all(|path| path.is_file()));
    assert!(fixture.scheduler_links().is_empty());
    assert!(!fixture.hook_path().exists());
    scheduler.fail_unregister = false;
    assert!(
        uninstall_with(&fixture.uninstall_options(), &mut scheduler)
            .unwrap()
            .recovered_pending
    );
    assert!(!fixture.receipt_path().exists());
    for path in &scheduler_files {
        assert!(
            !path.exists(),
            "scheduler definition survived recovery: {}",
            path.display()
        );
    }
}

#[test]
fn registration_not_owned_never_calls_unregister_and_removes_owned_files() {
    let fixture = Fixture::new("not-owned-registration", false, false);
    let mut scheduler = FakeScheduler {
        fail_register: true,
        registration_state: RegistrationState::NotOwned,
        ..FakeScheduler::default()
    };
    let error = install_with(&fixture.options(), &mut scheduler).unwrap_err();
    assert!(matches!(error, InstallError::Scheduler(_)), "{error}");
    assert!(
        scheduler
            .events
            .borrow()
            .iter()
            .all(|event| !event.starts_with("unregister:")),
        "an unowned registration must never be stopped or removed: {:?}",
        scheduler.events.borrow()
    );
    assert!(!fixture.receipt_path().exists());
    assert!(
        fixture.existing_scheduler_files().is_empty(),
        "unowned registration left scheduler definitions: {:?}",
        fixture.existing_scheduler_files()
    );
    assert!(!fixture.hook_path().exists());
    assert!(!fixture.cargo_config().exists());
    assert_eq!(fixture.global_hooks_path(), None);
}

#[test]
fn ambiguous_registration_retains_pending_receipt_and_all_artifacts() {
    let fixture = Fixture::new("ambiguous-registration", false, false);
    let mut scheduler = FakeScheduler {
        fail_register: true,
        registration_state: RegistrationState::Ambiguous,
        ..FakeScheduler::default()
    };
    let error = install_with(&fixture.options(), &mut scheduler).unwrap_err();
    assert!(error.to_string().contains("rollback incomplete"), "{error}");
    assert!(
        scheduler
            .events
            .borrow()
            .iter()
            .all(|event| !event.starts_with("unregister:")),
        "ambiguous ownership must not stop or remove unverified scheduler state: {:?}",
        scheduler.events.borrow()
    );
    assert!(fixture.receipt_path().is_file());
    let receipt: serde_json::Value =
        serde_json::from_slice(&fs::read(fixture.receipt_path()).unwrap()).unwrap();
    assert_eq!(receipt["pending"], true);
    let scheduler_files = fixture.scheduler_files();
    assert!(!scheduler_files.is_empty());
    assert!(scheduler_files.iter().all(|path| path.is_file()));
    assert!(fixture.scheduler_links().is_empty());
    assert!(
        fixture.hook_path().is_file() && fixture.cargo_config().is_file(),
        "ambiguous rollback must retain the whole pending transaction"
    );
}

#[test]
fn repository_local_hooks_path_cannot_redirect_the_user_level_install() {
    let fixture = Fixture::new("repo-local", false, false);
    // Pretend the install command was run from inside a repository that sets a
    // local core.hooksPath. A user-level install must ignore it.
    let decoy = fixture.root.join("decoy-hooks");
    fs::create_dir_all(&decoy).unwrap();
    fs::create_dir_all(fixture.home.join(".git")).unwrap();
    fs::write(
        fixture.home.join(".git").join("config"),
        format!("[core]\n\thooksPath = {}\n", decoy.display()),
    )
    .unwrap();

    let mut scheduler = FakeScheduler::default();
    install_with(&fixture.options(), &mut scheduler).unwrap();
    assert_eq!(
        fixture.global_hooks_path().as_deref(),
        Some(fixture.hook_root.to_str().unwrap())
    );
    assert_eq!(
        fs::read_to_string(fixture.root.join("gitconfig")).unwrap(),
        format!("[core]\n\thooksPath = {}\n", fixture.hook_root.display())
    );
    assert!(!decoy.join("post-checkout").exists());
    uninstall_with(&fixture.uninstall_options(), &mut scheduler).unwrap();
}

#[test]
fn foreign_existing_scheduler_definition_is_refused_before_any_write() {
    let fixture = Fixture::new("foreign-scheduler", false, false);
    let platform = Platform::host();
    let foreign = if platform == Platform::SystemdUser {
        // The validated backend derives unique unit names from the receipt
        // nonce, so the pre-write path an alias can collide with is the fixed
        // wants-directory identity used to publish the exact enable link.
        fixture.systemd_wants_dir()
    } else {
        fixture.scheduler_files().remove(0)
    };
    fs::create_dir_all(foreign.parent().unwrap()).unwrap();
    fs::write(&foreign, b"foreign scheduler entry\n").unwrap();
    let before = sweep(&fixture.root);
    let mut scheduler = FakeScheduler::default();
    let error = install_with(&fixture.options(), &mut scheduler).unwrap_err();
    let refused_before_write = match platform {
        Platform::Launchd => matches!(error, InstallError::Invalid(_)),
        Platform::SystemdUser => matches!(error, InstallError::Scheduler(_)),
        Platform::WindowsTaskScheduler => unreachable!("unix host"),
    };
    assert!(refused_before_write, "{error}");
    assert_eq!(sweep(&fixture.root), before);
    assert_eq!(fixture.global_hooks_path(), None);
    assert!(!fixture.receipt_path().exists());
    assert!(scheduler.events.borrow().is_empty());
}

#[test]
fn edited_installed_wrapper_is_refused_before_restoring_the_preserved_original() {
    let fixture = Fixture::new("edited-wrapper", true, false);
    let mut scheduler = FakeScheduler::default();
    install_with(&fixture.options(), &mut scheduler).unwrap();
    let original = fs::read(fixture.backup_path()).unwrap();

    let mut wrapper = fs::read(fixture.hook_path()).unwrap();
    wrapper.extend_from_slice(b"# user edit\n");
    fs::write(fixture.hook_path(), &wrapper).unwrap();
    let before = sweep(&fixture.root);

    let error = uninstall_with(&fixture.uninstall_options(), &mut scheduler).unwrap_err();
    assert!(matches!(error, InstallError::Drift(_)), "{error}");
    assert_eq!(sweep(&fixture.root), before);
    assert_eq!(fs::read(fixture.hook_path()).unwrap(), wrapper);
    assert_eq!(fs::read(fixture.backup_path()).unwrap(), original);
    assert_eq!(
        fixture.global_hooks_path().as_deref(),
        Some(fixture.hook_root.to_str().unwrap())
    );
    assert!(
        !scheduler
            .events
            .borrow()
            .iter()
            .any(|event| event.starts_with("unregister:")),
        "uninstall must not unregister the scheduler before hook drift is classified"
    );
}

#[test]
fn interrupted_uninstall_can_resume_without_discarding_owned_bytes() {
    let fixture = Fixture::new("resume-uninstall", false, false);
    let mut scheduler = FakeScheduler::default();
    install_with(&fixture.options(), &mut scheduler).unwrap();

    // Simulate a partial uninstall that removed two owned files before it was
    // interrupted. Missing files are already-removed, not drift.
    fs::remove_file(fixture.hook_root.join("pre-commit")).unwrap();
    let scheduler_files = fixture.scheduler_files();
    let scheduler_links = fixture.scheduler_links();
    fs::remove_file(&scheduler_files[0]).unwrap();

    let removed = uninstall_with(&fixture.uninstall_options(), &mut scheduler).unwrap();
    assert!(removed.removed);
    assert!(!fixture.hook_path().exists());
    assert!(!fixture.cargo_config().exists());
    assert!(!fixture.receipt_path().exists());
    assert_eq!(fixture.global_hooks_path(), None);
    for path in &scheduler_files {
        assert!(!path.exists());
    }
    for link in &scheduler_links {
        assert!(!link.exists());
    }
}

#[test]
fn symlinked_cargo_config_is_refused_before_any_write() {
    let fixture = Fixture::new("symlink", false, false);
    let outside = fixture.root.join("outside.toml");
    fs::write(&outside, "[net]\noffline = true\n").unwrap();
    std::os::unix::fs::symlink(&outside, fixture.cargo_config()).unwrap();
    let before = sweep(&fixture.root);
    let mut scheduler = FakeScheduler::default();
    let error = install_with(&fixture.options(), &mut scheduler).unwrap_err();
    assert!(matches!(error, InstallError::Invalid(_)));
    assert_eq!(sweep(&fixture.root), before);
    assert_eq!(fs::read(&outside).unwrap(), b"[net]\noffline = true\n");
}

#[test]
fn pending_receipt_is_rolled_back_by_uninstall_not_guessed_at_install() {
    let fixture = Fixture::new("pending", false, false);
    let mut scheduler = FakeScheduler::default();
    install_with(&fixture.options(), &mut scheduler).unwrap();

    let mut value: serde_json::Value =
        serde_json::from_slice(&fs::read(fixture.receipt_path()).unwrap()).unwrap();
    value["pending"] = serde_json::Value::Bool(true);
    fs::write(
        fixture.receipt_path(),
        serde_json::to_vec_pretty(&value).unwrap(),
    )
    .unwrap();

    // Install refuses to guess, but touches nothing.
    let before = sweep(&fixture.root);
    let error = install_with(&fixture.options(), &mut scheduler).unwrap_err();
    assert!(
        matches!(
            error,
            InstallError::Receipt(ferun::install::ReceiptError::Pending { .. })
        ),
        "{error}"
    );
    assert_eq!(sweep(&fixture.root), before);

    // Uninstall uses the same exact checks to roll the crashed transaction
    // back to the original state.
    let removed = uninstall_with(&fixture.uninstall_options(), &mut scheduler).unwrap();
    assert!(removed.removed);
    assert!(removed.recovered_pending);
    assert!(!fixture.hook_path().exists());
    assert!(!fixture.cargo_config().exists());
    assert!(!fixture.receipt_path().exists());
    assert_eq!(fixture.global_hooks_path(), None);
}

#[test]
fn repo_hooks_keep_running_when_ferun_owns_the_global_hooks_path() {
    let fixture = Fixture::new("forwarder", false, false);
    let gitconfig = fixture.gitconfig.clone();
    let repo = fixture.root.join("repo");
    // Turn the configured worktree into a real repository with its own hook.
    git(
        &repo,
        &fixture.home,
        &gitconfig,
        &["init", "-q", "-b", "main"],
    );
    git(
        &repo,
        &fixture.home,
        &gitconfig,
        &["config", "user.name", "Test"],
    );
    git(
        &repo,
        &fixture.home,
        &gitconfig,
        &["config", "user.email", "test@example.invalid"],
    );
    git(&repo, &fixture.home, &gitconfig, &["add", "Cargo.toml"]);
    git(
        &repo,
        &fixture.home,
        &gitconfig,
        &["commit", "-q", "-m", "test(fixture): baseline"],
    );
    let marker = fixture.root.join("pre-commit-ran");
    let hook = repo.join(".git/hooks/pre-commit");
    fs::create_dir_all(hook.parent().unwrap()).unwrap();
    fs::write(
        &hook,
        format!("#!/bin/sh\nprintf 'ran\\n' > '{}'\n", marker.display()),
    )
    .unwrap();
    let mut permissions = fs::metadata(&hook).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&hook, permissions).unwrap();

    let mut scheduler = FakeScheduler::default();
    install_with(&fixture.options(), &mut scheduler).unwrap();

    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"fixture\"\n# changed\n",
    )
    .unwrap();
    git(&repo, &fixture.home, &gitconfig, &["add", "Cargo.toml"]);
    git(
        &repo,
        &fixture.home,
        &gitconfig,
        &["commit", "-q", "-m", "test(fixture): second"],
    );
    assert!(
        marker.is_file(),
        "repository pre-commit hook was masked by Ferun's global hooksPath"
    );

    uninstall_with(&fixture.uninstall_options(), &mut scheduler).unwrap();
    assert!(!fixture.hook_root.join("pre-commit").exists());
}

fn git(cwd: &Path, home: &Path, gitconfig: &Path, args: &[&str]) {
    let mut command = std::process::Command::new(find_git());
    command.args(args).current_dir(cwd);
    isolate_git(&mut command, home, gitconfig);
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn before_hook(before: &[(PathBuf, Option<Vec<u8>>)], fixture: &Fixture) -> Vec<u8> {
    let hook_path = fixture.hook_path();
    let relative = hook_path.strip_prefix(&fixture.root).unwrap();
    before
        .iter()
        .find(|(path, _)| path == relative)
        .and_then(|(_, bytes)| bytes.clone())
        .expect("original hook snapshot")
}
