//! Runtime fixture: a real, disposable Cargo workspace with three Git
//! worktrees at different commits and an isolated Cargo home.
//!
//! Tests may point `FERUN_FIXTURE_ROOT` at a mounted or otherwise spacious
//! filesystem. When it is unset the fixture uses the approved temporary
//! directory (`$TMPDIR/opencode`) rather than writing inside the source tree.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use super::fsutil;

/// Environment variables that would let the invoking shell redirect or alter
/// Cargo's build state. Tests always clear these before spawning Cargo or Ferun;
/// the fixture's own `--target-dir`/`CARGO_HOME` values are applied afterwards.
pub const UNTRUSTED_CARGO_ENV: &[&str] = &[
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
    "CARGO_NET_OFFLINE",
    "CARGO_HOME",
];

pub struct Fixture {
    pub root: PathBuf,
    pub main: PathBuf,
    pub worktrees: Vec<PathBuf>,
    pub cargo_home: PathBuf,
    /// Cargo binary used for this fixture's own builds. `None` means the same
    /// Cargo that launched the test (the standard suite path). A test may
    /// select a specific toolchain for a native positive/negative fixture
    /// without touching rustup, Cargo config, or any global setting.
    pub cargo: Option<PathBuf>,
    pub config: PathBuf,
    pub audit_dir: PathBuf,
    pub handshake_dir: PathBuf,
    pub logs: PathBuf,
}

impl Fixture {
    pub fn new(label: &str) -> Result<Self, String> {
        Self::new_with_cargo(label, None)
    }

    /// Create a fixture whose native Cargo builds use `cargo` (an absolute
    /// binary path or a name on `PATH`). No global override is written.
    pub fn new_with_cargo(label: &str, cargo: Option<PathBuf>) -> Result<Self, String> {
        let parent = fixture_parent()?;
        fs::create_dir_all(&parent)
            .map_err(|error| format!("create fixture parent {}: {error}", parent.display()))?;
        let unique = unique_suffix();
        let root = parent.join(format!(
            "{}-{}-{}",
            sanitize(label),
            std::process::id(),
            unique
        ));
        fs::create_dir_all(&root)
            .map_err(|error| format!("create fixture root {}: {error}", root.display()))?;
        // Store the canonical fixture root. On macOS the temp directory is
        // commonly spelled `/var/...` while the filesystem resolves it as
        // `/private/var/...`; keeping the alias would make the product's
        // canonical report paths compare unequal to fixture-owned paths.
        let root = fs::canonicalize(&root)
            .map_err(|error| format!("canonicalize fixture root {}: {error}", root.display()))?;

        let template = template_dir();
        if !template.is_dir() {
            return Err(format!(
                "fixture template is missing at {}; run tests from the repository",
                template.display()
            ));
        }

        let main = root.join("main");
        fsutil::copy_tree(&template, &main)
            .map_err(|error| format!("copy fixture template into {}: {error}", main.display()))?;

        let cargo_home = root.join("cargo-home");
        fs::create_dir_all(&cargo_home)
            .map_err(|error| format!("create isolated CARGO_HOME: {error}"))?;
        let audit_dir = root.join("audit");
        fs::create_dir_all(&audit_dir).map_err(|error| format!("create audit dir: {error}"))?;
        let handshake_dir = root.join("handshake");
        fs::create_dir_all(&handshake_dir)
            .map_err(|error| format!("create handshake dir: {error}"))?;
        let logs = root.join("logs");
        fs::create_dir_all(&logs).map_err(|error| format!("create logs dir: {error}"))?;

        let mut fixture = Fixture {
            root,
            main,
            worktrees: Vec::new(),
            cargo_home,
            cargo,
            config: PathBuf::new(),
            audit_dir,
            handshake_dir,
            logs,
        };

        fixture.initialize_git()?;
        fixture.worktrees = vec![
            fixture.main.clone(),
            fixture.root.join("wt-a"),
            fixture.root.join("wt-b"),
        ];
        fixture.config = fixture.root.join("ferun-fixture.toml");
        fixture
            .write_config("idle_days = 0\nstale_days = 3650\n")
            .map_err(|error| format!("write fixture config: {error}"))?;

        fixture.verify_layout()?;
        Ok(fixture)
    }

    pub fn initialize_git(&mut self) -> Result<(), String> {
        let main = self.main.clone();
        git_ok(&main, &["init", "-q", "-b", "main"])?;
        git_ok(&main, &["add", "-A"])?;
        git_ok(
            &main,
            &[
                "commit",
                "-q",
                "-m",
                "test(fixture): baseline workspace snapshot",
            ],
        )?;

        let wt_a = self.root.join("wt-a");
        let wt_b = self.root.join("wt-b");
        let wt_a_arg = git_arg_path(&main, &wt_a)?;
        git_ok(
            &main,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "fixture-worktree-a",
                &wt_a_arg,
                "main",
            ],
        )?;
        fs::write(wt_a.join("fixture-commit.txt"), "fixture worktree a\n")
            .map_err(|error| format!("write worktree-a marker: {error}"))?;
        git_ok(&wt_a, &["add", "fixture-commit.txt"])?;
        git_ok(
            &wt_a,
            &[
                "commit",
                "-q",
                "-m",
                "test(fixture): worktree a marker commit",
            ],
        )?;

        let wt_b_arg = git_arg_path(&main, &wt_b)?;
        git_ok(
            &main,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "fixture-worktree-b",
                &wt_b_arg,
                "main",
            ],
        )?;
        fs::write(wt_b.join("fixture-commit.txt"), "fixture worktree b\n")
            .map_err(|error| format!("write worktree-b marker: {error}"))?;
        git_ok(&wt_b, &["add", "fixture-commit.txt"])?;
        git_ok(
            &wt_b,
            &[
                "commit",
                "-q",
                "-m",
                "test(fixture): worktree b marker commit",
            ],
        )?;

        Ok(())
    }

    fn verify_layout(&self) -> Result<(), String> {
        let heads = self
            .worktrees
            .iter()
            .map(|worktree| git_output(worktree, &["rev-parse", "HEAD"]))
            .collect::<Result<Vec<_>, _>>()?;
        let heads = heads
            .iter()
            .map(|output| output.trim().to_owned())
            .collect::<Vec<_>>();
        if heads.len() != 3 {
            return Err(format!(
                "fixture expected three worktrees, found {}: {heads:?}",
                heads.len()
            ));
        }
        if heads[0] == heads[1] || heads[1] == heads[2] || heads[0] == heads[2] {
            return Err(format!(
                "fixture worktrees must be at different commits, got {heads:?}"
            ));
        }

        let snapshots = self
            .worktrees
            .iter()
            .map(|worktree| source_snapshot(worktree))
            .collect::<Result<Vec<_>, _>>()?;
        if snapshots[0] != snapshots[1] || snapshots[1] != snapshots[2] {
            return Err(
                "fixture worktrees must have identical compiled source snapshots; \
                 only fixture-commit.txt may differ"
                    .to_owned(),
            );
        }

        Ok(())
    }

    pub fn base_env(&self) -> Vec<(String, String)> {
        vec![
            (
                "CARGO_HOME".to_owned(),
                self.cargo_home.display().to_string(),
            ),
            ("CARGO_NET_OFFLINE".to_owned(), "true".to_owned()),
            ("CARGO_INCREMENTAL".to_owned(), "0".to_owned()),
            ("CARGO_TERM_COLOR".to_owned(), "never".to_owned()),
            ("RUST_BACKTRACE".to_owned(), "full".to_owned()),
            ("NO_COLOR".to_owned(), "1".to_owned()),
            ("TERM".to_owned(), "dumb".to_owned()),
        ]
    }

    /// Remove inherited Cargo directory/configuration overrides before a test
    /// command runs. The fixture owns its build state; a parent
    /// `CARGO_TARGET_DIR`, build-dir, wrapper, or flags setting must never
    /// redirect a mutation test at a directory outside this fixture.
    pub fn sanitize_cargo_env(&self, command: &mut Command) {
        for key in UNTRUSTED_CARGO_ENV {
            command.env_remove(key);
        }
    }

    pub fn write_config(&self, contents: &str) -> std::io::Result<()> {
        fs::write(&self.config, contents)
    }

    pub fn audit(&self, name: &str) -> PathBuf {
        let path = self.audit_dir.join(format!("{name}.json"));
        self.assert_outside_targets(&path)
            .unwrap_or_else(|error| panic!("audit fixture {name}: {error}"));
        path
    }

    /// Assert that `path` is not inside a Cargo target directory owned by this
    /// fixture. Mutating tests only pass an audit destination outside target
    /// roots, so a product bug cannot silently overwrite build state.
    pub fn assert_outside_targets(&self, path: &Path) -> Result<(), String> {
        for worktree in &self.worktrees {
            let target = worktree.join("target");
            if target_contains(&target, path) {
                return Err(format!(
                    "{} is inside fixture target {}; audit/state must live outside a target",
                    path.display(),
                    target.display()
                ));
            }
        }
        Ok(())
    }

    /// Canonical target directory for one fixture worktree.
    pub fn canonical_target_root(&self, worktree: &Path) -> Result<PathBuf, String> {
        let canonical_root = fs::canonicalize(&self.root).map_err(|error| {
            format!("canonicalize fixture root {}: {error}", self.root.display())
        })?;
        let target = worktree.join("target");
        let canonical = fs::canonicalize(&target).map_err(|error| {
            format!("canonicalize fixture target {}: {error}", target.display())
        })?;
        if !canonical.starts_with(&canonical_root) {
            return Err(format!(
                "fixture target {} canonicalizes to {} outside the fixture root {}",
                target.display(),
                canonical.display(),
                canonical_root.display()
            ));
        }
        if !canonical.join("CACHEDIR.TAG").is_file() {
            return Err(format!(
                "fixture target {} has no Cargo CACHEDIR.TAG; refusing to treat it as owned",
                canonical.display()
            ));
        }
        Ok(canonical)
    }

    /// The canonical target directory of each fixture worktree.
    ///
    /// Mutating tests pass exactly these paths to Ferun. Canonicalizing both
    /// sides proves they are the fixture's own directories, not a real project
    /// reached through an inherited `CARGO_TARGET_DIR`, a symlinked temp root,
    /// or a lexically different spelling.
    pub fn canonical_target_roots(&self) -> Result<Vec<PathBuf>, String> {
        let mut roots = Vec::new();
        for worktree in &self.worktrees {
            roots.push(self.canonical_target_root(worktree)?);
        }
        roots.sort();
        roots.dedup();
        Ok(roots)
    }

    pub fn log(&self, name: &str) -> PathBuf {
        self.logs.join(name)
    }

    pub fn cargo(
        &self,
        worktree: &Path,
        args: &[&str],
        extra_env: &[(String, String)],
    ) -> Result<Output, String> {
        let mut command = Command::new(self.cargo_program());
        command.args(args).current_dir(worktree);
        self.configure_command(&mut command, extra_env);
        command.output().map_err(|error| {
            format!(
                "run cargo {} in {}: {error}",
                args.join(" "),
                worktree.display()
            )
        })
    }

    pub fn cargo_spawn(
        &self,
        worktree: &Path,
        args: &[&str],
        extra_env: &[(String, String)],
        stdout: &Path,
        stderr: &Path,
    ) -> Result<std::process::Child, String> {
        let stdout = fs::File::create(stdout)
            .map_err(|error| format!("create {}: {error}", stdout.display()))?;
        let stderr = fs::File::create(stderr)
            .map_err(|error| format!("create {}: {error}", stderr.display()))?;
        let mut command = Command::new(self.cargo_program());
        command
            .args(args)
            .current_dir(worktree)
            .stdout(stdout)
            .stderr(stderr);
        self.configure_command(&mut command, extra_env);
        command
            .spawn()
            .map_err(|error| format!("spawn cargo {}: {error}", args.join(" ")))
    }

    /// Run a specific Cargo binary for this fixture (used when one test needs
    /// two real Cargo generations while keeping every setting local).
    #[cfg(target_os = "macos")]
    pub fn cargo_at(
        &self,
        cargo: &Path,
        worktree: &Path,
        args: &[&str],
        extra_env: &[(String, String)],
    ) -> Result<Output, String> {
        let mut command = Command::new(cargo);
        command.args(args).current_dir(worktree);
        self.configure_command(&mut command, extra_env);
        command.output().map_err(|error| {
            format!(
                "run {} {} in {}: {error}",
                cargo.display(),
                args.join(" "),
                worktree.display()
            )
        })
    }

    /// The Cargo binary this fixture uses for native builds.
    pub fn cargo_program(&self) -> PathBuf {
        self.cargo.clone().unwrap_or_else(cargo_program_from_env)
    }

    fn configure_command(&self, command: &mut Command, extra_env: &[(String, String)]) {
        // The fixture owns its Cargo state. Never inherit a parent target dir,
        // build dir, wrapper, or flag setting that would make a test
        // non-reproducible or redirect it outside the fixture.
        self.sanitize_cargo_env(command);
        for (key, value) in self.base_env() {
            command.env(key, value);
        }
        for (key, value) in extra_env {
            command.env(key, value);
        }
    }

    /// Build every worktree, run its full test suite, then prove the build is
    /// warm by rebuilding and observing no `Compiling` lines.
    pub fn build_and_test_all(&self) -> Result<(), String> {
        for worktree in &self.worktrees {
            let build = self.cargo(
                worktree,
                &[
                    "build",
                    "--workspace",
                    "--all-targets",
                    "--locked",
                    "--offline",
                ],
                &[],
            )?;
            assert_ok(&build, "cargo build", worktree)?;
            let test = self.cargo(
                worktree,
                &["test", "--workspace", "--locked", "--offline"],
                &[],
            )?;
            assert_ok(&test, "cargo test", worktree)?;
            let test_stdout = String::from_utf8_lossy(&test.stdout);
            if !test_stdout.contains("test result: ok") {
                return Err(format!(
                    "cargo test in {} did not report a successful test result:\n{}",
                    worktree.display(),
                    truncate(&test_stdout, 5_000)
                ));
            }
            let warm = self.cargo(
                worktree,
                &[
                    "build",
                    "--workspace",
                    "--all-targets",
                    "--locked",
                    "--offline",
                ],
                &[],
            )?;
            assert_ok(&warm, "cargo build (warm)", worktree)?;
            let warm_stderr = String::from_utf8_lossy(&warm.stderr);
            if warm_stderr.lines().any(|line| {
                let line = line.trim_start();
                line.starts_with("Compiling ")
            }) {
                return Err(format!(
                    "fixture was not warm after build+test in {}:\n{}",
                    worktree.display(),
                    truncate(&warm_stderr, 3_000)
                ));
            }
        }
        Ok(())
    }

    pub fn run_app(
        &self,
        worktree: &Path,
        extra_env: &[(String, String)],
    ) -> Result<Output, String> {
        let executable = if cfg!(windows) {
            "target/debug/fixture-app.exe"
        } else {
            "target/debug/fixture-app"
        };
        let binary = worktree.join(executable);
        let mut command = Command::new(&binary);
        command.current_dir(worktree);
        for (key, value) in self.base_env() {
            command.env(key, value);
        }
        for (key, value) in extra_env {
            command.env(key, value);
        }
        command
            .output()
            .map_err(|error| format!("run {}: {error}", binary.display()))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if env::var_os("FERUN_FIXTURE_KEEP").is_some() {
            eprintln!("keeping fixture at {}", self.root.display());
            return;
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn fixture_parent() -> Result<PathBuf, String> {
    if let Some(parent) = env::var_os("FERUN_FIXTURE_ROOT") {
        let parent = PathBuf::from(parent);
        if parent.as_os_str().is_empty() {
            return Err("FERUN_FIXTURE_ROOT is set but empty".to_owned());
        }
        return Ok(parent);
    }
    let temp = env::temp_dir();
    Ok(temp.join("opencode").join("ferun-fixtures"))
}

fn template_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/build-space-manager/workspace")
}

/// A path is inside `target` when it is `target` or a descendant, compared by
/// canonicalizing the nearest existing ancestor. A missing audit file would
/// otherwise compare lexically and miss a symlinked parent.
fn target_contains(target: &Path, path: &Path) -> bool {
    let target = fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    let mut probe = path;
    loop {
        match fs::canonicalize(probe) {
            Ok(canonical) => return canonical == target || canonical.starts_with(&target),
            Err(_) => match probe.parent() {
                Some(parent) => probe = parent,
                None => return false,
            },
        }
    }
}

fn unique_suffix() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let nanos = nanos % 1_000_000_000_000;
    format!("{nanos:012}")
}

fn sanitize(label: &str) -> String {
    let filtered = label
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || character == '-' || character == '_' {
                character
            } else {
                '-'
            }
        })
        .collect::<String>();
    if filtered.is_empty() {
        "fixture".to_owned()
    } else {
        filtered
    }
}

pub fn source_snapshot(worktree: &Path) -> Result<BTreeMap<PathBuf, u128>, String> {
    let mut result = BTreeMap::new();
    for path in fsutil::walk_files(worktree) {
        let relative = path
            .strip_prefix(worktree)
            .map_err(|error| format!("strip prefix: {error}"))?;
        if relative == Path::new("fixture-commit.txt") {
            continue;
        }
        if relative
            .components()
            .any(|component| component.as_os_str() == "target" || component.as_os_str() == ".git")
        {
            continue;
        }
        let digest = fsutil::digest_file(&path)
            .map_err(|error| format!("digest {}: {error}", path.display()))?;
        result.insert(relative.to_path_buf(), digest);
    }
    Ok(result)
}

fn git_ok(cwd: &Path, args: &[&str]) -> Result<(), String> {
    git_output(cwd, args)?;
    Ok(())
}

/// Spell a fixture path as a Git CLI argument relative to `cwd`, the fixture
/// repository directory the Git process runs in.
///
/// Fixture paths stay canonical so Ferun, Cargo, and the outside-target audit
/// all see the same physical directory. On Windows `fs::canonicalize` returns
/// verbatim `\\?\…` paths, which Git for Windows rejects as arguments
/// ("could not create leading directories"). Git resolves relative arguments
/// against its own working directory, so the worktree still lands exactly at
/// the canonical fixture path without the verbatim prefix crossing the CLI.
fn git_arg_path(cwd: &Path, path: &Path) -> Result<String, String> {
    let cwd_components: Vec<Component<'_>> = cwd.components().collect();
    let path_components: Vec<Component<'_>> = path.components().collect();
    let common = cwd_components
        .iter()
        .zip(&path_components)
        .take_while(|(cwd_component, path_component)| cwd_component == path_component)
        .count();
    if common == 0 {
        return Err(format!(
            "fixture path {} and Git cwd {} share no filesystem root",
            path.display(),
            cwd.display()
        ));
    }

    let mut parts = Vec::new();
    for component in &cwd_components[common..] {
        match component {
            Component::Normal(_) => parts.push("..".to_owned()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "Git cwd {} is not a normalized fixture directory",
                    cwd.display()
                ));
            }
        }
    }
    for component in &path_components[common..] {
        match component {
            Component::CurDir => {}
            Component::ParentDir => parts.push("..".to_owned()),
            Component::Normal(part) => {
                let part = part
                    .to_str()
                    .ok_or_else(|| format!("fixture path {} is not UTF-8", path.display()))?;
                parts.push(part.to_owned());
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "fixture path {} has an absolute component after Git cwd {}",
                    path.display(),
                    cwd.display()
                ));
            }
        }
    }
    if parts.is_empty() {
        Ok(".".to_owned())
    } else {
        Ok(parts.join("/"))
    }
}

fn git_output(cwd: &Path, args: &[&str]) -> Result<String, String> {
    let mut command = Command::new("git");
    let hooks = format!("core.hooksPath={}", null_device());
    command
        .args(["-c", hooks.as_str()])
        .args(["-c", "commit.gpgsign=false"])
        .args(args)
        .current_dir(cwd)
        .env("GIT_AUTHOR_NAME", "Ferun Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@ferun.invalid")
        .env("GIT_COMMITTER_NAME", "Ferun Fixture")
        .env("GIT_COMMITTER_EMAIL", "fixture@ferun.invalid")
        .env("GIT_AUTHOR_DATE", "2026-01-01T00:00:00Z")
        .env("GIT_COMMITTER_DATE", "2026-01-01T00:00:00Z")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", null_device());
    let output = command
        .output()
        .map_err(|error| format!("run git {}: {error}", args.join(" ")))?;
    if !output.status.success() {
        return Err(format!(
            "git {} failed with {}:\nstdout:\n{}\nstderr:\n{}",
            args.join(" "),
            output.status,
            truncate(&String::from_utf8_lossy(&output.stdout), 3_000),
            truncate(&String::from_utf8_lossy(&output.stderr), 3_000)
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn cargo_program_from_env() -> PathBuf {
    env::var_os("CARGO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("cargo"))
}

/// Find a locally installed Cargo that writes the requested Cargo lock
/// protocol. This reads the installed rustup toolchains only; it never runs
/// `rustup`, never installs a toolchain, and never writes Cargo or rustup
/// configuration.
///
/// The boundary is empirical, not a product promise: a plain fixture build on
/// macOS APFS wrote only `.cargo-lock` with Cargo 1.91.1 and 1.94.0, and all
/// three locks with 1.96.0, 1.99.0, and 1.100.1. Callers additionally verify
/// the real protocol on disk after the build, so a version that lands on a
/// different boundary fails loudly instead of silently changing coverage.
pub fn installed_cargo(kind: CargoLockEra) -> Result<Option<PathBuf>, String> {
    if let Some(path) = explicit_cargo(kind)? {
        return Ok(Some(path));
    }
    let home = env::var_os("RUSTUP_HOME")
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".rustup")));
    let Some(home) = home else {
        return Ok(None);
    };
    let toolchains = home.join("toolchains");
    let Ok(entries) = fs::read_dir(&toolchains) else {
        return Ok(None);
    };
    let mut candidates = Vec::new();
    for entry in entries.flatten() {
        let cargo = entry.path().join("bin/cargo");
        let Ok(output) = Command::new(&cargo).arg("--version").output() else {
            continue;
        };
        if !output.status.success() {
            continue;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let Some(version) = cargo_version_text(&text) else {
            continue;
        };
        let modern_supported = kind.is_modern_complete()
            && modern_cargo_token(&text)
                .is_some_and(ferun::cargo_version::is_supported_cargo_version);
        if modern_supported || (!kind.is_modern_complete() && kind.accepts(version.0, version.1)) {
            let path = entry.path().join("bin/cargo");
            if path.is_file() {
                candidates.push((version, path));
            }
        }
    }
    candidates.sort_by_key(|(version, _)| std::cmp::Reverse(*version));
    Ok(candidates.into_iter().next().map(|(_, path)| path))
}

/// The explicit fixture binary named by the era's override variable, if set.
///
/// The explicit variable always wins over the ambient runner, so a hosted lane
/// that pins the exact producer cannot silently measure a different installed
/// Cargo. It is not a version bypass: a modern whole-unit fixture must still
/// be in the product's exact stable supported list, and the observed identity
/// is reported by [`select_cargo`].
pub fn explicit_cargo(kind: CargoLockEra) -> Result<Option<PathBuf>, String> {
    let Some(path) = env::var_os(kind.override_variable()) else {
        return Ok(None);
    };
    let path = PathBuf::from(path);
    if !path.is_file() {
        return Err(format!(
            "{}={} is not a Cargo binary",
            kind.override_variable(),
            path.display()
        ));
    }
    if kind.is_modern_complete() {
        validate_modern_cargo(&path)?;
    } else if let Some((major, minor, _)) = cargo_version_text(&cargo_text(&path)?)
        && !kind.accepts(major, minor)
    {
        return Err(format!(
            "{}={} does not produce {} lock evidence; observed {}",
            kind.override_variable(),
            path.display(),
            kind.description(),
            cargo_text(&path)?.trim()
        ));
    }
    Ok(Some(path))
}

/// The validated selected Cargo and its exact `cargo --version` identity line.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct SelectedCargo {
    pub path: PathBuf,
    pub identity: String,
    /// `true` when the explicit override variable selected this binary.
    pub explicit: bool,
}

#[allow(dead_code)]
impl SelectedCargo {
    /// The exact identity token (`1.100.1`, `1.101.0`, ...).
    pub fn token(&self) -> Option<&str> {
        modern_cargo_token(&self.identity)
    }
}

/// Select the producer for one era and return its exact observed identity.
///
/// Order: the explicit override variable first (always honored and validated),
/// then the runner's own Cargo, then the newest installed toolchain. Callers
/// assert the returned identity so a hosted lane proves it measured the exact
/// producer it pinned.
pub fn select_cargo_checked(kind: CargoLockEra) -> Result<SelectedCargo, String> {
    if let Some(path) = explicit_cargo(kind)? {
        let identity = cargo_text(&path)?;
        return Ok(SelectedCargo {
            path,
            identity,
            explicit: true,
        });
    }
    let runner = cargo_program_from_env();
    if let Ok(identity) = cargo_text(&runner) {
        if kind.is_modern_complete() {
            if modern_cargo_token(&identity)
                .is_some_and(ferun::cargo_version::is_supported_cargo_version)
            {
                return Ok(SelectedCargo {
                    path: runner,
                    identity,
                    explicit: false,
                });
            }
        } else if let Some((major, minor, _)) = cargo_version_text(&identity)
            && kind.accepts(major, minor)
        {
            return Ok(SelectedCargo {
                path: runner,
                identity,
                explicit: false,
            });
        }
    }
    if let Some(path) = installed_cargo(kind)? {
        let identity = cargo_text(&path)?;
        return Ok(SelectedCargo {
            path,
            identity,
            explicit: false,
        });
    }
    Err(format!(
        "no Cargo producing {} lock evidence is available: the runner uses {} and no matching \
         rustup toolchain was found. Point {} at a real Cargo binary to run this fixture.",
        kind.description(),
        runner.display(),
        kind.override_variable()
    ))
}

fn cargo_text(cargo: &Path) -> Result<String, String> {
    let output = runner_output(cargo)?;
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// The exact `cargo --version` identity token from real Cargo stdout.
pub fn modern_cargo_token(text: &str) -> Option<&str> {
    text.trim()
        .strip_prefix("cargo ")?
        .split_whitespace()
        .next()
        .filter(|token| !token.is_empty())
}

/// Refuse an explicit modern fixture Cargo outside the product's exact stable
/// supported list. The error names the observed version and the supported list.
fn validate_modern_cargo(cargo: &Path) -> Result<(), String> {
    let output = Command::new(cargo)
        .arg("--version")
        .output()
        .map_err(|error| format!("run {} --version: {error}", cargo.display()))?;
    if !output.status.success() {
        return Err(format!(
            "{} --version exited with {}\nstdout:\n{}\nstderr:\n{}",
            cargo.display(),
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let observed = modern_cargo_token(&text).ok_or_else(|| {
        format!(
            "{} --version did not identify Cargo: {text:?}",
            cargo.display()
        )
    })?;
    if ferun::cargo_version::is_supported_cargo_version(observed) {
        Ok(())
    } else {
        Err(format!(
            "{} is not a supported stable Cargo ({}); observed cargo {}",
            cargo.display(),
            ferun::cargo_version::supported_cargo_versions(),
            observed
        ))
    }
}

/// Parse `cargo 1.99.0 (...)` into `(major, minor, patch)`.
///
/// Shared by the fixture helpers and by the hosted-output parser regression, so
/// the exact version spelling accepted here is test-visible.
pub fn cargo_version_text(text: &str) -> Option<(u64, u64, u64)> {
    let version = text.split_whitespace().nth(1)?;
    let mut parts = version.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next().and_then(|part| part.parse().ok()).unwrap_or(0);
    Some((major, minor, patch))
}

/// Which real Cargo lock era a native fixture build needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CargoLockEra {
    /// Pre-complete-lock pipeline: only `.cargo-lock` is written (verified
    /// with 1.91.1 and 1.94.0 on macOS APFS).
    LegacyOnly,
    /// Transitional complete-lock pipeline that still retains the legacy
    /// `deps`/`.fingerprint` artifact tree (verified with 1.96.0 and 1.99.0
    /// on macOS APFS).
    #[cfg(target_os = "macos")]
    TransitionalLegacyTree,
    /// Complete-lock pipeline with a modern per-unit `build/…/out` tree
    /// (verified with 1.100.1 on macOS APFS).
    #[cfg(target_os = "macos")]
    ModernCompleteTree,
}

impl CargoLockEra {
    fn accepts(self, major: u64, minor: u64) -> bool {
        match self {
            Self::LegacyOnly => major > 0 && minor < 96,
            #[cfg(target_os = "macos")]
            Self::TransitionalLegacyTree => major > 0 && (96..=99).contains(&minor),
            #[cfg(target_os = "macos")]
            Self::ModernCompleteTree => major > 0 && minor >= 100,
        }
    }

    /// Whether this era is the modern whole-unit layout that must be produced
    /// by an exact stable supported Cargo. Test selection is not a hidden
    /// version bypass: this era is validated against the product list.
    fn is_modern_complete(self) -> bool {
        #[cfg(target_os = "macos")]
        {
            self == Self::ModernCompleteTree
        }
        #[cfg(not(target_os = "macos"))]
        {
            false
        }
    }

    /// Environment override naming an exact Cargo binary, for hosts whose
    /// toolchains are outside the rustup layout. Explicit binary only: no
    /// global toolchain selector and no rustup invocation.
    pub fn override_variable(self) -> &'static str {
        match self {
            Self::LegacyOnly => "FERUN_FIXTURE_LEGACY_CARGO",
            #[cfg(target_os = "macos")]
            Self::TransitionalLegacyTree => "FERUN_FIXTURE_TRANSITIONAL_CARGO",
            #[cfg(target_os = "macos")]
            Self::ModernCompleteTree => "FERUN_FIXTURE_MODERN_CARGO",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::LegacyOnly => "legacy-only .cargo-lock",
            #[cfg(target_os = "macos")]
            Self::TransitionalLegacyTree => {
                "transitional complete three-lock (legacy artifact tree)"
            }
            #[cfg(target_os = "macos")]
            Self::ModernCompleteTree => "complete three-lock (modern per-unit tree)",
        }
    }
}

/// The runner's own Cargo when it satisfies the requested era, else the
/// newest installed Cargo that does.
pub fn select_cargo(kind: CargoLockEra) -> Result<PathBuf, String> {
    select_cargo_checked(kind).map(|selected| selected.path)
}

fn runner_output(cargo: &Path) -> Result<Output, String> {
    let output = Command::new(cargo)
        .arg("--version")
        .output()
        .map_err(|error| format!("run {} --version: {error}", cargo.display()))?;
    if !output.status.success() {
        return Err(format!(
            "{} --version exited with {}\nstdout:\n{}\nstderr:\n{}",
            cargo.display(),
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(output)
}

fn null_device() -> &'static str {
    if cfg!(windows) { "NUL" } else { "/dev/null" }
}

fn assert_ok(output: &Output, what: &str, cwd: &Path) -> Result<(), String> {
    if output.status.success() {
        return Ok(());
    }
    Err(format!(
        "{what} failed in {} with {}:\nstdout:\n{}\nstderr:\n{}",
        cwd.display(),
        output.status,
        truncate(&String::from_utf8_lossy(&output.stdout), 5_000),
        truncate(&String::from_utf8_lossy(&output.stderr), 5_000)
    ))
}

fn truncate(value: &str, limit: usize) -> String {
    if value.len() <= limit {
        return value.to_owned();
    }
    let mut end = limit;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}... <truncated>", &value[..end])
}

#[cfg(test)]
mod tests {
    use super::git_arg_path;
    use std::path::{Path, PathBuf};

    #[test]
    fn git_arguments_stay_relative_to_the_fixture_repository() {
        let (root, cwd) = if cfg!(windows) {
            (
                PathBuf::from(r"\\?\E:\ferun-fixtures\fixture"),
                PathBuf::from(r"\\?\E:\ferun-fixtures\fixture\main"),
            )
        } else {
            (
                PathBuf::from("/tmp/ferun-fixtures/fixture"),
                PathBuf::from("/tmp/ferun-fixtures/fixture/main"),
            )
        };
        for name in ["wt-a", "wt-b"] {
            let path = root.join(name);
            let argument = git_arg_path(&cwd, &path)
                .unwrap_or_else(|error| panic!("worktree argument for {name}: {error}"));
            assert_eq!(argument, format!("../{name}"));
            assert!(
                !argument.starts_with(r"\\?\") && !argument.starts_with("//?/"),
                "Git must never receive a verbatim path, got {argument}"
            );
        }
        assert_eq!(git_arg_path(&cwd, &cwd), Ok(".".to_owned()));
        if cfg!(windows) {
            assert!(git_arg_path(&cwd, Path::new(r"\\?\D:\outside")).is_err());
        } else {
            let outside = git_arg_path(&cwd, Path::new("/outside"))
                .unwrap_or_else(|error| panic!("outside relative argument: {error}"));
            assert!(!outside.starts_with('/'));
        }
    }
}
