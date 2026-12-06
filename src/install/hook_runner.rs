//! Hidden hook helper: choose a real donor for a new linked worktree and invoke
//! the existing `ferun seed` command with the pinned absolute Cargo.
//!
//! The generated `post-checkout` wrapper only detects a new linked Rust
//! worktree. This helper reads the owner-controlled inputs, proves the donor is
//! a registered worktree in the same repository with an existing Cargo target,
//! then re-executes the same Ferun binary as `seed`. No donor means the tree
//! stays cold; any seed failure is reported on stderr and never fails checkout.

use super::inputs::{MaintenanceInputs, MaintenanceTarget, trusted_directory, trusted_path};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Hook seed outcome.
#[derive(Debug, Clone, Serialize)]
pub struct HookSeedReport {
    pub schema: &'static str,
    pub worktree: PathBuf,
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub donor: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cargo: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seed_exit: Option<i32>,
}

/// Run the best-effort hook seed attempt.
pub fn run_hook_seed(
    inputs_path: &Path,
    worktree: &Path,
    pinned_cargo: Option<&Path>,
    no_local_reuse: bool,
) -> Result<HookSeedReport, String> {
    run_hook_seed_with(
        inputs_path,
        worktree,
        pinned_cargo,
        no_local_reuse,
        &Git::default(),
    )
}

fn run_hook_seed_with(
    inputs_path: &Path,
    worktree: &Path,
    pinned_cargo: Option<&Path>,
    no_local_reuse: bool,
    git: &Git<'_>,
) -> Result<HookSeedReport, String> {
    let worktree = trusted_directory(worktree).map_err(|error| error.to_string())?;
    if let Some(cargo) = pinned_cargo
        && (!cargo.is_absolute() || !cargo.is_file())
    {
        // A missing pinned toolchain is a cold, best-effort seed, never a
        // checkout failure and never an implicit PATH lookup.
        return Ok(report(&worktree, "cold", None, None, None));
    }
    if !worktree.join("Cargo.toml").is_file() {
        return Ok(report(&worktree, "not-rust", None, None, None));
    }
    let (common, linked) = repository_root(git, &worktree)?;
    if !linked {
        return Ok(report(&worktree, "not-linked", None, None, None));
    }

    let inputs = MaintenanceInputs::load(inputs_path).map_err(|error| error.to_string())?;
    if inputs_path.starts_with(&worktree)
        || trusted_path(inputs_path, false)
            .map_err(|error| error.to_string())?
            .starts_with(&worktree)
        || inputs
            .targets
            .iter()
            .any(|target| target.audit.starts_with(&worktree))
    {
        return Err(
            "maintenance inputs and audits must also be outside the recipient worktree".into(),
        );
    }
    let Some(donor) = eligible_donor(git, &inputs, &worktree, &common) else {
        return Ok(report(&worktree, "cold", None, None, None));
    };

    let cargo = pinned_cargo.unwrap_or(&donor.cargo);
    let executable = std::env::current_exe()
        .map_err(|error| format!("cannot resolve the running ferun executable: {error}"))?;
    let mut command = Command::new(&executable);
    for key in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_PREFIX",
    ] {
        command.env_remove(key);
    }
    command
        .arg("seed")
        .arg(&worktree)
        .arg("--donor")
        .arg(&donor.worktree)
        .arg("--cargo")
        .arg(cargo)
        .arg("--json")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if no_local_reuse {
        command.arg("--no-local-reuse");
    }
    let output = command
        .output()
        .map_err(|error| format!("cannot run ferun seed: {error}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        eprintln!(
            "ferun: donor seed from {} failed: {}",
            donor.worktree.display(),
            stderr.trim()
        );
        return Ok(report(
            &worktree,
            "seed-failed",
            Some(donor.worktree.clone()),
            Some(cargo.to_path_buf()),
            output.status.code(),
        ));
    }
    Ok(report(
        &worktree,
        "seeded",
        Some(donor.worktree.clone()),
        Some(cargo.to_path_buf()),
        Some(0),
    ))
}

fn eligible_donor<'a>(
    git: &Git<'_>,
    inputs: &'a MaintenanceInputs,
    worktree: &Path,
    common: &Path,
) -> Option<&'a MaintenanceTarget> {
    inputs.targets.iter().find(|target| {
        if target.worktree.starts_with(worktree)
            || worktree.starts_with(&target.worktree)
            || target.target != target.worktree.join("target")
            || !trusted_directory(&target.target).is_ok_and(|path| path == target.target)
            || !target.cargo.is_file()
            || !target.target.join("CACHEDIR.TAG").is_file()
        {
            return false;
        }
        repository_root(git, &target.worktree).is_ok_and(|(donor_common, _)| donor_common == common)
    })
}

fn report(
    worktree: &Path,
    status: &'static str,
    donor: Option<PathBuf>,
    cargo: Option<PathBuf>,
    seed_exit: Option<i32>,
) -> HookSeedReport {
    HookSeedReport {
        schema: "ferun.hook-seed/v1",
        worktree: worktree.to_path_buf(),
        status,
        donor,
        cargo,
        seed_exit,
    }
}

#[derive(Default)]
struct Git<'a> {
    home: Option<&'a Path>,
    global: Option<&'a Path>,
}

impl Git<'_> {
    fn command(&self, worktree: &Path) -> Command {
        let mut command = Command::new("/usr/bin/git");
        command
            .env_clear()
            .current_dir(worktree)
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .env(
                "GIT_CONFIG_GLOBAL",
                self.global.unwrap_or(Path::new("/dev/null")),
            )
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TEMPLATE_DIR", "")
            .args(["-c", "core.hooksPath=/dev/null"]);
        if let Some(home) = self.home {
            command
                .env("HOME", home)
                .env("XDG_CONFIG_HOME", home.join(".config"));
        }
        command
    }
}

fn repository_root(git: &Git<'_>, worktree: &Path) -> Result<(PathBuf, bool), String> {
    if trusted_directory(worktree).as_deref().ok() != Some(worktree) {
        return Err("the Git worktree is not a trusted canonical directory".into());
    }
    let dot_git = worktree.join(".git");
    if dot_git.is_dir() {
        if trusted_directory(&dot_git).as_deref().ok() != Some(dot_git.as_path()) {
            return Err("the .git directory is not trusted".into());
        }
    } else {
        trusted_path(&dot_git, false).map_err(|error| error.to_string())?;
    }
    let top = resolve_git_path(git, worktree, &["rev-parse", "--show-toplevel"])?;
    let common = resolve_git_path(git, worktree, &["rev-parse", "--git-common-dir"])?;
    let git_dir = resolve_git_path(git, worktree, &["rev-parse", "--git-dir"])?;
    if top != worktree {
        return Err("the requested directory is not the exact Git worktree root".into());
    }
    if git_dir == common && git_dir == dot_git {
        return Ok((common, false));
    }
    let backlink = git_dir.join("gitdir");
    if git_dir.parent() != Some(common.join("worktrees").as_path()) {
        return Err(
            "the linked worktree is not registered beneath the common Git directory".into(),
        );
    }
    let (_, bytes) =
        super::inputs::read_owned_file(&backlink, 16 * 1024).map_err(|error| error.to_string())?;
    let backlink = std::str::from_utf8(&bytes).map_err(|error| error.to_string())?;
    if Path::new(backlink.strip_suffix('\n').unwrap_or(backlink)) != dot_git {
        return Err(
            "the linked worktree Git backlink does not identify this exact recipient/donor".into(),
        );
    }
    Ok((common, true))
}

fn resolve_git_path(git: &Git<'_>, worktree: &Path, args: &[&str]) -> Result<PathBuf, String> {
    let output = git
        .command(worktree)
        .arg(args[0])
        .arg("--path-format=absolute")
        .args(&args[1..])
        .output()
        .map_err(|error| format!("cannot run git {}: {error}", args.join(" ")))?;
    if !output.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let text = std::str::from_utf8(&output.stdout).map_err(|error| error.to_string())?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    if text.is_empty() {
        return Err(format!("git {} returned an empty path", args.join(" ")));
    }
    let path = PathBuf::from(text);
    let resolved = if path.is_absolute() {
        path
    } else {
        worktree.join(path)
    };
    trusted_directory(&resolved).map_err(|error| error.to_string())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;

    #[cfg(unix)]
    fn fixture_git(root: &Path) -> (PathBuf, PathBuf) {
        let home = root.join("home");
        fs::create_dir(&home).unwrap();
        let global = root.join("gitconfig");
        fs::write(&global, "").unwrap();
        (home, global)
    }

    #[cfg(unix)]
    #[test]
    fn a_non_rust_tree_is_cold_without_reading_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let worktree = fs::canonicalize(dir.path()).unwrap();
        let report = run_hook_seed(
            &dir.path().join("missing-inputs.json"),
            &worktree,
            None,
            false,
        )
        .unwrap();
        assert_eq!(report.status, "not-rust");
        assert!(report.donor.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn only_a_same_repository_target_with_a_cargo_target_is_a_donor() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let repo = root.join("repo");
        fs::create_dir_all(&repo).unwrap();
        let (home, gitconfig) = fixture_git(&root);
        let profile = Git {
            home: Some(&home),
            global: Some(&gitconfig),
        };
        let git = |cwd: &Path, args: &[&str]| {
            let output = profile.command(cwd).args(args).output().unwrap();
            assert!(output.status.success(), "{output:?}");
        };
        git(&repo, &["init", "-q", "-b", "main"]);
        git(&repo, &["config", "user.name", "Test"]);
        git(&repo, &["config", "user.email", "test@example.invalid"]);
        fs::write(repo.join("Cargo.toml"), "[package]\nname = \"fixture\"\n").unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-q", "-m", "test(fixture): baseline"]);
        let donor = root.join("donor");
        git(
            &repo,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "fixture-donor",
                donor.to_str().unwrap(),
                "main",
            ],
        );
        let destination = root.join("destination");
        git(
            &repo,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "fixture-destination",
                destination.to_str().unwrap(),
                "main",
            ],
        );
        let destination = fs::canonicalize(destination).unwrap();
        let donor = fs::canonicalize(donor).unwrap();
        let (common, linked) = repository_root(&profile, &destination).unwrap();
        assert!(linked);
        assert_eq!(common, repository_root(&profile, &donor).unwrap().0);

        let imposter = root.join("imposter");
        fs::create_dir(&imposter).unwrap();
        fs::copy(destination.join(".git"), imposter.join(".git")).unwrap();
        assert!(
            repository_root(&profile, &imposter)
                .unwrap_err()
                .contains("backlink")
        );

        let target = donor.join("target");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("CACHEDIR.TAG"), b"tag").unwrap();
        let cargo = root.join("cargo");
        fs::write(&cargo, "#!/bin/sh\n").unwrap();
        let inputs = MaintenanceInputs {
            schema: super::super::inputs::SCHEMA.to_owned(),
            targets: vec![
                MaintenanceTarget {
                    worktree: destination.clone(),
                    target: destination.join("target"),
                    cargo: cargo.clone(),
                    audit: root.join("audit.jsonl"),
                },
                MaintenanceTarget {
                    worktree: donor.clone(),
                    target: target.clone(),
                    cargo: cargo.clone(),
                    audit: root.join("audit.jsonl"),
                },
            ],
        };
        let selected = eligible_donor(&profile, &inputs, &destination, &common).unwrap();
        assert_eq!(selected.worktree, donor);

        // A target with no Cargo target directory is not eligible.
        fs::remove_file(target.join("CACHEDIR.TAG")).unwrap();
        assert!(eligible_donor(&profile, &inputs, &destination, &common).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn the_primary_worktree_is_not_linked_and_stays_cold() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let worktree = dir.path().join("repo");
        fs::create_dir_all(&worktree).unwrap();
        let (home, gitconfig) = fixture_git(dir.path());
        let profile = Git {
            home: Some(&home),
            global: Some(&gitconfig),
        };
        // A fixture global config must be selected, but still cannot supply a hook.
        fs::write(
            home.join(".gitconfig"),
            "[fixture]\n\tsentinel = personal\n",
        )
        .unwrap();
        fs::write(&gitconfig, "[fixture]\n\tsentinel = isolated\n").unwrap();
        let value = profile
            .command(&worktree)
            .args(["config", "--get", "fixture.sentinel"])
            .output()
            .unwrap();
        assert_eq!(value.stdout, b"isolated\n");
        let status = profile
            .command(&worktree)
            .args(["init", "-q"])
            .status()
            .unwrap();
        assert!(status.success());
        assert!(!worktree.join(".git/hooks/pre-commit.sample").exists());
        let mut file = fs::File::create(worktree.join("Cargo.toml")).unwrap();
        file.write_all(b"[package]\nname = \"fixture\"\n").unwrap();

        let report = run_hook_seed_with(
            &dir.path().join("missing-inputs.json"),
            &worktree,
            None,
            true,
            &profile,
        )
        .unwrap();
        assert_eq!(report.status, "not-linked");
        assert!(report.donor.is_none());
        assert!(report.cargo.is_none());
    }
}
