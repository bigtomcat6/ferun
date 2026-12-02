//! Build-level fixture operations used by the GC and macOS regression tests.
//!
//! Everything here operates on the disposable fixture only. No real project
//! is touched, and no global Cargo or rustup setting is changed.

use std::fs;
use std::path::{Path, PathBuf};

use super::ferun::assert_success;
use super::fixture::Fixture;
use super::fsutil;
use super::process::{self, CargoArtifact};

pub fn cargo_build_json(
    fixture: &Fixture,
    worktree: &Path,
    package: Option<&str>,
    extra_env: &[(String, String)],
) -> Result<Vec<CargoArtifact>, String> {
    cargo_build_json_in(fixture, worktree, package, None, extra_env)
}

pub fn cargo_build_json_in(
    fixture: &Fixture,
    worktree: &Path,
    package: Option<&str>,
    target_dir: Option<&Path>,
    extra_env: &[(String, String)],
) -> Result<Vec<CargoArtifact>, String> {
    let mut args = vec![
        "build".to_owned(),
        "--message-format=json".to_owned(),
        "--offline".to_owned(),
    ];
    if let Some(package) = package {
        args.push("-p".to_owned());
        args.push(package.to_owned());
    } else {
        args.push("--workspace".to_owned());
        args.push("--all-targets".to_owned());
    }
    if let Some(target_dir) = target_dir {
        args.push("--target-dir".to_owned());
        args.push(target_dir.display().to_string());
    }
    let borrowed = args.iter().map(String::as_str).collect::<Vec<_>>();
    let output = fixture.cargo(worktree, &borrowed, extra_env)?;
    assert_success(&output, &borrowed);
    Ok(process::parse_cargo_artifacts(&String::from_utf8_lossy(
        &output.stdout,
    )))
}

#[derive(Debug, Clone, Default)]
pub struct StaleUnits {
    pub files: Vec<PathBuf>,
    pub incremental_dirs: Vec<PathBuf>,
}

/// Produce real stale Cargo artifacts without corrupting the current build:
///
/// * a `.rlib`/`.rmeta` produced with a different `RUSTFLAGS` fingerprint,
/// * an incremental directory produced with a different rustc configuration.
///
/// Both remain on disk after a normal build, so GC has genuine unreferenced
/// units to audit rather than a synthetic empty directory.
pub fn create_stale_units(fixture: &Fixture, worktree: &Path) -> Result<StaleUnits, String> {
    let stale_env = vec![
        ("RUSTFLAGS".to_owned(), "--cfg=ferun_stale_unit".to_owned()),
        ("CARGO_INCREMENTAL".to_owned(), "0".to_owned()),
    ];
    let stale_artifacts = cargo_build_json(fixture, worktree, Some("fixture-lib"), &stale_env)?;
    let mut files = Vec::new();
    for artifact in &stale_artifacts {
        for filename in &artifact.filenames {
            if filename.is_file()
                && matches!(
                    filename
                        .extension()
                        .and_then(|extension| extension.to_str()),
                    Some("rlib" | "rmeta" | "d" | "o")
                )
            {
                files.push(filename.clone());
            }
        }
    }
    files.sort();
    files.dedup();
    if files.is_empty() {
        return Err(format!(
            "stale RUSTFLAGS build produced no identifiable artifacts in {}; \
             Cargo JSON artifact filenames were: {:?}",
            worktree.display(),
            stale_artifacts
                .iter()
                .flat_map(|artifact| artifact.filenames.iter())
                .collect::<Vec<_>>()
        ));
    }

    let incremental_root = worktree.join("target/debug/incremental");
    let before_incremental = directory_children(&incremental_root);
    let incremental_env = vec![
        (
            "RUSTFLAGS".to_owned(),
            "--cfg=ferun_stale_incremental".to_owned(),
        ),
        ("CARGO_INCREMENTAL".to_owned(), "1".to_owned()),
    ];
    let _ = cargo_build_json(fixture, worktree, Some("fixture-lib"), &incremental_env)?;
    let after_incremental = directory_children(&incremental_root);
    let mut incremental_dirs = after_incremental
        .into_iter()
        .filter(|path| !before_incremental.contains(path))
        .collect::<Vec<_>>();
    incremental_dirs.sort();
    if incremental_dirs.is_empty() {
        // Cargo may reuse an incremental directory if the fingerprint layout
        // changed only in ways it considers compatible. Fall back to any
        // directory whose name contains fixture_lib and age it; this is still
        // a real directory produced by Cargo.
        incremental_dirs = directory_children(&incremental_root)
            .into_iter()
            .filter(|path| {
                path.file_name()
                    .map(|name| name.to_string_lossy().contains("fixture_lib"))
                    .unwrap_or(false)
            })
            .collect();
    }
    if incremental_dirs.is_empty() {
        return Err(format!(
            "no incremental directory was produced for the stale build in {}",
            worktree.display()
        ));
    }

    // Restore the normal build so current artifacts are newer than the stale
    // units. The stale files and directories are intentionally left on disk.
    let normal = fixture.cargo(
        worktree,
        &["build", "--workspace", "--all-targets", "--offline"],
        &[],
    )?;
    assert_success(
        &normal,
        &["build", "--workspace", "--all-targets", "--offline"],
    );

    for file in &files {
        fsutil::set_mtime_secs_ago(file, 30 * 24 * 60 * 60)
            .map_err(|error| format!("age stale file {}: {error}", file.display()))?;
        if !file.is_file() {
            return Err(format!(
                "stale file {} disappeared after the normal build",
                file.display()
            ));
        }
    }
    for directory in &incremental_dirs {
        fsutil::set_mtime_secs_ago(directory, 30 * 24 * 60 * 60).map_err(|error| {
            format!("age stale incremental dir {}: {error}", directory.display())
        })?;
        if !directory.is_dir() {
            return Err(format!(
                "stale incremental directory {} disappeared after the normal build",
                directory.display()
            ));
        }
    }

    Ok(StaleUnits {
        files,
        incremental_dirs,
    })
}

fn directory_children(root: &Path) -> Vec<PathBuf> {
    match fs::read_dir(root) {
        Ok(entries) => entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.is_dir())
            .collect(),
        Err(_) => Vec::new(),
    }
}

#[cfg(target_os = "macos")]
pub fn add_large_duplicate(worktree: &Path, size: usize) -> Result<PathBuf, String> {
    let build_root = worktree.join("target/debug/build");
    let out_dir = fs::read_dir(&build_root)
        .map_err(|error| format!("read {}: {error}", build_root.display()))?
        .flatten()
        .map(|entry| entry.path().join("out"))
        .find(|path| path.join("build-output.txt").is_file())
        .ok_or_else(|| {
            format!(
                "no build-script OUT_DIR with build-output.txt under {}",
                build_root.display()
            )
        })?;
    let path = out_dir.join("ferun-real-kill-large.bin");
    let mut file =
        fs::File::create(&path).map_err(|error| format!("create {}: {error}", path.display()))?;
    use std::io::Write;
    let block = b"ferun real-staging kill probe: deterministic bytes\n";
    let mut written = 0;
    while written < size {
        let take = (size - written).min(block.len());
        file.write_all(&block[..take])
            .map_err(|error| format!("write {}: {error}", path.display()))?;
        written += take;
    }
    file.flush()
        .map_err(|error| format!("flush {}: {error}", path.display()))?;
    Ok(path)
}

#[cfg(target_os = "macos")]
#[derive(Debug, Clone)]
pub struct RcguEvidence {
    pub object: PathBuf,
    pub rlib: PathBuf,
}

/// Find a real `CARGO_INCREMENTAL=0` codegen object with link count one and a
/// sibling rlib. The specialist evidence for this fixture is that such an
/// object can be removed while Cargo still reports every output fresh.
#[cfg(target_os = "macos")]
pub fn find_nlink_one_rcgu(worktree: &Path) -> Result<RcguEvidence, String> {
    let deps = worktree.join("target/debug/deps");
    let mut objects = fsutil::walk_files(&deps)
        .into_iter()
        .filter(|path| {
            path.file_name()
                .map(|name| name.to_string_lossy().ends_with(".rcgu.o"))
                .unwrap_or(false)
        })
        .collect::<Vec<_>>();
    objects.sort();

    for object in objects {
        if let Ok(meta) = fsutil::file_meta(&object) {
            if meta.nlink != 1 {
                continue;
            }
        } else {
            continue;
        }
        let name = object.file_name().unwrap_or_default().to_string_lossy();
        let crate_prefix = name.split('.').next().unwrap_or_default();
        if !crate_prefix.contains("fixture_lib") {
            continue;
        }
        let rlib = fs::read_dir(&deps)
            .map_err(|error| format!("read {}: {error}", deps.display()))?
            .flatten()
            .map(|entry| entry.path())
            .find(|path| {
                let candidate = path.file_name().unwrap_or_default().to_string_lossy();
                candidate.starts_with("libfixture_lib-") && candidate.ends_with(".rlib")
            })
            .ok_or_else(|| {
                format!(
                    "found nlink=1 object {} but no sibling fixture_lib rlib",
                    object.display()
                )
            })?;
        return Ok(RcguEvidence { object, rlib });
    }
    Err(format!(
        "no nlink=1 fixture_lib .rcgu.o found under {}; CARGO_INCREMENTAL=0 is required",
        deps.display()
    ))
}

#[cfg(target_os = "macos")]
pub fn panic_source_line() -> usize {
    let source = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/build-space-manager/workspace/crates/lib/src/lib.rs"),
    )
    .expect("read fixture lib.rs");
    source
        .lines()
        .position(|line| line.contains("panic!(\"ferun-fixture-panic-marker\")"))
        .map(|index| index + 1)
        .expect("fixture panic marker line")
}
