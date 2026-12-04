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

/// Build with JSON Cargo messages, running an explicitly selected Cargo binary
/// so one test can compare two real Cargo generations on identical state.
/// `CARGO_BUILD_BUILD_DIR` may be passed here for the disposable fixture only;
/// no global Cargo setting is written.
#[cfg(target_os = "macos")]
pub fn cargo_build_json_with(
    fixture: &Fixture,
    cargo: &Path,
    worktree: &Path,
    extra_env: &[(String, String)],
) -> Result<Vec<CargoArtifact>, String> {
    let args = [
        "build",
        "--workspace",
        "--all-targets",
        "--locked",
        "--offline",
        "--message-format=json",
    ];
    let output = fixture.cargo_at(cargo, worktree, &args, extra_env)?;
    assert_success(&output, &args);
    Ok(process::parse_cargo_artifacts(&String::from_utf8_lossy(
        &output.stdout,
    )))
}

/// Assert that the profile directory carries exactly the expected Cargo lock
/// protocol. This is independent evidence about the fixture's real Cargo
/// output, not a guess from the Cargo version.
pub fn assert_lock_protocol(profile: &Path, expected: &[&str]) -> Result<(), String> {
    let mut present = Vec::new();
    for name in crate_visible_lock_names() {
        if fs::metadata(profile.join(name))
            .map(|meta| meta.is_file())
            .unwrap_or(false)
        {
            present.push(name);
        }
    }
    present.sort();
    let mut expected = expected
        .iter()
        .map(|name| name.to_owned())
        .collect::<Vec<_>>();
    expected.sort();
    if present != expected {
        return Err(format!(
            "profile {} has Cargo locks {:?}, expected {:?}",
            profile.display(),
            present,
            expected
        ));
    }
    Ok(())
}

/// The three known Cargo lock names, duplicated here because the test crate
/// must not depend on product internals for independent evidence.
fn crate_visible_lock_names() -> [&'static str; 3] {
    [".cargo-lock", ".cargo-build-lock", ".cargo-artifact-lock"]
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
    // Locate the real build-script OUT_DIR in either layout: legacy
    // `build/<pkg>/<hash>/out` or Cargo 1.100+ `build/<pkg>/<meta>/out`
    // (and the unit directory itself may be the metadata directory). The
    // marker file is produced by the fixture build script, so finding it is
    // stronger evidence than guessing the directory depth.
    let out_dir = fsutil::walk_files(&build_root)
        .into_iter()
        .find(|path| {
            path.file_name()
                .map(|name| name == "build-output.txt")
                .unwrap_or(false)
        })
        .and_then(|marker| marker.parent().map(Path::to_path_buf))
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodegenLayout {
    /// Pre-1.100 layout: loose object directly under `target/<profile>/deps/`.
    LegacyDeps,
    /// Cargo 1.100+ layout: per-unit object under
    /// `target/<profile>/build/<pkg>/<meta>/out/`.
    ModernUnitOut,
}

#[cfg(target_os = "macos")]
#[derive(Debug, Clone)]
pub struct CodegenObjectEvidence {
    pub object: PathBuf,
    pub rlib: PathBuf,
    pub layout: CodegenLayout,
}

#[cfg(target_os = "macos")]
fn object_unit_hash(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    // Object filename: fixture_lib-<16-hex-hash>.fixture_lib.<cguhash>-cgu.0.rcgu.o
    let (base, _) = name.split_once('.')?;
    let (_, hash) = base.rsplit_once('-')?;
    if hash.len() != 16 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some(hash.to_owned())
}

#[cfg(target_os = "macos")]
fn fixture_lib_rlib_with_hash(dir: &Path, hash: &str) -> Option<PathBuf> {
    if !dir.is_dir() {
        return None;
    }
    // The only correct sibling is `libfixture_lib-<same-unit-hash>.rlib`. Do
    // not guess another unit's rlib: Cargo 1.99 can emit a test-lib unit and a
    // lib unit with different hashes in the same `deps/` directory.
    let expected = format!("libfixture_lib-{hash}.rlib");
    let direct = dir.join(&expected);
    if direct.is_file() {
        return Some(direct);
    }
    // Modern Cargo 1.100+ may place the unit rlib under the package-level
    // directory or its per-unit `out/` child; search only for the exact name.
    let mut children = fs::read_dir(dir).ok()?.flatten().collect::<Vec<_>>();
    children.sort_by_key(|entry| entry.file_name());
    for entry in children {
        if !entry
            .file_type()
            .ok()
            .map(|kind| kind.is_dir())
            .unwrap_or(false)
        {
            continue;
        }
        let candidate = entry.path().join(&expected);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Find a real `CARGO_INCREMENTAL=0` codegen object with link count one and a
/// sibling rlib from the same compilation unit. The specialist evidence for
/// this fixture is that such an object can be removed while Cargo still
/// reports every output fresh.
///
/// Cargo 1.100+ places per-unit artifacts under
/// `target/<profile>/build/<pkg>/<meta>/out/` instead of `deps/`. This helper
/// searches both layouts and records which one supplied the evidence so the
/// caller can name modern and legacy evidence accurately instead of
/// pretending one layout is the other.
///
/// The pair must share one Cargo unit hash. Cargo 1.99 can emit a test-lib
/// unit and a lib unit in the same `deps/` directory; only the lib unit has an
/// rlib. Pairing an arbitrary first object with that rlib would name a
/// non-existent relationship and make the downstream "loose object" assertion
/// misclassify real Cargo output.
#[cfg(target_os = "macos")]
pub fn find_nlink_one_codegen_object(worktree: &Path) -> Result<CodegenObjectEvidence, String> {
    let mut candidates = Vec::new();

    // Legacy (pre-1.100) layout: loose objects live directly under deps/.
    let deps = worktree.join("target/debug/deps");
    if deps.is_dir() {
        for object in fixture_lib_rcgu_objects(&deps) {
            candidates.push((CodegenLayout::LegacyDeps, object));
        }
    }

    // Modern (1.100+) layout: per-unit objects are written into the build
    // script's OUT_DIR alongside the rlib/rmeta. Walk only the fixture-lib
    // build directories so we do not accidentally pick up unrelated crates.
    let build_root = worktree.join("target/debug/build");
    if build_root.is_dir()
        && let Ok(entries) = fs::read_dir(&build_root)
    {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.contains("fixture-lib") && !name.contains("fixture_lib") {
                continue;
            }
            let package_root = entry.path();
            if package_root.is_dir() {
                for object in fixture_lib_rcgu_objects(&package_root) {
                    candidates.push((CodegenLayout::ModernUnitOut, object));
                }
            }
        }
    }
    candidates.sort_by(|left, right| left.1.cmp(&right.1));

    // Only accept an object whose own unit directory also contains the exact
    // fixture_lib rlib with the same Cargo unit hash. This avoids pairing a
    // test-lib object (which has no matching rlib) with a lib rlib of a
    // different hash, which produces misleading evidence in the 1.99
    // dual-lib output layout. There is deliberately no unpaired fallback:
    // an object without its real sibling is not usable evidence.
    let mut unpaired = Vec::new();
    for (layout, object) in candidates {
        let meta = match fsutil::file_meta(&object) {
            Ok(meta) if meta.nlink == 1 => meta,
            _ => continue,
        };
        let _ = meta;

        // Parse the Cargo unit hash from the object filename.
        let Some(object_hash) = object_unit_hash(&object) else {
            continue;
        };
        let parent = object.parent().unwrap_or(&build_root);
        if let Some(rlib) = fixture_lib_rlib_with_hash(parent, &object_hash) {
            return Ok(CodegenObjectEvidence {
                object,
                rlib,
                layout,
            });
        }
        unpaired.push(object);
    }

    Err(format!(
        "no nlink=1 fixture_lib .rcgu.o with a same-hash sibling rlib found under {} \
         (searched legacy deps and modern build/out); CARGO_INCREMENTAL=0 is required{}",
        worktree.join("target/debug").display(),
        if unpaired.is_empty() {
            String::new()
        } else {
            format!(
                "; objects without their real rlib pair: {}",
                unpaired
                    .iter()
                    .map(|path| path.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }
    ))
}

#[cfg(target_os = "macos")]
fn fixture_lib_rcgu_objects(root: &Path) -> Vec<PathBuf> {
    let mut objects = fsutil::walk_files(root)
        .into_iter()
        .filter(|path| {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            name.ends_with(".rcgu.o")
                && name
                    .split('.')
                    .next()
                    .unwrap_or_default()
                    .contains("fixture_lib")
        })
        .collect::<Vec<_>>();
    objects.sort();
    objects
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
