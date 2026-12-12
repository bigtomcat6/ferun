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
#[cfg(unix)]
use std::path::Component;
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

/// Only the small real-Cargo selection helper from the shared support tree is
/// needed here. Importing `support::mod` would compile the entire unrelated
/// fixture harness into this test binary; these two modules contain the
/// version probe and the single filesystem helper it uses.
#[allow(dead_code)]
#[path = "support/fixture.rs"]
mod fixture;
#[allow(dead_code)]
#[path = "support/fsutil.rs"]
mod fsutil;

const CACHEDIR_TAG: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

/// Whether this run explicitly requires real legacy-Cargo coverage. Besides an
/// explicit binary, the hosted workflow marks the same requirement through its
/// `REQUIRED_CARGO_VARIABLES` contract; GitHub Actions is also treated as a
/// required host so a missing pinned toolchain cannot silently downgrade the
/// mutation tests to a limitation pass.
fn legacy_cargo_required() -> bool {
    if env::var_os("FERUN_FIXTURE_LEGACY_CARGO").is_some() {
        return true;
    }
    if env::var("REQUIRED_CARGO_VARIABLES")
        .map(|value| {
            value
                .split_whitespace()
                .any(|name| name == "FERUN_FIXTURE_LEGACY_CARGO")
        })
        .unwrap_or(false)
    {
        return true;
    }
    env::var("GITHUB_ACTIONS").is_ok_and(|value| value.eq_ignore_ascii_case("true"))
}

/// Select a real installed Cargo that writes the legacy-only `.cargo-lock`
/// protocol, which is the only positively mutating v0.1 profile. The runner's
/// own Cargo is accepted when it is legacy; otherwise this reads the installed
/// rustup toolchains (or `FERUN_FIXTURE_LEGACY_CARGO`) without running rustup
/// or changing any Cargo setting. The real lock protocol is asserted on disk
/// after the fixture build, so a mislabelled binary fails loudly.
///
/// A missing legacy toolchain is reported as an explicit limitation only when
/// the environment did not require one. Setting `FERUN_FIXTURE_LEGACY_CARGO`
/// (or listing it in `REQUIRED_CARGO_VARIABLES`) is a required expectation: an
/// unusable value fails the test instead of passing vacuously.
fn legacy_cargo(test: &str) -> Option<PathBuf> {
    match fixture::select_cargo(fixture::CargoLockEra::LegacyOnly) {
        Ok(cargo) => {
            eprintln!("{test}: legacy fixture Cargo: {}", cargo.display());
            Some(cargo)
        }
        Err(error) => {
            if legacy_cargo_required() {
                panic!(
                    "{test}: no usable real legacy-only Cargo for a hosted/required run \
                     (GITHUB_ACTIONS={:?}, FERUN_FIXTURE_LEGACY_CARGO={:?}): {error}",
                    env::var("GITHUB_ACTIONS").ok(),
                    env::var_os("FERUN_FIXTURE_LEGACY_CARGO")
                );
            }
            eprintln!(
                "LIMITATION: {test}: no real legacy-only Cargo is available, so the positive \
                 mutation path is not exercised: {error}"
            );
            None
        }
    }
}

/// The positively mutating v0.1 protocol is legacy-only: `.cargo-lock` exists
/// and neither build lock exists. Assert the files Cargo really wrote rather
/// than inferring the protocol from the version probe.
fn assert_legacy_lock_protocol(profile: &Path) {
    let build_lock = profile.join(".cargo-build-lock");
    let artifact_lock = profile.join(".cargo-artifact-lock");
    // Inspect without following links: Cargo writes regular files, and the
    // product treats a symlink or directory at a lock name as unsafe.
    let regular_file = |path: &Path| {
        fs::symlink_metadata(path)
            .map(|metadata| metadata.file_type().is_file())
            .unwrap_or(false)
    };
    let present = |path: &Path| fs::symlink_metadata(path).is_ok();
    assert!(
        regular_file(&profile.join(".cargo-lock")),
        "legacy fixture profile {} is missing a regular .cargo-lock",
        profile.display()
    );
    assert!(
        !present(&build_lock) && !present(&artifact_lock),
        "legacy fixture profile {} unexpectedly carries a complete lock protocol: {:?}",
        profile.display(),
        [".cargo-lock", ".cargo-build-lock", ".cargo-artifact-lock"]
    );
}

fn cargo(program: &Path, dir: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let mut command = Command::new(program);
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

fn cargo_build(program: &Path, dir: &Path, args: &[&str]) -> String {
    let output = cargo(program, dir, args, &[]);
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[cfg(unix)]
fn cargo_build_extra(
    program: &Path,
    dir: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> String {
    let output = cargo(program, dir, args, extra_env);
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

/// Like [`ferun_gc_apply_with_idle`], but accepts a refusal only when the
/// JSON report explicitly says the run was refused. Used by fixtures whose
/// complete three-lock evidence is settled report-only: a refusal is never
/// reinterpreted as a successful no-op.
fn ferun_gc_apply_allow_refused(root: &Path, target: &Path) -> Value {
    let root = fs::canonicalize(root).unwrap_or_else(|error| panic!("canonicalize root: {error}"));
    let target =
        fs::canonicalize(target).unwrap_or_else(|error| panic!("canonicalize target: {error}"));
    let config = write_gc_config(&root, 0);
    let audit = root.join("gc-audit-refused.jsonl");
    assert!(!audit.starts_with(&target));
    let output = ferun_command(&root)
        .args(["gc", "--json", "--apply", "--audit"])
        .arg(&audit)
        .arg("--config")
        .arg(&config)
        .arg(&target)
        .output()
        .unwrap_or_else(|error| panic!("spawn ferun gc: {error}"));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "ferun gc did not emit parseable JSON: {error}\nstdout:\n{}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    if output.status.success() {
        assert_ne!(
            report["status"].as_str(),
            Some("refused"),
            "a refused report must exit non-zero:\n{}",
            serde_json::to_string_pretty(&report).unwrap()
        );
        return report;
    }
    assert_eq!(
        report["status"].as_str(),
        Some("refused"),
        "a nonzero gc --apply exit must be a structured refusal, not a crash:\n{}",
        serde_json::to_string_pretty(&report).unwrap()
    );
    assert_eq!(report["complete"].as_bool(), Some(false));
    report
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
        .env_remove("CARGO_NET_OFFLINE")
        .env("RUST_BACKTRACE", "1");
    command
}

#[cfg(unix)]
fn cargo_build_json(
    program: &Path,
    dir: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> (String, Vec<PathBuf>) {
    // `--message-format=json` is the only way to name the real artifact files
    // Cargo produced. Do not fall back to ad-hoc file discovery: a new or
    // renamed target directory would make the test claim success while
    // nothing was verified.
    let mut owned = args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
    owned.push("--message-format=json".to_owned());
    let borrowed = owned.iter().map(String::as_str).collect::<Vec<_>>();
    let output = cargo(program, dir, &borrowed, extra_env);
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let mut files = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if value["reason"].as_str() != Some("compiler-artifact") {
            continue;
        }
        if let Some(filenames) = value["filenames"].as_array() {
            for filename in filenames {
                if let Some(path) = filename.as_str() {
                    files.push(PathBuf::from(path));
                }
            }
        }
    }
    (stderr, files)
}

#[cfg(unix)]
#[derive(Debug)]
struct LiveArtifact {
    path: PathBuf,
    bytes: Vec<u8>,
    modified: SystemTime,
}

/// Every output file that Cargo itself named as part of a rebuild, plus the
/// remaining files of any modern per-unit output directory. This covers both
/// generations: pre-1.100 `deps/` and 1.100+ `build/<pkg>/<hash>/out/`. JSON
/// filenames alone are not enough on the modern layout: Cargo's artifact
/// message names the co-located `.rmeta` and the top-level `.rlib` but not
/// the unit-owned `.rlib` or `.rcgu.o` that `debug/deps` used to name.
#[cfg(unix)]
fn capture_live_artifacts(profile: &Path, reported: &[PathBuf]) -> Vec<LiveArtifact> {
    // Cargo reports canonical paths, while `TempDir` may hand us the macOS
    // `/var` alias. Compare canonical spellings or every reported artifact
    // looks unrelated to the fixture and the capture is silently empty.
    let profile = fs::canonicalize(profile)
        .unwrap_or_else(|error| panic!("canonicalize profile {}: {error}", profile.display()));
    let mut paths = BTreeSet::new();
    for path in reported {
        if path.starts_with(&profile) && path.is_file() {
            paths.insert(path.clone());
            if let Some(unit_out) = modern_unit_out(&profile, path) {
                for entry in fs::read_dir(&unit_out)
                    .unwrap_or_else(|error| panic!("read {}: {error}", unit_out.display()))
                    .flatten()
                {
                    if entry.path().is_file() {
                        paths.insert(entry.path());
                    }
                }
            }
        }
    }

    // Legacy Cargo JSON does not name the sibling rlib or codegen object.
    let deps = profile.join("deps");
    if deps.is_dir() {
        for entry in fs::read_dir(&deps)
            .unwrap_or_else(|error| panic!("read {}: {error}", deps.display()))
            .flatten()
        {
            let path = entry.path();
            if path.is_file() && is_codegen_output(&path) {
                paths.insert(path);
            }
        }
    }
    assert!(
        !paths.is_empty(),
        "Cargo rebuild must leave real artifact files under {}",
        profile.display()
    );
    paths
        .into_iter()
        .map(|path| LiveArtifact {
            bytes: fs::read(&path)
                .unwrap_or_else(|error| panic!("read {}: {error}", path.display())),
            modified: fs::metadata(&path)
                .unwrap_or_else(|error| panic!("stat {}: {error}", path.display()))
                .modified()
                .unwrap_or_else(|error| panic!("modified {}: {error}", path.display())),
            path,
        })
        .collect()
}

#[cfg(unix)]
fn modern_unit_out(profile: &Path, path: &Path) -> Option<PathBuf> {
    // Expect: profile/build/<package>/<16 hex>/out/<artifact>
    let relative = path.strip_prefix(profile).ok()?;
    let components = relative.components().collect::<Vec<_>>();
    let [
        Component::Normal(build),
        Component::Normal(package),
        Component::Normal(hash),
        Component::Normal(out),
        ..,
    ] = components.as_slice()
    else {
        return None;
    };
    if build.to_str() != Some("build") || out.to_str() != Some("out") {
        return None;
    }
    let hash = hash.to_str()?;
    if hash.len() != 16 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some(profile.join("build").join(package).join(hash).join("out"))
}

#[cfg(unix)]
fn is_codegen_output(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|extension| extension.to_str()),
        Some("rlib" | "rmeta" | "o")
    )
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

/// Which per-unit layout Cargo used for the disposable fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CargoUnitLayout {
    /// Cargo before 1.100: `debug/.fingerprint/<package>-<hash>` plus `debug/deps/`.
    Legacy,
    /// Cargo 1.100+: `debug/build/<package>/<hash>/{fingerprint,out}` and no `deps/`.
    Modern,
}

/// Snapshot Cargo's real per-unit fingerprint directories in either layout.
///
/// Cargo 1.100 moved fingerprints from `debug/.fingerprint/<pkg>-<hash>` to
/// `debug/build/<pkg>/<hash>/fingerprint` and stopped creating `debug/deps`
/// for the co-located layout. Reading only one location silently reports zero
/// units (and then an `unwrap` on `read_dir`) on the other toolchain, so the
/// test must discover whichever generation produced the fixture.
fn fingerprint_dirs(target: &Path) -> (CargoUnitLayout, BTreeSet<PathBuf>) {
    let profile = target.join("debug");
    let legacy_root = profile.join(".fingerprint");
    if legacy_root.is_dir() {
        let dirs = fs::read_dir(&legacy_root)
            .unwrap_or_else(|error| panic!("read {}: {error}", legacy_root.display()))
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.is_dir())
            .collect();
        return (CargoUnitLayout::Legacy, dirs);
    }

    let build = profile.join("build");
    let mut dirs = BTreeSet::new();
    for package in fs::read_dir(&build)
        .unwrap_or_else(|error| panic!("read {}: {error}", build.display()))
        .flatten()
    {
        if !package.path().is_dir() {
            continue;
        }
        for unit in fs::read_dir(package.path())
            .unwrap_or_else(|error| panic!("read {}: {error}", package.path().display()))
            .flatten()
        {
            let name = unit.file_name();
            let name = name.to_string_lossy();
            if name.len() != 16 || !name.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                continue;
            }
            let fingerprint = unit.path().join("fingerprint");
            if fingerprint.is_dir() {
                dirs.insert(fingerprint);
            }
        }
    }
    assert!(
        !dirs.is_empty(),
        "no Cargo unit fingerprints under {} in either layout",
        profile.display()
    );
    (CargoUnitLayout::Modern, dirs)
}

/// The real hash and every emitted artifact path of one per-unit directory.
struct UnitArtifacts {
    unit_dir: PathBuf,
    hash: String,
    rlib: PathBuf,
}

fn unit_artifacts(layout: CargoUnitLayout, fingerprint: &Path, target: &Path) -> UnitArtifacts {
    match layout {
        CargoUnitLayout::Legacy => {
            let name = fingerprint.file_name().unwrap().to_string_lossy();
            let (_, hash) = name
                .rsplit_once('-')
                .expect("legacy fingerprint directory has a package-hash suffix");
            let rlib = rlib_for_hash(&target.join("debug/deps"), hash);
            UnitArtifacts {
                unit_dir: fingerprint.to_path_buf(),
                hash: hash.to_owned(),
                rlib,
            }
        }
        CargoUnitLayout::Modern => {
            let unit_dir = fingerprint
                .parent()
                .expect("modern fingerprint lives inside its unit directory")
                .to_path_buf();
            let hash = unit_dir.file_name().unwrap().to_string_lossy().into_owned();
            let rlib = rlib_for_hash(&unit_dir.join("out"), &hash);
            UnitArtifacts {
                unit_dir,
                hash,
                rlib,
            }
        }
    }
}

/// Exactly one `lib<crate>-<hash>.rlib` in the unit's artifact directory.
fn rlib_for_hash(dir: &Path, hash: &str) -> PathBuf {
    let mut matches = fs::read_dir(dir)
        .unwrap_or_else(|error| panic!("read {}: {error}", dir.display()))
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && path
                    .extension()
                    .is_some_and(|extension| extension == "rlib")
                && path.file_stem().is_some_and(|stem| {
                    stem.to_string_lossy()
                        .rsplit_once('-')
                        .is_some_and(|(_, candidate)| candidate == hash)
                })
        })
        .collect::<Vec<_>>();
    matches.sort();
    assert_eq!(
        matches.len(),
        1,
        "expected exactly one rlib for unit hash {hash} in {}: {matches:?}",
        dir.display()
    );
    matches.pop().unwrap()
}

/// Cargo 1.100 writes a nonempty rlib, rmeta, and dep-info file into each
/// unit's `out/` directory. Require those real artifacts so a fixture that
/// produces no unit output cannot pass the modern-layout checks vacuously.
/// A unit-owned `.rcgu.o` is host-dependent and is checked separately from
/// whatever this fixture actually produced.
fn assert_modern_unit_artifacts(unit: &UnitArtifacts) {
    let out = unit.unit_dir.join("out");
    assert!(
        out.is_dir(),
        "modern unit {} must have a unit-owned out directory",
        unit.unit_dir.display()
    );
    assert!(
        unit.rlib.is_file(),
        "modern unit {} must have a real unit-owned rlib: {}",
        unit.unit_dir.display(),
        unit.rlib.display()
    );
    assert!(
        fs::metadata(&unit.rlib).unwrap().len() > 0,
        "modern unit rlib must not be empty: {}",
        unit.rlib.display()
    );

    let entries = fs::read_dir(&out)
        .unwrap_or_else(|error| panic!("read {}: {error}", out.display()))
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_file())
        .collect::<Vec<_>>();
    assert!(
        !entries.is_empty(),
        "modern unit out directory must contain real artifacts: {}",
        out.display()
    );

    for extension in ["rmeta", "d"] {
        let mut matches = entries
            .iter()
            .filter(|path| {
                path.extension().and_then(|candidate| candidate.to_str()) == Some(extension)
                    && path.file_stem().is_some_and(|stem| {
                        stem.to_string_lossy()
                            .rsplit_once('-')
                            .is_some_and(|(_, candidate)| candidate == unit.hash)
                    })
            })
            .collect::<Vec<_>>();
        matches.sort();
        assert_eq!(
            matches.len(),
            1,
            "expected exactly one .{extension} for unit hash {} in {}: {matches:?}",
            unit.hash,
            out.display()
        );
        let path = matches.pop().unwrap();
        assert!(
            fs::metadata(path).unwrap().len() > 0,
            "modern unit .{extension} must not be empty: {}",
            path.display()
        );
    }
}

/// Legacy `deps/*.rcgu.o` files that match Ferun's report-only loose-object
/// shape: a single-link object with a real sibling rlib.
#[cfg(unix)]
fn single_link_deps_objects(deps: &Path) -> Vec<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let mut objects = fs::read_dir(deps)
        .unwrap_or_else(|error| panic!("read {}: {error}", deps.display()))
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                return false;
            };
            if !name.ends_with(".rcgu.o") {
                return false;
            }
            let Some((base, rest)) = name.split_once('.') else {
                return false;
            };
            if !rest.contains("-cgu.") {
                return false;
            }
            let Some((crate_name, hash)) = base.rsplit_once('-') else {
                return false;
            };
            if hash.len() != 16 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return false;
            }
            let sibling = path
                .parent()
                .unwrap()
                .join(format!("lib{crate_name}-{hash}.rlib"));
            if !sibling.is_file() {
                return false;
            }
            fs::symlink_metadata(path)
                .is_ok_and(|metadata| metadata.is_file() && metadata.nlink() == 1)
        })
        .collect::<Vec<_>>();
    objects.sort();
    objects
}

/// A profile entry in the report, compared with the same macOS `/var` alias
/// handling as the rest of the fixture.
fn layout_for<'a>(report: &'a Value, path: &Path) -> &'a Value {
    report["layouts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|layout| {
            layout["path"]
                .as_str()
                .map(|candidate| same_path(Path::new(candidate), path))
                .unwrap_or(false)
        })
        .unwrap_or_else(|| {
            panic!(
                "report has no layout for {}:\n{}",
                path.display(),
                serde_json::to_string_pretty(report).unwrap()
            )
        })
}

/// The target was positively admitted to the mutating path. A complete
/// three-lock profile instead reports `unsafe` and refuses apply.
fn assert_mutation_safe_profile(report: &Value, profile: &Path) {
    let layout = layout_for(report, profile);
    assert_eq!(
        layout["status"].as_str(),
        Some("known"),
        "profile {} must be recognized as mutation-safe, not skipped:\n{}",
        profile.display(),
        serde_json::to_string_pretty(layout).unwrap()
    );
    assert_eq!(
        report["status"].as_str(),
        Some("applied"),
        "gc --apply over a legacy-only profile must complete, not refuse:\n{}",
        serde_json::to_string_pretty(report).unwrap()
    );
    assert_eq!(
        report["complete"].as_bool(),
        Some(true),
        "gc --apply must report completion:\n{}",
        serde_json::to_string_pretty(report).unwrap()
    );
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
    assert_eq!(
        report["totals"]["reclaimed"]["items"].as_u64(),
        Some(0),
        "nothing may be physically reclaimed by a no-op apply:\n{}",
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

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn scoped_gc_serializes_partial_g4_and_ordinary_refusal_separately() {
    let dir = TempDir::new().unwrap();
    let worktree = dir.path().canonicalize().unwrap();
    let target = worktree.join("target");
    fs::create_dir(&target).unwrap();
    fs::write(target.join("CACHEDIR.TAG"), CACHEDIR_TAG).unwrap();
    for profile in ["debug", "release"] {
        let path = target.join(profile);
        fs::create_dir(&path).unwrap();
        for name in [".cargo-build-lock", ".cargo-lock", ".cargo-artifact-lock"] {
            fs::write(path.join(name), b"").unwrap();
        }
    }
    let add_unit = |profile: &str, hash: &str, token: u64| {
        let unit = target.join(profile).join("build/probe").join(hash);
        fs::create_dir_all(unit.join("fingerprint")).unwrap();
        fs::create_dir_all(unit.join("out")).unwrap();
        fs::write(unit.join("fingerprint/lib-probe"), hash).unwrap();
        fs::write(
            unit.join("fingerprint/lib-probe.json"),
            format!(r#"{{"rustc":{token},"deps":[]}}"#),
        )
        .unwrap();
        fs::write(unit.join("out/libprobe.rlib"), b"rlib").unwrap();
        unit
    };
    let a = add_unit("debug", "aaaaaaaaaaaaaaaa", 1001);
    let b = add_unit("release", "bbbbbbbbbbbbbbbb", 3003);
    let newest = add_unit("release", "eeeeeeeeeeeeeeee", 2002);
    let config = worktree.join("ferun.toml");
    fs::write(&config, "stale_days = 30\n").unwrap();
    let run = |audit: &Path| {
        let output = ferun_command(&worktree)
            .env_clear()
            .args([
                "gc",
                "--json",
                "--apply",
                "--cargo",
                "/bin/sh",
                "--worktree",
            ])
            .arg(&worktree)
            .arg("--audit")
            .arg(audit)
            .arg("--config")
            .arg(&config)
            .arg(&target)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        serde_json::from_slice::<Value>(&output.stdout)
            .unwrap_or_else(|error| panic!("expected scoped GC JSON: {error}; {output:?}"))
    };
    let assert_ordinary_refusal = |report: &Value| {
        assert_eq!(report["status"], "refused", "{report:#?}");
        assert_eq!(report["complete"], false, "{report:#?}");
        assert_eq!(
            report["refusal"]["reason"], "scope-proof-unavailable",
            "{report:#?}"
        );
        assert_eq!(
            report["refusal"]["target"],
            target.to_str().unwrap(),
            "{report:#?}"
        );
        assert!(
            report["refusal"]["detail"]
                .as_str()
                .unwrap()
                .contains("Cargo metadata scope proof refused"),
            "{report:#?}"
        );
    };

    let audit = worktree.join("gc-audit.jsonl");
    let no_op = run(&audit);
    assert_ordinary_refusal(&no_op);
    assert_eq!(no_op["g4"]["totals"]["planned"]["items"], 0, "{no_op:#?}");
    assert!(!audit.exists());

    // Removing A changes the observed nlink in B only after G4 preflight;
    // B's write must then stop without rolling back A.
    fs::remove_file(b.join("out/libprobe.rlib")).unwrap();
    fs::hard_link(a.join("out/libprobe.rlib"), b.join("out/libprobe.rlib")).unwrap();
    let old = SystemTime::now() - Duration::from_secs(40 * 86400);
    set_mtime(&a, old);
    set_mtime(&b, old);
    let blocked_audit = worktree.join("blocked-audit.jsonl");
    fs::write(&blocked_audit, b"keep").unwrap();
    fs::hard_link(&blocked_audit, worktree.join("audit-alias")).unwrap();
    let preflight = run(&blocked_audit);
    assert!(a.is_dir() && b.is_dir());
    assert_eq!(fs::read(&blocked_audit).unwrap(), b"keep");

    let partial = run(&audit);
    assert_eq!(partial["status"], "incomplete", "{partial:#?}");
    assert_eq!(partial["complete"], false, "{partial:#?}");
    assert!(partial.get("refusal").is_none(), "{partial:#?}");
    assert_ordinary_refusal(&partial["ordinary"]);
    assert_eq!(partial["g4"]["status"], "incomplete", "{partial:#?}");
    assert_eq!(
        partial["g4"]["totals"]["evicted"]["items"], 1,
        "{partial:#?}"
    );
    assert_eq!(
        partial["g4"]["totals"]["skipped"]["items"], 1,
        "{partial:#?}"
    );
    assert!(!a.exists() && b.is_dir() && newest.is_dir() && audit.is_file());

    assert_ordinary_refusal(&preflight);
    assert_eq!(preflight["g4"]["status"], "refused", "{preflight:#?}");
    assert_eq!(
        preflight["g4"]["refusal"]["reason"], "audit-unavailable",
        "{preflight:#?}"
    );
}

#[cfg(not(windows))]
#[test]
fn real_cargo_ab_a_keeps_healthy_legacy_units_and_loose_objects() {
    let Some(cargo) = legacy_cargo("real_cargo_ab_a") else {
        return;
    };
    let dir = TempDir::new().unwrap();
    let project = dir.path().join("project");
    create_ab_project(&project);

    cargo_build(&cargo, &project, &["build", "--offline"]);
    let (layout, a_fingerprints) = fingerprint_dirs(&project.join("target"));
    cargo_build(&cargo, &project, &["build", "--offline", "--features", "b"]);
    let (layout_b, all_fingerprints) = fingerprint_dirs(&project.join("target"));
    assert_eq!(
        layout, layout_b,
        "feature switch must not change Cargo's profile layout"
    );
    let b_fingerprints = all_fingerprints
        .difference(&a_fingerprints)
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(
        b_fingerprints.len(),
        1,
        "expected exactly one new per-unit fingerprint for feature b, found {b_fingerprints:?}"
    );
    let b_fingerprint = b_fingerprints[0].clone();
    let b = unit_artifacts(layout, &b_fingerprint, &project.join("target"));

    // Finish on feature a. Feature b's unit is older but remains healthy and
    // must stay usable for an alternate feature selection.
    cargo_build(&cargo, &project, &["build", "--offline"]);

    let target = project.join("target");
    // Legacy-only Cargo writes only `.cargo-lock`. The complete three-lock
    // protocol is report-only and would refuse apply, so require the real
    // mutating protocol from the files Cargo actually produced before asking
    // Ferun to apply.
    assert_eq!(
        layout,
        CargoUnitLayout::Legacy,
        "a legacy-only Cargo must produce the legacy deps/.fingerprint layout"
    );
    assert_legacy_lock_protocol(&target.join("debug"));
    let before = snapshot_tree(&target);
    let report = ferun_gc_apply(dir.path(), &target);
    let after = snapshot_tree(&target);
    assert_mutation_safe_profile(&report, &target.join("debug"));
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
        b.unit_dir.is_dir(),
        "the feature-b unit directory {} (hash {}) must remain",
        b.unit_dir.display(),
        b.hash
    );
    assert!(
        b.rlib.is_file(),
        "the older feature-b rlib {} (hash {}) must remain",
        b.rlib.display(),
        b.hash
    );

    // Complementary non-vacuous evidence per layout: Ferun sees the healthy
    // units and classifies them report-only; nothing evicted nor planned.
    let items = report["items"].as_array().unwrap();
    match layout {
        CargoUnitLayout::Legacy => {
            // The healthy legacy unit is the platform-independent evidence:
            // Cargo keeps the feature-b `.fingerprint` directory and its rlib
            // after the A/B/A sequence, so Ferun must surface that real unit
            // as report-only. This keeps the legacy branch non-vacuous on
            // hosts where no loose codegen object is produced.
            let b_item = item_for(&report, &b_fingerprint);
            assert_eq!(
                b_item["action"].as_str(),
                Some("legacy-unit"),
                "the healthy feature-b unit must be classified as a legacy unit:\n{}",
                serde_json::to_string_pretty(&report).unwrap()
            );
            assert_eq!(
                b_item["status"].as_str(),
                Some("report-only"),
                "the healthy feature-b unit must never be planned for deletion:\n{}",
                serde_json::to_string_pretty(&report).unwrap()
            );

            let loose = single_link_deps_objects(&target.join("debug/deps"));
            // Whether a default library build leaves loose `.rcgu.o` files in
            // `deps/` is host/toolchain-dependent: macOS APFS with Cargo
            // 1.91.1 keeps at least one, while Linux with the same Cargo folds
            // the codegen output into the rlib and keeps none. Only the macOS
            // positive path can require a real object. Linux still requires
            // that no removal is claimed and that any object that does exist
            // survives untouched; the full tree snapshot covers the bytes.
            if cfg!(target_os = "macos") {
                assert!(
                    !loose.is_empty(),
                    "macOS legacy deps layout must expose at least one single-link unit object"
                );
            } else if loose.is_empty() {
                eprintln!(
                    "fixture Cargo kept no loose .rcgu.o under debug/deps; the macOS-only \
                     positive loose-object path has no object to check on this host"
                );
            }
            // Loose-object planning is intentionally macOS-only: an nlink=1
            // shape is not liveness evidence on Linux or Windows. Keep the
            // refusal semantics on every platform, but require the report to
            // name each object only where Ferun actually plans them.
            let reported = items
                .iter()
                .filter(|item| item["action"].as_str() == Some("remove-loose-object"))
                .collect::<Vec<_>>();
            if cfg!(target_os = "macos") {
                assert_eq!(
                    reported.len(),
                    loose.len(),
                    "every single-link macOS object must be reported report-only:\n{}",
                    serde_json::to_string_pretty(&report).unwrap()
                );
            } else {
                assert!(
                    reported.is_empty(),
                    "non-macOS profiles must not plan loose objects for removal:\n{}",
                    serde_json::to_string_pretty(&report).unwrap()
                );
            }
            for path in &loose {
                if cfg!(target_os = "macos") {
                    let item = item_for(&report, path);
                    assert_eq!(item["status"].as_str(), Some("report-only"));
                }
                assert!(
                    path.is_file(),
                    "legacy loose object must not be deleted: {}",
                    path.display()
                );
            }
        }
        CargoUnitLayout::Modern => {
            // Require a real, nonempty modern unit. Cargo 1.100 emits the
            // unit-owned `.rlib`, `.rmeta`, and `.d` artifacts; asserting
            // them keeps this branch from passing on an empty directory.
            assert_modern_unit_artifacts(&b);
            let modern_items = items
                .iter()
                .filter(|item| item["action"].as_str() == Some("evict-modern-unit"))
                .collect::<Vec<_>>();
            assert!(
                !modern_items.is_empty(),
                "modern layout must report retained units as report-only candidates instead of silently skipping them:\n{}",
                serde_json::to_string_pretty(&report).unwrap()
            );
            for item in &modern_items {
                assert_eq!(item["status"].as_str(), Some("report-only"));
            }
            if let Some(item) = items.iter().find(|item| {
                item["path"]
                    .as_str()
                    .map(|candidate| same_path(Path::new(candidate), &b.unit_dir))
                    .unwrap_or(false)
            }) {
                assert_eq!(item["status"].as_str(), Some("report-only"));
            }
            // Modern unit-owned codegen objects are not legacy deps loose
            // objects. Whether this tiny fixture retains an `.rcgu.o` is
            // host/toolchain-dependent (macOS kept one here; the Linux
            // container folded it into the rlib and kept none). Derive the
            // check from the artifacts the fixture actually produced and
            // assert the refusal semantics whenever an object is present.
            let modern_objects = before
                .keys()
                .filter(|relative| {
                    relative.starts_with(Path::new("debug/build"))
                        && relative.to_string_lossy().ends_with(".rcgu.o")
                })
                .collect::<Vec<_>>();
            if modern_objects.is_empty() {
                eprintln!(
                    "fixture Cargo kept no unit-owned .rcgu.o under build/; \
                     the modern loose-object refusal path has no object to check \
                     on this host"
                );
            }
            for relative in modern_objects {
                let object = target.join(relative);
                assert!(
                    items.iter().all(|item| {
                        item["action"].as_str() != Some("remove-loose-object")
                            || !same_path(
                                item["path"].as_str().unwrap_or_default().as_ref(),
                                &object,
                            )
                    }),
                    "modern unit-owned object {} must not be classified as a legacy deps loose object:\n{}",
                    object.display(),
                    serde_json::to_string_pretty(&report).unwrap()
                );
                assert!(
                    object.is_file(),
                    "modern object must survive gc:\n{object:?}"
                );
            }
        }
    }
    assert_no_evictions(&report);

    let b = cargo_build(&cargo, &project, &["build", "--offline", "--features", "b"]);
    assert!(
        !b.lines()
            .any(|line| line.trim_start().starts_with("Compiling ")),
        "feature b must still be warm after gc; stderr:\n{b}"
    );
    let a = cargo_build(&cargo, &project, &["build", "--offline"]);
    assert!(
        !a.lines()
            .any(|line| line.trim_start().starts_with("Compiling ")),
        "feature a must still be warm after gc; stderr:\n{a}"
    );
}

#[cfg(not(windows))]
#[test]
fn modern_old_unit_is_never_evicted_under_unproven_colocation() {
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

    let before = snapshot_tree(&target);
    // The complete three-lock protocol is settled report-only because Cargo
    // build/target co-location is unproven. A modern profile is therefore
    // refused wholesale rather than yielding a report-only unit item. The
    // safety invariant still holds: nothing may be planned, evicted, or
    // removed, and the refusal must name the real reason.
    let report = ferun_gc_apply_allow_refused(dir.path(), &target);
    let after = snapshot_tree(&target);
    assert_eq!(
        before,
        after,
        "a refused complete-lock profile must leave every byte and entry unchanged:\n{}",
        serde_json::to_string_pretty(&report).unwrap()
    );
    assert!(
        !dir.path().join("gc-audit-refused.jsonl").exists(),
        "a refused complete-lock profile must perform no operation, including audit creation"
    );
    assert!(
        old_dir.is_dir(),
        "a healthy modern unit with no fingerprint edge is not proven dead"
    );
    assert!(new_dir.is_dir(), "the newer modern unit must remain");
    assert_no_evictions(&report);
    assert_eq!(
        report["status"].as_str(),
        Some("refused"),
        "a complete-lock modern profile must be refused, not silently skipped:\n{}",
        serde_json::to_string_pretty(&report).unwrap()
    );
    assert_eq!(
        report["complete"].as_bool(),
        Some(false),
        "a refused report must not claim completion:\n{}",
        serde_json::to_string_pretty(&report).unwrap()
    );
    let reason = report["errors"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|error| error.as_str())
        .collect::<Vec<_>>()
        .join("; ");
    assert!(
        reason.contains("co-location unproven"),
        "report must state the co-location uncertainty, not claim safety: {reason}"
    );
}

#[cfg(unix)]
#[test]
fn real_kill_during_quarantine_rename_recovers_without_replaying_source_move() {
    let Some(cargo) = legacy_cargo("real_kill_during_rename") else {
        return;
    };
    let dir = TempDir::new().unwrap();
    let project = dir.path().join("project");
    create_ab_project(&project);
    cargo_build_extra(
        &cargo,
        &project,
        &["build", "--offline"],
        &[("CARGO_INCREMENTAL", "1")],
    );
    let target = project.join("target");
    let profile = target.join("debug");
    assert_legacy_lock_protocol(&profile);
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
    let (rebuild_stderr, reported) = cargo_build_json(
        &cargo,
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
    let rebuilt_before = capture_live_artifacts(&profile, &reported);
    assert!(
        rebuilt_before.iter().any(|artifact| {
            artifact
                .path
                .extension()
                .is_some_and(|extension| extension == "rlib")
        }),
        "Cargo rebuild after the kill must leave fresh rlib outputs; stderr:\n{rebuild_stderr}"
    );

    let report = ferun_gc_apply_with_idle(dir.path(), &target, 3650);
    assert_mutation_safe_profile(&report, &profile);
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
    for artifact in &rebuilt_before {
        let LiveArtifact {
            path,
            bytes,
            modified,
        } = artifact;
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
        &cargo,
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

#[cfg(windows)]
#[test]
fn windows_gc_apply_assertions_are_refused_by_the_cli_trial() {
    // The native ReFS/NTFS backend tests live in src/clone_backend/windows.rs and are
    // not replaced here. The synthetic GC safety fixtures above intentionally
    // drive `ferun gc --apply`; the CLI trial refuses every Windows apply before
    // any write, so this test records that refusal instead of asserting the
    // Unix-only e2e path. tests/cli_safety.rs asserts the same boundary for the
    // general CLI surface.
    let dir = TempDir::new().unwrap();
    let target = dir.path().join("target");
    let profile = target.join("debug");
    fs::create_dir_all(profile.join("deps")).unwrap();
    fs::write(target.join("CACHEDIR.TAG"), CACHEDIR_TAG).unwrap();
    fs::write(profile.join(".cargo-lock"), b"").unwrap();
    fs::write(profile.join("deps/artifact.rlib"), b"fixture artifact").unwrap();
    let before = snapshot_tree(&target);
    let config = write_gc_config(dir.path(), 0);
    let audit = dir.path().join("gc-windows-audit.jsonl");

    let output = ferun_command(dir.path())
        .args(["gc", "--json", "--apply", "--audit"])
        .arg(&audit)
        .arg("--config")
        .arg(&config)
        .arg(&target)
        .output()
        .unwrap_or_else(|error| panic!("spawn ferun gc on Windows: {error}"));
    assert!(
        !output.status.success(),
        "gc --apply must be refused on Windows\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--apply is unavailable on Windows"),
        "Windows refusal must explain the fail-closed boundary:\n{stderr}"
    );
    assert!(
        !audit.exists(),
        "Windows refusal must happen before audit creation"
    );
    assert_eq!(
        before,
        snapshot_tree(&target),
        "Windows refusal must leave the fixture tree untouched"
    );
    eprintln!(
        "SKIP E2E WINDOWS GC APPLY ASSERTIONS: `ferun gc --apply` is refused before any          write pending audited-handle privacy; native ReFS block-clone positive and NTFS          negative backend tests remain in src/clone_backend/windows.rs."
    );
}

#[cfg(not(windows))]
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
