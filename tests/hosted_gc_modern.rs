//! Explicit hosted regression for ordinary `ferun gc --apply` on a real
//! Cargo 1.100.1 modern target.
//!
//! The test is `#[ignore]`d and refuses to activate unless `GITHUB_ACTIONS` is
//! exactly `true`. It never creates, mounts, or selects a volume itself: the
//! caller supplies a dedicated, freshly mounted APFS fixture volume and one
//! real Cargo 1.100.1 binary:
//!
//! ```sh
//! FERUN_HOSTED_TEST_VOLUME=/Volumes/FerunHostedGc \
//! FERUN_TEST_CARGO="$HOME/.rustup/toolchains/1.100.1-aarch64-apple-darwin/bin/cargo" \
//! GITHUB_ACTIONS=true \
//! cargo test --locked --test hosted_gc_modern -- --ignored --nocapture
//! ```
//!
//! A disposable workspace under that volume is built by the supplied Cargo.
//! The resulting target must carry Cargo's complete three-lock protocol and a
//! real complete incremental session directory. The regression then invokes
//! the just-built production CLI verbatim:
//!
//! ```text
//! ferun gc TARGET --worktree WORKSPACE --cargo CARGO --apply \
//!     --config CONFIG --audit AUDIT --json
//! ```
//!
//! The disposable config sets `idle_days = 0`; the project/repository config
//! is never consulted. The test asserts that the complete incremental
//! directory named by the positive `evict-incremental` audit record is gone,
//! that all three Cargo lock files keep their inode identity, and that Cargo
//! can still build and test the workspace. Only after every assertion does it
//! print:
//!
//! ```text
//! FERUN_HOSTED_GC_EVIDENCE action=evict-incremental status=evicted audit_rows=<N>
//! ```

#![cfg(target_os = "macos")]

use serde_json::Value;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs;
use std::io;
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output};

const VOLUME_ENV: &str = "FERUN_HOSTED_TEST_VOLUME";
const CARGO_ENV: &str = "FERUN_TEST_CARGO";
const KEEP_ENV: &str = "FERUN_HOSTED_TEST_KEEP";
const CARGO_VERSION: &str = "1.100.1";

const LOCK_NAMES: [&str; 3] = [".cargo-build-lock", ".cargo-lock", ".cargo-artifact-lock"];

const FORBIDDEN_MOUNTS: &[&str] = &[
    "/",
    "/System/Volumes/Data",
    "/System/Volumes/Preboot",
    "/System/Volumes/Update",
    "/System/Volumes/VM",
    "/System/Volumes/xarts",
    "/System/Volumes/iSCPreboot",
    "/System/Volumes/Hardware",
];

/// Inherited Cargo/toolchain state that could redirect the fixture build or
/// make the observed default invocation non-default. `CARGO_INCREMENTAL` is
/// cleared rather than forced, because the fixture needs Cargo's default
/// incremental cache.
const UNTRUSTED_CARGO_ENV: &[&str] = &[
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
    "CARGO_HOME",
    "RUSTC",
    "RUSTDOC",
    "RUSTUP_TOOLCHAIN",
    "RUSTUP_HOME",
];

#[test]
#[ignore = "explicit GitHub-hosted regression; requires GITHUB_ACTIONS=true, a dedicated APFS \
            fixture volume, and a real Cargo 1.100.1"]
fn ordinary_cli_gc_apply_evicts_real_cargo_100_incremental() {
    if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true") {
        eprintln!(
            "skipping: set GITHUB_ACTIONS=true to run the explicit hosted modern GC regression"
        );
        return;
    }

    let volume = required_canonical_dir(
        VOLUME_ENV,
        "point it at the dedicated APFS mount point created for this run",
    );
    require_dedicated_apfs_mount(&volume);
    let cargo = required_canonical_executable(
        CARGO_ENV,
        "point it at the absolute real Cargo 1.100.1 executable",
    );
    assert_cargo_version(&cargo);
    let ferun = PathBuf::from(env!("CARGO_BIN_EXE_ferun"));
    assert!(
        ferun.is_absolute() && ferun.is_file(),
        "CARGO_BIN_EXE_ferun must name the just-built Ferun binary, got {}",
        ferun.display()
    );

    let mut root = tempfile::Builder::new()
        .prefix("ferun-hosted-gc-modern-")
        .tempdir_in(&volume)
        .unwrap_or_else(|error| {
            panic!(
                "create disposable fixture under {}: {error}",
                volume.display()
            )
        });
    if std::env::var_os(KEEP_ENV).as_deref() == Some(OsStr::new("1")) {
        root.disable_cleanup(true);
        eprintln!(
            "hosted_gc_modern: keeping fixture {} ({KEEP_ENV}=1)",
            root.path().display()
        );
    }
    let cargo_home = root.path().join("cargo-home");
    fs::create_dir(&cargo_home)
        .unwrap_or_else(|error| panic!("create {}: {error}", cargo_home.display()));
    let path_env = tool_path(&cargo);
    let environment = FixtureEnvironment {
        cargo: &cargo,
        cargo_home: &cargo_home,
        path_env,
    };
    eprintln!(
        "hosted_gc_modern: disposable fixture {}",
        root.path().display()
    );

    let workspace = root.path().join("workspace");
    write_workspace(&workspace);
    environment
        .command(&cargo)
        .current_dir(&workspace)
        .args(["build", "--offline"])
        .output()
        .map(|output| assert_success(&output, "fixture Cargo build"))
        .unwrap_or_else(|error| panic!("run fixture Cargo build: {error}"));

    let target = workspace.join("target");
    let profile = target.join("debug");
    let lock_ids: Vec<(u64, u64)> = LOCK_NAMES
        .iter()
        .map(|name| {
            let path = profile.join(name);
            assert!(
                path.is_file(),
                "Cargo {CARGO_VERSION} must write the complete three-lock protocol: {name} missing"
            );
            lock_identity(&path)
        })
        .collect();
    let candidate = complete_incremental_dir(&profile);

    let config = root.path().join("gc-config.toml");
    fs::write(
        &config,
        format!(
            "roots = [{}]\nidle_days = 0\nstale_days = 3650\n",
            toml_string(&target.to_string_lossy())
        ),
    )
    .unwrap_or_else(|error| panic!("write {}: {error}", config.display()));
    let audit = root.path().join("gc-audit.jsonl");

    let output = environment
        .command(&ferun)
        .current_dir(&workspace)
        .arg("gc")
        .arg(&target)
        .arg("--worktree")
        .arg(&workspace)
        .arg("--cargo")
        .arg(&cargo)
        .arg("--apply")
        .arg("--config")
        .arg(&config)
        .arg("--audit")
        .arg(&audit)
        .arg("--json")
        .output()
        .unwrap_or_else(|error| panic!("run {} gc --apply: {error}", ferun.display()));
    assert_success(&output, "ferun gc --apply --json");

    let report: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "parse ferun JSON report: {error}\nstdout:\n{}",
            preview(&output.stdout)
        )
    });
    assert_eq!(report["schema"], "ferun.report/v1", "{report:#?}");
    assert_eq!(report["command"], "gc", "{report:#?}");
    assert_eq!(report["mode"], "apply", "{report:#?}");
    assert_eq!(report["status"], "applied", "{report:#?}");
    assert_eq!(report["complete"].as_bool(), Some(true), "{report:#?}");
    assert_eq!(report["config"]["idle_days"], 0, "{report:#?}");
    assert_eq!(report["totals"]["evicted"]["items"], 1, "{report:#?}");
    let item = report["items"]
        .as_array()
        .and_then(|items| {
            items.iter().find(|item| {
                item["action"] == "evict-incremental"
                    && item["status"] == "evicted"
                    && item["path"].as_str() == Some(candidate.to_string_lossy().as_ref())
            })
        })
        .unwrap_or_else(|| {
            panic!(
                "JSON report must name the evicted incremental candidate {}: {report:#?}",
                candidate.display()
            )
        });
    assert_eq!(item["unit"]["layout"], "incremental", "{item:#?}");
    assert!(
        !candidate.exists(),
        "the complete incremental directory must be fully removed: {}",
        candidate.display()
    );

    for (index, name) in LOCK_NAMES.iter().enumerate() {
        let path = profile.join(name);
        assert!(
            path.is_file(),
            "Ferun must not remove or recreate Cargo lock {name}"
        );
        assert_eq!(
            lock_identity(&path),
            lock_ids[index],
            "lock file identity changed: {name}"
        );
    }

    let rows = audit_rows(&audit);
    let evicted: Vec<&Value> = rows
        .iter()
        .filter(|row| row["action"] == "evict-incremental")
        .collect();
    assert_eq!(
        evicted.len(),
        1,
        "expected exactly one positive evict-incremental audit row: {rows:#?}"
    );
    let row = evicted[0];
    assert_eq!(row["status"], "ok", "{row:#?}");
    assert_eq!(
        row["path"].as_str(),
        Some(candidate.to_string_lossy().as_ref()),
        "{row:#?}"
    );
    assert!(
        row["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("observed default Cargo scope")),
        "the audit must carry the observed default Cargo scope: {row:#?}"
    );
    assert_eq!(row["unit"]["layout"], "incremental", "{row:#?}");

    // The workspace is still buildable and testable after the cache eviction.
    environment
        .command(&cargo)
        .current_dir(&workspace)
        .args(["test", "--offline"])
        .output()
        .map(|output| assert_success(&output, "Cargo test after GC"))
        .unwrap_or_else(|error| panic!("run Cargo test after GC: {error}"));

    println!(
        "FERUN_HOSTED_GC_EVIDENCE action=evict-incremental status=evicted audit_rows={}",
        rows.len()
    );
}

struct FixtureEnvironment<'a> {
    cargo: &'a Path,
    cargo_home: &'a Path,
    path_env: OsString,
}

impl FixtureEnvironment<'_> {
    fn command(&self, program: &Path) -> Command {
        let mut command = Command::new(program);
        for key in UNTRUSTED_CARGO_ENV {
            command.env_remove(key);
        }
        command
            .env("CARGO_HOME", self.cargo_home)
            // Cargo metadata must not rewrite target state outside the
            // observed build; the proof is read-only on the target.
            .env("CARGO_CACHE_RUSTC_INFO", "0")
            .env("PATH", &self.path_env);
        if let Some(rustc) = sibling_tool(self.cargo, "rustc") {
            command.env("RUSTC", rustc);
        }
        if let Some(rustdoc) = sibling_tool(self.cargo, "rustdoc") {
            command.env("RUSTDOC", rustdoc);
        }
        command
    }
}

fn write_workspace(workspace: &Path) {
    fs::create_dir_all(workspace.join("src"))
        .unwrap_or_else(|error| panic!("create {}: {error}", workspace.display()));
    fs::write(
        workspace.join("Cargo.toml"),
        "[package]\nname = \"gc-modern-probe\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        workspace.join("src/lib.rs"),
        "pub fn add(a: u32, b: u32) -> u32 {\n    a + b\n}\n\n\
         #[cfg(test)]\nmod tests {\n    #[test]\n    fn adds() {\n        assert_eq!(super::add(2, 2), 4);\n    }\n}\n",
    )
    .unwrap();
}

fn assert_cargo_version(cargo: &Path) {
    let output = Command::new(cargo)
        .arg("--version")
        .output()
        .unwrap_or_else(|error| panic!("run {} --version: {error}", cargo.display()));
    assert_success(&output, "FERUN_TEST_CARGO --version");
    let text = String::from_utf8_lossy(&output.stdout);
    let version = text.split_whitespace().nth(1).unwrap_or_default();
    assert_eq!(
        version,
        CARGO_VERSION,
        "{CARGO_ENV} must be a real Cargo {CARGO_VERSION} binary; got {:?}",
        text.trim()
    );
}

fn lock_identity(path: &Path) -> (u64, u64) {
    let meta = fs::symlink_metadata(path)
        .unwrap_or_else(|error| panic!("stat {}: {error}", path.display()));
    assert!(meta.is_file() && !meta.file_type().is_symlink());
    (meta.dev(), meta.ino())
}

fn complete_incremental_dir(profile: &Path) -> PathBuf {
    let mut candidates: Vec<PathBuf> = fs::read_dir(profile.join("incremental"))
        .unwrap_or_else(|error| {
            panic!(
                "Cargo {CARGO_VERSION} must create {}/incremental: {error}",
                profile.display()
            )
        })
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_dir()
                && fs::read_dir(path).is_ok_and(|children| {
                    children.flatten().any(|child| {
                        child
                            .file_name()
                            .to_str()
                            .is_some_and(|name| name.starts_with("s-"))
                            && child.path().join("dep-graph.bin").is_file()
                    })
                })
        })
        .collect();
    candidates.sort();
    assert_eq!(
        candidates.len(),
        1,
        "expected exactly one real complete incremental directory: {candidates:#?}"
    );
    candidates.pop().expect("one candidate")
}

fn audit_rows(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
        .lines()
        .map(|line| {
            serde_json::from_str(line)
                .unwrap_or_else(|error| panic!("parse audit row {line:?}: {error}"))
        })
        .collect()
}

fn toml_string(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

fn required_canonical_dir(name: &str, hint: &str) -> PathBuf {
    let path = required_absolute_path(name, hint);
    let canonical = fs::canonicalize(&path)
        .unwrap_or_else(|error| panic!("canonicalize {name}={}: {error}", path.display()));
    let metadata = fs::metadata(&canonical)
        .unwrap_or_else(|error| panic!("inspect {name}={}: {error}", canonical.display()));
    assert!(
        metadata.is_dir(),
        "{name} must be a real directory, got {}",
        canonical.display()
    );
    canonical
}

fn required_canonical_executable(name: &str, hint: &str) -> PathBuf {
    let path = required_absolute_path(name, hint);
    let canonical = fs::canonicalize(&path)
        .unwrap_or_else(|error| panic!("canonicalize {name}={}: {error}", path.display()));
    let metadata = fs::metadata(&canonical)
        .unwrap_or_else(|error| panic!("inspect {name}={}: {error}", canonical.display()));
    assert!(
        metadata.is_file(),
        "{name} must be a real regular file, got {}",
        canonical.display()
    );
    assert!(
        metadata.permissions().mode() & 0o111 != 0,
        "{name} must be executable: {}",
        canonical.display()
    );
    canonical
}

fn required_absolute_path(name: &str, hint: &str) -> PathBuf {
    let raw = std::env::var_os(name).unwrap_or_else(|| {
        panic!(
            "{name} is required for this explicit hosted regression: {hint}. Example:\n\
             {VOLUME_ENV}=/Volumes/FerunHostedGc \\\n\
             {CARGO_ENV}=$HOME/.rustup/toolchains/1.100.1-aarch64-apple-darwin/bin/cargo \\\n\
             GITHUB_ACTIONS=true cargo test --locked --test hosted_gc_modern -- --ignored \
             --nocapture"
        )
    });
    let path = PathBuf::from(raw);
    assert!(
        path.is_absolute(),
        "{name} must be an absolute path, got {}",
        path.display()
    );
    assert!(
        !path
            .components()
            .any(|component| { matches!(component, Component::ParentDir | Component::CurDir) }),
        "{name} must not contain `.` or `..`: {}",
        path.display()
    );
    path
}

fn sibling_tool(cargo: &Path, name: &str) -> Option<PathBuf> {
    let path = cargo.parent()?.join(name);
    path.is_file().then_some(path)
}

fn tool_path(cargo: &Path) -> OsString {
    let mut entries = Vec::new();
    if let Some(parent) = cargo.parent() {
        entries.push(parent.to_path_buf());
    }
    if let Some(existing) = std::env::var_os("PATH") {
        entries.extend(std::env::split_paths(&existing));
    }
    std::env::join_paths(entries).expect("join tool PATH entries")
}

fn require_dedicated_apfs_mount(volume: &Path) {
    let stats = statfs(volume);
    let fstype = c_field(&stats.f_fstypename);
    let mount = c_field(&stats.f_mntonname);
    assert_eq!(
        fstype,
        "apfs",
        "{VOLUME_ENV}={} must be an APFS mount, statfs reports {fstype}",
        volume.display()
    );
    let mount_path = fs::canonicalize(&mount).unwrap_or_else(|_| PathBuf::from(&mount));
    assert_eq!(
        mount_path,
        volume,
        "{VOLUME_ENV} must be the dedicated APFS mount point itself; {} reports mount \
         point {mount}",
        volume.display()
    );
    assert!(
        !FORBIDDEN_MOUNTS
            .iter()
            .any(|forbidden| mount_path == Path::new(forbidden)),
        "{VOLUME_ENV}={} is a system/host volume, not a disposable fixture",
        mount_path.display()
    );
    let repository = fs::canonicalize(env!("CARGO_MANIFEST_DIR"))
        .expect("canonicalize the Ferun test repository");
    assert!(
        !repository.starts_with(volume) && !volume.starts_with(&repository),
        "{VOLUME_ENV}={} must be disjoint from the Ferun repository {}",
        volume.display(),
        repository.display()
    );
    let free_bytes = u128::from(stats.f_bavail) * u128::from(stats.f_bsize);
    assert!(
        free_bytes >= 64 * 1024 * 1024,
        "{VOLUME_ENV}={} has only {free_bytes} free bytes; at least 64 MiB is required",
        volume.display()
    );
}

fn statfs(path: &Path) -> libc::statfs {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .unwrap_or_else(|_| panic!("{VOLUME_ENV} contains an interior NUL: {}", path.display()));
    let mut stats = MaybeUninit::<libc::statfs>::uninit();
    let result = unsafe { libc::statfs(c_path.as_ptr(), stats.as_mut_ptr()) };
    if result != 0 {
        panic!(
            "statfs {} failed: {}",
            path.display(),
            io::Error::last_os_error()
        );
    }
    unsafe { stats.assume_init() }
}

fn c_field(bytes: &[libc::c_char]) -> String {
    unsafe { CStr::from_ptr(bytes.as_ptr()) }
        .to_string_lossy()
        .into_owned()
}

fn assert_success(output: &Output, what: &str) {
    assert!(
        output.status.success(),
        "{what} failed with {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        preview(&output.stdout),
        preview(&output.stderr)
    );
}

fn preview(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut preview: String = text.chars().take(12_000).collect();
    if text.chars().count() > 12_000 {
        preview.push_str("\n... (truncated)");
    }
    preview
}
