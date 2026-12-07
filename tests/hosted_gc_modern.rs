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
//! A disposable workspace under that volume is built by the supplied Cargo
//! with `CARGO_INCREMENTAL=1` explicitly forced: GitHub-hosted runs inherit
//! `CI=1`, and Cargo 1.100.1 suppresses `-C incremental` on CI, so the
//! fixture producer must opt back in to yield a real complete session. The
//! project is bin-only so no rlib can be evicted alongside the cache, and its
//! ordinary executable is run before GC. The resulting target must carry
//! Cargo's complete three-lock protocol and exactly one real complete
//! incremental session directory. The regression then invokes the just-built
//! production CLI verbatim:
//!
//! ```text
//! ferun gc TARGET --worktree WORKSPACE --cargo CARGO --apply \
//!     --config CONFIG --audit AUDIT --json
//! ```
//!
//! The disposable config sets `idle_days = 0`; the project/repository config
//! is never consulted. The test asserts that the complete incremental
//! directory named by the positive `evict-incremental` audit record is gone,
//! that all three Cargo lock files keep their inode identity, and that APFS
//! `df -kP` free space grows by approximately the candidate's exclusively
//! owned native `st_blocks` allocation (bounded 50%..150% rationale tolerance
//! on the dedicated fixture volume; hard links retained outside the candidate
//! contribute zero). It then appends a source comment and reruns the same
//! Cargo build, requiring a non-`Fresh` rebuild of the same executable unit
//! whose stdout matches the pre-GC run and the known expected value. Only
//! after every assertion does it print:
//!
//! ```text
//! FERUN_HOSTED_GC_EVIDENCE action=evict-incremental status=evicted audit_rows=<N>
//! ```

#![cfg(target_os = "macos")]

use serde_json::Value;
use std::collections::BTreeMap;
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
const BINARY_ENV: &str = "FERUN_HOSTED_BINARY";
const SOURCE_ROOT_ENV: &str = "FERUN_HOSTED_SOURCE_ROOT";
const KEEP_ENV: &str = "FERUN_HOSTED_TEST_KEEP";
const CARGO_VERSION: &str = "1.100.1";

/// Real generated functions in the disposable binary. Enough compiled work
/// keeps the incremental session large enough for a meaningful APFS reclaim
/// measurement without any synthetic padding.
const GENERATED_FUNCTIONS: usize = 1200;

/// Below this expected reclaim the `df -kP` delta is too coarse to judge.
const MIN_DF_BASELINE_KIB: u64 = 64;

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
/// stripped here so the fixture environment can re-assert it explicitly; CI
/// hosts inherit `CI=1` which makes Cargo 1.100.1 suppress `-C incremental`,
/// so the disposable producer must opt back in to guarantee a real complete
/// session directory.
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
    let ferun = hosted_binary();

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
    let binary = build_fixture_binary(
        &environment,
        &cargo,
        &workspace,
        "fixture Cargo build before GC",
    );
    let expected_stdout = expected_fixture_stdout();
    let before_stdout = run_fixture_binary(&binary, "fixture binary before GC");
    assert_eq!(
        before_stdout, expected_stdout,
        "the built fixture binary must print the known expected value before GC"
    );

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
    let (candidate, session) = complete_incremental_dir(&profile);
    eprintln!(
        "hosted_gc_modern: complete incremental session {} under {}",
        session.display(),
        candidate.display()
    );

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

    // Approximate reclaimed size of the complete incremental session before
    // eviction. Each regular-file inode is counted once, and only when every
    // physical link to it is inside the candidate: a hard link retained in
    // `deps` or split debug output keeps the inode alive and reclaims nothing.
    let allocation = candidate_allocation(&candidate);
    let before_df = df_free_kib(&volume);
    assert!(
        allocation.expected_blocks > 0,
        "candidate incremental session has no exclusively owned file inodes, so its \
         reclaim baseline cannot be positive: {} ({allocation:?})",
        candidate.display()
    );
    let candidate_kib = allocation.expected_blocks.div_ceil(1024);
    assert!(
        candidate_kib >= MIN_DF_BASELINE_KIB,
        "fixture reclaim baseline too small for a meaningful APFS df check: {candidate_kib} KiB \
         expected from exclusively owned candidate inodes (minimum {MIN_DF_BASELINE_KIB} KiB); \
         increase the real generated Rust work ({allocation:?})"
    );
    eprintln!(
        "hosted_gc_modern: candidate {} expected {} bytes ({} KiB) in {} exclusively owned \
         inodes; {} external-linked inodes / {} bytes excluded",
        candidate.display(),
        allocation.expected_blocks,
        candidate_kib,
        allocation.expected_inodes,
        allocation.external_linked_inodes,
        allocation.external_linked_blocks
    );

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
    let after_df = df_free_kib(&volume);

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
    assert!(
        !session.exists(),
        "the complete incremental session must be fully removed: {}",
        session.display()
    );

    // APFS free-space must move by approximately the exclusively owned
    // candidate bytes. The tolerance is bounded: the dedicated fixture volume
    // is only touched by this test, but APFS may account metadata, the audit
    // log, and delayed block release differently, so accept 50%..150% of the
    // hard-link-aware st_blocks total rather than an exact byte match.
    let reclaimed_kib = after_df.saturating_sub(before_df);
    let df_direction = if after_df > before_df {
        "up"
    } else if after_df < before_df {
        "down"
    } else {
        "flat"
    };
    eprintln!(
        "hosted_gc_modern: df direction={df_direction} before={before_df} KiB after={after_df} \
         KiB reclaimed={reclaimed_kib} KiB candidate={candidate_kib} KiB"
    );
    assert!(
        reclaimed_kib >= candidate_kib / 2 && reclaimed_kib <= candidate_kib * 3 / 2,
        "APFS df reclaim {reclaimed_kib} KiB must approximate the evicted candidate's \
         {candidate_kib} KiB exclusively owned allocation (50%..150% rationale tolerance); \
         direction={df_direction} before={before_df} KiB after={after_df} KiB; hard links \
         retained outside the candidate are intentionally excluded"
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

    // After the path-absence and df checkpoints, append a fixture-owned source
    // comment and rerun the same Cargo build. The same executable unit must be
    // reported as non-Fresh, proving the post-GC run verified a real rebuild
    // rather than a reused test cache.
    let source_path = workspace.join("src/main.rs");
    let mut source = fs::read_to_string(&source_path)
        .unwrap_or_else(|error| panic!("read {}: {error}", source_path.display()));
    let before_append = source.clone();
    source.push_str("\n// post-GC rebuild probe: force the same bin unit to recompile.\n");
    assert_ne!(
        source, before_append,
        "fixture source append must change bytes"
    );
    fs::write(&source_path, source)
        .unwrap_or_else(|error| panic!("append {}: {error}", source_path.display()));

    let rebuilt_binary = build_fixture_binary(
        &environment,
        &cargo,
        &workspace,
        "fixture Cargo rebuild after GC",
    );
    assert_eq!(
        rebuilt_binary, binary,
        "the post-GC build must rebuild the same ordinary binary unit"
    );
    let after_stdout = run_fixture_binary(&rebuilt_binary, "fixture binary after GC rebuild");
    assert_eq!(
        after_stdout, before_stdout,
        "the rebuilt fixture binary must print the same stdout as before GC"
    );
    assert_eq!(
        after_stdout, expected_stdout,
        "the rebuilt fixture binary must print the known expected value"
    );
    eprintln!(
        "hosted_gc_modern: fixture stdout before={before_stdout:?} after={after_stdout:?} \
         matches_expected=true"
    );

    let rebuilt = incremental_sessions(&profile);
    assert!(
        !rebuilt.is_empty(),
        "Cargo with CARGO_INCREMENTAL=1 must recreate a real complete session after eviction: \
         {rebuilt:#?}"
    );
    eprintln!(
        "hosted_gc_modern: post-GC rebuild recreated {} complete incremental session(s): {rebuilt:#?}",
        rebuilt.len()
    );

    println!(
        "FERUN_HOSTED_GC_EVIDENCE action=evict-incremental status=evicted audit_rows={}",
        rows.len()
    );
    println!(
        "FERUN_HOSTED_GC_EVIDENCE df_direction={} df_before={} df_after={} reclaimed_kib={} \
         expected_kib={} expected_inodes={} external_linked_inodes={}",
        df_direction,
        before_df,
        after_df,
        after_df.saturating_sub(before_df),
        candidate_kib,
        allocation.expected_inodes,
        allocation.external_linked_inodes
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
            // CARGO_INCREMENTAL is cleared then re-forced to "1" for this
            // disposable fixture producer and its normal GC proof/postbuild,
            // overriding any inherited CI=1 that would otherwise suppress
            // Cargo's incremental session creation.
            .env("CARGO_INCREMENTAL", "1")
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
    // A bin-only target avoids producing an rlib whose later deletion could
    // be mistaken for this fixture's incremental-cache reclaim. The generated
    // functions are genuine compiled Rust work, not synthetic padding, and
    // the executable prints a known value checked from both builds.
    let mut source =
        String::from("// Generated real Rust work for a nonvacuous incremental cache.\n");
    source.push_str("pub fn entry(x: u64) -> u64 {\n    let mut acc = x;\n");
    for index in 0..GENERATED_FUNCTIONS {
        source.push_str(&format!("    acc = step_{index}(acc);\n"));
    }
    source.push_str("    acc\n}\n");
    for index in 0..GENERATED_FUNCTIONS {
        source.push_str(&format!(
            "fn step_{index}(x: u64) -> u64 {{\n    x.wrapping_mul({}).wrapping_add({})\n}}\n",
            (index * 37 + 1) % 1_000_003,
            index
        ));
    }
    source.push_str("fn main() { println!(\"{}\", entry(42)); }\n");
    fs::write(workspace.join("src/main.rs"), source).unwrap();
}

/// Build the fixture's ordinary binary with the same command both times and
/// return the executable path. The JSON artifact must report this exact bin
/// unit as non-Fresh, so a cached/Fresh build cannot satisfy the regression.
fn build_fixture_binary(
    environment: &FixtureEnvironment<'_>,
    cargo: &Path,
    workspace: &Path,
    what: &str,
) -> PathBuf {
    let output = environment
        .command(cargo)
        .current_dir(workspace)
        .args(["build", "--offline", "--message-format=json"])
        .output()
        .unwrap_or_else(|error| panic!("run {what}: {error}"));
    assert_success(&output, what);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut executables = Vec::new();
    for line in stdout.lines().filter(|line| !line.trim().is_empty()) {
        let message: Value = serde_json::from_str(line)
            .unwrap_or_else(|error| panic!("{what}: parse Cargo JSON {line:?}: {error}"));
        if message["reason"] != "compiler-artifact"
            || message["target"]["name"] != "gc-modern-probe"
            || !message["target"]["kind"]
                .as_array()
                .is_some_and(|kinds| kinds.iter().any(|kind| kind == "bin"))
        {
            continue;
        }
        assert_eq!(
            message["fresh"].as_bool(),
            Some(false),
            "{what}: the ordinary bin unit must rebuild, not be Fresh: {message:#?}"
        );
        let executable = message["executable"].as_str().unwrap_or_else(|| {
            panic!("{what}: bin artifact must name an executable: {message:#?}")
        });
        executables.push(PathBuf::from(executable));
    }
    assert_eq!(
        executables.len(),
        1,
        "{what}: expected exactly one ordinary bin artifact, got {executables:#?}"
    );
    let executable = executables.pop().expect("one executable");
    assert!(
        executable.is_absolute() && executable.is_file(),
        "{what}: built executable must be an absolute real file, got {}",
        executable.display()
    );
    eprintln!(
        "{what}: rebuilt non-Fresh executable {}",
        executable.display()
    );
    executable
}

fn run_fixture_binary(binary: &Path, what: &str) -> String {
    let output = Command::new(binary)
        .output()
        .unwrap_or_else(|error| panic!("run {what} ({}): {error}", binary.display()));
    assert_success(&output, what);
    String::from_utf8(output.stdout)
        .unwrap_or_else(|error| panic!("{what}: stdout is not UTF-8: {error}"))
}

/// Mirror `entry(42)` through the generated `step_*` constants exactly.
fn expected_fixture_stdout() -> String {
    let mut value: u64 = 42;
    for index in 0..GENERATED_FUNCTIONS as u64 {
        value = value
            .wrapping_mul((index * 37 + 1) % 1_000_003)
            .wrapping_add(index);
    }
    format!("{value}\n")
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

fn complete_incremental_dir(profile: &Path) -> (PathBuf, PathBuf) {
    let mut sessions = incremental_sessions(profile);
    assert_eq!(
        sessions.len(),
        1,
        "expected exactly one real complete incremental session: {sessions:#?}"
    );
    sessions.pop().expect("one session")
}

fn incremental_sessions(profile: &Path) -> Vec<(PathBuf, PathBuf)> {
    let mut sessions: Vec<(PathBuf, PathBuf)> = Vec::new();
    for crate_entry in fs::read_dir(profile.join("incremental"))
        .unwrap_or_else(|error| {
            panic!(
                "Cargo {CARGO_VERSION} must create {}/incremental: {error}",
                profile.display()
            )
        })
        .flatten()
    {
        let crate_dir = crate_entry.path();
        if !crate_dir.is_dir() {
            continue;
        }
        for session_entry in fs::read_dir(&crate_dir).into_iter().flatten().flatten() {
            let session = session_entry.path();
            let is_session = session
                .file_name()
                .and_then(OsStr::to_str)
                .is_some_and(|name| name.starts_with("s-"));
            if is_session && session.is_dir() && session.join("dep-graph.bin").is_file() {
                sessions.push((crate_dir.clone(), session));
            }
        }
    }
    sessions.sort();
    sessions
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

/// Hard-link-aware snapshot of what evicting the complete candidate can
/// actually free. Regular-file `st_blocks` are counted once per `(dev, ino)`
/// and only when every physical link to that inode was observed inside the
/// candidate. An inode also linked from retained artifacts such as `deps` or
/// split debug output survives the candidate deletion and reclaims nothing.
#[derive(Debug, Default)]
struct CandidateAllocation {
    expected_blocks: u64,
    expected_inodes: u64,
    external_linked_blocks: u64,
    external_linked_inodes: u64,
}

#[derive(Debug)]
struct InodeUse {
    nlink: u64,
    blocks: u64,
    observed_links: u64,
}

fn candidate_allocation(dir: &Path) -> CandidateAllocation {
    let mut inodes: BTreeMap<(u64, u64), InodeUse> = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let entries = fs::read_dir(&current).unwrap_or_else(|error| {
            panic!(
                "read candidate directory {} during allocation scan: {error}",
                current.display()
            )
        });
        for entry in entries {
            let entry = entry.unwrap_or_else(|error| {
                panic!(
                    "read candidate entry under {} during allocation scan: {error}",
                    current.display()
                )
            });
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).unwrap_or_else(|error| {
                panic!(
                    "inspect candidate path {} during allocation scan: {error}",
                    path.display()
                )
            });
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
                continue;
            }
            assert!(
                meta.is_file(),
                "candidate contains non-regular path {} during allocation scan",
                path.display()
            );
            let key = (meta.dev(), meta.ino());
            let blocks = meta.blocks() * 512;
            let nlink = meta.nlink();
            let inode = inodes.entry(key).or_insert(InodeUse {
                nlink,
                blocks,
                observed_links: 0,
            });
            assert_eq!(
                inode.nlink,
                nlink,
                "inode {key:?} link count changed during allocation scan at {}",
                path.display()
            );
            assert_eq!(
                inode.blocks,
                blocks,
                "inode {key:?} allocated blocks changed during allocation scan at {}",
                path.display()
            );
            inode.observed_links += 1;
        }
    }

    let mut allocation = CandidateAllocation::default();
    for (key, inode) in inodes {
        assert!(
            inode.observed_links <= inode.nlink,
            "inode {key:?} has {} internal links but nlink {}",
            inode.observed_links,
            inode.nlink
        );
        if inode.observed_links == inode.nlink {
            allocation.expected_blocks += inode.blocks;
            allocation.expected_inodes += 1;
        } else {
            allocation.external_linked_blocks += inode.blocks;
            allocation.external_linked_inodes += 1;
        }
    }
    allocation
}

/// `df -kP <volume>` free KiB, parsed from the `Avail` column of the last
/// line. Run separately before and after the GC invocation on the same
/// fixture volume; the raw `df` line is retained on stderr as evidence.
fn df_free_kib(volume: &Path) -> u64 {
    let output = Command::new("/bin/df")
        .args(["-kP", &volume.to_string_lossy()])
        .output()
        .expect("run /bin/df -kP on the fixture volume");
    let text = String::from_utf8_lossy(&output.stdout);
    eprintln!(
        "hosted_gc_modern: /bin/df -kP {} => {}",
        volume.display(),
        text.trim()
    );
    let mut avail = None;
    for line in text.lines().rev() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 6
            && let Ok(value) = fields[3].parse::<u64>()
        {
            avail = Some(value);
            break;
        }
    }
    avail.expect("parse /bin/df -kP free column")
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

/// Runtime binary for delivered test executables; the compile-time path stays
/// the default when the runtime override is absent.
fn hosted_source_root() -> PathBuf {
    match std::env::var_os(SOURCE_ROOT_ENV) {
        Some(value) => {
            let path = PathBuf::from(value);
            assert!(
                path.is_absolute(),
                "{SOURCE_ROOT_ENV} must be an absolute source root, got {}",
                path.display()
            );
            let canonical = fs::canonicalize(&path).unwrap_or_else(|error| {
                panic!(
                    "{SOURCE_ROOT_ENV} must name an existing runtime source root {}: {error}",
                    path.display()
                )
            });
            assert!(
                fs::metadata(&canonical)
                    .unwrap_or_else(|error| panic!(
                        "inspect {SOURCE_ROOT_ENV}={}: {error}",
                        canonical.display()
                    ))
                    .is_dir(),
                "{SOURCE_ROOT_ENV} must name a directory: {}",
                canonical.display()
            );
            canonical
        }
        None => fs::canonicalize(env!("CARGO_MANIFEST_DIR"))
            .expect("canonicalize the local compile-time source root"),
    }
}

fn hosted_binary() -> PathBuf {
    let (path, role) = match std::env::var_os(BINARY_ENV) {
        Some(value) => (PathBuf::from(value), BINARY_ENV),
        None => (
            PathBuf::from(env!("CARGO_BIN_EXE_ferun")),
            "CARGO_BIN_EXE_ferun",
        ),
    };
    assert!(
        path.is_absolute() && path.is_file(),
        "{role} must name an absolute existing Ferun binary, got {}",
        path.display()
    );
    path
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
    let repository = hosted_source_root();
    assert!(
        !repository.starts_with(volume) && !volume.starts_with(&repository),
        "{VOLUME_ENV}={} must be disjoint from the Ferun source root {}",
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
