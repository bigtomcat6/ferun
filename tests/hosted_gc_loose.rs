//! Explicit hosted regression for pruning an identical loose codegen object
//! that a modern lib unit's rlib already embeds.
//!
//! The test is `#[ignore]`d and refuses to activate unless `GITHUB_ACTIONS` is
//! exactly `true`. The caller supplies a dedicated, freshly mounted APFS
//! fixture volume and one real Cargo 1.100.1 binary:
//!
//! ```sh
//! FERUN_HOSTED_TEST_VOLUME=/Volumes/FerunHostedGc \
//! FERUN_TEST_CARGO="$HOME/.rustup/toolchains/1.100.1-aarch64-apple-darwin/bin/cargo" \
//! GITHUB_ACTIONS=true \
//! cargo test --locked --test hosted_gc_loose -- --ignored --nocapture
//! ```
//!
//! A disposable workspace with a dependency lib, a bin, test harnesses, a
//! proc-macro, and a cdylib is built by the supplied Cargo with
//! `CARGO_INCREMENTAL=0` in the fixture environment only. The dependency lib
//! leaves a loose `.rcgu.o` in `build/<package>/<unit-hash>/out/` while its
//! rlib embeds the identical member. The test invokes the production CLI
//! immediately, with default config and no aging:
//!
//! ```text
//! ferun gc TARGET --worktree WORKSPACE --cargo CARGO --apply \
//!     --audit AUDIT --json
//! ```
//!
//! and requires a positive deletion of that dependency object, no other
//! eviction, unchanged bin/test/proc-macro/cdylib objects, an audit row naming
//! it, unchanged three-lock identities, a fully Fresh Cargo rebuild, an LLDB
//! breakpoint that stops at the dependency's absolute source file:line and
//! displays that source, and a full runtime backtrace whose dependency frame
//! carries the same path:line. Only after every assertion does it print:
//!
//! ```text
//! FERUN_HOSTED_LOOSE_EVIDENCE action=remove-loose-object status=evicted deleted=<N>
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
const BINARY_ENV: &str = "FERUN_HOSTED_BINARY";
const SOURCE_ROOT_ENV: &str = "FERUN_HOSTED_SOURCE_ROOT";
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
    "CARGO_HOME",
    "CARGO_INCREMENTAL",
    "CI",
    "RUSTC",
    "RUSTDOC",
    "RUSTC_BOOTSTRAP",
    "RUSTUP_TOOLCHAIN",
    "RUSTUP_HOME",
];

#[test]
#[ignore = "explicit GitHub-hosted regression; requires GITHUB_ACTIONS=true, a dedicated APFS \
            fixture volume, and a real Cargo 1.100.1"]
fn ordinary_cli_gc_apply_prunes_embedded_loose_object() {
    if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true") {
        eprintln!(
            "skipping: set GITHUB_ACTIONS=true to run the explicit hosted loose-object regression"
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
        .prefix("ferun-hosted-gc-loose-")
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
            "hosted_gc_loose: keeping fixture {} ({KEEP_ENV}=1)",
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
        "hosted_gc_loose: disposable fixture {}",
        root.path().display()
    );

    let workspace = root.path().join("workspace");
    let (dep_source, marker_line, panic_line) = write_workspace(&workspace);
    environment
        .command(&cargo)
        .current_dir(&workspace)
        .args(["build", "--workspace", "--all-targets", "--offline"])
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

    // Cargo 1.100.1 leaves the lib unit's codegen object loose in `out/` while
    // the rlib embeds the identical member. Apply immediately with the default
    // config: no aging and no config file are required for the byte-proven
    // duplicate gate.
    let loose = dependency_loose_objects(&target);
    assert!(
        !loose.is_empty(),
        "Cargo {CARGO_VERSION} must leave at least one loose dependency .rcgu.o under build/"
    );
    let all_before = all_loose_objects(&target);
    let bin_objects = unit_loose_objects(&target, |package, class, ctx| {
        let _ = (package, ctx);
        class.starts_with("bin-")
    });
    let test_objects =
        unit_loose_objects(&target, |_package, class, _ctx| class.starts_with("test-"));
    let proc_macro_objects = unit_loose_objects(&target, |package, class, ctx| {
        package == "dep-macro" && class.starts_with("lib-") && ctx.dylib && !ctx.rlib
    });
    let cdylib_objects = unit_loose_objects(&target, |package, class, ctx| {
        package == "cdylib" && class.starts_with("lib-") && ctx.dylib
    });
    for (label, objects) in [
        ("bin", &bin_objects),
        ("test", &test_objects),
        ("proc-macro", &proc_macro_objects),
        ("cdylib", &cdylib_objects),
    ] {
        assert!(
            !objects.is_empty(),
            "Cargo {CARGO_VERSION} must retain a loose .rcgu.o sentinel for the {label} unit"
        );
        assert!(
            objects.iter().all(|path| !loose.contains(path)),
            "a {label} sentinel must not be classified as a dependency lib object"
        );
    }
    let sentinels: Vec<PathBuf> = all_before
        .iter()
        .filter(|path| !loose.contains(path))
        .cloned()
        .collect();
    assert!(!sentinels.is_empty(), "expected non-dep sentinel objects");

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

    // Inspect every eviction. Only byte-proven dependency lib objects may be
    // removed; bin/test/proc-macro/cdylib sentinels and all other loose objects
    // must survive byte-for-byte.
    let evicted: Vec<&Value> = report["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|item| item["status"] == "evicted")
        .collect();
    assert!(
        !evicted.is_empty(),
        "the report must name at least one evicted loose object: {report:#?}"
    );
    let mut evicted_paths = Vec::new();
    for item in &evicted {
        assert_eq!(
            item["action"], "remove-loose-object",
            "only loose-object pruning may evict: {item:#?}"
        );
        let path = PathBuf::from(
            item["path"]
                .as_str()
                .unwrap_or_else(|| panic!("evicted item has no path: {item:#?}")),
        );
        assert!(
            loose.contains(&path),
            "collateral eviction outside the dependency lib loose set: {}",
            path.display()
        );
        assert!(
            !path.exists(),
            "the evicted loose dependency object must be gone: {}",
            path.display()
        );
        evicted_paths.push(path);
    }
    evicted_paths.sort();
    assert_eq!(
        evicted_paths, loose,
        "every dependency lib loose object must be evicted and nothing else"
    );
    let deleted_count = evicted_paths.len();
    let candidate = evicted_paths.first().cloned().expect("one evicted object");
    assert!(
        candidate.starts_with(profile.join("build").join("dep")),
        "the deleted object must belong to the dependency lib unit: {}",
        candidate.display()
    );
    assert!(
        candidate.to_string_lossy().ends_with(".rcgu.o"),
        "the deleted object must be a loose codegen object: {}",
        candidate.display()
    );

    let after_loose = all_loose_objects(&target);
    let expected_after: Vec<PathBuf> = all_before
        .iter()
        .filter(|path| !loose.contains(path))
        .cloned()
        .collect();
    assert_eq!(
        after_loose, expected_after,
        "the loose-object set after GC must be exactly the non-dep sentinels"
    );
    for path in &sentinels {
        assert!(
            path.is_file(),
            "non-dep sentinel object was removed or replaced: {}",
            path.display()
        );
    }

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
    let mut audited_paths = Vec::new();
    for row in &rows {
        if row["action"] == "remove-loose-object" {
            assert_eq!(
                row["status"], "ok",
                "failed loose-object audit row: {row:#?}"
            );
            let path = PathBuf::from(
                row["path"]
                    .as_str()
                    .unwrap_or_else(|| panic!("audit row has no path: {row:#?}")),
            );
            audited_paths.push(path);
        }
    }
    audited_paths.sort();
    assert_eq!(
        audited_paths, evicted_paths,
        "audit rows must exactly match the evicted dependency objects: {rows:#?}"
    );

    // Cargo must consider every artifact Fresh: the rlib still carries the
    // object and the fingerprint is untouched.
    let rebuild = environment
        .command(&cargo)
        .current_dir(&workspace)
        .args(["build", "--offline", "-v"])
        .output()
        .unwrap_or_else(|error| panic!("run Cargo build after GC: {error}"));
    assert_success(&rebuild, "Cargo build after GC");
    let rebuild_text = format!(
        "{}{}",
        String::from_utf8_lossy(&rebuild.stdout),
        String::from_utf8_lossy(&rebuild.stderr)
    );
    assert!(
        !rebuild_text.contains("Compiling "),
        "Cargo must not recompile after pruning the embedded object:\n{rebuild_text}"
    );
    assert!(
        rebuild_text.contains("Fresh dep "),
        "Cargo must report the dependency Fresh:\n{rebuild_text}"
    );

    let binary = profile.join("loose-app");
    assert!(
        binary.is_file(),
        "fixture binary missing: {}",
        binary.display()
    );
    let lldb = [
        "/usr/bin/lldb",
        "/Applications/Xcode.app/Contents/Developer/usr/bin/lldb",
    ]
    .into_iter()
    .find(|path| Path::new(path).exists())
    .unwrap_or_else(|| panic!("LLDB is required for the hosted loose-object regression"));
    let script = format!(
        "breakpoint set --file {} --line {}\n\
         run\n\
         frame info\n\
         image lookup -v -a $pc\n\
         bt\n\
         quit\n",
        dep_source.display(),
        marker_line
    );
    let output = run_lldb(lldb, &binary, &script);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        text.contains("stop reason = breakpoint"),
        "LLDB must actually stop at the dependency breakpoint:\n{text}"
    );
    assert!(
        text.lines().any(|line| line.contains("dep::marker")),
        "LLDB must stop in the intended dependency frame:\n{text}"
    );
    assert!(
        text.contains(&format!("{}:{}", dep_source.display(), marker_line)),
        "the stopped frame's debug info must resolve the absolute dependency \
         file:line:\n{text}"
    );
    assert!(
        text.contains("input + 7"),
        "LLDB must display the intended dependency source line at the stop, not \
         via a separately requested source listing:\n{text}"
    );

    // Full runtime backtrace: the same dependency function frame must carry
    // the absolute file:line when the process panics inside it.
    let backtrace = environment
        .command(&binary)
        .env("RUST_BACKTRACE", "full")
        .env("FERUN_LOOSE_PANIC", "1")
        .output()
        .unwrap_or_else(|error| panic!("run fixture binary for backtrace: {error}"));
    assert!(
        !backtrace.status.success(),
        "the panic fixture must exit non-zero"
    );
    let stderr = String::from_utf8_lossy(&backtrace.stderr);
    assert!(
        frame_has_location(&stderr, "dep::marker", &dep_source, panic_line),
        "full backtrace must carry the dependency frame with absolute file:line, not only \
         the panic header:\n{stderr}"
    );

    println!(
        "FERUN_HOSTED_LOOSE_EVIDENCE action=remove-loose-object status=evicted \
         deleted={deleted_count} audit_rows={}",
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
            .env("CARGO_INCREMENTAL", "0")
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

fn write_workspace(workspace: &Path) -> (PathBuf, usize, usize) {
    for member in [
        "app/src",
        "app/tests",
        "dep/src",
        "dep-macro/src",
        "cdylib/src",
    ] {
        let path = workspace.join(member);
        fs::create_dir_all(&path)
            .unwrap_or_else(|error| panic!("create {}: {error}", path.display()));
    }
    fs::write(
        workspace.join("Cargo.toml"),
        "[workspace]\nmembers = [\"app\", \"dep\", \"dep-macro\", \"cdylib\"]\n\
         resolver = \"2\"\n",
    )
    .unwrap();
    fs::write(
        workspace.join("app/Cargo.toml"),
        "[package]\nname = \"loose-app\"\nversion = \"0.0.0\"\nedition = \"2021\"\n\
         [dependencies]\ndep = { path = \"../dep\" }\n",
    )
    .unwrap();
    fs::write(
        workspace.join("app/src/main.rs"),
        "fn main() {\n    let value = std::env::args().count() as u32 + 2;\n    \
         println!(\"{}\", dep::marker(value));\n}\n",
    )
    .unwrap();
    fs::write(
        workspace.join("app/tests/smoke.rs"),
        "#[test]\nfn smoke() {\n    assert_eq!(dep::marker(3), 10);\n}\n",
    )
    .unwrap();
    fs::write(
        workspace.join("dep/Cargo.toml"),
        "[package]\nname = \"dep\"\nversion = \"0.0.0\"\nedition = \"2021\"\n\
         [dependencies]\ndep-macro = { path = \"../dep-macro\" }\n",
    )
    .unwrap();
    let source = "pub fn marker(input: u32) -> u32 {\n    \
                  let _macro_input = dep_macro::identity!(1);\n    \
                  if std::env::var_os(\"FERUN_LOOSE_PANIC\").is_some() {\n        \
                  panic!(\"hosted loose marker\");\n    }\n    input + 7\n}\n";
    fs::write(workspace.join("dep/src/lib.rs"), source).unwrap();
    fs::write(
        workspace.join("dep-macro/Cargo.toml"),
        "[package]\nname = \"dep-macro\"\nversion = \"0.0.0\"\nedition = \"2021\"\n\
         [lib]\nproc-macro = true\n",
    )
    .unwrap();
    fs::write(
        workspace.join("dep-macro/src/lib.rs"),
        "extern crate proc_macro;\nuse proc_macro::TokenStream;\n\
         #[proc_macro]\npub fn identity(input: TokenStream) -> TokenStream { input }\n",
    )
    .unwrap();
    fs::write(
        workspace.join("cdylib/Cargo.toml"),
        "[package]\nname = \"cdylib\"\nversion = \"0.0.0\"\nedition = \"2021\"\n\
         [lib]\ncrate-type = [\"cdylib\"]\n",
    )
    .unwrap();
    fs::write(
        workspace.join("cdylib/src/lib.rs"),
        "#[no_mangle]\npub extern \"C\" fn hosted_cdylib_value() -> u32 { 42 }\n",
    )
    .unwrap();
    let dep_source = workspace.join("dep/src/lib.rs");
    let marker_line = source
        .lines()
        .position(|line| line.contains("input + 7"))
        .expect("marker line")
        + 1;
    let panic_line = source
        .lines()
        .position(|line| line.contains("panic!(\"hosted loose marker\")"))
        .expect("panic line")
        + 1;
    (dep_source, marker_line, panic_line)
}

fn dependency_loose_objects(target: &Path) -> Vec<PathBuf> {
    let build = target.join("debug/build");
    let mut objects = Vec::new();
    let Ok(packages) = fs::read_dir(&build) else {
        return objects;
    };
    for package in packages.flatten() {
        if package.file_name() != OsStr::new("dep") {
            continue;
        }
        let Ok(units) = fs::read_dir(package.path()) else {
            continue;
        };
        for unit in units.flatten() {
            if !unit.path().join("fingerprint/lib-dep").is_file() {
                continue;
            }
            let out = unit.path().join("out");
            let Ok(files) = fs::read_dir(&out) else {
                continue;
            };
            for file in files.flatten() {
                let path = file.path();
                if path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.ends_with(".rcgu.o"))
                {
                    objects.push(path);
                }
            }
        }
    }
    objects.sort();
    objects
}

fn all_loose_objects(target: &Path) -> Vec<PathBuf> {
    fn walk(path: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = fs::read_dir(path) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() && !meta.file_type().is_symlink() {
                walk(&path, out);
            } else if meta.is_file()
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.ends_with(".rcgu.o"))
            {
                out.push(path);
            }
        }
    }
    let mut objects = Vec::new();
    walk(&target.join("debug/build"), &mut objects);
    objects.sort();
    objects
}

struct UnitContext {
    dylib: bool,
    rlib: bool,
}

fn unit_loose_objects(
    target: &Path,
    predicate: impl Fn(&str, &str, &UnitContext) -> bool,
) -> Vec<PathBuf> {
    let build = target.join("debug/build");
    let mut objects = Vec::new();
    let Ok(packages) = fs::read_dir(&build) else {
        return objects;
    };
    for package in packages.flatten() {
        let package_name = package.file_name().to_string_lossy().into_owned();
        let Ok(units) = fs::read_dir(package.path()) else {
            continue;
        };
        for unit in units.flatten() {
            let fingerprint = unit.path().join("fingerprint");
            let Ok(classes) = fs::read_dir(&fingerprint) else {
                continue;
            };
            let class_names: Vec<String> = classes
                .flatten()
                .filter_map(|entry| {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    (!name.ends_with(".json")
                        && !name.ends_with(".timestamp")
                        && !name.starts_with("dep-")
                        && !name.starts_with("output-"))
                    .then_some(name)
                })
                .collect();
            let out = unit.path().join("out");
            let Ok(out_entries) = fs::read_dir(&out) else {
                continue;
            };
            let out_paths: Vec<PathBuf> = out_entries.flatten().map(|entry| entry.path()).collect();
            let context = UnitContext {
                dylib: out_paths.iter().any(|path| {
                    path.file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.ends_with(".dylib"))
                }),
                rlib: out_paths.iter().any(|path| {
                    path.file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.ends_with(".rlib"))
                }),
            };
            for class in class_names {
                if !predicate(&package_name, &class, &context) {
                    continue;
                }
                objects.extend(
                    out_paths
                        .iter()
                        .filter(|path| {
                            path.file_name()
                                .and_then(|name| name.to_str())
                                .is_some_and(|name| name.ends_with(".rcgu.o"))
                        })
                        .cloned(),
                );
            }
        }
    }
    objects.sort();
    objects.dedup();
    objects
}

#[test]
fn frame_has_location_matches_real_rust_1_100_1_backtrace_and_rejects_lookalikes() {
    // Verbatim frames 15-17 from run 47786309111
    // `report/fixture-gc-loose.stderr.log`.
    const REAL_BACKTRACE: &str = "\
  15:        0x10271976b - core[481d7fce215bc918]::panicking::panic_fmt
                               at /rustc/20ddd01716a87c0fcf06ae4752d85a4abc15bcdf/library/core/src/panicking.rs:80:14
  16:        0x1026dc244 - dep[cc1f4577f37d7fcb]::marker
                               at /Users/runner/work/_temp/scenario-one/ferun-members/preflight-fixture/apfs/ferun-hosted-gc-loose-UbmgXR/workspace/dep/src/lib.rs:4:9
  17:        0x1026dbc73 - loose_app[a734e030e7d57caf]::main
                               at /Users/runner/work/_temp/scenario-one/ferun-members/preflight-fixture/apfs/ferun-hosted-gc-loose-UbmgXR/workspace/app/src/main.rs:3:20";
    const DEP_SOURCE: &str = "/Users/runner/work/_temp/scenario-one/ferun-members/preflight-fixture/apfs/ferun-hosted-gc-loose-UbmgXR/workspace/dep/src/lib.rs";
    let source = Path::new(DEP_SOURCE);
    let frame_with = |symbol: &str, location: Option<&str>| {
        let mut text = format!("  16:        0x1026dc244 - {symbol}\n");
        if let Some(location) = location {
            text.push_str("                               at ");
            text.push_str(location);
            text.push('\n');
        }
        text
    };
    let matching = format!("{DEP_SOURCE}:4:9");

    assert!(
        frame_has_location(REAL_BACKTRACE, "dep::marker", source, 4),
        "real Rust 1.100.1 dependency frame must match"
    );
    assert!(
        frame_has_location(
            &frame_with("dep::marker", Some(&matching)),
            "dep::marker",
            source,
            4
        ),
        "legacy unhashed symbol must match"
    );
    assert!(
        frame_has_location(
            &frame_with("dep::marker::h0123456789abcdef", Some(&matching)),
            "dep::marker",
            source,
            4
        ),
        "legacy hashed symbol must match"
    );
    assert!(
        frame_has_location(
            &frame_with("dep[cc1f4577f37d7fcb]::marker", Some(&matching)),
            "dep::marker",
            source,
            4
        ),
        "Rust 1.100.1 bracketed hash must match"
    );
    let old_format = format!(
        "  16: dep::marker\n\
                                     at {DEP_SOURCE}:4:9\n"
    );
    assert!(
        frame_has_location(&old_format, "dep::marker", source, 4),
        "legacy address-free frame format must match"
    );
    for location in [
        format!("{DEP_SOURCE}:4"),
        format!("{DEP_SOURCE}:4:1"),
        format!("{DEP_SOURCE}:4:90"),
    ] {
        assert!(
            frame_has_location(
                &frame_with("dep[cc1f4577f37d7fcb]::marker", Some(&location)),
                "dep::marker",
                source,
                4
            ),
            "line-only and column forms must match at line 4: {location}"
        );
    }

    for symbol in [
        "xdep[cc1f4577f37d7fcb]::marker",
        "dep[cc1f4577f37d7fcb]::marker_other",
        "dep[cc1f4577f37d7fcb]::marker::other",
        "dep[]::marker",
        "dep[xyz]::marker",
        "dep[CC1F4577F37D7FCB]::marker",
        "dep::marker::h",
        "dep::marker::hzz",
        "dep::marker_other",
        "prefix dep[cc1f4577f37d7fcb]::marker",
    ] {
        assert!(
            !frame_has_location(
                &frame_with(symbol, Some(&matching)),
                "dep::marker",
                source,
                4
            ),
            "lookalike frame {symbol:?} must not match"
        );
    }

    assert!(
        !frame_has_location(&frame_with("dep::marker", None), "dep::marker", source, 4),
        "a frame without an `at` line must not match"
    );
    for location in [
        format!("{DEP_SOURCE}:40"),
        format!("{DEP_SOURCE}:40:9"),
        format!("{DEP_SOURCE}:14:9"),
        format!("{DEP_SOURCE}:04:9"),
        format!("{DEP_SOURCE}:4:"),
        format!("{DEP_SOURCE}:4:x"),
    ] {
        assert!(
            !frame_has_location(
                &frame_with("dep[cc1f4577f37d7fcb]::marker", Some(&location)),
                "dep::marker",
                source,
                4
            ),
            "wrong or malformed line boundary must not match: {location}"
        );
    }
    for location in [
        "workspace/dep/src/lib.rs:4:9".to_owned(),
        "/tmp/workspace/dep/src/lib.rs:4:9".to_owned(),
        format!("{DEP_SOURCE}x:4:9"),
        format!(
            "{}/workspace/dep/src/lib.rs:4:9",
            Path::new(DEP_SOURCE).parent().unwrap().display()
        ),
    ] {
        assert!(
            !frame_has_location(
                &frame_with("dep[cc1f4577f37d7fcb]::marker", Some(&location)),
                "dep::marker",
                source,
                4
            ),
            "relative, suffix, or wrong source path must not match: {location}"
        );
    }
    assert!(
        !frame_has_location(
            &frame_with("loose_app[a734e030e7d57caf]::main", Some(&matching)),
            "dep::marker",
            source,
            4
        ),
        "an arbitrary frame carrying the right source must not match"
    );
    let neighboring = format!(
        "  16:        0x1026dc244 - dep[cc1f4577f37d7fcb]::marker\n\
         17:        0x1026dbc73 - loose_app[a734e030e7d57caf]::main\n\
                                     at {DEP_SOURCE}:4:9\n"
    );
    assert!(
        !frame_has_location(&neighboring, "dep::marker", source, 4),
        "a neighboring frame's location must not be attributed to dep::marker"
    );
    let inline =
        format!("  16:        0x1026dc244 - dep[cc1f4577f37d7fcb]::marker {DEP_SOURCE}:4:9\n");
    assert!(
        !frame_has_location(&inline, "dep::marker", source, 4),
        "the location must be on an `at` line, not the frame header"
    );
    let unnumbered = format!(
        "dep[cc1f4577f37d7fcb]::marker\n\
                                     at {DEP_SOURCE}:4:9\n"
    );
    assert!(
        !frame_has_location(&unnumbered, "dep::marker", source, 4),
        "the symbol must be on a numbered frame"
    );

    let temp = tempfile::tempdir().expect("create canonical-path fixture");
    let real_dir = temp.path().join("real");
    fs::create_dir_all(real_dir.join("dep/src")).expect("create real source dirs");
    let real_source = real_dir.join("dep/src/lib.rs");
    fs::write(&real_source, "").expect("write real source");
    let alias_dir = temp.path().join("alias");
    std::os::unix::fs::symlink(&real_dir, &alias_dir).expect("create path alias");
    let alias_location = format!("{}:4:9", alias_dir.join("dep/src/lib.rs").display());
    assert!(
        frame_has_location(
            &frame_with("dep[cc1f4577f37d7fcb]::marker", Some(&alias_location)),
            "dep::marker",
            &real_source,
            4
        ),
        "canonical-equivalent paths (macOS /private aliases) must match when observable"
    );
}

fn frame_has_location(text: &str, symbol: &str, file: &Path, line: usize) -> bool {
    if !file.is_absolute() {
        return false;
    }
    let lines: Vec<&str> = text.lines().collect();
    for (index, header) in lines.iter().enumerate() {
        let Some(frame_symbol) = numbered_frame_symbol(header) else {
            continue;
        };
        if !frame_symbol_matches(frame_symbol, symbol) {
            continue;
        }
        for continuation in &lines[index + 1..] {
            if is_numbered_frame(continuation) {
                break;
            }
            let Some(location) = continuation.trim_start().strip_prefix("at ") else {
                continue;
            };
            if at_line_matches(location, file, line) {
                return true;
            }
        }
    }
    false
}

fn is_numbered_frame(line: &str) -> bool {
    line.trim_start()
        .split_once(':')
        .is_some_and(|(number, _)| is_ascii_digits(number))
}

/// Return the demangled symbol of a numbered backtrace frame. Rust 1.100.1
/// prepends an address (`  16:        0x... - symbol`); older formats may omit
/// it, so accept both but still require the frame number.
fn numbered_frame_symbol(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    let (number, rest) = trimmed.split_once(':')?;
    if !is_ascii_digits(number) {
        return None;
    }
    let rest = rest.trim_start();
    let symbol = match rest.strip_prefix("0x") {
        Some(rest) => {
            let (address, symbol) = rest.split_once(" - ")?;
            if address.is_empty() || !address.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return None;
            }
            symbol
        }
        None => rest,
    };
    let symbol = symbol.trim();
    (!symbol.is_empty()).then_some(symbol)
}

/// Accept only the exact demangled name, with the legacy optional `::h<hex>`
/// suffix or Rust 1.100.1's `crate[<hex>]::item` spelling. Lookalikes such as
/// `xdep`, `marker_other`, empty hashes, and non-hex hashes stay rejected.
fn frame_symbol_matches(actual: &str, expected: &str) -> bool {
    if symbol_matches_with_legacy_hash(actual, expected) {
        return true;
    }
    let Some((crate_name, expected_rest)) = expected.split_once("::") else {
        return false;
    };
    let Some(rest) = actual.strip_prefix(crate_name) else {
        return false;
    };
    let Some(rest) = rest.strip_prefix('[') else {
        return false;
    };
    let Some((hash, actual_rest)) = rest.split_once("]::") else {
        return false;
    };
    is_lower_hex(hash) && symbol_matches_with_legacy_hash(actual_rest, expected_rest)
}

fn symbol_matches_with_legacy_hash(actual: &str, expected: &str) -> bool {
    actual == expected
        || actual
            .strip_prefix(expected)
            .and_then(|suffix| suffix.strip_prefix("::h"))
            .is_some_and(is_lower_hex)
}

/// Match only an `at` continuation line and only the exact absolute source
/// path and line. A trailing column is optional; the line itself must be a
/// complete decimal (so `:4` does not match `:40`). Canonicalization is used
/// only when both paths exist, covering macOS `/private` aliases.
fn at_line_matches(location: &str, file: &Path, line: usize) -> bool {
    let location = location.trim();
    let expected_line = line.to_string();
    let Some((before_last, last)) = location.rsplit_once(':') else {
        return false;
    };
    if last == expected_line && source_path_matches(before_last, file) {
        return true;
    }
    if !is_ascii_digits(last) {
        return false;
    }
    let Some((path, line_text)) = before_last.rsplit_once(':') else {
        return false;
    };
    line_text == expected_line && source_path_matches(path, file)
}

fn source_path_matches(observed: &str, expected: &Path) -> bool {
    let observed = Path::new(observed);
    if !observed.is_absolute() || !expected.is_absolute() {
        return false;
    }
    if observed == expected {
        return true;
    }
    match (fs::canonicalize(observed), fs::canonicalize(expected)) {
        (Ok(observed), Ok(expected)) => observed == expected,
        _ => false,
    }
}

fn is_ascii_digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

fn is_lower_hex(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn run_lldb(lldb: &str, binary: &Path, script: &str) -> Output {
    let mut child = Command::new(lldb)
        .env_remove("FERUN_LOOSE_PANIC")
        .args(["--batch", "-s", "/dev/stdin"])
        .arg(binary)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("spawn lldb: {error}"));
    if let Some(stdin) = child.stdin.as_mut() {
        use std::io::Write;
        stdin
            .write_all(script.as_bytes())
            .unwrap_or_else(|error| panic!("write lldb script: {error}"));
    }
    child
        .wait_with_output()
        .unwrap_or_else(|error| panic!("wait for lldb: {error}"))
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
             GITHUB_ACTIONS=true cargo test --locked --test hosted_gc_loose -- --ignored \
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
