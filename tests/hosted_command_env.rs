//! Source-level guard for hosted fixture command construction.
//!
//! Every Cargo, rustc, and Ferun child in `hosted_*.rs` (and the Git process
//! that carries its environment into Ferun's installed hook) must be built by
//! `tests/common`. A raw command is allowed only for the explicitly listed
//! unrelated system programs below. This test is not `#[ignore]`d: it runs in
//! the ordinary offline suite, so a new bypass fails even when no hosted
//! workflow is active.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Split so this detector does not count its own source.
const RAW_COMMAND: &str = concat!("Command", "::new(");

/// The only raw command call sites that are not fixture Cargo/rustc/Ferun.
/// They are unrelated system commands: the fixture executable, `/bin/df`,
/// `bash` for inert workflow-script checks, and LLDB.
const ALLOWED_RAW_COMMANDS: &[(&str, &str, usize)] = &[
    (
        "hosted_gc_loose.rs",
        concat!("let mut child = ", "Command", "::new(lldb)"),
        1,
    ),
    (
        "hosted_gc_modern.rs",
        concat!("let output = ", "Command", "::new(binary)"),
        1,
    ),
    (
        "hosted_gc_modern.rs",
        concat!("let output = ", "Command", "::new(\"/bin/df\")"),
        1,
    ),
    (
        "hosted_install_contract.rs",
        concat!("let output = ", "Command", "::new(\"bash\")"),
        1,
    ),
    (
        "hosted_systemd_contract.rs",
        concat!("let output = ", "Command", "::new(\"bash\")"),
        1,
    ),
];

fn tests_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests")
}

fn read(path: &Path) -> String {
    fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
        .replace("\r\n", "\n")
}

fn code_lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.trim_start().starts_with("//"))
}

#[test]
fn hosted_commands_have_no_raw_cargo_ferun_or_hook_bypass() {
    // The common constructor must own the only raw `Command::new` in the
    // shared module. Its fixed and prefix lists must name the redirects the
    // hosted fixtures rely on.
    let common_path = tests_dir().join("common/mod.rs");
    let common_text = read(&common_path);
    let common_raw = code_lines(&common_text)
        .filter(|(_, line)| line.contains(RAW_COMMAND))
        .count();
    assert_eq!(
        common_raw,
        1,
        "{} must own exactly one fixture command constructor",
        common_path.display()
    );
    for key in [
        "CARGO_TARGET_DIR",
        "CARGO_BUILD_BUILD_DIR",
        "CARGO_BUILD_TARGET_DIR",
        "CARGO_BUILD_RUSTC",
        "CARGO_BUILD_RUSTDOC",
        "CARGO_BUILD_RUSTC_WRAPPER",
        "RUSTC",
        "RUSTDOC",
        "RUSTC_WRAPPER",
        "RUSTFLAGS",
        "RUSTDOCFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "__CARGO_TEMPORARY_BUILD_DIR_NEW_LAYOUT_OPT_OUT",
    ] {
        assert!(
            common::UNTRUSTED_CARGO_ENV.contains(&key),
            "common environment must strip inherited {key}"
        );
    }
    for prefix in [
        "__CARGO_",
        "CARGO_BUILD_",
        "CARGO_TARGET_",
        "CARGO_PROFILE_",
    ] {
        assert!(
            common::UNTRUSTED_CARGO_PREFIXES.contains(&prefix),
            "common environment must strip inherited {prefix}* overrides"
        );
    }

    let mut allowed_seen: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    let mut violations = Vec::new();
    let mut hosted_files = 0;
    for entry in fs::read_dir(tests_dir()).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with("hosted_") || !name.ends_with(".rs") {
            continue;
        }
        hosted_files += 1;
        let path = entry.path();
        let text = read(&path);
        for (line_number, line) in code_lines(&text) {
            if !line.contains(RAW_COMMAND) {
                continue;
            }
            let trimmed = line.trim();
            let allowed = ALLOWED_RAW_COMMANDS
                .iter()
                .find(|(file, allowed_line, _)| *file == name && *allowed_line == trimmed);
            match allowed {
                Some((file, allowed_line, _)) => {
                    *allowed_seen.entry((file, allowed_line)).or_default() += 1;
                }
                None => violations.push(format!(
                    "{name}:{}: raw command must use tests/common: {trimmed}",
                    line_number + 1
                )),
            }
        }
    }
    assert!(hosted_files >= 5, "expected the hosted regression sources");
    assert!(
        violations.is_empty(),
        "hosted fixture commands bypass the common environment:\n{}",
        violations.join("\n")
    );
    for (file, line, expected) in ALLOWED_RAW_COMMANDS {
        let seen = allowed_seen
            .get(&(*file, *line))
            .copied()
            .unwrap_or_default();
        assert_eq!(
            seen, *expected,
            "allowlisted unrelated system command count changed for {file}: {line}"
        );
    }
}

#[cfg(target_os = "macos")]
#[test]
fn common_environment_strips_cargo_temporary_build_opt_out() {
    use std::process::Stdio;

    let inherited = [
        (
            "CARGO_TARGET_DIR",
            Path::new("/private/tmp/ferun-dirty-target"),
        ),
        (
            "__CARGO_TEMPORARY_BUILD_DIR_NEW_LAYOUT_OPT_OUT",
            Path::new("1"),
        ),
    ];
    let mut leaked = Vec::new();
    for (key, _) in inherited {
        // Probe one exact name and discard even that variable's value.
        let status = common::command_with_inherited("/usr/bin/printenv", &inherited)
            .arg(key)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap_or_else(|_| panic!("common env probe could not run for {key}"));
        match status.code() {
            Some(0) => leaked.push(key),
            Some(1) => {}
            _ => panic!("common env probe failed for {key}"),
        }
    }
    assert!(
        leaked.is_empty(),
        "inherited variables leaked: {}",
        leaked.join(", ")
    );
}
