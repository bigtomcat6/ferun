//! Static contract for genuine hosted command-output parser samples.
//!
//! This test only reads repository files and fixture bytes. It never runs
//! `ferun install`, `ferun seed`, `ferun maintain`, an apply operation, or a
//! scheduler. It is intentionally part of the ordinary offline suite so a new
//! parser, an edited sample, or a missing static job fails without a hosted
//! run.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const FIXTURE_ROOT: &str = "tests/fixtures/hosted-output";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(relative: &str) -> String {
    let path = repo_root().join(relative);
    fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
        .replace("\r\n", "\n")
}

fn rust_sources(root: &Path, output: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(root)
        .unwrap_or_else(|error| panic!("cannot read source directory {}: {error}", root.display()))
    {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            rust_sources(&path, output);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            output.push(path);
        }
    }
}

fn referenced_fixture_paths() -> BTreeSet<String> {
    let mut sources = Vec::new();
    rust_sources(&repo_root().join("src"), &mut sources);
    rust_sources(&repo_root().join("tests"), &mut sources);
    let marker = "tests/fixtures/hosted-output/";
    let mut referenced = BTreeSet::new();
    for path in sources {
        // This contract names the marker itself in an assertion; do not treat
        // its format string as a fixture reference.
        if path
            .file_name()
            .is_some_and(|name| name == "hosted_output_contract.rs")
        {
            continue;
        }
        let text = fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("cannot read source {}: {error}", path.display()));
        let mut rest = text.as_str();
        while let Some(index) = rest.find(marker) {
            let after = &rest[index + marker.len()..];
            let end = after
                .find('"')
                .unwrap_or_else(|| panic!("unterminated fixture path in {}", path.display()));
            referenced.insert(after[..end].to_owned());
            rest = &after[end..];
        }
    }
    referenced
}

#[test]
fn hosted_output_samples_are_unedited_genuine_captures_and_are_referenced() {
    let fixture_root = repo_root().join(FIXTURE_ROOT);
    let provenance_path = fixture_root.join("provenance.json");
    let provenance: serde_json::Value = serde_json::from_slice(
        &fs::read(&provenance_path)
            .unwrap_or_else(|error| panic!("read {}: {error}", provenance_path.display())),
    )
    .unwrap_or_else(|error| panic!("parse {}: {error}", provenance_path.display()));
    assert_eq!(
        provenance["schema"], "ferun.hosted-output-provenance/v1",
        "observed provenance:\n{provenance:#}"
    );
    let samples = provenance["samples"]
        .as_array()
        .unwrap_or_else(|| panic!("provenance has no samples array: {provenance:#}"));
    assert!(!samples.is_empty(), "provenance has no samples");

    let referenced = referenced_fixture_paths();
    let mut seen = BTreeMap::new();
    for sample in samples {
        let relative = sample["path"]
            .as_str()
            .unwrap_or_else(|| panic!("sample has no path: {sample:#}"));
        // A legacy sample names its host in the path. A named capture directory
        // (for example a G4 evidence slice) instead carries an explicit
        // macOS/Linux platform and runner below.
        assert!(
            relative.starts_with("macos-")
                || relative.starts_with("ubuntu-")
                || sample["platform"]
                    .as_str()
                    .is_some_and(|platform| platform == "macOS" || platform == "Linux"),
            "sample path must name its captured host or carry an explicit platform: {relative}"
        );
        assert!(
            sample["platform"]
                .as_str()
                .is_some_and(|platform| platform == "macOS" || platform == "Linux"),
            "sample must name its captured platform: {sample:#}"
        );
        assert!(
            !relative.contains("..") && !relative.starts_with('/'),
            "sample path must stay below the fixture root: {relative}"
        );
        let expected_capture = if sample["json_field"].is_null() {
            "github-actions-artifact"
        } else {
            "github-actions-artifact-json-field"
        };
        assert_eq!(
            sample["capture"].as_str(),
            Some(expected_capture),
            "sample capture kind changed: {sample:#}"
        );
        assert_eq!(sample["exact"].as_bool(), Some(true), "{sample:#}");
        assert!(
            sample["command"]
                .as_str()
                .is_some_and(|command| !command.trim().is_empty()),
            "sample has no exact command: {sample:#}"
        );
        assert!(
            sample["runner"]
                .as_str()
                .is_some_and(|runner| !runner.trim().is_empty()),
            "sample has no runner: {sample:#}"
        );
        assert!(
            sample["artifact"]
                .as_str()
                .is_some_and(|artifact| !artifact.trim().is_empty()),
            "sample has no artifact: {sample:#}"
        );
        assert!(
            sample["run_id"].as_u64().is_some_and(|run| run > 0),
            "sample has no GitHub run id: {sample:#}"
        );
        if let Some(extraction) = sample["extraction"].as_str() {
            assert!(
                extraction.contains("trailing newlines removed"),
                "JSON-field extraction must state what the capture did to the bytes: {sample:#}"
            );
        }

        let path = fixture_root.join(relative);
        let bytes = fs::read(&path).unwrap_or_else(|error| {
            panic!(
                "sample {} is missing at {}: {error}\nprovenance:\n{sample:#}",
                sample["id"],
                path.display()
            )
        });
        let actual = blake3::hash(&bytes).to_hex().to_string();
        assert_eq!(
            actual,
            sample["blake3"].as_str().unwrap_or_default(),
            "sample {} was edited or replaced; observed bytes:\n{}",
            sample["id"],
            String::from_utf8_lossy(&bytes)
        );
        assert!(
            referenced.contains(relative),
            "sample {} is not referenced by a source test; add the genuine sample test or remove the fixture\nobserved referenced paths: {referenced:?}",
            sample["id"]
        );
        assert!(
            seen.insert(relative.to_owned(), ()).is_none(),
            "duplicate sample path in provenance: {relative}"
        );
    }
    for relative in &referenced {
        assert!(
            seen.contains_key(relative),
            "source test references {relative}, but provenance.json does not describe it"
        );
    }

    for entry in fs::read_dir(&fixture_root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            let mut files = Vec::new();
            for nested in fs::read_dir(&path).unwrap() {
                let nested = nested.unwrap().path();
                if nested.is_file() {
                    files.push(nested);
                }
            }
            for file in files {
                let relative = file
                    .strip_prefix(&fixture_root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                assert!(
                    seen.contains_key(&relative),
                    "sample file {relative} is not described by provenance.json"
                );
            }
        }
    }

    // The fixture has to be consumed by the parser's own test source. This is
    // deliberately a fixed registry: adding a parser without a genuine sample
    // or changing one of these tests without a capture must fail loudly.
    for (source, fixture) in [
        ("src/install/hook_runner.rs", "macos-26.6.1/df-kp-apfs.txt"),
        (
            "src/install/scheduler/systemd_user.rs",
            "ubuntu-26.04/systemctl-user-show.txt",
        ),
        (
            "src/install/scheduler/systemd_user.rs",
            "ubuntu-26.04/systemctl-user-show-basic-target.txt",
        ),
        (
            "src/install/scheduler/systemd_user.rs",
            "ubuntu-26.04/systemctl-user-unit-path.txt",
        ),
        ("src/cargo_scope.rs", "macos-26.6.1/cargo-metadata.json"),
        ("src/cargo_scope.rs", "macos-26.6.1/cargo-version.txt"),
        ("src/cargo_scope.rs", "macos-26.6.1/rustc-vV.txt"),
        (
            "src/seed/rustup_proxy.rs",
            "macos-26.6.1/rustup-which-cargo.txt",
        ),
        (
            "src/seed/member_trial.rs",
            "macos-26.6.1/cargo-metadata.json",
        ),
        ("src/seed/member_trial.rs", "macos-26.6.1/cargo-version.txt"),
        ("src/seed/entry.rs", "macos-26.6.1/cargo-metadata.json"),
        (
            "tests/build_space_manager.rs",
            "macos-26.6.1/cargo-version.txt",
        ),
        (
            "tests/build_space_manager.rs",
            "macos-26.6.1/cargo-build-messages.jsonl",
        ),
        (
            "tests/hosted_gc_loose.rs",
            "macos-26.6.1/fixture-gc-loose.stderr.log",
        ),
        (
            "src/cargo_scope.rs",
            "g4-rustc-groups-48562648260/rustc-vV-1.100.0.txt",
        ),
        (
            "src/cargo_scope.rs",
            "g4-rustc-groups-48562648260/rustc-vV-1.100.1.txt",
        ),
        (
            "src/cargo_scope.rs",
            "g4-rustc-groups-48562648260/rustc-vV-1.99.0.txt",
        ),
        (
            "src/gc.rs",
            "g4-rustc-groups-48562648260/fingerprint-old-debug-bin-probe.json",
        ),
        (
            "src/gc.rs",
            "g4-rustc-groups-48562648260/fingerprint-new-debug-lib-probe.json",
        ),
        (
            "src/gc.rs",
            "g4-rustc-groups-48562648260/fingerprint-legacy-1.99.0-bin-probe.json",
        ),
    ] {
        let text = read(source);
        assert!(
            text.contains(&format!("{FIXTURE_ROOT}/{fixture}")),
            "{source} must load the genuine hosted sample {fixture}"
        );
        assert!(
            text.contains("observed"),
            "{source} must print observed output when a sample comparison fails"
        );
    }
}

#[test]
fn static_job_and_agents_rule_cover_the_parser_contract() {
    let workflow = read(".github/workflows/verify.yml");
    for required in [
        "static-output-fixtures:",
        "name: static-output-fixtures",
        "static-output-parsers-macos:",
        "run-hosted-output-parser-tests.sh",
        "for script in .github/scripts/*.sh; do",
        "static-output-parsers-macos",
    ] {
        assert!(
            workflow.contains(required),
            "verify.yml is missing static parser coverage marker {required:?}"
        );
    }
    assert!(
        workflow.contains("github.event_name == 'pull_request'"),
        "static parser job must run on pull requests"
    );
    assert!(
        workflow.contains("mergespan/queue/"),
        "static parser job must run on MergeSpan candidates"
    );
    assert!(
        !workflow.contains("pull_request_target") && !workflow.contains("secrets."),
        "static parser job must not add a pull_request_target or secret surface"
    );

    let attributes = read(".gitattributes");
    assert!(
        attributes.contains("tests/fixtures/hosted-output/** -text"),
        ".gitattributes must disable text/EOL conversion for hosted-output fixtures"
    );

    let capture = read(".github/workflows/hosted-output-capture.yml");
    for required in [
        "hosted-output-capture",
        "feat/v0.1-compression-parity",
        "capture-hosted-output-linux.sh",
        "workflow_dispatch:",
        "contents: read",
    ] {
        assert!(
            capture.contains(required),
            "hosted capture workflow is missing {required:?}"
        );
    }
    let capture_code: String = capture
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !capture_code.contains("pull_request_target") && !capture_code.contains("secrets."),
        "hosted capture workflow must stay read-only and secret-free"
    );
    for line in capture.lines() {
        if let Some(rest) = line.trim_start().strip_prefix("uses: ") {
            let revision = rest
                .split_once('@')
                .unwrap_or_else(|| panic!("capture action is not pinned: {line}"))
                .1
                .split_whitespace()
                .next()
                .unwrap_or_default();
            assert_eq!(
                revision.len(),
                40,
                "capture action must use a full commit SHA: {line}"
            );
        }
    }

    let agents = read("AGENTS.md");
    for required in [
        "genuine sample",
        "tests/fixtures/hosted-output/",
        "observed output",
        "static-output-fixtures",
        "hosted sample collector",
    ] {
        assert!(
            agents.contains(required),
            "AGENTS.md is missing parser rule marker {required:?}"
        );
    }
}
