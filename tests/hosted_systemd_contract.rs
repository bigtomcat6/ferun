//! Static and inert-path checks for the prepared hosted systemd validation.
//!
//! The test never runs `ferun install`, `ferun maintain`, `systemctl`, a
//! scheduler command, or an apply operation. The only child process is the
//! script's `--check` mode, which writes a `check` result and returns.

use std::fs;
use std::path::PathBuf;
#[cfg(unix)]
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(relative: &str) -> String {
    let path = repo_root().join(relative);
    fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
        .replace("\r\n", "\n")
}

fn workflow() -> String {
    read(".github/workflows/hosted-systemd-validation.yml")
}

fn script() -> String {
    read(".github/scripts/hosted-systemd-install.sh")
}

fn split_first_token(text: &str) -> Option<(&str, &str)> {
    let text = text.trim_start();
    if text.is_empty() {
        return None;
    }
    let end = text.find(char::is_whitespace).unwrap_or(text.len());
    Some((&text[..end], &text[end..]))
}

fn line_invokes_sudo(line: &str) -> bool {
    let mut rest = line.trim_start();
    loop {
        let Some((token, tail)) = split_first_token(rest) else {
            return false;
        };
        match token {
            "if" | "!" | "then" | "else" | "elif" | "do" | "while" | "until" => {
                rest = tail.trim_start();
            }
            "sudo" => return true,
            _ => return false,
        }
    }
}

const AUTHORIZED_LINGER_ENABLE: &str = "sudo -n loginctl enable-linger \"$ACTUAL_USER\"";
const AUTHORIZED_LINGER_DISABLE: &str = "sudo -n loginctl disable-linger \"$ACTUAL_USER\"";

fn assert_only_authorized_sudo(text: &str) {
    let mut enable = 0;
    let mut disable = 0;
    let mut total = 0;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') || !line_invokes_sudo(trimmed) {
            continue;
        }
        total += 1;
        let index = trimmed
            .find("sudo ")
            .expect("a sudo command line must contain the sudo token");
        let invocation = &trimmed[index..];
        if invocation.starts_with(AUTHORIZED_LINGER_ENABLE) {
            enable += 1;
        } else if invocation.starts_with(AUTHORIZED_LINGER_DISABLE) {
            disable += 1;
        } else {
            panic!("script may run sudo only for the authorized linger calls, got: {trimmed}");
        }
    }
    assert_eq!(total, 2, "sudo must appear only for the two linger calls");
    assert_eq!(enable, 1, "must enable lingering for the verified user");
    assert_eq!(disable, 1, "must restore the original linger setting");
}

fn assert_uses_are_sha_pinned(text: &str) {
    let mut uses = 0;
    for line in text.lines() {
        let Some(rest) = line.trim_start().strip_prefix("uses: ") else {
            continue;
        };
        uses += 1;
        let Some((action, revision)) = rest.split_once('@') else {
            panic!("action is not pinned: {line}");
        };
        let revision = revision.split_whitespace().next().unwrap_or_default();
        assert_eq!(
            revision.len(),
            40,
            "action {action} must use a full 40-character commit SHA, got {revision:?}"
        );
        assert!(
            revision
                .chars()
                .all(|character| character.is_ascii_hexdigit()),
            "action {action} revision is not hexadecimal: {revision:?}"
        );
    }
    assert!(uses >= 2, "expected pinned checkout and upload actions");
}

#[test]
fn backend_feature_is_non_default_and_only_the_prepared_job_uses_it() {
    let cargo = read("Cargo.toml");
    assert!(
        cargo.contains("hosted-systemd-validation = []"),
        "the compile-time feature must exist"
    );
    assert!(
        !cargo
            .lines()
            .find(|line| line.trim_start().starts_with("default ="))
            .unwrap_or_default()
            .contains("hosted-systemd-validation"),
        "the validation feature must not be in the default feature set"
    );
    let prepared = workflow();
    assert!(prepared.contains("--features hosted-systemd-validation"));
    let existing = read(".github/workflows/hosted-install.yml");
    assert!(
        !existing.contains("--features hosted-systemd-validation"),
        "the ordinary hosted install workflow must not enable the guarded backend"
    );
    for entry in fs::read_dir(repo_root().join(".github/workflows")).unwrap() {
        let path = entry.unwrap().path();
        if path.file_name().and_then(|name| name.to_str()) == Some("hosted-systemd-validation.yml")
        {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap_or_default();
        assert!(
            !text.contains("--features hosted-systemd-validation"),
            "{} must not enable the guarded feature",
            path.display()
        );
    }
}

#[test]
fn workflow_pushes_only_the_exact_feature_branch_and_never_pull_requests() {
    let text = workflow();
    assert!(!text.contains("\n  pull_request:"));
    let push = text
        .split("  push:\n")
        .nth(1)
        .and_then(|rest| rest.split("\n  workflow_dispatch:").next())
        .expect("the temporary push trigger must exist");
    assert_eq!(
        push, "    branches:\n      - feat/v0.1-compression-parity",
        "push must be scoped to exactly the acceptance branch"
    );
    assert!(text.contains("github.event_name == 'push'"));
    assert!(text.contains("github.ref == 'refs/heads/feat/v0.1-compression-parity'"));
    assert!(!text.contains("workflow_run"));
    assert!(!text.contains("pull_request_target"));
    assert!(!text.contains("secrets."));
    assert!(!text.contains("vars."));
    assert!(!text.contains("runs-on: self-hosted"));
    assert!(text.contains("workflow_dispatch:"));
    assert!(text.contains("github.event.inputs.confirm == 'yes'"));
    assert!(text.contains("github.repository == 'bigtomcat6/ferun'"));
    assert!(text.contains("permissions:"));
    assert!(text.contains("contents: read"));
    assert!(text.contains("if: always()"));
    assert!(text.contains("path: hosted-artifacts/systemd"));
    assert!(text.contains("--locked --bin ferun --features hosted-systemd-validation"));
    assert_uses_are_sha_pinned(&text);
}

#[test]
fn script_exercises_the_real_manager_without_manual_maintenance_or_audit_fabrication() {
    let text = script();
    for forbidden in [
        "\"$FERUN_HOSTED_BIN\" maintain",
        "\"$FERUN_HOSTED_BIN\" gc",
        "\"$FERUN_HOSTED_BIN\" dedupe",
        "\"$ferun\" maintain",
        "\"$ferun\" gc",
        "\"$ferun\" dedupe",
    ] {
        assert!(
            !text.contains(forbidden),
            "the scheduler alone must run maintenance, found {forbidden:?}"
        );
    }
    for required in [
        "systemctl --user list-timers --all --full",
        "systemctl --user start \"$SERVICE_UNIT\"",
        "systemctl --user show --no-pager -p UnitPath --value",
        "verify_live_unit_path",
        "timeout --signal=TERM",
        "ferun.audit/v1",
        "timers.target.wants",
        "readlink",
        "uninstall",
        "restore_linger",
        "LINGER_CHANGED",
        "Cargo 1.91.1",
        "CARGO_INCREMENTAL=1",
        "expected-artifact-path",
        "cargo_bin\" build --offline",
        "exact uninstall absence",
    ] {
        assert!(
            text.contains(required),
            "missing required evidence: {required}"
        );
    }
    // The audit is written only by the maintenance child, never by this script.
    assert!(
        !text.contains(">\"$AUDIT_PATH\"") && !text.contains(">>\"$AUDIT_PATH\""),
        "the harness must not write the audit file itself"
    );
    assert!(text.contains("RUNNER_ENVIRONMENT") && text.contains("github-hosted"));
    assert!(!text.contains("systemd-analyze"));
    assert!(text.contains("id -un"));
    assert!(text.contains("loginctl show-user"));
    assert_only_authorized_sudo(&text);
    for forbidden in ["systemctl --system", "SUDO_USER", "/RL HIGHEST"] {
        assert!(
            !text.contains(forbidden),
            "unexpected privilege marker {forbidden}"
        );
    }
}

#[cfg(unix)]
#[test]
fn linux_script_has_an_inert_check_path() {
    let path = repo_root().join(".github/scripts/hosted-systemd-install.sh");
    assert!(path.is_file());
    let temp = tempfile::tempdir().expect("temp dir");
    let artifact = temp.path().join("artifacts");
    let output = Command::new("bash")
        .arg(&path)
        .arg("--check")
        .env("FERUN_HOSTED_ARTIFACT_DIR", &artifact)
        .env_remove("GITHUB_ACTIONS")
        .output()
        .expect("run inert systemd check");
    assert!(
        output.status.success(),
        "inert check failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("inert"), "stdout: {stdout}");

    let result_path = artifact.join("result.json");
    let result: serde_json::Value =
        serde_json::from_slice(&fs::read(&result_path).expect("result.json")).expect("valid JSON");
    assert_eq!(result["status"], "check");
    assert_eq!(result["scheduler_registered"], false);
    assert_eq!(result["trigger_status"], "");
    assert_eq!(result["audit_records"], 0);
    for forbidden in [
        "install.stdout",
        "install.stderr",
        "uninstall.stdout",
        "trigger.stdout",
        "audit.jsonl",
    ] {
        assert!(
            !artifact.join(forbidden).exists(),
            "inert check unexpectedly produced {forbidden}"
        );
    }
}

#[test]
fn prepared_files_do_not_change_existing_trust_stubs() {
    for relative in [
        "src/install/inputs/trust.rs",
        "src/install/inputs.rs",
        "src/install/scheduler/launchd.rs",
        "tests/install_launchd_evidence.rs",
    ] {
        assert!(
            repo_root().join(relative).is_file(),
            "existing implementation file is missing: {relative}"
        );
    }
    let workflow_text = workflow();
    assert!(!workflow_text.contains("inputs/trust.rs"));
    assert!(!script().contains("inputs/trust.rs"));
}
