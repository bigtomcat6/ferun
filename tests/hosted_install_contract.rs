//! Static and inert-path checks for the new hosted install validation.
//!
//! This test reads only the new workflow/scripts. It never runs `ferun
//! install`, `ferun maintain`, a scheduler command, or an apply operation. The
//! only child process it may start is the Linux script's `--check` mode, which
//! is explicitly inert and writes a `check` result.
//!
//! These checks keep the new workflow from becoming an accidental branch
//! widening or push broadening, an unpinned action consumer, a
//! secret/pull_request_target surface, or a direct `maintain` substitute.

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
    read(".github/workflows/hosted-install.yml")
}

fn linux_script() -> String {
    read(".github/scripts/hosted-install-linux.sh")
}

fn windows_script() -> String {
    read(".github/scripts/hosted-install-windows.ps1")
}

fn assert_no_direct_scheduler_substitute(name: &str, text: &str) {
    for forbidden in [
        "\"$FERUN_HOSTED_BIN\" maintain",
        "\"$ferun\" maintain",
        "\"$FERUN_HOSTED_BIN\" gc",
        "\"$FERUN_HOSTED_BIN\" dedupe",
        "& $env:FERUN_HOSTED_BIN maintain",
        "& $ferun maintain",
        "& $ferun gc",
        "& $ferun dedupe",
    ] {
        assert!(
            !text.contains(forbidden),
            "{name} must not invoke {forbidden:?}; only the registered scheduler may run it"
        );
    }
}

/// Split the first whitespace-delimited token off a line.
fn split_first_token(text: &str) -> Option<(&str, &str)> {
    let text = text.trim_start();
    if text.is_empty() {
        return None;
    }
    let end = text.find(char::is_whitespace).unwrap_or(text.len());
    Some((&text[..end], &text[end..]))
}

/// True only when `sudo` is the command being executed on this line, ignoring
/// leading shell control words. A `sudo` that appears only inside a comment or
/// a quoted diagnostic message is not treated as an invocation.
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

/// The only elevated operations the user expressly authorized are the two
/// non-interactive linger calls against the verified hosted account.
const AUTHORIZED_LINGER_ENABLE: &str = "sudo -n loginctl enable-linger \"$ACTUAL_USER\"";
const AUTHORIZED_LINGER_DISABLE: &str = "sudo -n loginctl disable-linger \"$ACTUAL_USER\"";

fn assert_only_authorized_sudo(name: &str, text: &str) {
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
            panic!(
                "{name} may run sudo only for the authorized non-interactive linger calls, got: {trimmed}"
            );
        }
    }
    assert_eq!(
        total, 2,
        "{name} must use sudo only for the two expressly authorized linger calls"
    );
    assert_eq!(
        enable, 1,
        "{name} must enable lingering for the verified actual user"
    );
    assert_eq!(
        disable, 1,
        "{name} must restore the original linger setting"
    );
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
    assert!(uses >= 4, "expected pinned checkout and upload actions");
}

#[test]
fn workflow_activates_for_dispatch_owned_pull_requests_and_merged_main() {
    let text = workflow();
    assert!(
        text.contains("\n  push:"),
        "the merged main commit must be validated after merge"
    );
    let push = text
        .split("\n  push:")
        .nth(1)
        .expect("the main push trigger must be present");
    let push = push.split("\npermissions:").next().unwrap_or(push);
    assert!(
        push.contains("branches:") && push.contains("- main"),
        "the push trigger must be limited to the merged main branch: {push}"
    );
    assert!(
        !push.contains('*'),
        "the push trigger must not be a wildcard: {push}"
    );
    assert_eq!(
        text.matches("branches:").count(),
        2,
        "the pull_request filter and the merged-main push filter are the only branch filters"
    );
    assert!(!text.contains("pull_request_target"));
    assert!(!text.contains("secrets."));
    assert!(!text.contains("vars."));
    assert!(!text.contains("self-hosted"));
    assert!(text.contains("workflow_dispatch:"));
    assert!(text.contains("permissions:"));
    assert!(text.contains("contents: read"));
    assert_uses_are_sha_pinned(&text);
}

#[test]
fn workflow_runs_both_jobs_on_the_current_pull_request_head() {
    let text = workflow();
    assert!(
        text.contains("      - synchronize"),
        "a new or advanced pull-request head must trigger the jobs"
    );
    assert!(
        !text.contains("github.event.pull_request.head.ref =="),
        "the workflow must not pin the old feature branch; every same-repository head is eligible"
    );
    assert!(
        !text.contains("refs/heads/feat/v0.1-compression-parity"),
        "the old feature branch must not remain a trigger condition"
    );
    assert!(
        !text.contains("github.event.pull_request.draft"),
        "draft coverage must not be skipped and reported as a pass"
    );
    assert!(text.contains("github.repository == 'bigtomcat6/ferun'"));
    assert!(text.contains("github.event.inputs.confirm == 'yes'"));
    assert!(text.contains("github.event.pull_request.head.repo.full_name == github.repository"));
    assert!(text.contains("github.event_name == 'push'"));
    assert!(text.contains("github.ref == 'refs/heads/main'"));
    assert_eq!(
        text.matches("github.event.pull_request.head.repo.full_name == github.repository")
            .count(),
        2,
        "both hosted cells must accept the current same-repository pull-request head"
    );
    assert_eq!(
        text.matches("github.event_name == 'push'").count(),
        2,
        "both hosted cells must run on the merged main commit"
    );
    assert!(text.contains("actions/upload-artifact@"));
    assert!(text.contains("if-no-files-found: warn"));
    assert!(text.contains("path: hosted-artifacts/linux"));
    assert!(text.contains("path: hosted-artifacts/windows"));
    assert!(
        text.matches("if: always()").count() >= 4,
        "both result summaries and both artifact uploads must run on pass and fail"
    );
    assert_eq!(text.matches("name: Upload artifacts").count(), 2);
    assert_eq!(
        text.matches("name: Upload artifacts\n        if: always()")
            .count(),
        2,
        "each upload step must run with if: always()"
    );
    assert!(text.contains("name: hosted-install-linux"));
    assert!(text.contains("name: hosted-install-windows"));
}

#[test]
fn scripts_use_native_triggers_and_record_non_pass_honestly() {
    let linux = linux_script();
    let windows = windows_script();
    for (name, text) in [("linux", &linux), ("windows", &windows)] {
        assert!(
            text.contains("non-pass") || text.contains("NonPass"),
            "{name} must have an explicit non-pass outcome"
        );
        assert!(
            text.contains("GITHUB_ACTIONS"),
            "{name} must refuse a non-hosted run"
        );
        assert!(
            text.contains("uninstall"),
            "{name} must exercise product uninstall"
        );
        assert!(
            text.to_ascii_lowercase().contains("restor"),
            "{name} must verify pre-install restoration"
        );
        assert!(
            text.to_ascii_lowercase().contains("partial"),
            "{name} must handle the partial-install case"
        );
        assert_no_direct_scheduler_substitute(name, text);
    }
    assert!(linux.contains("systemctl --user start"));
    assert!(windows.contains("schtasks.exe /Run"));
    assert!(
        !linux.contains("unvalidated_native_scheduler"),
        "the default Linux backend must register the timer, not report a typed refusal"
    );
    assert!(windows.contains("unvalidated_native_scheduler"));
    assert!(windows.contains(
        "native Task Scheduler ownership and ancestor trust are deferred to a later version"
    ));
    assert!(windows.contains("presenceAfterRefusal"));
    assert!(windows.contains("PSIsContainer") && windows.contains("-Recurse -Force"));
    assert!(windows.contains("<LogonType>InteractiveToken</LogonType>"));
    assert!(windows.contains("<RunLevel>LeastPrivilege</RunLevel>"));

    // The Linux install and uninstall must use the verified passwd account HOME
    // so the receipt unit path agrees with the live manager UnitPath, while the
    // harness keeps Cargo, Git, XDG config/state, and the fixture isolated.
    assert!(linux.contains("getent passwd"));
    assert!(linux.contains("ACCOUNT_HOME"));
    assert!(linux.contains("SCHEDULER_DIR=\"$ACCOUNT_HOME/.config/systemd/user\""));
    assert!(linux.contains("verify_live_unit_path"));
    assert!(linux.contains("HOME=\"$ACCOUNT_HOME\" \"$FERUN_HOSTED_BIN\" install"));
    assert!(linux.contains("HOME=\"$ACCOUNT_HOME\" \"$FERUN_HOSTED_BIN\" uninstall"));
    assert!(
        !linux.contains("SCHEDULER_DIR=\"$HOME_DIR/.config/systemd/user\""),
        "the scheduler directory must not be derived from the harness's isolated HOME"
    );
    assert!(
        !linux.contains("SERVICE_NAME='ferun-maintenance.service'")
            && !linux.contains("TIMER_NAME='ferun-maintenance.timer'"),
        "the fixed pre-validation unit names must not substitute for the reported receipt units"
    );
    assert!(
        linux.contains("scheduler.get(\"files\")"),
        "the Linux harness must consume the exact receipt-owned scheduler files"
    );
    for evidence in [
        "\"definition_dir\"",
        "\"service_unit\"",
        "\"timer_unit\"",
        "\"enable_link\"",
        "\"exact_absent\"",
    ] {
        assert!(
            linux.contains(evidence),
            "the Linux result.json must record {evidence}"
        );
    }

    // Windows accepts only the exact deferred-v0.1 refusal as a pass for this
    // release, including its exact exit code, and only after proving no task or
    // owned file was created.
    assert!(windows.contains("$script:InstallExit -ne 1"));
    assert!(windows.contains("deferred-v0.1"));
    assert!(windows.contains("$expectedReason"));
    assert!(windows.contains(
        "[string]::Equals($script:InstallReason, $expectedReason, [System.StringComparison]::Ordinal)"
    ));
    assert!(windows.contains("deferred_v0_1"));
    assert!(windows.contains("Finish 'pass' 0"));

    // Elevated access is limited to the two non-interactive linger calls the
    // user expressly authorized for the verified hosted account; nothing that
    // reaches a system-wide manager or elevates another command is allowed.
    for forbidden in [
        "systemctl --system",
        "schtasks.exe /RU SYSTEM",
        "/RL HIGHEST",
    ] {
        assert!(
            !linux.contains(forbidden) && !windows.contains(forbidden),
            "system-wide privilege marker must be absent: {forbidden}"
        );
    }
    assert!(
        !windows.contains("sudo"),
        "the Windows harness must never invoke sudo"
    );
    assert_only_authorized_sudo("linux", &linux);

    // Keep the nonproduction, verified-user, query, and exact-cleanup
    // invariants that surround that access.
    assert!(linux.contains("RUNNER_ENVIRONMENT") && linux.contains("github-hosted"));
    assert!(linux.contains("id -un"));
    assert!(linux.contains("loginctl show-user"));
    assert!(linux.contains("restore_linger"));
    assert!(linux.contains("LINGER_CHANGED"));
}

#[cfg(unix)]
#[test]
fn linux_script_has_an_inert_check_path() {
    let script = repo_root().join(".github/scripts/hosted-install-linux.sh");
    assert!(script.is_file());
    let temp = tempfile::tempdir().expect("temp dir");
    let artifact = temp.path().join("artifacts");
    let output = Command::new("bash")
        .arg(&script)
        .arg("--check")
        .env("FERUN_HOSTED_ARTIFACT_DIR", &artifact)
        .env_remove("GITHUB_ACTIONS")
        .output()
        .expect("run inert Linux check");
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
    assert_eq!(result["trigger_count"], 0);
    assert_eq!(result["hook_installed"], false);
    assert_eq!(result["scheduler_registered"], false);

    // The inert path must not have produced real install/uninstall evidence.
    for forbidden in [
        "install.stdout",
        "install.stderr",
        "uninstall.stdout",
        "uninstall.stderr",
        "trigger.stdout",
    ] {
        assert!(
            !artifact.join(forbidden).exists(),
            "inert check unexpectedly produced {forbidden}"
        );
    }
}

#[test]
fn new_files_are_scoped_and_do_not_touch_existing_implementation() {
    let root = repo_root();
    for relative in [
        ".github/workflows/hosted-install.yml",
        ".github/scripts/hosted-install-linux.sh",
        ".github/scripts/hosted-install-windows.ps1",
        "tests/hosted_install_contract.rs",
    ] {
        assert!(root.join(relative).is_file(), "missing {relative}");
    }
    assert!(
        root.join("src/install/mod.rs").is_file(),
        "the existing installer must remain in place"
    );
}
