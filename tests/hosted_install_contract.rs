//! Static and inert-path checks for the new hosted install validation.
//!
//! This test reads only the new workflow/scripts. It never runs `ferun
//! install`, `ferun maintain`, a scheduler command, or an apply operation. The
//! shell tests run only its explicitly inert `--check` mode or isolated
//! helper functions with temporary paths and no user-manager access.
//!
//! These checks keep the new workflow from becoming an accidental branch
//! widening or push broadening, an unpinned action consumer, a
//! secret/pull_request_target surface, or a direct `maintain` substitute.

mod common;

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
    assert_eq!(
        text.matches("rustup toolchain install 1.91.1").count(),
        1,
        "the Linux job must build the real legacy Cargo fixture with Cargo 1.91.1"
    );
    assert!(text.contains("FERUN_HOSTED_LEGACY_CARGO=%s"));
    assert!(text.contains("FERUN_HOSTED_LEGACY_RUSTC=%s"));
    assert!(text.contains("cargo 1.91.1 "));
    assert_eq!(
        text.matches("- name: Build ferun").count(),
        2,
        "both platform cells still build the ordinary binary"
    );
}

#[test]
fn scripts_prove_native_contracts_without_direct_maintenance() {
    let linux = linux_script();
    let windows = windows_script();
    for (name, text) in [("linux", &linux), ("windows", &windows)] {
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
        assert_no_direct_scheduler_substitute(name, text);
    }
    assert!(linux.contains("non-pass"));
    assert!(linux.contains("partial"));
    assert!(linux.contains("systemctl --user start"));
    assert!(
        !windows.contains("schtasks.exe /Run"),
        "Windows has no trigger path for this deferred release"
    );
    assert!(
        !windows.contains("schtasks.exe /Delete"),
        "Windows must never optimistically delete a task"
    );
    assert!(
        !linux.contains("unvalidated_native_scheduler"),
        "the default Linux backend must register the timer, not report a typed refusal"
    );
    assert!(windows.contains(
        "native Task Scheduler ownership and ancestor trust are deferred to a later version"
    ));
    assert!(windows.contains("presenceAfterRefusal"));
    assert!(windows.contains("PSIsContainer"));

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
        "\"cleanup_uninstall_exit\"",
        "\"cleanup_uninstall_removed\"",
        "\"harness_cleanup\"",
        "\"audit_records\"",
    ] {
        assert!(
            linux.contains(evidence),
            "the Linux result.json must record {evidence}"
        );
    }

    // Every post-install failure must be able to clean up through the product's
    // own uninstall bound to this run's isolated receipt, never a guessed name.
    assert!(linux.contains("CLEANUP_ARMED='true'"));
    assert!(linux.contains("cleanup_product_uninstall"));
    assert!(linux.contains("RECEIPT_PATH=\"$STATE_DIR/install-receipt.json\""));
    assert!(linux.contains("no install receipt owned by this run is present"));
    assert!(linux.contains("the product uninstall was already attempted"));
    assert!(linux.contains("if [[ \"$status\" != pass ]]"));
    assert!(linux.contains("cleanup_product_uninstall\n  fi"));

    // Presence must distinguish a missing directory from an empty one, and the
    // only directory cleanup outside the product is exact rmdir of scaffolding
    // this run created while it is still empty.
    assert!(linux.contains("printf 'absent\\t.\\n'"));
    assert!(linux.contains("printf 'dir\\t.\\n'"));
    assert!(linux.contains("-type d -o -type f -o -type l"));
    assert!(linux.contains("HARNESS_CREATED_DIRS"));
    assert!(linux.contains("cleanup_harness_scaffolding"));
    assert!(linux.contains("os.rmdir(path.name, dir_fd=parent)"));
    assert!(linux.contains("retained-nonempty"));
    assert!(linux.contains("prepare_harness_scaffolding"));

    // The live manager must run the exact binary and argument vector, and the
    // scheduled child must produce a fresh positive audit record for the real
    // aged legacy Cargo artifact from the isolated new invocation.
    assert!(linux.contains("-p ExecStart --value"));
    assert!(linux.contains("argv[]="));
    assert!(linux.contains("FERUN_HOSTED_LEGACY_CARGO"));
    assert!(linux.contains("CARGO_INCREMENTAL=1"));
    assert!(linux.contains("expected-artifact-path"));
    assert!(linux.contains("ferun.audit/v1"));
    assert!(linux.contains("timeout --signal=TERM"));
    assert!(linux.contains("--cargo \"$LEGACY_CARGO\""));
    assert!(
        !linux.contains(">\"$AUDIT_PATH\"") && !linux.contains(">>\"$AUDIT_PATH\""),
        "the harness must not write the audit file itself"
    );

    // Windows accepts only the exact deferred-v0.1 refusal as a pass for this
    // release, including its exact exit code, and only after proving no task or
    // owned file was created. A native success is always a failure and any
    // cleanup requires this run's isolated receipt.
    assert!(windows.contains("$script:InstallExit -ne 1"));
    assert!(windows.contains("deferred-v0.1"));
    assert!(windows.contains("$expectedReason"));
    assert!(windows.contains(
        "[string]::Equals($script:InstallReason, $expectedReason, [System.StringComparison]::Ordinal)"
    ));
    assert!(windows.contains("deferred_v0_1"));
    assert!(windows.contains("install unexpectedly succeeded with exit code 0"));
    assert!(windows.contains("Invoke-ProvenCleanup"));
    assert!(windows.contains("no install receipt owned by this run is present"));
    assert!(windows.contains("$script:UninstallAttempted"));
    assert!(
        !windows.contains("Remove-Item -LiteralPath $script:Root"),
        "Windows must not recursively delete the isolated evidence root"
    );
    assert!(windows.contains("Join-Path $stateDir 'install-receipt.json'"));
    assert_eq!(
        windows.matches("Finish 'pass' 0").count(),
        1,
        "Windows must have exactly one passing outcome: the exact deferred refusal"
    );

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
    assert_eq!(result["audit_records"], 0);
    assert_eq!(result["cleanup_uninstall_exit"], "");
    assert_eq!(result["cleanup_uninstall_removed"], false);
    assert_eq!(result["harness_cleanup"], "");

    // The inert path must not have produced real install/uninstall evidence.
    for forbidden in [
        "install.stdout",
        "install.stderr",
        "uninstall.stdout",
        "uninstall.stderr",
        "trigger.stdout",
        "audit.jsonl",
    ] {
        assert!(
            !artifact.join(forbidden).exists(),
            "inert check unexpectedly produced {forbidden}"
        );
    }
}

#[cfg(unix)]
fn linux_helper(source: &str, name: &str) -> Option<String> {
    let signature = format!("{name}() {{\n");
    let (_, body) = source.split_once(&format!("\n{signature}"))?;
    let (body, _) = body.split_once("\n}\n")?;
    Some(format!("{signature}{body}\n}}\n"))
}

#[cfg(unix)]
#[test]
fn linux_scaffold_cleanup_removes_only_the_created_directory_identities() {
    let source = linux_script();
    let helpers: String = [
        "scaffold_dir",
        "prepare_harness_scaffolding",
        "cleanup_harness_scaffolding",
        "verify_restoration",
    ]
    .into_iter()
    .map(|name| linux_helper(&source, name).unwrap())
    .collect();
    let script = format!(
        r#"set -euo pipefail
HARNESS_CREATED_DIRS=()
HARNESS_CLEANUP=''
HARNESS_SCAFFOLD_DRIFT=false
ACTUAL_UID=$(id -u)
STATE_DIR="$1/state"
ACCOUNT_HOME="$1/home"
SCHEDULER_DIR="$ACCOUNT_HOME/.config/systemd/user"
SYSTEMD_WANTS_DIR=timers.target.wants
ARTIFACT_DIR="$1"
SERVICE_NAME=fixture.service
TIMER_NAME=fixture.timer
ENABLE_LINK="$1/absent"
log() {{ :; }}
fail() {{ printf '%s\n' "$*" >&2; exit 1; }}
manifest_now() {{ :; }}
state_matches_pre() {{ return 0; }}
query_task_absence() {{ TASK_ABSENT=true; }}
systemctl() {{ :; }}
{helpers}
parent="$ACCOUNT_HOME/.config/systemd"
leaf="$SCHEDULER_DIR/$SYSTEMD_WANTS_DIR"
mkdir -p "$parent"
prepare_harness_scaffolding
[[ -d "$leaf" ]]
case "$2" in
  parent-symlink)
    mv "$parent" "$1/original"
    mkdir -p "$1/unrelated/user/$SYSTEMD_WANTS_DIR"
    ln -s "$1/unrelated" "$parent" ;;
  leaf-symlink)
    mv "$leaf" "$1/original"
    mkdir "$1/unrelated"
    ln -s "$1/unrelated" "$leaf" ;;
  leaf-directory)
    mv "$leaf" "$1/original"
    mkdir "$leaf" ;;
esac
trap 'printf "%s\n" "$HARNESS_CLEANUP"' EXIT
verify_restoration
[[ "$RESTORATION" == exact ]]"#
    );
    for (drift, retained) in [
        ("parent-symlink", "unrelated/user/timers.target.wants"),
        ("leaf-symlink", "unrelated"),
        (
            "leaf-directory",
            "home/.config/systemd/user/timers.target.wants",
        ),
        ("none", "home/.config/systemd"),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let cleaned = common::command("bash")
            .args([
                "-c",
                &script,
                "scaffold-test",
                root.to_str().unwrap(),
                drift,
            ])
            .env_remove("BASH_ENV")
            .output()
            .unwrap();
        assert!(root.join(retained).is_dir(), "{drift}: {cleaned:?}");
        if drift == "none" {
            assert!(cleaned.status.success(), "{cleaned:?}");
            assert!(!root.join("home/.config/systemd/user").exists());
        } else {
            assert!(!cleaned.status.success(), "{drift}: {cleaned:?}");
            assert!(
                String::from_utf8_lossy(&cleaned.stdout).contains("drift:"),
                "{drift}: {cleaned:?}"
            );
        }
        assert!(!root.join("state").exists());
    }
}

#[cfg(unix)]
#[test]
fn linux_live_exec_start_rejects_a_second_command_after_the_exact_first_one() {
    let helper = linux_helper(&linux_script(), "verify_live_exec_start").unwrap();
    let script = format!(
        r#"{helper}
FERUN_HOSTED_BIN=/fixture/ferun
SERVICE_NAME=fixture.service
ROOT=/fixture
systemctl() {{
  [[ "$*" == '--user show fixture.service -p ExecStart --value' ]] || return 2
  printf '%s\n' "$EXEC_START_TEST"
}}
verify_live_exec_start"#
    );
    // Adversarial input for the validator only; not captured scheduler evidence.
    let first = "{ path=/fixture/ferun ; argv[]=/fixture/ferun maintain --inputs /fixture/inputs.json ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0 }";
    let second = "{ path=/fixture/other ; argv[]=/fixture/other ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0 }";
    for (input, accepted) in [
        (first.to_owned(), true),
        (format!("{first}\n{second}"), false),
    ] {
        let output = common::command("bash")
            .args(["-c", &script])
            .env("EXEC_START_TEST", &input)
            .env_remove("BASH_ENV")
            .output()
            .unwrap();
        assert_eq!(output.status.success(), accepted, "{input:?}: {output:?}");
    }
}

#[test]
fn linux_audit_baseline_is_taken_with_the_timer_stopped_before_the_only_native_start() {
    let source = linux_script();
    let mut remaining = source.as_str();
    for step in [
        "if timer_is_registered_and_hourly",
        "systemctl --user stop \"$TIMER_NAME\"",
        "[[ \"$TIMER_STATE\" == inactive && \"$SERVICE_STATE\" == inactive && \"$SERVICE_JOB\" == Job= ]]",
        "[[ ! -e \"$AUDIT_PATH\" && ! -L \"$AUDIT_PATH\" ]]",
        "BEFORE_INVOCATION=",
        "systemctl --user start \"$SERVICE_NAME\"",
        "\"$AFTER_INVOCATION\" != \"$BEFORE_INVOCATION\"",
        "cp \"$AUDIT_PATH\" \"$ARTIFACT_DIR/audit.jsonl\"",
    ] {
        remaining = remaining
            .split_once(step)
            .unwrap_or_else(|| panic!("missing or out-of-order isolated trigger step: {step}"))
            .1;
    }
    assert_eq!(source.matches("systemctl --user start").count(), 1);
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
