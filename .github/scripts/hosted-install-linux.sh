#!/usr/bin/env bash
# Explicit hosted validation for a real, user-level Ferun install lifecycle on
# Linux.
#
# This script is intentionally for an approved GitHub-hosted verification run,
# not for a developer workstation. It refuses to execute the lifecycle unless
# GITHUB_ACTIONS=true, it is running on Linux, and it is not root. A `--check`
# invocation is inert: it validates only local command availability and prints
# the planned phases; it never runs `ferun install`, `ferun maintain`, a
# scheduler command, or any `--apply` operation.
#
# The lifecycle under test is:
#   real ferun install -> query the registered user/hourly timer ->
#   trigger that registered timer exactly once -> verify the scheduler actually
#   completed the unit -> ferun uninstall -> verify the timer disappeared and
#   the pre-install hook, Cargo config, Git config, state directory, and
#   scheduler definition directory were restored exactly.
#
# The scheduled command is the product's fixed `ferun maintain` contract. This
# script never invokes `ferun maintain`, `ferun gc`, or `ferun dedupe` directly:
# the only trigger is the native systemd user manager.
#
# Current product behavior is fail-closed on Linux: `SystemScheduler` refuses
# any live non-macOS registration before the installer mutates disk. That exact
# refusal is recorded as `non-pass`, with `hook_installed=false` and
# `profile_installed=false`. If a future partial scheduler implementation
# installs the hook/profile but cannot register the timer, the script asserts
# those partial artifacts, then requires `ferun uninstall` to restore the
# pre-install bytes exactly, and still records `non-pass`. A full lifecycle is
# reported as `pass` only after the native timer is observed loaded and hourly,
# one native start produced a successful invocation, uninstall removed the
# timer and owned files, and the pre-install state was restored byte-for-byte.
#
# Required environment for a real run:
#   GITHUB_ACTIONS=true
#   RUNNER_TEMP=<hosted runner temp>
#   FERUN_HOSTED_BIN=<absolute built ferun binary>
# Optional:
#   FERUN_HOSTED_ARTIFACT_DIR=<artifact directory>
#   FERUN_HOSTED_CARGO=<absolute Cargo binary>
#
# Product seam (not changed here): a platform-only scheduler implementation in
# a new src/install/scheduler/systemd_user.rs, plus the mac-owned dispatcher
# match in src/install/scheduler.rs. This validation consumes only the public
# install/uninstall contract and the native user manager.
#
# Exit codes:
#   0  pass (full lifecycle proven)
#   1  harness/product failure that contradicts the expected contract
#   2  environment or usage refusal
#   3  non-pass: the product refused or a required capability is unavailable
#
# All outcomes write result.json under the artifact directory. The workflow
# uploads it with `if: always()` so failures are as visible as passes.
set -euo pipefail
IFS=$'\n\t'

readonly SCHEMA='ferun.hosted-install-result/v1'
readonly PLATFORM='linux'
readonly SERVICE_NAME='ferun-maintenance.service'
readonly TIMER_NAME='ferun-maintenance.timer'

MODE="${1:-run}"
case "$MODE" in
  run | --run) MODE=run ;;
  check | --check) MODE=check ;;
  *)
    printf 'usage: %s [run|--check]\n' "$0" >&2
    exit 2
    ;;
esac

PHASE='startup'
RESULT_FILE=''
ARTIFACT_DIR=''
INSTALL_EXIT=''
INSTALL_REASON=''
HOOK_INSTALLED='false'
PROFILE_INSTALLED='false'
SCHEDULER_REGISTERED='false'
TRIGGER_COUNT='0'
COMPLETION='not-attempted'
UNINSTALL_EXIT=''
UNINSTALL_REMOVED='false'
RESTORATION='not-checked'
TASK_ABSENT='not-checked'
CLEANUP_FALLBACK='false'
DOMAIN_READY='false'
DOMAIN_REASON=''
MANAGER_PID=''
DBUS_PID=''
PRE_HOOK_TREE=''
PRE_CARGO_HASH=''
PRE_STATE_TREE=''
PRE_SCHED_TREE=''
PRE_GITCONFIG_HASH=''
PRE_HOOKS_PATH=''

log() {
  printf '%s\n' "$*"
}

json_escape() {
  python3 -c 'import json, sys; print(json.dumps(sys.argv[1]))' "$1"
}

init_artifacts() {
  if [[ -n "${FERUN_HOSTED_ARTIFACT_DIR:-}" ]]; then
    ARTIFACT_DIR="$FERUN_HOSTED_ARTIFACT_DIR"
  else
    ARTIFACT_DIR="${GITHUB_WORKSPACE:-$PWD}/hosted-artifacts/linux"
  fi
  mkdir -p "$ARTIFACT_DIR"
  RESULT_FILE="$ARTIFACT_DIR/result.json"
}

write_result() {
  local status="$1"
  local reason="$2"
  [[ -n "$RESULT_FILE" ]] || return 0
  cat >"$RESULT_FILE" <<EOF
{
  "schema": "$SCHEMA",
  "platform": "$PLATFORM",
  "status": $(json_escape "$status"),
  "reason": $(json_escape "$reason"),
  "phase": $(json_escape "$PHASE"),
  "install_exit": $(json_escape "$INSTALL_EXIT"),
  "install_reason": $(json_escape "$INSTALL_REASON"),
  "hook_installed": $HOOK_INSTALLED,
  "profile_installed": $PROFILE_INSTALLED,
  "scheduler_registered": $SCHEDULER_REGISTERED,
  "trigger_count": $TRIGGER_COUNT,
  "completion": $(json_escape "$COMPLETION"),
  "uninstall_exit": $(json_escape "$UNINSTALL_EXIT"),
  "uninstall_removed": $UNINSTALL_REMOVED,
  "restoration": $(json_escape "$RESTORATION"),
  "task_absent": $(json_escape "$TASK_ABSENT"),
  "cleanup_fallback": $CLEANUP_FALLBACK,
  "private_user_domain": $DOMAIN_READY,
  "private_user_domain_reason": $(json_escape "$DOMAIN_REASON")
}
EOF
}

finish() {
  local status="$1"
  local code="$2"
  local reason="$3"
  write_result "$status" "$reason"
  log "$status: $reason"
  exit "$code"
}

nonpass() {
  finish non-pass 3 "$1"
}

fail() {
  finish fail 1 "$1"
}

usage_fail() {
  finish fail 2 "$1"
}

# shellcheck disable=SC2329
on_exit() {
  local code=$?
  if [[ -n "$RESULT_FILE" && ! -f "$RESULT_FILE" ]]; then
    write_result fail "unexpected exit $code during phase $PHASE"
  fi
  if declare -F cleanup_private_domain >/dev/null 2>&1; then
    cleanup_private_domain
  fi
}
trap on_exit EXIT

check_only() {
  init_artifacts
  PHASE='check'
  local missing=0
  for command in bash git cargo python3; do
    if ! command -v "$command" >/dev/null 2>&1; then
      log "check: missing required command: $command"
      missing=1
    fi
  done
  if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
    log 'check: neither sha256sum nor shasum is available'
    missing=1
  fi
  if [[ "$missing" -ne 0 ]]; then
    fail "inert check: required local commands are missing"
  fi
  if [[ "$(uname -s)" == Linux ]]; then
    log "check: host is Linux; a real run would attempt the isolated lifecycle"
  else
    log "check: host is $(uname -s); inert check only, a real run will refuse"
  fi
  write_result check "inert path validation only; no install, maintain, scheduler, or --apply was executed"
  log "check: ok (inert)"
  exit 0
}

if [[ "$MODE" == check ]]; then
  check_only
fi

require_real_run_environment() {
  [[ "${GITHUB_ACTIONS:-}" == true ]] ||
    usage_fail "GITHUB_ACTIONS must be exactly true; refusing a non-hosted run"
  [[ "$(uname -s)" == Linux ]] ||
    usage_fail "this hosted validation is Linux-only, got $(uname -s)"
  [[ "$(id -u)" -ne 0 ]] ||
    usage_fail "root is refused: this validation must run with user-level privileges only"
  [[ -n "${RUNNER_TEMP:-}" ]] ||
    usage_fail "RUNNER_TEMP must be set by the hosted runner"
  [[ -n "${FERUN_HOSTED_BIN:-}" ]] ||
    usage_fail "FERUN_HOSTED_BIN must name the built ferun executable"
  [[ -x "$FERUN_HOSTED_BIN" ]] ||
    usage_fail "FERUN_HOSTED_BIN is not executable: $FERUN_HOSTED_BIN"
  local command
  for command in git python3 sha256sum realpath mktemp; do
    command -v "$command" >/dev/null 2>&1 ||
      usage_fail "required command is unavailable: $command"
  done
}

hash_file() {
  sha256sum "$1" | awk '{print $1}'
}

snapshot_tree() {
  local root="$1"
  [[ -e "$root" ]] || return 0
  find "$root" -type f -print0 2>/dev/null | sort -z |
    while IFS= read -r -d '' path; do
      printf '%s\t%s\n' "${path#"$root"/}" "$(hash_file "$path")"
    done
}

write_fixture() {
  local root="$1"
  local cargo_bin="$2"
  local worktree="$root/repo"
  local target="$worktree/target"
  local inputs="$root/inputs.json"
  local audit="$root/audit.jsonl"

  mkdir -p "$worktree/src" "$target" "$root/tmp"
  printf '[package]\nname = "ferun-hosted-fixture"\nversion = "0.1.0"\nedition = "2021"\n' \
    >"$worktree/Cargo.toml"
  printf "pub fn marker() -> &'static str { \"hosted\" }\n" >"$worktree/src/lib.rs"
  printf 'Signature: 8a477f597d28d172789f06886806bc55' >"$target/CACHEDIR.TAG"

  python3 - "$inputs" "$worktree" "$target" "$cargo_bin" "$audit" <<'PY'
import json
import sys

path, worktree, target, cargo, audit = sys.argv[1:]
document = {
    "schema": "ferun.maintenance.inputs/v1",
    "targets": [
        {
            "worktree": worktree,
            "target": target,
            "cargo": cargo,
            "audit": audit,
        }
    ],
}
with open(path, "w", encoding="utf-8", newline="\n") as handle:
    json.dump(document, handle, separators=(",", ":"))
    handle.write("\n")
PY
  chmod 600 "$inputs"
}

prepare_linux_user_domain() {
  local root="$1"
  local systemd_bin=''
  local candidate
  local bus_socket=''

  export XDG_RUNTIME_DIR="$root/run"
  mkdir -p "$XDG_RUNTIME_DIR"
  chmod 700 "$XDG_RUNTIME_DIR"

  # Never inherit the runner's session bus. All systemctl --user calls below
  # must reach the private socket created under this run's XDG_RUNTIME_DIR.
  unset DBUS_SESSION_BUS_ADDRESS
  bus_socket="$XDG_RUNTIME_DIR/bus"
  export DBUS_SESSION_BUS_ADDRESS="unix:path=$bus_socket"

  for candidate in /usr/lib/systemd/systemd /lib/systemd/systemd; do
    if [[ -x "$candidate" ]]; then
      systemd_bin="$candidate"
      break
    fi
  done
  if [[ -z "$systemd_bin" ]] && command -v systemd >/dev/null 2>&1; then
    systemd_bin="$(command -v systemd)"
  fi
  if [[ -z "$systemd_bin" ]]; then
    DOMAIN_REASON='systemd --user is not available; cannot establish an isolated user manager'
    return 0
  fi
  if ! command -v systemctl >/dev/null 2>&1; then
    DOMAIN_REASON='systemctl is not available; cannot establish an isolated user manager'
    return 0
  fi

  if command -v dbus-daemon >/dev/null 2>&1; then
    dbus-daemon --session --address="$DBUS_SESSION_BUS_ADDRESS" --nofork --nopidfile \
      >"$ARTIFACT_DIR/dbus-user.log" 2>&1 &
    DBUS_PID=$!
  fi

  "$systemd_bin" --user --log-target=console >"$ARTIFACT_DIR/systemd-user.log" 2>&1 &
  MANAGER_PID=$!
  for _ in $(seq 1 50); do
    if [[ -S "$bus_socket" ]] &&
      [[ "$(stat -c '%u' "$bus_socket" 2>/dev/null || true)" == "$(id -u)" ]] &&
      [[ "$DBUS_SESSION_BUS_ADDRESS" == "unix:path=$bus_socket" ]] &&
      systemctl --user show-environment >/dev/null 2>&1; then
      DOMAIN_READY='true'
      DOMAIN_REASON='isolated systemd --user manager is reachable through the private XDG_RUNTIME_DIR'
      return 0
    fi
    sleep 0.1
  done
  DOMAIN_REASON='could not reach a private systemd --user manager; live registration is not isolated'
  return 0
}

# Stop only a process this script spawned, after proving it is still our child
# and still the expected program. A recycled or runner-owned PID is never
# signalled.
stop_spawned_process() {
  local pid="$1"
  local expected="$2"
  [[ "$pid" =~ ^[0-9]+$ ]] || return 0
  [[ "$pid" -gt 1 ]] || return 0
  local parent command
  parent="$(ps -o ppid= -p "$pid" 2>/dev/null | tr -d ' ')" || return 0
  command="$(ps -o comm= -p "$pid" 2>/dev/null)" || return 0
  if [[ "$parent" != "$$" || "$command" != *"$expected"* ]]; then
    log "cleanup: refusing to signal PID $pid ($command, parent ${parent:-unknown}); it is not the spawned $expected"
    return 0
  fi
  kill "$pid" >/dev/null 2>&1 || true
}

cleanup_private_domain() {
  if [[ -n "$MANAGER_PID" ]]; then
    stop_spawned_process "$MANAGER_PID" systemd
  fi
  if [[ -n "$DBUS_PID" ]]; then
    stop_spawned_process "$DBUS_PID" dbus-daemon
  fi
}

scheduler_query() {
  local out="$ARTIFACT_DIR/scheduler-query.txt"
  {
    printf '=== systemctl --user show %s ===\n' "$TIMER_NAME"
    systemctl --user show "$TIMER_NAME" \
      -p LoadState -p UnitFileState -p ActiveState -p FragmentPath \
      -p NextElapseUSecRealtime -p TimersCalendar --no-pager 2>&1 || true
    printf '\n=== systemctl --user show %s ===\n' "$SERVICE_NAME"
    systemctl --user show "$SERVICE_NAME" \
      -p LoadState -p FragmentPath -p Result -p ExecMainStatus -p InvocationID \
      --no-pager 2>&1 || true
    printf '\n=== systemctl --user list-timers %s ===\n' "$TIMER_NAME"
    systemctl --user list-timers --all "$TIMER_NAME" --no-pager 2>&1 || true
  } >"$out"
}

timer_is_registered_and_hourly() {
  local timer_path="$1"
  local service_path="$2"

  [[ -f "$timer_path" && -f "$service_path" ]] || return 1
  grep -qx 'OnCalendar=hourly' "$timer_path" || return 1
  grep -qx 'WantedBy=timers.target' "$timer_path" || return 1
  grep -q '^Type=oneshot$' "$service_path" || return 1
  grep -q 'maintain' "$service_path" || return 1
  grep -q -- '--inputs' "$service_path" || return 1
  grep -qF "$FERUN_HOSTED_BIN" "$service_path" || return 1
  grep -qF "$ROOT/inputs.json" "$service_path" || return 1
  systemctl --user show "$TIMER_NAME" -p LoadState --value 2>/dev/null |
    grep -qx 'loaded' || return 1
  systemctl --user show "$TIMER_NAME" -p ActiveState --value 2>/dev/null |
    grep -qx 'active' || return 1
  local fragment
  fragment="$(systemctl --user show "$TIMER_NAME" -p FragmentPath --value 2>/dev/null || true)"
  [[ "$fragment" == "$timer_path" ]] || return 1
  local next_elapse
  next_elapse="$(systemctl --user show "$TIMER_NAME" -p NextElapseUSecRealtime --value 2>/dev/null || true)"
  [[ -n "$next_elapse" && "$next_elapse" != n/a && "$next_elapse" != 0 ]] || return 1
}

task_absent_now() {
  local load_state
  if ! load_state="$(systemctl --user show "$TIMER_NAME" -p LoadState --value 2>/dev/null)"; then
    return 1
  fi
  [[ -z "$load_state" || "$load_state" == 'not-found' ]]
}

run_uninstall() {
  PHASE='uninstall'
  UNINSTALL_REMOVED='false'
  set +e
  "$FERUN_HOSTED_BIN" uninstall --json \
    >"$ARTIFACT_DIR/uninstall.stdout" 2>"$ARTIFACT_DIR/uninstall.stderr"
  UNINSTALL_EXIT=$?
  set -e
  if [[ "$UNINSTALL_EXIT" -eq 0 ]] &&
    grep -q '"removed": true' "$ARTIFACT_DIR/uninstall.stdout"; then
    UNINSTALL_REMOVED='true'
  fi
}

require_uninstall_removed() {
  if [[ "$UNINSTALL_REMOVED" != true ]]; then
    fail "uninstall exited 0 without removed:true during $1; refusing to treat the receipt as removed"
  fi
}

manifest_now() {
  printf 'hook\t%s\n' "$(snapshot_tree "$HOOK_ROOT")"
  printf 'cargo-config\t%s\n' "$(
    if [[ -f "$CARGO_HOME_DIR/config.toml" ]]; then hash_file "$CARGO_HOME_DIR/config.toml"; else printf absent; fi
  )"
  printf 'state\t%s\n' "$(snapshot_tree "$STATE_DIR")"
  printf 'scheduler\t%s\n' "$(snapshot_tree "$SCHEDULER_DIR")"
  printf 'gitconfig\t%s\n' "$(
    if [[ -f "$GITCONFIG" ]]; then hash_file "$GITCONFIG"; else printf absent; fi
  )"
  printf 'hooks-path\t%s\n' "$(git config --global --get core.hooksPath 2>/dev/null || true)"
}

state_matches_pre() {
  [[ "$(snapshot_tree "$HOOK_ROOT")" == "$PRE_HOOK_TREE" ]] &&
    [[ "$(
      if [[ -f "$CARGO_HOME_DIR/config.toml" ]]; then hash_file "$CARGO_HOME_DIR/config.toml"; else printf absent; fi
    )" == "$PRE_CARGO_HASH" ]] &&
    [[ "$(snapshot_tree "$STATE_DIR")" == "$PRE_STATE_TREE" ]] &&
    [[ "$(snapshot_tree "$SCHEDULER_DIR")" == "$PRE_SCHED_TREE" ]] &&
    [[ "$(
      if [[ -f "$GITCONFIG" ]]; then hash_file "$GITCONFIG"; else printf absent; fi
    )" == "$PRE_GITCONFIG_HASH" ]] &&
    [[ "$(git config --global --get core.hooksPath 2>/dev/null || true)" == "$PRE_HOOKS_PATH" ]]
}

verify_restoration() {
  manifest_now >"$ARTIFACT_DIR/post-uninstall.manifest"
  if state_matches_pre; then
    RESTORATION='exact'
  else
    RESTORATION='drift'
    cp "$ARTIFACT_DIR/post-uninstall.manifest" "$ARTIFACT_DIR/post-uninstall.mismatch" || true
    fail "uninstall did not restore the pre-install state exactly; see post-uninstall.mismatch"
  fi
  TASK_ABSENT="$(if task_absent_now; then printf true; else printf false; fi)"
  if [[ "$TASK_ABSENT" != true ]]; then
    fail "the owned hourly timer is still present after uninstall"
  fi
}

installation_touched_artifacts() {
  manifest_now >"$ARTIFACT_DIR/post-failed-install.manifest"
  ! state_matches_pre
}

init_artifacts
rm -f "$RESULT_FILE"
require_real_run_environment

ROOT="$(mktemp -d "$RUNNER_TEMP/ferun-hosted-install.XXXXXX")"
chmod 700 "$ROOT"
HOME_DIR="$ROOT/home"
CARGO_HOME_DIR="$ROOT/cargo-home"
XDG_CONFIG_DIR="$ROOT/xdg-config"
XDG_STATE_DIR="$ROOT/xdg-state"
HOOK_ROOT="$ROOT/git-hooks"
GITCONFIG="$ROOT/gitconfig"
GITCONFIG_SYSTEM="$ROOT/gitconfig-system"
SCHEDULER_DIR="$HOME_DIR/.config/systemd/user"
STATE_DIR="$XDG_STATE_DIR/ferun"
SERVICE_PATH="$SCHEDULER_DIR/$SERVICE_NAME"
TIMER_PATH="$SCHEDULER_DIR/$TIMER_NAME"
CARGO_BIN="${FERUN_HOSTED_CARGO:-}"
if [[ -z "$CARGO_BIN" ]]; then
  if command -v rustup >/dev/null 2>&1; then
    CARGO_BIN="$(rustup which cargo)"
  else
    CARGO_BIN="$(command -v cargo || true)"
  fi
fi
ORIGINAL_HOME="${HOME:-}"
ORIGINAL_RUSTUP_HOME="${RUSTUP_HOME:-$ORIGINAL_HOME/.rustup}"

if [[ -z "$CARGO_BIN" ]]; then
  usage_fail 'Cargo is not on PATH and FERUN_HOSTED_CARGO is unset'
fi
CARGO_BIN="$(realpath "$CARGO_BIN")"
FERUN_HOSTED_BIN="$(realpath "$FERUN_HOSTED_BIN")"

for directory in "$HOME_DIR" "$CARGO_HOME_DIR" "$XDG_CONFIG_DIR" \
  "$XDG_STATE_DIR" "$HOOK_ROOT" "$ROOT/tmp"; do
  mkdir -p "$directory"
  chmod 700 "$directory"
done
printf '' >"$GITCONFIG"
chmod 600 "$GITCONFIG"
printf '' >"$GITCONFIG_SYSTEM"
chmod 600 "$GITCONFIG_SYSTEM"

export HOME="$HOME_DIR"
export USERPROFILE="$HOME_DIR"
export CARGO_HOME="$CARGO_HOME_DIR"
export XDG_CONFIG_HOME="$XDG_CONFIG_DIR"
export XDG_STATE_HOME="$XDG_STATE_DIR"
export GIT_CONFIG_GLOBAL="$GITCONFIG"
export GIT_CONFIG_SYSTEM="$GITCONFIG_SYSTEM"
export GIT_CONFIG_NOSYSTEM=1
export TMPDIR="$ROOT/tmp"
export CARGO_INCREMENTAL=0
if [[ -d "$ORIGINAL_RUSTUP_HOME" ]]; then
  export RUSTUP_HOME="$ORIGINAL_RUSTUP_HOME"
fi

prepare_linux_user_domain "$ROOT"
if [[ "$DOMAIN_READY" != true ]]; then
  log "warning: $DOMAIN_REASON"
fi
if [[ "$DOMAIN_READY" == true ]] &&
  systemctl --user show "$TIMER_NAME" -p LoadState --value 2>/dev/null | grep -qx 'loaded'; then
  usage_fail "refusing to adopt a pre-existing $TIMER_NAME registration"
fi

write_fixture "$ROOT" "$CARGO_BIN"

# Seed ordinary pre-install content so uninstall must restore bytes, not just
# remove Ferun-owned files. The hook is a real executable predecessor and the
# Cargo config has unrelated keys/comments.
printf '#!/bin/sh\nprintf "preexisting-hook:%%s\\n" "$*"\n' >"$HOOK_ROOT/post-commit"
chmod 755 "$HOOK_ROOT/post-commit"
printf '[net]\noffline = true\n# hosted pre-existing key\n' >"$CARGO_HOME_DIR/config.toml"
chmod 600 "$CARGO_HOME_DIR/config.toml"

PRE_HOOK_TREE="$(snapshot_tree "$HOOK_ROOT")"
PRE_CARGO_HASH="$(hash_file "$CARGO_HOME_DIR/config.toml")"
PRE_STATE_TREE="$(snapshot_tree "$STATE_DIR")"
PRE_SCHED_TREE="$(snapshot_tree "$SCHEDULER_DIR")"
PRE_GITCONFIG_HASH="$(hash_file "$GITCONFIG")"
PRE_HOOKS_PATH="$(git config --global --get core.hooksPath 2>/dev/null || true)"
manifest_now >"$ARTIFACT_DIR/pre-install.manifest"
cp "$ARTIFACT_DIR/pre-install.manifest" "$ARTIFACT_DIR/pre-install.baseline"

PHASE='install'
set +e
"$FERUN_HOSTED_BIN" install \
  --inputs "$ROOT/inputs.json" \
  --hook-root "$HOOK_ROOT" \
  --cargo "$CARGO_BIN" \
  --json >"$ARTIFACT_DIR/install.stdout" 2>"$ARTIFACT_DIR/install.stderr"
INSTALL_EXIT=$?
set -e

if [[ "$INSTALL_EXIT" -ne 0 ]]; then
  INSTALL_REASON="$(tr '\n' ' ' <"$ARTIFACT_DIR/install.stderr" | sed 's/[[:space:]]\+/ /g; s/ $//')"
  if installation_touched_artifacts; then
    HOOK_INSTALLED="$(if [[ "$(snapshot_tree "$HOOK_ROOT")" != "$PRE_HOOK_TREE" ]]; then printf true; else printf false; fi)"
    PROFILE_INSTALLED="$(if [[ -f "$CARGO_HOME_DIR/config.toml" && "$(hash_file "$CARGO_HOME_DIR/config.toml")" != "$PRE_CARGO_HASH" ]]; then printf true; else printf false; fi)"
    log 'install refused after changing owned artifacts; requiring exact uninstall restoration'
    run_uninstall
    if [[ "$UNINSTALL_EXIT" -ne 0 ]]; then
      fail "partial install was refused but uninstall failed: $(tr '\n' ' ' <"$ARTIFACT_DIR/uninstall.stderr")"
    fi
    require_uninstall_removed 'refused partial install'
    verify_restoration
    nonpass "install refused after a partial install; hook/profile were asserted and uninstall restored the pre-install state exactly: $INSTALL_REASON"
  fi

  # Fail-closed path: the installer must not have changed any owned artifact.
  if ! state_matches_pre; then
    fail 'install refused but the pre-install state changed without a residual product receipt'
  fi
  HOOK_INSTALLED='false'
  PROFILE_INSTALLED='false'
  SCHEDULER_REGISTERED='false'
  TASK_ABSENT='not-applicable'
  RESTORATION='exact'
  nonpass "install refused fail-closed and changed no owned artifact: $INSTALL_REASON"
fi

PHASE='parse-install'
if ! python3 - "$ARTIFACT_DIR/install.stdout" >"$ARTIFACT_DIR/install.fields" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    report = json.load(handle)
if report.get("schema") != "ferun.install/v1":
    raise SystemExit("unexpected install schema")
if not isinstance(report.get("hook", {}).get("hook_path"), str):
    raise SystemExit("install report has no hook path")
if not isinstance(report.get("scheduler", {}).get("files"), list):
    raise SystemExit("install report has no scheduler files")
print("hook_path\t" + report["hook"]["hook_path"])
print("hook_sha256\t" + report["hook"]["sha256"])
print("registered\t" + str(bool(report["scheduler"].get("registered"))).lower())
print("non_registration\t" + str(report["scheduler"].get("non_registration") or ""))
print("apply_supported\t" + str(bool(report.get("maintenance_apply_supported", False))).lower())
profile = report.get("profile")
if profile is None:
    print("profile_installed\tfalse")
    print("profile_path\t")
else:
    print("profile_installed\t" + str(bool(profile.get("installed"))).lower())
    print("profile_path\t" + str(profile.get("path", "")))
PY
then
  fail 'ferun install exited successfully but its JSON report is not the expected contract'
fi

field() {
  awk -F '\t' -v key="$1" '$1 == key { print $2 }' "$ARTIFACT_DIR/install.fields"
}

REPORT_HOOK_PATH="$(field hook_path)"
REPORT_HOOK_SHA="$(field hook_sha256)"
REPORT_PROFILE_INSTALLED="$(field profile_installed)"
REPORT_PROFILE_PATH="$(field profile_path)"
REPORT_APPLY_SUPPORTED="$(field apply_supported)"
REPORT_NON_REGISTRATION="$(field non_registration)"

if [[ ! -f "$REPORT_HOOK_PATH" ]]; then
  fail "install reported hook evidence at a path that does not exist: $REPORT_HOOK_PATH"
fi
if [[ "$(hash_file "$REPORT_HOOK_PATH")" != "$REPORT_HOOK_SHA" ]]; then
  fail 'installed hook bytes do not match the reported SHA-256'
fi
HOOK_INSTALLED='true'

if [[ "$REPORT_PROFILE_INSTALLED" == true ]]; then
  if [[ -z "$REPORT_PROFILE_PATH" || ! -f "$REPORT_PROFILE_PATH" ]]; then
    fail 'install reported a profile but the Cargo config file does not exist'
  fi
  PROFILE_INSTALLED='true'
fi

PHASE='query'
scheduler_query
if timer_is_registered_and_hourly "$TIMER_PATH" "$SERVICE_PATH"; then
  SCHEDULER_REGISTERED='true'
else
  SCHEDULER_REGISTERED='false'
  if [[ "$REPORT_NON_REGISTRATION" != unvalidated_native_scheduler ]]; then
    fail "install succeeded without a loaded user/hourly timer but did not report the typed unvalidated_native_scheduler reason (got '$REPORT_NON_REGISTRATION')"
  fi
  log "install completed hook/profile changes but no loaded hourly user timer was observed ($REPORT_NON_REGISTRATION)"
  run_uninstall
  if [[ "$UNINSTALL_EXIT" -ne 0 ]]; then
    fail "partial install could not be uninstalled: $(tr '\n' ' ' <"$ARTIFACT_DIR/uninstall.stderr")"
  fi
  require_uninstall_removed 'typed partial install'
  verify_restoration
  nonpass "install succeeded for hook/profile but intentionally did not register the user/hourly timer ($REPORT_NON_REGISTRATION); partial artifacts were asserted and uninstall restored the pre-install state exactly"
fi

PHASE='trigger'
BEFORE_INVOCATION="$(systemctl --user show "$SERVICE_NAME" -p InvocationID --value 2>/dev/null || true)"
set +e
systemctl --user start "$SERVICE_NAME" \
  >"$ARTIFACT_DIR/trigger.stdout" 2>"$ARTIFACT_DIR/trigger.stderr"
TRIGGER_STATUS=$?
set -e
TRIGGER_COUNT=1
if command -v journalctl >/dev/null 2>&1; then
  journalctl --user -u "$SERVICE_NAME" -n 50 --no-pager -o cat     >>"$ARTIFACT_DIR/trigger.stdout" 2>&1 || true
fi
systemctl --user status "$SERVICE_NAME" --no-pager   >>"$ARTIFACT_DIR/trigger.stdout" 2>&1 || true
AFTER_RESULT="$(systemctl --user show "$SERVICE_NAME" -p Result --value 2>/dev/null || true)"
AFTER_EXIT="$(systemctl --user show "$SERVICE_NAME" -p ExecMainStatus --value 2>/dev/null || true)"
AFTER_INVOCATION="$(systemctl --user show "$SERVICE_NAME" -p InvocationID --value 2>/dev/null || true)"

COMPLETION='failed'
if [[ "$TRIGGER_STATUS" -eq 0 && "$AFTER_RESULT" == success &&
  "$AFTER_EXIT" == 0 && -n "$AFTER_INVOCATION" &&
  "$AFTER_INVOCATION" != "$BEFORE_INVOCATION" ]]; then
  COMPLETION='verified'
fi
{
  printf 'trigger_status\t%s\n' "$TRIGGER_STATUS"
  printf 'before_invocation\t%s\n' "$BEFORE_INVOCATION"
  printf 'after_invocation\t%s\n' "$AFTER_INVOCATION"
  printf 'result\t%s\n' "$AFTER_RESULT"
  printf 'exec_main_status\t%s\n' "$AFTER_EXIT"
  printf 'completion\t%s\n' "$COMPLETION"
} >"$ARTIFACT_DIR/trigger-verification.txt"

run_uninstall
if [[ "$UNINSTALL_EXIT" -ne 0 ]]; then
  fail "uninstall failed after the timer ran: $(tr '\n' ' ' <"$ARTIFACT_DIR/uninstall.stderr")"
fi
require_uninstall_removed 'complete lifecycle'
verify_restoration

if [[ "$COMPLETION" != verified ]]; then
  nonpass "the registered hourly timer was triggered once but did not complete successfully (result=$AFTER_RESULT, exec=$AFTER_EXIT); uninstall removed the timer and restored the pre-install state"
fi
if [[ "$REPORT_APPLY_SUPPORTED" != true ]]; then
  nonpass 'the scheduled maintenance unit completed, but the install report says GC/dedupe apply is unsupported on this target; no full lifecycle pass is claimed'
fi

cleanup_private_domain
PHASE='complete'
finish pass 0 'real install, hourly user timer query, one native trigger, verified completion, uninstall, timer disappearance, and exact pre-install restoration all passed'