#!/usr/bin/env bash
# Guarded GitHub-hosted validation of the real Linux user systemd backend.
#
# This script is prepared for an explicitly approved hosted Ubuntu run. It is
# not a developer-workstation tool and never runs on a non-hosted or elevated
# account. The separate workflow uses `workflow_dispatch` with a typed
# confirmation plus a temporary push trigger for exactly the acceptance branch,
# so adding these files does not activate a hosted run on any other ref.
#
# The backend is enabled only by the non-default compile-time feature
# `hosted-systemd-validation`; ordinary builds still return the typed
# `unvalidated_native_scheduler` result. This script never invokes
# `ferun maintain`, `ferun gc`, or `ferun dedupe` directly and never fabricates
# an audit record. It builds a real legacy Cargo target with the pinned Cargo
# 1.91.1, ages only that real incremental cache through normal filesystem
# metadata, installs Ferun, starts the installed systemd oneshot service once,
# and requires the maintenance child to write a positive real
# `ferun.audit/v1` record. A timeout or failed unit is reported with exact
# status evidence rather than converted into a pass.
#
# Authorized elevation is limited to the two non-interactive linger calls for
# the verified hosted account. The script never stops or signals the ambient
# runner user manager.
#
# Exit codes:
#   0  pass
#   1  harness/product failure with contradictory evidence
#   2  environment or usage refusal
#   3  non-pass: required capability unavailable, state restored
set -euo pipefail
IFS=$'\n\t'

readonly SCHEMA='ferun.hosted-systemd-result/v1'
readonly WANTS_DIR='timers.target.wants'
readonly START_TIMEOUT_SECONDS=720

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
UNINSTALL_EXIT=''
UNINSTALL_REMOVED='false'
SCHEDULER_REGISTERED='false'
SERVICE_UNIT=''
TIMER_UNIT=''
DEFINITION_DIR=''
ENABLE_LINK=''
TRIGGER_STATUS=''
COMPLETION='not-attempted'
TIMED_OUT='false'
AUDIT_PATH=''
AUDIT_RECORDS='0'
AUDIT_ACTION=''
AUDIT_COMMAND=''
AUDIT_TS=''
RESTORATION='not-checked'
EXACT_ABSENT='not-checked'
USER_MANAGER_READY='false'
USER_MANAGER_REASON=''
ACTUAL_UID=''
ACTUAL_USER=''
ACCOUNT_HOME=''
RUNTIME_DIR=''
LINGER_ORIGINAL='unknown'
LINGER_CHANGED='false'
LINGER_RESTORED='not-needed'
LINGER_RESTORE_ATTEMPTED='false'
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
    ARTIFACT_DIR="${GITHUB_WORKSPACE:-$PWD}/hosted-artifacts/systemd"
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
  "platform": "linux",
  "status": $(json_escape "$status"),
  "reason": $(json_escape "$reason"),
  "phase": $(json_escape "$PHASE"),
  "install_exit": $(json_escape "$INSTALL_EXIT"),
  "install_reason": $(json_escape "$INSTALL_REASON"),
  "uninstall_exit": $(json_escape "$UNINSTALL_EXIT"),
  "uninstall_removed": $UNINSTALL_REMOVED,
  "scheduler_registered": $SCHEDULER_REGISTERED,
  "service_unit": $(json_escape "$SERVICE_UNIT"),
  "timer_unit": $(json_escape "$TIMER_UNIT"),
  "definition_dir": $(json_escape "$DEFINITION_DIR"),
  "enable_link": $(json_escape "$ENABLE_LINK"),
  "trigger_status": $(json_escape "$TRIGGER_STATUS"),
  "completion": $(json_escape "$COMPLETION"),
  "timed_out": $TIMED_OUT,
  "timeout_seconds": $START_TIMEOUT_SECONDS,
  "audit_path": $(json_escape "$AUDIT_PATH"),
  "audit_records": $AUDIT_RECORDS,
  "audit_action": $(json_escape "$AUDIT_ACTION"),
  "audit_command": $(json_escape "$AUDIT_COMMAND"),
  "audit_ts_unix_ms": $(json_escape "$AUDIT_TS"),
  "restoration": $(json_escape "$RESTORATION"),
  "exact_absent": $(json_escape "$EXACT_ABSENT"),
  "user_manager_ready": $USER_MANAGER_READY,
  "user_manager_reason": $(json_escape "$USER_MANAGER_REASON"),
  "linger_original": $(json_escape "$LINGER_ORIGINAL"),
  "linger_changed": $LINGER_CHANGED,
  "linger_restored": $(json_escape "$LINGER_RESTORED")
}
EOF
}

restore_linger() {
  [[ "$LINGER_CHANGED" == true ]] || return 0
  [[ "$LINGER_RESTORE_ATTEMPTED" != true ]] || return 0
  LINGER_RESTORE_ATTEMPTED='true'
  local log_path='/dev/null'
  if [[ -n "$ARTIFACT_DIR" ]]; then
    log_path="$ARTIFACT_DIR/linger-restore.log"
  fi
  # shellcheck disable=SC2024
  if sudo -n loginctl disable-linger "$ACTUAL_USER" >"$log_path" 2>&1; then
    LINGER_RESTORED='true'
    log "linger: restored the original disabled setting for $ACTUAL_USER"
  else
    LINGER_RESTORED='failed'
    log "warning: could not restore the original linger setting for $ACTUAL_USER; see $log_path"
  fi
}

finish() {
  local status="$1"
  local code="$2"
  local reason="$3"
  restore_linger
  if [[ "$status" == pass && "$LINGER_RESTORED" == failed ]]; then
    status='non-pass'
    code=3
    reason="the lifecycle completed but the original linger setting could not be restored; $reason"
  fi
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
  restore_linger
  if [[ -n "$RESULT_FILE" && ! -f "$RESULT_FILE" ]]; then
    write_result fail "unexpected exit $code during phase $PHASE"
  fi
}
trap on_exit EXIT

check_only() {
  init_artifacts
  PHASE='check'
  local missing=0
  for command in bash git python3 find touch readlink mktemp; do
    if ! command -v "$command" >/dev/null 2>&1; then
      log "check: missing required command: $command"
      missing=1
    fi
  done
  if [[ "$(uname -s)" == Linux ]]; then
    for command in timeout loginctl systemctl; do
      if ! command -v "$command" >/dev/null 2>&1; then
        log "check: missing required Linux command: $command"
        missing=1
      fi
    done
  fi
  if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
    log 'check: neither sha256sum nor shasum is available'
    missing=1
  fi
  if [[ "$missing" -ne 0 ]]; then
    fail 'inert check: required local commands are missing'
  fi
  if [[ "$(uname -s)" == Linux ]]; then
    log 'check: host is Linux; a real run would attempt the hosted lifecycle'
  else
    log "check: host is $(uname -s); inert check only, a real run will refuse"
  fi
  write_result check 'inert path validation only; no install, scheduler, or --apply was executed'
  log 'check: ok (inert)'
  exit 0
}

if [[ "$MODE" == check ]]; then
  check_only
fi

require_real_run_environment() {
  [[ "${GITHUB_ACTIONS:-}" == true ]] ||
    usage_fail 'GITHUB_ACTIONS must be exactly true; refusing a non-hosted run'
  [[ "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] ||
    usage_fail 'RUNNER_ENVIRONMENT must be exactly github-hosted; refusing a non-hosted or self-hosted runner'
  [[ "${RUNNER_OS:-Linux}" == Linux ]] ||
    usage_fail "RUNNER_OS must be Linux, got ${RUNNER_OS:-unset}"
  [[ "$(uname -s)" == Linux ]] ||
    usage_fail "this hosted validation is Linux-only, got $(uname -s)"
  if [[ ! -r /etc/os-release ]] || ! grep -q '^ID=ubuntu$' /etc/os-release; then
    usage_fail 'this disposable run requires GitHub-hosted Ubuntu'
  fi
  [[ "$(id -u)" -ne 0 ]] ||
    usage_fail 'root is refused: this validation must run with user-level privileges only'
  [[ -n "${RUNNER_TEMP:-}" ]] ||
    usage_fail 'RUNNER_TEMP must be set by the hosted runner'
  [[ -n "${FERUN_HOSTED_BIN:-}" ]] ||
    usage_fail 'FERUN_HOSTED_BIN must name the built ferun executable'
  [[ -x "$FERUN_HOSTED_BIN" ]] ||
    usage_fail "FERUN_HOSTED_BIN is not executable: $FERUN_HOSTED_BIN"
  [[ -n "${FERUN_HOSTED_LEGACY_CARGO:-}" && -x "$FERUN_HOSTED_LEGACY_CARGO" ]] ||
    usage_fail 'FERUN_HOSTED_LEGACY_CARGO must name an executable Cargo 1.91.1'
  local command
  for command in git python3 sha256sum realpath mktemp find touch timeout getent loginctl systemctl; do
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
  find "$root" \( -type f -o -type l \) -print0 2>/dev/null | sort -z |
    while IFS= read -r -d '' path; do
      if [[ -L "$path" ]]; then
        printf 'link\t%s\t%s\n' "${path#"$root"/}" "$(readlink "$path")"
      else
        printf 'file\t%s\t%s\n' "${path#"$root"/}" "$(hash_file "$path")"
      fi
    done
}

write_fixture() {
  local root="$1"
  local cargo_bin="$2"
  local rustc_bin="$3"
  local worktree="$root/repo"
  local target="$worktree/target"
  local inputs="$root/inputs.json"
  local audit="$root/audit.jsonl"

  mkdir -p "$worktree/src" "$target" "$root/tmp"
  printf '[package]\nname = "ferun-hosted-systemd-fixture"\nversion = "0.1.0"\nedition = "2021"\n' \
    >"$worktree/Cargo.toml"
  printf 'pub fn marker() -> &%sstatic str { "hosted-systemd" }\n' "'" >"$worktree/src/lib.rs"
  printf 'Signature: 8a477f597d28d172789f06886806bc55' >"$target/CACHEDIR.TAG"

  # A real legacy target from a real Cargo build. The scheduled maintenance
  # child (not this script) performs gc/dedupe and writes the audit.
  (
    cd "$worktree"
    RUSTC="$rustc_bin" CARGO_INCREMENTAL=1 CARGO_NET_OFFLINE=true \
      "$cargo_bin" build --offline --quiet
  )
  local incremental="$target/debug/incremental"
  [[ -d "$incremental" ]] || fail 'legacy Cargo fixture produced no incremental cache'
  local candidate
  candidate="$(find "$incremental" -mindepth 1 -maxdepth 1 -type d -name '*-*' | head -n1)"
  [[ -n "$candidate" ]] || fail 'legacy Cargo fixture produced no complete incremental directory'
  printf '%s\n' "$candidate" >"$root/expected-artifact-path"
  # Age only the real Cargo-produced cache so the unchanged GC idle rule removes
  # it. No audit record is written or synthesized here.
  local old_epoch
  old_epoch=$(( $(date +%s) - 8 * 24 * 60 * 60 ))
  find "$candidate" -exec touch -h -d "@$old_epoch" {} +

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

linger_state() {
  loginctl show-user "$ACTUAL_USER" -p Linger --value 2>/dev/null || true
}

# Reach the real GitHub-hosted user manager. The only elevated operations are
# the expressly authorized non-interactive linger calls.
prepare_linux_user_manager() {
  ACTUAL_UID="$(id -u)"
  ACTUAL_USER="$(id -un)"
  if [[ ! "$ACTUAL_UID" =~ ^[0-9]+$ || "$ACTUAL_UID" -eq 0 ]]; then
    USER_MANAGER_REASON="cannot establish a user manager for uid '$ACTUAL_UID'"
    return 0
  fi
  local passwd_entry passwd_name passwd_uid
  passwd_entry="$(getent passwd "$ACTUAL_USER" 2>/dev/null || true)"
  IFS=: read -r passwd_name _ passwd_uid _ _ ACCOUNT_HOME _ <<<"$passwd_entry"
  if [[ "$passwd_name" != "$ACTUAL_USER" || "$passwd_uid" != "$ACTUAL_UID" ||
    ! "$ACCOUNT_HOME" =~ ^/home/[A-Za-z0-9_.-]+$ || ! -d "$ACCOUNT_HOME" ]]; then
    USER_MANAGER_REASON="password database does not report a verified hosted home under /home for $ACTUAL_USER (uid $ACTUAL_UID)"
    return 0
  fi
  if [[ -n "${USER:-}" && "${USER}" != "$ACTUAL_USER" ]]; then
    log "user-manager: USER=${USER} differs from verified account $ACTUAL_USER; using the verified account"
  fi
  if ! command -v loginctl >/dev/null 2>&1 || ! command -v systemctl >/dev/null 2>&1; then
    USER_MANAGER_REASON='loginctl or systemctl is not available; cannot reach the hosted user manager'
    return 0
  fi

  RUNTIME_DIR="/run/user/$ACTUAL_UID"
  export XDG_RUNTIME_DIR="$RUNTIME_DIR"

  LINGER_ORIGINAL="$(linger_state)"
  case "$LINGER_ORIGINAL" in
    yes) ;;
    no)
      if ! command -v sudo >/dev/null 2>&1; then
        USER_MANAGER_REASON='sudo is not available; cannot request lingering for the actual user'
        return 0
      fi
      # shellcheck disable=SC2024
      if ! sudo -n loginctl enable-linger "$ACTUAL_USER" \
        >"$ARTIFACT_DIR/linger-enable.log" 2>&1; then
        USER_MANAGER_REASON="sudo -n loginctl enable-linger $ACTUAL_USER exited nonzero; see linger-enable.log"
        return 0
      fi
      LINGER_CHANGED='true'
      ;;
    *)
      USER_MANAGER_REASON="cannot read the current linger setting for $ACTUAL_USER; refusing to change an unknown ambient setting"
      return 0
      ;;
  esac

  if [[ "$LINGER_CHANGED" == true ]]; then
    for _ in $(seq 1 50); do
      if [[ "$(linger_state)" == yes ]]; then break; fi
      sleep 0.1
    done
    if [[ "$(linger_state)" != yes ]]; then
      USER_MANAGER_REASON="loginctl did not report Linger=yes for $ACTUAL_USER after enable-linger"
      return 0
    fi
  fi

  local dir_uid dir_mode
  for _ in $(seq 1 50); do
    dir_uid="$(stat -c '%u' "$RUNTIME_DIR" 2>/dev/null || true)"
    dir_mode="$(stat -c '%a' "$RUNTIME_DIR" 2>/dev/null || true)"
    if [[ -d "$RUNTIME_DIR" && ! -L "$RUNTIME_DIR" &&
      "$dir_uid" == "$ACTUAL_UID" && "$dir_mode" == 700 ]]; then
      break
    fi
    sleep 0.1
  done
  dir_uid="$(stat -c '%u' "$RUNTIME_DIR" 2>/dev/null || true)"
  dir_mode="$(stat -c '%a' "$RUNTIME_DIR" 2>/dev/null || true)"
  if [[ ! -d "$RUNTIME_DIR" || -L "$RUNTIME_DIR" ||
    "$dir_uid" != "$ACTUAL_UID" || "$dir_mode" != 700 ]]; then
    USER_MANAGER_REASON="runtime directory $RUNTIME_DIR must be a non-symlink directory owned by uid $ACTUAL_UID with mode 700 (owner=${dir_uid:-missing}, mode=${dir_mode:-missing})"
    return 0
  fi

  local bus_socket="$RUNTIME_DIR/bus"
  unset DBUS_SESSION_BUS_ADDRESS
  local bus_uid
  for _ in $(seq 1 50); do
    bus_uid="$(stat -c '%u' "$bus_socket" 2>/dev/null || true)"
    if [[ -S "$bus_socket" && "$bus_uid" == "$ACTUAL_UID" ]]; then break; fi
    sleep 0.1
  done
  bus_uid="$(stat -c '%u' "$bus_socket" 2>/dev/null || true)"
  if [[ ! -S "$bus_socket" || "$bus_uid" != "$ACTUAL_UID" ]]; then
    USER_MANAGER_REASON="session bus $bus_socket must be a socket owned by uid $ACTUAL_UID (owner=${bus_uid:-missing})"
    return 0
  fi
  export DBUS_SESSION_BUS_ADDRESS="unix:path=$bus_socket"

  if systemctl --user list-timers --all --full --no-pager \
    >"$ARTIFACT_DIR/user-manager-list-timers.txt" 2>&1; then
    USER_MANAGER_READY='true'
    USER_MANAGER_REASON="hosted user manager for uid $ACTUAL_UID is reachable through $XDG_RUNTIME_DIR and $DBUS_SESSION_BUS_ADDRESS"
  else
    USER_MANAGER_REASON='systemctl --user list-timers exited nonzero; see user-manager-list-timers.txt'
  fi
  return 0
}

run_uninstall() {
  PHASE='uninstall'
  UNINSTALL_REMOVED='false'
  set +e
  HOME="$ACCOUNT_HOME" "$FERUN_HOSTED_BIN" uninstall --json \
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

show_state() {
  local unit="$1"
  local property="$2"
  systemctl --user show "$unit" -p "$property" --value 2>/dev/null || true
}

verify_live_unit_path() {
  local definition_dir="$1"
  local unit_path
  if ! unit_path="$(systemctl --user show --no-pager -p UnitPath --value 2>/dev/null)"; then
    printf '%s\n' 'cannot read the running user manager UnitPath' >&2
    return 1
  fi
  python3 - "$unit_path" "$definition_dir" "$ACCOUNT_HOME" "$ACTUAL_UID" <<'PY'
import pathlib
import shlex
import stat
import sys

raw, definition_dir, account_home, uid = sys.argv[1:]
home = pathlib.Path(account_home)
expected = home / '.config/systemd/user'
if definition_dir != str(expected):
    raise SystemExit(f'refusing a unit path outside the verified account location: {definition_dir}')
try:
    paths = shlex.split(raw.removeprefix('UnitPath='))
except ValueError as error:
    raise SystemExit(f'cannot parse live manager UnitPath: {error}')
if definition_dir not in paths:
    raise SystemExit(f'live manager UnitPath does not contain {definition_dir} (UnitPath={raw})')
for path in [*reversed(expected.parents), expected]:
    try:
        info = path.lstat()
    except FileNotFoundError:
        if home in path.parents:
            break  # A verified account ancestor anchors the missing suffix.
        raise
    owners = {int(uid)} if path == home or home in path.parents else {0, int(uid)}
    if not stat.S_ISDIR(info.st_mode) or info.st_uid not in owners or info.st_mode & 0o022:
        raise SystemExit(f'refusing unsafe unit directory or ancestor: {path}')
PY
}

verify_exact_absent() {
  EXACT_ABSENT='false'
  local unit
  for unit in "$SERVICE_UNIT" "$TIMER_UNIT"; do
    local load
    load="$(show_state "$unit" LoadState)"
    if [[ "$load" != 'not-found' ]]; then
      fail "cannot prove exact absence for systemd unit $unit (LoadState=${load:-unavailable}) after uninstall"
    fi
    if [[ -e "$DEFINITION_DIR/$unit" || -L "$DEFINITION_DIR/$unit" ]]; then
      fail "systemd definition $DEFINITION_DIR/$unit still exists after uninstall"
    fi
  done
  if [[ -e "$ENABLE_LINK" || -L "$ENABLE_LINK" ]]; then
    fail "systemd enable link $ENABLE_LINK still exists after uninstall"
  fi
  EXACT_ABSENT='true'
}

init_artifacts
rm -f "$RESULT_FILE"
require_real_run_environment

ROOT="$(mktemp -d "$RUNNER_TEMP/ferun-hosted-systemd.XXXXXX")"
chmod 700 "$ROOT"
HOME_DIR="$ROOT/home"
CARGO_HOME_DIR="$ROOT/cargo-home"
HOOK_ROOT="$ROOT/git-hooks"
GITCONFIG="$ROOT/gitconfig"
GITCONFIG_SYSTEM="$ROOT/gitconfig-system"
STATE_DIR="$ROOT/xdg-state/ferun"
ORIGINAL_HOME="${HOME:-}"
ORIGINAL_RUSTUP_HOME="${RUSTUP_HOME:-$ORIGINAL_HOME/.rustup}"
LEGACY_CARGO="$(realpath "$FERUN_HOSTED_LEGACY_CARGO")"
LEGACY_RUSTC="${FERUN_HOSTED_LEGACY_RUSTC:-$(dirname "$LEGACY_CARGO")/rustc}"
[[ -x "$LEGACY_RUSTC" ]] || usage_fail 'FERUN_HOSTED_LEGACY_RUSTC must name the matching Rust 1.91.1 compiler'
LEGACY_RUSTC="$(realpath "$LEGACY_RUSTC")"
case "$("$LEGACY_CARGO" --version)" in
  'cargo 1.91.1 '*) ;;
  *) usage_fail 'FERUN_HOSTED_LEGACY_CARGO must be exactly Cargo 1.91.1' ;;
esac
FERUN_HOSTED_BIN="$(realpath "$FERUN_HOSTED_BIN")"

for directory in "$HOME_DIR" "$HOME_DIR/.config" "$CARGO_HOME_DIR" "$ROOT/xdg-state" \
  "$HOOK_ROOT" "$ROOT/tmp"; do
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
export XDG_CONFIG_HOME="$HOME_DIR/.config"
export XDG_STATE_HOME="$ROOT/xdg-state"
export GIT_CONFIG_GLOBAL="$GITCONFIG"
export GIT_CONFIG_SYSTEM="$GITCONFIG_SYSTEM"
export GIT_CONFIG_NOSYSTEM=1
export TMPDIR="$ROOT/tmp"
export CARGO_INCREMENTAL=1
if [[ -d "$ORIGINAL_RUSTUP_HOME" ]]; then
  export RUSTUP_HOME="$ORIGINAL_RUSTUP_HOME"
fi

PHASE='user-manager'
prepare_linux_user_manager
if [[ "$USER_MANAGER_READY" != true ]]; then
  nonpass "$USER_MANAGER_REASON; no install was attempted"
fi
# HOME for Ferun selects the account's standard persistent unit directory.
# Cargo, Git, XDG state and the fixture stay isolated; the manager environment
# is not changed or inferred from our temporary HOME.
SCHEDULER_DIR="$ACCOUNT_HOME/.config/systemd/user"
if ! path_check="$(verify_live_unit_path "$SCHEDULER_DIR" 2>&1)"; then
  nonpass "$path_check; no install was attempted"
fi

write_fixture "$ROOT" "$LEGACY_CARGO" "$LEGACY_RUSTC"

# Seed ordinary pre-install content so uninstall must restore bytes, not just
# remove Ferun-owned files.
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

PHASE='install'
set +e
HOME="$ACCOUNT_HOME" "$FERUN_HOSTED_BIN" install \
  --inputs "$ROOT/inputs.json" \
  --hook-root "$HOOK_ROOT" \
  --cargo "$LEGACY_CARGO" \
  --json >"$ARTIFACT_DIR/install.stdout" 2>"$ARTIFACT_DIR/install.stderr"
INSTALL_EXIT=$?
set -e
if [[ "$INSTALL_EXIT" -ne 0 ]]; then
  INSTALL_REASON="$(tr '\n' ' ' <"$ARTIFACT_DIR/install.stderr" | sed 's/[[:space:]]\+/ /g; s/ $//')"
  manifest_now >"$ARTIFACT_DIR/post-failed-install.manifest"
  if ! state_matches_pre; then
    run_uninstall
    if [[ "$UNINSTALL_EXIT" -ne 0 ]]; then
      fail "install refused after changing owned artifacts and uninstall failed: $(tr '\n' ' ' <"$ARTIFACT_DIR/uninstall.stderr")"
    fi
    require_uninstall_removed 'partial install'
    if ! state_matches_pre; then
      fail 'uninstall did not restore the pre-install state after a refused partial install'
    fi
    RESTORATION='exact'
    nonpass "install refused after a partial change; uninstall restored the pre-install state: $INSTALL_REASON"
  fi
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
scheduler = report.get("scheduler", {})
if scheduler.get("registered") is not True:
    raise SystemExit("scheduler is not registered")
if scheduler.get("non_registration"):
    raise SystemExit("registered scheduler still claims non_registration")
files = scheduler.get("files")
if not isinstance(files, list) or len(files) != 2:
    raise SystemExit("expected exactly two owned systemd unit files")
services = [path for path in files if isinstance(path, str) and path.endswith(".service")]
timers = [path for path in files if isinstance(path, str) and path.endswith(".timer")]
if len(services) != 1 or len(timers) != 1:
    raise SystemExit("install report does not contain one service and one timer")
print("definition_dir\t" + scheduler["definition_dir"])
print("service\t" + services[0])
print("timer\t" + timers[0])
PY
then
  fail 'ferun install exited successfully but its JSON report is not the expected registered systemd contract'
fi

field() {
  awk -F '\t' -v key="$1" '$1 == key { print $2 }' "$ARTIFACT_DIR/install.fields"
}

DEFINITION_DIR="$(field definition_dir)"
SERVICE_PATH="$(field service)"
TIMER_PATH="$(field timer)"
SERVICE_UNIT="$(basename "$SERVICE_PATH")"
TIMER_UNIT="$(basename "$TIMER_PATH")"
ENABLE_LINK="$DEFINITION_DIR/$WANTS_DIR/$TIMER_UNIT"
SCHEDULER_REGISTERED='true'
[[ "$DEFINITION_DIR" == "$SCHEDULER_DIR" && -d "$DEFINITION_DIR" ]] ||
  fail "install reported an unverified definition directory: $DEFINITION_DIR"
if ! path_check="$(verify_live_unit_path "$DEFINITION_DIR" 2>&1)"; then
  fail "$path_check"
fi

if [[ "$(dirname "$SERVICE_PATH")" != "$DEFINITION_DIR" ||
  "$(dirname "$TIMER_PATH")" != "$DEFINITION_DIR" ]]; then
  fail 'reported systemd units are not in the reported definition directory'
fi
if [[ ! -f "$SERVICE_PATH" || ! -f "$TIMER_PATH" ]]; then
  fail 'reported systemd unit files do not exist'
fi
if ! grep -q '^ExecStart=:' "$SERVICE_PATH" ||
  ! grep -q 'maintain' "$SERVICE_PATH" ||
  ! grep -q -- '--inputs' "$SERVICE_PATH" ||
  ! grep -qF "$FERUN_HOSTED_BIN" "$SERVICE_PATH" ||
  ! grep -qF "$ROOT/inputs.json" "$SERVICE_PATH"; then
  fail 'installed service does not carry the fixed ferun maintain --inputs argv'
fi
if ! grep -qx 'OnCalendar=hourly' "$TIMER_PATH" ||
  ! grep -qx 'WantedBy=timers.target' "$TIMER_PATH"; then
  fail 'installed timer is not the fixed hourly user timer'
fi
if [[ ! -L "$ENABLE_LINK" ]]; then
  fail "exact owned enable link $ENABLE_LINK is missing"
fi
if [[ "$(readlink "$ENABLE_LINK")" != "../$TIMER_UNIT" ]]; then
  fail "enable link $ENABLE_LINK does not point at ../$TIMER_UNIT"
fi

PHASE='list-timers'
systemctl --user list-timers --all --full --no-pager \
  >"$ARTIFACT_DIR/list-timers.txt" 2>&1 ||
  fail 'systemctl --user list-timers failed after install'
if ! grep -qF "$TIMER_UNIT" "$ARTIFACT_DIR/list-timers.txt"; then
  fail "list-timers did not show installed timer $TIMER_UNIT"
fi
{
  printf '=== systemctl --user show %s ===\n' "$TIMER_UNIT"
  systemctl --user show "$TIMER_UNIT" \
    -p LoadState -p UnitFileState -p ActiveState -p SubState -p FragmentPath \
    -p DropInPaths -p NextElapseUSecRealtime -p TimersCalendar --no-pager 2>&1 || true
  printf '\n=== systemctl --user show %s ===\n' "$SERVICE_UNIT"
  systemctl --user show "$SERVICE_UNIT" \
    -p LoadState -p UnitFileState -p FragmentPath -p DropInPaths -p ActiveState \
    -p Result -p ExecMainStatus --no-pager 2>&1 || true
} >"$ARTIFACT_DIR/unit-state.txt"
if [[ "$(show_state "$TIMER_UNIT" LoadState)" != 'loaded' ||
  "$(show_state "$TIMER_UNIT" ActiveState)" != 'active' ||
  "$(show_state "$TIMER_UNIT" FragmentPath)" != "$TIMER_PATH" ||
  -n "$(show_state "$TIMER_UNIT" DropInPaths)" ]]; then
  fail 'installed timer is not the exact loaded/active receipt-owned unit'
fi

PHASE='trigger'
BEFORE_INVOCATION="$(show_state "$SERVICE_UNIT" InvocationID)"
START_MS="$(date +%s%3N)"
set +e
timeout --signal=TERM --kill-after=30s "${START_TIMEOUT_SECONDS}s" \
  systemctl --user start "$SERVICE_UNIT" \
  >"$ARTIFACT_DIR/trigger.stdout" 2>"$ARTIFACT_DIR/trigger.stderr"
TRIGGER_STATUS=$?
set -e
END_MS="$(date +%s%3N)"
if command -v journalctl >/dev/null 2>&1; then
  journalctl --user -u "$SERVICE_UNIT" -n 100 --no-pager -o cat \
    >>"$ARTIFACT_DIR/trigger.stdout" 2>&1 || true
fi
systemctl --user status "$SERVICE_UNIT" --no-pager \
  >>"$ARTIFACT_DIR/trigger.stdout" 2>&1 || true
AFTER_RESULT="$(show_state "$SERVICE_UNIT" Result)"
AFTER_EXIT="$(show_state "$SERVICE_UNIT" ExecMainStatus)"
AFTER_INVOCATION="$(show_state "$SERVICE_UNIT" InvocationID)"
COMPLETION='failed'
if [[ "$TRIGGER_STATUS" -eq 124 ]]; then
  TIMED_OUT='true'
  COMPLETION='timeout'
elif [[ "$TRIGGER_STATUS" -eq 0 && "$AFTER_RESULT" == success &&
  "$AFTER_EXIT" == 0 && -n "$AFTER_INVOCATION" &&
  "$AFTER_INVOCATION" != "$BEFORE_INVOCATION" ]]; then
  COMPLETION='verified'
fi
{
  printf 'trigger_status\t%s\n' "$TRIGGER_STATUS"
  printf 'timed_out\t%s\n' "$TIMED_OUT"
  printf 'timeout_seconds\t%s\n' "$START_TIMEOUT_SECONDS"
  printf 'start_ms\t%s\n' "$START_MS"
  printf 'end_ms\t%s\n' "$END_MS"
  printf 'before_invocation\t%s\n' "$BEFORE_INVOCATION"
  printf 'after_invocation\t%s\n' "$AFTER_INVOCATION"
  printf 'result\t%s\n' "$AFTER_RESULT"
  printf 'exec_main_status\t%s\n' "$AFTER_EXIT"
  printf 'completion\t%s\n' "$COMPLETION"
} >"$ARTIFACT_DIR/trigger-verification.txt"

if [[ "$COMPLETION" != verified ]]; then
  # Report exact failed/timeout evidence, but still attempt exact cleanup.
  run_uninstall
  if [[ "$UNINSTALL_EXIT" -eq 0 ]]; then
    require_uninstall_removed 'failed scheduled start'
    verify_exact_absent
  fi
  if [[ "$TIMED_OUT" == true ]]; then
    fail "scheduled maintain service timed out after ${START_TIMEOUT_SECONDS}s (status=$TRIGGER_STATUS, result=$AFTER_RESULT, exec=$AFTER_EXIT); see trigger-verification.txt"
  fi
  fail "scheduled maintain service failed (status=$TRIGGER_STATUS, result=$AFTER_RESULT, exec=$AFTER_EXIT); see trigger-verification.txt"
fi

PHASE='audit'
AUDIT_PATH="$ROOT/audit.jsonl"
if [[ ! -f "$AUDIT_PATH" ]]; then
  run_uninstall
  fail 'scheduled maintain completed but did not create the configured ferun.audit/v1 file'
fi
if ! python3 - "$AUDIT_PATH" "$START_MS" "$END_MS" "$ROOT/repo/target" \
  "$(cat "$ROOT/expected-artifact-path")" >"$ARTIFACT_DIR/audit.fields" <<'PY'
import json
import sys

path, start, end, target, expected_artifact = sys.argv[1:]
start = int(start) - 2_000
end = int(end) + 2_000
records = []
with open(path, encoding="utf-8") as handle:
    for line in handle:
        line = line.strip()
        if not line:
            continue
        record = json.loads(line)
        if record.get("schema") != "ferun.audit/v1":
            raise SystemExit("unexpected audit schema")
        records.append(record)
if not records:
    raise SystemExit("audit file is empty")
chosen = None
for record in records:
    ts = record.get("ts_unix_ms")
    command = record.get("command")
    action = record.get("action")
    status = record.get("status")
    affected = record.get("path")
    if (
        isinstance(ts, int)
        and start <= ts <= end
        and command in {"gc", "dedupe"}
        and isinstance(action, str)
        and status == "ok"
        and isinstance(affected, str)
        and affected == expected_artifact
    ):
        chosen = record
if chosen is None:
    raise SystemExit("no positive ferun.audit/v1 record linked to the scheduled maintenance artifact")
print("records\t" + str(len(records)))
print("action\t" + str(chosen.get("action")))
print("command\t" + str(chosen.get("command")))
print("ts\t" + str(chosen.get("ts_unix_ms")))
print("path\t" + str(chosen.get("path")))
PY
then
  run_uninstall
  fail 'scheduled maintain produced no positive ferun.audit/v1 record linked to the real target and trigger window'
fi
AUDIT_RECORDS="$(awk -F '\t' '$1 == "records" { print $2 }' "$ARTIFACT_DIR/audit.fields")"
AUDIT_ACTION="$(awk -F '\t' '$1 == "action" { print $2 }' "$ARTIFACT_DIR/audit.fields")"
AUDIT_COMMAND="$(awk -F '\t' '$1 == "command" { print $2 }' "$ARTIFACT_DIR/audit.fields")"
AUDIT_TS="$(awk -F '\t' '$1 == "ts" { print $2 }' "$ARTIFACT_DIR/audit.fields")"
cp "$AUDIT_PATH" "$ARTIFACT_DIR/audit.jsonl"

run_uninstall
if [[ "$UNINSTALL_EXIT" -ne 0 ]]; then
  fail "uninstall failed after the scheduled maintain run: $(tr '\n' ' ' <"$ARTIFACT_DIR/uninstall.stderr")"
fi
require_uninstall_removed 'complete lifecycle'
PHASE='verify-restoration'
manifest_now >"$ARTIFACT_DIR/post-uninstall.manifest"
if ! state_matches_pre; then
  fail 'uninstall did not restore the pre-install state exactly; see post-uninstall.manifest'
fi
RESTORATION='exact'
verify_exact_absent

PHASE='complete'
finish pass 0 "real install, list-timers, one owned service start, positive ferun.audit/v1 from scheduled maintain ($AUDIT_COMMAND/$AUDIT_ACTION), exact uninstall absence, and exact pre-install restoration all passed"
