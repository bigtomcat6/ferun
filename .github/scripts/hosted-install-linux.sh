#!/usr/bin/env bash
# Explicit hosted validation for a real, user-level Ferun install lifecycle on
# Linux.
#
# This script is intentionally for an approved GitHub-hosted verification run,
# not for a developer workstation. It refuses to execute the lifecycle unless
# GITHUB_ACTIONS=true, RUNNER_ENVIRONMENT=github-hosted, it is running on
# GitHub-hosted Ubuntu, and it is not root. The workflow gate separately limits
# this to a same-repository pull request, a merged main push, or an explicitly
# confirmed manual dispatch. A `--check` invocation is
# inert: it validates only local command availability and prints the planned
# phases; it never runs `ferun install`, `ferun maintain`, a scheduler command,
# a linger command, or any `--apply` operation.
#
# The lifecycle under test is:
#   real ferun install -> query the registered user/hourly timer ->
#   verify the live ExecStart names the exact binary and argv ->
#   stop the timer and start its registered service once via systemd -> verify
#   that invocation completed and its maintenance child wrote a fresh positive
#   `ferun.audit/v1` record for the real fixture -> ferun uninstall -> verify the
#   timer disappeared and the pre-install hook, Cargo config, Git config, state
#   directory, and scheduler definition directory were restored exactly.
#
# The scheduled command is the product's fixed `ferun maintain` contract. This
# script never invokes `ferun maintain`, `ferun gc`, or `ferun dedupe` directly:
# the only trigger is the native systemd user manager.
#
# Current product behavior on Linux installs the validated user systemd timer by
# default: install succeeds only when the timer is registered, and this harness
# then isolates it and starts its service through the user manager. A full lifecycle
# is reported as `pass` only after the native timer is observed loaded and
# hourly, the live ExecStart is the exact `[ferun, maintain, --inputs, inputs]`
# vector, one native start completed successfully, the scheduled child wrote a
# positive audit record for the aged legacy Cargo fixture after a verified
# empty baseline, uninstall removed the timer and owned files, and the
# pre-install state was restored exactly. If install succeeds without a loaded
# hourly timer, the harness fails closed rather than converting the missing
# registration into a pass.
#
# Once the install command has run, any later failure is cleaned up through the
# product's own uninstall using only the isolated receipt in this run's XDG
# state directory. The harness never guesses a unit name and never removes
# anything recursively; the original failure status and reason remain the
# reported outcome.
#
# The user manager is the real GitHub-hosted runner account, not a private
# manager. Ferun's install and uninstall processes inherit the verified passwd
# account HOME so the receipt unit path is the same directory the live manager
# reports in its UnitPath. Cargo, Git, XDG config/state, and the fixture stay
# isolated under the runner temp directory. The harness snapshots the
# account-owned scheduler directory, including directory presence, before the
# install and requires product uninstall to remove its units and link and to
# leave every pre-existing entry intact. Only directories this run created as
# empty scaffolding are removed again, with exact rmdir, and that harness
# cleanup is reported separately from the product uninstall. This script may
# invoke the explicitly authorized non-interactive linger request for the
# verified actual user: `sudo -n loginctl enable-linger "$ACTUAL_USER"`. If that
# changes an originally disabled setting, it restores it with
# `sudo -n loginctl disable-linger "$ACTUAL_USER"`. It never stops or signals
# the ambient runner user manager or session bus.
#
# Required environment for a real run:
#   GITHUB_ACTIONS=true
#   RUNNER_ENVIRONMENT=github-hosted
#   RUNNER_TEMP=<hosted runner temp>
#   FERUN_HOSTED_BIN=<absolute built ferun binary>
#   FERUN_HOSTED_LEGACY_CARGO=<absolute Cargo 1.91.1 binary>
# Optional:
#   FERUN_HOSTED_ARTIFACT_DIR=<artifact directory>
#   FERUN_HOSTED_LEGACY_RUSTC=<matching Rust 1.91.1 compiler>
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
readonly SYSTEMD_WANTS_DIR='timers.target.wants'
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
HOOK_INSTALLED='false'
PROFILE_INSTALLED='false'
SCHEDULER_REGISTERED='false'
DEFINITION_DIR=''
SERVICE_NAME=''
TIMER_NAME=''
ENABLE_LINK=''
TRIGGER_COUNT='0'
COMPLETION='not-attempted'
UNINSTALL_EXIT=''
UNINSTALL_REMOVED='false'
RESTORATION='not-checked'
TASK_ABSENT='not-checked'
TASK_ABSENT_REASON=''
EXACT_ABSENT='not-checked'
CLEANUP_ARMED='false'
CLEANUP_ATTEMPTED='false'
CLEANUP_UNINSTALL_EXIT=''
CLEANUP_UNINSTALL_REMOVED='false'
CLEANUP_NOTE=''
UNINSTALL_ATTEMPTED='false'
HARNESS_CLEANUP=''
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
RECEIPT_PATH=''
TIMED_OUT='false'
AUDIT_PATH=''
AUDIT_RECORDS='0'
AUDIT_ACTION=''
AUDIT_COMMAND=''
AUDIT_TS=''
HARNESS_CREATED_DIRS=()
HARNESS_SCAFFOLD_DRIFT='false'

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
  "definition_dir": $(json_escape "$DEFINITION_DIR"),
  "service_unit": $(json_escape "$SERVICE_NAME"),
  "timer_unit": $(json_escape "$TIMER_NAME"),
  "enable_link": $(json_escape "$ENABLE_LINK"),
  "trigger_count": $TRIGGER_COUNT,
  "timed_out": $TIMED_OUT,
  "completion": $(json_escape "$COMPLETION"),
  "uninstall_exit": $(json_escape "$UNINSTALL_EXIT"),
  "uninstall_removed": $UNINSTALL_REMOVED,
  "cleanup_uninstall_exit": $(json_escape "$CLEANUP_UNINSTALL_EXIT"),
  "cleanup_uninstall_removed": $CLEANUP_UNINSTALL_REMOVED,
  "cleanup_note": $(json_escape "$CLEANUP_NOTE"),
  "harness_cleanup": $(json_escape "$HARNESS_CLEANUP"),
  "restoration": $(json_escape "$RESTORATION"),
  "exact_absent": $(json_escape "$EXACT_ABSENT"),
  "task_absent": $(json_escape "$TASK_ABSENT"),
  "task_absent_reason": $(json_escape "$TASK_ABSENT_REASON"),
  "audit_path": $(json_escape "$AUDIT_PATH"),
  "audit_records": $AUDIT_RECORDS,
  "audit_command": $(json_escape "$AUDIT_COMMAND"),
  "audit_action": $(json_escape "$AUDIT_ACTION"),
  "audit_ts_unix_ms": $(json_escape "$AUDIT_TS"),
  "user_manager_ready": $USER_MANAGER_READY,
  "user_manager_reason": $(json_escape "$USER_MANAGER_REASON"),
  "linger_original": $(json_escape "$LINGER_ORIGINAL"),
  "linger_changed": $LINGER_CHANGED,
  "linger_restored": $(json_escape "$LINGER_RESTORED")
}
EOF
}

finish() {
  local status="$1"
  local code="$2"
  local reason="$3"
  if [[ "$status" != pass ]] && declare -F cleanup_product_uninstall >/dev/null 2>&1; then
    cleanup_product_uninstall
  fi
  if declare -F cleanup_harness_scaffolding >/dev/null 2>&1; then
    cleanup_harness_scaffolding || true
  fi
  if declare -F restore_linger >/dev/null 2>&1; then
    restore_linger
  fi
  if [[ "$status" == pass && "$LINGER_RESTORED" == failed ]]; then
    status='non-pass'
    code=3
    reason="the lifecycle completed but the original linger setting could not be restored; $reason"
  fi
  if [[ "$status" != pass ]]; then
    if [[ -n "$CLEANUP_NOTE" ]]; then
      reason="$reason; cleanup: $CLEANUP_NOTE"
    fi
    if [[ -n "$HARNESS_CLEANUP" ]]; then
      reason="$reason; harness cleanup: $HARNESS_CLEANUP"
    fi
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
  if declare -F cleanup_product_uninstall >/dev/null 2>&1; then
    cleanup_product_uninstall
  fi
  if declare -F cleanup_harness_scaffolding >/dev/null 2>&1; then
    cleanup_harness_scaffolding || true
  fi
  if declare -F restore_linger >/dev/null 2>&1; then
    restore_linger
  fi
  if [[ -n "$RESULT_FILE" && ! -f "$RESULT_FILE" ]]; then
    local reason="unexpected exit $code during phase $PHASE"
    if [[ -n "$CLEANUP_NOTE" ]]; then
      reason="$reason; cleanup: $CLEANUP_NOTE"
    fi
    if [[ -n "$HARNESS_CLEANUP" ]]; then
      reason="$reason; harness cleanup: $HARNESS_CLEANUP"
    fi
    write_result fail "$reason"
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
    log "check: host is Linux; a real run would attempt the hosted lifecycle"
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
  [[ "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] ||
    usage_fail "RUNNER_ENVIRONMENT must be exactly github-hosted; refusing a non-hosted or self-hosted runner"
  [[ "${RUNNER_OS:-Linux}" == Linux ]] ||
    usage_fail "RUNNER_OS must be Linux, got ${RUNNER_OS:-unset}"
  [[ "$(uname -s)" == Linux ]] ||
    usage_fail "this hosted validation is Linux-only, got $(uname -s)"
  if [[ ! -r /etc/os-release ]] || ! grep -q '^ID=ubuntu$' /etc/os-release; then
    usage_fail "this disposable run requires GitHub-hosted Ubuntu"
  fi
  [[ "$(id -u)" -ne 0 ]] ||
    usage_fail "root is refused: this validation must run with user-level privileges only"
  [[ -n "${RUNNER_TEMP:-}" ]] ||
    usage_fail "RUNNER_TEMP must be set by the hosted runner"
  [[ -n "${FERUN_HOSTED_BIN:-}" ]] ||
    usage_fail "FERUN_HOSTED_BIN must name the built ferun executable"
  [[ -x "$FERUN_HOSTED_BIN" ]] ||
    usage_fail "FERUN_HOSTED_BIN is not executable: $FERUN_HOSTED_BIN"
  [[ -n "${FERUN_HOSTED_LEGACY_CARGO:-}" && -x "${FERUN_HOSTED_LEGACY_CARGO}" ]] ||
    usage_fail 'FERUN_HOSTED_LEGACY_CARGO must name an executable Cargo 1.91.1'
  local command
  for command in git python3 sha256sum realpath mktemp find readlink getent touch timeout; do
    command -v "$command" >/dev/null 2>&1 ||
      usage_fail "required command is unavailable: $command"
  done
}

hash_file() {
  sha256sum "$1" | awk '{print $1}'
}

snapshot_tree() {
  local root="$1"
  if [[ ! -e "$root" && ! -L "$root" ]]; then
    printf 'absent\t.\n'
    return 0
  fi
  if [[ -L "$root" ]]; then
    printf 'link\t.\t%s\n' "$(readlink "$root")"
    return 0
  fi
  if [[ ! -d "$root" ]]; then
    printf 'file\t.\t%s\n' "$(hash_file "$root")"
    return 0
  fi
  # Record the root and every directory explicitly. An absent tree and an empty
  # tree are different pre-install states, and a product-created empty directory
  # must not compare equal to one that never existed.
  printf 'dir\t.\n'
  find "$root" -mindepth 1 \( -type d -o -type f -o -type l \) -print0 2>/dev/null | sort -z |
    while IFS= read -r -d '' path; do
      if [[ -L "$path" ]]; then
        printf 'link\t%s\t%s\n' "${path#"$root"/}" "$(readlink "$path")"
      elif [[ -d "$path" ]]; then
        printf 'dir\t%s\n' "${path#"$root"/}"
      else
        printf 'file\t%s\t%s\n' "${path#"$root"/}" "$(hash_file "$path")"
      fi
    done
}

# Write one exact maintenance-inputs document without shell quoting hazards.
write_maintenance_inputs() {
  local path="$1"
  local worktree="$2"
  local target="$3"
  local cargo="$4"
  local audit="$5"
  python3 - "$path" "$worktree" "$target" "$cargo" "$audit" <<'PY'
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
  chmod 600 "$path"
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
  printf '[package]\nname = "ferun-hosted-fixture"\nversion = "0.1.0"\nedition = "2021"\n' \
    >"$worktree/Cargo.toml"
  printf "pub fn marker() -> &'static str { \"hosted\" }\n" >"$worktree/src/lib.rs"
  printf 'Signature: 8a477f597d28d172789f06886806bc55' >"$target/CACHEDIR.TAG"

  # A real legacy target from a real Cargo build. The scheduled maintenance
  # child (not this script) ages and removes the incremental cache and writes
  # the audit record.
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

  write_maintenance_inputs "$inputs" "$worktree" "$target" "$cargo_bin" "$audit"
}

# Capture the complete identity chain at creation, then anchor each cleanup
# lookup and rmdir to no-follow handles instead of resolving the path again.
scaffold_dir() {
  python3 - "$ACTUAL_UID" "$@" <<'PY'
import errno
import os
from pathlib import Path
import stat
import sys

uid, operation, raw_path, value = sys.argv[1:]
path = Path(raw_path)
if not path.is_absolute() or path.anchor != '/' or not path.name or '..' in path.parts:
    raise SystemExit(f"refusing non-canonical scaffold path: {raw_path}")
flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

def identity(info):
    return f"{info.st_dev}:{info.st_ino}"

try:
    parent = os.open('/', flags)
    chain = [identity(os.fstat(parent))]
    for name in path.parts[1:-1]:
        child = os.open(name, flags, dir_fd=parent)
        os.close(parent)
        parent = child
        chain.append(identity(os.fstat(parent)))

    created = False
    if operation == 'create':
        try:
            os.mkdir(path.name, int(value, 8), dir_fd=parent)
            created = True
        except FileExistsError:
            pass
    elif chain != value.split(',')[:-1]:
        raise RuntimeError('ancestor identity changed')

    leaf = os.open(path.name, flags, dir_fd=parent)
    info = os.fstat(leaf)
    if info.st_uid != int(uid):
        raise RuntimeError(f'expected owner uid {uid}, got {info.st_uid}')
    chain.append(identity(info))
    if operation == 'create':
        if created:
            print(','.join(chain))
    else:
        current = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        if ','.join(chain) != value or not stat.S_ISDIR(current.st_mode) or identity(current) != chain[-1]:
            raise RuntimeError('leaf identity changed')
        try:
            os.rmdir(path.name, dir_fd=parent)
        except OSError as error:
            if error.errno in (errno.ENOTEMPTY, errno.EEXIST):
                raise SystemExit(3)
            raise
except (OSError, RuntimeError) as error:
    raise SystemExit(f"scaffold {operation} refused for {path}: {error}")
PY
}

prepare_harness_scaffolding() {
  local path mode identity
  local chain=(
    "$STATE_DIR"
    "$ACCOUNT_HOME/.config"
    "$ACCOUNT_HOME/.config/systemd"
    "$SCHEDULER_DIR"
    "$SCHEDULER_DIR/$SYSTEMD_WANTS_DIR"
  )
  for path in "${chain[@]}"; do
    mode=700
    if [[ "$path" == "$SCHEDULER_DIR/$SYSTEMD_WANTS_DIR" ]]; then
      mode=755
    fi
    identity="$(scaffold_dir create "$path" "$mode" 2>&1)" || fail "$identity; no install was attempted"
    if [[ -n "$identity" ]]; then
      HARNESS_CREATED_DIRS+=("$identity $path")
      log "scaffolding: created previously absent $path"
    fi
  done
}

linger_state() {
  loginctl show-user "$ACTUAL_USER" -p Linger --value 2>/dev/null || true
}

# The only elevated operations this harness performs are the authorized linger
# request and, only if this run changed it, the restoration of the original
# disabled setting.
restore_linger() {
  [[ "$LINGER_CHANGED" == true ]] || return 0
  [[ "$LINGER_RESTORE_ATTEMPTED" != true ]] || return 0
  LINGER_RESTORE_ATTEMPTED='true'
  local log_path='/dev/null'
  if [[ -n "$ARTIFACT_DIR" ]]; then
    log_path="$ARTIFACT_DIR/linger-restore.log"
  fi
  # The redirect is intentionally performed by the unprivileged shell into this
  # user-owned artifact directory; sudo applies only to loginctl itself.
  # shellcheck disable=SC2024
  if sudo -n loginctl disable-linger "$ACTUAL_USER" >"$log_path" 2>&1; then
    LINGER_RESTORED='true'
    log "linger: restored the original disabled setting for $ACTUAL_USER"
  else
    LINGER_RESTORED='failed'
    log "warning: could not restore the original linger setting for $ACTUAL_USER; see $log_path"
  fi
}

# Remove only directories this run created as harness scaffolding, and only
# while they are still exact empty real directories. This is never recursive,
# never names a product unit, and is reported separately from the product
# uninstall so no product restoration claim is credited to the harness.
cleanup_harness_scaffolding() {
  local index entry path status result="$HARNESS_CLEANUP"
  local remaining=()
  for ((index = ${#HARNESS_CREATED_DIRS[@]} - 1; index >= 0; index--)); do
    entry="${HARNESS_CREATED_DIRS[index]}"
    path="${entry#* }"
    status=0
    scaffold_dir remove "$path" "${entry%% *}" || status=$?
    case "$status" in
      0) result+="${result:+, }removed-empty:$path" ;;
      3)
        result+="${result:+, }retained-nonempty:$path"
        # Keep the original parent-first order if product cleanup must run first.
        remaining=("$entry" ${remaining[@]+"${remaining[@]}"})
        ;;
      *)
        result+="${result:+, }drift:$path"
        HARNESS_SCAFFOLD_DRIFT='true'
        ;;
    esac
  done
  if [[ "${#remaining[@]}" -gt 0 ]]; then
    HARNESS_CREATED_DIRS=("${remaining[@]}")
  else
    HARNESS_CREATED_DIRS=()
  fi
  HARNESS_CLEANUP="$result"
  [[ "$HARNESS_SCAFFOLD_DRIFT" == false && "${#HARNESS_CREATED_DIRS[@]}" -eq 0 ]]
}

# A later failure after the install command must not bypass cleanup. Run the
# product uninstall exactly once, only when this run's isolated receipt is
# present; the product validates every receipt-owned path itself, so the
# harness never guesses a unit name. The original failure remains the reported
# outcome; cleanup evidence is separate.
cleanup_product_uninstall() {
  [[ "$CLEANUP_ARMED" == true ]] || return 0
  [[ "$CLEANUP_ATTEMPTED" != true ]] || return 0
  CLEANUP_ATTEMPTED='true'
  if [[ "$UNINSTALL_ATTEMPTED" == true ]]; then
    CLEANUP_NOTE="the product uninstall was already attempted (exit ${UNINSTALL_EXIT:-unknown}, removed $UNINSTALL_REMOVED)"
    return 0
  fi
  if [[ -z "$RECEIPT_PATH" || -L "$RECEIPT_PATH" || ! -f "$RECEIPT_PATH" ]]; then
    CLEANUP_NOTE='no install receipt owned by this run is present; no uninstall was attempted'
    return 0
  fi
  local saved_phase="$PHASE"
  local saved_exit="$UNINSTALL_EXIT"
  local saved_removed="$UNINSTALL_REMOVED"
  run_uninstall
  PHASE="$saved_phase"
  CLEANUP_UNINSTALL_EXIT="$UNINSTALL_EXIT"
  CLEANUP_UNINSTALL_REMOVED="$UNINSTALL_REMOVED"
  UNINSTALL_EXIT="$saved_exit"
  UNINSTALL_REMOVED="$saved_removed"
  if [[ "$CLEANUP_UNINSTALL_EXIT" -eq 0 && "$CLEANUP_UNINSTALL_REMOVED" == true ]]; then
    CLEANUP_NOTE='the product uninstall removed the receipt-owned install'
  else
    CLEANUP_NOTE="the product uninstall did not prove removal (exit $CLEANUP_UNINSTALL_EXIT, removed $CLEANUP_UNINSTALL_REMOVED)"
  fi
}

# Reach the real GitHub-hosted user manager. The previous private manager was
# spawned under the runner temp directory, where the product and systemctl
# could not reliably reach it. Here the runtime directory and session bus are
# pinned to the verified uid under /run/user, and the ambient manager is never
# stopped or signalled.
prepare_linux_user_manager() {
  ACTUAL_UID="$(id -u)"
  ACTUAL_USER="$(id -un)"
  if [[ ! "$ACTUAL_UID" =~ ^[0-9]+$ || "$ACTUAL_UID" -eq 0 ]]; then
    USER_MANAGER_REASON="cannot establish a user manager for uid '$ACTUAL_UID'"
    return 0
  fi
  local passwd_entry passwd_name passwd_uid
  passwd_entry="$(getent passwd "$ACTUAL_USER" 2>/dev/null || true)"
  IFS=: read -r passwd_name _ passwd_uid _ _ ACCOUNT_HOME _ <<<"$passwd_entry" || true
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

  # Pin the runtime directory to the verified uid before any product install, so
  # no install path can silently inherit an unrelated runtime or bus.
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
      # Same deliberate unprivileged redirect into the user-owned artifact dir.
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

  if systemctl --user list-timers --all --no-pager \
    >"$ARTIFACT_DIR/user-manager-list-timers.txt" 2>&1; then
    USER_MANAGER_READY='true'
    USER_MANAGER_REASON="hosted user manager for uid $ACTUAL_UID is reachable through $XDG_RUNTIME_DIR and $DBUS_SESSION_BUS_ADDRESS"
  else
    USER_MANAGER_REASON='systemctl --user list-timers exited nonzero; see user-manager-list-timers.txt'
  fi
  return 0
}

# Confirm the live user manager reports the persistent account unit path and
# that every existing component is an owned, non-world-writable directory.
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

scheduler_query() {
  local out="$ARTIFACT_DIR/scheduler-query.txt"
  {
    printf '=== hosted user manager ===\n'
    printf 'actual_uid=%s\nactual_user=%s\n' "$ACTUAL_UID" "$ACTUAL_USER"
    printf 'XDG_RUNTIME_DIR=%s\nDBUS_SESSION_BUS_ADDRESS=%s\n' \
      "${XDG_RUNTIME_DIR:-}" "${DBUS_SESSION_BUS_ADDRESS:-}"
    printf '\n=== systemctl --user list-timers --all ===\n'
    systemctl --user list-timers --all --no-pager 2>&1 || true
    printf '\n=== systemctl --user show %s ===\n' "$TIMER_NAME"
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

# Ask the live manager for the effective ExecStart, then require the exact
# executable path and the exact [ferun, maintain, --inputs, inputs] vector.
# A substring in the unit file is not proof that the manager would run this
# binary with this argument vector.
verify_live_exec_start() {
  local exec_start
  if ! exec_start="$(systemctl --user show "$SERVICE_NAME" -p ExecStart --value 2>/dev/null)"; then
    printf '%s\n' "cannot read the live ExecStart for $SERVICE_NAME" >&2
    return 1
  fi
  python3 - "$exec_start" "$FERUN_HOSTED_BIN" "$SERVICE_NAME" "$ROOT/inputs.json" <<'PY'
import sys

raw, executable, unit, inputs = (value.strip() for value in sys.argv[1:])
prefix = "{ path="
# systemctl prints one line per ExecStart command, including with --value.
if len(raw.splitlines()) != 1 or raw.count(prefix) != 1:
    raise SystemExit(f"expected one live ExecStart for {unit}, observed {raw!r}")
if not raw.startswith(prefix) or not raw.endswith(" }"):
    raise SystemExit(f"unexpected live ExecStart for {unit}: {raw!r}")
body = raw[len(prefix) : -2]
fields = body.split(" ; ")
if len(fields) < 2 or not fields[1].startswith("argv[]="):
    raise SystemExit(f"live ExecStart for {unit} has no argv vector: {raw!r}")
path = fields[0]
argv = fields[1][len("argv[]=") :].split(" ")
if path != executable:
    raise SystemExit(
        f"live ExecStart executable for {unit} is {path!r}, expected {executable!r}"
    )
expected = [executable, "maintain", "--inputs", inputs]
if argv != expected:
    raise SystemExit(
        f"live ExecStart argv for {unit} is {argv!r}, expected {expected!r}"
    )
if fields[2:] and fields[2] != "ignore_errors=no":
    raise SystemExit(f"live ExecStart for {unit} has unexpected flags: {fields[2:]!r}")
PY
}

timer_is_registered_and_hourly() {
  local timer_path="$1"
  local service_path="$2"

  [[ -f "$timer_path" && -f "$service_path" ]] || return 1
  grep -qx 'OnCalendar=hourly' "$timer_path" || return 1
  grep -qx 'WantedBy=timers.target' "$timer_path" || return 1
  grep -qx 'Type=oneshot' "$service_path" || return 1
  verify_live_exec_start || return 1
  systemctl --user show "$TIMER_NAME" -p LoadState --value 2>/dev/null |
    grep -qx 'loaded' || return 1
  systemctl --user show "$TIMER_NAME" -p ActiveState --value 2>/dev/null |
    grep -qx 'active' || return 1
  systemctl --user show "$SERVICE_NAME" -p LoadState --value 2>/dev/null |
    grep -qx 'loaded' || return 1
  local fragment
  fragment="$(systemctl --user show "$TIMER_NAME" -p FragmentPath --value 2>/dev/null || true)"
  [[ "$fragment" == "$timer_path" ]] || return 1
  fragment="$(systemctl --user show "$SERVICE_NAME" -p FragmentPath --value 2>/dev/null || true)"
  [[ "$fragment" == "$service_path" ]] || return 1
  local next_elapse
  next_elapse="$(systemctl --user show "$TIMER_NAME" -p NextElapseUSecRealtime --value 2>/dev/null || true)"
  [[ -n "$next_elapse" && "$next_elapse" != n/a && "$next_elapse" != 0 ]] || return 1
}

# Report absence only when the manager answered for both receipt-scoped units
# and the exact enable link is gone. A nonzero systemctl result is recorded as
# `unavailable`, never as absence or presence.
query_task_absence() {
  local unit load_state status
  TASK_ABSENT='unavailable'
  TASK_ABSENT_REASON=''
  for unit in "$SERVICE_NAME" "$TIMER_NAME"; do
    [[ -n "$unit" ]] || continue
    set +e
    load_state="$(systemctl --user show "$unit" -p LoadState --value 2>&1)"
    status=$?
    set -e
    if [[ "$status" -ne 0 ]]; then
      TASK_ABSENT_REASON="systemctl --user show $unit exited $status: $(printf '%s' "$load_state" | tr '\n' ' ')"
      return 0
    fi
    if [[ -n "$load_state" && "$load_state" != 'not-found' ]]; then
      TASK_ABSENT='false'
      TASK_ABSENT_REASON="systemd unit $unit still reports LoadState=$load_state"
      return 0
    fi
  done
  if [[ -n "$ENABLE_LINK" && (-e "$ENABLE_LINK" || -L "$ENABLE_LINK") ]]; then
    TASK_ABSENT='false'
    TASK_ABSENT_REASON="systemd enable link $ENABLE_LINK still exists"
    return 0
  fi
  TASK_ABSENT='true'
}

run_uninstall() {
  PHASE='uninstall'
  UNINSTALL_ATTEMPTED='true'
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

verify_restoration() {
  local scaffold_ok=true
  cleanup_harness_scaffolding || scaffold_ok=false
  manifest_now >"$ARTIFACT_DIR/post-uninstall.manifest"
  if [[ "$scaffold_ok" == true ]] && state_matches_pre; then
    RESTORATION='exact'
  else
    RESTORATION='drift'
    cp "$ARTIFACT_DIR/post-uninstall.manifest" "$ARTIFACT_DIR/post-uninstall.mismatch" || true
    fail "uninstall did not restore the pre-install state exactly; see post-uninstall.mismatch"
  fi
  query_task_absence
  {
    printf 'service_unit=%s\n' "$SERVICE_NAME"
    systemctl --user show "$SERVICE_NAME" -p LoadState -p UnitFileState \
      -p FragmentPath --no-pager 2>&1 || true
    printf 'timer_unit=%s\n' "$TIMER_NAME"
    systemctl --user show "$TIMER_NAME" -p LoadState -p UnitFileState \
      -p FragmentPath --no-pager 2>&1 || true
    printf 'enable_link=%s present=%s\n' "$ENABLE_LINK" \
      "$(if [[ -e "$ENABLE_LINK" || -L "$ENABLE_LINK" ]]; then printf true; else printf false; fi)"
  } >"$ARTIFACT_DIR/post-uninstall-scheduler.txt"
  EXACT_ABSENT='false'
  case "$TASK_ABSENT" in
    true) EXACT_ABSENT='true' ;;
    false) fail "an owned scheduler unit or enable link is still present after uninstall: $TASK_ABSENT_REASON" ;;
    unavailable)
      log "diagnostic: cannot verify scheduler unit absence: $TASK_ABSENT_REASON; not claiming absence"
      ;;
  esac
}

installation_touched_artifacts() {
  local scaffold_ok=true
  cleanup_harness_scaffolding || scaffold_ok=false
  manifest_now >"$ARTIFACT_DIR/post-failed-install.manifest"
  [[ "$scaffold_ok" != true ]] || ! state_matches_pre
}

# A real install must refuse every inputs path whose worktree, target, or audit
# leaf resolves through an ancestor with either write bit set for group or
# others. Refusal must name the exact offending path and reason, and must happen
# before any owned artifact changes, including the default Cargo profile edit.
expect_install_refused_before_writes() {
  local label="$1"
  local inputs="$2"
  local offending="$3"
  local audit="$4"
  local before after before_audit after_audit exit_code stderr
  offending="$(realpath "$offending")"
  before="$(manifest_now)"
  before_audit="$(
    if [[ -f "$audit" ]]; then hash_file "$audit"; elif [[ -e "$audit" || -L "$audit" ]]; then printf present; else printf absent; fi
  )"
  set +e
  HOME="$ACCOUNT_HOME" "$FERUN_HOSTED_BIN" install \
    --inputs "$inputs" \
    --hook-root "$HOOK_ROOT" \
    --cargo "$LEGACY_CARGO" \
    --json >"$ARTIFACT_DIR/preflight-$label.stdout" 2>"$ARTIFACT_DIR/preflight-$label.stderr"
  exit_code=$?
  set -e
  if [[ "$exit_code" -eq 0 ]]; then
    # Remove only the receipt-owned result of the unexpected install before
    # reporting the failed refusal contract.
    run_uninstall
    fail "install accepted the $label path; a group/other-writable ancestor must be refused before any write"
  fi
  stderr="$(tr '\n' ' ' <"$ARTIFACT_DIR/preflight-$label.stderr" | sed 's/[[:space:]]\+/ /g; s/ $//')"
  [[ "$stderr" == *"$offending"* ]] ||
    fail "install refusal for $label did not name the offending path $offending; stderr: $stderr"
  [[ "$stderr" == *"ancestor is not a trusted directory"* ]] ||
    fail "install refusal for $label did not state the ancestor trust reason; stderr: $stderr"
  after="$(manifest_now)"
  after_audit="$(
    if [[ -f "$audit" ]]; then hash_file "$audit"; elif [[ -e "$audit" || -L "$audit" ]]; then printf present; else printf absent; fi
  )"
  [[ "$after" == "$before" ]] ||
    fail "install refusal for $label changed the pre-install state despite refusing; see preflight-$label.*"
  [[ "$after_audit" == "$before_audit" ]] ||
    fail "install refusal for $label changed the audit fixture $audit despite refusing"
  log "preflight: refused $label ancestor $offending with no writes"
}

# Exercise group- and other-writable ancestors for each path the shared
# MaintenanceInputs contract must trust: the worktree, the target below it, and
# the audit destination. The exact 0770/0707 fixture modes are asserted after
# chmod so the regression cannot pass because of the process umask.
run_install_preflight_regressions() {
  local base="$ROOT/preflight"
  local mode label anchor inputs audit
  mkdir -p "$base"
  chmod 700 "$base"
  for mode in 770 707; do
    if [[ "$mode" == 770 ]]; then
      label='group-writable'
    else
      label='other-writable'
    fi

    # Worktree ancestor: both worktree and target resolve through it.
    anchor="$base/$label-worktree"
    mkdir -p "$anchor/writable/repo/target"
    chmod 700 "$anchor" "$anchor/writable/repo" "$anchor/writable/repo/target"
    chmod "$mode" "$anchor/writable"
    [[ "$(stat -c '%a' "$anchor/writable")" == "$mode" ]] ||
      fail "preflight fixture $anchor/writable did not keep mode $mode"
    audit="$anchor/audit.jsonl"
    printf '{"sentinel":"preflight"}\n' >"$audit"
    chmod 600 "$audit"
    inputs="$anchor/inputs.json"
    write_maintenance_inputs "$inputs" "$anchor/writable/repo" \
      "$anchor/writable/repo/target" "$LEGACY_CARGO" "$audit"
    expect_install_refused_before_writes "$label-worktree" "$inputs" "$anchor/writable" "$audit"

    # Target ancestor: the worktree itself is trusted; only the target parent
    # carries the writable bit.
    anchor="$base/$label-target"
    mkdir -p "$anchor/repo/writable/target"
    chmod 700 "$anchor" "$anchor/repo" "$anchor/repo/writable/target"
    chmod "$mode" "$anchor/repo/writable"
    [[ "$(stat -c '%a' "$anchor/repo/writable")" == "$mode" ]] ||
      fail "preflight fixture $anchor/repo/writable did not keep mode $mode"
    audit="$anchor/audit.jsonl"
    printf '{"sentinel":"preflight"}\n' >"$audit"
    chmod 600 "$audit"
    inputs="$anchor/inputs.json"
    write_maintenance_inputs "$inputs" "$anchor/repo" \
      "$anchor/repo/writable/target" "$LEGACY_CARGO" "$audit"
    expect_install_refused_before_writes "$label-target" "$inputs" "$anchor/repo/writable" "$audit"

    # Audit ancestor: both repository paths are trusted; only the audit parent
    # carries the writable bit.
    anchor="$base/$label-audit"
    mkdir -p "$anchor/repo/target" "$anchor/writable"
    chmod 700 "$anchor" "$anchor/repo" "$anchor/repo/target"
    chmod "$mode" "$anchor/writable"
    [[ "$(stat -c '%a' "$anchor/writable")" == "$mode" ]] ||
      fail "preflight fixture $anchor/writable did not keep mode $mode"
    audit="$anchor/writable/audit.jsonl"
    printf '{"sentinel":"preflight"}\n' >"$audit"
    chmod 600 "$audit"
    inputs="$anchor/inputs.json"
    write_maintenance_inputs "$inputs" "$anchor/repo" \
      "$anchor/repo/target" "$LEGACY_CARGO" "$audit"
    expect_install_refused_before_writes "$label-audit" "$inputs" "$anchor/writable" "$audit"

    # A missing worktree and target below an unsafe existing prefix must be
    # rejected by the same trust walk, not admitted just because the suffix is
    # absent.
    anchor="$base/$label-missing-root"
    mkdir -p "$anchor/writable"
    chmod 700 "$anchor"
    chmod "$mode" "$anchor/writable"
    [[ "$(stat -c '%a' "$anchor/writable")" == "$mode" ]] ||
      fail "preflight fixture $anchor/writable did not keep mode $mode"
    audit="$anchor/audit.jsonl"
    printf '{"sentinel":"preflight"}\n' >"$audit"
    chmod 600 "$audit"
    inputs="$anchor/inputs.json"
    write_maintenance_inputs "$inputs" "$anchor/writable/missing-repo" \
      "$anchor/writable/missing-repo/target" "$LEGACY_CARGO" "$audit"
    expect_install_refused_before_writes "$label-missing-root" "$inputs" "$anchor/writable" "$audit"
  done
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
STATE_DIR="$XDG_STATE_DIR/ferun"
RECEIPT_PATH="$STATE_DIR/install-receipt.json"
SERVICE_PATH=''
TIMER_PATH=''
ORIGINAL_HOME="${HOME:-}"
ORIGINAL_RUSTUP_HOME="${RUSTUP_HOME:-$ORIGINAL_HOME/.rustup}"
LEGACY_CARGO="$(realpath "$FERUN_HOSTED_LEGACY_CARGO")"
LEGACY_RUSTC="${FERUN_HOSTED_LEGACY_RUSTC:-$(dirname "$LEGACY_CARGO")/rustc}"
[[ -x "$LEGACY_RUSTC" ]] ||
  usage_fail 'FERUN_HOSTED_LEGACY_RUSTC must name the matching Rust 1.91.1 compiler'
LEGACY_RUSTC="$(realpath "$LEGACY_RUSTC")"
case "$("$LEGACY_CARGO" --version)" in
  'cargo 1.91.1 '*) ;;
  *) usage_fail 'FERUN_HOSTED_LEGACY_CARGO must be exactly Cargo 1.91.1' ;;
esac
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

PHASE='user-manager'
prepare_linux_user_manager
if [[ "$USER_MANAGER_READY" != true ]]; then
  nonpass "$USER_MANAGER_REASON; no install was attempted"
fi
# Ferun selects this directory from the HOME of its own process. The manager's
# UnitPath is anchored in the passwd account home, so install and uninstall use
# that same account HOME; the harness process keeps its isolated HOME for Cargo,
# Git, XDG config/state, and the fixture.
SCHEDULER_DIR="$ACCOUNT_HOME/.config/systemd/user"
if ! path_check="$(verify_live_unit_path "$SCHEDULER_DIR" 2>&1)"; then
  nonpass "$path_check; no install was attempted"
fi

write_fixture "$ROOT" "$LEGACY_CARGO" "$LEGACY_RUSTC"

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

# Refuse group/other-writable ancestors before creating harness scaffolding or
# taking the install-cleanup arm for the real lifecycle.
PHASE='preflight'
CLEANUP_ARMED='true'
run_install_preflight_regressions

# Create only previously absent empty scaffolding after the baseline is
# recorded. Cleanup removes those exact empty directories again (never
# recursively, never a guessed product path), and reports that separately from
# the product uninstall.
prepare_harness_scaffolding

PHASE='install'
# Arm receipt-scoped cleanup around the install attempt. Any later failure
# uses only this run's isolated receipt; without a receipt nothing is removed.
CLEANUP_ARMED='true'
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
  if installation_touched_artifacts; then
    if [[ -L "$RECEIPT_PATH" || ! -f "$RECEIPT_PATH" ]]; then
      fail 'install refused with restoration drift but without a residual product receipt'
    fi
    HOOK_INSTALLED="$(if [[ "$(snapshot_tree "$HOOK_ROOT")" != "$PRE_HOOK_TREE" ]]; then printf true; else printf false; fi)"
    PROFILE_INSTALLED="$(if [[ -f "$CARGO_HOME_DIR/config.toml" && "$(hash_file "$CARGO_HOME_DIR/config.toml")" != "$PRE_CARGO_HASH" ]]; then printf true; else printf false; fi)"
    log 'install refused after changing owned artifacts; requiring exact uninstall restoration'
    run_uninstall
    if [[ "$UNINSTALL_EXIT" -ne 0 ]]; then
      fail "partial install was refused but uninstall failed: $(tr '\n' ' ' <"$ARTIFACT_DIR/uninstall.stderr")"
    fi
    require_uninstall_removed 'refused partial install'
    verify_restoration
    REFUSED_REASON="install refused after a partial install; hook/profile were asserted and uninstall restored the pre-install state exactly: $INSTALL_REASON"
    if [[ "$TASK_ABSENT" == unavailable ]]; then
      REFUSED_REASON="$REFUSED_REASON; timer absence is unverified: $TASK_ABSENT_REASON"
    fi
    nonpass "$REFUSED_REASON"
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
scheduler = report.get("scheduler", {})
if scheduler.get("registered") is not True:
    raise SystemExit("install report says the scheduler is not registered")
if scheduler.get("non_registration"):
    raise SystemExit("registered scheduler still claims a typed non-registration")
files = scheduler.get("files")
if not isinstance(files, list) or len(files) != 2:
    raise SystemExit("install report does not contain exactly two owned scheduler files")
services = [path for path in files if isinstance(path, str) and path.endswith(".service")]
timers = [path for path in files if isinstance(path, str) and path.endswith(".timer")]
if len(services) != 1 or len(timers) != 1:
    raise SystemExit("install report does not contain one owned service and one owned timer")
print("hook_path\t" + report["hook"]["hook_path"])
print("hook_sha256\t" + report["hook"]["sha256"])
print("registered\t" + str(bool(scheduler.get("registered"))).lower())
print("non_registration\t" + str(scheduler.get("non_registration") or ""))
print("definition_dir\t" + str(scheduler.get("definition_dir", "")))
print("service_path\t" + services[0])
print("timer_path\t" + timers[0])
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
  fail 'ferun install exited successfully but its JSON report is not the expected registered systemd contract'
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
REPORT_DEFINITION_DIR="$(field definition_dir)"
REPORT_SERVICE_PATH="$(field service_path)"
REPORT_TIMER_PATH="$(field timer_path)"

DEFINITION_DIR="$REPORT_DEFINITION_DIR"
SERVICE_PATH="$REPORT_SERVICE_PATH"
TIMER_PATH="$REPORT_TIMER_PATH"
SERVICE_NAME="$(basename "$SERVICE_PATH")"
TIMER_NAME="$(basename "$TIMER_PATH")"
ENABLE_LINK="$DEFINITION_DIR/$SYSTEMD_WANTS_DIR/$TIMER_NAME"
SCHEDULER_REGISTERED='true'
if [[ "$DEFINITION_DIR" != "$SCHEDULER_DIR" || ! -d "$DEFINITION_DIR" ]]; then
  fail "install reported an unverified scheduler definition directory: $DEFINITION_DIR (expected $SCHEDULER_DIR)"
fi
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
if ! grep -qx 'Type=oneshot' "$SERVICE_PATH" ||
  ! verify_live_exec_start; then
  fail 'installed service is not the live exact ferun maintain --inputs argv for this binary'
fi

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
if [[ "$USER_MANAGER_READY" != true ]]; then
  log "diagnostic: $USER_MANAGER_REASON"
  run_uninstall
  if [[ "$UNINSTALL_EXIT" -ne 0 ]]; then
    fail "cannot verify registration because the hosted user manager is unavailable, and uninstall failed: $(tr '\n' ' ' <"$ARTIFACT_DIR/uninstall.stderr")"
  fi
  require_uninstall_removed 'unavailable user manager'
  verify_restoration
  nonpass "install succeeded but the hosted user manager is unavailable ($USER_MANAGER_REASON); the timer could not be listed or verified, and uninstall restored the pre-install state (task absence: $TASK_ABSENT)"
fi
if timer_is_registered_and_hourly "$TIMER_PATH" "$SERVICE_PATH"; then
  SCHEDULER_REGISTERED='true'
else
  SCHEDULER_REGISTERED='false'
  fail "install succeeded without a loaded user/hourly timer; the default Linux backend must register the timer, and no typed non-registration was reported (got '$REPORT_NON_REGISTRATION')"
fi

PHASE='trigger'
# Registration was proven above. Stop only this timer so an hourly job cannot
# race the explicit systemd start, and reject any already-dispatched work.
systemctl --user stop "$TIMER_NAME" >"$ARTIFACT_DIR/trigger-isolation.log" 2>&1 ||
  fail 'cannot stop the verified fixture timer before testing its service; see trigger-isolation.log'
TIMER_STATE="$(systemctl --user show "$TIMER_NAME" -p ActiveState --value)" || fail 'cannot query fixture timer state'
SERVICE_STATE="$(systemctl --user show "$SERVICE_NAME" -p ActiveState --value)" || fail 'cannot query fixture service state'
SERVICE_JOB="$(systemctl --user show "$SERVICE_NAME" --all -p Job)" || fail 'cannot query fixture service job'
if ! [[ "$TIMER_STATE" == inactive && "$SERVICE_STATE" == inactive && "$SERVICE_JOB" == Job= ]]; then
  fail "fixture service is not isolated (timer=$TIMER_STATE, service=$SERVICE_STATE, observed job=$SERVICE_JOB; expected inactive/inactive/Job=)"
fi
AUDIT_PATH="$ROOT/audit.jsonl"
EXPECTED_ARTIFACT="$(cat "$ROOT/expected-artifact-path")"
if ! [[ ! -e "$AUDIT_PATH" && ! -L "$AUDIT_PATH" ]] || [[ ! -d "$EXPECTED_ARTIFACT" ]]; then
  fail 'fixture audit baseline is not fresh (audit already exists or the aged artifact is missing); refusing to credit an earlier invocation'
fi
BEFORE_INVOCATION="$(systemctl --user show "$SERVICE_NAME" -p InvocationID --value)" || fail 'cannot query baseline invocation ID'
set +e
timeout --signal=TERM --kill-after=30s "${START_TIMEOUT_SECONDS}s" \
  systemctl --user start "$SERVICE_NAME" \
  >"$ARTIFACT_DIR/trigger.stdout" 2>"$ARTIFACT_DIR/trigger.stderr"
TRIGGER_STATUS=$?
set -e
TRIGGER_COUNT=1
if command -v journalctl >/dev/null 2>&1; then
  journalctl --user -u "$SERVICE_NAME" -n 100 --no-pager -o cat \
    >>"$ARTIFACT_DIR/trigger.stdout" 2>&1 || true
fi
systemctl --user status "$SERVICE_NAME" --no-pager \
  >>"$ARTIFACT_DIR/trigger.stdout" 2>&1 || true
AFTER_RESULT="$(systemctl --user show "$SERVICE_NAME" -p Result --value 2>/dev/null || true)"
AFTER_EXIT="$(systemctl --user show "$SERVICE_NAME" -p ExecMainStatus --value 2>/dev/null || true)"
AFTER_INVOCATION="$(systemctl --user show "$SERVICE_NAME" -p InvocationID --value 2>/dev/null || true)"
AFTER_TIMER_STATE="$(systemctl --user show "$TIMER_NAME" -p ActiveState --value 2>/dev/null || true)"

COMPLETION='failed'
if [[ "$TRIGGER_STATUS" -eq 124 ]]; then
  TIMED_OUT='true'
  COMPLETION='timeout'
elif [[ "$TRIGGER_STATUS" -eq 0 && "$AFTER_RESULT" == success &&
  "$AFTER_EXIT" == 0 && "$AFTER_TIMER_STATE" == inactive &&
  "$AFTER_INVOCATION" =~ ^[0-9a-f]{32}$ && "$AFTER_INVOCATION" != 00000000000000000000000000000000 &&
  "$AFTER_INVOCATION" != "$BEFORE_INVOCATION" ]]; then
  COMPLETION='verified'
fi
{
  printf 'trigger_status\t%s\n' "$TRIGGER_STATUS"
  printf 'timed_out\t%s\n' "$TIMED_OUT"
  printf 'timeout_seconds\t%s\n' "$START_TIMEOUT_SECONDS"
  printf 'timer_before\t%s\n' "$TIMER_STATE"
  printf 'timer_after\t%s\n' "$AFTER_TIMER_STATE"
  printf 'service_before\t%s\n' "$SERVICE_STATE"
  printf 'service_job_before\t%s\n' "$SERVICE_JOB"
  printf 'audit_before\tabsent\n'
  printf 'before_invocation\t%s\n' "$BEFORE_INVOCATION"
  printf 'after_invocation\t%s\n' "$AFTER_INVOCATION"
  printf 'result\t%s\n' "$AFTER_RESULT"
  printf 'exec_main_status\t%s\n' "$AFTER_EXIT"
  printf 'completion\t%s\n' "$COMPLETION"
} >"$ARTIFACT_DIR/trigger-verification.txt"

AUDIT_CAPTURED='false'
if [[ "$COMPLETION" == verified && -f "$AUDIT_PATH" && ! -L "$AUDIT_PATH" ]]; then
  cp "$AUDIT_PATH" "$ARTIFACT_DIR/audit.jsonl"
  AUDIT_CAPTURED='true'
fi

run_uninstall
if [[ "$UNINSTALL_EXIT" -ne 0 ]]; then
  fail "uninstall failed after the native service start: $(tr '\n' ' ' <"$ARTIFACT_DIR/uninstall.stderr")"
fi
require_uninstall_removed 'complete lifecycle'
verify_restoration

if [[ "$COMPLETION" != verified ]]; then
  if [[ "$TIMED_OUT" == true ]]; then
    nonpass "the registered service was started once but timed out after ${START_TIMEOUT_SECONDS}s (result=$AFTER_RESULT, exec=$AFTER_EXIT); uninstall removed the timer and restored the pre-install state"
  fi
  nonpass "the registered service was started once but the isolated invocation could not be verified (result=$AFTER_RESULT, exec=$AFTER_EXIT); uninstall removed the timer and restored the pre-install state"
fi

PHASE='audit'
if [[ "$AUDIT_CAPTURED" != true ]]; then
  fail 'the new systemd invocation completed but did not create the configured ferun.audit/v1 file; no full lifecycle pass is claimed'
fi
if ! python3 - "$ARTIFACT_DIR/audit.jsonl" "$EXPECTED_ARTIFACT" >"$ARTIFACT_DIR/audit.fields" <<'PY'
import json
import sys

path, expected_artifact = sys.argv[1:]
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
  fail 'the isolated systemd invocation produced no positive ferun.audit/v1 record for this fixture; no full lifecycle pass is claimed'
fi
AUDIT_RECORDS="$(awk -F '\t' '$1 == "records" { print $2 }' "$ARTIFACT_DIR/audit.fields")"
AUDIT_ACTION="$(awk -F '\t' '$1 == "action" { print $2 }' "$ARTIFACT_DIR/audit.fields")"
AUDIT_COMMAND="$(awk -F '\t' '$1 == "command" { print $2 }' "$ARTIFACT_DIR/audit.fields")"
AUDIT_TS="$(awk -F '\t' '$1 == "ts" { print $2 }' "$ARTIFACT_DIR/audit.fields")"

if [[ "$REPORT_APPLY_SUPPORTED" != true ]]; then
  nonpass 'the scheduled maintenance unit completed with a positive audit record, but the install report says GC/dedupe apply is unsupported on this target; no full lifecycle pass is claimed'
fi
if [[ "$USER_MANAGER_READY" != true ]]; then
  nonpass "the lifecycle otherwise completed but the hosted user manager was unavailable ($USER_MANAGER_REASON); no pass is claimed"
fi
if [[ "$TASK_ABSENT" != true ]]; then
  nonpass "the lifecycle completed but timer absence could not be verified ($TASK_ABSENT_REASON); no pass is claimed"
fi

PHASE='complete'
finish pass 0 "real install, live exact ExecStart, hourly user timer query, one native trigger, verified completion, positive fresh ferun.audit/v1 ($AUDIT_COMMAND/$AUDIT_ACTION), uninstall, timer disappearance, and exact pre-install restoration all passed"
