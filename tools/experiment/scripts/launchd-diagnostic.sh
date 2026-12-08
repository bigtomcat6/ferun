#!/usr/bin/env bash
# Focused hosted launchd bootstrap diagnostic.
#
# This is diagnostic-only.  It never runs a formal experiment, never starts a
# maintenance job, never uses sudo and never calls `ferun maintain`.  It either
# consumes one fresh product attempt child or runs one focused `ferun install`
# with the product's FERUN_LAUNCHD_DIAGNOSTICS_DIR opt-in, then performs one
# sequential 2x2 bootstrap comparison:
#
#   actual failed plist | minimal /usr/bin/true plist
#   real runner HOME/Library/LaunchAgents | isolated HOME on the APFS image
#
# PR4 layout consumed (never uploaded):
#   <diagnostics>/attempt-<nonce>/definition.plist.bytes   exact private bytes
#   <diagnostics>/attempt-<nonce>/bootstrap-before.txt    pre-bootstrap facts
#   <diagnostics>/attempt-<nonce>/bootstrap-result.json   structured result
#
# The exact private bytes stay in the runner-private work directory.  Only
# redacted result/probe/stat/owners/log artifacts are written under --out for
# upload.  Each cell requires the exact label to be verifiably absent
# (status-only probe), verifies the actual plist has no immediate/persistent
# non-timer trigger, and bootstraps in the same gui/<uid> domain.  Cleanup is
# status-only: a confirmed-absent target may remove only an independently owned
# file; a present/unknown target is ambiguous and is left for recovery
# (pending), never booted out from parsed text.  The result is evidence, not a
# root-cause claim.
#
# Inert entry points (no launchctl/mount/write):
#   launchd-diagnostic.sh --check
#   launchd-diagnostic.sh --plist-check FILE
#   launchd-diagnostic.sh --redact HOME [MOUNT] < input
#
# Hosted run (macOS, GitHub-hosted, non-root):
#   launchd-diagnostic.sh run --product-bin ABS_FERUN --out DIR
#   launchd-diagnostic.sh run --diagnostics DIR --out DIR
#   launchd-diagnostic.sh cleanup --out DIR
#
# Exit codes: 0 evidence complete, 1 harness/cleanup failure, 2 usage,
# 3 blocked (missing/unsafe input or unavailable APFS mount).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=launchd-evidence.sh
. "$SCRIPT_DIR/launchd-evidence.sh"

DOMAIN="gui/$(id -u)"
CONTROL_LABEL="io.github.ferun.launchd-diagnostic.control"
SCHEMA="ferun.launchd-diagnostic/v1"

PLIST_CHECK_PY="$(cat <<'PY'
import json
import os
import plistlib
import re
import sys

path = sys.argv[1]
FORBIDDEN = (
    "RunAtLoad",
    "KeepAlive",
    "WatchPaths",
    "QueueDirectories",
    "StartOnMount",
    "MachServices",
    "Sockets",
    "LaunchEvents",
)
result = {
    "schema": "ferun.launchd.plist-check/v1",
    "path": path,
    "ok": False,
    "timer_only": False,
    "label": None,
    "start_interval": None,
    "forbidden_keys": [],
    "environment_keys": [],
    "errors": [],
}
try:
    with open(path, "rb") as stream:
        document = plistlib.load(stream)
except Exception as error:  # noqa: BLE001 - report the literal parse failure
    result["errors"].append(f"parse: {error}")
    print(json.dumps(result, sort_keys=True))
    sys.exit(1)

if not isinstance(document, dict):
    result["errors"].append("top level is not a dictionary")
else:
    label = document.get("Label")
    if not isinstance(label, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,255}", label):
        result["errors"].append("Label is not a bounded launchd label")
    else:
        result["label"] = label
    argv = document.get("ProgramArguments")
    if (
        not isinstance(argv, list)
        or not argv
        or not all(isinstance(value, str) and value for value in argv)
    ):
        result["errors"].append("ProgramArguments must be a non-empty string array")
    elif not os.path.isabs(argv[0]):
        result["errors"].append("ProgramArguments[0] must be absolute")
    interval = document.get("StartInterval")
    timer_only = (
        isinstance(interval, int)
        and not isinstance(interval, bool)
        and interval > 0
    ) and "StartCalendarInterval" not in document
    if isinstance(interval, int) and not isinstance(interval, bool):
        result["start_interval"] = interval
    if not timer_only:
        result["errors"].append(
            "exact hourly-only non-immediate StartInterval timer required (StartCalendarInterval and other timers refused)"
        )
    if timer_only and interval != 3600:
        result["errors"].append("StartInterval must be exactly 3600 seconds")
    forbidden = [key for key in FORBIDDEN if key in document]
    result["forbidden_keys"] = forbidden
    for key in forbidden:
        result["errors"].append(f"forbidden non-timer trigger: {key}")
    environment = document.get("EnvironmentVariables")
    if isinstance(environment, dict):
        # Key names only; never copy ambient values into the uploaded JSON.
        result["environment_keys"] = sorted(str(key) for key in environment)
    result["timer_only"] = timer_only and not forbidden and interval == 3600
    result["ok"] = not result["errors"]
print(json.dumps(result, sort_keys=True))
sys.exit(0 if result["ok"] else 3)
PY
)"

PRIVATE_CHECK_PY="$(cat <<'PY'
import json
import os
import sys

path = sys.argv[1]
result = {"path": path, "ok": False, "errors": []}
try:
    st = os.lstat(path)
except OSError as error:
    result["errors"].append(f"stat: {error}")
else:
    result.update({
        "uid": st.st_uid,
        "gid": st.st_gid,
        "mode": oct(st.st_mode & 0o7777),
        "size": st.st_size,
        "regular": os.path.isfile(path) and not os.path.islink(path),
    })
    if not result["regular"]:
        result["errors"].append("not a regular non-symlink file")
    if st.st_uid != os.geteuid():
        result["errors"].append("not owned by the effective user")
    if st.st_mode & 0o077:
        result["errors"].append("mode permits group/other access")
    if st.st_size <= 0 or st.st_size > 1048576:
        result["errors"].append("size outside the 1..1048576 byte allowance")
    result["ok"] = not result["errors"]
print(json.dumps(result, sort_keys=True))
sys.exit(0 if result["ok"] else 3)
PY
)"

usage() {
    cat <<'USAGE'
usage: launchd-diagnostic.sh <command>

  --check                       inert: validate tools and print the 2x2 plan
  --plist-check FILE            inert: validate timer-only trigger/label/argv
  --redact HOME [MOUNT]         inert: filter stdin for upload
  run --product-bin BIN --out DIR       hosted: focused install then 2x2
  run --diagnostics DIR --out DIR       hosted: consume one attempt child then 2x2
  cleanup --out DIR             hosted: detach/verify only this run's state
USAGE
}

fail() {
    printf 'launchd-diagnostic: %s\n' "$*" >&2
    exit "${2:-1}"
}

require_hosted() {
    [ "${GITHUB_ACTIONS:-}" = "true" ] ||
        fail "GITHUB_ACTIONS=true is required; this command is hosted-only"
    [ "${RUNNER_ENVIRONMENT:-}" = "github-hosted" ] ||
        fail "RUNNER_ENVIRONMENT=github-hosted is required"
    [ "$(uname -s)" = "Darwin" ] || fail "this diagnostic is macOS/launchd only"
    [ "$(uname -m)" = "x86_64" ] ||
        fail "this diagnostic targets the macos-26-intel x86_64 runner"
    [ "$(id -u)" != "0" ] || fail "must run as the non-elevated GUI user"
    [ "$(id -u)" = "$(id -ru)" ] || fail "effective and real uid must match"
    : "${HOME:?HOME must be set}"
    : "${RUNNER_TEMP:?RUNNER_TEMP must be set}"
    [ -d "$HOME/Library" ] || fail "real runner HOME has no Library directory"
}

check_commands() {
    local name
    command -v python3 >/dev/null 2>&1 || fail "required command missing: python3"
    [ "$(uname -s)" = "Darwin" ] || return 0
    for name in /bin/launchctl /usr/bin/plutil /usr/bin/log \
        /usr/bin/hdiutil /usr/sbin/diskutil /usr/bin/stat; do
        [ -x "$name" ] || fail "required command missing: $name"
    done
}

print_plan() {
    cat <<'PLAN'
mode=diagnostic-only
formal_experiment=never
domain=gui/<uid>
cells=sequential
  01 actual  real      HOME/Library/LaunchAgents
  02 control real      HOME/Library/LaunchAgents
  03 actual  isolated  APFS image HOME/Library/LaunchAgents
  04 control isolated  APFS image HOME/Library/LaunchAgents
control_program=/usr/bin/true
control_trigger=StartInterval 3600
private_bytes=definition.plist.bytes (never uploaded)
safety=no-sudo no-ferun-maintain no-kickstart exact-label-absent status-only-probe pending-on-ambiguity
PLAN
}

mode_check() {
    check_commands
    if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
        require_hosted
    fi
    print_plan
}

mode_plist_check() {
    [ "$#" -eq 1 ] || {
        usage >&2
        exit 2
    }
    python3 -c "$PLIST_CHECK_PY" "$1"
}

mode_redact() {
    [ "$#" -ge 1 ] || {
        usage >&2
        exit 2
    }
    launchd_evidence_redact "$1" "${2:-}"
}

set_run_paths() {
    local key
    OUT="$(python3 - "$RUNNER_TEMP" "$1" <<'PY'
import pathlib
import sys

temp = pathlib.Path(sys.argv[1]).resolve(strict=True)
out = pathlib.Path(sys.argv[2]).resolve()
parts = out.relative_to(temp).parts
if not parts or parts[0] == "launchd-diagnostic-work":
    sys.exit("output must be under RUNNER_TEMP and outside private work")
print(out)
PY
    )" || fail "unsafe output directory" 2
    key="$(printf '%s' "$OUT" | shasum -a 256 | awk '{print $1}')"
    WORK_PARENT="$(cd "$RUNNER_TEMP" && pwd -P)/launchd-diagnostic-work"
    WORK="$WORK_PARENT/$key"
}

private_dir() {
    local owner mode
    [ ! -L "$1" ] && [ -d "$1" ] || return 1
    owner="$(/usr/bin/stat -f '%u' "$1" 2>/dev/null)" || return 1
    mode="$(/usr/bin/stat -f '%Mp%Lp' "$1" 2>/dev/null)" || return 1
    private_dir_owner_mode_ok "$owner" "$mode" "$(id -u)"
}

write_control() {
    local path="$1"
    python3 - "$path" "$CONTROL_LABEL" <<'PY'
import plistlib
import sys

path, label = sys.argv[1:3]
document = {
    "Label": label,
    "ProgramArguments": ["/usr/bin/true"],
    "StartInterval": 3600,
}
with open(path, "wb") as stream:
    plistlib.dump(document, stream, fmt=plistlib.FMT_XML, sort_keys=True)
PY
}

create_isolated_mount() {
    ISO_IMAGE="$WORK/apfs.sparseimage"
    ISO_MOUNT="$WORK/apfs"
    ISO_HOME="$ISO_MOUNT/home"
    mkdir -p "$WORK/isolated"
    if ! /usr/bin/hdiutil create -quiet -type SPARSE -size 1g -fs APFS \
        -volname "FerunLaunchdDiagnostic" "$ISO_IMAGE" \
        >"$WORK/isolated/create.txt" 2>&1; then
        ISOLATED_ERROR="hdiutil create failed"
        return 1
    fi
    if ! /usr/bin/hdiutil attach -nobrowse -mountpoint "$ISO_MOUNT" "$ISO_IMAGE" \
        >"$WORK/isolated/attach.txt" 2>&1; then
        ISOLATED_ERROR="hdiutil attach failed"
        return 1
    fi
    if ! mount | grep -F " on $ISO_MOUNT " >/dev/null 2>&1; then
        ISOLATED_ERROR="APFS image did not mount"
        return 1
    fi
    launchd_evidence_diskutil "$ISO_MOUNT" "$OUT/isolated/diskutil"
    mkdir -p "$ISO_HOME/Library/LaunchAgents" || return 1
    chmod 0755 "$ISO_HOME" "$ISO_HOME/Library" "$ISO_HOME/Library/LaunchAgents" || return 1
    return 0
}

# One focused, unmeasured product install.  It uses the same isolated APFS
# HOME as the diagnostic cells, so the private exact bytes and the replayed
# cells refer to the same old HOME mount.  Install success is uninstalled
# through the product before the label-absence checks; install failure is
# left as evidence and its rollback is expected to remove the registration.
focused_install() {
    local bin="$1" cargo diag install_rc=0 uninstall_rc=0
    local hook_root="$WORK/install/repo"
    [ -x "$bin" ] || fail "product binary is not executable: $bin" 3
    cargo="$(command -v cargo 2>/dev/null || true)"
    if command -v rustup >/dev/null 2>&1; then
        local resolved
        resolved="$(rustup which cargo 2>/dev/null || true)"
        [ -n "$resolved" ] && cargo="$resolved"
    fi
    [ -n "$cargo" ] && [ -x "$cargo" ] ||
        fail "cannot resolve an absolute Cargo executable" 3
    mkdir -p "$hook_root" "$ISO_HOME/.cargo" "$ISO_HOME/tmp" "$WORK/install"
    python3 - "$WORK/install/inputs.json" "$hook_root" "$hook_root/target" \
        "$cargo" "$WORK/install/audit.jsonl" <<'PY'
import json
import sys

out, worktree, target, cargo, audit = sys.argv[1:6]
payload = {
    "schema": "ferun.maintenance.inputs/v1",
    "targets": [{
        "worktree": worktree,
        "target": target,
        "cargo": cargo,
        "audit": audit,
    }],
}
with open(out, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
    # Fresh private diagnostics root: exactly one attempt child must appear.
    mkdir -m 0700 "$WORK/diagnostics"
    : >"$WORK/product-pending"
    (
        # Fix the hook and config locations that rollback verification checks.
        env -i HOME="$ISO_HOME" CARGO_HOME="$ISO_HOME/.cargo" \
            TMPDIR="$ISO_HOME/tmp" PATH="${PATH:-/usr/bin:/bin:/usr/sbin:/sbin}" \
            GIT_CONFIG_SYSTEM=/dev/null GIT_CONFIG_GLOBAL="$ISO_HOME/.gitconfig" \
            FERUN_LAUNCHD_DIAGNOSTICS_DIR="$WORK/diagnostics" \
            "$bin" install --inputs "$WORK/install/inputs.json" \
            --hook-root "$hook_root" --cargo "$cargo" --json
    ) >"$WORK/install/install.stdout.json" 2>"$WORK/install/install.stderr.log" || install_rc=$?
    echo "$install_rc" >"$OUT/install-rc.txt"
    if [ "$install_rc" -eq 0 ]; then
        # The focused install must not leave its own registration behind for
        # the replay; use only the product uninstall, never manual bootout.
        (
            env -i HOME="$ISO_HOME" CARGO_HOME="$ISO_HOME/.cargo" \
                TMPDIR="$ISO_HOME/tmp" PATH="${PATH:-/usr/bin:/bin:/usr/sbin:/sbin}" \
                GIT_CONFIG_SYSTEM=/dev/null GIT_CONFIG_GLOBAL="$ISO_HOME/.gitconfig" \
                "$bin" uninstall --json
        ) >"$WORK/install/uninstall.stdout.json" 2>"$WORK/install/uninstall.stderr.log" || uninstall_rc=$?
        echo "$uninstall_rc" >"$OUT/uninstall-rc.txt"
        if [ "$uninstall_rc" -ne 0 ]; then
            fail "focused install succeeded but product uninstall exited $uninstall_rc; refusing to replay with a live receipt-owned label" 3
        fi
        verify_product_cleanup "$WORK/install/install.stdout.json" ||
            fail "focused uninstall did not prove product-owned receipt/definition/log cleanup and exact label absence; retaining recovery and refusing replay" 3
        rm "$WORK/product-pending"
    elif [ "$install_rc" -ge 126 ]; then
        fail "focused install interrupted or not executed; leaving product state untouched" 3
    fi
    return 0
}

# Authenticated product-owned cleanup for the focused install.  Label absence
# alone is insufficient: the product receipt, definition and both owned log
# paths must be gone, under the same isolated HOME, with an exact GUI label.
# On any doubt the caller keeps product-pending, so replay and detach stay
# blocked until the product-owned cleanup is verified.
verify_product_cleanup() {
    local report="$1" mode="${2:-uninstall}" evidence target receipt definition owned_stdout owned_stderr verifier
    if [ "$mode" = rollback ]; then
        # A failed bootstrap has no install JSON. Bind the absence probe to the
        # exact private attempt bytes (and to the bytes selected for replay).
        verifier="$(cat <<'PY'
import hashlib, plistlib, re, subprocess

attempt, home, work, replay_sha = sys.argv[1:5]
match = re.fullmatch(r"attempt-([0-9a-f]{32})", os.path.basename(attempt))
if not match or os.path.dirname(attempt) != os.path.join(work, "diagnostics"):
    sys.exit("not the focused product's private attempt")
label = f"io.github.ferun.maintenance.{match.group(1)}"
state = os.path.join(home, "Library", "Application Support", "ferun")
stdout = os.path.join(state, label + ".stdout.log")
stderr = os.path.join(state, label + ".stderr.log")

def absent(path):
    directory, name = os.path.split(path)
    try:
        with launchd_trusted_dir(directory) as parent:
            os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return True
    return False

try:
    for directory in (os.path.dirname(attempt), attempt):
        with launchd_trusted_dir(directory) as fd:
            meta = os.fstat(fd)
            if meta.st_uid != os.geteuid() or meta.st_mode & 0o077:
                sys.exit("diagnostic attempt is not owner-only")
    raw = read_launchd_private_file(os.path.join(attempt, "definition.plist.bytes"))
    doc = plistlib.loads(raw)
    if (hashlib.sha256(raw).hexdigest() != replay_sha or not isinstance(doc, dict)
            or doc.get("Label") != label or doc.get("StandardOutPath") != stdout
            or doc.get("StandardErrorPath") != stderr):
        sys.exit("private attempt does not bind exact label and log paths")
    with launchd_trusted_dir(home):
        pass
    for path in (os.path.join(state, "install-receipt.json"), stdout, stderr,
                 os.path.join(home, "Library", "LaunchAgents", "io.github.ferun.maintenance.plist"),
                 os.path.join(home, ".cargo", "config.toml"),
                 os.path.join(work, "install", "repo", "post-checkout")):
        if not absent(path):
            sys.exit(f"focused product residue remains: {path}")
    config = os.path.join(home, ".gitconfig")
    if not absent(config):
        if not stat.S_ISREG(os.lstat(config).st_mode) or subprocess.run(
            ["/usr/bin/git", "config", "--file", config, "--get", "core.hooksPath"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ).returncode != 1:
            sys.exit("focused product global hooks config is not verifiably clear")
except (OSError, ValueError, plistlib.InvalidFileException):
    sys.exit("cannot prove private focused attempt and product path absence")
print(label)
PY
)"
        target="$(python3 -c "$LAUNCHD_TRUST_PY"$'\n'"$verifier" \
            "$report" "$ISO_HOME" "$WORK" "$ACTUAL_SHA")" || return 1
        probe_status "$target" "$OUT/input" || return 1
        [ "$PROBE_STATUS" = absent ]
        return $?
    fi
    [ -f "$report" ] || return 1
    evidence="$(python3 - "$report" "$ISO_HOME" <<'PY'
import json
import os
import re
import sys

report_path, home = sys.argv[1:3]
try:
    with open(report_path, encoding="utf-8") as stream:
        report = json.load(stream)
except Exception:
    raise SystemExit(1)
if not isinstance(report, dict) or report.get("schema") != "ferun.install/v1":
    raise SystemExit(1)
scheduler = report.get("scheduler")
if not isinstance(scheduler, dict):
    raise SystemExit(1)
service_target = scheduler.get("service_target")
stdout_path = scheduler.get("stdout_path")
stderr_path = scheduler.get("stderr_path")
receipt = report.get("receipt")
files = scheduler.get("files")
if (not isinstance(service_target, str)
        or not isinstance(stdout_path, str)
        or not isinstance(stderr_path, str)
        or not isinstance(receipt, str)
        or not isinstance(files, list) or len(files) != 1
        or not isinstance(files[0], str)):
    raise SystemExit(1)
state_dir = os.path.join(home, "Library", "Application Support", "ferun")
launch_agents = os.path.join(home, "Library", "LaunchAgents")
checks = (
    (receipt, state_dir, None),
    (stdout_path, state_dir, None),
    (stderr_path, state_dir, None),
    (files[0], launch_agents, "io.github.ferun.maintenance.plist"),
)
for path, parent, name in checks:
    if not os.path.isabs(path) or os.path.dirname(path) != parent:
        raise SystemExit(1)
    if name is not None and os.path.basename(path) != name:
        raise SystemExit(1)
    if os.path.islink(path):
        raise SystemExit(1)
match = re.fullmatch(
    r"gui/([0-9]+)/(io\.github\.ferun\.maintenance\.[0-9a-f]{32})",
    service_target,
)
if not match or match.group(1) != str(os.getuid()):
    raise SystemExit(1)
print(service_target, receipt, files[0], stdout_path, stderr_path, sep="\n")
PY
    )" || return 1
    target="$(printf '%s\n' "$evidence" | sed -n '1p')"
    receipt="$(printf '%s\n' "$evidence" | sed -n '2p')"
    definition="$(printf '%s\n' "$evidence" | sed -n '3p')"
    owned_stdout="$(printf '%s\n' "$evidence" | sed -n '4p')"
    owned_stderr="$(printf '%s\n' "$evidence" | sed -n '5p')"
    for path in "$receipt" "$definition" "$owned_stdout" "$owned_stderr"; do
        if [ -e "$path" ] || [ -L "$path" ]; then
            return 1
        fi
    done
    probe_status "${target##*/}" "$OUT/input"
    [ "$PROBE_STATUS" = "absent" ]
}

# Recovery intent only: this record names the exact label, destination and
# written digest, but it never proves that the job is (or is not) registered.
# Recovery must re-probe the exact target numerically before any action.
write_active_state() {
    local label="$1" destination="$2" cell="$3" written_sha="$4"
    python3 - "$WORK/active.json" "$DOMAIN" "$label" "$destination" "$cell" "$written_sha" <<'PY'
import json
import os
import sys

path, domain, label, destination, cell, written_sha = sys.argv[1:7]
payload = {
    "schema": "ferun.launchd-diagnostic-active/v1",
    "domain": domain,
    "label": label,
    "destination": destination,
    "cell": cell,
    "plist_sha256": written_sha,
}
data = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
try:
    fd = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
    )
except FileExistsError:
    sys.exit("active recovery record already exists; refusing to overwrite")
with os.fdopen(fd, "wb") as stream:
    stream.write(data)
    stream.flush()
    os.fsync(stream.fileno())
PY
}

clear_active_state() {
    rm -f "$WORK/active.json"
}

# Securely ensure a LaunchAgents directory without following symlinks.
# Returns 0 on success, 1 on refusal.  Sets global CREATED_LAUNCHAGENTS=1 if created.
ensure_launchagents_dir() {
    local root="$1" dir="$1/Library/LaunchAgents"
    if [ -L "$root/Library" ] || [ -L "$dir" ]; then
        return 1
    fi
    if [ -d "$dir" ]; then
        CREATED_LAUNCHAGENTS=0
    else
        if [ ! -d "$root/Library" ]; then
            mkdir -m 0755 "$root/Library" || return 1
        fi
        mkdir -m 0755 "$dir" || return 1
        CREATED_LAUNCHAGENTS=1
    fi
    python3 - "$root" "$root/Library" "$dir" <<'PY'
import os, stat, sys

for path in sys.argv[1:]:
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022:
        sys.exit(1)
PY
    return 0
}

capture_launchctl() {
    CAPTURE="$(mktemp -d "$WORK/launchctl.XXXXXX")" || return 1
    (
        local rc=0
        exec 3>"$CAPTURE/stdout" 4>"$CAPTURE/stderr" || exit 1
        LC_ALL=C /bin/launchctl "$@" >&3 2>&4 || rc=$?
        [ "$rc" -lt 126 ] || exit 1
        printf '%s\n' "$rc" >"$CAPTURE/rc"
    ) || return 1
    CAPTURE_RC="$(cat "$CAPTURE/rc")"
}

# Status-only exact-target probe.  launchctl stdout/stderr are discarded and
# never parsed.  A failed domain probe or any status other than the recognized
# 0/113 is unknown, never absence.  Sets:
#   PROBE_STATUS      present | absent | unknown
#   PROBE_DOMAIN_RC   numeric domain print status
#   PROBE_TARGET_RC   numeric exact-target print status (empty if not probed)
probe_status() {
    local label="$1" out="${2:-}"
    local domain_rc="" target_rc=""
    set +e
    /bin/launchctl print "$DOMAIN" >/dev/null 2>&1
    domain_rc=$?
    if [ "$domain_rc" -eq 0 ]; then
        /bin/launchctl print "$DOMAIN/$label" >/dev/null 2>&1
        target_rc=$?
    fi
    set -e
    PROBE_DOMAIN_RC="$domain_rc"
    PROBE_TARGET_RC="$target_rc"
    if [ "$domain_rc" -ne 0 ]; then
        PROBE_STATUS="unknown"
    else
        case "$target_rc" in
            0) PROBE_STATUS="present" ;;
            113) PROBE_STATUS="absent" ;;
            *) PROBE_STATUS="unknown" ;;
        esac
    fi
    if [ -n "$out" ]; then
        mkdir -p "$out"
        python3 - "$out/probe.json" "$DOMAIN" "$label" "$PROBE_STATUS" \
            "$domain_rc" "$target_rc" <<'PY'
import json
import sys

out, domain, label, status, domain_rc, target_rc = sys.argv[1:7]
with open(out, "w", encoding="utf-8") as stream:
    json.dump({
        "schema": "ferun.launchd-diagnostic-probe/v1",
        "domain": domain,
        "label": label,
        "status": status,
        "domain_exit_code": int(domain_rc),
        "target_exit_code": int(target_rc) if target_rc != "" else None,
        "parsed_output": False,
        "status_only": True,
    }, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
    fi
}

# Remove only a confirmed-absent cell file after independent ownership checks.
# Returns 0 on confirmed absence with the owned file removed (or already
# absent), 2 when the live identity is ambiguous (present) or the target
# status is unknown -- no bootout/unlink/detach is attempted and the recovery
# record stays intact -- and 1 on a hard file ownership/removal failure.
cleanup_cell() {
    local label="$1" destination="$2" written_sha="$3" out="$4"
    probe_status "$label" "$out"
    case "$PROBE_STATUS" in
        absent)
            python3 - "$destination" "$written_sha" <<'PY'
import hashlib, os, stat, sys

path, digest = sys.argv[1:3]
if os.path.realpath(path) != path:
    sys.exit(1)
try:
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        st = os.fstat(stream.fileno())
        if not (stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_nlink == 1
                and st.st_size <= 1048576 and hashlib.sha256(stream.read()).hexdigest() == digest):
            sys.exit(1)
        live = os.lstat(path)
        if (live.st_dev, live.st_ino) != (st.st_dev, st.st_ino):
            sys.exit(1)
        os.unlink(path)
except FileNotFoundError:
    pass
sys.exit(int(os.path.lexists(path)))
PY
            ;;
        *)
            # present: live identity cannot be proven without parsing print
            # text; unknown: the numeric probe did not prove absence.  Either
            # way, never bootout, unlink or detach.
            return 2
            ;;
    esac
}

run_cell() {
    local id="$1" kind="$2" class="$3"
    local dir="$OUT/cells/$id" src label root mount destination
    local label_absent=0 bootstrap_rc="" cleanup_ok=0 status="blocked" reason=""
    local created_dir=0 written_sha="" CREATED_LAUNCHAGENTS=0 cleanup_rc=0
    mkdir -m 0700 "$dir" ||
        fail "cannot securely create the cell evidence directory" 1
    mkdir -p "$dir/probes-before" "$dir/probes-after" "$dir/plist" \
        "$dir/stat" "$dir/diskutil" "$dir/log" || return 1
    if [ "$kind" = "actual" ]; then
        src="$ACTUAL_PRIVATE"
        written_sha="$ACTUAL_SHA"
        label="$ACTUAL_LABEL"
    else
        src="$CONTROL_PLIST"
        written_sha="$CONTROL_SHA"
        label="$CONTROL_LABEL"
    fi
    if [ "$class" = "real" ]; then
        root="$REAL_HOME"
        mount="/"
    else
        root="$ISO_HOME"
        mount="$ISO_MOUNT"
    fi
    destination="$root/Library/LaunchAgents/ferun-launchd-diagnostic-$id.plist"

    probe_status "$label" "$dir"
    if [ "$PROBE_STATUS" = "present" ]; then
        reason="exact diagnostic label $label is already present; refusing"
    elif [ "$PROBE_STATUS" = "unknown" ]; then
        reason="exact diagnostic label $label status is unknown; refusing"
    elif [ "$label" != "$CONTROL_LABEL" ]; then
        probe_status "$CONTROL_LABEL" "$dir"
        if [ "$PROBE_STATUS" != "absent" ]; then
            reason="control diagnostic label $CONTROL_LABEL is not verifiably absent (status=$PROBE_STATUS); refusing"
        fi
    fi
    if [ -z "$reason" ] && [ "$label" != "$ACTUAL_LABEL" ] && [ -n "${ACTUAL_LABEL:-}" ]; then
        probe_status "$ACTUAL_LABEL" "$dir"
        if [ "$PROBE_STATUS" != "absent" ]; then
            reason="actual diagnostic label $ACTUAL_LABEL is not verifiably absent (status=$PROBE_STATUS); refusing"
        fi
    fi

    if [ -z "$reason" ] && [ "$class" = "isolated" ] && [ -n "$ISOLATED_ERROR" ]; then
        reason="isolated mount unavailable: $ISOLATED_ERROR"
    elif [ -z "$reason" ] && [ "$kind" = "actual" ] && [ "$ACTUAL_ALLOWED" != "1" ]; then
        reason="actual plist refused: unsafe non-timer trigger or invalid plist"
    elif [ -z "$reason" ] && { [ -e "$destination" ] || [ -L "$destination" ]; }; then
        reason="destination already exists; refusing to clobber"
    fi

    if [ -n "$reason" ]; then
        printf '%s\n' "$reason" >"$dir/blocked.txt"
    else
        if ! ensure_launchagents_dir "$root"; then
            reason="unsafe or unavailable LaunchAgents directory for $root"
        else
            created_dir=$CREATED_LAUNCHAGENTS
        fi
    fi

    if [ -z "$reason" ]; then
        probe_status "$label" "$dir"
        if [ "$PROBE_STATUS" != "absent" ]; then
            reason="exact label is not verifiably absent before bootstrap (status=$PROBE_STATUS)"
        else
            label_absent=1
            # Record before creating the destination so interrupted runs are recoverable.
            write_active_state "$label" "$destination" "$id" "$written_sha" || return 1
            python3 - "$src" "$destination" "$written_sha" <<'PY' || return 1
import hashlib, os, sys
from pathlib import Path

src, dest, digest = sys.argv[1:4]
data = Path(src).read_bytes()
if hashlib.sha256(data).hexdigest() != digest or os.path.realpath(dest) != dest:
    sys.exit(1)
with open(dest, "xb") as stream:
    stream.write(data)
    stream.flush()
    os.fchmod(stream.fileno(), 0o644)
PY
            launchd_evidence_probes "$DOMAIN" "$label" "$dir/probes-before"
            launchd_evidence_plist "$destination" "$dir/plist"
            launchd_evidence_stat_chain "$destination" "$dir/stat/destination.json"
            launchd_evidence_stat_chain "$root" "$dir/stat/root.json"
            launchd_evidence_stat_chain "$mount" "$dir/stat/mount.json"
            launchd_evidence_diskutil "$mount" "$dir/diskutil"
            capture_launchctl bootstrap "$DOMAIN" "$destination" || return 1
            bootstrap_rc="$CAPTURE_RC"
            printf '%s\n' "$bootstrap_rc" >"$dir/bootstrap.rc" || return 1
            if [ "$bootstrap_rc" -ne 0 ]; then
                LC_ALL=C grep -Eio 'input/output error|operation not permitted|permission denied|bad ownership|already loaded' \
                    "$CAPTURE/stderr" | LC_ALL=C sort -fu >"$dir/bootstrap-error-classes.txt" || true
            fi
            launchd_evidence_probes "$DOMAIN" "$label" "$dir/probes-after"
            LAUNCHD_EVIDENCE_MOUNT="$mount" launchd_evidence_log_show \
                "$label" "$dir/log"
            cleanup_rc=0
            cleanup_cell "$label" "$destination" "$written_sha" "$dir" || cleanup_rc=$?
            if [ "$cleanup_rc" -eq 0 ]; then
                cleanup_ok=1
                clear_active_state || return 1
                status="completed"
                reason=""
            elif [ "$cleanup_rc" -eq 2 ]; then
                status="cleanup-pending"
                reason="live identity ambiguous or exact target status unknown; bootout/unlink/detach deferred and recovery record retained"
            else
                status="cleanup-failed"
                reason="confirmed-absent file ownership/removal verification failed"
            fi
        fi
    fi
    if [ "$created_dir" = "1" ]; then
        rmdir "$root/Library/LaunchAgents" 2>/dev/null || true
    fi
    python3 - "$dir/cell.json" "$id" "$kind" "$class" "$label" "$destination" \
        "$mount" "$written_sha" "$label_absent" "$bootstrap_rc" "$cleanup_ok" \
        "$status" "$reason" "$created_dir" <<'PY'
import json
import sys
import time

(out, cell, kind, destination_class, label, destination, mount,
 written_sha, label_absent, bootstrap_rc, cleanup_ok,
 status, reason, created_dir) = sys.argv[1:15]
payload = {
    "schema": "ferun.launchd-diagnostic-cell/v1",
    "cell": cell,
    "kind": kind,
    "destination_class": destination_class,
    "domain": "gui/<uid>",
    "label": label,
    "destination": destination,
    "mount": mount,
    "plist_sha256": written_sha,
    "label_absent_before": label_absent == "1",
    "bootstrap_recorded": bool(bootstrap_rc),
    "bootstrap_exit_code": int(bootstrap_rc) if bootstrap_rc else None,
    "cleanup_verified": cleanup_ok == "1",
    "status": status,
    "reason": reason,
    "created_launch_agents_dir": created_dir == "1",
    "captured_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
}
with open(out, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
    [ "$?" -eq 0 ] || return 1
    if [ "$status" = "cleanup-pending" ]; then
        return 2
    fi
    if [ "$status" = "cleanup-failed" ]; then
        return 1
    fi
    return 0
}

mode_run() {
    local diagnostics="" out="" product_bin="" rc=0 actual_check_rc=0
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --diagnostics) diagnostics="${2:-}"; shift 2 ;;
            --product-bin) product_bin="${2:-}"; shift 2 ;;
            --out) out="${2:-}"; shift 2 ;;
            *) fail "unknown run argument: $1" 2 ;;
        esac
    done
    [ -n "$out" ] || fail "run requires --out DIR" 2
    [ -n "$diagnostics" ] || [ -n "$product_bin" ] ||
        fail "run requires --product-bin BIN or --diagnostics DIR" 2
    require_hosted
    check_commands

    umask 077
    set_run_paths "$out"
    mkdir -m 0700 "$WORK_PARENT" 2>/dev/null || private_dir "$WORK_PARENT" ||
        fail "unsafe private work parent"
    mkdir -m 0700 "$WORK" || fail "private work must be fresh"
    mkdir -p "$(dirname "$OUT")"
    mkdir -m 0700 "$OUT" || fail "evidence directory must be fresh"
    REAL_HOME="$(cd "$HOME" && pwd -P)"
    LAUNCHD_EVIDENCE_RAW_DIR="$WORK/raw"
    mkdir -p "$OUT/input" "$OUT/cells" "$OUT/isolated"
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM

    ISOLATED_ERROR=""
    if ! create_isolated_mount; then
        : # recorded; isolated cells are blocked and the overall result is 3
    fi
    if [ -n "$product_bin" ]; then
        [ -z "$ISOLATED_ERROR" ] ||
            fail "focused install requires the isolated APFS HOME: $ISOLATED_ERROR" 3
        focused_install "$product_bin"
        diagnostics="$WORK/diagnostics"
    fi

    ATTEMPT_DIR="$(launchd_evidence_attempt_dir "$diagnostics" || true)"
    [ -n "$ATTEMPT_DIR" ] ||
        fail "diagnostics must contain exactly one fresh attempt-<nonce> child; no stale child is accepted" 3
    LAUNCHD_EVIDENCE_MOUNT="$ISO_MOUNT" launchd_evidence_copy_inputs "$diagnostics" "$OUT/input" ||
        fail "cannot enumerate the single attempt child" 3
    python3 -c "$PRIVATE_CHECK_PY" "$ATTEMPT_DIR/definition.plist.bytes" \
        >"$WORK/actual-private.json" 2>"$WORK/actual-private.stderr" ||
        fail "exact private bytes are not euid-owned mode-0600 regular file; refusing to replay" 3
    ACTUAL_PRIVATE="$WORK/definition.plist.bytes"
    cat "$ATTEMPT_DIR/definition.plist.bytes" >"$ACTUAL_PRIVATE"
    ACTUAL_SHA="$(launchd_evidence_sha256 "$ACTUAL_PRIVATE")"

    python3 -c "$PLIST_CHECK_PY" "$ACTUAL_PRIVATE" \
        >"$WORK/actual-plist-check.json" 2>"$WORK/actual-plist-check.stderr" || actual_check_rc=$?
    ACTUAL_LABEL="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("label") or "")' "$WORK/actual-plist-check.json")"
    ACTUAL_ALLOWED=0
    if [ "$actual_check_rc" -eq 0 ] && [ -n "$ACTUAL_LABEL" ] && [ "$ACTUAL_LABEL" != "$CONTROL_LABEL" ]; then
        ACTUAL_ALLOWED=1
    fi

    if [ -e "$WORK/product-pending" ]; then
        verify_product_cleanup "$ATTEMPT_DIR" rollback ||
            fail "focused install rollback did not prove product-owned receipt/definition/log cleanup and exact label absence; retaining recovery and refusing replay" 3
        rm "$WORK/product-pending"
    fi
    CONTROL_PLIST="$WORK/control.plist"
    write_control "$CONTROL_PLIST"
    CONTROL_SHA="$(launchd_evidence_sha256 "$CONTROL_PLIST")"

    local pending=0 cell_id cell_kind cell_class
    for cell in \
        "01-actual-real actual real" \
        "02-control-real control real" \
        "03-actual-isolated actual isolated" \
        "04-control-isolated control isolated"
    do
        read -r cell_id cell_kind cell_class <<< "$cell"
        rc=0
        run_cell "$cell_id" "$cell_kind" "$cell_class" || rc=$?
        if [ "$rc" -eq 2 ]; then
            pending=1
            break
        fi
        if [ "$rc" -ne 0 ]; then
            rc=1
            break
        fi
    done

    local recorded
    recorded="$(
    python3 - "$OUT" "$SCHEMA" "$ACTUAL_SHA" "$CONTROL_SHA" \
        "$ACTUAL_LABEL" "$CONTROL_LABEL" "${ISOLATED_ERROR:-}" \
        "$OUT/input/input-files.json" <<'PY'
import json
import os
import sys
import time

(out, schema, actual_sha, control_sha, actual_label, control_label,
 isolated_error, inputs_path) = sys.argv[1:9]
from pathlib import Path
cells = []
recorded_bootstraps = 0
for name in ("01-actual-real", "02-control-real", "03-actual-isolated", "04-control-isolated"):
    directory = Path(out, "cells", name)
    record = directory / "bootstrap.rc"
    raw_rc = record.read_text().strip() if record.is_file() else ""
    recorded_bootstraps += raw_rc.isdigit() and int(raw_rc) < 126
    path = directory / "cell.json"
    if path.is_file():
        cell = json.loads(path.read_text())
        if cell.get("bootstrap_recorded") and str(cell.get("bootstrap_exit_code")) != raw_rc:
            sys.exit("bootstrap record mismatch")
        cells.append(cell)
inputs = {}
if os.path.isfile(inputs_path):
    with open(inputs_path, encoding="utf-8") as stream:
        inputs = json.load(stream)
completed = [cell for cell in cells if cell.get("status") == "completed" and cell.get("bootstrap_recorded")]
complete = len(completed) == recorded_bootstraps == 4 and not isolated_error
payload = {
    "schema": schema,
    "status": "evidence-complete" if complete else "blocked",
    "evidence_complete": complete,
    "recorded_bootstraps": recorded_bootstraps,
    "root_cause_inferred": False,
    "formal_experiment_started": False,
    "domain": "gui/<uid>",
    "actual_plist_sha256": actual_sha,
    "control_plist_sha256": control_sha,
    "actual_label": actual_label,
    "control_label": control_label,
    "isolated_error": isolated_error or None,
    "private_bytes_uploaded": False,
    "cells": cells,
    "inputs": inputs,
    "captured_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
}
with open(os.path.join(out, "result.json"), "w", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
lines = [
    "# Focused launchd bootstrap diagnostic",
    "",
    "Diagnostic-only; no formal experiment was started and no root cause is inferred.",
    "",
    f"- Evidence complete: `{payload['evidence_complete']}`",
    f"- Recorded bootstraps: `{payload['recorded_bootstraps']}/4`",
    f"- Actual plist sha256: `{actual_sha}`",
    f"- Control plist sha256: `{control_sha}`",
    f"- Domain: `gui/<uid>`",
    f"- Isolated mount: `{'unavailable' if isolated_error else 'available'}`",
    "- Exact private bytes uploaded: `false`",
    "",
    "| cell | kind | destination | bootstrap rc | label absent before | cleanup verified | status |",
    "| --- | --- | --- | --- | --- | --- | --- |",
]
for cell in cells:
    lines.append(
        f"| {cell.get('cell')} | {cell.get('kind')} | {cell.get('destination_class')} | "
        f"{cell.get('bootstrap_exit_code')} | {cell.get('label_absent_before')} | "
        f"{cell.get('cleanup_verified')} | {cell.get('status')} |"
    )
with open(os.path.join(out, "summary.md"), "w", encoding="utf-8") as stream:
    stream.write("\n".join(lines) + "\n")
print(recorded_bootstraps)
PY
    )"

    if [ "$pending" = "1" ]; then
        echo "Cleanup pending in a cell; stopping later cells and refusing evidence-complete"
        return 3
    fi
    if [ "$rc" -ne 0 ]; then
        return 1
    fi
    if [ "$recorded" -ne 4 ]; then
        echo "Only $recorded of 4 actual bootstrap attempts recorded; refusing evidence-complete"
        return 3
    fi
    if [ "$ACTUAL_ALLOWED" != "1" ] || [ -n "${ISOLATED_ERROR:-}" ]; then
        return 3
    fi
    if ! python3 - "$OUT/result.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    document = json.load(stream)
raise SystemExit(0 if document.get("evidence_complete") else 3)
PY
    then
        echo "Cleanup pending or unverified in at least one cell; refusing evidence-complete"
        return 3
    fi
    return 0
}

mode_cleanup() {
    local out="" label destination written_sha recovery record cleanup_rc=0
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --out) out="${2:-}"; shift 2 ;;
            *) fail "unknown cleanup argument: $1" 2 ;;
        esac
    done
    [ -n "$out" ] || fail "cleanup requires --out DIR" 2
    require_hosted
    check_commands
    umask 077
    set_run_paths "$out"
    [ -e "$WORK" ] || [ -L "$WORK" ] || return 0
    private_dir "$WORK_PARENT" && private_dir "$WORK" || fail "unsafe recovery directory"
    if [ -e "$WORK/product-pending" ]; then
        fail "product state not verified; recovery will not touch it or detach its mount"
    fi
    # active.json is intent only.  The exact target is re-probed numerically;
    # a present or unknown result is ambiguous and never mutates here.
    if [ -e "$WORK/active.json" ] || [ -L "$WORK/active.json" ]; then
        record="$(python3 - "$WORK" "$HOME" "$DOMAIN" "$CONTROL_LABEL" <<'PY'
import json, os, re, stat, sys
from pathlib import Path

work, home, domain, control = sys.argv[1:5]
with os.fdopen(os.open(Path(work, "active.json"), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "r") as stream:
    st = os.fstat(stream.fileno())
    if not (stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and
            stat.S_IMODE(st.st_mode) == 0o600 and st.st_size <= 4096):
        sys.exit(1)
    record = json.load(stream)
cell = record["cell"]
label = record["label"]
digest = record["plist_sha256"]
if (record["schema"] != "ferun.launchd-diagnostic-active/v1" or record["domain"] != domain or
        cell not in ("01-actual-real", "02-control-real", "03-actual-isolated", "04-control-isolated") or
        not re.fullmatch(r"[A-Za-z0-9._-]{1,255}", label) or
        ("-control-" in cell) != (label == control) or not re.fullmatch(r"[a-f0-9]{64}", digest)):
    sys.exit(1)
root = Path(home).resolve() if cell.endswith("-real") else Path(work, "apfs", "home")
destination = root / "Library" / "LaunchAgents" / f"ferun-launchd-diagnostic-{cell}.plist"
if str(destination) != record["destination"] or destination.resolve() != destination or "\n" in str(destination):
    sys.exit(1)
print(label, destination, digest, sep="\n")
PY
        )" || fail "invalid recovery record; ambiguity preserved"
        label="${record%%$'\n'*}"
        written_sha="${record##*$'\n'}"
        destination="${record#*$'\n'}"; destination="${destination%$'\n'*}"
        recovery="$(mktemp -d "$WORK/recovery.XXXXXX")"
        cleanup_cell "$label" "$destination" "$written_sha" "$recovery" || cleanup_rc=$?
        if [ "$cleanup_rc" -eq 2 ]; then
            fail "cleanup pending: live identity ambiguous or exact target status unknown; no bootout/unlink/detach performed and recovery record retained" 3
        fi
        if [ "$cleanup_rc" -ne 0 ]; then
            fail "cleanup refused: confirmed-absent file ownership/removal verification failed; ambiguity preserved"
        fi
        clear_active_state
    fi
    if mount | grep -F " on $WORK/apfs " >/dev/null 2>&1; then
        /usr/bin/hdiutil detach "$WORK/apfs" >/dev/null 2>&1 || true
    fi
    if mount | grep -F " on $WORK/apfs " >/dev/null 2>&1; then
        fail "cleanup could not detach $WORK/apfs" 1
    fi
    printf 'cleanup verified for %s\n' "$OUT"
}

command="${1:-}"
shift || true
case "$command" in
    --check) mode_check "$@" ;;
    --plist-check) mode_plist_check "$@" ;;
    --redact) mode_redact "$@" ;;
    run) mode_run "$@" ;;
    cleanup) mode_cleanup "$@" ;;
    *) usage >&2; exit 2 ;;
esac
