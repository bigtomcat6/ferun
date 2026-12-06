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
# upload.  Each cell requires the exact label to be absent, verifies the actual
# plist has no immediate/persistent non-timer trigger, bootstraps in the same
# gui/<uid> domain, and verifies its own cleanup.  The result is evidence, not
# a root-cause claim.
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
safety=no-sudo no-ferun-maintain no-kickstart exact-label-absent own-cleanup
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
        env -i HOME="$ISO_HOME" CARGO_HOME="$ISO_HOME/.cargo" \
            TMPDIR="$ISO_HOME/tmp" PATH="${PATH:-/usr/bin:/bin:/usr/sbin:/sbin}" \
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
                "$bin" uninstall --json
        ) >"$WORK/install/uninstall.stdout.json" 2>"$WORK/install/uninstall.stderr.log" || uninstall_rc=$?
        echo "$uninstall_rc" >"$OUT/uninstall-rc.txt"
        if [ "$uninstall_rc" -ne 0 ]; then
            fail "focused install succeeded but product uninstall exited $uninstall_rc; refusing to replay with a live receipt-owned label" 3
        fi
        rm "$WORK/product-pending"
    elif [ "$install_rc" -ge 126 ]; then
        fail "focused install interrupted or not executed; leaving product state untouched" 3
    fi
    return 0
}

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
temporary = path + ".tmp"
with open(temporary, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
os.replace(temporary, path)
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

captured_absence() {
    local expected
    expected="$(printf 'Bad request.\nCould not find service "%s" in domain for user gui: %s' "$1" "${DOMAIN#gui/}")"
    [ "$CAPTURE_RC" = 113 ] && [ ! -s "$CAPTURE/stdout" ] &&
        [ "$(cat "$CAPTURE/stderr")" = "$expected" ]
}

live_identity_matches() {
    local label="$1" destination="$2" written_sha="$3" out="$4"
    local result="$CAPTURE/identity.json"
    if ! python3 - "$DOMAIN/$label" "$destination" "$written_sha" "$CAPTURE/stdout" <<'PY' >"$result"; then
import hashlib
import json
import os
import stat
import sys

target, destination, written_sha, live = sys.argv[1:5]
lines = open(live, encoding="utf-8", errors="replace").read().splitlines()
def field(key):
    prefix = f"\t{key} = "
    return [line[len(prefix):] for line in lines[1:] if line.startswith(prefix)]
reference_match = bool(lines and lines[0] == f"{target} = {{")
path_match = field("path") == [destination]
type_ok = field("type") == ["LaunchAgent"]
interval_ok = field("run interval") == ["3600 seconds"]
try:
    with os.fdopen(os.open(destination, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        st = os.fstat(stream.fileno())
        digest_match = (os.path.realpath(destination) == destination and stat.S_ISREG(st.st_mode)
                        and st.st_uid == os.geteuid() and st.st_nlink == 1
                        and st.st_size <= 1048576
                        and hashlib.sha256(stream.read()).hexdigest() == written_sha)
except OSError:
    digest_match = False
match = reference_match and path_match and type_ok and interval_ok and digest_match
print(json.dumps({
    "match": match,
    "reference_match": reference_match,
    "path_match": path_match,
    "type_ok": type_ok,
    "interval_ok": interval_ok,
    "digest_match": digest_match,
}))
sys.exit(0 if match else 1)
PY
        launchd_evidence_publish "$result" "$out/identity-ambiguous.json"
        return 1
    fi
    launchd_evidence_publish "$result" "$out/identity.json"
}

label_present() {
    local label="$1"
    /bin/launchctl print "$DOMAIN/$label" >/dev/null 2>&1
}

# Return 0 only when the exact label is absent and the failure is the known
# "Could not find service" shape.  Any other rc is a refusal, never permission
# to touch the job.
label_absent_verified() {
    local label="$1" out="$2"
    capture_launchctl print "$DOMAIN/$label" || return 1
    printf '%s\n' "$CAPTURE_RC" >"$out/absent.rc" || return 1
    captured_absence "$label"
}

cleanup_cell() {
    local label="$1" destination="$2" written_sha="$3" out="$4"
    capture_launchctl print "$DOMAIN/$label" || return 1
    if [ "$CAPTURE_RC" -eq 0 ]; then
        [ ! -s "$CAPTURE/stderr" ] || return 1
        live_identity_matches "$label" "$destination" "$written_sha" "$out" || return 2
        capture_launchctl bootout "$DOMAIN/$label" || return 1
        printf '%s\n' "$CAPTURE_RC" >"$out/bootout.rc" || return 1
    elif ! captured_absence "$label"; then
        return 1
    fi
    if ! label_absent_verified "$label" "$out/absent-after"; then
        return 1
    fi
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
}

run_cell() {
    local id="$1" kind="$2" class="$3"
    local dir="$OUT/cells/$id" src label root mount destination
    local label_absent=0 bootstrap_rc="" cleanup_ok=0 status="blocked" reason=""
    local created_dir=0 written_sha="" CREATED_LAUNCHAGENTS=0
    mkdir -m 0700 "$dir" && mkdir -m 0700 "$dir/pre-label" "$dir/absent-after" ||
        fail "cannot securely create the two absence probe directories" 1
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

    if label_present "$label"; then
        reason="exact diagnostic label $label is already present; refusing"
    elif [ "$label" != "$CONTROL_LABEL" ] && label_present "$CONTROL_LABEL"; then
        reason="control diagnostic label $CONTROL_LABEL is already present; refusing"
    elif [ "$label" != "$ACTUAL_LABEL" ] && [ -n "${ACTUAL_LABEL:-}" ] && label_present "$ACTUAL_LABEL"; then
        reason="actual diagnostic label $ACTUAL_LABEL is already present; refusing"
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
        if ! label_absent_verified "$label" "$dir/pre-label"; then
            reason="exact label is not verifiably absent before bootstrap"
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
            if cleanup_cell "$label" "$destination" "$written_sha" "$dir"; then
                cleanup_ok=1
                clear_active_state || return 1
                status="completed"
                reason=""
            else
                status="cleanup-failed"
                reason="own bootout/absence/file-removal verification failed"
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
        [ -n "$ACTUAL_LABEL" ] && capture_launchctl print "$DOMAIN/$ACTUAL_LABEL" &&
            captured_absence "$ACTUAL_LABEL" || fail "focused install rollback not verified; refusing replay" 3
        rm "$WORK/product-pending"
    fi
    CONTROL_PLIST="$WORK/control.plist"
    write_control "$CONTROL_PLIST"
    CONTROL_SHA="$(launchd_evidence_sha256 "$CONTROL_PLIST")"

    run_cell "01-actual-real" actual real || rc=1
    if [ "$rc" -eq 0 ]; then run_cell "02-control-real" control real || rc=1; fi
    if [ "$rc" -eq 0 ]; then run_cell "03-actual-isolated" actual isolated || rc=1; fi
    if [ "$rc" -eq 0 ]; then run_cell "04-control-isolated" control isolated || rc=1; fi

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
    return 0
}

mode_cleanup() {
    local out="" label destination written_sha recovery record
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
        mkdir -m 0700 "$recovery/absent-after"
        cleanup_cell "$label" "$destination" "$written_sha" "$recovery" ||
            fail "cleanup refused: exact live reference/path/digest or verified absence missing; ambiguity preserved"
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
