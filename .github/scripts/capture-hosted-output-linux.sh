#!/usr/bin/env bash
# Read-only capture of the Linux systemd user-manager output consumed by PR #4.
#
# This script does not install Ferun, seed, maintain, apply, create a unit,
# start a timer, or run a scheduler. It only queries the already-running hosted
# user manager and writes the exact stdout/stderr/status and a manifest.
set -euo pipefail

out="${1:?usage: capture-hosted-output-linux.sh OUTPUT_DIR}"
mkdir -p "$out"
export LC_ALL=C
export LANG=C

# The ordinary hosted job does not necessarily export the bus variables; pin
# them to the verified runner uid only when the real user socket exists.
actual_uid="$(id -u)"
if [[ -d "/run/user/$actual_uid" && -S "/run/user/$actual_uid/bus" ]]; then
  export XDG_RUNTIME_DIR="/run/user/$actual_uid"
  export DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$actual_uid/bus"
fi

run_sample() {
  local name="$1"
  shift
  set +e
  "$@" >"$out/$name.stdout" 2>"$out/$name.stderr"
  local rc=$?
  set -e
  printf '%s\n' "$rc" >"$out/$name.status"
  printf 'captured %s status=%s\n' "$name" "$rc"
  if [[ "$rc" -ne 0 ]]; then
    printf 'error: sample %s failed; its observed output is in %s\n' "$name" "$out" >&2
    return "$rc"
  fi
}

# A real user manager must answer. Never turn an unavailable manager into an
# empty but apparently valid sample.
systemctl --user show --no-pager -p UnitPath --value >/dev/null

run_sample systemctl-user-show-basic-target \
  systemctl --user show basic.target --all --no-pager \
  -p LoadState -p UnitFileState -p FragmentPath -p DropInPaths \
  -p NeedDaemonReload -p ActiveState -p SubState -p Job
run_sample systemctl-user-unit-path \
  systemctl --user show --no-pager -p UnitPath --value

systemctl --version >"$out/systemctl-version.txt" 2>&1 || true

python3 - "$out" <<'PY'
import hashlib
import json
import os
import platform
import sys
from datetime import datetime, timezone

out = sys.argv[1]
names = {
    "systemctl-user-show-basic-target": "systemctl --user show basic.target --all --no-pager -p LoadState -p UnitFileState -p FragmentPath -p DropInPaths -p NeedDaemonReload -p ActiveState -p SubState -p Job",
    "systemctl-user-unit-path": "systemctl --user show --no-pager -p UnitPath --value",
}
samples = []
for name, command in names.items():
    stdout = open(os.path.join(out, name + ".stdout"), "rb").read()
    stderr = open(os.path.join(out, name + ".stderr"), "rb").read()
    status = int(open(os.path.join(out, name + ".status"), encoding="ascii").read().strip())
    samples.append({
        "id": name,
        "command": command,
        "stdout": {"path": name + ".stdout", "bytes": len(stdout), "sha256": hashlib.sha256(stdout).hexdigest()},
        "stderr": {"path": name + ".stderr", "bytes": len(stderr), "sha256": hashlib.sha256(stderr).hexdigest()},
        "status": status,
    })

github_keys = (
    "GITHUB_ACTIONS", "GITHUB_REPOSITORY", "GITHUB_WORKFLOW", "GITHUB_JOB",
    "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_EVENT_NAME", "GITHUB_REF_NAME",
    "GITHUB_SHA",
)
manifest = {
    "schema": "ferun.hosted-output-capture/v1",
    "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "github": {key.removeprefix("GITHUB_").lower(): os.environ.get(key) for key in github_keys},
    "runner": {
        "os": os.environ.get("RUNNER_OS"),
        "arch": os.environ.get("RUNNER_ARCH"),
        "image": os.environ.get("ImageOS"),
        "image_version": os.environ.get("ImageVersion"),
        "machine": platform.machine(),
        "platform": platform.system(),
        "kernel": platform.release(),
    },
    "samples": samples,
}
with open(os.path.join(out, "manifest.json"), "w", encoding="utf-8", newline="\n") as handle:
    json.dump(manifest, handle, indent=2, sort_keys=True)
    handle.write("\n")
PY
