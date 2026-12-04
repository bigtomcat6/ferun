#!/usr/bin/env bash
# Provision an isolated APFS sparse image for macOS experiment runs.
#
# The image is mounted at a stable path, probed with clonefile(2), and the
# resulting FERUN_EXPERIMENT_ROOT is exported to GITHUB_ENV.
set -euo pipefail

action="${1:-provision}"
: "${RUNNER_TEMP:?RUNNER_TEMP must be set}"
base="$RUNNER_TEMP/ferun-experiment"
root="${FERUN_EXPERIMENT_ROOT:-$base/apfs/root}"
image="$base/apfs.sparseimage"
size="${FERUN_EXPERIMENT_SIZE:-6G}"

log() { printf '%s\n' "$*"; }

cleanup() {
  set +e
  if mount | grep -F " on $root " >/dev/null 2>&1; then
    hdiutil detach "$root" >/dev/null 2>&1 ||
      hdiutil detach -force "$root" >/dev/null 2>&1 ||
      log "warning: could not detach $root"
  fi
  rm -f "$image"
}
if [[ "$action" == "cleanup" ]]; then cleanup; exit 0; fi
[[ "$action" == "provision" ]] || { echo "unknown action $action" >&2; exit 2; }
cleanup
mkdir -p "$base" "$root"
hdiutil create -quiet -type SPARSE -size "$size" -fs APFS -volname FerunExperiment "$image" >/dev/null
hdiutil attach -nobrowse -mountpoint "$root" "$image" >/dev/null
if ! mount | grep -F " on $root " >/dev/null 2>&1; then
  echo "APFS image did not mount at $root" >&2
  exit 1
fi
printf 'ferun experiment cow probe\n' > "$root/.cow-probe"
if cp -c "$root/.cow-probe" "$root/.cow-clone" 2>/dev/null; then
  clone=yes
  rm -f "$root/.cow-clone"
else
  clone=no
fi
rm -f "$root/.cow-probe"
diskutil info "$root" | grep -E 'File System Personality|Mount Point|Type \(Bundle\)' | sed 's/^/diskutil: /'
echo "clonefile_probe=$clone"
[[ "$clone" == "yes" ]] || { echo "APFS clonefile probe failed" >&2; exit 1; }
if [[ -n "${GITHUB_ENV:-}" ]]; then
  printf 'FERUN_EXPERIMENT_ROOT=%s\n' "$root" >> "$GITHUB_ENV"
else
  export FERUN_EXPERIMENT_ROOT="$root"
fi
echo "fixture ready: $root"
