#!/usr/bin/env bash
# Provision or remove an APFS sparse disk image for the Ferun macOS job.
#
# Required environment:
#   FERUN_FIXTURE_FS          apfs
#   FERUN_FIXTURE_EXPECT_COW  yes
#   FERUN_FIXTURE_ROOT        absolute mount point used as the fixture root
#   FERUN_FIXTURE_SIZE        optional, defaults to 8G
#
# Usage: macos-fixture.sh provision|cleanup
#
# APFS is the requested filesystem; the script fails if diskutil does not
# report APFS. It never falls back to HFS+ or another volume.
set -euo pipefail

action="${1:-provision}"
fs="${FERUN_FIXTURE_FS:?FERUN_FIXTURE_FS must be set}"
expect="${FERUN_FIXTURE_EXPECT_COW:?FERUN_FIXTURE_EXPECT_COW must be set}"
if [[ -n "${FERUN_FIXTURE_ROOT:-}" ]]; then
  root="$FERUN_FIXTURE_ROOT"
else
  : "${RUNNER_TEMP:?RUNNER_TEMP must be set when FERUN_FIXTURE_ROOT is not}"
  root="$RUNNER_TEMP/ferun-fixtures/$fs"
fi
size="${FERUN_FIXTURE_SIZE:-8G}"
base="$(dirname "$root")"
image="$base/${fs}.sparseimage"
state="$base/${fs}.state"

log() {
  printf '%s\n' "$*"
}

fail() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

[[ "$fs" == "apfs" ]] || fail "macOS fixture must be apfs, got '$fs'"
[[ "$expect" == "yes" ]] || fail "APFS fixture must use FERUN_FIXTURE_EXPECT_COW=yes"

is_mounted() {
  mount | grep -F " on $root " >/dev/null 2>&1
}

cleanup() {
  set +e
  if is_mounted; then
    log "detaching $root"
    hdiutil detach "$root" >/dev/null 2>&1 ||
      hdiutil detach -force "$root" >/dev/null 2>&1 ||
      log "warning: could not detach $root"
  fi
  rm -f "$image" "$state" || log "warning: could not remove APFS image/state"
  return 0
}

if [[ "$action" == "cleanup" ]]; then
  if [[ -f "$state" ]]; then
    state_image="$(sed -n 's/^image=//p' "$state" | head -n 1)"
    [[ -n "$state_image" ]] && image="$state_image"
  fi
  cleanup
  rmdir "$root" 2>/dev/null || true
  exit 0
fi
if [[ "$action" != "provision" ]]; then
  fail "unknown action '$action' (expected provision or cleanup)"
fi

if is_mounted; then
  fail "$root is already a mount point; run the cleanup action first"
fi

mkdir -p "$base" "$root"
rm -f "$image" "$state"
trap cleanup EXIT

log "creating APFS sparse image at $image (size $size)"
hdiutil create -quiet -type SPARSE -size "$size" -fs APFS \
  -volname FerunFixtures "$image" >/dev/null
attach_output="$(hdiutil attach -nobrowse -mountpoint "$root" "$image")"
printf '%s\n' "$attach_output" | sed 's/^/hdiutil_attach: /'
printf 'image=%s\nroot=%s\n' "$image" "$root" >"$state"

is_mounted || fail "hdiutil did not mount the APFS image at $root"
if ! diskutil info "$root" | grep -q 'File System Personality:[[:space:]]*APFS'; then
  diskutil info "$root" | sed 's/^/diskutil_info: /' >&2
  fail "mounted image is not APFS; refusing to substitute another filesystem"
fi

echo "--- Ferun fixture evidence ---"
echo "requested_fs=apfs"
echo "expected_cow=$expect"
echo "image=$image"
echo "fixture_root=$root"
diskutil info "$root" |
  grep -E 'Volume Name|Mounted|File System Personality|Type \(Bundle\)|Mount Point' |
  sed 's/^/diskutil_info: /'
mount | grep -F " on $root " | sed 's/^/mount: /'

# clonefile(2) is the APFS CoW primitive. This is capability evidence; the
# repository's own fixture tests remain the authority for copy-on-write.
printf 'ferun fixture probe\n' >"$root/.ferun-cow-probe"
if cp -c "$root/.ferun-cow-probe" "$root/.ferun-cow-clone" 2>/dev/null; then
  reflink_result=yes
  rm -f "$root/.ferun-cow-clone"
else
  reflink_result=no
fi
rm -f "$root/.ferun-cow-probe"
echo "cp_clonefile=$reflink_result"
[[ "$reflink_result" == "yes" ]] ||
  fail "APFS clonefile probe failed; the fixture is not providing APFS CoW"

trap - EXIT
if [[ -n "${GITHUB_ENV:-}" ]]; then
  printf 'FERUN_FIXTURE_ROOT=%s\n' "$root" >>"$GITHUB_ENV"
else
  export FERUN_FIXTURE_ROOT="$root"
  printf 'FERUN_FIXTURE_ROOT=%s\n' "$root"
fi
echo "fixture ready: $root"
