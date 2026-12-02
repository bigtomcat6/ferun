#!/usr/bin/env bash
# Provision or remove a Ferun verification fixture on a GitHub-hosted Linux runner.
#
# Required environment:
#   FERUN_FIXTURE_FS          xfs | btrfs | ext4
#   FERUN_FIXTURE_EXPECT_COW  yes (xfs, btrfs) | no (ext4)
#   FERUN_FIXTURE_ROOT        optional absolute fixture directory; when unset,
#                             defaults to $RUNNER_TEMP/ferun-fixtures/$fs for
#                             loop-backed fixtures, or /ferun-fixtures/ext4 for
#                             the mountless ext4-on-root mode.
#   FERUN_FIXTURE_SIZE        optional, defaults to 8G (loop fixtures only)
#
# Usage: linux-fixture.sh provision|cleanup
#
# Modes:
#   - xfs/btrfs: always provisioned on a fresh loop image with explicit feature
#     flags (XFS reflink=1, Btrfs default). The script mounts the image at the
#     fixture root and verifies both the filesystem type and the requested
#     capability before exporting FERUN_FIXTURE_ROOT. Cleanup unmounts, detaches
#     the loop device, and removes the image/state files.
#   - ext4: uses the runner's root filesystem directly as the negative CoW case.
#     No image is created and nothing is mounted. Provisioning verifies that `/`
#     is ext4 and that the chosen fixture directory lives on the same mount; it
#     fails honestly if the hosted root is not ext4. Cleanup only removes the
#     fixture directory and state file; it never unmounts or formats anything.
#
# Provisioning deliberately fails if the requested filesystem/feature is not
# what was asked for. It never falls back to another filesystem. The reflink
# probe below is independent evidence that the fixture supports FICLONE; it
# does not replace the fixture integration tests in the repository.
set -euo pipefail

action="${1:-provision}"
fs="${FERUN_FIXTURE_FS:?FERUN_FIXTURE_FS must be set}"
expect="${FERUN_FIXTURE_EXPECT_COW:?FERUN_FIXTURE_EXPECT_COW must be set}"
size="${FERUN_FIXTURE_SIZE:-8G}"

log() {
  printf '%s\n' "$*"
}

fail() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

case "$expect" in
  yes | no) ;;
  *) fail "FERUN_FIXTURE_EXPECT_COW must be exactly yes or no, got '$expect'" ;;
esac

case "$fs" in
  xfs | btrfs | ext4) ;;
  *) fail "unsupported FERUN_FIXTURE_FS='$fs' (expected xfs, btrfs, or ext4)" ;;
esac

if [[ "$fs" == "ext4" ]]; then
  [[ "$expect" == "no" ]] || fail "ext4 fixture must use FERUN_FIXTURE_EXPECT_COW=no"
else
  [[ "$expect" == "yes" ]] || fail "$fs fixture must use FERUN_FIXTURE_EXPECT_COW=yes"
fi

# Resolve the fixture root and supporting paths. Ext4 uses a mountless directory
# on `/`; loop fixtures default to RUNNER_TEMP. An explicit FERUN_FIXTURE_ROOT
# overrides the default in either mode.
if [[ -n "${FERUN_FIXTURE_ROOT:-}" ]]; then
  root="$FERUN_FIXTURE_ROOT"
elif [[ "$fs" == "ext4" ]]; then
  # Mountless negative case: live under `/` so we can assert same-mount as root.
  root="/ferun-fixtures/ext4"
else
  : "${RUNNER_TEMP:?RUNNER_TEMP must be set when FERUN_FIXTURE_ROOT is not}"
  root="$RUNNER_TEMP/ferun-fixtures/$fs"
fi
base="$(dirname "$root")"
image="$base/${fs}.img"
state="$base/${fs}.state"
loop=""

install_if_missing() {
  local command_name="$1"
  shift
  if command -v "$command_name" >/dev/null 2>&1; then
    return
  fi
  command -v apt-get >/dev/null 2>&1 ||
    fail "$command_name is missing and apt-get is not available"
  log "installing $* for missing $command_name"
  sudo apt-get update -qq
  sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "$@"
}

# Loop-image cleanup: unmount, detach, remove image/state. Safe to call even if
# nothing was provisioned; errors are logged but do not fail the run.
cleanup_loop() {
  set +e
  if mountpoint -q "$root"; then
    log "unmounting $root"
    sudo umount "$root" || {
      log "warning: normal unmount failed; trying lazy unmount"
      sudo umount -l "$root" || log "warning: lazy unmount failed"
    }
  fi
  if [[ -n "$loop" ]]; then
    sudo losetup -d "$loop" || log "warning: could not detach $loop"
  fi
  rm -f "$image" "$state" || log "warning: could not remove fixture image/state"
  rmdir "$root" 2>/dev/null || true
  return 0
}

# Mountless ext4 cleanup: remove only a directory this script provisioned. The
# marker file is written by provision; without it, nothing is deleted. Never
# unmount or format anything; the root filesystem is shared with the runner.
cleanup_ext4_root() {
  set +e
  local marker="$root/.ferun-fixture.state"
  if [[ -z "$root" || "$root" == "/" ]]; then
    log "refusing to remove unsafe ext4 fixture path '$root'"
    return 1
  fi
  if [[ ! -f "$marker" ]] || ! grep -qx 'mode=ext4-root' "$marker" 2>/dev/null; then
    log "no ext4 fixture marker at $marker; refusing to remove $root"
    return 0
  fi
  if ! rm -rf -- "$root" 2>/dev/null; then
    log "plain removal failed; retrying with sudo for $root"
    sudo rm -rf -- "$root" || log "warning: could not remove ext4 fixture directory $root"
  fi
  rmdir "$base" 2>/dev/null || true
  return 0
}

if [[ "$action" == "cleanup" ]]; then
  if [[ "$fs" == "ext4" ]]; then
    # Recover state only to keep logging consistent; there is no loop device.
    if [[ -f "$root/.ferun-fixture.state" ]]; then
      log "cleaning up mountless ext4 fixture at $root"
    else
      log "no ext4 fixture marker at $root/.ferun-fixture.state"
    fi
    cleanup_ext4_root
    exit 0
  fi
  # Loop fixtures: recover the loop device from state when available.
  if [[ -f "$state" ]]; then
    loop="$(sed -n 's/^loop=//p' "$state" | head -n 1)"
  fi
  cleanup_loop
  exit 0
fi
if [[ "$action" != "provision" ]]; then
  fail "unknown action '$action' (expected provision or cleanup)"
fi

# ---------------------- Mountless ext4-on-root provisioning -----------------------
if [[ "$fs" == "ext4" ]]; then
  # Fail fast if the hosted root is not ext4: this job exists to exercise the
  # unsupported-CoW path on the real runner root filesystem, not on a synthetic
  # loop image. Substituting another filesystem would invalidate the negative case.
  root_fstype="$(findmnt --noheadings --output FSTYPE --target /)"
  root_fstype="${root_fstype//[[:space:]]/}"
  if [[ "$root_fstype" != "ext4" ]]; then
    fail "ubuntu-latest root filesystem is '$root_fstype', expected ext4; refusing to fabricate an ext4 fixture"
  fi

  # `/` is root-owned; create the fixture directory with sudo when needed, then
  # hand it to the runner user so cargo tests can write without elevation.
  if ! mkdir -p "$root" 2>/dev/null; then
    sudo mkdir -p "$root"
    sudo chown "$(id -u):$(id -g)" "$root"
  fi
  # Write the ownership marker immediately so cleanup can safely remove the
  # directory even if a later provisioning assertion fails.
  state="$root/.ferun-fixture.state"
  printf 'mode=ext4-root\nroot=%s\n' "$root" >"$state"

  # Ensure the fixture directory is actually on `/`. A separate mount at or above
  # $root would defeat the purpose of testing the runner's real root filesystem.
  root_mount="$(findmnt --noheadings --output TARGET --target /)"
  root_mount="${root_mount//[[:space:]]/}"
  fixture_mount="$(findmnt --noheadings --output TARGET --target "$root")"
  fixture_mount="${fixture_mount//[[:space:]]/}"
  if [[ "$fixture_mount" != "$root_mount" ]]; then
    fail "fixture directory $root is on mount '$fixture_mount', not the root mount '$root_mount'"
  fi
  printf 'mount=%s\n' "$root_mount" >>"$state"

  actual_fs="$root_fstype"
  echo "--- Ferun fixture evidence ---"
  echo "requested_fs=$fs"
  echo "actual_fs=$actual_fs"
  echo "expected_cow=$expect"
  echo "fixture_mode=ext4-root"
  echo "fixture_root=$root"
  echo "root_mount=$root_mount"
  sudo findmnt --noheadings --output TARGET,SOURCE,FSTYPE,OPTIONS --target / |
    sed 's/^/root_mount: /'

  # Direct FICLONE probe on the real root filesystem. This is capability evidence
  # only; the repository's own integration tests remain authoritative.
  printf 'ferun fixture probe\n' >"$root/.ferun-cow-probe"
  if cp --reflink=always "$root/.ferun-cow-probe" "$root/.ferun-cow-clone" 2>/dev/null; then
    reflink_result=yes
    rm -f "$root/.ferun-cow-clone"
  else
    reflink_result=no
    rm -f "$root/.ferun-cow-clone"
  fi
  rm -f "$root/.ferun-cow-probe"
  echo "cp_reflink_always=$reflink_result"

  if [[ "$expect" == "no" && "$reflink_result" != "no" ]]; then
    fail "ext4 root was expected to be the negative CoW case, but cp --reflink=always succeeded"
  fi

  if [[ -n "${GITHUB_ENV:-}" ]]; then
    printf 'FERUN_FIXTURE_ROOT=%s\n' "$root" >>"$GITHUB_ENV"
  else
    export FERUN_FIXTURE_ROOT="$root"
    printf 'FERUN_FIXTURE_ROOT=%s\n' "$root"
  fi
  echo "fixture ready: $root (mountless ext4 on /)"
  exit 0
fi

# ------------------------- Loop-backed XFS/Btrfs provisioning -------------------------
case "$fs" in
  xfs)
    install_if_missing mkfs.xfs xfsprogs
    install_if_missing xfs_info xfsprogs
    ;;
  btrfs)
    install_if_missing mkfs.btrfs btrfs-progs
    install_if_missing btrfs btrfs-progs
    ;;
esac

if mountpoint -q "$root"; then
  fail "$root is already a mount point; run the cleanup action first"
fi

# A leftover image/state from an interrupted provision would make the loop
# device selection ambiguous. This is a dedicated hosted runner, so remove it.
mkdir -p "$base" "$root"
rm -f "$image" "$state"

log "creating $fs image at $image (size $size)"
truncate -s "$size" "$image"
loop="$(sudo losetup --find --show "$image")"
printf 'loop=%s\nimage=%s\nroot=%s\n' "$loop" "$image" "$root" >"$state"
trap cleanup_loop EXIT

case "$fs" in
  xfs)
    # Explicit reflink=1; the mount/info checks below also verify it.
    sudo mkfs.xfs -f -m reflink=1 -L FERUN "$loop" >/dev/null
    ;;
  btrfs)
    sudo mkfs.btrfs -f -L FERUN "$loop" >/dev/null
    ;;
esac

sudo mount -t "$fs" "$loop" "$root"
sudo chown "$(id -u):$(id -g)" "$root"

actual_fs="$(findmnt --noheadings --output FSTYPE --mountpoint "$root")"
actual_fs="${actual_fs//[[:space:]]/}"
[[ "$actual_fs" == "$fs" ]] ||
  fail "requested $fs but mounted filesystem reports '$actual_fs'"

echo "--- Ferun fixture evidence ---"
echo "requested_fs=$fs"
echo "actual_fs=$actual_fs"
echo "expected_cow=$expect"
echo "image=$image"
echo "loop_device=$loop"
echo "fixture_root=$root"
sudo findmnt --noheadings --output TARGET,SOURCE,FSTYPE,OPTIONS --mountpoint "$root" |
  sed 's/^/mount: /'

case "$fs" in
  xfs)
    sudo xfs_info "$root" | sed 's/^/xfs_info: /'
    sudo xfs_info "$root" | grep -q 'reflink=1' ||
      fail "XFS did not report reflink=1; refusing to substitute another filesystem"
    ;;
  btrfs)
    sudo btrfs filesystem show "$root" | sed 's/^/btrfs_show: /'
    sudo btrfs inspect-internal dump-super "$loop" |
      grep -E '^(magic|label|checksum_type|csum_type|nodesize|sectorsize)' |
      sed 's/^/btrfs_super: /' || true
    ;;
esac

# Direct FICLONE probe: this is capability evidence, not a replacement for the
# repository's own copy-on-write tests.
printf 'ferun fixture probe\n' >"$root/.ferun-cow-probe"
if cp --reflink=always "$root/.ferun-cow-probe" "$root/.ferun-cow-clone" 2>/dev/null; then
  reflink_result=yes
  rm -f "$root/.ferun-cow-clone"
else
  reflink_result=no
  rm -f "$root/.ferun-cow-clone"
fi
rm -f "$root/.ferun-cow-probe"
echo "cp_reflink_always=$reflink_result"

if [[ "$expect" == "yes" && "$reflink_result" != "yes" ]]; then
  fail "$fs was expected to support reflink/CoW, but cp --reflink=always failed"
fi

trap - EXIT
if [[ -n "${GITHUB_ENV:-}" ]]; then
  printf 'FERUN_FIXTURE_ROOT=%s\n' "$root" >>"$GITHUB_ENV"
else
  export FERUN_FIXTURE_ROOT="$root"
  printf 'FERUN_FIXTURE_ROOT=%s\n' "$root"
fi
echo "fixture ready: $root"