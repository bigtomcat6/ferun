#!/usr/bin/env bash
# Provision an isolated loop-backed XFS or btrfs volume for the experiment.
#
# Inputs:
#   FERUN_EXPERIMENT_FS    xfs | btrfs
#   FERUN_EXPERIMENT_ROOT  optional mount point (defaults under RUNNER_TEMP)
#   FERUN_EXPERIMENT_SIZE  optional image size (default 6G)
#
# This script never substitutes another filesystem. It fails if the requested
# filesystem or reflink capability is unavailable, and it exports
# FERUN_EXPERIMENT_ROOT to GITHUB_ENV for later workflow steps.
set -euo pipefail

action="${1:-provision}"
fs="${FERUN_EXPERIMENT_FS:?FERUN_EXPERIMENT_FS must be set}"
case "$fs" in
  xfs | btrfs) ;;
  *) echo "unsupported FERUN_EXPERIMENT_FS=$fs" >&2; exit 2 ;;
esac
: "${RUNNER_TEMP:?RUNNER_TEMP must be set}"
base="$RUNNER_TEMP/ferun-experiment"
root="${FERUN_EXPERIMENT_ROOT:-$base/$fs/root}"
image="$base/$fs.img"
state="$base/$fs.state"
size="${FERUN_EXPERIMENT_SIZE:-6G}"
loop=""

log() { printf '%s\n' "$*"; }
fail() { printf 'error: %s\n' "$*" >&2; exit 1; }

cleanup() {
  set +e
  if mountpoint -q "$root"; then
    log "unmounting $root"
    sudo umount "$root" || sudo umount -l "$root" || log "warning: unmount failed"
  fi
  if [[ -n "$loop" ]]; then sudo losetup -d "$loop" 2>/dev/null || true; fi
  if [[ -f "$state" ]]; then
    loop="$(sed -n 's/^loop=//p' "$state" | head -n 1)"
    [[ -n "$loop" ]] && sudo losetup -d "$loop" 2>/dev/null || true
  fi
  rm -f "$image" "$state"
}
if [[ "$action" == "cleanup" ]]; then cleanup; exit 0; fi
if [[ "$action" != "provision" ]]; then fail "unknown action $action"; fi

install_if_missing() {
  local cmd="$1"; shift
  command -v "$cmd" >/dev/null 2>&1 && return
  command -v apt-get >/dev/null || fail "$cmd missing and apt-get unavailable"
  sudo apt-get update -qq
  sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "$@"
}
if [[ "$fs" == "xfs" ]]; then install_if_missing mkfs.xfs xfsprogs; fi
if [[ "$fs" == "btrfs" ]]; then install_if_missing mkfs.btrfs btrfs-progs; fi
if mountpoint -q "$root"; then fail "$root is already mounted; cleanup first"; fi
mkdir -p "$base" "$root"
cleanup
truncate -s "$size" "$image"
loop="$(sudo losetup --find --show "$image")"
printf 'loop=%s\nimage=%s\nroot=%s\n' "$loop" "$image" "$root" > "$state"
trap cleanup EXIT
if [[ "$fs" == "xfs" ]]; then
  sudo mkfs.xfs -f -m reflink=1 -L FERUNEXP "$loop" >/dev/null
else
  sudo mkfs.btrfs -f -L FERUNEXP "$loop" >/dev/null
fi
sudo mount -t "$fs" "$loop" "$root"
sudo chown "$(id -u):$(id -g)" "$root"
actual="$(stat -f -c '%T' "$root")"
[[ "$actual" == "$fs" ]] || fail "mounted '$actual', expected '$fs'"
# The loop image loses a little capacity to filesystem metadata.  Prove the
# mounted fixture really received the requested size instead of merely echoing
# the environment value; allow the normal metadata overhead but no silent
# fallback to a smaller volume.
requested_bytes="$(numfmt --from=iec "$size")"
capacity_bytes="$(df -B1 --output=size "$root" | tail -n 1 | tr -d '[:space:]')"
[[ "$capacity_bytes" =~ ^[0-9]+$ ]] || fail "cannot read mounted capacity for $root"
minimum_capacity=$(( requested_bytes * 95 / 100 ))
(( capacity_bytes >= minimum_capacity )) || \
  fail "mounted capacity $capacity_bytes bytes is below 95% of requested $requested_bytes bytes ($size)"
if [[ "$fs" == "xfs" ]]; then
  xfs_info "$root" | grep -q 'reflink=1' || fail "XFS reflink=1 not reported"
  xfs_info "$root" | sed 's/^/xfs_info: /'
else
  btrfs inspect-internal dump-super "$loop" \
    | grep -E '^(magic|label|nodesize|sectorsize)' \
    | sed 's/^/btrfs_super: /' || true
fi
printf 'ferun experiment cow probe\n' > "$root/.cow-probe"
if cp --reflink=always "$root/.cow-probe" "$root/.cow-clone" 2>/dev/null; then
  reflink=yes
  rm -f "$root/.cow-clone"
else
  reflink=no
fi
rm -f "$root/.cow-probe"
echo "--- experiment filesystem evidence ---"
echo "requested_fs=$fs"
echo "actual_fs=$actual"
echo "cp_reflink_always=$reflink"
echo "image=$image"
echo "loop=$loop"
echo "root=$root"
echo "image_size=$size"
echo "requested_bytes=$requested_bytes"
echo "capacity_bytes=$capacity_bytes"
[[ "$reflink" == "yes" ]] || fail "$fs did not provide the required reflink capability"
trap - EXIT
if [[ -n "${GITHUB_ENV:-}" ]]; then
  printf 'FERUN_EXPERIMENT_ROOT=%s\n' "$root" >> "$GITHUB_ENV"
else
  export FERUN_EXPERIMENT_ROOT="$root"
fi
echo "fixture ready: $root"
