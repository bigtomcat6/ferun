#!/usr/bin/env bash
# Scenario one: five fresh linked Leptos worktrees on a dedicated APFS image.
#
# This is a deliberately small, single-file runner for the temporary
# branch-only push experiment.  It does not use the Python parity framework,
# does not add test doubles, and never fabricates a result.
#
# Arms (one hosted macos-26-intel job each):
#   stock  Rust 1.100.1 stock Cargo, five independent cold builds.
#   fork   the pinned official huacnlee/cargo Intel release installed as the
#          runner's actual ~/.cargo/bin/cargo, same five builds.
#   ferun  stock Cargo plus the Ferun hosted-trial seed/gc contract.  Worktree
#          zero is built once as the donor; worktrees one through four are
#          seeded from it and rebuilt cold.  Slim debuginfo is requested only
#          inside this arm's isolated CARGO_HOME.
#   ferun-members
#          identical to `ferun` (same A commit, image size, Leptos pin,
#          packages, Rust 1.100.1, slim config, GC schedule) except every
#          seeded recipient also passes `--reuse-members` to `ferun seed`.
#
# Bootstrap/-Z policy: the harness only forbids *adding* RUSTC_BOOTSTRAP or -Z
# for stock/Ferun.  The factory fork may inject its own bootstrap/-Z into its
# child; that behavior is left untouched rather than disabled.
#
# Measured state stays on the mounted sparse image: the git object store, the
# five linked worktrees, their targets, an isolated HOME (Cargo registry/git
# caches plus the fork's hard-coded $HOME/.cargo/targets), temporary files, and
# the Ferun trial root.  Toolchains and the Ferun binary build live outside the
# image on the runner disk.
#
# Contract supplied by A (arguments are used verbatim):
#   FERUN_HOSTED_TRIAL=1 ferun seed <absolute destination worktree> \
#     --donor <absolute donor worktree> --cargo <absolute real stock Cargo> \
#     --trial-root <absolute APFS mount>
#   FERUN_HOSTED_TRIAL=1 ferun gc <absolute workspace/target> --apply \
#     --audit <outside-target measured root file> \
#     --trial-worktree <absolute workspace> \
#     --trial-cargo <absolute real Cargo> --trial-root <absolute APFS mount> --json
#   A clean zero plan is not treatment; evictions need matching audit rows and absent paths.
#
# Disk headline: the only headline/ratio number is raw APFS `final - post-fetch`
# (the five builds, seed and GC), persisted per worktree as a signed physical
# delta whose sum reconciles exactly to that headline.  Common dependency
# downloads and the git object store/five-worktree materialization happen
# before the post-fetch checkpoint and are reported only as excluded context.
#
# Classification: every compiler-artifact package id is mapped through the
# exact package id/source returned by locked, offline `cargo metadata` from the
# same Cargo binary and pinned project.  Local, registry, git and unknown
# sources are counted separately; an id is never classified by path prefix.
#
# Workflow: .github/workflows/experiment.yml restores the scenario-one push
# trigger from b014193be5f18131207c86645b07c84690f79570 and pins the current
# immutable public A commit for the two Ferun cells.
#
# Usage: scenario-one-apfs.sh <stock|fork|ferun|ferun-members>
set -euo pipefail

ARM="${1:-}"
case "$ARM" in
  stock|fork|ferun|ferun-members) ;;
  *)
    echo "usage: $0 <stock|fork|ferun|ferun-members>" >&2
    exit 2
    ;;
esac

PYTHON="${PYTHON:-python3}"
LEPTOS_URL="https://github.com/leptos-rs/leptos.git"
LEPTOS_TAG="v0.8.12"
LEPTOS_COMMIT="7f4b5eb4d1f89ab8fadfa1adca6b2acb7557e66d"
WORKTREES=5
RUST_VERSION="1.100.1"

FORK_REPO="huacnlee/cargo"
FORK_TAG="v0.103.0-2"
FORK_ASSET="cargo-0.103.0-2-x86_64-apple-darwin.tar.gz"
FORK_SHA256="7d1574659a66ebf179808ff371d89bc3be8ba67734b598029deeb7b3d01bfc8a"

IMAGE_SIZE="${SCENARIO_IMAGE_SIZE:-12g}"
MIN_HOST_FREE_MIB="${SCENARIO_MIN_HOST_FREE_MIB:-4096}"
MIN_MOUNT_FREE_MIB="${SCENARIO_MIN_MOUNT_FREE_MIB:-1536}"
FIXTURE_IMAGE_SIZE="${SCENARIO_FIXTURE_IMAGE_SIZE:-4g}"
MIN_FIXTURE_HOST_FREE_MIB="${SCENARIO_MIN_FIXTURE_HOST_FREE_MIB:-2048}"

: "${RUNNER_TEMP:?RUNNER_TEMP must be set}"
: "${HOME:?HOME must be set}"

REAL_HOME="$HOME"
RUNNER_TEMP_REAL="$(cd "$RUNNER_TEMP" && pwd -P)"
BASE="$RUNNER_TEMP_REAL/scenario-one/$ARM"
MOUNT="$BASE/apfs"
IMAGE="$BASE/scenario-one-$ARM.sparseimage"
REPORT_DIR="$BASE/report"
RAW_DIR="$BASE/raw"
LOGS="$REPORT_DIR/logs"
MEASURED_HOME="$MOUNT/home"
MEASURED_CARGO_HOME="$MEASURED_HOME/.cargo"
MEASURED_TMP="$MEASURED_HOME/tmp"
GIT_ROOT="$MOUNT/leptos"
GIT_DIR="$GIT_ROOT/repo.git"
HOST_BUILD="$BASE/host"
FERUN_A_REPO="${FERUN_A_REPO:-https://github.com/bigtomcat6/ferun.git}"
FERUN_A_COMMIT="${FERUN_A_COMMIT:-}"

CONTRACT_SEED='FERUN_HOSTED_TRIAL=1 ferun seed <absolute destination worktree> --donor <absolute donor worktree> --cargo <absolute real stock Cargo> --trial-root <absolute APFS mount>'
CONTRACT_GC='FERUN_HOSTED_TRIAL=1 ferun gc <absolute workspace/target> --apply --audit <outside-target measured root file> --trial-worktree <absolute workspace> --trial-cargo <absolute real Cargo> --trial-root <absolute APFS mount> --json'

STATUS="running"
REASON=""
FERUN_BIN=""
FORK_CARGO=""
STOCK_CARGO=""
STOCK_RUSTC=""
STOCK_RUSTDOC=""
STOCK_BIN=""
STOCK_RUSTC_VERSION=""
STOCK_CARGO_VERSION=""
FORK_VERSION=""
FORK_ARCH=""
FIXTURE_MOUNT=""
FIXTURE_IMAGE=""
METADATA_DELTA_KIB=0
WORKFLOW_RESTORE_COMMIT="b014193be5f18131207c86645b07c84690f79570"

mkdir -p "$BASE" "$REPORT_DIR" "$LOGS" "$RAW_DIR/logs" "$REPORT_DIR/builds" \
  "$REPORT_DIR/seed" "$REPORT_DIR/gc" "$REPORT_DIR/df"

log() { printf '%s\n' "$*"; }
note() { printf '%s\n' "$*" >> "$REPORT_DIR/notes.txt"; }
note "temporary scenario-one push trigger restored from $WORKFLOW_RESTORE_COMMIT; Ferun arms pin A commit $FERUN_A_COMMIT."
sha256_file() { shasum -a 256 "$1" | awk '{print $1}'; }
stat_size() { stat -f '%z' "$1"; }
free_mib() { df -kP "$1" | awk 'NR==2 {printf "%d", $4 / 1024}'; }
used_kib() { df -kP "$1" | awk 'NR==2 {print $3}'; }
du_kib() { if [ -d "$1" ]; then du -sk "$1" 2>/dev/null | awk '{print $1}'; else printf '0'; fi; }
now_ms() { "$PYTHON" -c 'import time; print(time.time_ns() // 1_000_000)'; }

emit() {
  local event="$1"
  shift
  "$PYTHON" - "$event" "$@" >> "$REPORT_DIR/timeline.jsonl" <<'PY'
import json, sys, time
extra = {}
for item in sys.argv[2:]:
    key, _, value = item.partition("=")
    extra[key] = value
print(json.dumps({"ts_unix": time.time(), "event": sys.argv[1], **extra}, sort_keys=True))
PY
}

block() {
  STATUS="blocked"
  REASON="$*"
  log "BLOCKED: $*"
  note "blocked: $*"
  emit block "reason=$*"
  exit 1
}

fail_arm() {
  STATUS="failed"
  REASON="$*"
  log "FAILED: $*"
  note "failed: $*"
  emit fail "reason=$*"
  exit 1
}

cleanup_mount() {
  if mount | grep -F " on $MOUNT " >/dev/null 2>&1; then
    hdiutil detach "$MOUNT" >/dev/null 2>&1 ||
      hdiutil detach -force "$MOUNT" >/dev/null 2>&1 || true
  fi
  }

cleanup_image() {
  cleanup_mount
  rm -f "$IMAGE"
}

# shellcheck disable=SC2329  # invoked from the EXIT trap
fixture_cleanup() {
  if [ -n "$FIXTURE_MOUNT" ] &&
    mount | grep -F " on $FIXTURE_MOUNT " >/dev/null 2>&1; then
    hdiutil detach "$FIXTURE_MOUNT" >/dev/null 2>&1 ||
      hdiutil detach -force "$FIXTURE_MOUNT" >/dev/null 2>&1 || true
  fi
  if [ -n "$FIXTURE_IMAGE" ]; then
    rm -f "$FIXTURE_IMAGE"
  fi
}

# shellcheck disable=SC2329  # invoked from the EXIT trap
write_report() {
  local rc="$1"
  local i logfile
  for i in 0 1 2 3 4; do
    for logfile in "build-$i" "seed-$i" "gc-$i" "prefetch"; do
      if [ -f "$RAW_DIR/logs/$logfile.log" ]; then
        {
          head -n 60 "$RAW_DIR/logs/$logfile.log" 2>/dev/null || true
          if [ "$(wc -l < "$RAW_DIR/logs/$logfile.log" 2>/dev/null || echo 0)" -gt 280 ]; then
            printf '%s\n' '... bounded tail ...'
            tail -n 220 "$RAW_DIR/logs/$logfile.log" 2>/dev/null || true
          fi
        } > "$LOGS/$logfile.tail.log" 2>/dev/null || true
      fi
    done
  done
  for logfile in "host" "fetch" "toolchain" "fork" "ferun-build"; do
    if [ -f "$RAW_DIR/logs/$logfile.log" ]; then
      tail -n 300 "$RAW_DIR/logs/$logfile.log" > "$LOGS/$logfile.tail.log" 2>/dev/null || true
    fi
  done
  "$PYTHON" - "$REPORT_DIR" "$ARM" "$STATUS" "$REASON" "$rc" "$CONTRACT_SEED" "$CONTRACT_GC" <<'PY' || true
import glob, json, os, sys
from pathlib import Path

report_dir = Path(sys.argv[1])
arm, status, reason, rc = sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5])
seed_contract, gc_contract = sys.argv[6], sys.argv[7]

def load(name):
    path = report_dir / name
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as err:
        return {"read_error": str(err)}

def load_many(folder):
    out = []
    for path in sorted((report_dir / folder).glob("*.json")):
        try:
            out.append(json.loads(path.read_text(encoding="utf-8")))
        except Exception as err:
            out.append({"path": path.name, "read_error": str(err)})
    return out

timeline = []
timeline_path = report_dir / "timeline.jsonl"
if timeline_path.is_file():
    for line in timeline_path.read_text(encoding="utf-8").splitlines():
        try:
            timeline.append(json.loads(line))
        except Exception:
            timeline.append({"raw": line})

notes = []
notes_path = report_dir / "notes.txt"
if notes_path.is_file():
    notes = [line for line in notes_path.read_text(encoding="utf-8").splitlines() if line]

df_summary = load("df-summary.json")
builds = [
    x for x in load_many("builds")
    if isinstance(x, dict) and x.get("schema") == "ferun.scenario-one.build/v1"
]
seeds = [
    x for x in load_many("seed")
    if isinstance(x, dict) and x.get("schema") == "ferun.scenario-one.seed/v1"
]
gcs = [
    x for x in load_many("gc")
    if isinstance(x, dict) and x.get("schema") == "ferun.scenario-one.gc/v1"
]

def checkpoint_delta(record):
    before = record.get("used_kib_before")
    after = record.get("used_kib_after")
    if isinstance(before, int) and isinstance(after, int):
        return after - before
    return None

builds_by_index = {
    int(item["index"]): item for item in builds
    if isinstance(item.get("index"), int)
}
seeds_by_index = {
    int(item["index"]): item for item in seeds
    if isinstance(item.get("index"), int)
}
gcs_by_index = {
    int(item["index"]): item for item in gcs
    if isinstance(item.get("index"), int)
}
donor_record = next((item for item in gcs if item.get("index") == "donor"), None)

def df_used(name):
    # Fallback for blocked runs: read the raw checkpoint when df-summary.json
    # was never written.  Column 3 of `df -kP` is Used KiB.
    try:
        lines = [
            line for line in (report_dir / "df" / name).read_text(
                encoding="utf-8"
            ).splitlines() if line.strip()
        ]
        return int(lines[1].split()[2])
    except Exception:
        return None

post_fetch = (df_summary or {}).get("post_fetch_used_kib")
if not isinstance(post_fetch, int):
    post_fetch = df_used("post-fetch.txt")
final_used = (df_summary or {}).get("final_used_kib")
if not isinstance(final_used, int):
    final_used = df_used("final.txt")
baseline_used = (df_summary or {}).get("baseline_pre_install_fetch_used_kib")
if not isinstance(baseline_used, int):
    baseline_used = df_used("baseline-pre-install-fetch.txt")
setup_used = (df_summary or {}).get("post_setup_pre_fetch_used_kib")
if not isinstance(setup_used, int):
    setup_used = df_used("post-setup-pre-fetch.txt")

def worktree_endpoint(index):
    gc_record = gcs_by_index.get(index)
    if gc_record and isinstance(gc_record.get("used_kib_after"), int):
        return gc_record["used_kib_after"]
    build_record = builds_by_index.get(index)
    if build_record and isinstance(build_record.get("used_kib_after"), int):
        return build_record["used_kib_after"]
    return None

per_worktree = {}
previous_endpoint = post_fetch if isinstance(post_fetch, int) else None
for index in range(5):
    build_record = builds_by_index.get(index) or {}
    seed_record = seeds_by_index.get(index) or {}
    gc_record = gcs_by_index.get(index) or {}
    metadata = build_record.get("metadata") or {}
    row = {
        "index": index,
        "worktree": (build_record.get("worktree")
                     or gc_record.get("worktree")
                     or seed_record.get("destination")),
        "seed_kib": checkpoint_delta(seed_record),
        "build_kib": checkpoint_delta(build_record),
        "gc_kib": checkpoint_delta(gc_record),
        "donor_gc_kib": None,
        "metadata_harness_kib": metadata.get("used_kib_delta"),
        "bucket_start_kib": None,
        "bucket_end_kib": None,
        "bucket_kib": None,
        "phase_sum_kib": None,
        "bucket_minus_phases_kib": None,
        "deferred_donor_gc_included_kib": None,
        "wt_total_kib": None,
        "measured": False,
    }
    endpoint = worktree_endpoint(index)
    if previous_endpoint is not None and endpoint is not None:
        row["bucket_start_kib"] = previous_endpoint
        row["bucket_end_kib"] = endpoint
        row["bucket_kib"] = endpoint - previous_endpoint
    if endpoint is not None:
        previous_endpoint = endpoint
    phases = [row["seed_kib"], row["build_kib"], row["gc_kib"]]
    phases = [value for value in phases if isinstance(value, int)]
    if phases:
        row["phase_sum_kib"] = sum(phases)
        if isinstance(row["bucket_kib"], int):
            row["bucket_minus_phases_kib"] = row["bucket_kib"] - row["phase_sum_kib"]
    per_worktree[index] = row

donor_phase_kib = checkpoint_delta(donor_record) if donor_record else None
last_worktree_end = worktree_endpoint(4)
donor_attribution_kib = None
tail_kib = None
if isinstance(last_worktree_end, int) and isinstance(final_used, int):
    if donor_record:
        donor_attribution_kib = final_used - last_worktree_end
    else:
        # Non-Ferun arms have no deferred donor GC; keep any post-last-build
        # tail (usually 0 KiB) in wt-4 so the signed sum still equals the
        # headline exactly.
        tail_kib = final_used - last_worktree_end
if donor_record:
    per_worktree[0]["donor_gc_kib"] = donor_phase_kib
    per_worktree[0]["deferred_donor_gc_included_kib"] = donor_attribution_kib
for index, row in per_worktree.items():
    bucket = row["bucket_kib"]
    if isinstance(bucket, int):
        total = bucket
        if (index == 0 and donor_record
                and isinstance(donor_attribution_kib, int)):
            total += donor_attribution_kib
        if (index == 4 and not donor_record
                and isinstance(tail_kib, int)):
            total += tail_kib
            row["post_last_build_tail_kib"] = tail_kib
        row["wt_total_kib"] = total
        row["measured"] = True

headline_kib = None
if isinstance(final_used, int) and isinstance(post_fetch, int):
    headline_kib = final_used - post_fetch
attributed_kib = sum(
    row["wt_total_kib"] for row in per_worktree.values()
    if isinstance(row["wt_total_kib"], int)
)
metadata_total_kib = sum(
    row["metadata_harness_kib"] for row in per_worktree.values()
    if isinstance(row["metadata_harness_kib"], int)
)
reconciles = None
residual_kib = None
if headline_kib is not None:
    residual_kib = headline_kib - attributed_kib
    reconciles = residual_kib == 0

worktree_setup_kib = None
dependency_download_kib = None
if isinstance(setup_used, int) and isinstance(baseline_used, int):
    worktree_setup_kib = setup_used - baseline_used
if isinstance(post_fetch, int) and isinstance(setup_used, int):
    dependency_download_kib = post_fetch - setup_used

physical = {
    "schema": "ferun.scenario-one.physical/v1",
    "arm": arm,
    "checkpoint_order": [
        "baseline-pre-install-fetch",
        "post-setup-pre-fetch",
        "post-fetch",
        "build/seed/gc per worktree",
        "deferred donor gc",
        "final",
    ],
    "headline": {
        "metric": "apfs_final_minus_post_fetch_kib",
        "value_kib": headline_kib,
        "basis": (
            "raw df -kP on the dedicated APFS image; final minus post-fetch "
            "(the five builds, seed and GC only)"
        ),
        "ratio_basis_only": True,
        "excludes": [
            "common cargo dependency downloads (post-setup-pre-fetch -> post-fetch)",
            "git object store and five linked worktree materialization "
            "(baseline-pre-install-fetch -> post-setup-pre-fetch)",
            "toolchains, fork payload installation, and the Ferun A build "
            "outside the measured image",
        ],
        "includes": [
            "signed per-worktree seed, build and GC deltas",
            "the deferred donor GC, included in wt-0's total",
        ],
        "per_worktree_sum_kib": attributed_kib,
        "residual_kib": residual_kib,
        "reconciles_exactly": reconciles,
    },
    "excluded_setup": {
        "worktree_setup_kib": worktree_setup_kib,
        "dependency_download_kib": dependency_download_kib,
        "worktree_setup_basis": (
            "baseline-pre-install-fetch -> post-setup-pre-fetch; includes the git "
            "object store, five linked worktrees, and the arm-local Cargo config"
        ),
        "dependency_download_basis": (
            "post-setup-pre-fetch -> post-fetch; one shared cargo fetch --locked"
        ),
    },
    "worktrees": [per_worktree[index] for index in range(5)],
    "donor_gc": {
        "deferred": donor_record is not None,
        "phase_delta_kib": donor_phase_kib,
        "attributed_bucket_kib": donor_attribution_kib,
        "bucket_start_kib": last_worktree_end,
        "bucket_end_kib": final_used,
        "included_in_wt_0_total": donor_attribution_kib is not None,
        "tail_after_last_worktree_kib": tail_kib,
        "phase_minus_bucket_kib": (
            donor_phase_kib - donor_attribution_kib
            if isinstance(donor_attribution_kib, int)
            and isinstance(donor_phase_kib, int) else None
        ),
    },
    "metadata_harness_kib_total": metadata_total_kib,
    "reconciliation": {
        "headline_kib": headline_kib,
        "attributed_kib": attributed_kib,
        "residual_kib": residual_kib,
        "exact": reconciles,
        "note": (
            "Per-worktree buckets are consecutive df checkpoints from post-fetch "
            "to final, so their signed sum is the headline by construction. The "
            "metadata harness phase and any inter-phase df noise are reported by "
            "bucket_minus_phases_kib, not discarded."
        ),
    },
    "logical_bytes_used_as_freed": False,
}
(report_dir / "physical-deltas.json").write_text(
    json.dumps(physical, indent=2, sort_keys=True) + "\n", encoding="utf-8"
)

payload = {
    "schema": "ferun.scenario-one/v1",
    "arm": arm,
    "status": status,
    "reason": reason or None,
    "exit_code": rc,
    "contract": {"seed": seed_contract, "gc": gc_contract},
    "meta": load("meta.json"),
    "toolchain": load("toolchain.json"),
    "fork": load("fork.json"),
    "ferun_build": load("ferun-build.json"),
    "fixture": load("fixture.json"),
    "slim_config": load("slim-config.json"),
    "image": load("image.json"),
    "df_summary": df_summary,
    "physical_deltas": physical,
    "worktrees": load("worktrees.json"),
    "builds": builds,
    "seed": seeds,
    "gc": gcs,
    "timeline": timeline,
    "notes": notes,
}
(report_dir / "report.json").write_text(
    json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
)

lines = [
    f"# scenario-one: {arm}",
    "",
    f"- Status: **{status}**",
    f"- Exit code: `{rc}`",
]
if reason:
    lines.append(f"- Reason: {reason}")
if headline_kib is not None:
    excluded = physical["excluded_setup"]
    lines.extend([
        "",
        "## Headline APFS disk (final minus post-fetch)",
        f"- **Headline:** `{headline_kib}` KiB (`{physical['headline']['metric']}`)",
        "- This is the only headline/ratio basis.",
        f"- Signed per-worktree seed/build/GC sum: `{attributed_kib}` KiB; "
        f"deferred donor GC is in wt-0's total; residual `{residual_kib}` KiB; "
        f"reconciles exactly `{reconciles}`",
        f"- Excluded common dependency download: `{excluded['dependency_download_kib']}` KiB "
        f"(post-setup-pre-fetch -> post-fetch)",
        f"- Excluded git/worktree setup: `{excluded['worktree_setup_kib']}` KiB "
        f"(baseline -> post-setup-pre-fetch)",
        "- Final used and baseline-relative growth are context only; they are not the headline.",
    ])
else:
    lines.extend([
        "",
        "## Headline APFS disk (final minus post-fetch)",
        "- Not available because the final or post-fetch checkpoint is missing "
        "(blocked run); raw checkpoints and phase deltas are retained.",
    ])
if df_summary:
    lines.extend([
        "",
        "## Disk context (not the headline)",
        f"- Final used KiB: `{df_summary.get('final_used_kib')}`",
        f"- Baseline-relative growth KiB: "
        f"`{df_summary.get('baseline_relative_final_growth_kib')}` "
        f"(baseline `{df_summary.get('baseline_pre_install_fetch_used_kib')}`); "
        "context only, excluded from the headline",
        f"- Post-fetch baseline used KiB: `{df_summary.get('post_fetch_used_kib')}`; "
        f"post-setup-pre-fetch `{df_summary.get('post_setup_pre_fetch_used_kib')}`",
        f"- Equal-volume requested size: `{df_summary.get('equal_volume_requested_size')}`; "
        f"filesystem `{df_summary.get('filesystem')}`; clone probe `{df_summary.get('clone_probe')}`",
        "- Raw checkpoints: `df/baseline-pre-install-fetch.txt`, "
        "`df/post-setup-pre-fetch.txt`, `df/post-fetch.txt`, `df/final.txt`",
        f"- Raw final `df -kP`: `{(df_summary.get('raw') or {}).get('final', '').strip().splitlines()[-1] if ((df_summary.get('raw') or {}).get('final') or '').strip() else 'missing'}`",
        "- Checkpoints are distinct; logical `du` is never counted as freed bytes.",
    ])
image = payload.get("image") or {}
if image:
    lines.extend([
        "",
        "## Measured image",
        f"- Mount: `{image.get('mount')}`",
        f"- Requested size: `{image.get('requested_size')}`",
        f"- Filesystem: `{image.get('filesystem')}`",
        f"- CoW probe: `{image.get('clone_probe')}`",
        f"- Baseline pre-install/fetch `df -kP` used KiB: `{image.get('df_initial_used_kib')}`",
        f"- Host free at preflight MiB: `{image.get('host_free_mib')}`",
    ])
toolchain = payload.get("toolchain") or {}
if toolchain:
    lines.extend([
        "",
        "## Toolchains",
        f"- Stock Cargo: `{toolchain.get('stock_cargo_version')}` "
        f"sha256 `{toolchain.get('stock_cargo_sha256')}` arch `{toolchain.get('stock_cargo_arch')}`",
        f"- Stock rustc: `{toolchain.get('stock_rustc_version')}` "
        f"sha256 `{toolchain.get('stock_rustc_sha256')}` arch `{toolchain.get('stock_rustc_arch')}`",
        "- Bootstrap policy: harness adds no RUSTC_BOOTSTRAP/-Z; the factory fork may inject its own.",
    ])
fixture = payload.get("fixture")
if fixture:
    lines.extend([
        "",
        "## A hosted_seed_env fixture",
        f"- Status: **{fixture.get('status')}** (passed `{fixture.get('passed')}`, invoked `{fixture.get('invoked')}`)",
        f"- Checked-out A HEAD: `{fixture.get('checked_out_head')}`",
        f"- Command: `{' '.join(fixture.get('command') or [])}`",
        f"- Separate APFS: `{(fixture.get('separate_apfs') or {}).get('mount')}` "
        f"size `{(fixture.get('separate_apfs') or {}).get('requested_size')}`",
        f"- Benchmark paths contaminated: `{fixture.get('benchmark_paths_contaminated')}`",
        f"- Positive ignored test evidence: `{fixture.get('positive_test_evidence')}` "
        f"(passed `{fixture.get('tests_passed')}`, failed `{fixture.get('tests_failed')}`)",
    ])
    if fixture.get("reason"):
        lines.append(f"- Reason: {fixture.get('reason')}")
    if fixture.get("not_run_alternative"):
        lines.append(f"- Direct alternative: {fixture.get('not_run_alternative')}")
ferun_build = payload.get("ferun_build")
if ferun_build:
    lines.extend([
        "",
        "## Ferun A build (outside the measured image)",
        f"- Repo: `{ferun_build.get('repo')}`",
        f"- Immutable commit (shared by both Ferun cells): `{ferun_build.get('commit')}`",
        f"- Built binary SHA-256: `{ferun_build.get('sha256')}`",
        f"- Separate CARGO_HOME/target: `{ferun_build.get('cargo_home')}` / `{ferun_build.get('target_dir')}`",
    ])
fork = payload.get("fork")
if fork:
    lines.extend([
        "",
        "## Official fork payload",
        f"- Tag: `{fork.get('tag')}`",
        f"- Asset: `{fork.get('asset_name')}` id `{fork.get('asset_id')}`",
        f"- Pinned/observed archive SHA-256: `{fork.get('expected_sha256')}` / `{fork.get('observed_sha256')}`",
        f"- Extracted/installed cargo payload SHA-256: `{fork.get('payload_sha256')}`",
        f"- Version/arch: `{fork.get('version')}` / `{fork.get('arch')}`",
        f"- Installed at: `{fork.get('installed_path')}` (rustup proxy hash unchanged: `{fork.get('rustup_proxy_unchanged')}`)",
    ])
def kib(value):
    return "missing" if value is None else str(value)

builds = payload.get("builds") or []
if builds:
    lines.extend([
        "",
        "## Five linked worktree builds",
        "| # | worktree | rc | seed | local cold rebuild | elapsed ms | used KiB before/after | build delta KiB | fresh local/registry/git/unknown | compiled local/registry/git/unknown | du incremental KiB | du output KiB |",
        "|---:|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ])
    for item in builds:
        lines.append(
            f"| {item.get('index')} | `{item.get('worktree')}` | {item.get('exit_code')} | "
            f"{item.get('seed_mode')} | {item.get('local_cold_rebuild')} | {item.get('elapsed_ms')} | "
            f"{item.get('used_kib_before')}/{item.get('used_kib_after')} | "
            f"{item.get('growth_kib')} | "
            f"{item.get('fresh_local')}/{item.get('fresh_registry')}/"
            f"{item.get('fresh_git')}/{item.get('fresh_unknown')} | "
            f"{item.get('compiled_local')}/{item.get('compiled_registry')}/"
            f"{item.get('compiled_git')}/{item.get('compiled_unknown')} | "
            f"{item.get('du_incremental_kib')} | {item.get('du_output_kib')} |"
        )
if physical.get("worktrees"):
    lines.extend([
        "",
        "## Per-worktree signed physical delta (APFS `df -kP`)",
        "| # | worktree | seed KiB | build KiB | GC KiB | deferred donor GC KiB | metadata harness KiB | bucket minus phases KiB | wt total KiB |",
        "|---:|---|---:|---:|---:|---:|---:|---:|---:|",
    ])
    for row in physical["worktrees"]:
        lines.append(
            f"| {row.get('index')} | `{row.get('worktree')}` | "
            f"{kib(row.get('seed_kib'))} | {kib(row.get('build_kib'))} | "
            f"{kib(row.get('gc_kib'))} | {kib(row.get('donor_gc_kib'))} | "
            f"{kib(row.get('metadata_harness_kib'))} | "
            f"{kib(row.get('bucket_minus_phases_kib'))} | "
            f"{kib(row.get('wt_total_kib'))} |"
        )
    lines.extend([
        f"- Signed sum of wt totals: `{physical['reconciliation']['attributed_kib']}` KiB; "
        f"headline `{physical['reconciliation']['headline_kib']}` KiB; "
        f"residual `{physical['reconciliation']['residual_kib']}` KiB; "
        f"exact `{physical['reconciliation']['exact']}`.",
    ])
    if physical["donor_gc"].get("deferred"):
        lines.append(
            f"- Deferred donor GC phase "
            f"`{kib(physical['donor_gc'].get('phase_delta_kib'))}` KiB, "
            f"attributed bucket "
            f"`{kib(physical['donor_gc'].get('attributed_bucket_kib'))}` KiB; "
            "included in wt-0's total."
        )
    if isinstance(physical["donor_gc"].get("tail_after_last_worktree_kib"), int):
        lines.append(
            "- Post-last-build tail in wt-4: "
            f"`{physical['donor_gc']['tail_after_last_worktree_kib']}` KiB."
        )
seeds = payload.get("seed") or []
if seeds:
    lines.extend(["", "## Seed transitions"])
    for item in seeds:
        lines.append(
            f"- wt-{item.get('index')}: rc `{item.get('exit_code')}`; "
            f"stdout JSON valid `{item.get('seed_stdout_json_valid')}`; "
            f"admitted `{item.get('admitted')}`; excluded `{item.get('excluded')}`; "
            f"reasons `{item.get('reasons')}`; counts scope `{item.get('counts_scope')}`; "
            f"structured no-candidate `{item.get('structured_no_candidate')}`; "
            f"seeded regular files `{item.get('seeded_regular_files')}`; "
            f"dot-d found `{item.get('dot_d_found')}`; "
            f"fresh-withheld clone evidence `{item.get('dot_d_clone_evidence')}`; "
            f"whole-target clone `{item.get('whole_target_clone')}` "
            f"(source `{item.get('whole_target_clone_source')}`); "
            f"tag verified `{item.get('tag_verified')}`; "
            f"published-tree tag `{item.get('published_tree_tag')}` "
            f"(source `{item.get('tag_source')}`); "
            f"copied source kinds `{item.get('copied_source_kinds')}`; "
            f"seed df growth `{item.get('growth_kib')}` KiB; "
            f"du target/incremental/output `{item.get('du_target_kib')}/"
            f"{item.get('du_incremental_kib')}/{item.get('du_output_kib')}` KiB"
        )
gcs = payload.get("gc") or []
if gcs:
    lines.extend(["", "## GC transitions"])
    for item in gcs:
        lines.append(
            f"- wt-{item.get('index')}: rc `{item.get('exit_code')}`; "
            f"df before/after `{item.get('used_kib_before')}/{item.get('used_kib_after')}` KiB; "
            f"df delta `{item.get('df_delta_kib')}` KiB (not logical frees); "
            f"evidence OK `{item.get('evidence_ok')}`; records `{item.get('record_count')}`; "
            f"verified removals `{item.get('removed')}`; zero eligible `{item.get('structured_zero')}`; "
            f"treatment applied `{item.get('treatment_applied')}`; audit `{item.get('audit_path')}`"
        )
lines.extend([
    "",
    "`du` values are logical estimates per directory, not physical APFS reclaim.",
    "No reclaim is derived from `du`; only raw `df -k` deltas are reported as",
    "measured disk effects.",
    "",
    "Package source kinds come from exact package ids in locked, offline `cargo",
    "metadata` run with the same Cargo binary and pinned project. Unknown ids are",
    "reported separately and are never counted as dependencies or as zero.",
])
if notes:
    lines.extend(["", "## Notes"])
    lines.extend(f"- {item}" for item in notes)
lines.append("")

(report_dir / "summary.md").write_text("\n".join(lines), encoding="utf-8")
PY
}

# shellcheck disable=SC2329  # invoked from the EXIT trap
finish() {
  local rc=$?
  set +e
  trap - EXIT
  if [ "$STATUS" = "running" ]; then
    if [ "$rc" -eq 0 ]; then STATUS="ok"; else STATUS="failed"; fi
  fi
  write_report "$rc"
  fixture_cleanup
  cleanup_image
  exit "$rc"
}
trap finish EXIT

#
# Host and image.
#
cleanup_image
mkdir -p "$BASE" "$REPORT_DIR" "$LOGS" "$RAW_DIR/logs" "$HOST_BUILD" "$MOUNT"

{
  echo "arm=$ARM"
  echo "uname=$(uname -a)"
  echo "arch=$(uname -m)"
  echo "sw_vers=$(sw_vers 2>/dev/null | tr '\n' ';')"
  echo "hw_ncpu=$(sysctl -n hw.ncpu 2>/dev/null || true)"
  echo "hw_memsize=$(sysctl -n hw.memsize 2>/dev/null || true)"
  echo "runner=${RUNNER_NAME:-unknown} image=${ImageOS:-unknown}"
  echo "df_host_root:"
  df -kP /
  echo "df_runner_temp:"
  df -kP "$RUNNER_TEMP"
} > "$RAW_DIR/logs/host.log" 2>&1
cat "$RAW_DIR/logs/host.log"
[ "$(uname -m)" = "x86_64" ] || block "macos-26-intel job is not x86_64: $(uname -m)"

HOST_FREE_MIB="$(free_mib "$REAL_HOME")"
log "host free MiB: $HOST_FREE_MIB"
if [ "$HOST_FREE_MIB" -lt "$MIN_HOST_FREE_MIB" ]; then
  block "host free ${HOST_FREE_MIB} MiB < ${MIN_HOST_FREE_MIB} MiB preflight"
fi

"$PYTHON" - "$REPORT_DIR/meta.json" "$ARM" "$LEPTOS_URL" "$LEPTOS_TAG" \
  "$LEPTOS_COMMIT" "$WORKTREES" "$RUST_VERSION" "$FERUN_A_REPO" \
  "$FERUN_A_COMMIT" "$IMAGE_SIZE" "$HOST_FREE_MIB" "$REAL_HOME" \
  "$CONTRACT_SEED" "$CONTRACT_GC" <<'PY'
import json, os, platform, subprocess, sys
(out, arm, leptos_url, leptos_tag, leptos_commit, worktrees, rust_version,
 a_repo, a_commit, image_size, host_free, real_home, seed_contract,
 gc_contract) = sys.argv[1:15]
def run(argv):
    try:
        return subprocess.run(argv, capture_output=True, text=True, check=False).stdout.strip()
    except Exception:
        return None
payload = {
    "schema": "ferun.scenario-one.meta/v1",
    "arm": arm,
    "runner_name": os.environ.get("RUNNER_NAME"),
    "runner_os": os.environ.get("RUNNER_OS"),
    "runner_arch": os.environ.get("RUNNER_ARCH"),
    "image_os": os.environ.get("ImageOS"),
    "uname": run(["uname", "-a"]),
    "machine": platform.machine(),
    "sw_vers": run(["sw_vers"]),
    "real_home": real_home,
    "host_free_mib_initial": int(host_free),
    "image_requested_size": image_size,
    "leptos": {
        "url": leptos_url, "tag": leptos_tag, "commit": leptos_commit,
        "worktrees": int(worktrees), "build": ["build", "-p", "leptos", "--locked"],
    },
    "rust_version": rust_version,
    "ferun_a": {"repo": a_repo, "commit": a_commit,
                "same_source_sha_for_both_ferun_cells": True},
    "contract": {"seed": seed_contract, "gc": gc_contract},
    "anti_auto_update": "CARGO_FORK_AUTO_UPDATE=0",
    "uninstall_performed": False,
    "measured_env": {
        "rustup_home": "unset",
        "rustup_toolchain": "unset",
        "compiler_dispatch": "absolute stock rustc/rustdoc; no rustup proxy",
        "harness_adds_rustc_bootstrap_or_z": False,
        "factory_fork_may_inject_bootstrap": arm == "fork",
    },
}
open(out, "w", encoding="utf-8").write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
PY

hdiutil create -quiet -type SPARSE -size "$IMAGE_SIZE" -fs APFS \
  -volname "FerunScenarioOne" "$IMAGE" > "$RAW_DIR/logs/image.log" 2>&1 ||
  fail_arm "hdiutil create failed"
hdiutil attach -nobrowse -mountpoint "$MOUNT" "$IMAGE" \
  >> "$RAW_DIR/logs/image.log" 2>&1 || fail_arm "hdiutil attach failed"
mount | grep -F " on $MOUNT " >/dev/null 2>&1 ||
  fail_arm "APFS image did not mount at $MOUNT"
diskutil info "$MOUNT" > "$RAW_DIR/logs/diskutil.log" 2>&1 || true
FILESYSTEM="$(diskutil info "$MOUNT" 2>/dev/null | awk -F: '/File System Personality/ {gsub(/^ +/, "", $2); print $2}' | head -n 1)"
case "$FILESYSTEM" in APFS*) ;; *) block "mounted filesystem is not APFS: ${FILESYSTEM:-unknown}" ;; esac
printf 'ferun scenario one cow probe\n' > "$MOUNT/.cow-probe"
if cp -c "$MOUNT/.cow-probe" "$MOUNT/.cow-clone" >/dev/null 2>&1; then
  CLONE_PROBE="yes"
  rm -f "$MOUNT/.cow-clone"
else
  CLONE_PROBE="no"
fi
rm -f "$MOUNT/.cow-probe"
[ "$CLONE_PROBE" = "yes" ] || block "APFS clonefile probe failed"
MOUNT_FREE_MIB="$(free_mib "$MOUNT")"
log "mounted $MOUNT filesystem=$FILESYSTEM free=$MOUNT_FREE_MIB MiB"
df -kP "$MOUNT" > "$REPORT_DIR/df/baseline-pre-install-fetch.txt"
BASELINE_USED_KIB="$(used_kib "$MOUNT")"
log "baseline pre-install/fetch df used KiB: $BASELINE_USED_KIB"

mkdir -p "$MEASURED_HOME" "$MEASURED_CARGO_HOME" "$MEASURED_TMP" \
  "$GIT_ROOT" "$MOUNT/reports" "$HOST_BUILD"

"$PYTHON" - "$REPORT_DIR/image.json" "$MOUNT" "$IMAGE_SIZE" "$FILESYSTEM" \
  "$CLONE_PROBE" "$HOST_FREE_MIB" "$MOUNT_FREE_MIB" "$BASELINE_USED_KIB" \
  "$REPORT_DIR/df/baseline-pre-install-fetch.txt" <<'PY'
import json, sys, time
out, mount, size, fs, clone, host_free, mount_free, baseline_used, baseline_path = sys.argv[1:11]
try:
    baseline_raw = open(baseline_path, encoding="utf-8").read()
except Exception:
    baseline_raw = None
payload = {
    "schema": "ferun.scenario-one.image/v1",
    "mount": mount,
    "requested_size": size,
    "filesystem": fs,
    "clone_probe": clone,
    "host_free_mib": int(host_free),
    "mount_free_mib": int(mount_free),
    "df_initial_raw": baseline_raw,
    "df_initial_used_kib": int(baseline_used),
    "baseline_checkpoint": "baseline-pre-install-fetch",
    "captured_unix": time.time(),
}
open(out, "w", encoding="utf-8").write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
PY

#
# Toolchains: real Rust $RUST_VERSION outside the measured image.
#
log "installing/using real Rust $RUST_VERSION outside the measured image"
{
  echo "rustup=$(command -v rustup || true)"
  rustup toolchain install "$RUST_VERSION" --profile minimal --no-self-update
  rustup which --toolchain "$RUST_VERSION" cargo
  rustup which --toolchain "$RUST_VERSION" rustc
} > "$RAW_DIR/logs/toolchain.log" 2>&1 || block "could not install/derive Rust $RUST_VERSION"
STOCK_CARGO="$(rustup which --toolchain "$RUST_VERSION" cargo)"
STOCK_RUSTC="$(rustup which --toolchain "$RUST_VERSION" rustc)"
STOCK_RUSTDOC="$(rustup which --toolchain "$RUST_VERSION" rustdoc || true)"
STOCK_BIN="$(dirname "$STOCK_CARGO")"
[ -x "$STOCK_CARGO" ] || block "stock cargo is not executable: $STOCK_CARGO"
[ -x "$STOCK_RUSTC" ] || block "stock rustc is not executable: $STOCK_RUSTC"

stock_cargo_sha="$(sha256_file "$STOCK_CARGO")"
stock_rustc_sha="$(sha256_file "$STOCK_RUSTC")"
stock_cargo_arch="$(lipo -archs "$STOCK_CARGO" 2>/dev/null || file "$STOCK_CARGO")"
stock_rustc_arch="$(lipo -archs "$STOCK_RUSTC" 2>/dev/null || file "$STOCK_RUSTC")"
STOCK_CARGO_VERSION="$("$STOCK_CARGO" --version 2>&1)"
STOCK_RUSTC_VERSION="$("$STOCK_RUSTC" -vV 2>&1)"
case "$stock_cargo_arch" in *x86_64*) ;; *) block "stock cargo is not Intel: $stock_cargo_arch" ;; esac
case "$stock_rustc_arch" in *x86_64*) ;; *) block "stock rustc is not Intel: $stock_rustc_arch" ;; esac
case "$STOCK_CARGO_VERSION" in *"1.100.1"*) ;; *) block "stock cargo is not 1.100.1: $STOCK_CARGO_VERSION" ;; esac
case "$STOCK_RUSTC_VERSION" in *"1.100.1"*) ;; *) block "stock rustc is not 1.100.1: $STOCK_RUSTC_VERSION" ;; esac
case "$STOCK_RUSTC_VERSION" in *"host: x86_64-apple-darwin"*) ;; *) block "stock rustc host is not x86_64-apple-darwin" ;; esac
log "stock cargo: $STOCK_CARGO_VERSION"
log "stock rustc host: $(printf '%s\n' "$STOCK_RUSTC_VERSION" | awk -F': ' '/^host:/ {print $2}')"

"$PYTHON" - "$REPORT_DIR/toolchain.json" "$STOCK_CARGO" "$STOCK_RUSTC" \
  "$stock_cargo_sha" "$stock_rustc_sha" "$stock_cargo_arch" "$stock_rustc_arch" \
  "$STOCK_CARGO_VERSION" "$STOCK_RUSTC_VERSION" "$RUST_VERSION" <<'PY'
import json, sys
out = sys.argv[1]
keys = ["stock_cargo_path", "stock_rustc_path", "stock_cargo_sha256",
        "stock_rustc_sha256", "stock_cargo_arch", "stock_rustc_arch",
        "stock_cargo_version", "stock_rustc_version", "rust_version"]
payload = dict(zip(keys, sys.argv[2:]))
payload["schema"] = "ferun.scenario-one.toolchain/v1"
open(out, "w", encoding="utf-8").write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
PY

#
# Positive arm: pinned official huacnlee/cargo v0.103.0-2 Intel payload.
#
if [ "$ARM" = "fork" ]; then
  META="$BASE/fork-release.json"
  URL_FILE="$BASE/fork-asset.url"
  FORK_CARGO="$REAL_HOME/.cargo/bin/cargo"
  if ! (
    set -e
    echo "official_repo=$FORK_REPO tag=$FORK_TAG asset=$FORK_ASSET"
    echo "expected_sha256=$FORK_SHA256"
    curl -fsSL --retry 3 --retry-delay 2 \
      -H 'Accept: application/vnd.github+json' \
      "https://api.github.com/repos/$FORK_REPO/releases/tags/$FORK_TAG" \
      -o "$META"
    "$PYTHON" - "$META" "$FORK_ASSET" "$FORK_SHA256" "$URL_FILE" \
      "$REPORT_DIR/fork-metadata.json" <<'PY'
import json, sys
meta_path, expected_name, expected_sha, url_path, out_path = sys.argv[1:6]
data = json.load(open(meta_path, encoding="utf-8"))
if data.get("tag_name") != "v0.103.0-2":
    raise SystemExit("official metadata tag mismatch: %r" % data.get("tag_name"))
if data.get("draft") is not False or data.get("prerelease") is not False:
    raise SystemExit("official release is draft/prerelease")
assets = [a for a in data.get("assets") or [] if a.get("name") == expected_name]
if len(assets) != 1:
    raise SystemExit("expected exactly one %s asset, found %d" % (expected_name, len(assets)))
asset = assets[0]
if asset.get("state") != "uploaded":
    raise SystemExit("asset state is not uploaded: %r" % asset.get("state"))
if not isinstance(asset.get("id"), int) or not isinstance(asset.get("size"), int) or asset["size"] <= 0:
    raise SystemExit("asset id/size are not positive integers")
digest = str(asset.get("digest") or "").lower()
if digest != "sha256:" + expected_sha:
    raise SystemExit("official metadata digest mismatch: %r" % digest)
url = str(asset.get("browser_download_url") or "")
if not url.startswith("https://github.com/") or "/releases/download/" not in url:
    raise SystemExit("unexpected official asset URL: %r" % url)
open(url_path, "w", encoding="utf-8").write(url + "\n")
payload = {
    "schema": "ferun.scenario-one.fork-metadata/v1",
    "tag": data["tag_name"],
    "release_id": data.get("id"),
    "asset_id": asset["id"],
    "asset_name": expected_name,
    "asset_size": asset["size"],
    "asset_digest": digest,
    "asset_url": url,
}
open(out_path, "w", encoding="utf-8").write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
PY
    ARCHIVE="$BASE/$FORK_ASSET"
    curl -fsSL --retry 3 --retry-delay 2 "$(cat "$URL_FILE")" -o "$ARCHIVE"
    observed_sha="$(sha256_file "$ARCHIVE")"
    [ "$observed_sha" = "$FORK_SHA256" ] ||
      block "official fork asset SHA-256 mismatch: $observed_sha != $FORK_SHA256"
    asset_size="$(stat_size "$ARCHIVE")"
    tar -tzf "$ARCHIVE" | grep -qx 'cargo' ||
      block "official fork archive does not contain exactly the cargo payload"
    EXTRACT="$BASE/fork-extract"
    mkdir -p "$EXTRACT"
    tar -xzf "$ARCHIVE" -C "$EXTRACT" cargo
    FORK_PAYLOAD="$EXTRACT/cargo"
    [ -f "$FORK_PAYLOAD" ] && [ ! -L "$FORK_PAYLOAD" ] && [ -x "$FORK_PAYLOAD" ] ||
      block "official fork cargo payload is not an executable regular file"
    # The pinned digest is the release asset (.tar.gz) digest, confirmed by
    # the official metadata above.  The extracted payload has its own digest;
    # it is recorded, not compared to the archive digest.
    payload_sha="$(sha256_file "$FORK_PAYLOAD")"
    FORK_ARCH="$(lipo -archs "$FORK_PAYLOAD" 2>/dev/null || file "$FORK_PAYLOAD")"
    case "$FORK_ARCH" in *x86_64*) ;; *) block "official fork cargo is not Intel: $FORK_ARCH" ;; esac
    FORK_VERSION="$(CARGO_FORK_AUTO_UPDATE=0 "$FORK_PAYLOAD" --version 2>&1)"
    case "$FORK_VERSION" in *"cargo 0.103.0"*) ;; *) block "official fork cargo version mismatch: $FORK_VERSION" ;; esac

    REAL_CARGO_BIN="$REAL_HOME/.cargo/bin"
    mkdir -p "$REAL_CARGO_BIN"
    ls -li "$REAL_CARGO_BIN" > "$RAW_DIR/logs/rustup-proxies-before.txt" 2>&1 || true
    rustup_proxy_sha_before="$(sha256_file "$REAL_CARGO_BIN/rustc" 2>/dev/null || true)"
    install_tmp="$REAL_CARGO_BIN/.cargo.scenario-one.$$"
    cp "$FORK_PAYLOAD" "$install_tmp"
    chmod 0755 "$install_tmp"
    mv -f "$install_tmp" "$REAL_CARGO_BIN/cargo"
    ls -li "$REAL_CARGO_BIN" > "$RAW_DIR/logs/rustup-proxies-after.txt" 2>&1 || true
    rustup_proxy_sha_after="$(sha256_file "$REAL_CARGO_BIN/rustc" 2>/dev/null || true)"
    [ "$rustup_proxy_sha_before" = "$rustup_proxy_sha_after" ] ||
      block "installing the fork cargo damaged the hardlinked rustup rustc proxy"
    installed_sha="$(sha256_file "$FORK_CARGO")"
    [ "$installed_sha" = "$payload_sha" ] ||
      block "installed fork cargo payload SHA-256 mismatch"
    rustc_after="$(CARGO_FORK_AUTO_UPDATE=0 "$REAL_CARGO_BIN/rustc" --version 2>&1 || true)"
    case "$rustc_after" in
      rustc\ *) ;;
      *) block "rustup rustc proxy stopped working after cargo replacement: $rustc_after" ;;
    esac
    {
      echo "fork_version=$FORK_VERSION"
      echo "fork_arch=$FORK_ARCH"
      echo "payload_sha256=$payload_sha"
      echo "installed_path=$FORK_CARGO"
      echo "archive_size=$asset_size"
      echo "rustup_proxy_sha_before=$rustup_proxy_sha_before"
      echo "rustup_proxy_sha_after=$rustup_proxy_sha_after"
    } >> "$RAW_DIR/logs/fork.log" 2>&1
    "$PYTHON" - "$REPORT_DIR/fork.json" "$FORK_TAG" "$FORK_ASSET" "$FORK_SHA256" \
      "$observed_sha" "$payload_sha" "$FORK_VERSION" "$FORK_ARCH" \
      "$FORK_CARGO" "$rustup_proxy_sha_before" "$rustup_proxy_sha_after" \
      "$asset_size" "$REPORT_DIR/fork-metadata.json" <<'PY'
import json, sys
out, tag, name, expected, observed, payload_sha, version, arch, installed, before, after, size, meta_path = sys.argv[1:14]
meta = json.load(open(meta_path, encoding="utf-8"))
payload = {
    "schema": "ferun.scenario-one.fork/v1",
    "tag": tag,
    "asset_name": name,
    "asset_id": meta.get("asset_id"),
    "expected_sha256": expected,
    "observed_sha256": observed,
    "payload_sha256": payload_sha,
    "version": version,
    "arch": arch,
    "installed_path": installed,
    "installed_sha256": payload_sha,
    "archive_size": int(size),
    "rustup_proxy_sha_before": before,
    "rustup_proxy_sha_after": after,
    "rustup_proxy_unchanged": before == after,
    "official_metadata": meta,
    "anti_auto_update": "CARGO_FORK_AUTO_UPDATE=0",
    "uninstall_performed": False,
    "measured_env": {
        "rustup_home": "unset",
        "rustup_toolchain": "unset",
        "compiler_dispatch": "absolute stock rustc/rustdoc; no rustup proxy",
        "harness_adds_rustc_bootstrap_or_z": False,
        "factory_fork_may_inject_bootstrap": True,
    },
}
open(out, "w", encoding="utf-8").write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
PY
  ) >> "$RAW_DIR/logs/fork.log" 2>&1; then
    rc=$?
    if [ "$STATUS" != "blocked" ]; then
      tail -n 80 "$RAW_DIR/logs/fork.log" || true
      block "official fork arm setup failed (exit $rc)"
    fi
    exit 1
  fi
  log "fork cargo verified and installed at $FORK_CARGO"
fi

#
# Ferun binary from the separate immutable public A commit, built outside the
# measured image with its own CARGO_HOME and target directory.
#
case "$ARM" in ferun|ferun-members)
  case "$FERUN_A_COMMIT" in
    ""|0000000000000000000000000000000000000000)
      block "FERUN_A_COMMIT placeholder was not furnished with the real A commit before push"
      ;;
  esac
  printf '%s' "$FERUN_A_COMMIT" | grep -Eq '^[0-9a-f]{40}$' ||
    block "FERUN_A_COMMIT is not a 40-hex commit: $FERUN_A_COMMIT"
  A_SRC="$HOST_BUILD/ferun-a"
  FERUN_BIN="$HOST_BUILD/target/debug/ferun"
  rm -rf "$A_SRC"
  mkdir -p "$A_SRC"
  a_prep_rc=0
  set +e
  (
    set -e
    git init --quiet "$A_SRC"
    git -C "$A_SRC" remote add origin "$FERUN_A_REPO"
    GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 git -C "$A_SRC" \
      fetch --depth=1 origin "$FERUN_A_COMMIT"
    git -C "$A_SRC" checkout --detach FETCH_HEAD
  ) > "$RAW_DIR/logs/ferun-build.log" 2>&1
  a_prep_rc=$?
  set -e
  if [ "$a_prep_rc" -ne 0 ]; then
    tail -n 100 "$RAW_DIR/logs/ferun-build.log" || true
    block "Ferun A checkout failed (exit $a_prep_rc)"
  fi
  A_HEAD="$(git -C "$A_SRC" rev-parse HEAD 2>/dev/null || true)"
  [ "$A_HEAD" = "$FERUN_A_COMMIT" ] ||
    block "Ferun A checked-out HEAD $A_HEAD != pinned $FERUN_A_COMMIT"
  a_build_rc=0
  set +e
  (
    cd "$A_SRC" || exit 1
    env -u RUSTC_BOOTSTRAP -u RUSTUP_HOME -u RUSTUP_TOOLCHAIN \
      -u RUSTFLAGS -u RUSTC_WRAPPER -u CARGO_TARGET_DIR -u CARGO_BUILD_TARGET \
      HOME="$REAL_HOME" CARGO_HOME="$HOST_BUILD/cargo-home" \
      CARGO_TARGET_DIR="$HOST_BUILD/target" CARGO_TERM_COLOR=never \
      PATH="$STOCK_BIN:/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin" \
      RUSTC="$STOCK_RUSTC" RUSTDOC="$STOCK_RUSTDOC" \
      "$STOCK_CARGO" build --locked --features hosted-trial
  ) >> "$RAW_DIR/logs/ferun-build.log" 2>&1
  a_build_rc=$?
  set -e
  if [ "$a_build_rc" -ne 0 ]; then
    tail -n 120 "$RAW_DIR/logs/ferun-build.log" || true
    block "Ferun A hosted-trial build failed (exit $a_build_rc)"
  fi
  [ -f "$FERUN_BIN" ] && [ -x "$FERUN_BIN" ] ||
    block "Ferun A build did not produce an executable $FERUN_BIN"
  FERUN_BIN="$(cd "$(dirname "$FERUN_BIN")" && pwd -P)/$(basename "$FERUN_BIN")"
  case "$FERUN_BIN" in
    /*) ;;
    *) block "Ferun binary path is not absolute: $FERUN_BIN" ;;
  esac
  [ -f "$FERUN_BIN" ] && [ -x "$FERUN_BIN" ] ||
    block "Ferun binary is not an executable regular file: $FERUN_BIN"
  {
    echo "a_src=$A_SRC"
    echo "a_head=$A_HEAD"
    echo "a_build_rc=$a_build_rc"
    echo "ferun_bin=$FERUN_BIN"
    "$FERUN_BIN" --version 2>&1 || true
    "$FERUN_BIN" --help 2>&1 | head -n 80 || true
  } >> "$RAW_DIR/logs/ferun-build.log" 2>&1
  ferun_sha="$(sha256_file "$FERUN_BIN")"
  "$PYTHON" - "$REPORT_DIR/ferun-build.json" "$FERUN_A_REPO" "$FERUN_A_COMMIT" \
    "$A_HEAD" "$A_SRC" "$FERUN_BIN" "$ferun_sha" "$HOST_BUILD/cargo-home" \
    "$HOST_BUILD/target" "$STOCK_CARGO" "$STOCK_RUSTC" "$STOCK_RUSTDOC" \
    "$a_build_rc" <<'PY'
import json, sys
(out, repo, pin, head, src, binary, sha, cargo_home, target,
 cargo, rustc, rustdoc, build_rc) = sys.argv[1:15]
payload = {
    "schema": "ferun.scenario-one.ferun-build/v1",
    "repo": repo,
    "commit": pin,
    "checked_out_head": head,
    "commit_matches_pin": head == pin,
    "source_dir": src,
    "build_cwd": src,
    "argv": ["cargo", "build", "--locked", "--features", "hosted-trial"],
    "build_exit_code": int(build_rc),
    "binary": binary,
    "binary_absolute": binary.startswith("/"),
    "binary_executable": True,
    "binary_regular_file": True,
    "sha256": sha,
    "cargo_home": cargo_home,
    "target_dir": target,
    "measured_image": False,
    "toolchain": {"cargo": cargo, "rustc": rustc, "rustdoc": rustdoc,
                  "rustup_home": None, "rustup_toolchain": None,
                  "absolute_no_proxy_dispatch": True},
    "harness_added_rustc_bootstrap_or_z_flags": False,
    "factory_fork_may_inject_bootstrap": False,
}
open(out, "w", encoding="utf-8").write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
PY
  log "Ferun hosted-trial binary built outside the image: $FERUN_BIN (HEAD $A_HEAD)"
;; esac

#
# Five distinct linked worktrees from the same immutable Leptos commit.
#
{
  git init --quiet --bare "$GIT_DIR"
  GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 git --git-dir="$GIT_DIR" \
    fetch --quiet --depth=1 "$LEPTOS_URL" \
    "refs/tags/$LEPTOS_TAG:refs/tags/$LEPTOS_TAG"
  ACTUAL_COMMIT="$(git --git-dir="$GIT_DIR" rev-parse "refs/tags/$LEPTOS_TAG^{commit}")"
  [ "$ACTUAL_COMMIT" = "$LEPTOS_COMMIT" ] ||
    fail_arm "Leptos tag $LEPTOS_TAG resolved to $ACTUAL_COMMIT, expected $LEPTOS_COMMIT"
  for i in 0 1 2 3 4; do
    git --git-dir="$GIT_DIR" worktree add --quiet --detach "$GIT_ROOT/wt-$i" "$LEPTOS_COMMIT"
  done
} > "$RAW_DIR/logs/fetch.log" 2>&1 || fail_arm "could not create the five linked worktrees"

WORKTREE_COUNT="$(git --git-dir="$GIT_DIR" worktree list --porcelain | grep -c '^worktree ' || true)"
[ "$WORKTREE_COUNT" = "$((WORKTREES + 1))" ] ||
  fail_arm "expected $WORKTREES linked worktrees plus the bare repository, found $WORKTREE_COUNT entries"
"$PYTHON" - "$REPORT_DIR/worktrees.json" "$GIT_ROOT" "$LEPTOS_URL" "$LEPTOS_TAG" \
  "$LEPTOS_COMMIT" "$GIT_DIR" "$WORKTREES" <<'PY'
import json, subprocess, sys
out, root, url, tag, commit, git_dir, count = sys.argv[1:8]
trees = []
for index in range(int(count)):
    path = f"{root}/wt-{index}"
    head = subprocess.run(["git", "-C", path, "rev-parse", "HEAD"],
                          capture_output=True, text=True, check=False).stdout.strip()
    trees.append({"index": index, "path": path, "head": head,
                  "same_commit": head == commit})
payload = {
    "schema": "ferun.scenario-one.worktrees/v1",
    "repo": url,
    "tag": tag,
    "commit": commit,
    "git_dir": git_dir,
    "count": int(count),
    "worktrees": trees,
    "all_same_commit": all(item["same_commit"] for item in trees),
}
open(out, "w", encoding="utf-8").write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
if not payload["all_same_commit"]:
    raise SystemExit("worktree HEAD mismatch")
PY

#
# Same isolated HOME/CARGO_HOME layout in every arm.  The Ferun arm alone adds
# the requested slim-debuginfo block to its CARGO_HOME config.
#
mkdir -p "$MEASURED_HOME" "$MEASURED_CARGO_HOME" "$MEASURED_TMP"
case "$ARM" in ferun|ferun-members)
  cat > "$MEASURED_CARGO_HOME/config.toml" <<'EOF'
# >>> ferun-managed slim-debuginfo v1 begin >>>
[profile.dev]
debug = "line-tables-only"

[profile.dev.package."*"]
debug = false
# <<< ferun-managed slim-debuginfo v1 end <<<
EOF
  slim_sha="$(sha256_file "$MEASURED_CARGO_HOME/config.toml")"
  "$PYTHON" - "$REPORT_DIR/slim-config.json" "$MEASURED_CARGO_HOME/config.toml" \
    "$slim_sha" "$MEASURED_CARGO_HOME" <<'PY'
import json, sys
out, path, sha, cargo_home = sys.argv[1:5]
open(out, "w", encoding="utf-8").write(json.dumps({
    "schema": "ferun.scenario-one.slim-config/v1",
    "path": path,
    "sha256": sha,
    "isolated_cargo_home": cargo_home,
    "only_in_cargo_home": True,
}, indent=2, sort_keys=True) + "\n")
PY
;; esac

case "$ARM" in
  stock) MEASURED_CARGO="$STOCK_CARGO" ;;
  fork) MEASURED_CARGO="${FORK_CARGO:?fork cargo was not installed}" ;;
  ferun|ferun-members) MEASURED_CARGO="$STOCK_CARGO" ;;
esac
MEASURED_PATH="$STOCK_BIN:/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin"

# The harness itself never adds RUSTC_BOOTSTRAP or -Z for stock/Ferun.  The
# factory fork may inject its own bootstrap/-Z into its child; that is left
# untouched rather than disabled.  RUSTUP_HOME/RUSTUP_TOOLCHAIN are unset for
# every measured Cargo/seed/GC/fixture invocation so CargoInvocation::observe
# cannot reject the environment; the compiler is always the absolute stock
# rustc below, never a rustup proxy.
measured_env=(env)
if [ "$ARM" != "fork" ]; then
  measured_env+=(-u RUSTC_BOOTSTRAP)
fi
measured_env+=(
  -u RUSTUP_HOME -u RUSTUP_TOOLCHAIN
  -u RUSTFLAGS -u CARGO_BUILD_RUSTFLAGS -u RUSTC_WRAPPER
  -u CARGO_TARGET_DIR -u CARGO_BUILD_TARGET -u SCCACHE_DIR -u SCCACHE_CACHE_SIZE
  -u CARGO_INCREMENTAL -u __CARGO_FORK_DEFAULTS_OPT_OUT
  HOME="$MEASURED_HOME"
  CARGO_HOME="$MEASURED_CARGO_HOME"
  TMPDIR="$MEASURED_TMP" TMP="$MEASURED_TMP" TEMP="$MEASURED_TMP"
  CARGO_TERM_COLOR=never NO_COLOR=1 CI=1
  CARGO_FORK_AUTO_UPDATE=0
  CARGO_CACHE_RUSTC_INFO=0
  PATH="$MEASURED_PATH"
  RUSTC="$STOCK_RUSTC" RUSTDOC="$STOCK_RUSTDOC"
)

{
  echo "arm=$ARM"
  echo "measured_cargo=$MEASURED_CARGO"
  echo "measured_cargo_version=$(CARGO_FORK_AUTO_UPDATE=0 "$MEASURED_CARGO" --version 2>&1)"
  echo "measured_home=$MEASURED_HOME"
  echo "measured_cargo_home=$MEASURED_CARGO_HOME"
  echo "rustc=$STOCK_RUSTC"
  echo "rustup_home=unset"
  echo "rustup_toolchain=unset"
  echo "compiler_dispatch=absolute:$STOCK_RUSTC"
  echo "harness_adds_rustc_bootstrap_or_z=no"
  case "$ARM" in
    fork) echo "factory_fork_bootstrap_policy=may-inject-not-forced" ;;
    *) echo "rustc_bootstrap_policy=unset" ;;
  esac
  case "$ARM" in ferun|ferun-members) echo "slim_config=yes" ;; *) echo "slim_config=no" ;; esac
  echo "cargo_fork_auto_update=0"
  echo "cargo_cache_rustc_info=0"
} > "$RAW_DIR/logs/measured-env.log" 2>&1
cat "$RAW_DIR/logs/measured-env.log"

# Capture the setup checkpoint after the git object store, the five linked
# worktrees and the arm-local Cargo config, but before the shared dependency
# download.  Both buckets are excluded from the final-minus-post-fetch
# headline and reported only as context.
df -kP "$MOUNT" > "$REPORT_DIR/df/post-setup-pre-fetch.txt"
POST_SETUP_PRE_FETCH_USED_KIB="$(used_kib "$MOUNT")"
emit post_setup_pre_fetch_df "used_kib=$POST_SETUP_PRE_FETCH_USED_KIB" "mount=$MOUNT"
log "post-setup pre-fetch df used KiB: $POST_SETUP_PRE_FETCH_USED_KIB"

# One dependency fetch, on the measured image, before the initial df.  The
# same warm cache treatment applies to all four arms; builds do not carry
# a target from anywhere except the explicit Ferun seed.
if ! ( cd "$GIT_ROOT/wt-0" && "${measured_env[@]}" "$MEASURED_CARGO" fetch --locked ) \
  > "$RAW_DIR/logs/prefetch.log" 2>&1; then
  tail -n 100 "$RAW_DIR/logs/prefetch.log" || true
  block "cargo fetch --locked failed in the isolated CARGO_HOME"
fi

df -kP "$MOUNT" > "$REPORT_DIR/df/post-fetch.txt"
POST_FETCH_USED_KIB="$(used_kib "$MOUNT")"
emit post_fetch_df "used_kib=$POST_FETCH_USED_KIB" "mount=$MOUNT"
log "post-fetch df used KiB (before five builds): $POST_FETCH_USED_KIB"

check_capacity() {
  local label="$1" mount_free host_free
  mount_free="$(free_mib "$MOUNT")"
  host_free="$(free_mib "$REAL_HOME")"
  log "capacity $label: mount_free=${mount_free}MiB host_free=${host_free}MiB"
  if [ "$mount_free" -lt "$MIN_MOUNT_FREE_MIB" ]; then
    block "capacity before $label: mount free ${mount_free} MiB < ${MIN_MOUNT_FREE_MIB} MiB"
  fi
  if [ "$host_free" -lt "$MIN_HOST_FREE_MIB" ]; then
    block "capacity before $label: host free ${host_free} MiB < ${MIN_HOST_FREE_MIB} MiB"
  fi
}

run_metadata() {
  local worktree="$1" index="$2"
  local raw_out="$RAW_DIR/logs/metadata-$index.json"
  local raw_err="$RAW_DIR/logs/metadata-$index.log"
  local out="$REPORT_DIR/builds/package-index-$index.json"
  local before after rc sha cargo_version
  before="$(used_kib "$MOUNT")"
  df -kP "$MOUNT" > "$REPORT_DIR/df/metadata-$index-before.txt"
  set +e
  ( cd "$worktree" && "${measured_env[@]}" "$MEASURED_CARGO" \
      metadata --locked --offline --format-version 1 ) \
    > "$raw_out" 2> "$raw_err"
  rc=$?
  set -e
  after="$(used_kib "$MOUNT")"
  df -kP "$MOUNT" > "$REPORT_DIR/df/metadata-$index-after.txt"
  METADATA_DELTA_KIB=$((after - before))
  if [ "$rc" -ne 0 ]; then
    tail -n 120 "$raw_err" || true
    block "cargo metadata --locked --offline failed in wt-$index (exit $rc); exact package/source classification is unavailable"
  fi
  sha="$(sha256_file "$raw_out")"
  cargo_version="$(CARGO_FORK_AUTO_UPDATE=0 "$MEASURED_CARGO" --version 2>&1 || true)"
  "$PYTHON" - "$raw_out" "$out" "$worktree" "$index" "$rc" "$sha" \
    "$MEASURED_CARGO" "$cargo_version" "$before" "$after" <<'PY'
import hashlib, json, os, sys
(raw_path, out, worktree, index, rc, sha, cargo, cargo_version,
 before, after) = sys.argv[1:11]

raw = open(raw_path, "rb").read()
document = json.loads(raw)

def kind_of(source):
    if source is None:
        return "local"
    if not isinstance(source, str) or not source:
        return "unknown"
    if source.startswith(("registry+", "sparse+")):
        return "registry"
    if source.startswith("git+"):
        return "git"
    return "unknown"

packages = []
counts = {"local": 0, "registry": 0, "git": 0, "unknown": 0}
for package in document.get("packages") or []:
    source = package.get("source")
    kind = kind_of(source)
    counts[kind] += 1
    packages.append({
        "id": package.get("id"),
        "name": package.get("name"),
        "version": package.get("version"),
        "source": source,
        "kind": kind,
        "manifest_path": package.get("manifest_path"),
    })
workspace_root = document.get("workspace_root")
payload = {
    "schema": "ferun.scenario-one.package-index/v1",
    "index": int(index),
    "worktree": worktree,
    "workspace_root": workspace_root,
    "workspace_root_matches": (
        isinstance(workspace_root, str)
        and os.path.realpath(workspace_root) == os.path.realpath(worktree)
    ),
    "target_directory": document.get("target_directory"),
    "cargo": cargo,
    "cargo_version": cargo_version,
    "argv": ["cargo", "metadata", "--locked", "--offline",
             "--format-version", "1"],
    "metadata_path": raw_path,
    "metadata_sha256": sha,
    "metadata_sha256_recomputed": hashlib.sha256(raw).hexdigest(),
    "exit_code": int(rc),
    "used_kib_before": int(before),
    "used_kib_after": int(after),
    "used_kib_delta": int(after) - int(before),
    "package_count": len(packages),
    "source_counts": counts,
    "packages": sorted(packages, key=lambda item: str(item.get("id"))),
    "source_kind_rule": (
        "metadata source null=local; registry+/sparse+=registry; git+=git; "
        "anything else=unknown"
    ),
    "path_prefix_classification": False,
}
open(out, "w", encoding="utf-8").write(
    json.dumps(payload, indent=2, sort_keys=True) + "\n"
)
PY
  emit metadata "index=$index" "worktree=$worktree" "exit_code=$rc" \
    "delta_kib=$METADATA_DELTA_KIB" "sha256=$sha"
}

parse_build_json() {
  local jsonl="$1" out="$2" index="$3" worktree="$4" exit_code="$5" elapsed_ms="$6"
  local used_before="$7" used_after="$8" seed_mode="$9" arm="${10}"
  local package_index="${11}" metadata_delta="${12}"
  local debug_dir="$worktree/target/debug"
  local du_target du_debug du_incremental du_deps du_build du_output
  du_target="$(du_kib "$worktree/target")"
  du_debug="$(du_kib "$debug_dir")"
  du_incremental="$(du_kib "$debug_dir/incremental")"
  du_deps="$(du_kib "$debug_dir/deps")"
  du_build="$(du_kib "$debug_dir/build")"
  du_output=$((du_debug - du_incremental))
  if [ "$du_output" -lt 0 ]; then du_output=0; fi
  "$PYTHON" - "$jsonl" "$out" "$index" "$worktree" "$exit_code" "$elapsed_ms" \
    "$used_before" "$used_after" "$seed_mode" "$du_target" "$du_debug" \
    "$du_incremental" "$du_deps" "$du_build" "$du_output" "$arm" \
    "$package_index" "$metadata_delta" <<'PY'
import json, sys
(jsonl, out, index, worktree, exit_code, elapsed_ms, before, after,
 seed_mode, du_target, du_debug, du_incremental, du_deps, du_build,
 du_output, arm, package_index_path, metadata_delta) = sys.argv[1:20]

with open(package_index_path, encoding="utf-8") as stream:
    package_index = json.load(stream)
kind_by_id = {
    str(package.get("id")): package.get("kind")
    for package in package_index.get("packages") or []
}
compiled_required = (
    arm == "stock"
    or (arm == "fork" and int(index) == 0)
    or (arm in ("ferun", "ferun-members") and int(index) == 0)
    or (arm == "ferun" and int(index) > 0)
)
fresh_required = arm == "ferun-members" and int(index) > 0
kinds = ("local", "registry", "git", "unknown")
fresh_by_kind = {kind: 0 for kind in kinds}
compiled_by_kind = {kind: 0 for kind in kinds}
artifacts = 0
mapped_ids = set()
unmapped_ids = set()
for line in open(jsonl, encoding="utf-8", errors="replace"):
    try:
        message = json.loads(line)
    except Exception:
        continue
    if message.get("reason") != "compiler-artifact":
        continue
    artifacts += 1
    package_id = str(message.get("package_id") or "")
    kind = kind_by_id.get(package_id)
    if kind not in kinds:
        kind = "unknown"
        unmapped_ids.add(package_id or "<empty>")
    else:
        mapped_ids.add(package_id)
    bucket = fresh_by_kind if message.get("fresh") else compiled_by_kind
    bucket[kind] += 1

fresh = sum(fresh_by_kind.values())
compiled = sum(compiled_by_kind.values())
fresh_local = fresh_by_kind["local"]
fresh_dependency = fresh_by_kind["registry"] + fresh_by_kind["git"]
compiled_local = compiled_by_kind["local"]
compiled_dependency = compiled_by_kind["registry"] + compiled_by_kind["git"]
payload = {
    "schema": "ferun.scenario-one.build/v1",
    "index": int(index),
    "worktree": worktree,
    "seed_mode": seed_mode,
    "argv": ["cargo", "build", "-p", "leptos", "--locked", "--message-format=json"],
    "pinned_build_argv": ["cargo", "build", "-p", "leptos", "--locked"],
    "message_format_observability_only": True,
    "exit_code": int(exit_code),
    "elapsed_ms": int(elapsed_ms),
    "used_kib_before": int(before),
    "used_kib_after": int(after),
    "growth_kib": int(after) - int(before),
    "compiler_artifacts": artifacts,
    "fresh": fresh,
    "fresh_local": fresh_by_kind["local"],
    "fresh_registry": fresh_by_kind["registry"],
    "fresh_git": fresh_by_kind["git"],
    "fresh_unknown": fresh_by_kind["unknown"],
    "fresh_dependency": fresh_dependency,
    "fresh_dependency_aggregate_includes_git": True,
    "fresh_dependency_excludes_unknown": True,
    "fresh_other": fresh_by_kind["unknown"],
    "compiled": compiled,
    "compiled_local": compiled_local,
    "compiled_registry": compiled_by_kind["registry"],
    "compiled_git": compiled_by_kind["git"],
    "compiled_unknown": compiled_by_kind["unknown"],
    "compiled_dependency": compiled_dependency,
    "compiled_other": compiled_by_kind["unknown"],
    "compiled_required": compiled_required,
    "fresh_required": fresh_required,
    "cold_rebuild": compiled > 0 and fresh == 0,
    "local_cold_rebuild": compiled_local > 0 and fresh_local == 0,
    "source_kind_classification": "exact-cargo-metadata-package-id",
    "path_prefix_classification": False,
    "metadata": {
        "schema": package_index.get("schema"),
        "path": package_index_path,
        "metadata_path": package_index.get("metadata_path"),
        "metadata_sha256": package_index.get("metadata_sha256"),
        "cargo": package_index.get("cargo"),
        "cargo_version": package_index.get("cargo_version"),
        "package_count": package_index.get("package_count"),
        "source_counts": package_index.get("source_counts"),
        "workspace_root": package_index.get("workspace_root"),
        "workspace_root_matches": package_index.get("workspace_root_matches"),
        "mapped_distinct_package_ids": len(mapped_ids),
        "unmapped_distinct_package_ids": len(unmapped_ids),
        "unmapped_package_ids": sorted(unmapped_ids)[:50],
        "used_kib_delta": int(metadata_delta),
        "classification": "locked-offline-cargo-metadata-exact-id",
    },
    "unknown_source_kinds_reported_separately": True,
    "harness_added_rustc_bootstrap_or_z_flags": False,
    "factory_fork_may_inject_bootstrap": arm == "fork",
    "empty_compiler_artifact_stream": artifacts == 0,
    "du_target_kib": int(du_target),
    "du_debug_kib": int(du_debug),
    "du_incremental_kib": int(du_incremental),
    "du_deps_kib": int(du_deps),
    "du_build_kib": int(du_build),
    "du_output_kib": int(du_output),
    "du_note": "logical per-directory estimates; not physical APFS reclaim",
}
open(out, "w", encoding="utf-8").write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
PY
}

inspect_dot_d() {
  local donor="$1" dest="$2" out="$3" index="$4"
  "$PYTHON" - "$donor/target" "$dest/target" "$out" "$index" <<'PY'
import hashlib, json, os, sys, time
donor_root, dest_root, out, index = sys.argv[1:5]

def find_dot_d(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            if name.endswith(".d"):
                return os.path.join(dirpath, name)
    return None

def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()

dest_file = find_dot_d(dest_root)
payload = {
    "schema": "ferun.scenario-one.dot-d/v1",
    "index": int(index),
    "dot_d_found": dest_file is not None,
    "dot_d_clone_evidence": False,
    "captured_unix": time.time(),
}
if dest_file:
    rel = os.path.relpath(dest_file, dest_root)
    donor_file = os.path.join(donor_root, rel)
    dest_stat = os.stat(dest_file)
    payload.update({
        "relative_path": rel,
        "destination_path": dest_file,
        "destination_inode": dest_stat.st_ino,
        "destination_size": dest_stat.st_size,
        "destination_mtime_ns": dest_stat.st_mtime_ns,
        "destination_sha256": sha256(dest_file),
        "donor_path": donor_file,
        "donor_exists": os.path.isfile(donor_file),
    })
    if os.path.isfile(donor_file):
        donor_stat = os.stat(donor_file)
        payload.update({
            "donor_inode": donor_stat.st_ino,
            "donor_size": donor_stat.st_size,
            "donor_mtime_ns": donor_stat.st_mtime_ns,
            "donor_sha256": sha256(donor_file),
            "distinct_inode": dest_stat.st_ino != donor_stat.st_ino,
            "same_content": payload["destination_sha256"] == sha256(donor_file),
            "same_size": dest_stat.st_size == donor_stat.st_size,
            "same_mtime_ns": dest_stat.st_mtime_ns == donor_stat.st_mtime_ns,
        })
        payload["dot_d_clone_evidence"] = bool(
            payload["distinct_inode"]
            and payload["same_content"]
            and payload["same_size"]
        )
open(out, "w", encoding="utf-8").write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
PY
}

run_gc() {
  local target="$1" audit="$2" worktree="$3" index="$4"
  local rc used_before used_after delta validation_rc gc_stdout
  local gc_argv=(gc "$target" --apply --audit "$audit" --trial-worktree "$worktree"
    --trial-cargo "$STOCK_CARGO" --trial-root "$MOUNT" --json)
  # The audit writer appends; this run must own every row at this path.
  [ ! -e "$audit" ] && [ ! -L "$audit" ] || block "GC audit already exists: $audit"
  gc_stdout="$RAW_DIR/logs/gc-$index.stdout.json"
  used_before="$(used_kib "$MOUNT")"
  df -kP "$MOUNT" > "$REPORT_DIR/df/gc-$index-before.txt"
  set +e
  ( cd "$MOUNT" && "${measured_env[@]}" FERUN_HOSTED_TRIAL=1 \
      "$FERUN_BIN" "${gc_argv[@]}" ) > "$gc_stdout" 2> "$RAW_DIR/logs/gc-$index.log"
  rc=$?
  set -e
  used_after="$(used_kib "$MOUNT")"
  delta=$((used_after - used_before))
  df -kP "$MOUNT" > "$REPORT_DIR/df/gc-$index-after.txt"
  [ -f "$audit" ] && cp "$audit" "$REPORT_DIR/gc/audit-$index.json" 2>/dev/null || true
  [ -f "$gc_stdout" ] && cp "$gc_stdout" "$REPORT_DIR/gc/gc-$index.stdout.json" 2>/dev/null || true

  local du_target du_debug du_incremental du_deps du_build du_output
  du_target="$(du_kib "$worktree/target")"
  du_debug="$(du_kib "$worktree/target/debug")"
  du_incremental="$(du_kib "$worktree/target/debug/incremental")"
  du_deps="$(du_kib "$worktree/target/debug/deps")"
  du_build="$(du_kib "$worktree/target/debug/build")"
  du_output=$((du_debug - du_incremental))
  if [ "$du_output" -lt 0 ]; then du_output=0; fi

  validation_rc=0
  "$PYTHON" - "$audit" "$gc_stdout" "$target" \
    "$REPORT_DIR/gc/gc-$index.json" "$index" "$worktree" "$rc" \
    "$used_before" "$used_after" "$delta" "$du_target" "$du_debug" \
    "$du_incremental" "$du_deps" "$du_build" "$du_output" "${gc_argv[@]}" <<'PY' || validation_rc=$?
import json, os, sys

(audit_path, stdout_path, target, out, index, worktree, rc, before, after,
 delta, du_target, du_debug, du_incremental, du_deps, du_build,
 du_output) = sys.argv[1:17]

def u64(value):
    return type(value) is int and 0 <= value < 2**64

target_root = os.path.realpath(target)

# Scoped GC only plans incremental eviction. Modern units and other GC
# actions can appear as report-only observations, not attempted mutations.
report_actions = (
    "evict-incremental", "evict-modern-unit", "remove-loose-object",
    "cleanup-quarantine", "legacy-unit",
)

def eviction(entry, reclaimable):
    path = entry.get("path")
    if (not isinstance(path, str) or "\0" in path or not os.path.isabs(path)
            or path == target_root or os.path.commonpath((target_root, path)) != target_root
            or os.path.realpath(path) != path):
        raise ValueError(f"eviction path is not a canonical descendant of this target: {path!r}")
    size, basis = entry.get("bytes"), entry.get("reclaim_basis")
    if not u64(size) or not u64(reclaimable) or basis not in ("logical", "physical-exclusive"):
        raise ValueError(f"invalid eviction accounting for {path}")
    return path, (size, reclaimable, basis)

def report_evictions():
    with open(stdout_path, encoding="utf-8") as stream:
        report = json.load(stream)
    if (not isinstance(report, dict) or report.get("schema") != "ferun.report/v1"
            or not u64(report.get("schema_version")) or report["schema_version"] != 1
            or report.get("command") != "gc" or report.get("mode") != "apply"
            or report.get("status") != "applied" or report.get("complete") is not True
            or report.get("errors", []) != []):
        raise ValueError("expected a complete, successful ferun.report/v1 gc apply")
    config = report.get("config")
    if (report.get("roots") != [target_root] or not os.path.isdir(target_root)
            or report.get("excludes") != [] or not isinstance(report.get("layouts"), list)
            or not u64(report.get("generated_at_unix_ms")) or not isinstance(config, dict)
            or any(not u64(config.get(key)) for key in ("idle_days", "stale_days", "min_file_size"))
            or config.get("audit") != audit_path or report.get("audit_path", audit_path) != audit_path):
        raise ValueError("GC report is missing required context or belongs to another target/audit")
    totals = report["totals"]
    buckets = {}
    for name in ("known", "unresolved", "planned", "evicted", "reclaimed", "skipped", "failed"):
        bucket = totals[name]
        pair = (bucket["items"], bucket["bytes"])
        if not all(u64(value) for value in pair):
            raise ValueError(f"invalid GC totals.{name}")
        buckets[name] = pair
    if buckets["failed"] != (0, 0) or buckets["skipped"] != (0, 0):
        raise ValueError("GC report has failed or skipped operations")

    items = report.get("items", [])
    if not isinstance(items, list):
        raise ValueError("GC report items is not an array")
    expected = {}
    for item in items:
        if not isinstance(item, dict) or item.get("action") not in report_actions or "error" in item:
            raise ValueError(f"invalid GC report item: {item!r}")
        if item.get("status") == "report-only":
            continue
        if item.get("status") != "evicted" or item["action"] != "evict-incremental":
            raise ValueError(f"unexpected GC report item action/status: {item['action']}/{item.get('status')}")
        path, accounting = eviction(item, item["reclaimable_bytes"])
        if path in expected:
            raise ValueError(f"duplicate GC eviction in report: {path}")
        expected[path] = accounting
    logical = (len(expected), sum(value[0] for value in expected.values()))
    reclaimed = (len(expected), sum(value[1] for value in expected.values()))
    if buckets["planned"] != logical or buckets["evicted"] != logical or buckets["reclaimed"] != reclaimed:
        raise ValueError("GC report totals do not match completed eviction items")
    if expected and report.get("audit_path") != audit_path:
        raise ValueError("GC report with evictions did not identify its opened audit log")
    return expected

evidence_errors = []
expected = stdout_error = audit_error = None
try:
    expected = report_evictions()
except (OSError, ValueError, KeyError, TypeError) as err:
    stdout_error = str(err)
    evidence_errors.append(f"GC stdout: {err}")

records = []
try:
    with open(audit_path, encoding="utf-8") as stream:
        for line in stream:
            records.append(json.loads(line))
except FileNotFoundError:
    audit_error = "missing"
except (OSError, ValueError) as err:
    audit_error = str(err)
    evidence_errors.append(f"GC audit: {err}")

audited = {}
action_counts = {}
failed = skipped = 0
for position, row in enumerate(records, 1):
    try:
        if (not isinstance(row, dict) or row.get("schema") != "ferun.audit/v1"
                or row.get("command") != "gc" or not u64(row.get("ts_unix_ms"))
                or row.get("action") != "evict-incremental"):
            raise ValueError("not a scoped GC ferun.audit/v1 eviction row")
        action_counts["evict-incremental"] = action_counts.get("evict-incremental", 0) + 1
        status = row.get("status")
        failed += status == "failed"
        skipped += status == "skipped"
        if status != "ok" or "error" in row:
            raise ValueError(f"not a successful eviction: status {status!r}")
        path, accounting = eviction(row, row.get("reclaimable_bytes", 0))
        if path in audited:
            raise ValueError(f"duplicate GC audit row for {path}")
        try:
            os.lstat(path)
        except FileNotFoundError:
            pass
        else:
            raise ValueError(f"audited eviction path still exists: {path}")
        audited[path] = accounting
    except (OSError, ValueError) as err:
        evidence_errors.append(f"GC audit row {position}: {err}")

if expected is not None and expected != audited:
    evidence_errors.append("GC report evictions do not match the successful audit rows")
if int(rc) != 0:
    evidence_errors.append(f"GC exited {rc}")

evidence_ok = not evidence_errors
removed = len(audited) if evidence_ok else 0
structured_zero = evidence_ok and not expected
payload_out = {
    "schema": "ferun.scenario-one.gc/v1",
    "index": index if not index.isdigit() else int(index),
    "worktree": worktree,
    "target": target,
    "used_kib_before": int(before),
    "used_kib_after": int(after),
    "df_delta_kib": int(delta),
    "logical_bytes_used_as_freed": False,
    "exit_code": int(rc),
    "evidence_source": ("stdout+audit" if removed else "stdout") if evidence_ok else None,
    "audit_path": audit_path,
    "audit_exists": os.path.isfile(audit_path),
    "audit_error": audit_error,
    "stdout_path": stdout_path,
    "stdout_exists": os.path.isfile(stdout_path),
    "stdout_error": stdout_error,
    "record_count": len(records),
    "attempted": len(records),
    "succeeded": len(audited),
    "removed": removed,
    "cloned": 0,
    "failed": failed,
    "skipped": skipped,
    "action_counts": action_counts,
    "structured_zero": structured_zero,
    "zero_reason": "complete apply report with no planned operations" if structured_zero else None,
    "no_op": structured_zero,
    "treatment_applied": removed > 0,
    "evidence_ok": evidence_ok,
    "evidence_errors": evidence_errors,
    "argv": sys.argv[17:],
    "du_target_kib": int(du_target),
    "du_debug_kib": int(du_debug),
    "du_incremental_kib": int(du_incremental),
    "du_deps_kib": int(du_deps),
    "du_build_kib": int(du_build),
    "du_output_kib": int(du_output),
    "du_note": "logical per-directory estimates; never used as physical frees",
}
open(out, "w", encoding="utf-8").write(json.dumps(payload_out, indent=2, sort_keys=True) + "\n")
if not evidence_ok:
    for item in evidence_errors:
        print(item, file=sys.stderr)
    raise SystemExit(3)
PY
  emit gc "index=$index" "worktree=$worktree" "exit_code=$rc" \
    "delta_kib=$delta" "validation_rc=$validation_rc"
  if [ "$rc" -ne 0 ]; then
    tail -n 120 "$RAW_DIR/logs/gc-$index.log" || true
    block "Ferun gc --apply --json failed or refused in wt-$index (exit $rc); no substitute is used"
  fi
  if [ "$validation_rc" -ne 0 ]; then
    tail -n 160 "$RAW_DIR/logs/gc-$index.log" || true
    cat "$REPORT_DIR/gc/gc-$index.json" 2>/dev/null || true
    block "GC JSON/audit in wt-$index did not prove a clean zero plan or audited evictions; evidence retained"
  fi
}

ferun_arm=0
case "$ARM" in ferun|ferun-members) ferun_arm=1 ;; esac
for i in 0 1 2 3 4; do
  WT="$GIT_ROOT/wt-$i"
  [ -d "$WT" ] || fail_arm "missing linked worktree $WT"
  check_capacity "build wt-$i"

  seed_mode="cold"
  if [ "$ferun_arm" -eq 1 ] && [ "$i" -gt 0 ]; then
    if [ "$ARM" = "ferun-members" ]; then
      seed_mode="seeded-reuse-members-cold-expected"
    else
      seed_mode="seeded-cold-expected"
    fi
    seed_used_before="$(used_kib "$MOUNT")"
    df -kP "$MOUNT" > "$REPORT_DIR/df/seed-$i-before.txt"
    seed_args=(seed "$WT" --donor "$GIT_ROOT/wt-0" --cargo "$STOCK_CARGO" --trial-root "$MOUNT")
    if [ "$ARM" = "ferun-members" ]; then
      seed_args+=(--reuse-members)
    fi
    seed_rc=0
    set +e
    ( cd "$MOUNT" && "${measured_env[@]}" FERUN_HOSTED_TRIAL=1 \
        "$FERUN_BIN" "${seed_args[@]}" ) \
      > "$RAW_DIR/logs/seed-$i.stdout.json" 2> "$RAW_DIR/logs/seed-$i.log"
    seed_rc=$?
    set -e
    seed_used_after="$(used_kib "$MOUNT")"
    df -kP "$MOUNT" > "$REPORT_DIR/df/seed-$i-after.txt"
    # Preserve the refusal/success raw evidence before any inspection that
    # could fail (a refused seed may not create target at all).
    cp "$RAW_DIR/logs/seed-$i.stdout.json" \
      "$REPORT_DIR/seed/seed-$i.stdout.raw.json" 2>/dev/null || true
    cp "$RAW_DIR/logs/seed-$i.log" \
      "$REPORT_DIR/seed/seed-$i.stderr.raw.log" 2>/dev/null || true
    # `find` on a missing target must not abort under `set -e`/pipefail; a
    # structured refusal is recorded as zero files and blocked afterwards.
    seeded_regular_files="$( { find "$WT/target" -type f 2>/dev/null || true; } | wc -l | tr -d ' ')"
    seed_du_target="$(du_kib "$WT/target")"
    seed_du_debug="$(du_kib "$WT/target/debug")"
    seed_du_incremental="$(du_kib "$WT/target/debug/incremental")"
    seed_du_output=$((seed_du_debug - seed_du_incremental))
    if [ "$seed_du_output" -lt 0 ]; then seed_du_output=0; fi
    seed_stdout_valid="$("$PYTHON" - "$RAW_DIR/logs/seed-$i.stdout.json" \
      "$REPORT_DIR/seed/seed-json-$i.json" <<'PY'
import json, sys
stdout_path, out_path = sys.argv[1:3]
raw = open(stdout_path, encoding="utf-8", errors="replace").read()
valid = False
admitted = None
excluded = None
reasons = None
error = None
document = None
try:
    document = json.loads(raw)
    if not isinstance(document, dict):
        raise ValueError("stdout JSON is not an object")
    if "admitted" not in document or "excluded" not in document or "reasons" not in document:
        raise ValueError("stdout JSON is missing admitted/excluded/reasons")
    admitted = document["admitted"]
    excluded = document["excluded"]
    reasons = document["reasons"]
    if not isinstance(admitted, int) or isinstance(admitted, bool) or admitted < 0:
        raise ValueError("admitted is not a non-negative integer")
    if not isinstance(excluded, int) or isinstance(excluded, bool) or excluded < 0:
        raise ValueError("excluded is not a non-negative integer")
    if not isinstance(reasons, dict):
        raise ValueError("reasons is not an object")
    total_reasons = 0
    for key, value in reasons.items():
        if not isinstance(key, str) or not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError("reasons must map strings to non-negative integers")
        total_reasons += value
    if total_reasons != excluded:
        raise ValueError("reasons total does not equal excluded")
    valid = True
except Exception as err:
    error = str(err)
structured_zero = bool(
    valid and admitted == 0 and excluded > 0 and reasons
)
whole_target_clone = None
published_target = None
mode = None
complete = None
status = None
reason_code = None
tag = None
copied_source_kinds = {}
copied_source_kinds_available = False
if isinstance(document, dict):
    whole_target_clone = document.get("whole_target_clone")
    if not isinstance(whole_target_clone, bool):
        whole_target_clone = None
    published_target = document.get("published_target")
    if not isinstance(published_target, str):
        published_target = None
    mode = document.get("mode")
    complete = document.get("complete")
    status = document.get("status")
    reason_code = document.get("reason")
    tag = document.get("tag")
    if not isinstance(tag, str):
        tag = None
    member = document.get("member")
    if isinstance(member, dict):
        member_report = member.get("report")
        if isinstance(member_report, dict) and isinstance(member_report.get("admitted"), list):
            copied_source_kinds_available = True
            for item in member_report["admitted"]:
                origin = item.get("origin") if isinstance(item, dict) else None
                if isinstance(origin, str):
                    copied_source_kinds[origin] = copied_source_kinds.get(origin, 0) + 1
open(out_path, "w", encoding="utf-8").write(json.dumps({
    "schema": "ferun.scenario-one.seed-stdout/v1",
    "stdout": raw,
    "stdout_json_only": valid,
    "admitted": admitted,
    "excluded": excluded,
    "reasons": reasons,
    "counts_disjoint": valid,
    "counts_scope": "local path packages, including nonmembers",
    "structured_no_candidate": structured_zero,
    "whole_target_clone": whole_target_clone,
    "whole_target_clone_present": whole_target_clone is not None,
    "published_target": published_target,
    "mode": mode,
    "complete": complete,
    "status": status,
    "reason_code": reason_code,
    "tag": tag,
    "tag_present": tag is not None,
    "copied_source_kinds": copied_source_kinds,
    "copied_source_kinds_available": copied_source_kinds_available,
    "error": error,
}, indent=2, sort_keys=True) + "\n")
print("true" if valid else "false")
PY
)"
    inspect_dot_d "$GIT_ROOT/wt-0" "$WT" "$REPORT_DIR/seed/dot-d-$i.json" "$i" || true
    dot_d_found="$("$PYTHON" -c 'import json,sys; print(str(json.load(open(sys.argv[1])).get("dot_d_found")).lower())' "$REPORT_DIR/seed/dot-d-$i.json" 2>/dev/null || echo unknown)"
    dot_d_evidence="$("$PYTHON" -c 'import json,sys; print(str(json.load(open(sys.argv[1])).get("dot_d_clone_evidence")).lower())' "$REPORT_DIR/seed/dot-d-$i.json" 2>/dev/null || echo unknown)"
    "$PYTHON" - "$REPORT_DIR/seed/seed-$i.json" "$i" "$WT" "$GIT_ROOT/wt-0" \
      "$seed_rc" "$seed_used_before" "$seed_used_after" "$dot_d_found" \
      "$dot_d_evidence" "$seed_stdout_valid" "$ARM" \
      "$REPORT_DIR/seed/seed-json-$i.json" "$seed_du_target" \
      "$seed_du_incremental" "$seed_du_output" "$seeded_regular_files" \
      "$REPORT_DIR/seed/seed-$i.stdout.raw.json" \
      "$REPORT_DIR/seed/seed-$i.stderr.raw.log" <<'PY'
import hashlib, json, os, stat as stat_module, sys
(out, index, dest, donor, rc, before, after, found, evidence,
 stdout_valid, arm, stdout_path, du_target, du_incremental,
 du_output, regular_files, raw_stdout, raw_stderr) = sys.argv[1:20]
try:
    seed_stdout = json.load(open(stdout_path, encoding="utf-8"))
except Exception:
    seed_stdout = None
seed_stdout = seed_stdout if isinstance(seed_stdout, dict) else {}
published_target = seed_stdout.get("published_target")
if not isinstance(published_target, str):
    published_target = None
whole_target_clone = seed_stdout.get("whole_target_clone")
if not isinstance(whole_target_clone, bool):
    whole_target_clone = None
reported_tag = seed_stdout.get("tag")
if not isinstance(reported_tag, str):
    reported_tag = None
signature = b"Signature: 8a477f597d28d172789f06886806bc55"
expected_published_target = os.path.join(dest, "target")
expected_mode = "members" if arm == "ferun-members" else "basic"
published_target_matches_expected = (
    isinstance(published_target, str)
    and os.path.realpath(published_target) == os.path.realpath(expected_published_target)
)
recipient_tag_path = os.path.join(expected_published_target, "CACHEDIR.TAG")
donor_tag_path = os.path.join(donor, "target", "CACHEDIR.TAG")

def read_regular(path):
    try:
        info = os.lstat(path)
    except OSError as error:
        return None, None, f"{path}: {error}"
    if not stat_module.S_ISREG(info.st_mode):
        return None, None, f"{path}: not a regular file (mode {oct(info.st_mode)})"
    try:
        with open(path, "rb") as stream:
            data = stream.read()
    except OSError as error:
        return None, info, f"{path}: {error}"
    return data, info, None

recipient_bytes, recipient_stat, recipient_error = read_regular(recipient_tag_path)
donor_bytes, donor_stat, donor_error = read_regular(donor_tag_path)

def first_line(data):
    return data.split(b"\n", 1)[0] if data is not None else None

recipient_signature_ok = first_line(recipient_bytes) == signature
donor_signature_ok = first_line(donor_bytes) == signature
tag_bytes_identical = (
    recipient_bytes is not None and donor_bytes is not None
    and recipient_bytes == donor_bytes
)
tag_errors = []
if seed_stdout.get("complete") is not True:
    tag_errors.append("A seed JSON complete is not true")
if seed_stdout.get("mode") != expected_mode:
    tag_errors.append(
        f"A seed mode {seed_stdout.get('mode')!r} != expected {expected_mode!r}"
    )
if not published_target_matches_expected:
    tag_errors.append(
        "A published_target does not equal the expected published target "
        f"{expected_published_target!r}: {published_target!r}"
    )
if whole_target_clone is not True:
    tag_errors.append(
        f"A whole_target_clone is {whole_target_clone!r}, not true"
    )
if recipient_error:
    tag_errors.append(f"recipient tag: {recipient_error}")
if donor_error:
    tag_errors.append(f"donor tag: {donor_error}")
if recipient_bytes is not None and not recipient_signature_ok:
    tag_errors.append("recipient CACHEDIR.TAG signature is not authentic")
if donor_bytes is not None and not donor_signature_ok:
    tag_errors.append("donor CACHEDIR.TAG signature is not authentic")
if recipient_bytes is not None and donor_bytes is not None and not tag_bytes_identical:
    tag_errors.append("recipient CACHEDIR.TAG bytes differ from the donor tag")
tag_verified = not tag_errors
tag_value = (
    first_line(recipient_bytes).decode("utf-8", "replace")
    if recipient_bytes is not None else None
)
tag_source = "published-tree-cachedir-tag" if recipient_bytes is not None else "absent"
payload = {
    "schema": "ferun.scenario-one.seed/v1",
    "index": int(index),
    "arm": arm,
    "destination": dest,
    "donor": donor,
    "argv": ["seed", dest, "--donor", donor, "--cargo", "<stock-cargo>",
             "--trial-root", "<mount>"]
            + (["--reuse-members"] if arm == "ferun-members" else []),
    "exit_code": int(rc),
    "used_kib_before": int(before),
    "used_kib_after": int(after),
    "growth_kib": int(after) - int(before),
    "dot_d_found": found == "true",
    "dot_d_clone_evidence": evidence == "true",
    "freshness_withheld_cold_rebuild_expected": True,
    "seed_stdout_json_valid": stdout_valid == "true",
    "admitted": seed_stdout.get("admitted"),
    "excluded": seed_stdout.get("excluded"),
    "reasons": seed_stdout.get("reasons"),
    "counts_disjoint": seed_stdout.get("counts_disjoint"),
    "counts_scope": "local path packages, including nonmembers",
    "structured_no_candidate": seed_stdout.get("structured_no_candidate"),
    "a_mode": seed_stdout.get("mode"),
    "a_complete": seed_stdout.get("complete"),
    "a_status": seed_stdout.get("status"),
    "a_reason_code": seed_stdout.get("reason"),
    "published_target": published_target,
    "published_target_exists": (
        isinstance(published_target, str) and os.path.isdir(published_target)
    ),
    "expected_published_target": expected_published_target,
    "published_target_matches_expected": published_target_matches_expected,
    "expected_seed_mode": expected_mode,
    "whole_target_clone": whole_target_clone,
    "whole_target_clone_present": whole_target_clone is not None,
    "whole_target_clone_source": (
        "a-json" if whole_target_clone is not None else "a-json-absent"
    ),
    "whole_target_clone_required": True,
    "a_reported_tag": reported_tag,
    "a_reported_tag_used_as_proof": False,
    "published_tree_tag": tag_value,
    "tag_source": tag_source,
    "tag_verified": tag_verified,
    "tag_errors": tag_errors,
    "published_tree_cachedir_tag_path": recipient_tag_path,
    "published_tree_cachedir_tag_exists": recipient_bytes is not None,
    "published_tree_cachedir_tag_regular_file": recipient_stat is not None,
    "published_tree_cachedir_tag_size": (
        recipient_stat.st_size if recipient_stat is not None else None
    ),
    "published_tree_cachedir_tag_sha256": (
        hashlib.sha256(recipient_bytes).hexdigest()
        if recipient_bytes is not None else None
    ),
    "published_tree_cachedir_tag_signature_ok": recipient_signature_ok,
    "donor_cachedir_tag_path": donor_tag_path,
    "donor_cachedir_tag_exists": donor_bytes is not None,
    "donor_cachedir_tag_regular_file": donor_stat is not None,
    "donor_cachedir_tag_size": donor_stat.st_size if donor_stat is not None else None,
    "donor_cachedir_tag_sha256": (
        hashlib.sha256(donor_bytes).hexdigest() if donor_bytes is not None else None
    ),
    "donor_cachedir_tag_signature_ok": donor_signature_ok,
    "tag_bytes_identical": tag_bytes_identical,
    "copied_source_kinds": seed_stdout.get("copied_source_kinds"),
    "copied_source_kinds_available": seed_stdout.get("copied_source_kinds_available"),
    "copied_source_kinds_scope": "local path packages, including nonmembers",
    "clone_metadata_note": (
        "The completed whole-target clone must publish the actual regular "
        "CACHEDIR.TAG with the authentic signature and bytes identical to the "
        "regular donor tag; a JSON tag is recorded but never used as proof."
    ),
    "raw_stdout_path": raw_stdout,
    "raw_stderr_path": raw_stderr,
    "raw_stdout_preserved": os.path.isfile(raw_stdout),
    "raw_stderr_preserved": os.path.isfile(raw_stderr),
    "seeded_regular_files": int(regular_files),
    "seeded_target_kib": int(du_target),
    "no_op_seed": int(regular_files) == 0,
    "du_target_kib": int(du_target),
    "du_incremental_kib": int(du_incremental),
    "du_output_kib": int(du_output),
    "du_note": "logical per-directory estimates; not physical APFS reclaim",
}
open(out, "w", encoding="utf-8").write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
PY
    emit seed "index=$i" "destination=$WT" "donor=$GIT_ROOT/wt-0" \
      "exit_code=$seed_rc" "stdout_json_valid=$seed_stdout_valid" \
      "dot_d_found=$dot_d_found" "dot_d_clone_evidence=$dot_d_evidence"
    if [ "$seed_rc" -ne 0 ]; then
      tail -n 120 "$RAW_DIR/logs/seed-$i.log" || true
      block "Ferun seed refused in wt-$i (exit $seed_rc); no substitute is used"
    fi
    if [ "$seed_stdout_valid" != "true" ]; then
      cat "$RAW_DIR/logs/seed-$i.stdout.json" || true
      block "Ferun seed stdout in wt-$i was empty or not the expected JSON (admitted/excluded/reasons); not a pass"
    fi
    [ -d "$WT/target" ] || block "Ferun seed did not produce a target directory in wt-$i"
    [ "$seeded_regular_files" -gt 0 ] && [ "$seed_du_target" -gt 0 ] ||
      block "Ferun seed produced no measurable regular files under $WT/target (files=$seeded_regular_files, du=$seed_du_target KiB); an empty/no-op target is not a pass"
    seed_tag_verified="$("$PYTHON" -c 'import json,sys; print(str(json.load(open(sys.argv[1])).get("tag_verified")).lower())' "$REPORT_DIR/seed/seed-$i.json" 2>/dev/null || echo false)"
    if [ "$seed_tag_verified" != "true" ]; then
      "$PYTHON" - "$REPORT_DIR/seed/seed-$i.json" <<'PY' || true
import json, sys
record = json.load(open(sys.argv[1], encoding="utf-8"))
print("tag verification failed:")
for error in record.get("tag_errors") or ["unknown"]:
    print(f"- {error}")
for key in ("published_tree_cachedir_tag_path", "donor_cachedir_tag_path",
            "published_tree_cachedir_tag_sha256", "donor_cachedir_tag_sha256",
            "published_tree_cachedir_tag_size", "donor_cachedir_tag_size",
            "whole_target_clone", "a_complete", "a_mode",
            "published_target", "expected_published_target"):
    print(f"- {key}: {record.get(key)!r}")
PY
      block "Ferun seed wt-$i completed without a verified whole-target CACHEDIR.TAG (whole_target_clone true, authentic signature, donor-identical regular files); raw and structured evidence retained"
    fi
    if [ "$ARM" = "ferun-members" ]; then
      seed_admitted="$("$PYTHON" -c 'import json,sys; print(int(json.load(open(sys.argv[1])).get("admitted") or 0))' "$REPORT_DIR/seed/seed-json-$i.json" 2>/dev/null || echo 0)"
      seed_excluded="$("$PYTHON" -c 'import json,sys; print(int(json.load(open(sys.argv[1])).get("excluded") or 0))' "$REPORT_DIR/seed/seed-json-$i.json" 2>/dev/null || echo 0)"
      seed_structured_zero="$("$PYTHON" -c 'import json,sys; print(str(bool(json.load(open(sys.argv[1])).get("structured_no_candidate"))).lower())' "$REPORT_DIR/seed/seed-json-$i.json" 2>/dev/null || echo false)"
      if [ "$seed_admitted" -le 0 ]; then
        if [ "$seed_structured_zero" = "true" ]; then
          block "ferun-members seed wt-$i reported a structured no-candidate/zero admission (excluded=$seed_excluded); retained as blocked with reasons, not a no-op pass"
        else
          block "ferun-members seed wt-$i admitted zero members without a structured no-candidate reason; indistinguishable from a no-op"
        fi
      fi
    fi
  fi

  run_metadata "$WT" "$i"
  used_before="$(used_kib "$MOUNT")"
  df_before="$(df -kP "$MOUNT")"
  printf '%s\n' "$df_before" > "$REPORT_DIR/df/build-$i-before.txt"
  emit build_start "index=$i" "worktree=$WT" "used_kib=$used_before" "seed_mode=$seed_mode"
  start_ms="$(now_ms)"
  set +e
  ( cd "$WT" && "${measured_env[@]}" "$MEASURED_CARGO" \
      build -p leptos --locked --message-format=json ) \
    > "$RAW_DIR/logs/build-$i.jsonl" 2> "$RAW_DIR/logs/build-$i.log"
  build_rc=$?
  set -e
  end_ms="$(now_ms)"
  elapsed_ms=$((end_ms - start_ms))
  used_after="$(used_kib "$MOUNT")"
  df -kP "$MOUNT" > "$REPORT_DIR/df/build-$i-after.txt"
  parse_build_json "$RAW_DIR/logs/build-$i.jsonl" \
    "$REPORT_DIR/builds/build-$i.json" "$i" "$WT" "$build_rc" "$elapsed_ms" \
    "$used_before" "$used_after" "$seed_mode" "$ARM" \
    "$REPORT_DIR/builds/package-index-$i.json" "$METADATA_DELTA_KIB"
  if ! read -r fresh fresh_local fresh_registry fresh_git \
    fresh_unknown fresh_dependency compiled compiled_local compiled_registry \
    compiled_git compiled_unknown artifacts mapped_distinct unmapped_count \
    <<< "$("$PYTHON" - "$REPORT_DIR/builds/build-$i.json" <<'PY'
import json, sys
record = json.load(open(sys.argv[1], encoding="utf-8"))
metadata = record.get("metadata") or {}
keys = [
    "fresh", "fresh_local", "fresh_registry", "fresh_git",
    "fresh_unknown", "fresh_dependency", "compiled", "compiled_local",
    "compiled_registry", "compiled_git", "compiled_unknown",
    "compiler_artifacts",
]
values = [record.get(key, 0) for key in keys]
values.append(metadata.get("mapped_distinct_package_ids", 0))
values.append(metadata.get("unmapped_distinct_package_ids", 0))
print(" ".join(str(value) for value in values))
PY
)"; then
    fail_arm "could not read build record wt-$i; refusing to guess source-kind counts"
  fi
  log "build wt-$i rc=$build_rc elapsed=${elapsed_ms}ms used=$used_before->$used_after KiB fresh=$fresh local/registry/git/unknown=$fresh_local/$fresh_registry/$fresh_git/$fresh_unknown compiled=$compiled local/registry/git/unknown=$compiled_local/$compiled_registry/$compiled_git/$compiled_unknown artifacts=$artifacts"
  tail -n 20 "$RAW_DIR/logs/build-$i.log" || true
  emit build_done "index=$i" "exit_code=$build_rc" "elapsed_ms=$elapsed_ms" \
    "used_kib_before=$used_before" "used_kib_after=$used_after" \
    "fresh=$fresh" "fresh_local=$fresh_local" \
    "fresh_registry=$fresh_registry" "fresh_git=$fresh_git" \
    "fresh_unknown=$fresh_unknown" "fresh_dependency=$fresh_dependency" \
    "compiled=$compiled" "mapped_distinct=$mapped_distinct" \
    "unmapped_count=$unmapped_count"
  if [ "$build_rc" -ne 0 ]; then
    tail -n 160 "$RAW_DIR/logs/build-$i.log" || true
    fail_arm "cargo build wt-$i failed (exit $build_rc)"
  fi
  if [ "$artifacts" -eq 0 ]; then
    fail_arm "cargo build wt-$i emitted no compiler-artifact messages; an empty stream is not a pass"
  fi
  if [ "$mapped_distinct" -eq 0 ]; then
    fail_arm "cargo metadata mapped no compiler-artifact package ids in wt-$i; exact source classification is unavailable"
  fi
  if [ "$unmapped_count" -gt 0 ]; then
    note "wt-$i: $unmapped_count distinct compiler-artifact package ids were absent from locked offline cargo metadata and are reported as unknown (never as dependency or zero)."
  fi
  case "$ARM" in
    stock)
      [ "$compiled_local" -gt 0 ] ||
        fail_arm "native stock build wt-$i compiled no local artifact; independent compilation is required"
      [ "$fresh" -eq 0 ] ||
        fail_arm "native stock build wt-$i observed $fresh Fresh artifacts; stock must be fully cold"
      ;;
    fork)
      if [ "$i" -eq 0 ]; then
        [ "$compiled_local" -gt 0 ] ||
          fail_arm "fork first build wt-0 compiled no local artifact; a real build is required"
      else
        if [ "$compiled" -eq 0 ]; then
          note "fork wt-$i was all-fresh (fresh=$fresh, local=$fresh_local registry=$fresh_registry git=$fresh_git unknown=$fresh_unknown); this is legitimate only after the first compiling fork build."
        fi
      fi
      ;;
    ferun)
      [ "$compiled_local" -gt 0 ] ||
        fail_arm "cold ferun build wt-$i compiled no local artifact after seed; real local compilation is required"
      if [ "$i" -gt 0 ] && [ "$fresh" -gt 0 ]; then
        note "cold ferun wt-$i observed $fresh fresh artifacts (local=$fresh_local registry=$fresh_registry git=$fresh_git unknown=$fresh_unknown) alongside compiled=$compiled; recorded, not fabricated."
      fi
      ;;
    ferun-members)
      if [ "$i" -eq 0 ]; then
        [ "$compiled_local" -gt 0 ] ||
          fail_arm "ferun-members donor build wt-0 compiled no local artifact; a real build is required"
      else
        [ "$fresh_local" -gt 0 ] ||
          fail_arm "ferun-members seeded build wt-$i produced no local Cargo Fresh artifact; planned member admission did not manifest"
      fi
      ;;
  esac

  if [ "$ferun_arm" -eq 1 ] && [ "$i" -gt 0 ]; then
    run_gc "$WT/target" "$MOUNT/reports/gc-$i.json" "$WT" "$i"
  fi
  if [ "$ferun_arm" -eq 1 ] && [ "$i" -eq 0 ]; then
    note "wt-0 donor build retained; its gc is deferred until the four seeded destinations have been measured."
    emit gc_deferred "index=0" "reason=donor-retained-for-seeding"
  fi
done

if [ "$ferun_arm" -eq 1 ]; then
  run_gc "$GIT_ROOT/wt-0/target" "$MOUNT/reports/gc-donor.json" "$GIT_ROOT/wt-0" "donor"
  note "deferred donor gc completed after all five builds."
  note "both Ferun cells (ferun, ferun-members) use the identical pinned A commit $FERUN_A_COMMIT."
fi

# Record the fork's hard-coded shared target directory if this arm exercised it.
if [ -d "$MEASURED_CARGO_HOME/targets" ]; then
  du -sk "$MEASURED_CARGO_HOME/targets" > "$REPORT_DIR/df/cargo-targets-shared.txt" 2>&1 || true
  note "fork shared target directory present on the measured image: $MEASURED_CARGO_HOME/targets"
fi

df -kP "$MOUNT" > "$REPORT_DIR/df/final.txt"
FINAL_USED_KIB="$(used_kib "$MOUNT")"
BASELINE_TO_FINAL_GROWTH_KIB=$((FINAL_USED_KIB - BASELINE_USED_KIB))
POST_FETCH_TO_FINAL_GROWTH_KIB=$((FINAL_USED_KIB - POST_FETCH_USED_KIB))
emit final_df "used_kib=$FINAL_USED_KIB" "mount=$MOUNT" \
  "baseline_to_final_growth_kib=$BASELINE_TO_FINAL_GROWTH_KIB" \
  "post_fetch_to_final_growth_kib=$POST_FETCH_TO_FINAL_GROWTH_KIB"
log "final measured df used KiB: $FINAL_USED_KIB"
log "baseline pre-install/fetch -> final growth KiB: $BASELINE_TO_FINAL_GROWTH_KIB"
log "post-fetch -> final growth KiB (five builds only): $POST_FETCH_TO_FINAL_GROWTH_KIB"
"$PYTHON" - "$REPORT_DIR/df-summary.json" "$BASELINE_USED_KIB" \
  "$POST_SETUP_PRE_FETCH_USED_KIB" "$POST_FETCH_USED_KIB" \
  "$FINAL_USED_KIB" "$BASELINE_TO_FINAL_GROWTH_KIB" \
  "$POST_FETCH_TO_FINAL_GROWTH_KIB" "$IMAGE_SIZE" "$FILESYSTEM" "$CLONE_PROBE" \
  "$REPORT_DIR/df/baseline-pre-install-fetch.txt" \
  "$REPORT_DIR/df/post-setup-pre-fetch.txt" \
  "$REPORT_DIR/df/post-fetch.txt" "$REPORT_DIR/df/final.txt" <<'PY'
import json, os, sys
(out, baseline, post_setup_pre_fetch, post_fetch, final,
 baseline_growth, post_growth,
 size, filesystem, clone, baseline_path, setup_path,
 post_path, final_path) = sys.argv[1:15]
def raw(path):
    try:
        return open(path, encoding="utf-8").read()
    except Exception:
        return None
worktree_setup = int(post_setup_pre_fetch) - int(baseline)
dependency_download = int(post_fetch) - int(post_setup_pre_fetch)
headline = int(final) - int(post_fetch)
payload = {
    "schema": "ferun.scenario-one.df/v1",
    "checkpoint_order": [
        "baseline-pre-install-fetch",
        "post-setup-pre-fetch",
        "post-fetch",
        "final",
    ],
    "baseline_pre_install_fetch_used_kib": int(baseline),
    "post_setup_pre_fetch_used_kib": int(post_setup_pre_fetch),
    "post_fetch_used_kib": int(post_fetch),
    "final_used_kib": int(final),
    "baseline_relative_final_growth_kib": int(baseline_growth),
    "post_fetch_to_final_growth_kib": int(post_growth),
    "pre_install_used_kb": int(baseline),
    "final_quiescence_used_kb": int(final),
    "physical_growth_kb": int(baseline_growth),
    "post_fetch_delta_kb": int(post_growth),
    "equal_volume_requested_size": size,
    "equal_volume_env": os.environ.get("SCENARIO_IMAGE_SIZE"),
    "equal_volume_same_for_all_matrix_cells": (
        os.environ.get("SCENARIO_IMAGE_SIZE") == size
    ),
    "filesystem": filesystem,
    "clone_probe": clone,
    "raw": {
        "baseline-pre-install-fetch": raw(baseline_path),
        "post-setup-pre-fetch": raw(setup_path),
        "post-fetch": raw(post_path),
        "final": raw(final_path),
    },
    "logical_bytes_used_as_freed": False,
    "headline_basis": "final-minus-post-fetch on the dedicated APFS image",
    "excluded_setup_kib": {
        "worktree_setup_kib": worktree_setup,
        "worktree_setup_basis": (
            "baseline-pre-install-fetch -> post-setup-pre-fetch: git object store, "
            "five linked worktrees, and the arm-local Cargo config"
        ),
        "dependency_download_kib": dependency_download,
        "dependency_download_basis": (
            "post-setup-pre-fetch -> post-fetch: one shared cargo fetch --locked"
        ),
    },
    "headline_excludes": [
        "common cargo dependency downloads",
        "git object store and five linked worktree materialization",
        "toolchains, fork payload installation, and Ferun A build outside the image",
    ],
    "note": (
        "Baseline-relative growth includes setup downloads and is not the "
        "headline; only final-minus-post-fetch is headline/ratio basis."
    ),
    "checkpoint_note": (
        "Raw df -kP checkpoints: baseline is after APFS mount and before "
        "toolchain/fork/A/worktree/fetch; post-setup-pre-fetch is after the "
        "five worktrees and arm-local config but before the shared dependency "
        "download; post-fetch is after that fetch; final is after the five "
        "builds and any GC. Only final-minus-post-fetch is the headline."
    ),
}
open(out, "w", encoding="utf-8").write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
PY

build_records="$(find "$REPORT_DIR/builds" -name 'build-*.json' -type f | wc -l | tr -d ' ')"
[ "$build_records" -eq 5 ] ||
  fail_arm "expected five build records, found $build_records; an incomplete matrix is not a pass"
empty_streams="$("$PYTHON" - "$REPORT_DIR/builds" <<'PY'
import glob, json, sys
empty = 0
for path in glob.glob(sys.argv[1] + "/build-*.json"):
    value = json.load(open(path, encoding="utf-8"))
    if value.get("empty_compiler_artifact_stream"):
        empty += 1
print(empty)
PY
)"
[ "$empty_streams" -eq 0 ] ||
  fail_arm "$empty_streams build(s) had an empty compiler-artifact stream; not a pass"

if [ "$ferun_arm" -eq 1 ]; then
  ferun_summary="$("$PYTHON" - "$REPORT_DIR/builds" "$REPORT_DIR/seed" <<'PY'
import glob, json, sys
builds = [json.load(open(p, encoding="utf-8"))
          for p in glob.glob(sys.argv[1] + "/build-*.json")]
seeded = [b for b in builds if b.get("index", 0) > 0]
local_cold = [b for b in seeded if b.get("local_cold_rebuild")]
seeds = [
    value for value in (json.load(open(p, encoding="utf-8"))
                        for p in glob.glob(sys.argv[2] + "/seed-*.json"))
    if value.get("schema") == "ferun.scenario-one.seed/v1"
]
invalid = [s for s in seeds if not s.get("seed_stdout_json_valid")]
source_kinds = {}
for seed in seeds:
    for kind, count in (seed.get("copied_source_kinds") or {}).items():
        source_kinds[kind] = source_kinds.get(kind, 0) + int(count)
print(json.dumps({
    "seeded_builds": len(seeded),
    "seeded_local_cold_rebuild_true": len(local_cold),
    "seed_records": len(seeds),
    "seed_stdout_invalid": len(invalid),
    "fresh_local_total": sum(b.get("fresh_local", 0) for b in builds),
    "fresh_registry_total": sum(b.get("fresh_registry", 0) for b in builds),
    "fresh_git_total": sum(b.get("fresh_git", 0) for b in builds),
    "fresh_unknown_total": sum(b.get("fresh_unknown", 0) for b in builds),
    "compiled_local_total": sum(b.get("compiled_local", 0) for b in builds),
    "compiled_registry_total": sum(b.get("compiled_registry", 0) for b in builds),
    "compiled_git_total": sum(b.get("compiled_git", 0) for b in builds),
    "compiled_unknown_total": sum(b.get("compiled_unknown", 0) for b in builds),
    "admitted_local_path_packages_total": sum(int(s.get("admitted") or 0) for s in seeds),
    "structured_zero_seed_count": sum(1 for s in seeds if s.get("structured_no_candidate")),
    "copied_source_kinds_total": source_kinds,
    "seeded_fresh_total": sum(int(b.get("fresh") or 0) for b in seeded),
    "seeded_compiled_total": sum(int(b.get("compiled") or 0) for b in seeded),
}, sort_keys=True))
PY
)"
  note "Ferun seed/build summary: $ferun_summary"
  note "du figures are logical per-directory estimates, not physical APFS reclaim."
fi

# The A fixture test is requested exactly once, in the ferun-members cell,
# after the benchmark final df.  It runs from the checked-out A tree with the
# same common measured environment (including RUSTUP_HOME/RUSTUP_TOOLCHAIN
# unset and absolute stock compiler paths), only redirecting HOME/CARGO_HOME/
# TMPDIR/CARGO_TARGET_DIR to a separate disposable APFS volume.  If the runner
# cannot provide that volume, record not_run and a direct alternative; never
# mark the fixture passed without an actual run.
if [ "$ARM" = "ferun-members" ]; then
  FIXTURE_BASE="$BASE/fixture"
  FIXTURE_MOUNT="$FIXTURE_BASE/apfs"
  FIXTURE_IMAGE="$FIXTURE_BASE/fixture.sparseimage"
  FIXTURE_HOME="$FIXTURE_MOUNT/home"
  FIXTURE_CARGO_HOME="$FIXTURE_HOME/.cargo"
  FIXTURE_TARGET="$FIXTURE_HOME/target"
  FIXTURE_TMP="$FIXTURE_HOME/tmp"
  fixture_cleanup
  mkdir -p "$FIXTURE_BASE" "$FIXTURE_MOUNT" "$REPORT_DIR/fixture"
  fixture_status="not_run"
  fixture_reason=""
  fixture_rc=""
  fixture_elapsed_ms=""
  fixture_test_result="none 0 0"
  fixture_positive_evidence="false"
  fixture_tests_passed="0"
  fixture_tests_failed="0"
  fixture_clone="not_tested"
  fixture_head="$(git -C "$A_SRC" rev-parse HEAD 2>/dev/null || true)"
  fixture_test="$A_SRC/tests/hosted_seed_env.rs"
  fixture_host_free="$(free_mib "$REAL_HOME")"
  if [ ! -f "$fixture_test" ]; then
    fixture_reason="tests/hosted_seed_env.rs is absent from the checked-out A commit $fixture_head"
  elif [ "$fixture_host_free" -lt "$MIN_FIXTURE_HOST_FREE_MIB" ]; then
    fixture_reason="host free ${fixture_host_free} MiB < ${MIN_FIXTURE_HOST_FREE_MIB} MiB for a separate fixture volume"
  else
    fixture_volume_ok=0
    if hdiutil create -quiet -type SPARSE -size "$FIXTURE_IMAGE_SIZE" -fs APFS \
      -volname "FerunScenarioFixture" "$FIXTURE_IMAGE" \
      > "$RAW_DIR/logs/fixture-volume.log" 2>&1 &&
      hdiutil attach -nobrowse -mountpoint "$FIXTURE_MOUNT" "$FIXTURE_IMAGE" \
        >> "$RAW_DIR/logs/fixture-volume.log" 2>&1; then
      if mount | grep -F " on $FIXTURE_MOUNT " >/dev/null 2>&1; then
        fixture_fs="$(diskutil info "$FIXTURE_MOUNT" 2>/dev/null | awk -F: '/File System Personality/ {gsub(/^ +/, "", $2); print $2}' | head -n 1)"
        case "$fixture_fs" in
          APFS*) fixture_volume_ok=1 ;;
          *) fixture_reason="fixture volume filesystem is not APFS: ${fixture_fs:-unknown}" ;;
        esac
      else
        fixture_reason="fixture APFS image did not mount at $FIXTURE_MOUNT"
      fi
    else
      fixture_reason="could not create/attach the separate fixture APFS image"
    fi
    if [ "$fixture_volume_ok" -eq 1 ]; then
      mkdir -p "$FIXTURE_HOME" "$FIXTURE_CARGO_HOME" "$FIXTURE_TARGET" "$FIXTURE_TMP"
      printf 'fixture cow probe\n' > "$FIXTURE_MOUNT/.cow-probe"
      if cp -c "$FIXTURE_MOUNT/.cow-probe" "$FIXTURE_MOUNT/.cow-clone" >/dev/null 2>&1; then
        fixture_clone="yes"
        rm -f "$FIXTURE_MOUNT/.cow-clone"
      else
        fixture_clone="no"
      fi
      rm -f "$FIXTURE_MOUNT/.cow-probe"
      if [ "$fixture_clone" != "yes" ]; then
        fixture_reason="separate fixture APFS volume failed the clonefile probe"
      else
        fixture_start_ms="$(now_ms)"
        set +e
        (
          cd "$A_SRC" || exit 1
          "${measured_env[@]}" \
            HOME="$FIXTURE_HOME" CARGO_HOME="$FIXTURE_CARGO_HOME" \
            TMPDIR="$FIXTURE_TMP" TMP="$FIXTURE_TMP" TEMP="$FIXTURE_TMP" \
            CARGO_TARGET_DIR="$FIXTURE_TARGET" \
            "$STOCK_CARGO" test --locked --features hosted-trial \
              --test hosted_seed_env -- --ignored --nocapture
        ) > "$REPORT_DIR/fixture/stdout.log" 2> "$REPORT_DIR/fixture/stderr.log"
        fixture_rc=$?
        set -e
        fixture_end_ms="$(now_ms)"
        fixture_elapsed_ms=$((fixture_end_ms - fixture_start_ms))
        fixture_test_result="$("$PYTHON" - "$REPORT_DIR/fixture/stdout.log" \
          "$REPORT_DIR/fixture/stderr.log" <<'PY'
import re, sys
raw = ""
for path in sys.argv[1:3]:
    try:
        raw += open(path, encoding="utf-8", errors="replace").read() + "\n"
    except Exception:
        pass
match = re.search(
    r"test result: (ok|FAILED)\. (\d+) passed; (\d+) failed", raw
)
if match:
    print(f"{match.group(1).lower()} {int(match.group(2))} {int(match.group(3))}")
else:
    print("none 0 0")
PY
)"
        fixture_result_word="${fixture_test_result%% *}"
        fixture_rest="${fixture_test_result#* }"
        fixture_tests_passed="${fixture_rest%% *}"
        fixture_tests_failed="${fixture_rest#* }"
        fixture_positive_evidence="false"
        if [ "$fixture_result_word" = "ok" ] && [ "$fixture_tests_passed" -gt 0 ] && [ "$fixture_tests_failed" -eq 0 ]; then
          fixture_positive_evidence="true"
        fi
        if [ "$fixture_rc" -eq 0 ] && [ "$fixture_positive_evidence" = "true" ]; then
          fixture_status="passed"
          note "hosted_seed_env fixture passed in $fixture_elapsed_ms ms from A $fixture_head (tests passed=$fixture_tests_passed)."
        elif [ "$fixture_rc" -ne 0 ]; then
          fixture_status="failed"
          fixture_reason="hosted_seed_env exited $fixture_rc"
          note "hosted_seed_env fixture failed with exit $fixture_rc; raw stdout/stderr retained."
        else
          fixture_status="not_run"
          fixture_reason="cargo exited 0 but no positive ignored hosted_seed_env test result was observed"
          note "fixture not run: no positive ignored test result; raw output retained."
        fi
      fi
    fi
    if [ "$fixture_volume_ok" -ne 1 ] && [ -z "$fixture_reason" ]; then
      fixture_reason="fixture volume setup failed without a specific reason"
    fi
  fi
  if [ "$fixture_status" = "not_run" ]; then
    note "fixture not run: ${fixture_reason:-unknown reason}; direct alternative: dispatch the same A fixture on a dedicated larger-headroom runner; no fixture result is claimed here."
  fi
  "$PYTHON" - "$REPORT_DIR/fixture.json" "$fixture_status" "$fixture_reason" \
    "$fixture_rc" "$fixture_elapsed_ms" "$A_SRC" "$fixture_head" \
    "$A_SRC/tests/hosted_seed_env.rs" "$STOCK_CARGO" "$STOCK_RUSTC" \
    "$STOCK_RUSTDOC" "$FIXTURE_MOUNT" "$FIXTURE_IMAGE_SIZE" \
    "$REPORT_DIR/fixture/stdout.log" "$REPORT_DIR/fixture/stderr.log" \
    "$fixture_test_result" "$fixture_positive_evidence" "$fixture_tests_passed" \
    "$fixture_tests_failed" "$fixture_clone" <<'PY'
import json, os, sys
(out, status, reason, rc, elapsed, src, head, test_path, cargo, rustc,
 rustdoc, mount, image_size, stdout_path, stderr_path, test_result,
 positive, tests_passed, tests_failed, clone_probe) = sys.argv[1:21]
payload = {
    "schema": "ferun.scenario-one.fixture/v1",
    "status": status,
    "reason": reason or None,
    "passed": status == "passed",
    "run": status in ("passed", "failed"),
    "invoked": str(rc).isdigit(),
    "exit_code": int(rc) if str(rc).isdigit() else None,
    "elapsed_ms": int(elapsed) if str(elapsed).isdigit() else None,
    "test_result": test_result,
    "positive_test_evidence": positive == "true",
    "tests_passed": int(tests_passed) if str(tests_passed).isdigit() else 0,
    "tests_failed": int(tests_failed) if str(tests_failed).isdigit() else 0,
    "source_dir": src,
    "checked_out_head": head,
    "test_path": test_path,
    "test_exists": os.path.isfile(test_path),
    "command": ["cargo", "test", "--locked", "--features", "hosted-trial",
                "--test", "hosted_seed_env", "--", "--ignored", "--nocapture"],
    "cwd": src,
    "toolchain": {"cargo": cargo, "rustc": rustc, "rustdoc": rustdoc,
                  "rustup_home": None, "rustup_toolchain": None,
                  "absolute_no_proxy_dispatch": True},
    "separate_apfs": {"mount": mount, "requested_size": image_size,
                      "clone_probe": clone_probe},
    "environment_reused_from_measured": True,
    "environment_overrides": ["HOME", "CARGO_HOME", "TMPDIR", "TMP", "TEMP",
                              "CARGO_TARGET_DIR"],
    "stdout_path": stdout_path,
    "stderr_path": stderr_path,
    "stdout_exists": os.path.isfile(stdout_path),
    "stderr_exists": os.path.isfile(stderr_path),
    "benchmark_paths_contaminated": False,
    "not_run_alternative": (
        "Re-run on a dedicated larger-headroom runner with an A commit that "
        "contains tests/hosted_seed_env.rs; no fixture result is claimed when "
        "status is not_run."
    ) if status == "not_run" else None,
}
open(out, "w", encoding="utf-8").write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
PY
  if [ "$fixture_status" = "failed" ]; then
    tail -n 160 "$REPORT_DIR/fixture/stderr.log" || true
    fail_arm "hosted_seed_env fixture failed (exit ${fixture_rc}); benchmark evidence retained"
  fi
fi

STATUS="ok"
REASON=""
log "scenario-one arm $ARM completed"
exit 0
