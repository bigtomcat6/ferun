# Parity evidence and physical accounting

`experiment/parity.py` is the single strict accounting surface for the approved
parity matrix. It validates evidence that other stages record; **it does not**
create macOS guests or snapshots, execute the official installer over the
network, apply/seed a project, run Cargo, or publish anything.

## Approved matrix

Exactly three scenarios, each with a local `nsh` run and one additional run:

| Scenario | Local nsh | Additional run |
|---|---|---|
| `nsh-local-v1` | variant 1 | hosted pinned medium project |
| `nsh-local-v2` | variant 2 | hosted pinned medium project |
| `nsh-local-v3-second` | variant 3 | local distinct second public project |

The second public project appears only in scenario 3. The hosted medium
project on scenarios 1 and 2 is one pinned sample: its full commit and
dependency graph must agree across those runs. Scenario 1 builds five
same-commit host worktrees; scenario 2 builds two worktrees and applies the
same two pinned source-only core edits, with a build after each edit and after
the revert. Local nsh variants are validated within their own scenario/run.
Arms are `native` (stock Cargo control, informational),
`huacnlee` (positive reference Cargo fork), and `ferun`
(candidate). `plan_parity_matrix()` returns the 18 scenario/run/arm cells as
data.

## Ordered evidence

Every nsh run records five distinct worktrees all building the same full
40/64-hex commit (branch names such as `main` are rejected). The second
worktree records exactly two distinct core edits with content digests and state
pins, a build after each edit, then a revert whose content digest and state pin
restore the pristine state. Scenario 3 additionally requires the nsh build to
complete before the distinct second public repository build, and both the repo
identity and the full project commit must differ. Every arm in the same run
must reproduce the same ordered stage and checkpoint keys derived from
`WORKLOADS`.

Cross-arm workload comparison uses a timing-free identity: ordered worktrees,
per-worktree locked graph digests, edit content/state pins, and build-sequence
repository/commit entries are compared, while each arm's own wall-clock,
elapsed, and command-log measurements are retained in its report but never
compared across arms. Scenario 3's secondary run must copy the exact local nsh
build record from the same approved scenario variant and the same arm; it
cannot splice another arm's or another root's record.

## Primary gate

For each run and scenario independently:

```text
10 * ferun_growth_kb <= 11 * huacnlee_growth_kb
growth = final_quiescence_df_kP_used_kb - pre_install_df_kP_used_kb
```

The decision is exact integer arithmetic. A displayed ratio is informational
only. A missing, invalid, negative, or zero positive baseline is never a pass;
the native arm never gates. Matched-debug comparisons are diagnostic only.

## Hard gates

A pass requires every recorded observation to prove:

- a completed run, zero exit, and affirmative guards that are `enabled`, `executed`, and `ok`;
- a separate, immutable macOS guest snapshot instance per arm, with a coherent
  base identity and isolated instance identity;
- a dedicated, capped APFS disk that includes the fork caches and all measured
  writes, with a measured volume identity; the cap, backing total, backing
  measurement contract, and actual pre-install `df -kP` used value must match
  across arms;
- exact stable `1.100` rustc digest/patch and one architecture per comparable
  run. Native and Ferun use the stock Cargo digest. The positive arm uses the
  fork executable digest extracted from the exact latest pinned archive, which
  must differ from stock; its pinned architecture must match the measured
  toolchain architecture. The fork's own Cargo release (for example 1.102.0)
  is independent of the stable rustc 1.100.x release;
- recorded build/cache route evidence. Stock arms must keep isolated
  per-worktree routes. The official fork may use its real intended shared
  build/cache routes only when runner-controlled evidence and directory/volume
  identities prove they remain on the dedicated measured volume; missing or
  contradictory evidence is blocked, and no project config is edited or route
  guessed;
- one immutable official-latest installer/archive/payload release record per
  run (self-reported mutable checksums are never trusted);
- pinned sample repository, commit, dependency graph, workload, starting bytes,
  and clock;
- at least two recorded backing samples whose minimum is >= 40 GiB;
- complete teardown that restores the actual original stock rustup proxy and
  rustup setting identities (before/after SHA-256 equality, not just flags).

A failed gate yields `blocked`; unequal comparable inputs yield `incomparable`;
absent/unproven evidence yields `unknown`; an above-limit comparison yields
`failed`; otherwise `pass`.

Intentionally distinct architectures are separate comparable domains. Executable
bytes and release identities are compared only within one architecture domain;
mixed architecture within a run is `incomparable`, never a binary-byte pass.

## Observation contract (abridged)

Each observation is keyed by `scenario`, `run` (run id), and `arm`. The
important evidence blocks are:

```json
{
  "run_state": {"status": "completed", "exit_code": 0},
  "guards": [{"name": "headroom-and-stop", "enabled": true, "executed": true, "status": "ok"}],
  "guest": {"base_sha256": "...", "instance_id": "...", "immutable": true, "separate": true},
  "disk": {"dedicated": true, "fs": "apfs", "capped": true, "cap_bytes": 85899345920,
           "includes_fork_caches": true, "all_writes_measured": true,
           "volume_id": "<measured-volume-identity>"},
  "routes": [{"kind": "target", "shared": false, "volume_id": "<measured-volume-identity>",
              "directory_id": "<measured-directory-identity>", "measured": true,
              "controlled_by_runner": true}],
  "toolchain": {"version": "1.100.0", "channel": "stable", "arch": "aarch64-apple-darwin",
                "rustc_sha256": "...", "cargo_sha256": "...",
                "cargo_version": "1.102.0"},
  "pins": {"sample_commit": "<40-hex>", "dependency_graph_sha256": "...",
           "repo_sha256": "...", "workload_id": "nsh-five-worktree",
           "clock_unix_ms": 1764720000000,
           "starting_bytes": 1024000000},
  "release": {"official": true, "resolved_once": true, "resolved_at_unix_ms": 1764720000000,
              "installer_sha256": "...", "archive_sha256": "...", "payload_sha256": "...",
              "stock_cargo_sha256": "...", "fork_cargo_sha256": "...",
              "fork_executable_sha256": "...", "fork_executable_arch": "aarch64-apple-darwin",
              "stock_proxy_sha256": "..."},
  "backing": {"total_bytes": 85899345920, "contract": "df-kP-dedicated-apfs",
              "samples": [{"free_bytes": 64424509440}, {"free_bytes": 59055800320}]},
  "df_kp": {"pre_install_used_kb": 1000000, "final_quiescence_used_kb": 1100000,
            "checkpoints": [{"name": "pre-install", "used_kb": 1000000}, "..."],
            "uninstall_used_kb": 1001000},
  "stages": [{"name": "install", "elapsed_ms": 100}],
  "campaign": {"variant": 1, "pinned_commit": "<40-hex>", "worktrees": ["..."],
               "second_worktree": {"edits": ["..."], "revert": {"...": "..."}},
               "build_sequence": [{"project": "nsh", "repo_sha256": "...", "commit": "<40-hex>"}]},
  "teardown": {"completed": true, "rustup_proxy_before_sha256": "...",
               "rustup_proxy_after_sha256": "...", "rustup_setting_before_sha256": "...",
               "rustup_setting_after_sha256": "..."}
}
```

## Outputs

```python
from experiment.parity import (
    plan_parity_matrix, build_parity_report,
    render_parity_markdown, write_parity_outputs,
)

plan = plan_parity_matrix()                 # data only, no execution
report = build_parity_report(observations, run_id="...")
write_parity_outputs(root, report)          # parity.json + parity.md
```

`build_parity_report(observations)` returns `ferun.experiment.parity/v1` JSON
with per-scenario runs, per-arm physical accounting (ordered checkpoints,
new-worktree delta, per-stage build elapsed, campaign evidence, native
statistics), architecture domains, explicit reasons, and a report digest.
`render_parity_markdown(report)` and `write_parity_outputs(root, report)`
produce the compact `parity.json` / `parity.md` pair for the existing artifact
aggregator/upload.

## Tests

```bash
python3 -m unittest tools/experiment/tests/test_parity.py -v
python3 -m unittest discover -s tools/experiment/tests -v
```

The tests use synthetic observations only; no real VM, installer, Cargo build,
apply, seed, network access, or publishing is performed.
