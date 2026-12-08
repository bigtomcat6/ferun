# Formal artifact replay (`47956854960`)

This follow-up adds a genuine full-stream replay for two gaps recorded in
[`HOSTED-REPLAY.md`](HOSTED-REPLAY.md): the successful hook seed stderr line
and the `du -sk` shell helper.  It is intentionally separate from
`tests/test_scenario_one_hosted_replay.py` so the hosted-sample suite and this
formal-artifact suite can evolve without sharing code or fixture manifests.

## Provenance

- Public GitHub Actions run `47956854960` attempt 1, workflow `experiment`,
  head `39528135b3fa31a5f5493b8e199538e53158d890`.
- `scenario-one-formal-on-ferun-members-47956854960-1/raw/logs/worktree-add-1.stderr`
  → `tests/fixtures/hosted-raw/formal-47956854960/raw/hook-seed-evidence-worktree-add-1.stderr`
  (8119 bytes, SHA-256
  `87c9c03f4db40d0638a78b9d05c856db99846f30a69d82adbaef2b4e5870c6ca`).
  One complete `FERUN_HOOK_SEED_EVIDENCE` line with real `before_df` and
  `after_df` objects: three equal readings each and zero drift.
- `scenario-one-formal-ci-fork-47956854960-1/report/df/cargo-targets-shared.txt`
  → `raw/cargo-targets-shared.txt` (99 bytes, SHA-256
  `8a1c8f2d367bb1ce8bbc63db4f9dfe59cc604fd2e0d7504db4a85595127cdfff`).
  Direct `du -sk` stdout for the fork cell's hard-coded shared Cargo target
  directory.
- `scenario-one-formal-on-ferun-members-47956854960-1/raw/logs/install.stdout.json`
  → `raw/install.stdout.json` (5075 bytes, SHA-256
  `654e4a141e92b0d602c3da34dc02b8b74f3b82d8f7778e789e79376621ec3b33`).
- `scenario-one-formal-on-ferun-members-47956854960-1/raw/logs/uninstall.stdout.json`
  → `raw/uninstall.stdout.json` (1586 bytes, SHA-256
  `485d4e9c7ff706b13b0da04580cc9486664b2dea5009642a6d0ce67a204f7981`).

Every file is a byte-for-byte copy.  `manifest.json` records the run, artifact
paths, byte counts, SHA-256 values, replay expectations, and the explicit note
that install/uninstall stdout is **not** a `ferun.install.receipt/v1` durable
receipt.  No durable receipt is present or claimed.

## Tests

`tests/test_scenario_one_formal_replay.py`:

| Test | Production seam | Evidence |
| --- | --- | --- |
| `test_manifest_and_mandated_bytes_are_fail_closed` | manifest loader | exact run/head/artifact metadata, byte counts, SHA-256, no receipt relabel |
| `test_hook_seed_evidence_replays_through_production_parser` | `HOOK_EVIDENCE_PY` extracted from `scripts/scenario-one-apfs.sh` | genuine stderr line; real zero-drift df objects; successful seed delta and tag reconciliation |
| `test_hook_seed_evidence_missing_df_still_fails_closed` | same parser | removing the genuine `before_df` object exits 3, so the success replay is not permissive |
| `test_du_kib_replays_direct_cargo_targets_shared_stream` | `du_kib` shell helper extracted from the scenario script | direct `du -sk` stdout yields `765732` KiB and receives exactly `-sk <dir>` |
| `test_install_and_uninstall_stdout_parse_with_production_extractor` | `experiment.ferun_cli.extract_json` | genuine `ferun.install/v1` and `ferun.uninstall/v1` stdout, not receipts |

The hook replay substitutes only the hosted members root
`/Users/runner/work/_temp/scenario-one/ferun-members` with a temporary root so
the production filesystem contract (recipient/donor targets, `CACHEDIR.TAG`
bytes, regular seed files, canonical Cargo home) can run on a static runner.
All df values, seed counts, modes, and hashes remain exactly as captured.

Static CI runs the suite in its own `static-script-checks.yml` step and keeps
the output as `formal-replay.txt` in the hosted-replay evidence artifact.

## Gaps resolved and remaining

- Resolved: `product.hook-evidence` — a successful genuine line with
  `before_df`/`after_df` now drives `HOOK_EVIDENCE_PY`.
- Resolved: `du -sk` shell helper — the fork cell's direct `cargo-targets-shared.txt`
  stream now drives `du_kib`.
- Not claimed: `ferun.install.receipt/v1` durable receipt success remains
  absent.  `install.stdout.json` is command output only.
- Not claimed: raw `ferun seed --json` stdout remains a gap.
- No product acceptance rule, collector, workflow capture, or production
  parser source was changed by this follow-up.

## Validation

```sh
python3 -m unittest discover -s tools/experiment/tests \
  -p 'test_scenario_one_formal_replay.py' -v
```

Result on the implementation host: 5 tests, all passed.