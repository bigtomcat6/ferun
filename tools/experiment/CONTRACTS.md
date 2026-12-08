# Provisional CLI, report, and audit contracts

This file records the contracts the experiment harness consumes. They fit the
Task 1 CLI surface and are deliberately pinned here so a schema change fails
loudly instead of producing a silent, unattributed result. The final report
schema remains TBD with the user; only the audit contract is validated
strictly today.

## CLI

```text
ferun {du,gc,dedupe} [PATH ...] [--json] [--config FILE]
ferun {gc,dedupe} [PATH ...] [--json] [--config FILE] --apply --audit FILE
```

- `--json` writes one report object to stdout.
- `--config` is TOML with at least `idle_days` and `stale_days` (both integer
  days). The harness writes `idle_days = 0`, `stale_days = 30`,
  `min_file_size = "16KiB"` in the generated experiment root.
- `--audit FILE` is required for a mutation. The harness passes a unique file
  per invocation so concurrent maintenance cannot interleave attribution.
- The harness never invokes `du` with `--apply`.
- Formal mutation requires both `--allow-apply` and
  `FERUN_EXPERIMENT_APPLY=1`.

## Report (`ferun.report/v1`, provisional)

The harness requires a JSON object with:

| Field | Validation |
|---|---|
| `schema` | exactly `ferun.report/v1` |
| `command` | `du`, `gc`, or `dedupe`, matching the invocation |
| `generated_at_unix_ms` | integer inside the invocation window (±5 s) |
| `complete` | `true` |
| `status` | `dry-run`/`ok` for report-only; `applied`/`ok` for apply |
| `items[].path`, `items[].status` | used only to cross-check applied audit records |

Additional Task 1 fields (`totals`, `layouts`, `recoverable`, `errors`,
`audit_path`, and so on) are retained in the raw report but are not required
by this revision. A report schema mismatch or a non-complete status is
recorded as uncertain and fails strict validation.

## Audit (`ferun.audit/v1`)

One JSON object per line. Minimum fields used by the validator:

```json
{"schema":"ferun.audit/v1","ts_unix_ms":0,"command":"gc","action":"evict-unit",
 "status":"ok","path":"/abs/path","bytes":123,"reason":"...","error":null,
 "source":null,"unit":null}
```

| Field | Rule |
|---|---|
| `schema` | exactly `ferun.audit/v1` |
| `ts_unix_ms` | integer, inside the invoking process window (±5 s) |
| `command` | matches the invocation (`gc`/`dedupe`) |
| `action` | `evict-unit`, `evict-incremental`, `remove-loose-object`, `cleanup-quarantine`, or `dedupe-clone` |
| `status` | `ok`, `failed`, or `skipped` |
| `path` | non-empty absolute path |
| `bytes` | non-negative integer |
| `reason` | required for `skipped` |
| `error` | required for `failed` |
| `source` | required for successful `dedupe-clone` |

Filesystem checks:

- successful `evict-*`, `remove-loose-object`, and `cleanup-quarantine`
  records must point at a path that no longer exists;
- successful `dedupe-clone` records must have a source, and both endpoints
  must exist with equal size and equal SHA-256;
- any invalid JSON line, unknown schema/action/status, out-of-window record,
  missing required field, or missing cross-checked report item is reported as
  `uncertain`, never silently accepted.

## Snapshot evidence

`ferun.experiment.snapshot/v1` records the CoW method, probe result
(including Windows `fsutil` extent-refcount verification), counts,
and per-entry path/kind/size/mtime/mode/link-group/method. A separate
structural manifest hashes path, size, mtime, mode, symlink target, and
hard-link group for restore verification. The snapshot copy and restore use
the same absolute run path so Cargo fingerprints are comparable.

## Experiment reports

`ferun.experiment/v1` is the harness-owned summary. It embeds pinned inputs,
runner specs, update plans, per-arm step results, Cargo artifact observations,
test counts, audit totals, fault evidence, `df` samples, dedupe-only
zero-rebuild evidence, and regression candidates. It is self-contained enough
to inspect without the TBD Ferun report schema.

`ferun.experiment.artifact/v1` lists every packaged file with size and SHA-256.

## Short-regression fixture toolchain

The runnable Unix short-regression cells only mutate legacy-lock fixture
targets. They pass an explicit absolute Cargo with a matching `RUSTC` and
`cargo-clippy` to both `prepare` and `all`, and prepare with
`--require-cargo-version 1.91.1 --require-legacy-initial-locks`.

`ferun.experiment.fixture-toolchain/v1` records the effective absolute Cargo
path and SHA-256, the explicit rustc path/source, the resolved cargo-clippy
path, and the actual `cargo --version`, `rustc --version --verbose`, and
`cargo clippy --version` output. The harness fails unless Cargo and rustc are
exactly `1.91.1`, cargo-clippy is exactly `0.1.91`, all three are in the same
explicit toolchain directory, and rustc came from `RUSTC`.

`ferun.experiment.initial-lock-protocol/v1` records every initial worktree
target profile and its Cargo locks. The harness fails unless each recorded
profile has the legacy `.cargo-lock` and no transitional companion lock
(`.cargo-build-lock`, `.cargo-target-lock`, or `.cargo-artifact-lock`). This
is a fixture precondition only; it does not relax the product's report-only
three-lock refusal or any filesystem/APFS gate. Both evidence objects are
embedded in `ferun.experiment/v1` and copied into the regression artifact.

## Hosted Windows expected refusal (`ferun.experiment.windows-refusal/v1`)

The Windows short regression and Windows formal cell never claim a paired
space pass. The built task-1 CLI is executed against a valid but inert tagged
ReFS target for both `gc --apply` and `dedupe --apply`. The harness requires
exit code `2`, empty stdout, the exact native stderr reason, no audit/state
creation, and a byte-identical fixture tree after each invocation. Acceptance
compares the raw stdout/stderr byte streams before any decode; the raw bytes
and per-command records are persisted under a runner-temp diagnostics
directory, including partial bytes on timeout or an unexpected result (a
missing structured reason stays `null`). The harness also snapshots the actual
`LocalAppData\ferun\audit.jsonl` path resolved from the Windows known folder
(the product ignores `FERUN_STATE_DIR`/`XDG_STATE_HOME` there) and requires
that path's existence and bytes to be unchanged. If no strict blocker can be
produced, `shard.json` is still published with `status: failed` for the upload
step; the aggregate never accepts that as a pass. The resulting `shard.json`
blocker carries that `native_refusal` evidence and a
top-level `paired_space_experiment` object with `status: not_run`,
`supported: false`, and `metrics: []`. The aggregate accepts only that exact
Windows refusal as an explicit blocker; any missing/mismatched evidence,
unexpected runnable Windows summary, or non-Windows blocker fails. The PR
regression may pass its assertion while still reporting the aggregate status
as `blocked`; formal dispatch remains strictly blocked.

## Hosted short smoke (`ferun.experiment.smoke-sample/v1`)

The optional xcode-27 smoke writes a separate evidence object under the
disposable work root. It is exactly 10 paired steps on the real public
`pins.json` sample with a real built Ferun binary; it is not a formal shard
and is never merged by `merge-artifacts`. The object records the binary
version/hash, both arm statuses and step counts, and explicit
`formal_aggregate: false`, `formal_acceptance: false` and
`faults_certified: false`. A generated/test-only stub, generated pins, a
missing `du`/`gc`/`dedupe` surface, a blocked apply, or any failed/uncertain
step is a non-zero, fail-closed result rather than a hosted pass.
