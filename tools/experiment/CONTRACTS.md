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

## Native fault cells and Cargo fingerprint evidence

Native dedupe-kill cells run only against an independently materialized warm
fixture under the experiment root (`fault-fixture/run`), restored from its own
CoW `snapshot-warm` for every attempt. The measured A/B worktrees are never
planned against, warmed, or built by a fault cell. The fixture warms the debug
profile at its stable path once, then every attempt proves a zero-rebuild
baseline, the frozen staged-clone checkpoint, unchanged destinations, and a
same-worktree/command/profile zero-rebuild recovery.

On macOS the fault cell freezes the exact unreaped child PID on a cheap marker
sighting, revalidates the transaction identity and staged bytes while stopped,
and only then sends the real `SIGKILL`. A lost verification resumes with
`SIGCONT` and re-arms for the next marker under a bounded attempt/time budget;
cleanup or late kills never count. The recorded `freeze.verification` field
distinguishes a performed check from one that was not performed.

On Linux x86_64 XFS the same isolated fixture is mutated by one exact absolute
Ferun `dedupe --apply --audit <path>` child. The harness forks that child
itself, makes it `PTRACE_TRACEME` and the sole traced process, and uses
`PTRACE_SYSCALL` plus `PTRACE_GET_SYSCALL_INFO` to observe the live
`FIDEDUPERANGE` ioctl (`0xc0189436`). It continues until at least one planned
pair has completed every planned byte across one or more successful
`FIDEDUPERANGE` chunks, then stops a distinct later planned pair at syscall
**entry** and sends a real `SIGKILL`. A chunk is not an operation: the fault
cell requires exactly one audited `dedupe-clone` `ok` whole-file record for
each completed pair, no record for an uncompleted or unknown pair, and no
duplicate or failed record. Completed endpoints must retain their plan
identity and hash, every other planned source/destination must be byte-exact
before and after, the owning fixture Cargo locks must be observed held by the
traced child and be reacquirable after it is reaped, and the same Cargo
workload/profile on the same worktree must prove a zero-rebuild baseline and
recovery. Witness stdout, stderr, audit bytes, and report live in the unique
off-measurement evidence directory; the audit file itself is on the same
independent device. The harness verifies the evidence device and containment
again after the witness returns.

The Linux witness is limited to unprivileged x86_64 XFS, its own direct child,
one destination range per `FIDEDUPERANGE` request, and the plan order returned
by the product's read-only dry run. It never attaches to a foreign process,
never elevates, and never retries to pass. A native `PTRACE_TRACEME`/ptrace
permission or availability failure (`EPERM`, `EACCES`, or `ENOSYS`) is reported
as an explicit blocked gate with the kernel errno, separate from ordinary
audit/ioctl/build failures; the blocked cell keeps that errno and never becomes
a pass. A lost child (`ECHILD`/`ESRCH`), ownership failure, invalid syscall
ABI, or test failure remains a hard fault-evidence failure, not a permission
gate. The ordinary scheduled overlap, build-kill cell,
dedupe-only comparison, and Windows NOT RUN behavior are unchanged.

Both measured arms write the scheduled Cargo stderr with
`CARGO_LOG=cargo::core::compiler::fingerprint=info` directly to the existing
off-volume artifact staging sibling (`<artifact-root>-cargo-fingerprint`); the
files are copied into the artifact bundle after the bundle directory is
prepared. Cargo's JSON stdout, the command series, and the
fresh/compiled metric definition are unchanged.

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
