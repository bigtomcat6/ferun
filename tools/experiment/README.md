# Ferun experiment harness

Status: **Task 2 implementation, not an executed formal experiment.** This
directory contains the hosted A/B experiment harness, its local generated
smoke evidence, and the separate real-sample xcode-27 smoke path. The local
generated smoke uses a test-only Ferun stub and is never hosted real
acceptance. No formal hosted A/B run, PR, push, queue setting, or `--apply`
against a user project was performed. The formal path is gated until Task 1
is squash-merged and the user's verify-first gate is complete.

## What this measures

The harness compares two arms using the same seed, the same operation
schedule, the same five pinned worktrees, and the same physical paths:

- **Arm A** — native Cargo only.
- **Arm B** — the same Cargo operations plus Ferun `gc`/`dedupe` between
  steps and concurrently. Two dedupe processes and one build are killed only
  after the harness observes that they are still running; a process that
  already exited is recorded as **not counted**.
- A separate **dedupe-only** scenario applies `dedupe` with no source edits
  and then checks that Cargo reports zero recompiled artifacts.

The harness records exit codes, test counts, Cargo JSON freshness, wall time,
`df` samples (peak/final), audit attribution, snapshot integrity, and
filesystem/spec facts. It generates `summary.json`, `summary.md`,
`regression-repro.md`, and an artifact manifest.

## Pinned public sample

The sample is deliberately fixed in [`pins.json`](pins.json):

- Repository: `https://github.com/leptos-rs/leptos.git`
- Five historical tags: `v0.8.8` … `v0.8.12`
- Every pin contains a first-party `leptos/build.rs` and the first-party
  proc-macro crate `leptos_macro`.
- The five commits are materialized as five detached worktrees at
  `run/worktrees/wt-00` … `wt-04`.
- Leptos is middle-weight (a real workspace, not a synthetic crate) and
  commits its `Cargo.lock`, which makes offline replays reproducible.

The repository URL and all five commit hashes are verified during
preparation with `git rev-parse`; a mismatch aborts the experiment. The
`history` operation switches a worktree to the next pinned commit and the
matching `revert_history` operation returns it to its base commit.

## Schedule, paths, and initial state

`schedule.json` is generated once during preparation from `--seed`. Arm A and
Arm B load the same file and verify its SHA-256. A 20-step cycle contains:

1. edit
2. check
3. test
4. revert
5. build
6. edit
7. check
8. revert
9. history switch
10. check
11. history restore
12. build
13. edit
14. check
15. revert
16. deterministic `cargo update -p`
17. check
18. lockfile restore
19. release build
20. `cargo clean -p` plus three parallel checks

The 20-iteration profile runs one cycle; 60 runs three cycles with
deterministic worktree rotations. Both profiles contain every required
operation family.

### Separate 10-step real-sample smoke

The hosted `xcode-27` job does not use the generated stub fixture. It builds
the repository's Ferun binary and runs a separate 10-step paired subset on the
same real [`pins.json`](pins.json) sample, under an ordinary disposable
runner-temp root (no loop device, sparse image, VHDX, or provisioning step):

1. edit, 2. test, 3. revert, 4. build, 5. second-worktree edit,
6. check, 7. revert, 8. pinned-history switch, 9. history restore,
10. second build.

This smoke is explicitly not a formal shard. It records the real binary
version and hash and both arm statuses, but it does **not** attempt or certify
the formal fault minimum (two dedupe kills and one build kill), the
dependency-update/release/`clean -p`/parallel-check coverage, or dedupe-only
zero-rebuild. Its evidence says so. A generated test stub, a missing Ferun
command surface, a blocked apply, or any failed/uncertain step fails the job
closed.

The canonical state is warmed **at the final run path** with `cargo build`,
`cargo test --no-run`, and `cargo clippy` before it is snapshotted. Each arm
restores that snapshot to the same absolute `run/` path, so Cargo's
path-sensitive fingerprints and timestamps see the same state. Five Cargo
worktrees and one isolated `CARGO_HOME` are part of the snapshot.

Snapshots use native CoW when the destination filesystem supports it:

| Platform | Primitive |
|---|---|
| macOS/APFS | `clonefile(2)` via `libSystem` |
| Linux/XFS or btrfs | `FICLONE` ioctl |
| Windows/ReFS | `CopyFileW` on a ReFS block-cloning volume, additionally verified with `fsutil file queryExtentsAndRefCounts` |

The Windows probe does not accept a mere successful copy: it parses ReFS
extent refcounts and requires at least one shared cluster before reporting CoW
as supported. `copy` is used only after a probe reports no native primitive. If the probe
reports CoW but an individual clone fails, the harness raises instead of
silently copying. The snapshotter preserves nanosecond mtimes, modes,
symlinks, and hard-link groups. A structural manifest (path, size, mtime,
mode, symlink target, hard-link group) is compared after every restore.

External compile caches are isolated: `CARGO_HOME` is below the experiment
root; `RUSTC_WRAPPER`, `SCCACHE_*`, `CARGO_TARGET_DIR`, and ambient wrapper
variables are removed. `CARGO_INCREMENTAL=0`, fixed jobs, `CARGO_NET_OFFLINE`
for arms, and `--locked` Cargo commands are used. The real rustc/cargo/git,
OS, CPU/memory, and filesystem facts are captured in `specs/`.

### Deterministic `cargo update -p`

During preparation, the harness reads the pinned lockfile and chooses an
eligible package (`libc` for the current Leptos sample), tries previous patch
versions in a fixed order, runs a dry run, applies the exact `--precise`
version to warm the crate cache, restores the lockfile, and verifies that the
same offline update command will succeed later. The exact spec/version and
lockfile hashes are stored in `schedule.json`; both arms replay that command.
The lockfile is restored by `revert_update`.

## Arms, maintenance, and fault evidence

Arm B runs `gc --apply` and `dedupe --apply` after every step (between
steps), plus a background maintenance thread alternating `gc` and `dedupe`
concurrently with the Cargo schedule. Every invocation gets its own audit
file, so concurrent records cannot be attributed to the wrong operation.

Fault injection is driven by schedule candidates, not ad-hoc timing:

- **Dedupe kill** — at a concurrent-dedupe candidate, Arm B starts
  `dedupe --apply` against its own independently materialized warm fixture,
  never the measured A/B worktrees. On macOS the first cheap staged-marker
  sighting freezes the exact unreaped child PID, revalidates the staged
  transaction identity and bytes while stopped, and only then sends the real
  process-tree `SIGKILL`. A lost checkpoint resumes and re-arms under a
  bounded attempt/time budget, and cleanup or late kills are never counted.
  The harness samples liveness immediately before the signal and records the
  result. It retries later candidates until two kills are verified; a kill of
  an exited process is never counted. On Linux x86_64 XFS one unprivileged
  own-child `PTRACE_SYSCALL`/`PTRACE_GET_SYSCALL_INFO` witness observes live
  `FIDEDUPERANGE` ioctls, proves one whole-file audited completion and a
  distinct later syscall entry, then sends the real `SIGKILL`; chunks are not
  counted as operations, and only a native ptrace permission/availability
  errno is a blocked gate, not a retry. A lost child or ownership/ABI failure
  remains a hard evidence failure.
  The final measured `df` sample is taken after measured maintenance stops and
  before the fixture's private Cargo home, worktrees, or warm snapshot are
  allocated. Calibration records separate before/after disk diagnostics and
  reclaims its owned tree only after confirmed process shutdown. If shutdown
  is unproven, the harness retains the tree and refuses another restore.
  Calibration Cargo logs are written directly off-volume and bundled.
- **Build kill** — at the same build/release candidate index, both arms
  start the build and kill it after observed activity. Both arms use the
  same candidate order; the landed step indices are recorded. Measured Cargo
  stderr carries the fingerprint trace to the off-volume artifact staging
  sibling when that existing artifact root is configured, for both arms; JSON
  stdout and the metric definition are unchanged.

Audit records are validated strictly against the provisional
`ferun.audit/v1` contract:

- unknown schema/action/status, missing bytes/path, records outside the
  invocation window, or missing error/reason fields are `uncertain`;
- a successful removal must actually be absent from disk;
- a successful dedupe clone must have a source, identical size and SHA-256,
  and both endpoints must exist;
- every non-plan report item must have a matching audit record.

The harness never turns an uncertain result into success. A failed or
uncertain audit makes the summary status `uncertain` or `failed`.

### Dedupe-only zero-rebuild evidence

`run_dedupe_only` restores the canonical snapshot, runs a baseline Cargo JSON
build on each worktree, applies `dedupe` only, then runs the same build again.
The evidence records `fresh_artifacts`, `compiled_artifacts`, build-script
execution, exit codes, and the audit validation. Any compiled artifact after
the dedupe pass is a zero-rebuild failure.

## Metrics and reports

- `summary.json` — `ferun.experiment/v1`, including pins, seed, profile,
  schedule hash, snapshot method/digest, arm metrics, paired A/B ratios,
  fault evidence, dedupe-only evidence, audit uncertainty, regressions, and
  blockers. The short smoke carries `schedule_profile: smoke`,
  `faults_certified: false`, and its uncertified cells.
- `summary.md` — human summary, including the literal matrix and blockers.
- `regression-repro.md` / `repro.md` — exact seed, schedule hash, pin table,
  commands, evidence roots, and repro steps.
- `artifact/artifact-manifest.json` — SHA-256 and size for every packaged
  file. Logs are included as bounded tails so the artifact stays manageable.
- Cargo observations are self-contained (`cargo_messages` summaries plus
  raw JSONL paths) because the Ferun report schema is still provisional.

### Per-invocation evidence (short regression and formal Unix cells)

`FERUN_INVOCATION_EVIDENCE_ROOT` enables a one-record-per-invocation ledger
for every real `gc`/`dedupe` process. The short regression and the formal Unix
cell set it to `$RUNNER_TEMP/ferun-invocation-evidence`, which is outside the
measured APFS or loop-volume fixture; the short regression uploads it as its
own artifact with `if: always()`. The harness refuses a root that is inside
(or contains) the measured tree or that shares its device, so the writer
cannot inflate the measured volume. The formal Linux witness requires this
off-volume root for its dedicated fault evidence directory.

Each record has a unique ID and carries the seed, platform label, arm, repeat,
step, call-site (`maintenance-between`, `maintenance-background`,
`concurrent-dedupe`, or `dedupe-only`), command, full argv, process exit/kill
and termination evidence, the parsed `ferun.report/v1` object (or `null` for a
malformed report), Ferun's own structured `refusal` object when present
(never inferred), byte-exact stdout/stderr, and the observed audit file
identity plus the actual retained `[offset, length)` JSONL slice
(`audit/<invocation>.jsonl`) with its SHA-256 and path-reuse/overlap/no-op
flags. When the evidence session is usable, the process stdout/stderr are
spooled directly into unique files under the evidence root; the measured
APFS/loop volume is not used as a temporary stream location. An audit slice is
attributed only when the open fd's
device/inode matches both recorded snapshots. Overlapping slices, replacements,
short reads, and live-validation/retained-byte mismatches are marked
`uncertain` rather than guessed.

Only after live validation does the ledger write audit evidence. It records
the exact input read to EOF with its source fd identity and byte bounds,
retaining it separately if it differs from the observed slice. These records
are diagnostic only and do not change audit validation or experiment gates.
If the session cannot start, free space falls below the 64 MiB reserve, or
a stream file cannot be opened, the harness reads stdout in memory for its
report and discards stderr rather than writing streams on the measured
volume. The evidence is explicitly incomplete. The session summary tracks
incomplete invocation IDs, including reservations without a process outcome,
separately from the experiment verdict.

The hosted `all` command also writes the artifact bundle directly to
`FERUN_EXPERIMENT_ARTIFACT_ROOT` (the workflow sets
`$RUNNER_TEMP/ferun-evidence/artifact`). The harness rejects an explicit bundle
inside the measured tree or on the measured device before creating it, and
publishes a `bundle-status.json` plus any already-written results/logs when the
run fails before a summary exists. If standalone `prepare` fails before `all`
can publish, always-run staging packages the partial results/logs at the same
off-volume destination. Leaving the variable unset preserves the
legacy in-root `artifact/` location for uninstrumented callers.

The report schema is not final. The audit contract is pinned to
`ferun.audit/v1`; the report reader only insists on the fields the experiment
needs and reports a mismatch rather than guessing. The user should pin the
final audit/report contract before a formal run.

## Matrix interpretation

The approved budget is encoded literally in
`.github/workflows/experiment.yml`:

| Platform | Filesystem | Budget |
|---|---|---:|
| `macos-26-intel` | APFS | 60 steps x 1 repeat for base, base+1, base+2 |
| `ubuntu-latest` | XFS loop volume | 60 steps x 1 repeat for base, base+1, base+2 |
| `macos-26` (arm64) | APFS | 20 steps x 1 repeat (base seed) |
| `windows-latest` | ReFS VHDX/Dev Drive | 20 steps x 1 repeat (base seed, blocked) |
| `ubuntu-latest` | btrfs loop volume | 20 steps x 1 repeat (base seed) |
| `xcode-27` (macOS 27 arm64) | runner-temp APFS | separate 10-step paired real-sample smoke; not aggregated |

The workflow expands one base seed into three **distinct** schedules
(`base`, `base+1`, `base+2`) and runs one repeat per schedule for the full
cells. That is why the table says `60 x 1` per seed rather than `60 x 3`
vacuous repeats. The formal minimum remains 20/60 steps and three distinct
seeds; the short xcode smoke never enters that aggregate.

The workflow is manual (`workflow_dispatch`) for formal/regression runs and
uses pinned action SHAs, no secrets, no `pull_request_target`, and no push
trigger. It also has a path-filtered `pull_request` short regression for
changes to `src/gc.rs`, `src/dedupe.rs`, `src/*/*.rs`, the experiment
workflow, or the experiment harness; that PR path runs three 20 x 1 mini cells
and never the full matrix. It provisions Linux loop volumes and a Windows ReFS
VHDX with `tools/experiment/scripts/`.

The regression Linux XFS loop is sized at 32 GiB (the formal cells keep their
separate 10 GiB budget). Run 48065215834 exhausted the previous 8 GiB loop
during the five-worktree warm snapshot while the host still had ~87 GiB free.
The provision script now proves the mounted capacity is at least 95% of the
requested image size before the harness starts, so a silently smaller volume
cannot pass.
`xcode-27` is optional, explicitly selected, and separate from the default
matrix; it uses the ordinary runner-temp root, not a provisioned volume.

### Core-change / PR path

The `regression` dispatch mode remains available for manual validation. It is
intentionally limited to three short platforms: `macos-26-intel` (APFS),
`ubuntu-latest` (XFS), and `windows-latest` (ReFS). The same three cells run
automatically on the path-filtered `pull_request` trigger. Each runs 20
iterations x 1 repeat. The full matrix is not a PR gate, and the xcode smoke
is not a PR gate either. Windows `--apply` remains blocked by design: the
Windows job executes the native refusal on an inert ReFS fixture, requires the
exact exit status/reason and no side effects, snapshots the actual
LocalAppData `ferun/audit.jsonl` known-folder path to prove it is unchanged,
and marks the paired space experiment NOT RUN. The PR aggregate surfaces that
explicit blocked status (without a Windows pass); the formal Windows job
uploads its evidence and artifact and then fails closed after that upload,
while formal dispatch stays strictly blocked because the paired experiment
was not run.

The runnable Unix short cells also install an ephemeral Rust 1.91.1 toolchain
(`minimal` plus `clippy`) and pass its absolute `cargo`, matching `rustc`, and
`cargo-clippy` only to the fixture `prepare`/`all` subprocesses. The product
`ferun` binary is still built by the runner's ambient Cargo first; the pin
does not touch the product build, the repository toolchain, or Cargo config.
The fixture runs with `--require-cargo-version 1.91.1` and
`--require-legacy-initial-locks`: the harness re-reads the effective toolchain
versions and proves every initial `target/debug` profile carries only the
legacy `.cargo-lock`, with no `.cargo-build-lock`, `.cargo-target-lock`, or
`.cargo-artifact-lock`. That keeps the short regression on the same positive
legacy era as the native fixture tests instead of asking v0.1 to mutate an
unsupported three-lock layout. The effective versions and per-worktree lock
inventory are published in `summary.json`, `summary.md`, and the regression
artifact. The Windows cell keeps its exact native refusal / `NOT RUN` path and
does not install or use this pin. Rust 1.91.1 compatibility with the pinned
Leptos sample is pending a hosted run; this change does not switch the product
toolchain.

## Local smoke

```bash
python3 -m unittest discover -s tools/experiment/tests -v
python3 tools/experiment/run.py smoke \
  --work-dir "${TMPDIR:-/tmp}/ferun-experiment-smoke"
# On an already prepared root, the standalone evidence command is:
python3 tools/experiment/run.py dedupe-only --root <root> --ferun-bin <ferun>
# Hosted xcode-27 real-sample smoke (requires the built Ferun binary):
FERUN_EXPERIMENT_APPLY=1 python3 tools/experiment/run.py smoke-sample \
  --root "$RUNNER_TEMP/ferun-xcode-smoke" \
  --pins tools/experiment/pins.json \
  --ferun-bin target/release/ferun \
  --allow-apply
```

The generated smoke fixture contains a real five-commit Cargo workspace with a
`build.rs`, a real proc-macro crate, a test, and a clearly marked
`stub-ferun.py` test double. The stub emits the provisional report/audit
shapes so the harness can exercise schedule, CoW snapshots, audit attribution,
fault injection, and zero-rebuild checks. It does not modify the repository,
and it is not evidence for real Ferun behavior or hosted acceptance.

The stub only runs against the generated temporary tree. It is never copied
into a user project and is not the xcode-27 smoke.

The hosted xcode-27 smoke path is the separate `smoke-sample` command. It
requires the public HTTPS pins and a real built binary; it refuses generated
pins or a stub before cloning or applying anything:

## Hosted usage (after the gate)

Prerequisites:

1. Task 1 is squash-merged into `main`.
2. The user has completed the verify-first gate and confirmed the CLI,
   report, and audit contracts.
3. The workflow is dispatched with `mode=formal` and
   `confirm=run-ferun-formal-experiment`.

The workflow checks out the repository, captures runner specs as its first
harness step, provisions the requested filesystem, builds
`target/release/ferun`, and runs:

```bash
# macOS/Linux shell form; one shard per distinct seed, repeats fixed at 1.
python3 tools/experiment/run.py prepare \
  --root "$FERUN_EXPERIMENT_ROOT/experiment" \
  --pins tools/experiment/pins.json \
  --seed 20261203 --iterations 60 --repeats 1 --mode formal
FERUN_EXPERIMENT_APPLY=1 python3 tools/experiment/run.py all \
  --root "$FERUN_EXPERIMENT_ROOT/experiment" \
  --ferun-bin "$FERUN_BIN" --mode formal --allow-apply
```

`--apply` requires both `--allow-apply` and `FERUN_EXPERIMENT_APPLY=1` in
formal and smoke modes. The harness refuses an apply if either is missing.
All roots are
absolute paths under the generated experiment root; no user project,
`~/.cargo/config.toml`, shell profile, or user setting is changed.

## Honest blockers and limitations

- **Task 1 is not merged.** The current branch's `ferun` binary still lacks
  the `du`/`gc`/`dedupe` commands; formal hosted execution is intentionally
  blocked. The harness fits the provisional interface documented in Task 1's
  test wrapper.
- **No hosted real-Ferun smoke has been executed.** The local evidence is the
  generated-stub smoke, the real pinned Leptos preparation/Arm A and
  protocol-stub Arm B/dedupe-only runs, plus unit tests; see
  [LOCAL-VALIDATION.md](LOCAL-VALIDATION.md). The xcode-27 job is now a
  real-pinned, real-built-Ferun 10-step paired smoke, but its hosted
  execution, macOS 27 arm64 behavior, and runner disk headroom remain
  unobserved until dispatch. The generated-stub smoke cannot count as hosted
  acceptance.
- **xcode-27 smoke is deliberately not formal.** It certifies neither the
  two-dedupe/one-build formal fault minimum nor dedupe-only zero-rebuild,
  dependency update, release, `clean -p`, or parallel-check coverage. It
  fails closed on a missing command surface, blocked apply, failed step, or
  uncertain audit, and its evidence labels the omissions.
- **Report schema TBD.** Audit parsing is strict; report parsing is
  deliberately minimal and will fail loudly if the final schema changes.
- **Windows block cloning** requires a ReFS Dev Drive and a Windows build
  where `CopyFileW` performs block cloning (Windows 11 24H2/Server 2025
  generation). The provisioning script fails rather than falling back to
  NTFS.
- **Linux loop mounts** require passwordless sudo and loop devices; the
  standard hosted runner has them, but this is not yet observed.
- **14 GB runner disk / 10 GB images:** the 60-step, three-seed jobs can be
  disk- or time-intensive. The workflow uses manual dispatch and explicit
  timeouts; any failure is evidence, not something to paper over.
- **Page-cache order bias:** A/B order is seed-derived and alternates where
  more than one repeat exists, but the host page cache cannot be purged
  without elevated host control. The summary reports order and timing; it
  does not claim a cache-purged cold measurement.
- **Short-regression fixture pin is pending hosted verification.** The
  runnable Unix short cells are wired to Rust 1.91.1 (Cargo/rustc/clippy) and
  require a legacy-only initial `.cargo-lock` inventory. The exact version is
  asserted before the fixture runs, but the end-to-end 1.91.1 build of the
  pinned Leptos sample has not been observed on a hosted runner yet. The
  product binary continues to use the runner's ambient Cargo.
- **No real `--apply` locally.** The local generated smoke uses a stub and
  temporary directories. Real mutations are only performed inside the
  ephemeral experiment worktrees on a hosted runner (formal or the separate
  xcode-27 smoke), never against a user project.

## Files

```
tools/experiment/
  run.py                     CLI entry point
  pins.json                  fixed public repo + five pinned commits
  experiment/                harness modules
    spec.py                  runner/filesystem/toolchain facts
    repos.py                 pin verification, worktrees, update planning
    materialize.py           CoW snapshots, mtime/link preservation
    schedule.py              deterministic operation/fault schedule
    cargo.py                 Cargo commands, JSON freshness, test counts
    fixture_protocol.py      fixture toolchain + initial legacy-lock evidence
    ferun_cli.py             provisional Ferun CLI/report wrapper
    audit.py                 strict ferun.audit/v1 attribution
    arms.py                  prepare, A/B execution, maintenance, faults
    report.py                summary/artifact/regression reports
    smoke.py                 generated temporary smoke fixture (test stub only)
    smoke_sample.py          real pinned 10-step paired hosted smoke
  scripts/
    provision-linux.sh       XFS/btrfs loop volume
    provision-macos.sh       APFS sparse image
    provision-windows.ps1    ReFS VHDX/Dev Drive
  tests/                     stdlib unittest coverage
```

Only `tools/experiment/` and `.github/workflows/experiment.yml` are changed
by this work; the Ferun crate and Task 1 verification workflow are not
modified.
