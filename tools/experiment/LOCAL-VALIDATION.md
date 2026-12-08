# Local validation evidence — 2026-12-03

This is local evidence only. **No formal hosted A/B run was performed.** The
real Ferun CLI is not implemented in this branch (Task 1 is not
squash-merged), so Arm B and the dedupe-only scenario below intentionally use
the generated test-only `stub-ferun.py` that ships inside the smoke harness.
The stub writes the provisional `ferun.audit/v1`/`ferun.report/v1` shapes; it
does not perform physical dedupe. Arm A is a real native Cargo run.

> **Follow-up note (2026-12-03):** the test count and schedule wording below
> describe the original local run. A later Task 2 follow-up added a separate
> xcode-27 real-pinned 10-step paired smoke path and additional safety/unit
> tests. The sanitized evidence JSON in `evidence/` was not changed. That new
> hosted path has not been executed; the local stub evidence below is not
> hosted real acceptance.

All paths below were generated under the approved temporary directory. No user
project, Cargo configuration, shell profile, or settings were changed.

## Commands run

```bash
python3 -m unittest discover -s tools/experiment/tests -v
python3 tools/experiment/run.py smoke \
  --work-dir "$TMPDIR/opencode/ferun-experiment-smoke-<...>"
python3 tools/experiment/run.py prepare \
  --root "$TMPDIR/ferun-real-prep-01" \
  --pins tools/experiment/pins.json \
  --seed 20261203 --iterations 20 --repeats 1 --mode local --allow-missing-updates
python3 tools/experiment/run.py run-arm \
  --root "$TMPDIR/ferun-real-prep-01" --arm a --repeat 0
python3 tools/experiment/run.py run-arm \
  --root "$TMPDIR/ferun-real-prep-01" --arm b --repeat 0 \
  --ferun-bin "$TMPDIR/opencode/ferun-experiment-smoke-<...>/stub-ferun.py" \
  --allow-apply
python3 tools/experiment/run.py dedupe-only \
  --root "$TMPDIR/ferun-real-prep-01" \
  --ferun-bin "$TMPDIR/opencode/ferun-experiment-smoke-<...>/stub-ferun.py" \
  --allow-apply
python3 tools/experiment/run.py summarize --root "$TMPDIR/ferun-real-prep-01"
bash -n tools/experiment/scripts/provision-linux.sh
bash -n tools/experiment/scripts/provision-macos.sh
shellcheck tools/experiment/scripts/provision-linux.sh \
  tools/experiment/scripts/provision-macos.sh
```

## Results

### Python tests

- `Ran 15 tests ... OK`
- Coverage: deterministic schedule and full operation coverage, snapshot
  mtime/mode/symlink/hard-link preservation, CoW probe, audit attribution
  (valid clone, content mismatch, unknown schema, out-of-window,
  report/audit mismatch), Cargo JSON/test/update output parsing, and hardlink
  accounting.

### Generated smoke experiment

- Status: `ok`
- Real generated Cargo workspace with five commits, a real `build.rs`, a real
  proc-macro crate, and a real test.
- Arm A: 20 steps; build kill landed on step 5.
- Arm B: 20 steps; two dedupe kills landed on steps 5 and 7; build kill landed
  on step 5; 40 between-step maintenance invocations and 5 concurrent
  maintenance invocations.
- Dedupe-only zero-rebuild: all five worktrees reported
  `compiled_artifacts = 0` with fresh Cargo JSON.
- Audit attribution: no uncertain records.
- Artifact manifest produced (bounded logs + complete audit JSONL).

### Real pinned Leptos preparation (local, no formal run)

- Repository: `leptos-rs/leptos`; pins `v0.8.8` … `v0.8.12`.
- `initial warm build/test --no-run/clippy` completed on all five worktrees.
- Snapshot method: `clonefile` (APFS).
- Snapshot size: 67,755 structural entries / 5,592,954,459 logical file
  bytes. APFS CoW sharing kept the duplicate snapshot cheap.
- Deterministic `cargo update -p` plans resolved for every worktree:
  - wt-00..02: `libc 0.2.175 -> 0.2.174`
  - wt-03..04: `libc 0.2.176 -> 0.2.175`
- Replaying the same seed/update plans produced the same schedule SHA-256
  (`52bf71a8…`) and the recorded schedule hash verified on load.

### Real pinned Leptos Arm A

- Status: `ok`; 20 steps; ~63 s step wall.
- Build kill verified alive at step 5.
- `cargo update -p libc@0.2.175 --precise 0.2.174 --offline` applied and
  changed exactly `libc`.
- History switch/restore, release, `cargo clean -p`, and three parallel checks
  all exited zero; 10 tests passed.
- Staged snapshot restored at the same absolute path with structural
  equality.

### Real pinned Leptos Arm B (test-only Ferun stub)

- Status: `ok`; 20 steps; ~58 s step wall plus ~18 s maintenance overhead.
- Two dedupe kills verified alive (steps 5 and 7); build kill verified alive
  (step 5), matched to Arm A's candidate order (both arms landed step 5).
- 40 between-step `gc`/`dedupe` invocations and 14 concurrent maintenance
  invocations; 59 audit records attributed (32 dedupe-clone, 27 evict-unit), 0
  uncertain.
- Arm A had no dedupe kills by construction; that is not a failure.
- A single local repeat produced timing-candidate deltas (release/clean-parallel),
  which is expected page-cache/noise behavior at N=1. The formal matrix uses
  three repeats on the primary cells and reports medians/P95 rather than using
  a single local run as a performance claim.

### Dedupe-only evidence on the real pinned worktrees

- Status: `ok`; `all_zero_rebuild = true`.
- Each of the five worktrees reported `compiled_artifacts = 0` after the
  dedupe-only pass (226/226/229/228/226 fresh artifacts respectively).
- Audit record for the stub dedupe pass validated.

## Final validation commands (post-cleanup)

```bash
python3 -m py_compile tools/experiment/run.py tools/experiment/experiment/*.py tools/experiment/tests/*.py
pyflakes tools/experiment
python3 -m unittest discover -s tools/experiment/tests -v
python3 tools/experiment/run.py smoke --work-dir "$TMPDIR/ferun-smoke-<...>"
python3 -c 'import yaml; yaml.safe_load(open(".github/workflows/experiment.yml"))'
bash -n tools/experiment/scripts/provision-linux.sh
bash -n tools/experiment/scripts/provision-macos.sh
shellcheck tools/experiment/scripts/provision-linux.sh tools/experiment/scripts/provision-macos.sh
```

Results: `15 tests OK`, `pyflakes` clean, smoke `ok`, workflow YAML parses,
both shell scripts pass `bash -n` and `shellcheck`.

## Sanitized evidence file

`tools/experiment/evidence/local-leptos-20x1.json` is a sanitized extract of
the final local run (no raw logs, no absolute temporary paths). The `df` sample
path is recorded as `<redacted>`; no workstation-specific root is retained. It
captures the arm statuses, timings, test/artifact counts, exit codes, audit
totals, fault evidence, DF samples, schedule hash, snapshot digest and
dedupe-only result. Raw evidence remains under the generated temporary
directory and is not committed.

## Honest gaps

- Arm B and dedupe-only evidence above are **protocol/plumbing evidence with a
  test double**, not evidence that real Ferun dedupe preserves Cargo state.
- The real Task 1 binary, its final CLI help, its report schema, and its audit
  output are not available on this branch. Formal A/B is blocked until Task 1
  is squash-merged and the user's verify-first gate completes.
- Linux loop/XFS/btrfs provisioning, Windows ReFS VHDX provisioning, hosted
  labels, macOS arm64/intel fleet behavior, and runner disk headroom were not
  executed locally.
- Shell syntax for both Unix provisioning scripts was checked with `bash -n`
  and `shellcheck` (clean locally). PowerShell was not executed locally; the
  workflow/script is unvalidated on Windows until hosted dispatch.
- The historical 60x3 interpretation above is superseded by the current
  formal budget: 60 schedule iterations x 1 repeat for each of three distinct
  seeds (base, base+1, base+2), and 20 x 1 for the secondary cells. The
  xcode-27 real-sample smoke is a separate 10-step pair and is not part of
  that formal budget.
