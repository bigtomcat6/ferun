# Focused launchd bootstrap diagnostic (PR5 seam)

This document is the exact wire contract for the diagnostic-only route. It is
**not** part of the formal A/B experiment and never starts the formal matrix.

## Why it exists

The ordinary scenario-one preflight can fail at the product's `ferun install`
launchd registration. This route preserves evidence from that failure and
replays the exact failed plist through one sequential 2x2:

| | real runner HOME | isolated HOME on APFS image |
| --- | --- | --- |
| exact failed plist | cell 01 | cell 03 |
| minimal `/usr/bin/true` plist | cell 02 | cell 04 |

The result is diagnostic evidence. It does not infer a root cause.

## Product contract consumed (PR4, never edited here)

`FERUN_LAUNCHD_DIAGNOSTICS_DIR` must be an absolute canonical, pre-created,
owner-only (`0700`) directory. For each actual bootstrap PR4 writes exactly one
fresh child:

```
<diagnostics>/attempt-<nonce>/definition.plist.bytes   # exact private bytes, mode 0600
<diagnostics>/attempt-<nonce>/bootstrap-before.txt    # lint/domain/label/owner facts
<diagnostics>/attempt-<nonce>/bootstrap-result.json   # classification/source/rc/stderr
```

Rules enforced by the harness:

- Enumerate exactly one fresh `attempt-*` child; zero or multiple children are
  refused (no stale child is guessed at).
- The exact `definition.plist.bytes` is read only from the private work
  directory and is **never copied into the upload evidence directory**.
- Only allowlisted facts from `bootstrap-before.txt` and `bootstrap-result.json`
  are published; digests and mode/uid/gid facts describe the private bytes.
  Product output, raw launchctl output and recovery state stay private, even
  if a run is stopped. Recovery refuses ambiguous state rather than booting it out.
- The actual plist must have a timer trigger and no immediate/persistent
  non-timer trigger (`RunAtLoad`, `KeepAlive`, `WatchPaths`,
  `QueueDirectories`, `StartOnMount`, `MachServices`, `Sockets`,
  `LaunchEvents`). A violating plist is refused, not bootstrapped.
- Each cell probes the exact label numerically (0 present, recognized 113
  absent, any other status or failed domain unknown) before bootstrap, uses
  the same `gui/<uid>` domain, records rc/date/mount/Owners/ancestor
  ownership, and never parses `launchctl print` text. A confirmed-absent
  target may remove only an independently owned file; a present or unknown
  target is ambiguous and is left pending with the recovery record retained
  (no bootout, unlink or detach), and pending stops every later cell.
  The active recovery record is created exclusively and never overwritten.
  Focused install/rollback must also prove the product-owned receipt,
  definition and log paths are gone before replay or detach. After a failed
  install there is no success JSON: the private attempt's exact plist binds
  the label and log paths, and any remaining product hook or config also
  blocks replay. If absence is uncertain, the recovery marker is retained.
  No sudo, no `ferun maintain`, no `kickstart`.

## Static gate (earliest dependency of both routes)

`.github/workflows/static-script-checks.yml` runs before preflight and before
the diagnostic:

- ShellCheck `--severity=error` only on `tools/experiment/scripts/*.sh`.
- PSScriptAnalyzer pinned to `1.25.0`; gate is Error severity plus
  `PSAvoidAssignmentToAutomaticVariable` only. The current PR4
  `hosted-install-windows.ps1` at the supplied `pr4_pin` must be clean. The
  immutable public `2e78b97` blob is analyzed as a negative control and must
  trip `PSAvoidAssignmentToAutomaticVariable`; it is never executed.

## Exact launch seam (later scoped Draft push; do not push from this task)

An approved push to `refs/heads/feat/v0.1-experiment-harness` on
`bigtomcat6/ferun` starts the diagnostic-only workflow at the frozen PR4 pin
`469fcc0ae59427d4ac36605ff9e4e81d8fed9656`. It does not depend on a workflow
being registered on `main`. No dispatch, repository variable, secret, or
settings change is needed. Do not dispatch the formal workflow for this test.

If ordinary preflight is separately authorized later, it uses the same
validated pin for both its static check and product build. An install failure
publishes pre-rollback facts and a targeted failure-time launchd log under
`raw/logs/install-diagnostics`; `definition.plist.bytes` is never uploaded.

## Local validation

```bash
bash -n tools/experiment/scripts/launchd-diagnostic.sh
bash -n tools/experiment/scripts/launchd-evidence.sh
shellcheck --severity=error tools/experiment/scripts/launchd-diagnostic.sh \
  tools/experiment/scripts/launchd-evidence.sh
actionlint -config-file tools/experiment/actionlint.yaml .github/workflows/experiment.yml
actionlint .github/workflows/static-script-checks.yml
actionlint .github/workflows/launchd-diagnostic.yml
python3 -m unittest tools.experiment.tests.test_launchd_diagnostic
```

Local validation never runs `ferun install`, `seed`, `maintain`, `--apply`,
`launchctl`, `hdiutil`, or a mount/clean.
