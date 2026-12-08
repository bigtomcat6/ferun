# Authentic signal samples from run 47978735621

`manifest.json` and `raw/` are exact copies of the public GitHub Actions
artifact `ferun-signal-samples-47978735621-1` from `experiment-capture` run
`47978735621` attempt 1, job `capture-signals`, head
`c006a71c0e4fd9387cde4425b650e5615f3674df`, `macos-26-intel` x86_64, macOS
26.6.1 / 25G76.  The files are not hand-written, normalized, or edited.

This run captured the corrected collector from `c006a71`, so all three samples
met their declared expectations and the manifest is honestly `complete`/`ok`.
It is the first artifact that actually contains the `mdutil.usage_no_argv`
streams; run `47977579704` only planned that probe.

## Scope: usage-only, not a normal-path non-zero

The `mdutil.usage_no_argv` sample is **usage-only**.  It runs `/usr/bin/mdutil`
with no argv, which is a deliberate usage error: exit status `64`, the full
usage text on stdout, and empty stderr.  It exercises the non-zero status
branch of `mdutil_reports_disabled`, and nothing more.  It is *not* a normal
`mdutil -s path` invocation and must not be read as evidence that a normal-path
status check fails.

A normal `mdutil -s <missing path>` still exits zero.  The sibling
`mdutil.missing_path` sample proves it: status `0` with
``Error: invalid path `...'.`` on stdout.  No normal-path non-zero stream
exists in this artifact because no such production behavior is known, and none
is fabricated here.

`replays.json` labels the usage replay `scope: usage-only`, records that the
production status gate must refuse it, and keeps the real
`mdutil.nonzero_status_path` gap open.

The artifact contains no secret and no ambient environment dump; the manifest
records only the capture's allowlisted environment overrides.