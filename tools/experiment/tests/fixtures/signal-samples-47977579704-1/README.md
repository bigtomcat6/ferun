# Authentic signal samples from run 47977579704

`manifest.json` and `raw/` are exact copies of the public GitHub Actions
artifact `ferun-signal-samples-47977579704-1` from `experiment-capture` run
`47977579704` attempt 1, job `capture-signals`, head
`eb76a9f72377ee77b79f66bcf787c2ba81ed7a48`, `macos-26-intel` x86_64, macOS
26.6.1 / 25G76.  The files are not hand-written, normalized, or edited.

The original run was honestly partial: its manifest expected a non-zero status
from `mdutil -s` against a known-missing path, but mdutil printed
``Error: invalid path `...'.`` on stdout and exited zero.  That mismatch is
preserved in `manifest.json`; it is not repaired in place.

`replays.json` records the corrected interpretation used by the static replay
test:

* `stat.size_exact` is the exact production `stat -f '%z'` stream for a
  six-byte scratch file.  Its stdout is `6\n` and its status is zero.
* `mdutil.missing_path` is a genuine status-zero invalid-path negative.  The
  production `mdutil_reports_disabled` seam must reject it; it is not the
  non-zero status gate.
* No authentic normal `mdutil -s path` invocation with a non-zero status is
  known yet.  The collector's no-argv usage probe exercises the non-zero
  branch but is explicitly not that normal invocation, and it has no captured
  replay.

The artifact contains no secret and no ambient environment dump; the manifest
records only the capture's allowlisted environment overrides.