# Hosted raw samples for PR #5 replay

The files in this directory are exact copies of public GitHub Actions artifact
content.  They are not hand-written and must not be normalized or edited.
`.gitattributes` marks every fixture as `-text -whitespace` so Git never
rewrites a byte or flags captured whitespace.

- `manifest.json` and `raw/` contain only the streams actually consumed by
  `test_scenario_one_hosted_replay.py`, copied byte-for-byte from hosted sample
  capture run `47840685697` attempt 1
  (`ferun-hosted-sample-capture-47840685697-1`, head
  `afe5b2515ebc51b6fea11cab7379ebf7e43a628e`).  The capture was partial:
  cargo/rustc were unavailable, so the cargo, macho, dwarfdump, and lldb groups
  never ran.  Unreferenced streams were pruned before landing; the original
  artifact remains the provenance source.  The D follow-up added the safe
  `mdutil -s`/`-i off`, `stat` identity, and launchctl exit-only/absence streams
  from the same artifact; no successful `launchctl print` stream is included.
- Three successful `launchctl print` streams from that artifact contained a
  host-inherited `SSH_AUTH_SOCK` / `/var/run/com.apple.launchd.*/Listeners`
  environment.  Those raw streams were **withheld and are not redistributed**;
  only safe absence, exit-only, and domain-level `print-disabled` streams are
  retained.  `manifest.json` records the withheld IDs and the reason.
- `secure/manifest.json` and `secure/raw/` contain 14 byte-for-byte streams
  from secure hosted capture run `47845324951` (cargo, dwarfdump, lldb, and
  Mach-O).  The D follow-up added the authentic LLDB stack and symbol-lookup
  streams alongside the stopped scenario log.  The collector's present
  `launchctl print` path is exits-only by design, so no inherited environment
  is present.  The app `otool -L` stream was overwritten by the `otool -l`
  stream on the case-insensitive runner, so only the lowercase load-command
  sample survives and is retained.
- `product/manifest.json` and `product/raw/` contain only the supplemental
  product outputs consumed by the replay from hosted `experiment` runs
  `47786309111` and `47714072262`.  Each record carries its run, head SHA,
  artifact path, command, byte count, and SHA-256.  The product
  `launchctl print` before/after streams also contained host-inherited
  `SSH_AUTH_SOCK`; they were withheld and are not redistributed.
- `apfs-identity/` contains the exact `diskutil info -plist`,
  `hdiutil info/attach -plist`, and `/sbin/mount` streams plus the exact
  capture `report.json` and `commands.json` from the dispatch-only APFS
  identity diagnostic run `47952961679` (head
  `472d408edf2ec1861c64b9a95a0c100c4279b58e`, `macos-26-intel` x86_64).
  `provenance.json` records the run, platform/image, artifact name, and the
  SHA-256/byte count of every exact byte file.  The report supplies the
  evidence-supported `statvfs`/`fstatvfs` `f_fsid` and nofollow device-node
  `st_rdev` identities used by the pure volume-authority decision; `st_dev`
  remains the path/FD accounting value.  No raw stream or measured value is
  rewritten, and replay mutations exist only in memory.
- `formal/manifest.json` and `formal/raw/` contain the one byte-for-byte
  `lldb.fresh_hydration_no_hit` stream consumed by the no-hit replay from
  formal scenario run `47956854960` (head
  `39528135b3fa31a5f5493b8e199538e53158d890`, `macos-26-intel` x86_64,
  macOS 26.6.1 / 25G76).  The manifest records the job, exact command,
  artifact path, status, byte count, and SHA-256.  The stream has a pending
  breakpoint with no locations, the caller marker, and a clean exit without a
  stop; it is replayed through `parse_lldb` and `run_lldb`.
- `replays.json` maps sample IDs to production parser seams and records the
  required groups and honest gaps.

The replay test never rewrites raw bytes.  It may apply only the explicit
disposable-root prefix substitution declared in the test so filesystem
assertions can run on the static runner.  See `../../HOSTED-REPLAY.md` for the
parser/test map and gap list.
