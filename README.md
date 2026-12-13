# Ferun is an experimental project exploring a next-generation Rust build
toolchain for local development, AI coding agents, and CI runners. The intended
scope is to reduce physical disk use, reuse compatible build work, shorten build
latency, and support resource-aware CI workflows while staying compatible with
the native Cargo and rustc ecosystem.

## Status

**v0.1 build-space manager.** The binary now implements read-only inventory,
conservative stale-state garbage collection, same-volume physical deduplication
for Cargo target directories, and a macOS APFS whole-target seed. It does not
build projects, wrap rustc, provide a daemon, share remote caches, schedule CI
work, or replace Cargo. Native Cargo remains the source of build truth.

No API, command, report field, or on-disk format is stable yet. The project is
at a pre-PoC stage; no performance claim is made here.

## Commands

```sh
ferun du     [PATH ...] [--json] [--config FILE]
ferun gc     [PATH ...] [--json] [--config FILE]
ferun gc     TARGET --worktree WORKSPACE --cargo CARGO --apply [--audit FILE] [--json] [--config FILE]
ferun gc     TARGET ... --apply [--audit FILE] [--json] [--config FILE]
ferun seed   DEST --donor SOURCE --cargo CARGO [--reuse-members] [--json]
ferun dedupe [PATH ...] [--json] [--config FILE]
ferun dedupe TARGET ... --apply [--audit FILE] [--json] [--config FILE]
```

* `du` is strictly read-only. It performs no cache, lock, temporary, or audit
  write. Each physical file is counted once, category totals are reported, and
  known/unresolved paths are separate. Duplicate-content candidates are
  reported in a separate `recoverable` object and are never folded into the
  storage total.
* `gc` plans the whole target first. Without `--apply` it only prints that plan.
  It evicts complete, aged incremental cache directories through a same-volume
  quarantine rename. On modern Cargo layouts, whole build-unit directories are
  **report-only** by default: a unit is never deleted merely because another
  hash for the same crate/class exists or because no fingerprint edge points at
  it. An explicit `gc TARGET --worktree WORKSPACE --cargo CARGO --apply` instead
  binds one already-tagged modern target to the named default Cargo producer.
  Ordinary scoped GC binds exactly one top-level profile that already
  carries the complete three-lock set, observes the explicit Cargo binary's
  metadata under those held locks, and never runs Cargo from a scanned path.
  The same validated target also runs the filesystem-only G4 phase, which
  needs no Cargo scope proof and groups obsolete rustc whole units by their
  opaque integer fingerprint token.
  G4 adds one eligibility: complete modern whole units are grouped across
  the entire target by Cargo's integer fingerprint `rustc` token, which is only
  a group key. An aged group is removed only when every target-wide member,
  debug and release included, is complete, its newest write is strictly older
  than `stale_days`, and it is strictly earlier than the newest observed group
  write anywhere in the target. A lone group and all groups tied for newest are
  retained. Every modern profile and filesystem unit in the entire target must
  be accounted for by the fresh exclude-aware inventory; any unknown, excluded,
  pruned, mixed, or incomplete evidence preserves the whole group. G4 does not
  infer compiler versions, current producers, last use, or liveness from
  tokens, and does not run Cargo. Without the two binding flags, ordinary GC
  keeps its legacy mutation protocol and never runs Cargo.
  Legacy scattered artifacts, including a zero-length `lib-<crate>` marker, are
  report-only too. Candidates may still be listed with the uncertainty that
  makes them ineligible. A target whose newest build evidence is older than
  `stale_days` is report-only. `--apply` requires a quiescent window for a
  wholesale `cargo clean` or long-lived readers spawned by
  `cargo run`/`cargo test`; Cargo's normal compilation locks cover ordinary
  concurrent builds, not those actions. See **Cargo lock limits** below.
* `seed` clones one donor worktree target into the absent `DEST/target` on
  macOS APFS. The donor and destination must belong to the same Git repository
  and share a volume. The commits need not match: equivalent locked Cargo
  metadata and matching Cargo/rustc configuration inputs are the gate. Local
  member reuse is explicitly opt-in: only `--reuse-members` preserves reviewed
  local whole units, and every rejected local unit is pruned. The only admitted
  local shapes are an ordinary default library or explicit `rlib` with its
  exact `.rlib`/`.rmeta` outputs, plus an exact `proc-macro` target as a
  compilation-time-only exception. Bins, test/lib-test/bench/example harnesses,
  cdylibs, dylibs, staticlibs, and mixed or unknown target/output shapes are
  pruned. Without the flag (and with the legacy `--no-local-reuse` spelling)
  every local unit is dropped. With `--reuse-members`, a donor with genuine
  old and modern state in `target/debug` uses the same whole-target clone and
  member-pruning/timestamp semantics as a pure-modern donor. Registry and git
  units, including completed external build-script compile and run units, stay
  verbatim. Only three classes are excluded beyond rejected local units:
  positively recognized legacy layout (including an interrupted old
  package-hash directory with `invoked.timestamp` and `out/`), the whole
  `debug/examples` directory, and a top-level artifact plus its dep-info
  sidecar when no retained unit owns them. A copied foreign-worktree pair is
  identified by its decoded output bytes instead of refusing the seed.
  Incremental sessions are still pruned. Pure old-toolchain donors are still
  refused. A
  seed clones only the donor target's exact `debug/` profile directory and root
  `CACHEDIR.TAG`; every other donor root entry (release/custom/target-triple
  directories, `doc`, flycheck targets, nonempty `tmp`, `.rustc_info.json`,
  `.DS_Store`, rustdoc fingerprints, unknown entries, and links) is outside the
  seed surface. Those entries are never enumerated for identity, copied, or
  rejected, and their addition or removal during a seed does not invalidate it.
  A seed always writes one JSON object to stdout
  (including a structured refusal), creates no target when nothing publishable
  exists, and never claims Cargo freshness; the recipient Cargo invocation is
  the measurement. `seed` is not available on non-macOS platforms and does not
  take `--apply`, `--audit`, or `--config`.

  Reused member DWARF keeps the donor's compilation paths. A user-supplied
  literal CLI LLDB mapping (`settings append target.source-map <donor>
  <receiver>`) can render a reused rlib's line and source from the receiver in
  a scratch test, but Ferun does not install or manage `~/.lldbinit` and makes
  no automatic per-working-directory mapping claim. Apple LLDB
  `lldb-2103.0.34.407` was exercised against inert relinked A/B binaries after
  donor deletion: manually installed maps resolved exact donor and current-root
  breakpoints and rendered the current source. `-O`/`-S` are not an automatic
  per-target hook; a stop hook runs too late; a root-wide reverse map can
  misroute current-root files and a donor-scoped prefix is required. Do not
  load cwd `.lldbinit` or import cwd Python by bare module name. Copied
  executables can also carry Mach-O `N_OSO` debug-map references to donor
  target object files; a pure source map did not restore those in testing.
  CodeLLDB's configured `sourceMap` is separate and is not automatic. See
  `docs/member-reuse-fallback.md`; this is not an automatic debugger mapping.
* `dedupe` groups byte-identical regular files that share a volume, are at
  least the configured floor (hard minimum 16 KiB), and are single-link. It
  replaces destinations only with a verified native copy-on-write clone:
  macOS APFS `clonefile`, Linux XFS/reflink or btrfs extent sharing, or the
  validated Windows block-clone path. There is no hard-link or physical-copy
  fallback. Unsupported filesystems are reported and left untouched.

`ferun install` records the member-reuse choice in its receipt and generated
Git hook wrapper. A binary-only upgrade leaves an existing verified pre-A6
wrapper untouched; because it forwarded no member flag, it stays cold under
the new default. Re-running install with `--reuse-members` over such a receipt
fails closed with explicit uninstall/reinstall guidance rather than reporting an
unchanged install whose hook cannot opt in. Every new cold wrapper spells the
legacy `--no-local-reuse` flag, so a binary-only rollback to a default-on
release cannot silently re-enable member reuse.

`--json` emits `ferun.report/v1`. Human output is deliberately small; the JSON
report is authoritative. `--apply` must be the exact flag; `--apply=false` and
any other `--apply=VALUE` spelling is rejected rather than treated as enabled.
Mutation also requires an explicit scope: one or more already-tagged direct
Cargo target roots as positional arguments, or a `--config FILE` that declares
non-empty `roots` naming those direct target roots. When no positional roots are
given, a config that omits `roots` does not implicitly authorize `.`. A project
path is never expanded to its
`target/` child for mutation, an implicit `.` scan is never performed, and an
inherited `CARGO_TARGET_DIR`/`CARGO_BUILD_BUILD_DIR` or a narrower explicit
ancestor cannot widen or reshape the applied plan. Read-only `du` and previews
may still discover those paths. On Windows the CLI refuses `--apply` before any
write pending audited-handle privacy; read-only previews and native backend
tests remain available.

Mutation path spellings are conservative: any `..` component is rejected before
normalization, as is any symlink or reparse component in an existing prefix. A
path such as `symlink/../target` is never accepted because lexical normalization
could name a different tree than the filesystem resolves. The only alias
allowance is macOS's documented system alias `/var` or `/tmp` →
`/private/var` or `/private/tmp`, needed for the platform temp spelling; no
other alias is accepted. `--audit FILE` is optional with `--apply` and records
JSONL for each attempted operation:

```json
{"schema":"ferun.audit/v1","ts_unix_ms":0,"command":"gc","action":"evict-incremental",
 "status":"ok","path":"/target/debug/incremental/pkg-1abc","bytes":123,
 "reason":"...","unit":{"stable_id":"incremental:pkg-1abc",
 "package":"pkg","crate_name":"pkg","layout":"incremental",
 "layout_hash":"1abc","artifact_paths":["..."]}}
```

`bytes` in the audit is logical file length. Successful records may also carry
`reclaimable_bytes` and `reclaim_basis`; those are allocated-block estimates,
and they are never included for failed operations. `totals.reclaimed` in
reports is likewise an estimate and is never claimed for a failed operation.
An explicit `--audit FILE` overrides the destination. Its parent directory must
already exist and must resolve outside every authorized target root. CLI
validation of that path is non-mutating: it does not create the parent, touch
the audit file, or weaken the audit owner's checks. Externally supplied audit
files must also be regular, single-link, user-owned, non-symlink, and outside
target roots. When `--audit` is omitted, apply uses a trusted account-derived
default rather than inventing a path: `~/.local/state/ferun/audit.jsonl` on
Linux and `~/Library/Application Support/ferun/audit.jsonl` on macOS, derived
from the effective account record rather than `HOME` or another inherited
state variable. Missing standard state directories below the account home may
be created privately (mode 0700), only for an apply whose explicit or
configured direct target roots were accepted, while opening the default log;
previews never create or write an audit log, and a missing parent of an explicit
`--audit` path is never created. The Windows CLI resolves a LocalAppData default
path but still refuses `--apply` before any write, so that resolver does not
make the CLI writable.

## Configuration

Flat TOML, relative paths resolved against the config file's directory:

```toml
roots = ["."]
excludes = ["/home/me/not-a-cargo-target"]
idle_days = 7
stale_days = 30
min_file_size = "16KiB"
audit = "/home/me/.local/state/ferun/audit.jsonl"
```

Defaults are `idle_days = 7`, `stale_days = 30`, `min_file_size = 16 KiB`, and
`roots = ["."]`. Age `0` is valid and means immediately eligible. A configured
file size below 16 KiB is clamped up to the hard dedupe floor. CLI paths take
precedence over configured `roots`.

The default `roots = ["."]` is a read-only convenience. Mutation does not use it
implicitly: `--apply` without positional target roots requires an explicit
`--config FILE`, and every configured root must itself be a direct Cargo target
directory with Cargo's exact `CACHEDIR.TAG` signature. A configured project
directory, profile directory, or `.cargo/config` target-dir lookup is not
expanded for mutation. When previewing an apply, pass the same explicit target
root paths; a project-root preview can discover a different set of trees and is
not a prediction of the applied plan.

## Safety model

Ferun mutates only positively recognized Cargo profiles whose artifact layout
is unambiguous and whose `CACHEDIR.TAG` has Cargo's exact signature. The
ordinary mutation protocol is a legacy `deps`/`.fingerprint` tree with
legacy-only `.cargo-lock` (plus `.cargo-artifact-lock` when Cargo left one).
Modern artifact trees and any complete three-lock set are report-only unless
the caller supplies the explicit `gc --worktree WORKSPACE --cargo CARGO
--apply` producer binding. Ordinary scoped GC requires the complete
three-lock set for every native top-level profile (for example `debug` and
`release`), acquires each exact set in deterministic profile and Cargo lock
order before any audit or target write, and holds all of them through one
observed producer proof and every recheck. It never broadens the existing
incremental-directory, modern-loose, quarantine, or legacy eligibility; each
bound profile is planned independently under the same rules. Positively
recognized nested target-triple containers and exact flycheck/rust-analyzer
targets (Cargo-tagged, plain profile-only boundaries) are excluded from
ordinary GC entirely: they are not traversed for mutation, reported as
ordinary profiles, locked, written, or counted in activity/age, and their
presence does not reject a valid native profile or hide an incomplete/changed
native lock set. A prefix lookalike or any direct lock evidence is not
recognized and keeps the historical rejection.
The separate filesystem-only G4 phase, run independently on each validated
target during maintenance, uses the same all-profile binding and, in launchd
maintenance, hands those exact held locks to ordinary GC without releasing or
reacquiring them, so a busy or mismatched sibling cannot appear after G4 has
written. G4 still does not run Cargo or use producer witnesses for its
obsolete-rustc whole-group rule. Mixed legacy/modern scope vetoes the new
group rule only; unknown, split, unreadable, symlinked, or report-only roots
are left untouched. Excludes are honored. Symlinks are never followed by the
scanner or the platform backends.

Apply is additionally scoped before any planning or write. Every mutation root
must be a direct, already-tagged Cargo target directory; project roots, profile
roots, and selected ancestors are not expanded. Inherited Cargo directory
overrides are ignored for mutation, so a `CARGO_TARGET_DIR`,
`CARGO_BUILD_BUILD_DIR`, or `.cargo/config*` entry cannot add a tree the caller
did not name. Any `..` component and any actual symlink/reparse prefix is
rejected before lexical normalization. The platform spelling documented in
**Commands** is the only alias allowance, so a macOS temp target may be named
`/var/...` or `/tmp/...`; all other aliases must be spelled canonically.
Invalid scope, a missing or invalid explicit `--audit` destination, or a
Windows CLI apply refusal stops before inventory, locks, quarantine, staging, or
audit writes.

Before an apply, affected profile locks are opened without creating,
truncating, or following them, acquired non-blocking and exclusively, and every
candidate is revalidated under those locks. Cross-profile dedupe groups lock
both the source and destination profiles; unrelated profiles are not held. A
busy lock is reported as a skipped/refused operation, never waited on.

Lock eligibility is decided centrally from the lock files Cargo has already
left in the profile; the lock protocol is not used to infer the artifact
layout. `du`/GC/dedupe take the inventory's artifact-layout classification as
the authority for `legacy` (`deps`/`.fingerprint`) versus modern
(`build/<package>/<hash>`) content:

* **Legacy lock protocol**: `.cargo-lock` is already present without
  `.cargo-build-lock`; `.cargo-artifact-lock` is also held when Cargo left
  one.
* **Complete three-lock protocol**: `.cargo-build-lock`, `.cargo-lock`, and
  `.cargo-artifact-lock` are **all** already present. Under ordinary GC this
  protocol is **report-only** for both modern and legacy artifact layouts:
  Cargo 1.99 has been observed writing all three locks while reusing a
  colocated directory as a split `CARGO_BUILD_BUILD_DIR`, and a mixed
  1.91/1.100 history can also leave all three behind. Without reliable active
  co-location evidence all three locks are necessary but not sufficient;
  ordinary GC refuses with `Cargo build/target co-location unproven` rather
  than promoting by version, layout marker, or stale artifact. The explicit
  `--worktree`/`--cargo` binding is the separate, apply-only path that supplies
  the missing producer evidence.
* A modern artifact layout with only `.cargo-lock` is contradictory evidence
  and is reported and skipped. A partial three-lock set (build + target
  without the artifact gate) is uncertain: it can be a check-only run or real
  mixed-generation evidence, and no lock combination then serializes every
  Cargo generation that may write the profile. A lone `.cargo-build-lock`
  without `.cargo-lock` is a *split build directory* (Cargo's
  `CARGO_BUILD_BUILD_DIR` / `build-dir`, including the old Cargo 1.100
  marker). Cargo 1.91 uses `.cargo-lock` in that same directory while Cargo
  1.100 uses only `.cargo-build-lock`, so no lock combination serializes both:
  Ferun reports the profile and skips it instead of treating partial lock
  evidence as writable.

Required locks must already exist; Ferun never creates one to make a profile
appear safe. Missing, incomplete, ambiguous, symlinked, or otherwise suspicious
evidence is reported and skipped. Ordinary GC authorizes mutation only for
legacy artifacts with the legacy-only `.cargo-lock` (plus
`.cargo-artifact-lock` when Cargo left one). A profile whose existing evidence
is the complete three-lock protocol is report-only under ordinary GC even when
its artifact tree is legacy or modern, because Cargo 1.99 can retain all three
locks after reusing a colocated directory as a split build directory; the
refusal reason is `Cargo build/target co-location unproven`. Ordinary scoped
GC with explicit `--worktree` and `--cargo` acquires one exact complete set and
binds the observed producer. G4 is filesystem-only and acquires every exact
complete set in deterministic profile path order for the obsolete-rustc
whole-unit rule only. Every acquired lock is checked against the exact
inspection evidence carried from planning (and, on Unix, against the path
itself), and the whole held set is re-observed immediately after acquisition
and immediately before every write, so a lock that appears, disappears, is
replaced, or changes layout mid-acquisition refuses the affected operation.
The whole held set is released when the run ends, and is never used for a
fallback or to create a missing lock. Read-only planning uses the same
inspection rule, so a preview and an apply agree on which profiles are
lockable.

Modern Cargo layouts (`build/<package>/<unit-hash>/...` plus
`.cargo-build-lock`) are **report-only** under ordinary GC. A newer unit for
the same crate and class, or the absence of a fingerprint edge, is not proof
that an older unit is dead: alternate features, flags, targets, or profiles can
still reuse a healthy cached unit. Missing, unreadable, or incomplete
fingerprint evidence likewise retains it. Incremental-directory eviction and
the existing single-profile loose-object cleanup belong only to ordinary GC.
The separate filesystem-only G4 phase groups complete modern units across the
entire target by Cargo's integer fingerprint `rustc` token, which is only a
group key. An aged group is removed only when every member is complete, no member
belongs to an unbound or mixed profile, and the newest write across every
member in debug and release is strictly older than `stale_days` and strictly
earlier than the newest observed group write anywhere in the target. A lone
group and all groups tied for newest are retained. A missing, unreadable, or
ambiguous token, a young sibling, or an unproven profile prevents G4 from
planning that group's eviction. A preflight mismatch prevents all G4 evictions;
a mismatch after writes begin stops remaining G4 writes without rolling back
completed evictions. Completed members are audited and counted individually;
unattempted members after a mismatch or error are recorded as skipped. The
report lists other aged candidates with the uncertainty and zero claimed reclaim.
Cargo writes fingerprint unit hashes as little-endian `u64` hex; Ferun parses
that form for diagnostics, but an incomplete graph is never used as deletion
authority.

Legacy scattered artifacts, including a zero-length `lib-<crate>` fingerprint
marker, are also report-only. Whole legacy incremental directories remain
eligible because they are self-contained caches; their age uses the newest file
mtime as well as the directory mtime, so a recently used cache with an old
directory timestamp is not called idle.

GC quarantine entries are never deleted from a `ferun-` name prefix alone. During the same
apply process that created an entry, only a payload with exact exclude-aware
file membership and directory identity proof is reclaimed. A quarantine entry that
already exists before this invocation—including one left by an interrupted
run—is always **report-only**: the manifest is a diagnostic record, not
ownership authority, and Ferun performs no automatic cross-run reclamation,
repair, or replay. Unrecognized, altered, or caller-created lookalikes are left
in place and reported as report-only diagnostics. Recovery never moves anything
back to a Cargo path because Cargo may have rebuilt it. APFS dedupe has its own
distinct identity-verified transaction recovery; it is not the GC quarantine
policy described here.

### Cargo lock limits

Ferun holds the lock files Cargo itself leaves in a profile, so it does not
block or delete from a normal concurrent Cargo compilation. It does **not**
cover a wholesale `cargo clean` racing the plan, or arbitrary file readers a
`cargo run`/`cargo test` process keeps open after compilation. A split build
directory (`.cargo-build-lock` without `.cargo-lock`) is left untouched because
it cannot be locked against a concurrent older Cargo. A complete three-lock set
is report-only under ordinary GC: Cargo 1.99 can keep all three locks after
reusing a colocated directory as a split build directory, so build/target
co-location is unproven even when the artifact tree looks consistent. The
explicit `gc --worktree`/`--cargo` binding is the apply-only path that acquires
that complete set first and proves the named producer; it still admits only
incremental-directory eviction. `--apply` therefore requires that the uncovered
actions are quiescent. A skipped or busy lock is reported truthfully; no
universal guarantee is implied.

If any recognized profile is withheld by the Cargo lock gate, `--apply` does
not reinterpret the resulting no-op as success: when nothing remains planned
it refuses and exits non-zero with the truthful reason, and when other planned
work completes it marks the report incomplete. If any planned operation fails
or is skipped after planning, the report is likewise marked incomplete and
the process exits non-zero. Planned, evicted, physically reclaimed, and failed
bytes are distinct counters.

Dedupe staging cleanup is apply-only and nonrecursive. The core passes only
parent directories of Ferun staging entries observed by the current inventory
scan, each under its own profile lock. It never derives cleanup directories
from arbitrary roots or descends excluded subtrees, symlinks/reparse points, or
nested Cargo roots. If an approved parent directory disappeared between scan
and apply, the report records that no residue is claimed; if the parent still
exists, cleanup is attempted even when the staging pair itself has already
vanished. Staging cleanup failures are audited as failed attempts. Residue
whose directory is no longer represented by an approved inventory entry is not
enumerated or claimed by the core; only entries visible directly in an approved
parent can be handled by the nonrecursive backend.

Byte comparison and scans can update access times (atime). The native clone
transaction preserves destination content, permissions, modification time, and
extended attributes; atime is not part of the dedupe equality or retention
claim.

## Known limitations

* The v0.1 GC intentionally does not remove legacy scattered `.rlib`/`.rmeta`/
  fingerprint artifacts even when aged; it reports them. A zero-length
  `lib-<crate>` marker is evidence of Cargo invalidity, not proof that every
  associated metadata-only output can be removed without a trusted journal and
  crash-recovery proof, so that narrow exception remains report-only.
* Modern whole-unit directories are likewise report-only. Healthy old-hash
  units may still be current for alternate features, flags, targets, or
  profiles, and a fingerprint scan can omit evidence (for example a binary unit
  in another profile). Report-only candidates are shown with their bytes and
  uncertainty, but they are never counted as planned, evicted, or reclaimed.
* Modern layout handling follows Cargo 1.100+ build-directory rules. Modern
  targets are recognized and reported. Ordinary GC refuses modern mutation
  because reliable active build/target co-location is unproven. The explicit
  `--worktree`/`--cargo` binding may reclaim complete aged incremental
  directories for every bound native modern profile under one continuous
  lock-first binding, and may prune a loose `.rcgu.o` only for the historic
  single-profile case when that profile is a plain lib unit whose single rlib
  embeds the unique identical member, the object is a regular single-link
  Apple Mach-O object, and no managed loadable resolves it by direct N_OSO
  path. Scattered artifacts and healthy unit hashes remain report-only.
  Target-triple containers and nested flycheck/rust-analyzer targets never
  become ordinary mutation, lock, or audit subjects. Legacy targets whose
  only lock evidence is the legacy-only `.cargo-lock` may also have their
  complete, aged incremental cache directories reclaimed.
* A split build directory (`CARGO_BUILD_BUILD_DIR`/`build-dir` with only
  `.cargo-build-lock`) is recognized but report-only. Cargo 1.91 and 1.100 use
  disjoint lock files in that directory, and Cargo 1.99 can leave all three
  outer locks after reusing a colocated directory as a split build dir, so
  neither a sole build lock nor a complete outer set makes it writable safely.
* A modern profile that has `.cargo-build-lock` and `.cargo-lock` but lacks
  `.cargo-artifact-lock` is also report-only. That evidence can come from a
  check-only run or a real mixed 1.91-then-1.100 history, so it is not treated
  as a confirmed split profile or a writable modern profile. A legacy
  `deps`/`.fingerprint` profile with all three locks is likewise report-only in
  v0.1 (`Cargo build/target co-location unproven`): Cargo 1.99 can keep legacy
  artifacts while writing the complete protocol after reusing a colocated
  directory as a split build directory, so the complete set is not reliable
  active co-location evidence and is not promoted by version or layout marker.
* An interrupted modern or legacy unit quarantine is always report-only across runs.
  Only the same apply process that staged a payload, after exact exclude-aware
  file membership and directory identity proof, reclaims it. A preexisting
  manifest is diagnostic only; prefix-only or modified entries are left with a
  diagnostic, and there is no automatic cross-run reclamation, repair, or replay
  of unknown residue. APFS dedupe recovery is a separate identity-verified
  transaction and is not this GC policy.
* Native clone support depends on the filesystem and platform. Unsupported
  filesystems, read-only volumes, multi-link files, and cross-volume groups are
  skipped with an explicit reason.
* Deduplication reclaim counters are estimates; filesystems may already share
  extents or account allocation in ways Ferun cannot observe portably.
* Windows native block cloning and identity support are compiled only on
  Windows. In this v0.1 trial the Windows CLI refuses `--apply` before any write
  because audited-handle privacy is not implemented; that is a CLI trial
  limitation, not a claim that the native backend is absent. Read-only previews
  remain available on Windows, and the native backend tests remain available for
  direct exercise. Linux cross-checks are performed with the installed Rust 1.91
  toolchain, and macOS behavior is exercised with the local APFS fixture.
* There is no daemon, remote cache, CI runner, or build scheduler yet.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
