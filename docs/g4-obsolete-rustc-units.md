# G4: obsolete rustc whole-unit groups

Status: implementation on `feat/gc-rustc-groups` from `d7d4ab8`. The historic
multi-profile lock plumbing follows local commit `1c1838a`; the deletion rule
is intentionally narrower than that phase-1 followup note.

## What is added

An explicit trusted `gc TARGET --worktree WORKSPACE --cargo CARGO --apply` now
binds every top-level profile that carries the complete three-lock protocol.
Acquisition is deterministic profile path order, Cargo's fixed
build/target/artifact order within a profile, non-blocking, and the exact
handles stay held through the metadata proof, the fresh inventory, every
planning check, and every mutation boundary. A profile set that is incomplete,
changed, split, non-local, or busy refuses the whole target before any write.

Only after that binding, and only after the already-proven metadata binding
revalidates byte-for-byte, does Ferun inspect Cargo configuration, resolve
Cargo's compiler, run raw `rustc -vV`, and compute Cargo's exact
`rustc-stable-hash 0.1.2` token. For G4, set `RUSTC` to the absolute `rustc`
sibling of the trusted concrete `--cargo` executable for both the build and GC.
An implicit PATH or rustup proxy selection is not enough. Ferun verifies the
executable path and identity before the probe, and never re-executes it at a
write boundary.

The rule refuses before any compiler process when a relevant producer redirect
cannot be bound exactly: `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`,
`CARGO_BUILD_RUSTC*`, a Cargo `[build]`
`rustc`/`rustc-wrapper`/`rustc-workspace-wrapper` key, or an `[env]` override.
A matching transcript somewhere in `.rustc_info.json` does not prove Cargo
will use that successful `-vV` result. The cache must be absent or disabled
with `CARGO_CACHE_RUSTC_INFO=0` in the observed producer environment. Ferun
never reads or alters the cache. Any such failure disables only G4.

The host capture in
`tests/fixtures/hosted-output/g4-rustc-groups-48562648260/` records both real
modern 1.100.0 and 1.100.1 raw transcripts, their captured fingerprint JSON,
and the decimal tokens `14543348551017422080` and
`14996640781889743110`, respectively. It separately records the genuine
**legacy-era** 1.99.0 transcript/JSON token `18096061278120783953`
(`fb221fdafc173051`); that sample proves token
computation and is explicitly not a modern group sample.

## Eligibility

A whole modern unit is deleted only when all of the following hold:

1. Its fingerprint JSON carries exactly one integer `rustc` token and all
   fingerprint evidence for the unit is complete and unambiguous.
2. The unit is not part of the trusted actual compiler's current token group.
3. Its token group is complete across the entire target, including debug and
   release profiles, and every member profile is one of the bound modern
   profiles. Every modern profile and every filesystem unit directory under
   the entire target must be represented by the fresh exclude-aware inventory,
   compared with an unfiltered census of the exact held target. A member in an unbound, legacy, or mixed
   profile, a missing/excluded/pruned unit, or any unreadable unit preserves
   the whole group.
4. Every member profile has a same-profile positive current producer witness:
   at least one complete whole unit whose fingerprint token equals the trusted
   actual compiler's token.
5. The newest write across every member unit in the entire target is strictly
   older than `stale_days`. The write anchor is the newest non-volatile file
   mtime and the directory mtime; a missing timestamp is uncertainty.
6. The complete exclude-aware tree of every member proves its inventory
   membership and a same-volume quarantine destination in a whole-group
   preflight before the first member is planned.

Nothing in this rule uses "no newer sibling", an absent fingerprint edge, a
directory name, or an inferred last use. Unknown evidence retains the unit or
preserves the whole group; there is no heuristic fallback.

## Existing eligibility is unchanged

The new debug+release binding does not add incremental-directory, modern-loose,
quarantine, legacy, or same-rustc deletion to the newly admitted profiles.
Multi-profile held applies plan none of those actions. Single-profile trusted
applies keep the existing incremental and modern-loose behavior, including the
historic single-profile modern-loose limit. Mixed legacy/modern scope adds no
group decisions; pure legacy behavior is untouched.

## Apply and audit

Each completed group member is its own `evict-modern-unit` item and its own
`evict-unit` audit row with its own logical bytes and estimated reclaim. The
whole group is preflighted under the held locks. Each member removal first
rechecks exact remaining membership and native unit identities, age and current
compiler witnesses, every bound profile's split marker and identity, the whole
held lock set, and compiler/cache evidence both before quarantine setup and at
the rename guard. Only completed removals are subtracted from membership.
Apply stops the group at the first revalidation error
or mismatch: completed members keep `ok` rows, a failed
mutation keeps a `failed` row, and later members are marked skipped and audited
as unattempted. There is no group rollback mechanism and no attempted rollback.
The audit schema remains `ferun.audit/v1`.

## Hosted acceptance

`tests/hosted_gc_rustc_groups.rs` is the focused macOS regression. It builds one
dependency-free project debug and release with true Cargo/rustc 1.100.0, builds
the same profiles with 1.100.1, proves a young old-token sibling vetoes the
whole group, then proves the aged group is removed with independently counted
audit/reclaim rows. It checks lock identities, proves unknown evidence vetoes,
requires the new Cargo rebuild to be all `Fresh`, and requires the old Cargo to
rebuild and run after the deletion. The test is `#[ignore]`d and refuses to run
unless `GITHUB_ACTIONS=true`.
