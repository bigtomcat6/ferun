# G4: aged rustc-token groups

G4 runs on an explicit scoped `gc TARGET --worktree WORKSPACE --cargo CARGO
--apply` and on each validated target of `ferun maintain --inputs FILE`. G4
itself is filesystem-only: it neither starts nor authenticates Cargo or rustc,
and does not use the rustc probe cache. Existing ordinary GC still requires its
own Cargo scope proof when applicable. Maintenance argv, inputs and scheduler
configuration are unchanged.

The integer fingerprint `rustc` value is only a group key. The newest write
for a group is the maximum of its member unit directory and non-volatile file
mtimes, across every profile. A group is eligible only when that write is:

1. strictly older than the `stale_days` cutoff; and
2. strictly earlier than the latest observed group write anywhere in the target.

A lone group and all groups tied for newest are retained, even when aged past
the cutoff. A downgrade that wrote last is protected. The rule does not infer
compiler versions, order, current producer, last use, or liveness from tokens.

All top-level profiles must carry the complete existing three-lock protocol.
Locks are acquired non-blocking in deterministic profile and Cargo lock order.
The exact unfiltered census must agree with the exclude-aware inventory, and
every unit must supply complete unambiguous fingerprint and write evidence.
Missing, unknown, mixed, ambiguous, or incomplete evidence blocks G4 for the
target. No legacy or incremental cache, loose object or prior quarantine
becomes newly eligible. Before quarantine setup and again before the final
rename, G4 rechecks identities, held locks, remaining membership and write age.

Each completed member has its own `evict-unit` audit row and estimated reclaim;
partial completion is not rolled back. Maintenance snapshots before G4,
compares the tree after G4 with the exact recorded removals and quarantine-base
effects, and establishes the ordinary baseline before ordinary child trust or
execution. The same all-profile lock binding G4 acquired is handed to ordinary
GC for its observed Cargo scope proof and mutation; it is never released or
reacquired between the phases, so a busy, incomplete, or replaced sibling
cannot appear after G4 has written. A per-profile identity or invalidation
failure in the handoff refuses the whole target before planning. Unexplained
changes (including interrupted quarantine debris) abort the handoff rather than
widening the proof. G4 reports separately from the ordinary GC and dedupe
outcomes, which keep their existing exit and refusal semantics.

GC discovery positively recognizes exact nested IDE/triple boundaries (Cargo
cache tag, plain profile-only container, and an exact `flycheck`,
`rust-analyzer`, or target-triple spelling). It excludes them wholly from
profiles, entries, locks, planning, and activity/age. A prefix lookalike or any
direct lock evidence is not recognized and remains the historical ambiguous
rejection. G4's native eligibility, age, and rejection rules for the remaining
census are unchanged, and it never binds those nested profiles or broadens
native deletion eligibility.

The separate `g4-hosted-probe` workflow checks out the exact PR head and runs
`cargo test --locked --test hosted_gc_rustc_groups -- --ignored --nocapture` on
macOS. It uses real 1.100.0 and 1.100.1 builds in a disposable target, with no
`RUSTC` or probe-cache override, and invokes the actual scheduled argv without
registering a scheduler. It checks group retention and eviction in debug and
release, audit and estimated reclaim, 1.100.1 freshness and 1.100.0 rebuilds.
