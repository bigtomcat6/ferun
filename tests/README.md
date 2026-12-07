# Ferun build-space integration tests

These tests exercise the provisional `ferun {du,gc,dedupe}` CLI end to end.
Every mutation (`--apply`) runs against a disposable fixture created under the
temporary directory or an explicitly provided test root. The tests never call
`--apply` on a real project, never modify the user's Cargo configuration, and
never invoke `rustup`.

## What the fixture contains

`tests/fixtures/build-space-manager/workspace` is a real, dependency-free
Cargo workspace with:

- an ordinary binary + library (`crates/app`),
- a normal path dependency (`crates/lib`),
- a real `build.rs` that writes deterministic `OUT_DIR` files, one of which is
  included with `include!(concat!(env!("OUT_DIR"), "/generated.rs"))`,
- a real `proc-macro` crate (`crates/macros`),
- an integration test that resolves `data/fixture.txt` through
  `CARGO_MANIFEST_DIR` at runtime,
- a 96 KiB deterministic build-script output above Ferun's 16 KiB dedupe floor,
  so every worktree build has a genuine cross-worktree dedupe candidate.

`Fixture::new` copies that tree to a fresh directory, initializes Git, and
creates three worktrees at different commits:

| worktree | commit difference |
|---|---|
| `main` | baseline snapshot |
| `wt-a` | adds `fixture-commit.txt` with A marker |
| `wt-b` | adds `fixture-commit.txt` with B marker |

Only `fixture-commit.txt` differs, so all compiled source snapshots are
identical. The fixture asserts that invariant before running any command. Each
worktree gets its own real `target/` from native Cargo; the fixture runs
`cargo build --workspace --all-targets --locked --offline` and
`cargo test --workspace --locked --offline`, then verifies that a second build
is warm (no `Compiling` lines).

## Environment

| variable | meaning |
|---|---|
| `FERUN_FIXTURE_ROOT` | Optional parent for disposable fixtures. Use a mounted APFS/reflink filesystem for CoW coverage. Defaults to `$TMPDIR/opencode/ferun-fixtures` (the approved local temp fallback). |
| `FERUN_FIXTURE_EXPECT_COW` | `yes` or `no`. When set, the suite requires a real clone or requires a reported limitation with no mutation. When unset, the fixture probes the local filesystem with `cp -c` (macOS), `cp --reflink=always` (Linux), or `fsutil fsinfo volumeinfo` block-cloning capability (Windows). |
| `FERUN_FIXTURE_KEEP` | Keep fixture directories for inspection. The path is printed at test end. |
| `FERUN_FIXTURE_LLDB_UNAVAILABLE` | Explicit opt-out for the macOS LLDB evidence check. Missing LLDB is **not** treated as a pass without this flag. |
| `FERUN_FIXTURE_LEGACY_CARGO` | Optional absolute path to a real Cargo binary that writes only `.cargo-lock` (pre-1.96 pipeline). Used by the positive clone/eviction/kill fixtures when the runner toolchain is not legacy. No rustup or Cargo config is changed. |
| `FERUN_FIXTURE_TRANSITIONAL_CARGO` | Optional absolute path to a real Cargo binary that writes the complete three-lock protocol while keeping the legacy `deps`/`.fingerprint` tree (1.96–1.99). Used by the transitional refusal fixture. |
| `FERUN_HOSTED_SOURCE_ROOT` | Optional absolute source-tree root for transported hosted test executables. Defaults to the compile-time `CARGO_MANIFEST_DIR` for local runs; when set it must name an existing directory. |
| `FERUN_HOSTED_BINARY` | Optional absolute Ferun executable for transported hosted test executables. Defaults to the compile-time `CARGO_BIN_EXE_ferun`. |
| `FERUN_HOSTED_SEED_PLATFORMS` | Exact value `1` opts the installed-hook seed-platform regression into its hosted run; it also requires `GITHUB_ACTIONS=true`, `FERUN_HOSTED_TEST_VOLUME`, and `FERUN_TEST_CARGO`. |

The fixture sets an isolated `CARGO_HOME`, `CARGO_NET_OFFLINE=true`,
`CARGO_INCREMENTAL=0`, and removes inherited target/build-dir, wrapper, and
Rust flag settings for every Cargo and Ferun child. It does not change any
global Cargo or rustup state. Every test mutation passes an explicit
`--audit`; tests never exercise the product's account-derived default
destination, which would write outside the disposable fixture.

Every mutating test (`gc --apply`, `dedupe --apply`) passes:
- canonical, fixture-owned Cargo target directories (never a project root and
  never a possibly-inherited `CARGO_TARGET_DIR`), and
- an explicit `--audit` path under `fixture/audit`, outside every target root,
  which the helper asserts before spawning Ferun.

The target roots are canonicalized and checked to stay under the fixture root
and to carry Cargo's exact `CACHEDIR.TAG` signature, so a fixture path cannot
alias or smuggle in a real project target.

## Running

```sh
cargo test --test build_space_manager
cargo test --test cli_safety
cargo test --test gc_safety
cargo test --test build_space_manager dedupe_ -- --nocapture
cargo test --test build_space_manager gc_ -- --nocapture
cargo test --test build_space_manager external_sigkill_after_real_macos -- --nocapture
cargo test --test build_space_manager interrupted_in_place_dedupe -- --nocapture
```

The Linux interruption test spawns an `#[ignore]`d child entry
(`linux_fidedupe_worker_entry`) with the test binary itself; a normal run
reports it ignored and the parent test drives it.

On a mounted filesystem:

```sh
FERUN_FIXTURE_ROOT=/Volumes/FerunFixtures \
FERUN_FIXTURE_EXPECT_COW=yes \
cargo test --test build_space_manager
```

Unsupported-FS negative case:

```sh
FERUN_FIXTURE_ROOT=/mnt/ext4-fixture \
FERUN_FIXTURE_EXPECT_COW=no \
cargo test --test build_space_manager
```

## Coverage

- `du`: versioned JSON, real known bytes/files, duplicate candidates, zero
  filesystem mutation, effective `idle_days`/`stale_days` reporting.
- `dedupe`: read-only dry-run, real byte-identical fixture candidate, CoW clone
  apply, content/length/mode/mtime/nlink preservation, a write-isolation probe
  proving copy-on-write, audit records, and Cargo freshness + tests after the
  clone. On `EXPECT_COW=no` the same candidate must be untouched and the report
  must state the limitation.
- `dedupe` Linux positive evidence: a successful `dedupe-clone` audit record
  with the destination's logical length, a live native reflink probe, inode
  preservation (in-place `FIDEDUPERANGE`), and `filefrag -v` shared-extent
  evidence when the tool is available. Unchanged bytes alone are never accepted
  as clone proof; missing `filefrag` is printed as an explicit limitation.
- `gc`: dry-run is non-destructive; `--apply` must audit every real stale-unit
  or incremental eviction, attribute each removed path, and leave a warm Cargo
  build and runnable binaries. Recompiles after GC are attributed to evicted
  units; unexplained recompiles fail the test. A dedicated incremental-only
  case requires at least one real incremental-directory deletion, an explicit
  audit entry, and all live outputs fresh. The kill-during-quarantine case
  expects the settled preexisting-quarantine guard: the interrupted entry is
  retained and diagnosed report-only, never deleted, while Cargo's rebuilt path
  and its fresh outputs stay untouched.
- Concurrency: a real Cargo build blocks inside `build.rs` via a file handshake.
  Ferun must return promptly with a lock/skip result before the release file is
  written, then the build must complete and stay warm. No sleep-only oracle.
- CLI trial safety: apply must refuse without explicit audit, without explicit
  direct Cargo target roots (or explicit config roots), for project/profile/
  untagged paths, for an audit path inside a target, and for `--apply=false`.
  On Windows every apply is refused before config load, lock, audit creation, or
  any mutation while audited-handle privacy is pending; that refusal is tested,
  and Windows e2e apply assertions are not claimed. Native ReFS positive/block
  clone and NTFS negative tests remain in the Windows platform module.
- macOS interruption: a real SIGKILL is sent to the spawned Ferun process only
  after the backend's private transaction record says `state staged` and
  carries `staged-id` (identity confirmed) and the staged payload has the full
  destination size, all under the destination's parent directory. The test
  freezes the child with SIGSTOP, rechecks that both still exist (so a rename
  has not won the race), then SIGKILLs it. The next `dedupe --apply` must remove
  the interrupted transaction, audit it, preserve all large duplicate content,
  and leave Cargo fresh. No live user process is signalled.
- Linux interruption: the Linux backend has no staging path. A test-compiled
  worker performs a real native `FIDEDUPERANGE`, writes a checkpoint only after
  the kernel confirms shared bytes, and waits; the test then SIGKILLs it
  externally. Destination bytes, inode, length, mtime, mode and source content
  are verified, and a subsequent product apply must complete. This replaces the
  previous false success that waited for a staging temporary the in-place
  backend never creates.
- macOS debug info: after removing a real `CARGO_INCREMENTAL=0` `nlink=1`
  `.rcgu.o`, Cargo must report all artifacts fresh and both `RUST_BACKTRACE=full`
  and an LLDB breakpoint must resolve the fixture `lib.rs` source line. The
  positive fixture is built with a real legacy-only `.cargo-lock` Cargo so the
  loose-object path is actually exercised; a complete three-lock profile is
  settled report-only and would make the assertion vacuous.
- macOS transitional locks: a real Cargo 1.96–1.99 complete three-lock profile
  (legacy `deps`/`.fingerprint` tree) is built with an independently verified
  `nlink=1` object/rlib pair and a real 96 KiB duplicate. `gc --apply` and
  `dedupe --apply` must refuse with the "co-location unproven" reason, exit
  non-zero, perform zero operations, and leave every byte, inode, link count,
  mtime, and lock protocol unchanged. A refused no-op is never counted as a
  successful GC/dedupe claim.

## Notes and limits

- The macOS kill/interruption test uses a real 128 MiB duplicate group so the
  backend's post-clone byte comparison keeps the transaction observable. It
  signals only the Ferun child it spawned, never a live user process.
- The macOS test does not hardcode private staging names. It discovers new
  entries under the destination parent/profile/target roots, waits for the
  full-size staged payload and a record explicitly marked `state staged` with
  `staged-id`, then freezes and kills. A kill before identity is recorded is
  deliberately avoided.
- On Linux, in-place `FIDEDUPERANGE` is atomic per successfully shared range and
  creates no staging directory. Interruption safety is therefore verified with
  the test-compiled native worker checkpoint described above. If the kernel or
  filesystem cannot perform a real share, the test fails or records an explicit
  limitation; it never treats unchanged bytes as a clone.
- On Windows, the CLI trial refuses all apply operations before any write until
  audited-handle privacy exists. e2e Windows apply assertions are deliberately
  not claimed. Native ReFS positive/block-clone and NTFS negative backend tests
  remain in `src/clone_backend/windows.rs` and are untouched by the CLI trial.
- LLDB is required unless `FERUN_FIXTURE_LLDB_UNAVAILABLE=1` is set. On hosted
  environments that forbid debugger attach, set the flag and record the
  limitation; do not silently claim LLDB evidence.
- Dedupe can report unsupported on filesystems without a verified clone
  backend. `FERUN_FIXTURE_EXPECT_COW=no` covers that negative case; a `yes`
  expectation never passes without a real change. Filesystem type detection
  uses `statfs(2)`/`fsutil`, never `stat -f %T` (which is a file type on
  macOS); an explicitly required positive fixture fails rather than reporting
  an unknown filesystem as a pass.
- On Windows, `FERUN_FIXTURE_EXPECT_COW=yes` verifies that the fixture volume
  advertises ReFS/Dev Drive block cloning via `fsutil fsinfo volumeinfo`; the
  actual clone is exercised by the platform module tests, not by CLI apply.
  `no` (NTFS) expects no change.
