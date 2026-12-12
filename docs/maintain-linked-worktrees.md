# Maintained linked worktrees

`ferun maintain --inputs FILE` already validates the explicit targets. When one
of those worktrees is a real Git repository, maintenance now also discovers the
linked worktrees registered in its common Git directory and maintains their own
local `target` directories. Each discovered target keeps its own stable
path-digest audit file and `.maintenance.jsonl` sidecar under the configured
audit directory.

Discovery is strict and fail-closed:

* Git records are read through bounded, no-follow, owner/ACL/ancestor/identity
  checked descriptors; no Git process is started.
* The registered `gitdir` must bind exactly to the worktree's `.git` pointer,
  and that pointer must bind back to the exact admin record.
* Locked, prunable/missing, disappearing, unbuilt, or duplicate targets are
  skipped without collateral failure.
* Unsafe paths or live binding mismatches are refusals, not skips.
* A repository with conflicting explicit Cargo binaries aborts discovery
  before any maintenance.

Explicit targets always take priority over a discovered spelling. Discovered
targets reuse the existing Cargo, volume, lock, target, and trust controls; they
do not create a second cache or lock.