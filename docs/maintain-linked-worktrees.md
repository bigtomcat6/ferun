# Maintained linked worktrees

`ferun maintain --inputs FILE` already validates the explicit targets. When one
of those worktrees is a real Git repository, maintenance now also discovers the
linked worktrees registered in its common Git directory and maintains their own
local `target` directories. Each discovered target keeps its own stable
path-digest audit file and `.maintenance.jsonl` sidecar under the configured
audit directory.

Discovery is strict and fail-closed:

* Git records are read through bounded, no-follow, owner/ACL/ancestor/identity
  checked descriptors; no Git process is started. The original traversed
  ancestry is validated component by component instead of being canonicalized
  away: a symlink or `..` alias in a pointer path is refused. Ordinary Git
  relative `commondir` records such as `../..` are followed through held
  directory descriptors.
* The registered `gitdir` must bind exactly to the worktree's `.git` pointer,
  and that pointer must bind back to the exact admin record by descriptor
  identity and canonical spelling.
* Locked, prunable/missing, disappearing, unbuilt, or duplicate targets are
  skipped without collateral failure. A discovered target removed after
  admission but before its first write is an individual skip; later targets
  still run. Failures after a write remain real partial errors.
* Unsafe paths or live binding mismatches are refusals, not skips.
* Explicit targets and their Cargo spelling are authoritative. A repository
  whose explicit targets name conflicting Cargo binaries refuses only that
  repository's discoveries; other repositories and every explicit target
  continue.
* Audit and sidecar names are reserved for the complete run before any write,
  against every explicit/discovered worktree and target plus the configured
  inputs, audits, and evidence files. Real filesystem aliases are resolved by
  directory/file identity; ambiguous missing non-ASCII names on the same
  parent fail closed.
* Worktree/target deduplication uses native `(device, inode)` identity with
  explicit entries claiming their identities first.

Explicit targets always take priority over a discovered spelling. Discovered
targets reuse the existing Cargo, volume, lock, target, and trust controls; they
do not create a second cache or lock.
