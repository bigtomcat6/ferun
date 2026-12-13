# Registered linked-worktree maintenance

`ferun maintain --inputs FILE` validates the explicit targets. When one of
those worktrees is a real Git repository, maintenance also discovers the linked
worktrees registered in its common Git directory. A discovery is not a second
kind of writer: it forms the same in-memory maintenance entry as an explicit
target (worktree, `<worktree>/target`, the exact configured Cargo spelling, and
a derived audit path) and then runs the identical proof, G4, ordinary GC,
dedupe, held-lock, outcome, and exit-code flow.

Each admitted entry is rechecked once immediately before that handoff through
anchored descriptors: the target `(device, inode)` identity and the complete
registered binding/trust set. A target or worktree that disappeared, or a
target identity that changed, is an individual skip. Unsafe paths, changed Git
records, and changed bindings are typed refusals, not skips. There is no second
guard after the handoff; traversal after it has the same pre-existing
path-replacement surface as an explicitly configured target.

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
  admission is an individual skip.
* Unsafe paths or live binding mismatches are refusals, not skips.
* Explicit targets and their Cargo spelling are authoritative. A repository
  whose explicit targets name conflicting Cargo binaries refuses only that
  repository's discoveries; other repositories and every explicit target
  continue.
* Proposed audit and sidecar names are reserved before any write,
  against every explicit/discovered worktree and target plus the configured
  inputs, audits, and evidence files. Real filesystem aliases are resolved by
  directory/file identity; ambiguous missing non-ASCII names on the same
  parent fail closed.
* A discovered target whose canonical/anchored tree contains a configured
  inputs, audit, or evidence file is refused at planning, because ordinary GC
  could remove that protected file. Contained absent evidence leaves and APFS
  aliases are compared by the captured target identity.
* Worktree/target deduplication uses native `(device, inode)` identity with
  explicit entries claiming their identities first.

The macOS report destination is checked against bounded discovered trees,
including locked and unbuilt worktrees. Explicit targets always take priority
over a discovered spelling.
