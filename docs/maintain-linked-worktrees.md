# Registered linked-worktree discovery

`ferun maintain --inputs FILE` already validates the explicit targets. When one
of those worktrees is a real Git repository, maintenance now also discovers the
linked worktrees registered in its common Git directory. Discovery does not
authorize writes. A valid built target is reported as
`refused` with reason `mutation-binding-unavailable`; it creates no audit or
evidence sidecar. Explicit targets still run normally. The exit status is
non-zero when any discovery is refused.

Automatic maintenance is blocked until G4, ordinary GC, and dedupe can bind
their acquired locks and actual mutation handles to the discovered target
identity. Snapshot checks alone cannot establish that binding.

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
* Worktree/target deduplication uses native `(device, inode)` identity with
  explicit entries claiming their identities first.

The macOS report destination is checked against bounded discovered trees,
including locked and unbuilt worktrees. Explicit targets always take priority
over a discovered spelling.
