# Member reuse fallback (D1) and debugger limits (D6)

Status: implemented on `fix/member-reuse-linked-units` from
`origin/main@b08522d6692e23eac55002cd4f093f98c197f2bd`. Local member reuse
remains explicitly opt-in and off by default.

## D1: only ordinary `lib`/`rlib` units are reusable

`ferun seed --reuse-members` may preserve a local path-package modern whole
unit only when all of the following hold:

* Cargo metadata identifies exactly one matching library target with
  `kind=["lib"]` and `crate_types=["lib"]` (the default `[lib]` layout), or
  `kind=["rlib"]` and `crate_types=["rlib"]` (an explicit
  `crate-type=["rlib"]`).
* The fingerprint class is `lib-<target>` and Cargo's existing fingerprint,
  dep-info, source-byte, package-inventory and dependency-edge checks pass.
* The unit contains exactly one `.rlib` and one `.rmeta`, and no other
  linkable output. Codegen `.o` files and `.d` records are compilation
  bookkeeping and are allowed.

The only exception is an exact local `proc-macro` target
(`kind=["proc-macro"]`, `crate_types=["proc-macro"]`). It is retained only as a
compilation-time input and must contain one platform proc-macro dylib/so, not
an rlib, static archive, or mixed output set. A dependency proc-macro may be
admitted without an uplift when Cargo does not uplift it; a root proc-macro
without its expected uplift still fails closed.

Every other shape is excluded as `unsupported-target` (or `unverified` when
the metadata/output evidence is missing or ambiguous):

* linked bins;
* test and lib-test harnesses, including `test-lib-*` and `test-bin-*` classes;
* benches and examples;
* cdylibs, dylibs and static libraries;
* packages with mixed crate types such as `["rlib", "cdylib"]`;
* unknown or ambiguous output sets, missing targets, and duplicate library
  targets.

Exclusions still propagate through the observed reverse dependency graph. The
whole-target members arm still prunes every rejected local unit and every
uplift alias owned by it. Both whole-target arms inspect `debug/examples` for
binary and library aliases. Each alias must match exactly one pruned local
unit's output; a check-only unit does not claim a linked output. Cargo's `.d`
sidecar must name a proven sibling alias (a multi-crate-type example shares
one sidecar). Unsupported, unowned, unsafe, or ambiguous entries in that
directory refuse the plan rather than surviving the clone. Registry/git terminal
handling, GC/dedupe behavior, configuration/install/tool selection, and the
default-off CLI contract are unchanged.

## D6: debugger source maps are manual and limited

Evidence was collected in a scratch-only, inert Rust fixture; no Ferun
`seed`, `install`, `maintain`, `--apply`, scheduler, or other live product
operation was run, and the repository was read only. Environment: macOS
26.7.2 arm64, rustc 1.100.1, and Apple `/usr/bin/lldb`
(`lldb-2103.0.34.407`; the Homebrew LLVM 22.1.0 `lldb` first on `PATH` was not
used). The scratch report's evidence-assertion script was re-run successfully;
the product repository stayed read-only.

The fixture built one donor rlib, linked two independently compiled receiver
programs against that same rlib, then renamed the donor tree away. Relevant
scratch hashes:

* donor `libdonor.rlib`:
  `ccfb306226339f3d1dc880f8dbd47fcc6fd3e12ee9f7d2f961dcf1ce97c56dac`
* receiver A:
  `51b91f3b891eb080e0280202d073e4c6a5601d44527f919e6c8c0af824ee9a8a`
* receiver B:
  `9e7b1799008c37c6605565ab0b59f1f3ad2117426436877c5e0974e19f35b77d`

Observed behavior:

* **Manual maps work after donor deletion.** With
  `settings set target.source-map <donor> <receiver-root>` installed before
  breakpoint/file resolution, exact donor absolute breakpoints and
  current-root absolute breakpoints resolve on both relinked receivers A and B
  after the donor tree is gone; the displayed source and marker belong to the
  current receiver.
* **`-O`/`-S` are not an automatic per-target hook.** Stock
  `--one-line-before-file` and `--source-before-file` can install a default map
  before file loading, but there is no stock "target created" hook. Distinct
  maps per target must be set explicitly after each `target create` and before
  that target's breakpoints. Pre-creating targets with `-S` plus a positional
  executable also creates an extra unmapped target.
* **A stop hook is too late.** Setting the map at the first stop (for example
  in `main`) leaves a donor-path breakpoint pending; the process can run to
  completion without hitting it. Setting the map after a breakpoint request
  does not repair that request.
* **A root-wide reverse map can misroute current files.** Mapping the whole
  donor root to the current root rewrites absolute breakpoints for files that
  are already under the current root, turning a local
  `<root>/src/main.rs` breakpoint into a pending donor path. Use a
  donor-scoped prefix (for example `<donor>/src` to
  `<root>/donor-src`), not a root-wide replacement.
* **No map still has line-table addresses but no usable source.** After donor
  removal the breakpoint may still fire from the line table, but `source list`
  has nothing to show and the compile unit still names the missing donor path.
* **Cwd module lookup is a helper risk.** Plain Apple LLDB ignores a cwd
  `.lldbinit` by default, but `--local-lldbinit` executes it and
  `target.load-cwd-lldbinit true` makes later launches execute it. LLDB's
  Python `sys.path` ends with `.`, so `script import cwdmod` loads a cwd module
  by bare name. A trusted helper must not enable cwd init and must import its
  Python module by absolute path (or sanitize `sys.path`).

Limits: this does not establish automatic per-target mapping, does not make
CodeLLDB's separate `sourceMap` automatic, and does not restore Mach-O `N_OSO`
debug-map references to donor target object files. It also makes no APFS space
claim and no claim about unseen unit counts. Ferun installs no `~/.lldbinit`
and no mapping implementation.
