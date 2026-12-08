# Hosted macOS sample capture for PR #5

This directory is the standalone sample-capture seam for the B/PR #5 scenario
parsers. It records the exact raw output of the external commands those parsers
consume on a disposable GitHub-hosted macOS runner. It is not part of the
experiment matrix, the scenario preflight, or the replay-test suite.

The registered `experiment-capture` workflow has two dispatch-only modes. It
has no push, pull-request, schedule, or gate trigger; an operator runs it
manually from the reviewed branch.

* `apfs` (the default) is the identity diagnostic
  (`capture_apfs_identity.py`). It creates one disposable sparse APFS image,
  records the exact `diskutil`/`hdiutil`/`mount` streams and the Python
  `st_dev`/`statvfs f_fsid`/nofollow device-node `st_rdev` identity around the
  attach lifecycle, then detaches and removes only that image and mountpoint.
* `signals` is a small read-only parser capture
  (`capture_signal_samples.py`). It records a deliberate no-argv `mdutil`
  usage error for the non-zero status branch, `mdutil -s` against a
  known-missing private temp path as a status-zero invalid-path negative, and
  the exact production `stat -f '%z'` command against a scratch file with a
  known byte size. The no-argv probe is explicitly not a normal `-s path`
  invocation; no genuinely non-zero normal status path is known.

The older generic sample-capture script remains available for a deliberate
manual run but is not wired to a trigger.

## Safety boundary

* `contents: read`, no secrets, no `pull_request_target`, no self-hosted
  runner, and every action is pinned by a full commit SHA.
* No Ferun install, seed, maintain, `--apply`, or launchctl mutation of a
  developer machine. The capture script never imports or invokes Ferun.
* The only mutations are on the disposable runner: one small sparse APFS image
  under the runner temporary root, one uniquely named transient LaunchAgent in
  the runner GUI domain, and tiny Git/Rust/C fixtures in the same temporary
  root. The image is detached and removed; the LaunchAgent is booted out.
* The signals mode creates only one scratch file and one private work directory
  under `RUNNER_TEMP`, then removes the work directory. It runs `mdutil` only
  for a usage error and a missing-path status read; it does not change indexing
  state. It does not touch the product, a service manager, or a preflight.
* Raw stdout and stderr are never rewritten. A separate `manifest.json` records
  argv, cwd, allowlisted environment overrides, expectations, hashes, macOS
  build, runner image, and GitHub run identity. The manifest does not dump the
  ambient environment or a secret.
* Any `launchctl print` may return a live job and its environment, even for
  a target expected to be absent. Only the exact GUI missing-service diagnostic
  for the requested fixture, with empty stdout and exit 113, is eligible for
  raw publication. Newlines are normalized only for comparison. All other
  print results retain status but never expose raw streams, keys, values, or
  stream hashes/lengths.
* The capture script requires GitHub-hosted macOS and an absolute `RUNNER_TEMP`.
  It creates its own private work directory there and requires a fresh `--out`
  strictly below `RUNNER_TEMP`. The workflow creates a fresh upload root each
  run. Probes share a four-minute budget with a 45-second per-probe ceiling;
  emergency cleanup calls have an independent eight-second timeout. The
  capture step has a five-minute hard limit.

### Signals artifact

```text
artifact/
  manifest.json                        # commands, macOS, image, run, hashes
  raw/mdutil.usage_no_argv.stdout      # exact bytes
  raw/mdutil.usage_no_argv.stderr      # exact bytes
  raw/mdutil.usage_no_argv.status      # decimal exit status plus one newline
  raw/mdutil.missing_path.stdout       # exact bytes
  raw/mdutil.missing_path.stderr       # exact bytes
  raw/mdutil.missing_path.status       # decimal exit status plus one newline
  raw/stat.size_exact.stdout           # exact bytes
  raw/stat.size_exact.stderr           # exact bytes
  raw/stat.size_exact.status           # decimal exit status plus one newline
```

The manifest `samples` entries carry the exact argv, cwd, expectation, status,
stream hashes, and subject (usage error, missing path, or scratch file) for
replay. The known-missing path is expected to exit zero with an exact
`Error: invalid path` stdout; it is a useful negative, never the non-zero gate.
The no-argv usage probe is expected to exit non-zero but is not a normal
`mdutil -s path` invocation. The separate static replay module
`tests/test_signal_samples.py` reads the authentic run 47977579704 and
47978735621 artifact fixtures and runs their bytes through the production
`stat_size` helper and `mdutil_reports_disabled` parser. Run 47978735621 is
the first artifact with the usage probe; it is labeled usage-only, and the
replay proves the production status gate refuses its exit-64 stream instead of
treating it as a normal-path non-zero.

## Artifact layout

```text
artifact/
  manifest.json                  # commands, macOS, image, run, hashes, summary
  catalog.json                   # machine-readable sample catalog (id/argv/group)
  commands/                      # LLDB command files used by the samples
  fixtures/                      # tiny Rust and C source fixtures
  raw/<sample-id>.stdout         # exact bytes, never modified (published only)
  raw/<sample-id>.stderr         # exact bytes, never modified (published only)
  raw/<sample-id>.status         # decimal exit status plus one newline
```

`raw/<sample-id>.status` is separate metadata, not part of raw stdout/stderr.
A timeout is status `124`; an exec/spawn failure is status `127`; both are
explicit in `manifest.json` (`timed_out`, `spawn_error`). The manifest's
`expected` field is `zero`, `nonzero`, or `any`, and `required` identifies the
samples whose absence or mismatch makes the capture incomplete.

Each manifest sample also has `published`. If `published` is `false`, only
`raw/<id>.status` is available; `withheld_reason` is fixed text. The top-level
`summary` has `withheld` and `withheld_ids`.

## Sample catalog

### meta

Runner and toolchain identity: `meta.sw_vers`,
`meta.sw_vers_product_version`, `meta.sw_vers_build_version`,
`meta.uname_a`, `meta.uname_m`, `meta.sysctl_ncpu`,
`meta.sysctl_memsize`, `meta.df_root`, `meta.df_runner_temp`,
`meta.xcode_select`, `meta.xcodebuild_version`, `meta.lldb_version`,
`meta.xcrun_find_lldb`, `meta.xcrun_find_dwarfdump`,
`meta.dwarfdump_version`, `meta.clang_version`,
`meta.cargo_version_verbose`, `meta.rustc_version_verbose`.

### disk

Read-only system-volume evidence:

* `disk.diskutil_plist_root`, `disk.diskutil_plist_data` — exact
  `diskutil info -plist /` and `/System/Volumes/Data` bytes.
* `disk.diskutil_text_root`, `disk.diskutil_text_data` — text counterparts.
* `disk.df_root`, `disk.df_data` — `df -kP` used-KiB shape.
* `disk.mount` — `/sbin/mount` lines used by `mount_source()`.
* `disk.stat_identity_*`, `disk.stat_dev_*`, `disk.stat_mode_*`,
  `disk.stat_lp_*`, `disk.stat_owner_*` — Darwin `stat -f` formats.
* `disk.realpath_python_*` — `os.path.realpath`; `disk.python_stat_*` —
  Python `os.stat` identity fields; `disk.realpath_command_*` —
  `realpath(1)` when present, otherwise the macOS spawn-failure shape.
* `disk.ls_blde_*` — `ls -blde` ancestry/ACL shape.
* `disk.mdutil_status_*` — read-only Spotlight status on `/` and Data.

### volume

A disposable 1 GiB APFS sparse image. All paths are real paths under the
runner temporary root.

* `volume.hdiutil_create`, `volume.hdiutil_attach_plist` — exact
  `hdiutil create` and `hdiutil attach -plist -nobrowse -mountpoint` bytes.
* `volume.diskutil_plist`, `volume.diskutil_text`, `volume.mount`,
  `volume.hdiutil_info_plist_attached`, `volume.df`,
  `volume.stat_identity`, `volume.realpath_python`, `volume.ls_blde`.
* `volume.chmod_acl_allow`, `volume.ls_acl_allow`,
  `volume.chmod_acl_deny`, `volume.ls_acl_deny` — Darwin ACL rows.
* `volume.mdutil_status_initial`, `volume.mdutil_enable`,
  `volume.mdutil_status_enabled`, `volume.mdutil_disable`,
  `volume.mdutil_status_disabled` — enabled and disabled parse shapes.
* `volume.mdutil_status_sentinel`, `volume.mdutil_disable_sentinel`,
  `volume.mdutil_status_disabled_sentinel` — the scenario's
  `.metadata_never_index` / `.fseventsd/no_log` state.
* `volume.hdiutil_detach` (and `volume.hdiutil_detach_force` if needed),
  `volume.mount_after_detach`, `volume.hdiutil_info_plist_detached`,
  `volume.diskutil_plist_after_detach` — present/absent transitions.

### launchctl

One uniquely named transient job in `gui/<uid>`, with `RunAtLoad=false` and a
two-second `/bin/sleep` program. No product job, receipt, or plist is touched.

* `launchctl.print_absent_before_bootstrap` — missing target shape.
* `launchctl.plutil_lint`, `launchctl.bootstrap`.
* `launchctl.print_present_idle` — registered, never exited.
* `launchctl.kickstart`, `launchctl.print_running`.
* `launchctl.print_completed` — `state = not running`, one run, exit zero.
* `launchctl.bootout`, `launchctl.print_absent_after_bootout`,
  `launchctl.print_absent_system` — absent shapes in both domains.

The idle, running, completed, and system-domain print probes are exit-only.
The GUI absence streams are replayable only when the exact diagnostic matches;
if it does not match before bootstrap, the job is not bootstrapped. There is no
host-wide `print-disabled` sample in this capture.

### git

An isolated `HOME`/`GIT_CONFIG_GLOBAL` fixture. No global developer config is
read or written.

* `git.version`, `git.init`, `git.status_before_add`, `git.add`,
  `git.status_staged`, `git.commit`.
* `git.rev_parse_head`, `git.rev_parse_show_toplevel`,
  `git.rev_parse_git_common_dir`, `git.rev_parse_git_path_hooks`.
* `git.worktree_add` — `git -c core.hooksPath=/dev/null worktree add --detach`.
* `git.worktree_list_porcelain`, `git.status_worktree`,
  `git.ls_files_stage`, `git.cat_file_commit`.
* `git.config_hooks_absent`, `git.config_hooks_set`,
  `git.config_hooks_present`, `git.config_hooks_unset`,
  `git.config_hooks_absent_after_unset` — the exact unset exit shape.
* `git.rev_parse_zero_oid` — a 40-zero object name resolves successfully; the
  all-zero pin placeholder must be rejected by the caller's explicit validator.
* `git.rev_parse_missing_ref`, `git.config_missing` — nonzero lookup shapes.
* `git.worktree_remove`, `git.worktree_list_after_remove`.

### cargo

A tiny two-crate workspace (`dep`, `capture-app`) with
`debug = 2`, `incremental = false`, `CARGO_INCREMENTAL=0`, and an isolated
`CARGO_HOME`/target directory. The workflow provisions the exact Rust 1.100.1
toolchain with runner `rustup` and exports absolute `CAPTURE_CARGO` and
`CAPTURE_RUSTC` paths. The script requires those paths and sets `RUSTC` for
Cargo rather than using a compiler from PATH. The sequential build probes have bounded
timeouts and dependent Rust/DWARF/LLDB probes are skipped if the clean or fresh
Cargo build fails.

* `cargo.version_verbose`, `rustc.version_verbose`.
* `cargo.metadata_no_deps`, `cargo.metadata_full`.
* `cargo.build_json_clean` — first clean build JSONL.
* `cargo.build_json_fresh` — second build JSONL with `fresh: true`.
* `cargo.build_verbose_fresh` — `-v` Fresh lines.
* `cargo.tree`.
* `cargo.rustc_compile_extern` — the scenario `compile_unit` shape: stock
  `rustc`, `-C debuginfo=0`, exact `.rlib` via `--extern`, and
  dependency/native search directories. The caller source is an external
  `rustc` consumer (not the Cargo app) and prints `PROVENANCE_CALLED` at
  runtime.

### macho

* `macho.file_app`, `macho.otool_L_app`, `macho.otool_l_app`,
  `macho.otool_hv_app`, `macho.size_app`, `macho.nm_gU_app`.
* `macho.codesign_display_app`, `macho.codesign_verify_app`,
  `macho.codesign_entitlements_app` — linker-signed Rust executable.
* `macho.file_dep_rlib`, `macho.otool_l_dep_rlib`; `macho.file_dep_object`,
  `macho.otool_l_dep_object`, `macho.size_dep_object`.
* A C fixture compiled with `-Wl,-no_adhoc_codesign`:
  `macho.clang_compile_unsigned`, `macho.file_c_unsigned`,
  `macho.otool_L_c_unsigned`, `macho.otool_l_c_unsigned`,
  `macho.codesign_display_c_unsigned` (nonzero),
  `macho.codesign_verify_c_unsigned` (nonzero),
  `macho.codesign_entitlements_c_unsigned` (nonzero).
* The compact C object: `macho.clang_compile_object`,
  `macho.file_c_object`, `macho.otool_l_c_object`.
* The same C fixture after ad-hoc signing:
  `macho.codesign_sign_c`, `macho.file_c_signed`,
  `macho.codesign_display_c_signed`, `macho.codesign_verify_c_signed`,
  `macho.codesign_entitlements_c_signed`.

### dwarfdump

macOS keeps the Rust CU data in the `.rlib` member object, not in the linked
executable. The capture records both shapes:

* `dwarfdump.debug_info_app`, `dwarfdump.debug_line_app`,
  `dwarfdump.uuid_app` — linked executable.
* `dwarfdump.debug_info_rlib`, `dwarfdump.debug_line_rlib`,
  `dwarfdump.debug_frame_rlib` — exact `target/debug/libdep.rlib`.
* `dwarfdump.debug_info_dep_object`,
  `dwarfdump.debug_line_dep_object`,
  `dwarfdump.debug_frame_dep_object` — exact Cargo loose object.
* `dwarfdump.debug_info_c`, `dwarfdump.debug_line_c`,
  `dwarfdump.debug_frame_c` — tiny C executable (documenting the empty
  linked-executable shape).
* `dwarfdump.debug_info_c_object`, `dwarfdump.debug_line_c_object`,
  `dwarfdump.debug_frame_c_object` — tiny C object with a compact DWARF CU.

The Rust CU name has the `dep/src/lib.rs/@/dep.<hash>-cgu.N` shape the scenario
parser's `crate_root_of()` expects. The C object's CU has the direct
`capture.c` file shape.

### lldb

Tiny Rust and C fixtures. Command files are copied into `artifact/commands/`.

The Rust LLDB probes run the **external `rustc` caller** from
`cargo.rustc_compile_extern`, not the unrelated Cargo application. The caller
prints `PROVENANCE_CALLED` after the stopped dependency frame continues.

* `lldb.rust_scenario` — the scenario's `lldb_command_file` shape:
  breakpoint by absolute file:line, `run`, `frame info`,
  `PROVENANCE_DISPLAYED`, `source list` markers, `continue` (which emits
  `PROVENANCE_CALLED`).
* `lldb.rust_stack` — debug/function/file/stack:
  `frame info`, `frame variable`, `image lookup -v -a $pc`, `bt`.
* `lldb.rust_symbol_lookup` — `image lookup -n dep::marker`.
* `lldb.c_probe` — `capture_marker`, `frame info`, `frame variable`,
  `image lookup -v -a $pc`, `bt`, `source list --count 5`.

## Consuming a sample from replay tests

1. Read `manifest.json`; select the sample by `id`.
2. Require `published: true` before reading `raw/<id>.stdout` and
   `raw/<id>.stderr`. Exit-only replay can read `raw/<id>.status` even when
   both streams are withheld.
3. Use the manifest `argv`, `cwd`, `env_overrides`, and `notes` to bind the
   sample to the parser seam under test.
4. Treat dynamic values (device names, UUIDs, pids, run ids, absolute temporary
   paths, addresses) as shape examples, not fixed goldens. The manifest
   `catalog_version` identifies the sample layout.
