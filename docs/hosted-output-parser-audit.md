# PR #4 external command-output parser audit

Scope: the compression/audit slice at `8af2cb6` and the shared test support it
uses. This audit does not change GC, dedupe, local-reuse, `.o` nlink, or launchd
semantics.

## Findings

Every command site that consumes structured output checks the exit status before
parsing it, except where the exit status is itself the sole signal:

| Site | Output consumed | Status handling | Genuine-sample coverage |
| --- | --- | --- | --- |
| `src/install/hook_runner.rs` `df_reading` | `/bin/df -kP` | rejects spawn failure and nonzero status before parsing | captured macOS APFS output; live Linux hosted probe |
| `src/install/hook_runner.rs` `resolve_git_path` | `git rev-parse` | rejects nonzero status and empty output | live real `git rev-parse` test |
| `src/install/scheduler/systemd_user.rs` `show` | `systemctl --user show` | rejects nonzero before parsing | captured Ubuntu timer/service and full-property `basic.target` output; live hosted full-property probe |
| `src/install/scheduler/systemd_user.rs` `manager_unit_paths` | `systemctl --user show -p UnitPath --value` | rejects nonzero before parsing | captured Ubuntu `UnitPath` output; live hosted `UnitPath` probe |
| `src/install/scheduler/launchd.rs` | `launchctl print` | uses numeric status only; stdout is never identity evidence | existing numeric-only tests |
| `src/install/mod.rs` `scoped_hooks_path` / `global_hooks_path` | `git config --get` | treats exit 1 as absent and every other nonzero as an error | install regressions with real Git config |
| `src/cargo_scope.rs` `run_metadata_checked` | `cargo --version`, `cargo metadata` | rejects nonzero before parsing | captured Cargo 1.100.1 version and metadata; real scope tests |
| `src/cargo_scope.rs` `metadata_filter_platforms` | `rustc -vV`, `rustc --print target-list` | rejects nonzero before parsing | captured hosted `rustc -vV` |
| `src/seed/member_trial.rs` `require_pinned_cargo` | `cargo --version` | rejects nonzero and reports status/stdout/stderr | captured Cargo 1.100.1 version |
| `src/seed/member_trial.rs` `run_package_list` | `cargo package --list` | rejects nonzero before parsing | live real Cargo `package --list` test |
| `src/seed/member_trial.rs` raw dep-info | rustc `.d` text | output file is read after a successful real rustc run | live real rustc `--emit=dep-info` test |
| `src/seed/entry.rs` `run_full_metadata_command` | `cargo metadata` | rejects nonzero before parsing | captured hosted metadata |
| `tests/support/fixture.rs` `cargo_version_text` | `cargo --version` | command helper rejects nonzero; parser test is direct | captured hosted Cargo version |
| `tests/support/process.rs` `parse_cargo_artifacts` | `cargo --message-format=json` | callers reject nonzero; malformed lines are skipped as Cargo progress text | captured hosted build messages |
| `tests/hosted_gc_loose.rs` `frame_has_location` | full `RUST_BACKTRACE=full` stderr | the ignored live regression requires a nonzero panic exit before matching; the non-ignored matcher test reads the captured transcript directly | captured raw failing `hosted_gc_loose` stderr from run 47786309111 |

Shell and PowerShell harness parsing was reviewed with the same rule. The
existing `tests/hosted_install_contract.rs` and
`tests/hosted_systemd_contract.rs` static checks already constrain their
invocation surfaces; the new `static-output-fixtures` job adds formatting, Bash
syntax, and the fixture/contract checks without running an install or scheduler.

## Changes made by this audit

- `require_pinned_cargo`, `parse_df_reading`, `parse_show`, and
  `parse_unit_paths` now name the observed value/line in failure diagnostics.
- `tests/support/fixture.rs` now reports observed stdout and stderr when a
  Cargo version probe fails, instead of only its status.
- Genuine hosted samples live under `tests/fixtures/hosted-output/` with
  provenance and Blake3 hashes. `tests/hosted_output_contract.rs` rejects edited,
  unreferenced, or unprovenanced samples and requires the static CI job and the
  root `AGENTS.md` rule.
- `tests/hosted_gc_loose.rs` now reads the complete raw
  `report/fixture-gc-loose.stderr.log` from run 47786309111 (artifact
  `scenario-one-preflight-ci-ferun-members-47786309111-1`) instead of an inline
  frame excerpt. The capture is a failing hosted transcript: it retains the
  outer harness assertion and the fixture binary's full Rust 1.100.1 x86_64
  backtrace. The non-ignored `frame_has_location` test consumes the whole
  transcript as a static parser sample; the ignored live regression itself is
  not exercised by the static parser jobs.
