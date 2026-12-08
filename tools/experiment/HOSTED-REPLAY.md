# PR #5 hosted replay audit

Scope: the external-output parsers and exit-only paths added by PR #5
(`feat/v0.1-experiment-harness`, base `4f2f7f3`).  The replay suite is
`tools/experiment/tests/test_scenario_one_hosted_replay.py`; its raw samples
and bindings live outside the test code in
`tools/experiment/tests/fixtures/hosted-raw/`.

This audit intentionally separates three things:

1. **Authentic replay** - the production parser is executed against raw bytes
   captured from a real command on a real runner.
2. **Mapped existing test** - a production parser is exercised by an existing
   inert regression, but not yet against authentic raw bytes.
3. **Gap** - no authentic sample exists yet, or the production seam is not
   reachable from a static test without changing production lines.  A gap is
   listed as a gap; it is not converted into a pass.

No production acceptance rule was changed for this work.  Where the authentic
sample exposes a policy question (for example the current trusted-ACL
predicate or a missing `diskutil` plist field), the replay asserts the
production behaviour as it is and records the observation here.

## Captured samples and provenance

| Source | Location | Provenance | Status |
| --- | --- | --- | --- |
| Hosted sample capture run `47840685697` attempt 1 | `fixtures/hosted-raw/manifest.json`, `raw/` | Public GitHub Actions artifact `ferun-hosted-sample-capture-47840685697-1`, head `afe5b2515ebc51b6fea11cab7379ebf7e43a628e`, macOS 26.7.2 (25G332), `macos-26` arm64 | Partial capture, pruned to the 25 streams actually consumed by the replay (75 stdout/stderr/status files). The original 103-sample artifact had disk/git/launchctl/meta/volume; cargo/rustc were unavailable, so cargo/macho/dwarfdump/lldb never ran. Three successful `launchctl print` streams contained host-inherited `SSH_AUTH_SOCK` and were withheld; only safe absence and exit-only streams remain. D added mdutil, stat identity, launchctl absence/exit-only/domain-print streams from the same artifact. Unreferenced streams were pruned. |
| Secure hosted sample capture run `47845324951` attempt 1 | `fixtures/hosted-raw/secure/manifest.json`, `secure/raw/` | Public GitHub Actions artifact `ferun-hosted-sample-capture-47845324951-1`, head `8b3ce4f270db945ac118d594378b66349a3624f5`, macOS 26.7.2 (25G332), `macos-26` arm64 | Selected 14 byte-for-byte streams for cargo, dwarfdump, lldb, and Mach-O. D added the authentic `lldb.rust_stack` and `lldb.rust_symbol_lookup` streams. The collector's successful `launchctl print` path is exits-only by design; no inherited environment is captured. The app `otool -L` stream was overwritten by `otool -l` on the case-insensitive runner, so only the lowercase load-command stream is retained and replayed. |
| Formal scenario run `47956854960` attempt 1 | `fixtures/hosted-raw/formal/manifest.json`, `formal/raw/` | Public GitHub Actions artifact `scenario-one-formal-on-ferun-members-47956854960-1`, head `39528135b3fa31a5f5493b8e199538e53158d890`, macOS 26.6.1 (25G76), `macos-26-intel` x86_64 | One byte-for-byte stream: `lldb.fresh_hydration_no_hit` from `report/provenance/unit-fresh-hydration_context/lldb-phase1-recipient.log`. The recipient breakpoint was pending with no locations, the process launched and printed `PROVENANCE_CALLED`, then exited 0 without stopping. This is the genuine ran-no-hit probe that closes the prior LLDB gap. |
| Product scenario preflight run `47786309111` attempt 1 | `fixtures/hosted-raw/product/manifest.json` and `product/raw/` | Public GitHub Actions artifact from `experiment`, head `20d9f97cc928f7c8dfce8f5494b68fbf71850312` | Supplemental hosted product outputs pruned to the 6 streams consumed by the replay: raw `ferun.install/v1` report, maintenance envelope/sidecar, GC report/audit, bootstrap-before. The product `launchctl print` before/after streams contained host-inherited `SSH_AUTH_SOCK` and were withheld. |
| Product install-diagnostics run `47714072262` attempt 1 | `product/raw/product.bootstrap_before.stdout` | Public GitHub Actions artifact from `experiment`, head `2b0321f0396f446715365302f164c7729c1750ed` | Supplemental hosted product launchd diagnostic input actually consumed by the replay; unreferenced diagnostics outputs were pruned. |
| APFS identity diagnostic run `47952961679` attempt 1 | `fixtures/hosted-raw/apfs-identity/` (`manifest.json`, `report.json`, `commands.json`, `provenance.json`, `raw/`) | Public GitHub Actions artifact `ferun-apfs-identity-47952961679-1`, head `472d408edf2ec1861c64b9a95a0c100c4279b58e`, macOS 26 (25G76), `macos-26-intel` x86_64, `ImageOS=macos26`, `ImageVersion=20260824.0517.1` | Exact `diskutil info -plist`, `hdiutil info/attach -plist`, and `/sbin/mount` streams plus the exact capture `report.json` and `commands.json`. The measured, System, and Data filesystem identities come from the report's `statvfs/fstatvfs f_fsid` and nofollow device-node `st_rdev`; `st_dev` is retained only for path/FD accounting. The report's diagnostic `authority.all_pass` is false only because the pre-B `st_dev`-distinct assumption collides for `/` and `/System/Volumes/Data`; the new decision compares `f_fsid`, which is distinct. `global_streams.full_b_claim_possible=true`. |

Raw files are byte-for-byte copies.  The replay manifest never rewrites them.
The only transformation a replay may apply is the explicit disposable-root
prefix substitution in the test (for example
`/Users/runner/work/_temp/scenario-one/ferun-members` to a temporary root), so
that filesystem assertions can run on the static runner.  The substitution is
documented at the call site and is not used to change values or verdicts.

The root `AGENTS.md` hosted-parser rule applies repo-wide; for this PR #5 harness the equivalent sample location is `tools/experiment/tests/fixtures/hosted-raw/` (the product `tests/fixtures/hosted-output/` layout belongs to the B #4 slice).

The static workflow job sets `FERUN_HOSTED_REPLAY_REQUIRE_FULL=1`.  In that
mode every declared parser group and every deferred adapter must run; a
missing group is a hard failure.  Plain `unittest discover` (the smoke job)
replays the available groups and reports the missing groups as skips with the
exact reasons, so it cannot be mistaken for a full-capture pass.

## Test map

| Test | What it executes | Authentic sample | Status |
| --- | --- | --- | --- |
| `HostedReplayManifestTests.test_manifests_and_raw_hashes_are_fail_closed` | Manifest schema, per-file SHA-256/byte count, status file, sample references | all manifests | pass |
| `HostedReplayManifestTests.test_required_capture_groups_are_present` | Declared group coverage, fail closed under the static gate | all manifests | pass |
| `HostedReplayManifestTests.test_declared_gaps_are_mapped_to_missing_groups` | Required gap list equals absent groups | manifest summary + `replays.json` | pass |
| `HostedReplayManifestTests.test_required_groups_have_replay_bindings` | Every required group is actually referenced by a replay binding (no capture-only green) | all manifests + `replays.json` | pass |
| `HostedReplayManifestTests.test_withheld_launchctl_streams_are_absent` | Withheld launchctl raw streams cannot be redistributed | withheld metadata | pass |
| `ScenarioEmbeddedParserReplayTests.test_df_parser_replay_and_exit_paths` | `DF_SAMPLE_PY.read_df`, `main` stable/mismatch/invalid exits | `disk.df_root`, `disk.df_data`, `volume.df` | pass |
| `ScenarioEmbeddedParserReplayTests.test_df_available_and_stat_size_shell_semantics` | `free_mib` authentic `df -kP` available column; `stat_size` authentic `%z` field selected from captured identity output | `disk.df_root` (also provides the expected available MiB), `disk.stat_identity_root` | pass; exact `stat -f '%z'` stream is a declared gap |
| `ScenarioEmbeddedParserReplayTests.test_diskutil_parser_replay_and_nonzero_exit` | `VOLUME_VERIFY_PY.diskutil` success and nonzero return shape | `disk.diskutil_plist_root`, `disk.diskutil_plist_data`, `volume.diskutil_plist` | pass |
| `ScenarioEmbeddedParserReplayTests.test_mdutil_decision_replay_and_nonzero_gate` | Pure `VOLUME_VERIFY_PY.mdutil_reports_disabled` decision; authentic enabled/disabled/disable streams; nonzero exit gate | `volume.mdutil_status_enabled`, `volume.mdutil_status_disabled`, `volume.mdutil_disable` | pass; "not indexed"/authentic nonzero mdutil stream gap |
| `ScenarioEmbeddedParserReplayTests.test_hdiutil_attach_and_inventory_replay` | `mounted_entity` exact/ambiguous/absent mount and `image_rows` | `volume.hdiutil_attach_plist`, `volume.hdiutil_info_plist_attached` | pass |
| `ScenarioEmbeddedParserReplayTests.test_mount_parser_replay_and_ambiguity` | `mount_source` exact line, ambiguous duplicate, absent mount | `volume.mount` | pass |
| `ScenarioEmbeddedParserReplayTests.test_launchctl_absent_shape_rejected` | `LAUNCHD_RUN_PY.state` rejects the absent/empty shape | `launchctl.print_absent_before_bootstrap` | pass; successful print state/identity replay withheld (host-inherited env) |
| `ScenarioEmbeddedParserReplayTests.test_launchctl_absence_shell_predicate_replay` | Exact production shell `captured_absence`: user-domain absence accepted, system-domain absence rejected, extra stdout fails closed | `launchctl.print_absent_before_bootstrap`, `launchctl.print_absent_after_bootout`, `launchctl.print_absent_system` | pass |
| `ScenarioEmbeddedParserReplayTests.test_launchctl_exit_only_and_domain_shapes` | Exit-only bootstrap/kickstart/bootout status/stream shape; `LAUNCHD_RUN_PY.state` rejects domain-level `print-disabled` output | `launchctl.bootstrap`, `launchctl.kickstart`, `launchctl.bootout`, `launchctl.print_disabled_domain` | pass |
| `ScenarioEmbeddedParserReplayTests.test_trusted_ancestry_acl_replay_keeps_current_policy` | `open_dir_nofollow(..., trusted=True)` ACL allowlist predicate | `disk.ls_blde_root`, `volume.ls_acl_allow`, `volume.ls_acl_deny` | pass (asserts current policy; see observation below) |
| `ScenarioEmbeddedParserReplayTests.test_provenance_git_worktree_replay_and_donor_exits` | `git_worktree_list`, `donor_registered`, `remove_donor` already-absent and not-registered exits | `git.worktree_list_porcelain`, `git.worktree_list_after_remove` | pass |
| `ScenarioEmbeddedParserReplayTests.test_provenance_main_exit_only_statuses` | Provenance `main` not-applicable, missing-tool, missing-worktree, missing-record, selection-failed exits | none (constructed minimal filesystem) | pass |
| `HarnessExternalOutputReplayTests.test_gc_report_and_audit_replay` | `GC_EVIDENCE_PY.validate` report/audit reconciliation and missing-audit exit | `product.gc_report`, `product.gc_audit` | pass |
| `HarnessExternalOutputReplayTests.test_maintenance_envelope_and_outcomes_verifier_replay` | Production maintenance-envelope/GC/sidecar parser, then `OUTCOMES_VERIFY_PY.main`; missing-sidecar exit | `product.maintenance_envelope`, `product.maintenance_sidecar` | pass |
| `HarnessExternalOutputReplayTests.test_scenario_install_report_replay_is_fail_closed` | `INSTALL_REPORT_PY.main` against raw `ferun.install/v1` with absent owned files; payload and exit 3 | `product.install_report` | pass |
| `HarnessExternalOutputReplayTests.test_launchd_failed_label_parser_replay` | Scenario inline parser of `bootstrap-before.json` service target; missing input | `product.bootstrap_before` | pass |

| `HostedSecureAdapterTests.test_cargo_scenario_build_json_replay` | Scenario `run_metadata` index parser and `parse_build_json` compiler-artifact classifier | `cargo.metadata_full`, `cargo.build_json_clean` | pass |
| `HostedSecureAdapterTests.test_dwarfdump_cu_adapter` | Provenance `parse_cus`/`inspect_cu` | `dwarfdump.debug_info_rlib` | pass |
| `HostedSecureAdapterTests.test_lldb_log_adapter` | Provenance `parse_lldb` | `lldb.rust_scenario` | pass |
| `HostedSecureAdapterTests.test_lldb_stack_and_symbol_lookup_shapes` | Provenance `parse_lldb` stop/frame detection and `lldb_output_text` echo filtering; authentic no-stop symbol lookup is not a stop | `lldb.rust_stack`, `lldb.rust_symbol_lookup` | pass |
| `HostedSecureAdapterTests.test_lldb_authentic_no_hit_replay` | Provenance `parse_lldb` pending/no-location shape and `run_lldb` ran-no-hit decision with the subprocess boundary replaced by the exact captured stream | `lldb.fresh_hydration_no_hit` | pass |
| `HostedSecureAdapterTests.test_macho_capture_shape_replay` | Captured Mach-O `file`/`otool -l` shapes for the B product surface; no #5 production parser consumes them in this branch | `macho.file_*`, `macho.otool_l_*` | pass (capture integrity, not a parser replay; the `otool -L` app stream was lost to the case-insensitive capture path and is not replayed) |

## External parser inventory

### `tools/experiment/scripts/scenario-one-apfs.sh`

| Parser / external output | Production seam | Replay / existing coverage | Status |
| --- | --- | --- | --- |
| `df -kP` used/device and stable sampling | `DF_SAMPLE_PY.read_df`, `main` | `test_df_parser_replay_and_exit_paths`; `test_scenario_one_integrity.DfSamplingTests` | authentic + existing |
| `diskutil info -plist` | `VOLUME_VERIFY_PY.diskutil` | `test_diskutil_parser_replay_and_nonzero_exit` | authentic |
| `/sbin/mount` lines | `VOLUME_VERIFY_PY.mount_source` | `test_mount_parser_replay_and_ambiguity` | authentic |
| `hdiutil attach -plist` system entities | `VOLUME_VERIFY_PY.mounted_entity` | `test_hdiutil_attach_and_inventory_replay`; `test_scenario_one_integrity` | authentic + existing |
| `hdiutil info -plist` image inventory | `VOLUME_VERIFY_PY.image_rows` | `test_hdiutil_attach_and_inventory_replay` | authentic |
| `statvfs`/`fstatvfs` `f_fsid` + nofollow device-node `st_rdev` | `VOLUME_VERIFY_PY.statvfs_fsid`, pure `volume_authority_decision` | `HostedVolumeAuthorityReplayTests`; `test_scenario_one_integrity` | authentic Intel `f_fsid` evidence + synthetic fail-closed variants |
| `ls -blde` ancestry ACL | `VOLUME_VERIFY_PY.open_dir_nofollow(trusted=True)` | `test_trusted_ancestry_acl_replay_keeps_current_policy`; `test_scenario_one_integrity` | authentic |
| `mdutil -s` / `-i off` status text | Pure `VOLUME_VERIFY_PY.mdutil_reports_disabled`; `main` decision branch | `test_mdutil_decision_replay_and_nonzero_gate`; `test_scenario_one_integrity.VolumeVerificationRefusalTests` | authentic enabled/disabled/disable streams; "not indexed" text and authentic nonzero mdutil exit are declared gaps |
| `launchctl print` whole-job state | `LAUNCHD_RUN_PY.state`, `baseline`, `completed` | `test_launchctl_absent_shape_rejected`; `test_launchctl_exit_only_and_domain_shapes`; `test_scenario_one_install_hook`; successful-print authentic replay withheld | partial: authentic absence/domain-rejection/exit-only shapes; success/identity still withheld (host-inherited env) |
| `ferun install/v1` report and durable receipt | `INSTALL_REPORT_PY` | `test_scenario_install_report_replay_is_fail_closed` (authentic report, missing owned files); `test_scenario_one_install_hook` (synthetic full contract) | partial authentic; success path gap |
| Hook seed evidence stderr line and df JSON | `HOOK_EVIDENCE_PY` | `test_scenario_one_install_hook` (synthetic shapes) | gap: raw seed stderr line not retained by hosted artifacts |
| Additive maintenance outcomes | `OUTCOMES_VERIFY_PY` | `test_maintenance_envelope_and_outcomes_verifier_replay`; `test_scenario_one_install_hook` | authentic + existing |
| `ferun.report/v1` GC + `ferun.audit/v1` JSONL | `GC_EVIDENCE_PY` | `test_gc_report_and_audit_replay`; `test_scenario_one_gc_evidence` | authentic + existing |
| `package-index` JSON, Cargo compiler-artifact JSONL, GNU `ar` member bytes | `LOOSE_DIAGNOSTIC_PY` | `test_scenario_one_gc_evidence` (synthetic archive/JSONL); cargo raw adapter deferred | gap: authentic cargo/build sample |
| Maintenance envelope, GC report, dedupe refusal sidecar | Scenario inline maintenance parser | `test_maintenance_envelope_and_outcomes_verifier_replay` | authentic |
| `bootstrap-before.json` service target | Scenario inline `failed_label` parser | `test_launchd_failed_label_parser_replay` | authentic |
| Build log `Running \`...\`` and `cargo metadata` | `incremental_logical_json`, `record_rustc_commands`, `parse_build_json` | `test_scenario_one_incremental_inventory` / `test_scenario_one_gc_evidence` | existing; authentic build log replay deferred with cargo sample |
| `df -kP` available and `stat -f '%z'` shell helpers | `free_mib`, `stat_size` | `test_df_available_and_stat_size_shell_semantics` | authentic `df` stream; authentic `%z` field selected from identity output; exact `stat -f '%z'` stream gap |
| `du -sk` / `sha256_file` shell helpers | `du_kib`, `sha256_file` | exercised indirectly by scenario tests; no standalone raw replay | gap: no authentic `du -sk` stream |
| `tar -tzf` / `tar -tvzf` cargo asset | `fork_asset_validate_archive` | `test_scenario_one_fork_asset` | existing |
| Hosted artifact SHA-256 allowlist | `hosted_artifact_verify` | `test_scenario_one_shared_cargo.HostedArtifactVerificationTests` | existing |
| `ferun maintain --help` | `maintain_help_supports` | `test_scenario_one_gc_evidence.MaintainProbeTests` | existing |
| Donor `git worktree list --porcelain` and removal | Provenance `git_worktree_list`, `donor_registered`, `remove_donor` | `test_provenance_git_worktree_replay_and_donor_exits` | authentic |
| `dwarfdump --debug-info` CU text | Provenance `parse_cus`, `inspect_cu` | `test_dwarfdump_cu_adapter` | authentic |
| `lldb --batch` log | Provenance `parse_lldb`, `run_lldb` | `test_lldb_log_adapter`; `test_lldb_stack_and_symbol_lookup_shapes`; `test_lldb_authentic_no_hit_replay` | authentic scenario/stack/symbol lookup/no-hit |

### `tools/experiment/scripts/launchd-diagnostic.sh` and `launchd-evidence.sh`

| Parser / external output | Production seam | Replay / existing coverage | Status |
| --- | --- | --- | --- |
| Product plist timer/label/argv | `PLIST_CHECK_PY` | `test_launchd_diagnostic` (constructed plists) | gap: raw installed-product plist intentionally not uploaded |
| Private bytes ownership/mode/size | `PRIVATE_CHECK_PY` | `test_launchd_diagnostic` | existing (stat only, not external output) |
| `launchctl print` live reference/path/interval/digest | `live_identity_matches` inline parser | `test_launchd_diagnostic` fake launchctl | gap: authentic product print withheld for host-inherited `SSH_AUTH_SOCK` |
| `launchctl print` absence error shape | Shell `captured_absence` | `test_launchctl_absence_shell_predicate_replay`; `test_launchd_diagnostic` (interrupted/wrong reference) | authentic user-domain acceptance, system-domain rejection, non-empty-stdout rejection |
| `launchctl print` domain/label/print-disabled probes | `LAUNCHD_PROBES_PY`, `LAUNCHD_LABEL_SCAN_PY` | `test_launchd_diagnostic`; `test_launchctl_exit_only_and_domain_shapes` | partial existing; authentic domain-level `print-disabled` shape is rejected as job state |
| `plutil -lint` and plist facts | `LAUNCHD_PLIST_PY` | `test_launchd_diagnostic` | partial existing; raw plist gap |
| `bootstrap-before.txt` / `bootstrap-result.json` sanitizers | `LAUNCHD_BEFORE_PY`, `LAUNCHD_RESULT_PY` | `test_launchd_diagnostic` imports sanitizer allowlists only | gap: authentic replay of the sanitizer with the product inputs |
| Install/uninstall receipts around focused install | `focused_install` rc/stdout/stderr, `mode_run` attempt selection | `test_launchd_diagnostic` fake launchctl | gap: raw install/uninstall receipt JSON not in uploaded artifact |
| `diskutil info` text owner/filesystem | `launchd_evidence_diskutil` | `test_launchd_diagnostic` | partial existing |
| `log show` filtering | `launchd_evidence_log_show` | `test_launchd_diagnostic` | partial existing; authentic log gap |

### Harness modules added by PR #5

| Parser / external output | Production seam | Replay / existing coverage | Status |
| --- | --- | --- | --- |
| Ferun stdout JSON, audit slice, report/audit reconciliation | `ferun_cli.py`, `audit.py` | Assigned to the separate generic Ferun-output task; not duplicated here | assigned separately |


| Cargo JSON and test-harness trailing text | `seed_cases.py`, `cargo.py` | Assigned to the separate generic Ferun-output task; the scenario build parsers still need the `capture.cargo` sample below | assigned separately |
| `seed_cases` blocked/failed/unsafe exits | `seed_cases.py` | Assigned to the separate generic Ferun-output task; not duplicated here | assigned separately |
| Git commands and worktree pinning | `repos.git`, `_verify_commit_features`, `clone_and_worktrees` | `test_harness` | existing |
| Ferun version/help probing and capability | `FerunRunner.probe`, `smoke_sample._command_surface` | `test_smoke_sample`, `test_review_fixes` | existing |
| GitHub release metadata/archive/tar | `parity_release.py` | `test_parity_release` | existing |
| Process/progress parsing | `process.find_progress`, `run_process` | `test_review_fixes`, `test_harness` | existing |
| Host spec commands (`uname`, `sysctl`, `df`, `sw_vers`) | `spec.py` | `test_harness` | existing |
| Structural manifest and CoW probe | `materialize.py` | `test_harness`, `test_parity` | existing |
| Parity workload version/status parsing | `parity_workload.py`, `parity.py` | `test_parity_workload`, `test_parity` | existing |
| Result loading/report rendering | `report.load_results`, `build_summary` | `test_outputs`, `test_aggregate` | existing |

## Exit-only path inventory

| Exit path | Production location | Test | Status |
| --- | --- | --- | --- |
| DF bad read count / interval / non-directory / wrong device / unstable | `DF_SAMPLE_PY.main` | `test_df_parser_replay_and_exit_paths`; `DfSamplingTests` | authentic/reauthored partial (unstable covered by existing live test) |
| Volume `diskutil` nonzero / unparsable plist | `VOLUME_VERIFY_PY.diskutil` | `test_diskutil_parser_replay_and_nonzero_exit` | authentic nonzero; unparsable plist gap |
| mdutil nonzero exit / "not indexed" text | `VOLUME_VERIFY_PY.mdutil_reports_disabled` | `test_mdutil_decision_replay_and_nonzero_gate` | authentic disabled text + constructed nonzero gate; authentic nonzero stream and "not indexed" sample gap |
| hdiutil missing/duplicate mount entity | `VOLUME_VERIFY_PY.mounted_entity` | `test_hdiutil_attach_and_inventory_replay` | authentic |
| mount ambiguous/absent line | `VOLUME_VERIFY_PY.mount_source` | `test_mount_parser_replay_and_ambiguity` | authentic |
| Volume authority refusal before mutation | `VOLUME_VERIFY_PY.main` / `volume_operation` | `test_scenario_one_integrity.VolumeVerificationRefusalTests` | existing synthetic; authentic main path gap (requires device files) |
| Launchd unknown/missing fields / non-idle baseline / no completion | `LAUNCHD_RUN_PY.state`, `baseline`, `completed` | `test_launchctl_absent_shape_rejected`; `test_launchctl_exit_only_and_domain_shapes`; existing launchd test | partial: authentic absence and domain-level rejection; success path withheld |
| Launchd absence predicate (rc 113 + exact stderr + empty stdout) | Shell `captured_absence` | `test_launchctl_absence_shell_predicate_replay` | authentic user-domain accept; system-domain and extra-stdout reject |
| LLDB ran-no-hit (launched, marker, exit 0, no stop) | Provenance `run_lldb`/`parse_lldb` | `test_lldb_authentic_no_hit_replay` | authentic no-hit probe from formal run `47956854960` |
| Provenance not-applicable / not-run / selection-failed | Provenance `main` | `test_provenance_main_exit_only_statuses` | constructed filesystem |
| Provenance phase-1/phase-2 tool failure, CU assertion, donor removal, artifact mutation, unexpected error (rc 3/4/5/6) | Provenance `main`, `run_lldb`, `run_dwarfdump`, `remove_donor` | `test_provenance_main_exit_only_statuses` covers early rcs; `test_scenario_one_install_hook` and the authentic dwarfdump/lldb/donor replay cover component parsers | gap: end-to-end rc 4/6/5 replay still needs a complete authentic provenance fixture |
| Install report missing hook/config/inputs/receipt | `INSTALL_REPORT_PY.main` | `test_scenario_install_report_replay_is_fail_closed` | authentic report + fail-closed exit 3 |
| Hook evidence missing/duplicate/malformed line, df mismatch | `HOOK_EVIDENCE_PY.main` | `test_scenario_one_install_hook` | existing synthetic |
| Outcomes unreadable / not a list / wrong order / refused executed / dedupe executed | `OUTCOMES_VERIFY_PY.main` | `test_maintenance_envelope_and_outcomes_verifier_replay`; `test_scenario_one_install_hook` | authentic + existing |
| GC report missing/extra audit rows, totals mismatch, report-only mutation claim | `GC_EVIDENCE_PY.validate`, `main` | `test_gc_report_and_audit_replay`; `test_scenario_one_gc_evidence` | authentic + existing |
| Maintenance envelope missing sidecar / report mismatch | Scenario inline maintenance parser | `test_maintenance_envelope_and_outcomes_verifier_replay` | authentic |
| `failed_label` missing/malformed bootstrap-before | Scenario inline parser | `test_launchd_failed_label_parser_replay` | authentic |
| Launchd live reference/path/type/interval/digest mismatch | `live_identity_matches` | `test_launchd_diagnostic` | gap: authentic sample withheld |
| `PLIST_CHECK_PY` parse failure / unsafe trigger / wrong interval | `launchd-diagnostic.sh` | `test_launchd_diagnostic` | existing constructed plists; raw product plist gap |
| Focused install interrupted / uninstall failure / attempt ambiguity | `launchd-diagnostic.sh` `focused_install`, `mode_run` | `test_launchd_diagnostic` fake launchctl | existing; authentic receipt gap |
| `seed_cases` missing candidate, refusing candidate, unsafe config, redirected root, replaced output | `seed_cases.py` | Assigned to the separate generic Ferun-output task; not duplicated here | assigned separately |

## Observations from authentic samples (policy unchanged)

1. **Trusted ACL predicate.** `disk.ls_blde_root` has no ACL rows and is
   accepted.  `volume.ls_acl_allow` contains
   `0: group:everyone allow list` and the current predicate rejects it.
   `volume.ls_acl_deny` contains `0: group:everyone deny delete` and the
   current predicate accepts it.  The replay asserts this exact behaviour; it
   does not change the rule.  If the intent is "no allow grants", the predicate
   is already conservative for allow rows; if deny rows should also be
   rejected, that is a separate production decision.
2. **`diskutil info -plist` field drift.** The hosted macOS 26.7.2
   `diskutil_plist` samples expose `FilesystemType = apfs` but do not include
   `FileSystemPersonality`.  The replay asserts the fields actually present
   and records the missing field here.  This is why the diskutil replay does
   not claim the volume-authority acceptance rule was exercised end to end.
3. **Capture completeness.** The original `47840685697` run was partial
   (no cargo/rustc).  The secure `47845324951` run supplies cargo, dwarfdump,
   lldb, and Mach-O streams, so every required parser group now has an
   authentic sample and the strict static replay passes.  The landed old-run
   fixture is pruned to only the safe streams consumed by the replay.
4. **Host-inherited environment withheld.** Three successful old-run
   `launchctl print` streams and the two product `launchctl print` streams
   contained `SSH_AUTH_SOCK` pointing at a launchd `Listeners` socket.  No
   credential was found, but the raw streams were removed rather than
   redistributed.  The replay no longer feeds them; the absence-shaped stream
   remains.  `manifest.json`, `product/manifest.json`, and the secure manifest
   record the withheld IDs/reason.  The secure collector's present print is
   exits-only, so successful print state/identity remains a documented
   non-gated gap.  The D-added launchctl streams are all absence/exit-only/
   domain-level; they were scanned for `SSH_AUTH_SOCK` and `Listeners` and
   contain neither.
5. **mdutil text is whitespace-sensitive.** The authentic enabled stream ends
   `Indexing enabled. ` with a trailing space; the disabled, initial, and
   sentinel streams end `Indexing disabled.` without one.  `mdutil -i off`
   exits 0 with the disabled line on stdout and a timestamped
   `mdutil disabling Spotlight: ...` line on stderr.  The pure seam combines
   stdout+stderr and accepts only a zero exit, so the disable stream is
   accepted and the enabled streams are rejected.  No authentic `not indexed`
   or nonzero mdutil stream was captured.
6. **LLDB stack/symbol shapes are not a no-hit probe; the formal run now
   supplies one.** `lldb.rust_stack` stops at the same breakpoint and carries
   frame/backtrace output but no `PROVENANCE_DISPLAYED`/source markers because
   its command file is a different probe.  `lldb.rust_symbol_lookup` exits 0
   and resolves the symbol without launching or stopping.  Neither is a
   ran-no-hit probe.  `lldb.fresh_hydration_no_hit` from formal run
   `47956854960` is the genuine shape: `Breakpoint 1: no locations (pending)`,
   `PROVENANCE_CALLED`, launched, then exit 0 with no stop.  The replay feeds
   those exact bytes to `parse_lldb` and to `run_lldb` with the subprocess
   boundary replaced, and asserts the production no-hit status.  This replaces
   the previous declared gap rather than adding a synthetic pass.
7. **Domain-level launchctl output is not a job state.** The authentic
   `launchctl print-disabled gui/501` stream starts with a blank line and
   `disabled services = {`; `LAUNCHD_RUN_PY.state` rejects it.  Bootstrap,
   kickstart, and bootout are genuine exit-only success streams (status 0,
   empty stdout/stderr).  The GUI absence predicate accepts the exact
   user-domain 113 shape, rejects the system-domain 113 shape, and rejects
   any non-empty stdout.

## Gap list (must not be read as passes)

| Gap | Why it matters | Required authentic sample |
| --- | --- | --- |
| Mach-O production parser | The secure capture now has authentic Mach-O `file`/`otool` shapes, but this branch's #5 harness has no production Mach-O parser to replay; it is capture integrity only. | B product parser replay (separate slice) |
| mdutil nonzero/not-indexed branch | Enabled/disabled/disable streams and the zero-exit decision are authentic, but no captured stream contains the `not indexed` text or an authentic nonzero mdutil status. The nonzero gate is exercised only with authentic disabled bytes and a constructed status. | authentic `mdutil -s` nonzero stream and a `not indexed` status sample |
| Exact `stat -f '%z'` stream | The shell seam selects the authentic `%z` field from `stat -f '%d %i %m %z ...'`; the exact single-format command was not captured. | raw `stat -f '%z' <path>` stdout/stderr/status |
| `du -sk` shell helper | No authentic `du -sk` stream is retained; `du_kib` still has no raw replay. | raw `du -sk <dir>` stream |
| Product install receipt | `INSTALL_REPORT_PY` full success path needs the durable receipt JSON; the report replay stops at the missing-file exit. | raw `ferun.install.receipt/v1` from a disposable product install (C supplement) |
| Product hook seed stderr | `HOOK_EVIDENCE_PY` success path still needs a raw line with `before_df`/`after_df`. The authentic `47786309111` line (`raw/logs/worktree-add-1.stderr`) has `used_before_kib`/`used_after_kib` and the seed report but no df objects, so the current parser would fail closed; the `47764260967` line is a seed-failed diagnostic, not the success contract. | raw successful hook stderr with before/after df evidence |
| Product seed stdout | The scenario seed parser success path needs raw `ferun seed --json` stdout; not retained in hosted preflight artifacts. | raw seed stdout |
| Product maintenance plist | `PLIST_CHECK_PY` and launchd-evidence plist facts need raw installed-product plist bytes; not uploaded by design. | disposable C install plist, with provenance |
| Focused install/uninstall receipts | `launchd-diagnostic.sh` focused install writes stdout/rc but not receipt JSON into the artifact. | raw install/uninstall receipt JSON from a disposable diagnostic run |
| Successful `launchctl print` state/identity | Old capture/product print streams contained host-inherited `SSH_AUTH_SOCK`; they were withheld. The secure collector records present print as exits-only, so successful state/identity is not replayed. | exits-only or sanitized non-inheriting `launchctl print` shape |
| Generic parser raw outputs | Sibling commit `3b4cf54` supplies byte-exact fixtures for `ferun_cli`, `audit`, and `seed_cases`. | `test_parser_raw_outputs.py` is wired into the static job separately; not duplicated in this replay |

## D follow-up scope (e405d78 basis; no-hit continuation at 3952813)

The D slice reuses the same public hosted artifacts plus one formal-scenario
stream and does not add a collector or a new capture workflow:

- **mdutil**: `volume.mdutil_status_enabled`, `volume.mdutil_status_disabled`,
  and `volume.mdutil_disable` from `47840685697` drive the pure
  `VOLUME_VERIFY_PY.mdutil_reports_disabled` seam.  `main` still rewrites the
  same payload fields; the volume-authority code is untouched.
- **df/stat**: `free_mib` reads the authentic `disk.df_root` stream; `stat_size`
  reads the authentic `%z` field selected from `disk.stat_identity_root`.
- **LLDB**: `lldb.rust_stack` and `lldb.rust_symbol_lookup` from `47845324951`
  are replayed through `parse_lldb`/`lldb_output_text`.  The no-hit continuation
  adds `lldb.fresh_hydration_no_hit` from formal run `47956854960` and replays
  it through `parse_lldb` and `run_lldb`.
- **launchctl**: `bootstrap`, `kickstart`, `bootout`,
  `print_absent_after_bootout`, `print_absent_system`, and
  `print_disabled_domain` from `47840685697` drive the exit-only,
  absence-predicate, and domain-shape tests.  No successful `launchctl print`
  stream or host-inherited environment is added.

Untouched by D: `.github/workflows/experiment.yml`, the collector
(`tools/experiment/capture/`), product authority behavior, and any acceptance
rule.  The added raw files are byte-for-byte copies with manifest status,
byte count, and SHA-256; no stream contains `SSH_AUTH_SOCK` or `Listeners`.

## Validation commands run

```sh
python3 -m unittest discover -s tools/experiment/tests \\
  -p 'test_scenario_one_hosted_replay.py' -v
```

Result on this host: 34 tests, all passed.  The same command with `FERUN_HOSTED_REPLAY_REQUIRE_FULL=1` also passed.

```sh
python3 -m unittest discover -s tools/experiment/tests \
  -p 'test_parser_raw_outputs.py' -v
```

Result: 13 passed.  This is the sibling generic parser fixture suite wired into
the same static job.

```sh
FERUN_HOSTED_REPLAY_REQUIRE_FULL=1 python3 -m unittest discover \
  -s tools/experiment/tests -p 'test_scenario_one_hosted_replay.py' -v
```

Result: 34 tests, all passed.  The launchctl success/identity replay is
withheld rather than fed host-inherited bytes and is listed as a non-gated
gap, not a green parser claim.  The exact `stat -f '%z'` stream, `du -sk`
stream, and authentic nonzero mdutil stream also remain declared gaps rather
than synthetic passes.

This continuation ran only the targeted replay and parser suites above; the
full harness suite was not rerun.  Earlier D validation reported six
pre-existing `test_seed_cases.SeedCasesOracleTests` failures that reproduce on
a clean `e405d78` worktree, so they are not effects of this work.  The D
changes add replay tests and do not modify the product authority, the
collector, or `.github/workflows/experiment.yml`.
