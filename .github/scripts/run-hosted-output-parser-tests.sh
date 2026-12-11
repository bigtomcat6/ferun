#!/usr/bin/env bash
# Run the non-mutating production parser regressions that consume hosted
# command output, including every checked-in hosted-output fixture. This
# script never runs ferun install/seed/maintain, --apply, a scheduler, a
# fixture provisioner, or a volume operation.
#
# Usage: bash .github/scripts/run-hosted-output-parser-tests.sh
# Set FERUN_PARSER_TESTS_OFFLINE=1 to add --offline for a local run.
set -euo pipefail

cargo_args=(test --locked)
if [[ "${FERUN_PARSER_TESTS_OFFLINE:-}" == "1" ]]; then
  cargo_args+=(--offline)
fi

run_test() {
  local target="$1"
  shift
  printf '== parser regression: %s\n' "$*"
  cargo "${cargo_args[@]}" "$target" "$@" -- --exact
}

run_suite() {
  printf '== parser suite: %s\n' "$*"
  cargo "${cargo_args[@]}" "$@"
}

run_test --lib cargo_scope::tests::cargo_version_parser_accepts_actual_hosted_output
run_test --lib gc::tests::rustc_group_parser_accepts_actual_cargo_fingerprints
run_test --lib cargo_scope::tests::parses_actual_hosted_cargo_metadata_sample
run_test --lib install::hook_runner::tests::df_parser_accepts_actual_hosted_macos_output
run_test --lib install::hook_runner::tests::git_rev_parse_path_parser_accepts_actual_git_output
run_test --lib install::scheduler::systemd_user::tests::show_parser_accepts_actual_hosted_ubuntu_output
run_test --lib install::scheduler::systemd_user::tests::show_parser_accepts_actual_hosted_ubuntu_basic_target_output
run_test --lib install::scheduler::systemd_user::tests::unit_path_parser_accepts_actual_hosted_ubuntu_output
run_test --lib seed::entry::tests::metadata_document_parser_accepts_actual_hosted_metadata
run_test --lib seed::rustup_proxy::tests::which_parser_accepts_actual_hosted_rustup_output
run_test --lib seed::member_trial::tests::cargo_metadata_parser_accepts_actual_hosted_metadata
run_test --lib seed::member_trial::tests::pinned_cargo_validator_accepts_actual_hosted_cargo_version
run_test --lib seed::member_trial::tests::package_list_parser_accepts_actual_cargo_output
run_test --lib seed::member_trial::tests::raw_dep_info_parser_accepts_actual_rustc_output

if [[ "$(uname -s)" == "Darwin" ]]; then
  run_test --lib cargo_scope::tests::rustc_host_parser_accepts_actual_hosted_output
  # The hosted_gc_loose test crate is compiled only on macOS. Its
  # frame_has_location test is non-mutating and consumes the complete raw
  # hosted stderr sample, so the always-static macOS job must run it even
  # though it lives beside the #[ignore]d live regression.
  run_test --test hosted_gc_loose \
    frame_has_location_matches_real_rust_1_100_1_backtrace_and_rejects_lookalikes
fi
if [[ "$(uname -s)" == "Linux" ]]; then
  run_test --lib install::hook_runner::tests::df_parser_accepts_actual_hosted_linux_output
fi

run_test --test build_space_manager shared_cargo_version_parser_accepts_actual_hosted_output
run_test --test build_space_manager shared_cargo_artifact_parser_accepts_actual_hosted_output
run_suite --test hosted_command_env
run_suite --test hosted_output_contract
