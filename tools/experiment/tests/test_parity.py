"""Fixture regressions for the strict parity evidence/accounting module.

These tests never create a VM, snapshot, installer, Cargo build, or real
project seed.  They exercise the pure scheduling, ordered-workload validation,
immutable release/compiler identity checks, and integer ``df -kP`` accounting.
"""

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from experiment import parity
from experiment.parity import (
    ARM_POSITIVE,
    ARMS,
    BASELINE_ARM,
    MIN_BACKING_SAMPLES,
    MIN_HEADROOM_BYTES,
    PARITY_SCHEMA,
    PRIMARY_ARM,
    PRIMARY_INEQUALITY,
    PRIMARY_RATIO_LIMIT,
    SCENARIOS,
    SCENARIO_IDS,
    WORKLOADS,
    build_parity_report,
    evaluate_arm_observation,
    evaluate_run,
    plan_parity_matrix,
    primary_ratio_verdict,
    render_parity_markdown,
    scenario_runs,
    scenario_spec,
    workload_contract,
    write_parity_outputs,
)

GIB = 1024 ** 3
COMMIT = "c" * 40
SECOND_COMMIT = "d" * 40
NSH_COMMIT = "e" * 40
PRE_INSTALL_KB = 1_000_000


def _sha(tag: str) -> str:
    return hashlib.sha256(tag.encode()).hexdigest()


def _merge(base: dict, updates: dict) -> dict:
    for key, value in updates.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _merge(base[key], value)
        else:
            base[key] = value
    return base


def _checkpoint_values(workload: str, variant: int, pre: int, final: int):
    keys = workload_contract(workload, variant)["checkpoint_keys"]
    values = [
        pre + index * 5_000
        for index in range(len(keys) - 1)
    ] + [final]
    return [
        {"name": name, "used_kb": value} for name, value in zip(keys, values)
    ]


def _campaign(workload: str, variant: int):
    if workload == "nsh-five-worktree":
        pristine = _sha("pristine-content")
        edit_1 = _sha("edit-1-content")
        edit_2 = _sha("edit-2-content")
        return {
            "pinned_commit": COMMIT,
            "worktrees": [
                {
                    "id": f"wt-{index:02d}",
                    "head_sha": COMMIT,
                    "built": True,
                    "build_elapsed_ms": 500.0 + index * 10,
                    "lock_sha256": _sha("dependency-graph"),
                }
                for index in range(5)
            ],
            "second_worktree": {
                "worktree_id": "wt-01",
                "original_content_sha256": pristine,
                "original_state_pin": _sha("state-pristine"),
                "edits": [
                    {
                        "edit_id": "core-edit-1",
                        "core": True,
                        "before_sha256": pristine,
                        "after_sha256": edit_1,
                        "state_pin_after": _sha("state-edit-1"),
                        "built": True,
                        "build_elapsed_ms": 110.0,
                    },
                    {
                        "edit_id": "core-edit-2",
                        "core": True,
                        "before_sha256": edit_1,
                        "after_sha256": edit_2,
                        "state_pin_after": _sha("state-edit-2"),
                        "built": True,
                        "build_elapsed_ms": 120.0,
                    },
                ],
                "revert": {
                    "reverted": True,
                    "restored_content_sha256": pristine,
                    "restored_state_pin": _sha("state-pristine"),
                    "build_elapsed_ms": 90.0,
                },
            },
            "build_sequence": [
                {
                    "project": "nsh",
                    "repo_sha256": _sha("nsh-repo"),
                    "commit": COMMIT,
                    "started_unix_ms": 1_000,
                    "ended_unix_ms": 2_000,
                    "elapsed_ms": 1_000.0,
                }
            ],
        }
    if workload == "medium-pinned":
        contract = workload_contract(workload, variant)
        campaign = {
            "pinned_commit": COMMIT,
            "worktrees": [
                {
                    "id": f"medium-wt-{index:02d}",
                    "head_sha": COMMIT,
                    "built": True,
                    "build_elapsed_ms": 1_000.0 + index,
                    "lock_sha256": _sha("dependency-graph"),
                }
                for index in range(1, int(contract["worktrees"]) + 1)
            ],
            "build_sequence": [
                {
                    "project": "medium-pinned",
                    "repo_sha256": _sha("medium-repo"),
                    "commit": COMMIT,
                    "started_unix_ms": 1_000,
                    "ended_unix_ms": 2_000,
                    "elapsed_ms": 1_000.0,
                }
            ],
        }
        if "second_worktree_index" in contract:
            pristine = _sha("pristine-content")
            edit_1 = _sha("edit-1-content")
            edit_2 = _sha("edit-2-content")
            campaign["second_worktree"] = {
                "worktree_id": "medium-wt-02",
                "original_content_sha256": pristine,
                "original_state_pin": _sha("state-pristine"),
                "edits": [
                    {
                        "edit_id": "core-edit-1",
                        "core": True,
                        "before_sha256": pristine,
                        "after_sha256": edit_1,
                        "state_pin_after": _sha("state-edit-1"),
                        "built": True,
                        "build_elapsed_ms": 110.0,
                    },
                    {
                        "edit_id": "core-edit-2",
                        "core": True,
                        "before_sha256": edit_1,
                        "after_sha256": edit_2,
                        "state_pin_after": _sha("state-edit-2"),
                        "built": True,
                        "build_elapsed_ms": 120.0,
                    },
                ],
                "revert": {
                    "reverted": True,
                    "restored_content_sha256": pristine,
                    "restored_state_pin": _sha("state-pristine"),
                    "build_elapsed_ms": 90.0,
                },
            }
        return campaign
    return {
        "pinned_commit": SECOND_COMMIT,
        "worktrees": [
            {
                "id": "second-public-project",
                "head_sha": SECOND_COMMIT,
                "built": True,
                "build_elapsed_ms": 1_000.0,
                "lock_sha256": _sha("dependency-graph"),
            }
        ],
        "build_sequence": [
            {
                "project": "nsh",
                "repo_sha256": _sha("nsh-repo"),
                "commit": COMMIT,
                "started_unix_ms": 1_000,
                "ended_unix_ms": 2_000,
                "elapsed_ms": 1_000.0,
            },
            {
                "project": "secondary-public",
                "repo_sha256": _sha("secondary-repo"),
                "commit": SECOND_COMMIT,
                "started_unix_ms": 2_000,
                "ended_unix_ms": 3_000,
                "elapsed_ms": 1_000.0,
            },
        ],
    }


def _base_observation(scenario_id: str, run_spec: dict, arm: str) -> dict:
    workload = run_spec["workload"]
    stock_cargo = _sha("stock-cargo")
    fork_cargo = _sha("fork-cargo")
    cargo_sha = fork_cargo if arm == ARM_POSITIVE else stock_cargo
    sample_commit = (
        SECOND_COMMIT if workload == "secondary-public" else COMMIT
    )
    final = PRE_INSTALL_KB + 100_000
    variant = scenario_spec(scenario_id)["variant"]
    stage_keys = workload_contract(workload, variant)["stage_keys"]
    campaign = _campaign(workload, variant)
    campaign["variant"] = variant
    routes = [
        {
            "arm": arm,
            "kind": kind,
            "shared": worktree_id is None,
            "worktree_id": worktree_id,
            "path": path,
            "path_sha256": _sha(path),
            "observed_path_sha256": _sha(path),
            "volume_id": _sha("dedicated-volume"),
            "directory_id": f"2:{100 + index}",
            "controlled_by_runner": worktree_id is None,
            "measured": True,
        }
        for index, (kind, worktree_id, path) in enumerate([
            ("target", wt["id"], f"<root>/{wt['id']}/target")
            for wt in campaign["worktrees"]
        ] + ([
            ("build", None, "<cargo-home>/targets/project-build"),
            ("cache", None, "<cargo-home>/targets/shared-deps"),
        ] if arm == ARM_POSITIVE else []))
    ]
    return {
        "scenario": scenario_id,
        "run": run_spec["id"],
        "environment": run_spec["environment"],
        "project": run_spec["project"],
        "arm": arm,
        "run_state": {
            "status": "completed",
            "exit_code": 0,
        },
        "guards": [
            {
                "name": "headroom-and-stop",
                "enabled": True,
                "executed": True,
                "status": "ok",
            }
        ],
        "guest": {
            "base_sha256": _sha("macos-guest-base"),
            "instance_id": f"guest-{scenario_id}-{run_spec['id']}-{arm}",
            "immutable": True,
            "separate": True,
        },
        "disk": {
            "dedicated": True,
            "fs": "apfs",
            "capped": True,
            "cap_bytes": 80 * GIB,
            "includes_fork_caches": True,
            "all_writes_measured": True,
            "volume_id": _sha("dedicated-volume"),
            "device": 2,
            "root_directory_id": f"2:{1 + list(ARMS).index(arm)}",
        },
        "toolchain": {
            "version": "1.100.0",
            "channel": "stable",
            "arch": "aarch64-apple-darwin",
            "rustc_sha256": _sha("rustc-1.100.0"),
            "cargo_sha256": cargo_sha,
        },
        "pins": {
            "sample_commit": sample_commit,
            "dependency_graph_sha256": _sha("dependency-graph"),
            "workload_id": workload,
            "repo_sha256": _sha("repository-identity"),
            "clock_unix_ms": 1_764_720_000_000,
            "starting_bytes": PRE_INSTALL_KB * 1024,
        },
        "release": {
            "official": True,
            "resolved_once": True,
            "resolved_at_unix_ms": 1_764_720_000_000,
            "installer_sha256": _sha("official-installer"),
            "archive_sha256": _sha("official-archive"),
            "payload_sha256": fork_cargo,
            "stock_cargo_sha256": stock_cargo,
            "fork_cargo_sha256": fork_cargo,
            "fork_executable_sha256": fork_cargo,
            "fork_executable_arch": "aarch64-apple-darwin",
            "stock_proxy_sha256": _sha("stock-rustup-proxy"),
        },
        "routes": routes,
        "backing": {
            "total_bytes": 80 * GIB,
            "contract": "df-kP-dedicated-apfs",
            "samples": [
                {"free_bytes": 60 * GIB},
                {"free_bytes": 55 * GIB},
                {"free_bytes": 50 * GIB},
            ],
        },
        "df_kp": {
            "pre_install_used_kb": PRE_INSTALL_KB,
            "final_quiescence_used_kb": final,
            "uninstall_used_kb": PRE_INSTALL_KB + 1_000,
            "checkpoints": _checkpoint_values(workload, variant, PRE_INSTALL_KB, final),
        },
        "new_worktree_delta_kb": 40_000,
        "stages": [
            {"name": name, "elapsed_ms": 100.0 + index * 10}
            for index, name in enumerate(stage_keys)
        ],
        "campaign": campaign,
        "teardown": {
            "completed": True,
            "rustup_proxy_before_sha256": _sha("stock-rustup-proxy"),
            "rustup_proxy_after_sha256": _sha("stock-rustup-proxy"),
            "rustup_setting_before_sha256": _sha("rustup-settings"),
            "rustup_setting_after_sha256": _sha("rustup-settings"),
            "rustup_proxy_restored": True,
            "settings_restored": True,
        },
        "debug_matched": True,
        "native_stats": {"peak_rss_kb": 4096, "processes": 8},
    }


def _observation(scenario_id, run_spec, arm, **overrides):
    value = _base_observation(scenario_id, run_spec, arm)
    return _merge(value, overrides)


def _full_observations():
    values = []
    for spec in SCENARIOS:
        for run in scenario_runs(spec):
            for arm in ARMS:
                values.append(_observation(spec["id"], run, arm))
    return values


def _find(observations, scenario, run_id, arm):
    for value in observations:
        if (
            value.get("scenario") == scenario
            and value.get("run") == run_id
            and value.get("arm") == arm
        ):
            return value
    raise AssertionError(f"fixture observation {scenario}/{run_id}/{arm} is missing")


def _patch(observations, scenario, run_id, arm, **overrides):
    _merge(_find(observations, scenario, run_id, arm), overrides)
    return observations


def _run_spec(scenario_id, run_id):
    spec = scenario_spec(scenario_id)
    run = next(run for run in scenario_runs(spec) if run["id"] == run_id)
    return {
        "scenario": scenario_id,
        "variant": spec["variant"],
        "id": run["id"],
        "environment": run["environment"],
        "project": run["project"],
        "workload": run["workload"],
    }


def _run(observations, scenario_id, run_id):
    mapping = {}
    for arm in ARMS:
        try:
            mapping[arm] = _find(observations, scenario_id, run_id, arm)
        except AssertionError:
            mapping[arm] = None
    return evaluate_run(_run_spec(scenario_id, run_id), mapping)


def _set_growth(observations, scenario, run_id, arm, growth_kb):
    value = _find(observations, scenario, run_id, arm)
    final = value["df_kp"]["pre_install_used_kb"] + growth_kb
    value["df_kp"]["final_quiescence_used_kb"] = final
    value["df_kp"]["checkpoints"][-1]["used_kb"] = final


def _shift_preinstall(observations, scenario, run_id, arm, delta_kb):
    value = _find(observations, scenario, run_id, arm)
    value["df_kp"]["pre_install_used_kb"] += delta_kb
    value["df_kp"]["final_quiescence_used_kb"] += delta_kb
    value["pins"]["starting_bytes"] += delta_kb * 1024
    for checkpoint in value["df_kp"]["checkpoints"]:
        checkpoint["used_kb"] += delta_kb


def _set_project_commit(observations, scenario, run_id, commit):
    for arm in ARMS:
        value = _find(observations, scenario, run_id, arm)
        value["pins"]["sample_commit"] = commit
        value["campaign"]["pinned_commit"] = commit
        for worktree in value["campaign"]["worktrees"]:
            worktree["head_sha"] = commit
        for item in value["campaign"]["build_sequence"]:
            if item["project"] == value["project"]:
                item["commit"] = commit


def _set_nsh_identity(observations, scenario_id, commit, repo_tag):
    """Repin one local nsh scenario record and scenario 3's secondary reuse."""
    spec = scenario_spec(scenario_id)
    repo = _sha(repo_tag)
    for arm in ARMS:
        value = _find(observations, scenario_id, scenario_runs(spec)[0]["id"], arm)
        value["pins"]["sample_commit"] = commit
        value["campaign"]["pinned_commit"] = commit
        for worktree in value["campaign"]["worktrees"]:
            worktree["head_sha"] = commit
        for item in value["campaign"]["build_sequence"]:
            if item["project"] == "nsh":
                item["commit"] = commit
                item["repo_sha256"] = repo
    for run in scenario_runs(spec)[1:]:
        if run["project"] != "secondary-public":
            continue
        for arm in ARMS:
            value = _find(observations, scenario_id, run["id"], arm)
            for item in value["campaign"]["build_sequence"]:
                if item["project"] == "nsh":
                    # Scenario 3's copied nsh record is the same-arm record of
                    # the local nsh run; update both together, never one arm's
                    # record from another arm.
                    nsh_item = next(
                        item
                        for item in _find(
                            observations,
                            scenario_id,
                            scenario_runs(spec)[0]["id"],
                            arm,
                        )["campaign"]["build_sequence"]
                        if item["project"] == "nsh"
                    )
                    item.update(json.loads(json.dumps(nsh_item)))


def _set_arch_domain(observations, scenario, run_ids, tag):
    stock = _sha(f"stock-cargo-{tag}")
    fork = _sha(f"fork-cargo-{tag}")
    rustc = _sha(f"rustc-{tag}")
    for run_id in run_ids:
        for arm in ARMS:
            _patch(
                observations,
                scenario,
                run_id,
                arm,
                toolchain={
                    "arch": tag,
                    "rustc_sha256": rustc,
                    "cargo_sha256": fork if arm == ARM_POSITIVE else stock,
                },
                release={
                    "installer_sha256": _sha(f"installer-{tag}"),
                    "archive_sha256": _sha(f"archive-{tag}"),
                    "payload_sha256": fork,
                    "stock_cargo_sha256": stock,
                    "fork_cargo_sha256": fork,
                    "fork_executable_sha256": fork,
                    "fork_executable_arch": tag,
                },
            )


def _report(observations, **kwargs):
    return build_parity_report(observations, **kwargs)


def _secondary_report_run(observations):
    scenario = next(s for s in _report(observations)["scenarios"] if s["id"] == "nsh-local-v3-second")
    return next(run for run in scenario["runs"] if run["run"] == "local-second")


class PlanTests(unittest.TestCase):
    def test_exact_three_scenario_matrix(self):
        self.assertEqual(
            SCENARIO_IDS,
            ("nsh-local-v1", "nsh-local-v2", "nsh-local-v3-second"),
        )
        self.assertEqual(ARMS, ("native", "huacnlee", "ferun"))
        self.assertEqual(PRIMARY_ARM, "ferun")
        self.assertEqual(BASELINE_ARM, "huacnlee")
        self.assertEqual(PRIMARY_RATIO_LIMIT, 1.10)
        self.assertEqual(MIN_HEADROOM_BYTES, 40 * GIB)
        for spec in SCENARIOS:
            runs = scenario_runs(spec)
            self.assertEqual(len(runs), 2)
            self.assertEqual(
                [run["id"] for run in runs],
                ["local-nsh", "local-second"]
                if spec["variant"] == 3
                else ["local-nsh", "hosted-medium"],
            )
            self.assertEqual(runs[0]["environment"], "local")
            self.assertEqual(runs[0]["project"], "nsh")
        self.assertEqual(
            scenario_runs(scenario_spec("nsh-local-v1"))[1]["environment"],
            "hosted",
        )
        self.assertEqual(
            scenario_runs(scenario_spec("nsh-local-v2"))[1]["environment"],
            "hosted",
        )
        second = scenario_runs(scenario_spec("nsh-local-v3-second"))[1]
        self.assertEqual(second["environment"], "local")
        self.assertEqual(second["project"], "secondary-public")
        for spec in SCENARIOS[:2]:
            self.assertNotIn(
                "secondary-public",
                {run["project"] for run in scenario_runs(spec)},
            )

    def test_plan_has_eighteen_run_arm_cells(self):
        plan = plan_parity_matrix()
        self.assertEqual(plan["schema"], parity.PARITY_MATRIX_SCHEMA)
        self.assertEqual(len(plan["scenarios"]), 3)
        self.assertEqual(len(plan["scenarios"][0]["runs"]), 2)
        self.assertEqual(len(plan["cells"]), 3 * 2 * 3)
        self.assertEqual(
            {(cell["scenario"], cell["run"], cell["arm"]) for cell in plan["cells"]},
            {
                (spec["id"], run["id"], arm)
                for spec in SCENARIOS
                for run in scenario_runs(spec)
                for arm in ARMS
            },
        )
        self.assertEqual(plan["primary_inequality"], PRIMARY_INEQUALITY)
        self.assertEqual(plan["min_headroom_bytes"], 40 * GIB)
        self.assertEqual(plan["min_backing_samples"], MIN_BACKING_SAMPLES)

    def test_workload_contracts_are_ordered(self):
        nsh = WORKLOADS["nsh-five-worktree"]
        self.assertEqual(nsh["worktrees"], 5)
        self.assertEqual(nsh["core_edits"], 2)
        self.assertEqual(
            nsh["stage_keys"],
            ("install", "warm", "core-edit-1", "core-edit-2", "revert", "quiesce"),
        )
        self.assertEqual(
            nsh["checkpoint_keys"],
            (
                "pre-install",
                "after-install",
                "after-warm",
                "after-edit-1",
                "after-edit-2",
                "after-revert",
                "final-quiescence",
            ),
        )
        self.assertEqual(
            WORKLOADS["secondary-public"]["build_sequence"],
            ("nsh", "secondary-public"),
        )
        self.assertEqual(
            workload_contract("medium-pinned", 1)["worktrees"], 5
        )
        scenario_two = workload_contract("medium-pinned", 2)
        self.assertEqual(scenario_two["worktrees"], 2)
        self.assertEqual(scenario_two["second_worktree_index"], 1)
        self.assertEqual(scenario_two["core_edits"], 2)


class PrimaryRatioTests(unittest.TestCase):
    def test_valid_matrix_passes(self):
        report = _report(_full_observations(), run_id="fixture")
        self.assertEqual(report["status"], "pass", report["scenarios"])
        self.assertTrue(report["proven"])
        self.assertEqual(len(report["scenarios"]), 3)
        for scenario in report["scenarios"]:
            for run in scenario["runs"]:
                self.assertEqual(run["status"], "pass", run)
                self.assertEqual(run["primary"]["ratio"], 1.0)
                self.assertEqual(run["primary"]["left"], 1_000_000)
                self.assertEqual(run["primary"]["right"], 1_100_000)
                self.assertTrue(run["primary"]["passed"])

    def test_exact_integer_boundary_passes(self):
        observations = _full_observations()
        _set_growth(observations, "nsh-local-v1", "local-nsh", "ferun", 110_000)
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "pass", run)
        self.assertEqual(run["primary"]["left"], 1_100_000)
        self.assertEqual(run["primary"]["right"], 1_100_000)
        self.assertTrue(run["primary"]["threshold_ok"])

    def test_one_kib_above_integer_boundary_fails(self):
        observations = _full_observations()
        _set_growth(observations, "nsh-local-v1", "local-nsh", "ferun", 110_001)
        report = _report(observations)
        self.assertEqual(report["status"], "failed")
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "failed")
        self.assertEqual(run["primary"]["left"], 1_100_010)
        self.assertEqual(run["primary"]["right"], 1_100_000)
        self.assertFalse(run["primary"]["passed"])
        self.assertTrue(run["proven"])

    def test_rounding_edge_uses_integer_inequality(self):
        positive = 10 ** 16 + 1
        ferun_below_or_at = (11 * positive) // 10
        verdict = primary_ratio_verdict(positive, ferun_below_or_at)
        self.assertTrue(verdict["ok"], verdict)
        self.assertTrue(verdict["comparable"])
        self.assertLessEqual(verdict["left"], verdict["right"])

        # Float division displays 1.1 here, but the exact integer product is
        # over the limit.  The verdict must follow the integer inequality.
        ferun_over = (11 * positive) // 10 + 1
        over = primary_ratio_verdict(positive, ferun_over)
        self.assertFalse(over["ok"], over)
        self.assertEqual(over["ratio"], 1.1)
        self.assertGreater(over["left"], over["right"])

    def test_zero_positive_baseline_is_never_a_pass(self):
        observations = _full_observations()
        _set_growth(observations, "nsh-local-v1", "local-nsh", "huacnlee", 0)
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "incomparable", run)
        self.assertFalse(run["primary"]["passed"])
        self.assertIsNone(run["primary"]["ratio"])

    def test_negative_positive_baseline_is_never_a_pass(self):
        observations = _full_observations()
        _set_growth(observations, "nsh-local-v1", "local-nsh", "huacnlee", -5)
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "incomparable", run)
        self.assertFalse(run["primary"]["passed"])

    def test_missing_positive_arm_is_unknown_not_pass(self):
        observations = [
            value
            for value in _full_observations()
            if not (
                value["scenario"] == "nsh-local-v1"
                and value["arm"] == "huacnlee"
            )
        ]
        report = _report(observations)
        self.assertNotEqual(report["status"], "pass")
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "unknown")
        self.assertTrue(any("huacnlee" in item for item in run["unknown"]))

    def test_missing_ferun_growth_is_not_pass(self):
        observations = _full_observations()
        _patch(
            observations,
            "nsh-local-v1",
            "local-nsh",
            "ferun",
            df_kp={"final_quiescence_used_kb": None},
        )
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "incomparable", run)
        self.assertFalse(run["primary"]["passed"])

    def test_negative_ferun_growth_is_not_claimed_as_pass(self):
        observations = _full_observations()
        _set_growth(observations, "nsh-local-v1", "local-nsh", "ferun", -10)
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "incomparable", run)
        self.assertFalse(run["primary"]["passed"])

    def test_ratio_is_independent_per_run_and_scenario(self):
        observations = _full_observations()
        _set_growth(
            observations, "nsh-local-v1", "hosted-medium", "ferun", 200_000
        )
        report = _report(observations)
        self.assertEqual(report["status"], "failed")
        statuses = {
            (scenario["id"], run["run"]): run["status"]
            for scenario in report["scenarios"]
            for run in scenario["runs"]
        }
        self.assertEqual(statuses[("nsh-local-v1", "hosted-medium")], "failed")
        self.assertEqual(statuses[("nsh-local-v1", "local-nsh")], "pass")
        self.assertEqual(statuses[("nsh-local-v2", "hosted-medium")], "pass")
        self.assertEqual(statuses[("nsh-local-v3-second", "local-second")], "pass")
        scenario_1 = next(
            scenario
            for scenario in report["scenarios"]
            if scenario["id"] == "nsh-local-v1"
        )
        self.assertEqual(scenario_1["status"], "failed")


class OrderedEvidenceTests(unittest.TestCase):
    def test_five_distinct_worktrees_are_required(self):
        observations = _full_observations()
        campaign = _find(observations, "nsh-local-v1", "local-nsh", "ferun")[
            "campaign"
        ]
        campaign["worktrees"] = campaign["worktrees"][:4]
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "blocked", run)
        self.assertTrue(any("worktrees" in item for item in run["blockers"]))

    def test_worktree_build_elapsed_is_required(self):
        observations = _full_observations()
        _find(observations, "nsh-local-v1", "local-nsh", "ferun")["campaign"][
            "worktrees"
        ][2].pop("build_elapsed_ms")
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "blocked", run)
        self.assertTrue(
            any("build elapsed" in item for item in run["blockers"])
        )

    def test_duplicate_worktree_identity_blocks(self):
        observations = _full_observations()
        campaign = _find(observations, "nsh-local-v1", "local-nsh", "ferun")[
            "campaign"
        ]
        campaign["worktrees"][1]["id"] = campaign["worktrees"][0]["id"]
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "blocked", run)
        self.assertTrue(any("not distinct" in item for item in run["blockers"]))

    def test_branch_name_is_not_a_full_commit_id(self):
        observations = _full_observations()
        _patch(
            observations,
            "nsh-local-v1",
            "local-nsh",
            "ferun",
            pins={"sample_commit": "main"},
            campaign={"pinned_commit": "main"},
        )
        campaign = _find(observations, "nsh-local-v1", "local-nsh", "ferun")[
            "campaign"
        ]
        campaign["worktrees"][0]["head_sha"] = "main"
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "blocked", run)
        reasons = " ".join(run["blockers"])
        self.assertIn("full immutable commit id", reasons)

    def test_pinned_sample_commit_must_match_campaign_commit(self):
        observations = _full_observations()
        _patch(
            observations,
            "nsh-local-v1",
            "local-nsh",
            "ferun",
            pins={"sample_commit": SECOND_COMMIT},
        )
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "blocked", run)
        self.assertTrue(
            any("campaign pinned commit" in item for item in run["blockers"])
        )

    def test_build_sequence_commit_must_match_pinned_commit(self):
        observations = _full_observations()
        sequence = _find(
            observations, "nsh-local-v1", "local-nsh", "ferun"
        )["campaign"]["build_sequence"]
        sequence[0]["commit"] = SECOND_COMMIT
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "blocked", run)
        self.assertTrue(
            any("build sequence commit" in item for item in run["blockers"])
        )

    def test_worktree_head_must_match_pinned_commit(self):
        observations = _full_observations()
        campaign = _find(observations, "nsh-local-v1", "local-nsh", "ferun")[
            "campaign"
        ]
        campaign["worktrees"][3]["head_sha"] = SECOND_COMMIT
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "blocked", run)
        self.assertTrue(any("same pinned commit" in item for item in run["blockers"]))

    def test_campaign_variant_must_match_approved_scenario(self):
        observations = _full_observations()
        _patch(
            observations,
            "nsh-local-v1",
            "local-nsh",
            "ferun",
            campaign={"variant": 99},
        )
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "blocked", run)
        self.assertTrue(any("variant" in item for item in run["blockers"]))

    def test_second_worktree_requires_two_distinct_core_edits(self):
        for replacement in (
            lambda edits: edits[:1],
            lambda edits: [edits[0], dict(edits[1], core=False)],
            lambda edits: [edits[0], dict(edits[1], after_sha256=edits[0]["after_sha256"])],
        ):
            with self.subTest(replacement=replacement):
                observations = _full_observations()
                second = _find(
                    observations, "nsh-local-v1", "local-nsh", "ferun"
                )["campaign"]["second_worktree"]
                second["edits"] = replacement(second["edits"])
                run = _run(observations, "nsh-local-v1", "local-nsh")
                self.assertEqual(run["status"], "blocked", run)

    def test_second_worktree_edit_chain_must_apply_sequentially(self):
        observations = _full_observations()
        second = _find(observations, "nsh-local-v1", "local-nsh", "ferun")[
            "campaign"
        ]["second_worktree"]
        second["edits"][1]["before_sha256"] = _sha("wrong-preceding-state")
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "blocked", run)
        self.assertTrue(
            any("preceding content state" in item for item in run["blockers"])
        )

    def test_second_worktree_state_pins_and_content_must_restore(self):
        observations = _full_observations()
        second = _find(observations, "nsh-local-v1", "local-nsh", "ferun")[
            "campaign"
        ]["second_worktree"]
        second["revert"]["restored_content_sha256"] = _sha("wrong-restored-content")
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "blocked", run)
        self.assertTrue(
            any("pristine state" in item for item in run["blockers"])
        )

        observations = _full_observations()
        second = _find(observations, "nsh-local-v1", "local-nsh", "ferun")[
            "campaign"
        ]["second_worktree"]
        second["revert"]["restored_state_pin"] = _sha("wrong-restored-pin")
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "blocked", run)

    def test_second_worktree_build_after_each_edit_and_revert(self):
        for mutation in (
            lambda second: second["edits"][0].update({"built": False}),
            lambda second: second["edits"][1].update({"build_elapsed_ms": None}),
            lambda second: second["revert"].update({"build_elapsed_ms": None}),
        ):
            with self.subTest(mutation=mutation):
                observations = _full_observations()
                second = _find(
                    observations, "nsh-local-v1", "local-nsh", "ferun"
                )["campaign"]["second_worktree"]
                mutation(second)
                run = _run(observations, "nsh-local-v1", "local-nsh")
                self.assertEqual(run["status"], "blocked", run)

    def test_nsh_build_must_precede_distinct_second_public_build(self):
        observations = _full_observations()
        sequence = _find(
            observations, "nsh-local-v3-second", "local-second", "ferun"
        )["campaign"]["build_sequence"]
        sequence[0]["ended_unix_ms"] = 3_500
        sequence[1]["started_unix_ms"] = 3_000
        run = _run(observations, "nsh-local-v3-second", "local-second")
        self.assertEqual(run["status"], "blocked", run)
        self.assertTrue(
            any("did not complete before" in item for item in run["blockers"])
        )

    def test_second_public_build_must_be_a_distinct_repository_and_commit(self):
        observations = _full_observations()
        sequence = _find(
            observations, "nsh-local-v3-second", "local-second", "ferun"
        )["campaign"]["build_sequence"]
        sequence[1]["repo_sha256"] = sequence[0]["repo_sha256"]
        run = _run(observations, "nsh-local-v3-second", "local-second")
        self.assertEqual(run["status"], "blocked", run)
        self.assertTrue(
            any("distinct repositories" in item for item in run["blockers"])
        )

        observations = _full_observations()
        sequence = _find(
            observations, "nsh-local-v3-second", "local-second", "ferun"
        )["campaign"]["build_sequence"]
        sequence[1]["commit"] = COMMIT
        run = _run(observations, "nsh-local-v3-second", "local-second")
        self.assertEqual(run["status"], "blocked", run)
        self.assertTrue(
            any("distinct commits" in item for item in run["blockers"])
        )

    def test_second_public_build_order_is_exact(self):
        observations = _full_observations()
        sequence = _find(
            observations, "nsh-local-v3-second", "local-second", "ferun"
        )["campaign"]["build_sequence"]
        sequence.reverse()
        run = _run(observations, "nsh-local-v3-second", "local-second")
        self.assertEqual(run["status"], "blocked", run)
        self.assertTrue(
            any("build sequence position" in item for item in run["blockers"])
        )

    def test_secondary_sequence_must_reuse_the_scenario_nsh_build(self):
        observations = _full_observations()
        for arm in ARMS:
            sequence = _find(
                observations, "nsh-local-v3-second", "local-second", arm
            )["campaign"]["build_sequence"]
            sequence[0]["ended_unix_ms"] = 2_500
            sequence[1]["started_unix_ms"] = 3_000
            sequence[1]["ended_unix_ms"] = 4_000
        report = _report(observations)
        self.assertNotEqual(report["status"], "pass")
        scenario = next(
            scenario
            for scenario in report["scenarios"]
            if scenario["id"] == "nsh-local-v3-second"
        )
        self.assertEqual(scenario["status"], "incomparable", scenario)
        secondary = next(
            run for run in scenario["runs"] if run["run"] == "local-second"
        )
        self.assertTrue(
            any(
                "same nsh build" in item for item in secondary["incomparable"]
            )
        )

    def test_hosted_medium_run_required_on_scenarios_one_and_two(self):
        observations = [
            value
            for value in _full_observations()
            if not (
                value["scenario"] == "nsh-local-v1"
                and value["run"] == "hosted-medium"
            )
        ]
        run = _run(observations, "nsh-local-v1", "hosted-medium")
        self.assertEqual(run["status"], "unknown", run)
        report = _report(observations)
        self.assertNotEqual(report["status"], "pass")

    def test_hosted_medium_is_one_pinned_project_on_one_and_two(self):
        observations = _full_observations()
        _set_project_commit(
            observations, "nsh-local-v2", "hosted-medium", SECOND_COMMIT
        )
        report = _report(observations)
        self.assertEqual(report["status"], "incomparable", report["scenarios"])
        for scenario_id in ("nsh-local-v1", "nsh-local-v2"):
            scenario = next(
                scenario
                for scenario in report["scenarios"]
                if scenario["id"] == scenario_id
            )
            run = next(
                run for run in scenario["runs"] if run["run"] == "hosted-medium"
            )
            self.assertTrue(
                any("multiple commits" in item for item in run["incomparable"])
            )

    def test_nsh_is_one_fixed_pin_across_all_three_local_records(self):
        observations = _full_observations()
        for scenario_id in SCENARIO_IDS:
            _set_nsh_identity(
                observations, scenario_id, NSH_COMMIT, "nsh-repo-fixed"
            )
        report = _report(observations)
        self.assertEqual(report["status"], "pass", report["scenarios"])
        self.assertTrue(report["proven"])
        for scenario in report["scenarios"]:
            nsh = next(run for run in scenario["runs"] if run["run"] == "local-nsh")
            self.assertEqual(nsh["pinned_commit"], NSH_COMMIT)
            if scenario["id"] in ("nsh-local-v1", "nsh-local-v2"):
                medium = next(
                    run
                    for run in scenario["runs"]
                    if run["run"] == "hosted-medium"
                )
                self.assertEqual(medium["pinned_commit"], COMMIT)

    def test_nsh_repo_and_commit_are_shared_by_all_three_local_records(self):
        for commit, repo_tag in (
            (NSH_COMMIT, "nsh-repo"),
            (COMMIT, "nsh-repo-moved"),
        ):
            with self.subTest(commit=commit, repo=repo_tag):
                observations = _full_observations()
                _set_nsh_identity(observations, "nsh-local-v2", commit, repo_tag)
                report = _report(observations)
                self.assertEqual(
                    report["status"], "incomparable", report["scenarios"]
                )
                self.assertFalse(report["proven"])
                for scenario_id in SCENARIO_IDS:
                    scenario = next(
                        scenario
                        for scenario in report["scenarios"]
                        if scenario["id"] == scenario_id
                    )
                    nsh = next(
                        run for run in scenario["runs"] if run["run"] == "local-nsh"
                    )
                    self.assertTrue(
                        any(
                            "nsh repository/commit" in item
                            for item in nsh["incomparable"]
                        ),
                        nsh,
                    )
                scenario_1 = next(
                    scenario
                    for scenario in report["scenarios"]
                    if scenario["id"] == "nsh-local-v1"
                )
                medium = next(
                    run
                    for run in scenario_1["runs"]
                    if run["run"] == "hosted-medium"
                )
                self.assertEqual(medium["status"], "pass", medium)
                self.assertFalse(
                    any("medium-pinned" in item for item in medium["blockers"])
                )
                self.assertFalse(
                    any("medium-pinned" in item for item in medium["unknown"])
                )

    def test_second_project_only_allowed_in_scenario_three(self):
        observations = _full_observations()
        observations.append(
            _observation(
                "nsh-local-v1",
                scenario_runs(scenario_spec("nsh-local-v3-second"))[1],
                "ferun",
            )
        )
        report = _report(observations)
        self.assertNotEqual(report["status"], "pass")
        self.assertTrue(report["unexpected_observations"])
        self.assertFalse(report["proven"])

    def test_stage_and_checkpoint_keys_must_match_the_contract(self):
        observations = _full_observations()
        stages = _find(observations, "nsh-local-v1", "local-nsh", "ferun")[
            "stages"
        ]
        stages[1]["name"] = "not-warm"
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "blocked", run)
        self.assertTrue(any("stage keys" in item for item in run["blockers"]))

        observations = _full_observations()
        checkpoints = _find(
            observations, "nsh-local-v1", "local-nsh", "ferun"
        )["df_kp"]["checkpoints"]
        checkpoints[1], checkpoints[2] = checkpoints[2], checkpoints[1]
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "blocked", run)
        self.assertTrue(any("checkpoint keys" in item for item in run["blockers"]))

    def test_checkpoint_preinstall_and_final_match_actual_df(self):
        observations = _full_observations()
        checkpoints = _find(
            observations, "nsh-local-v1", "local-nsh", "ferun"
        )["df_kp"]["checkpoints"]
        checkpoints[0]["used_kb"] += 1
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "blocked", run)
        self.assertTrue(
            any("pre-install checkpoint" in item for item in run["blockers"])
        )

        observations = _full_observations()
        checkpoints = _find(
            observations, "nsh-local-v1", "local-nsh", "ferun"
        )["df_kp"]["checkpoints"]
        checkpoints[-1]["used_kb"] -= 1
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "blocked", run)
        self.assertTrue(
            any("final-quiescence checkpoint" in item for item in run["blockers"])
        )


class BuildRouteTests(unittest.TestCase):
    def test_fork_cannot_pass_with_stock_target_only(self):
        observations = _full_observations()
        fork = _find(observations, "nsh-local-v1", "local-nsh", "huacnlee")
        fork["routes"] = [{**self._route(), "kind": "target", "shared": False}]
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "blocked", run["blockers"])

    def _route(self, **overrides):
        route = {
            "arm": "huacnlee",
            "kind": "cache",
            "shared": True,
            "path": "<root>/shared-cache",
            "volume_id": _sha("dedicated-volume"),
            "directory_id": _sha("shared-directory"),
            "controlled_by_runner": True,
            "measured": True,
        }
        route.update(overrides)
        return route

    def test_fork_shared_route_is_allowed_only_with_full_evidence(self):
        run = _run(_full_observations(), "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "pass", run)

    def test_stock_shared_route_is_still_rejected(self):
        observations = _full_observations()
        _patch(
            observations,
            "nsh-local-v1",
            "local-nsh",
            "ferun",
            routes=[self._route(arm="ferun", shared=True)],
        )
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "blocked", run)
        self.assertTrue(
            any("must not use a shared" in item for item in run["blockers"]),
            run["blockers"],
        )

    def test_missing_route_evidence_blocks(self):
        observations = _full_observations()
        _find(observations, "nsh-local-v1", "local-nsh", "ferun").pop("routes")
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "blocked", run)
        self.assertTrue(
            any("route evidence is missing" in item for item in run["blockers"]),
            run["blockers"],
        )

    def test_fork_route_must_be_controlled_on_the_measured_volume(self):
        cases = (
            {"controlled_by_runner": False, "runner_controlled": True},
            {"measured": False, "on_measured_volume": True},
            {"volume_id": _sha("other-volume")},
            {"directory_id": None},
            {"directory_id": "3:900"},
            {"directory_id": "2:100"},
            {"observed_path_sha256": _sha("different-build-path")},
        )
        for overrides in cases:
            with self.subTest(overrides=overrides):
                observations = _full_observations()
                fork = _find(observations, "nsh-local-v1", "local-nsh", "huacnlee")
                build = next(r for r in fork["routes"] if r["kind"] == "build")
                build.update(overrides)
                run = _run(observations, "nsh-local-v1", "local-nsh")
                self.assertEqual(run["status"], "blocked", run)


class WorkloadIdentityTests(unittest.TestCase):
    def test_secondary_handoff_requires_same_measured_volume_per_arm(self):
        observations = _full_observations()
        secondary = _find(observations, "nsh-local-v3-second", "local-second", "ferun")
        secondary["disk"]["volume_id"] = "different-measured-volume"
        for route in secondary["routes"]:
            route["volume_id"] = secondary["disk"]["volume_id"]
        result = _secondary_report_run(observations)
        self.assertEqual(result["status"], "blocked", result["blockers"])
        self.assertTrue(any("ferun:" in i and "volume" in i for i in result["blockers"]))

    def test_secondary_handoff_rejects_different_or_missing_live_root(self):
        for root_id in (None, "2:900"):
            with self.subTest(root_id=root_id):
                observations = _full_observations()
                secondary = _find(observations, "nsh-local-v3-second", "local-second", "ferun")
                secondary["disk"]["root_directory_id"] = root_id
                result = _secondary_report_run(observations)
                self.assertEqual(result["status"], "blocked", result["blockers"])
                self.assertTrue(any("ferun:" in i and "live root" in i for i in result["blockers"]))

    def test_one_millisecond_timing_differences_are_not_incomparable(self):
        observations = _full_observations()
        campaign = _find(observations, "nsh-local-v1", "local-nsh", "ferun")[
            "campaign"
        ]
        campaign["worktrees"][2]["build_elapsed_ms"] += 1.0
        campaign["build_sequence"][0]["started_unix_ms"] += 1
        campaign["build_sequence"][0]["ended_unix_ms"] += 1
        campaign["build_sequence"][0]["elapsed_ms"] += 1.0
        second = campaign["second_worktree"]
        second["edits"][0]["build_elapsed_ms"] += 1.0
        second["edits"][1]["build_elapsed_ms"] += 1.0
        second["revert"]["build_elapsed_ms"] += 1.0
        stages = _find(observations, "nsh-local-v1", "local-nsh", "ferun")[
            "stages"
        ]
        for stage in stages:
            stage["elapsed_ms"] += 1.0
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "pass", run["incomparable"])
        # The arm keeps its own measurement rather than being normalized away.
        self.assertEqual(
            run["arms"]["ferun"]["metrics"]["campaign"]["worktrees"][2][
                "build_elapsed_ms"
            ],
            campaign["worktrees"][2]["build_elapsed_ms"],
        )

    def test_real_locked_input_difference_remains_incomparable(self):
        observations = _full_observations()
        campaign = _find(observations, "nsh-local-v1", "local-nsh", "ferun")[
            "campaign"
        ]
        campaign["worktrees"][0]["lock_sha256"] = _sha("different-lock")
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "incomparable", run)
        self.assertTrue(
            any(
                "workload identity" in item for item in run["incomparable"]
            ),
            run["incomparable"],
        )

    def test_real_build_repository_difference_remains_incomparable(self):
        observations = _full_observations()
        sequence = _find(observations, "nsh-local-v1", "local-nsh", "ferun")[
            "campaign"
        ]["build_sequence"]
        sequence[0]["repo_sha256"] = _sha("other-repository")
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "incomparable", run)
        self.assertTrue(
            any(
                "workload identity" in item for item in run["incomparable"]
            ),
            run["incomparable"],
        )

    def test_secondary_handoff_is_bound_to_the_same_arm_record(self):
        observations = _full_observations()
        ferun_secondary = _find(
            observations, "nsh-local-v3-second", "local-second", "ferun"
        )["campaign"]["build_sequence"]
        native_nsh = _find(
            observations, "nsh-local-v3-second", "local-nsh", "native"
        )["campaign"]["build_sequence"][0]
        # Make the two arms' records distinguishable without changing any
        # workload input: only the native arm's own wall-clock measurement
        # differs.  Copying it into the ferun secondary run must be rejected,
        # while the ordering inside the secondary run stays valid.
        native_nsh["started_unix_ms"] -= 1
        native_nsh["ended_unix_ms"] -= 1
        native_nsh["elapsed_ms"] -= 1.0
        ferun_secondary[0] = json.loads(json.dumps(native_nsh))
        secondary = _secondary_report_run(observations)
        self.assertNotEqual(secondary["status"], "pass", secondary)
        self.assertTrue(
            any(
                "same nsh build" in item for item in secondary["incomparable"]
            ),
            secondary["incomparable"],
        )


class SetupGateTests(unittest.TestCase):
    def test_missing_guard_evidence_blocks(self):
        for guards in (None, []):
            with self.subTest(guards=guards):
                observations = _full_observations()
                _patch(
                    observations,
                    "nsh-local-v1",
                    "local-nsh",
                    "ferun",
                    guards=guards,
                )
                run = _run(observations, "nsh-local-v1", "local-nsh")
                self.assertEqual(run["status"], "blocked", run)
                self.assertFalse(run["primary"]["passed"])

    def test_guard_must_be_enabled_executed_and_ok(self):
        for overrides in (
            {"enabled": False},
            {"executed": False},
            {"status": "stopped"},
            {"status": "error"},
        ):
            with self.subTest(overrides=overrides):
                observations = _full_observations()
                guard = {
                    "name": "headroom-and-stop",
                    "enabled": True,
                    "executed": True,
                    "status": "ok",
                }
                guard.update(overrides)
                _patch(
                    observations,
                    "nsh-local-v1",
                    "local-nsh",
                    "ferun",
                    guards=[guard],
                )
                run = _run(observations, "nsh-local-v1", "local-nsh")
                self.assertEqual(run["status"], "blocked", run)

    def test_run_stopped_or_nonzero_exit_never_passes(self):
        for overrides in (
            {"run_state": {"status": "stopped", "stopped": True}},
            {"run_state": {"status": "completed", "failed": True}},
            {"run_state": {"status": "completed", "exit_code": 2}},
        ):
            with self.subTest(overrides=overrides):
                observations = _full_observations()
                _patch(
                    observations,
                    "nsh-local-v1",
                    "local-nsh",
                    "ferun",
                    **overrides,
                )
                run = _run(observations, "nsh-local-v1", "local-nsh")
                self.assertEqual(run["status"], "blocked", run)

    def test_backing_samples_require_affirmative_minimum(self):
        observations = _full_observations()
        _patch(
            observations,
            "nsh-local-v1",
            "local-nsh",
            "ferun",
            backing={"samples": []},
        )
        self.assertEqual(
            _run(observations, "nsh-local-v1", "local-nsh")["status"],
            "blocked",
        )

        observations = _full_observations()
        _patch(
            observations,
            "nsh-local-v1",
            "local-nsh",
            "ferun",
            backing={
                "samples": [
                    {"free_bytes": 60 * GIB},
                    {"free_bytes": MIN_HEADROOM_BYTES - 1},
                ]
            },
        )
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "blocked", run)
        self.assertTrue(any("40 GiB" in item for item in run["blockers"]))

    def test_backing_sample_at_exactly_40_gib_is_accepted(self):
        observations = _full_observations()
        _patch(
            observations,
            "nsh-local-v1",
            "local-nsh",
            "ferun",
            backing={
                "samples": [
                    {"free_bytes": MIN_HEADROOM_BYTES},
                    {"free_bytes": MIN_HEADROOM_BYTES},
                ]
            },
        )
        self.assertNotEqual(
            _run(observations, "nsh-local-v1", "local-nsh")["status"],
            "blocked",
        )

    def test_guest_isolation_and_coherence(self):
        observations = _full_observations()
        _patch(
            observations,
            "nsh-local-v1",
            "local-nsh",
            "ferun",
            guest={
                "instance_id": _find(
                    observations, "nsh-local-v1", "local-nsh", "native"
                )["guest"]["instance_id"]
            },
        )
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "blocked", run)

        observations = _full_observations()
        _patch(
            observations,
            "nsh-local-v1",
            "local-nsh",
            "ferun",
            guest={"base_sha256": _sha("different-guest")},
        )
        self.assertEqual(
            _run(observations, "nsh-local-v1", "local-nsh")["status"],
            "blocked",
        )

    def test_dedicated_capped_apfs_contract(self):
        for overrides in (
            {"dedicated": False},
            {"capped": False},
            {"fs": "hfs"},
            {"includes_fork_caches": False},
            {"all_writes_measured": False},
            {"cap_bytes": 0},
        ):
            with self.subTest(overrides=overrides):
                observations = _full_observations()
                _patch(
                    observations,
                    "nsh-local-v1",
                    "local-nsh",
                    "ferun",
                    disk=overrides,
                )
                self.assertEqual(
                    _run(observations, "nsh-local-v1", "local-nsh")["status"],
                    "blocked",
                )

    def test_cap_total_contract_and_actual_preinstall_must_match(self):
        cases = (
            ("disk", {"cap_bytes": 81 * GIB}),
            ("backing", {"total_bytes": 81 * GIB}),
            ("backing", {"contract": "other-contract"}),
        )
        for section, overrides in cases:
            with self.subTest(section=section, overrides=overrides):
                observations = _full_observations()
                _patch(
                    observations,
                    "nsh-local-v1",
                    "local-nsh",
                    "ferun",
                    **{section: overrides},
                )
                run = _run(observations, "nsh-local-v1", "local-nsh")
                self.assertEqual(run["status"], "incomparable", run)

        observations = _full_observations()
        _shift_preinstall(observations, "nsh-local-v1", "local-nsh", "ferun", 1)
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "incomparable", run)
        self.assertTrue(
            any("pre-install df" in item for item in run["incomparable"])
        )

    def test_teardown_restores_actual_proxy_and_setting_identities(self):
        equal_but_not_stock = _sha("other-proxy-that-is-not-stock")
        for overrides in (
            {"rustup_proxy_after_sha256": _sha("different-proxy")},
            {"rustup_setting_after_sha256": _sha("different-setting")},
            {"rustup_proxy_before_sha256": None},
            {"rustup_setting_after_sha256": None},
            {
                "rustup_proxy_before_sha256": equal_but_not_stock,
                "rustup_proxy_after_sha256": equal_but_not_stock,
            },
            {"rustup_proxy_restored": False},
            {"settings_restored": False},
        ):
            with self.subTest(overrides=overrides):
                observations = _full_observations()
                _patch(
                    observations,
                    "nsh-local-v1",
                    "local-nsh",
                    "ferun",
                    teardown=overrides,
                )
                self.assertEqual(
                    _run(observations, "nsh-local-v1", "local-nsh")["status"],
                    "blocked",
                )

    def test_teardown_proxy_identity_must_match_the_pinned_stock_proxy(self):
        observations = _full_observations()
        _patch(
            observations,
            "nsh-local-v1",
            "local-nsh",
            "ferun",
            release={"stock_proxy_sha256": _sha("different-stock-proxy")},
        )
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "blocked", run)

    def test_before_after_identities_alone_are_rollback_proof(self):
        observations = _full_observations()
        teardown = _find(
            observations, "nsh-local-v1", "local-nsh", "ferun"
        )["teardown"]
        teardown.pop("rustup_proxy_restored", None)
        teardown.pop("settings_restored", None)
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "pass", run)

    def test_flags_alone_are_not_rollback_proof(self):
        observations = _full_observations()
        _patch(
            observations,
            "nsh-local-v1",
            "local-nsh",
            "ferun",
            teardown={
                "rustup_proxy_before_sha256": None,
                "rustup_proxy_after_sha256": None,
                "rustup_setting_before_sha256": None,
                "rustup_setting_after_sha256": None,
                "rustup_proxy_restored": True,
                "settings_restored": True,
            },
        )
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "blocked", run)


class ReleaseAndCompilerTests(unittest.TestCase):
    def test_fork_architecture_is_required_and_matches_toolchain(self):
        for overrides in (
            {"fork_executable_arch": None},
            {"fork_executable_arch": "x86_64-apple-darwin"},
        ):
            with self.subTest(overrides=overrides):
                observations = _full_observations()
                _patch(
                    observations,
                    "nsh-local-v1",
                    "local-nsh",
                    "ferun",
                    release=overrides,
                )
                run = _run(observations, "nsh-local-v1", "local-nsh")
                self.assertEqual(run["status"], "blocked", run)
                self.assertTrue(
                    any(
                        "fork executable architecture" in item
                        for item in run["blockers"]
                    ),
                    run["blockers"],
                )

    def test_fork_cargo_release_need_not_equal_stable_rustc_release(self):
        observations = _full_observations()
        _patch(
            observations,
            "nsh-local-v1",
            "local-nsh",
            "huacnlee",
            toolchain={
                "version": "1.100.0",
                "cargo_version": "1.102.0",
            },
        )
        # The fork's own Cargo 1.102 release is an independent identity from
        # the stable rustc 1.100.x compiler used to build the projects.
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertNotEqual(run["status"], "blocked", run)
        self.assertFalse(
            any("Cargo release" in item for item in run["blockers"]),
            run["blockers"],
        )
    def test_rustc_digest_version_and_arch_are_compared(self):
        for overrides in (
            {"rustc_sha256": _sha("other-rustc")},
            {"version": "1.100.1"},
            {"arch": "x86_64-unknown-linux-gnu"},
        ):
            with self.subTest(overrides=overrides):
                observations = _full_observations()
                overrides_for_arm = dict(overrides)
                if overrides.get("arch"):
                    _patch(
                        observations,
                        "nsh-local-v1",
                        "local-nsh",
                        "ferun",
                        release={"fork_executable_arch": overrides["arch"]},
                    )
                _patch(
                    observations,
                    "nsh-local-v1",
                    "local-nsh",
                    "ferun",
                    toolchain=overrides_for_arm,
                )
                run = _run(observations, "nsh-local-v1", "local-nsh")
                self.assertNotEqual(run["status"], "pass", run)
                if overrides.get("arch"):
                    self.assertEqual(run["status"], "incomparable", run)
                else:
                    self.assertEqual(run["status"], "blocked", run)

    def test_cargo_digest_role_mapping(self):
        for arm, overrides in (
            ("native", {"cargo_sha256": _sha("fork-cargo")}),
            ("ferun", {"cargo_sha256": _sha("fork-cargo")}),
            ("huacnlee", {"cargo_sha256": _sha("stock-cargo")}),
        ):
            with self.subTest(arm=arm):
                observations = _full_observations()
                _patch(
                    observations,
                    "nsh-local-v1",
                    "local-nsh",
                    arm,
                    toolchain=overrides,
                )
                run = _run(observations, "nsh-local-v1", "local-nsh")
                self.assertEqual(run["status"], "blocked", run)

    def test_stock_cargo_release_must_stay_on_stable_rustc_line(self):
        observations = _full_observations()
        _patch(
            observations,
            "nsh-local-v1",
            "local-nsh",
            "ferun",
            toolchain={"cargo_version": "1.102.0"},
        )
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "blocked", run)
        self.assertTrue(
            any("stock arm" in item for item in run["blockers"]),
            run["blockers"],
        )

    def test_fork_executable_must_match_pinned_fork_and_differ_from_stock(self):
        for overrides in (
            {"fork_executable_sha256": _sha("different-executable")},
            {"fork_cargo_sha256": _sha("stock-cargo")},
        ):
            with self.subTest(overrides=overrides):
                observations = _full_observations()
                for arm in ARMS:
                    _patch(
                        observations,
                        "nsh-local-v1",
                        "local-nsh",
                        arm,
                        release=overrides,
                    )
                run = _run(observations, "nsh-local-v1", "local-nsh")
                self.assertEqual(run["status"], "blocked", run)

    def test_payload_digest_must_be_the_extracted_executable(self):
        # The archive payload and the executable extracted from that archive
        # are the same bytes; a distinct "payload" digest is a mismatch, not
        # an independent free hash.
        observations = _full_observations()
        for arm in ARMS:
            _patch(
                observations,
                "nsh-local-v1",
                "local-nsh",
                arm,
                release={"payload_sha256": _sha("other-payload")},
            )
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "blocked", run)
        self.assertTrue(
            any("payload digest" in item for item in run["blockers"]),
            run["blockers"],
        )

    def test_one_immutable_release_record_per_run(self):
        for overrides in (
            {"installer_sha256": _sha("other-installer")},
            {"archive_sha256": _sha("other-archive")},
            {"payload_sha256": _sha("other-payload")},
            {"resolved_once": False},
        ):
            with self.subTest(overrides=overrides):
                observations = _full_observations()
                _patch(
                    observations,
                    "nsh-local-v1",
                    "local-nsh",
                    "ferun",
                    release=overrides,
                )
                run = _run(observations, "nsh-local-v1", "local-nsh")
                self.assertEqual(run["status"], "blocked", run)

    def test_self_reported_mutable_checksum_is_not_trusted(self):
        observations = _full_observations()
        _patch(
            observations,
            "nsh-local-v1",
            "local-nsh",
            "ferun",
            release={
                "installer_sha256": None,
                "self_reported_sha256": _sha("mutable-checksum"),
            },
        )
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "blocked", run)

        observations = _full_observations()
        _patch(
            observations,
            "nsh-local-v1",
            "local-nsh",
            "ferun",
            release={"self_reported_sha256": _sha("tampered")},
        )
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "blocked", run)

    def test_same_arch_domain_requires_one_release_and_rustc_identity(self):
        observations = _full_observations()
        for arm in ARMS:
            _patch(
                observations,
                "nsh-local-v2",
                "local-nsh",
                arm,
                release={"installer_sha256": _sha("other-domain-installer")},
            )
        report = _report(observations)
        self.assertEqual(report["status"], "incomparable", report["scenarios"])
        self.assertFalse(report["proven"])
        self.assertEqual(len(report["arch_domains"]), 1)
        self.assertFalse(report["arch_domains"][0]["consistent"])

    def test_distinct_architectures_are_separate_comparable_domains(self):
        observations = _full_observations()
        _set_arch_domain(
            observations,
            "nsh-local-v2",
            ("local-nsh", "hosted-medium"),
            "x86_64-unknown-linux-gnu",
        )
        report = _report(observations)
        self.assertEqual(report["status"], "pass", report["scenarios"])
        self.assertEqual(len(report["arch_domains"]), 2)
        self.assertTrue(all(domain["consistent"] for domain in report["arch_domains"]))
        self.assertTrue(
            any("architecture domains" in item for item in report["diagnostics"])
        )

    def test_same_arch_domain_rustc_mismatch_is_incomparable(self):
        observations = _full_observations()
        for arm in ARMS:
            _patch(
                observations,
                "nsh-local-v2",
                "local-nsh",
                arm,
                toolchain={"rustc_sha256": _sha("other-domain-rustc")},
            )
        report = _report(observations)
        self.assertEqual(report["status"], "incomparable", report["scenarios"])


class EvidenceTests(unittest.TestCase):
    def test_native_stats_checkpoints_and_new_worktree_delta_are_retained(self):
        report = _report(_full_observations())
        run = next(
            run
            for scenario in report["scenarios"]
            if scenario["id"] == "nsh-local-v1"
            for run in scenario["runs"]
            if run["run"] == "local-nsh"
        )
        native = run["arms"]["native"]
        ferun = run["arms"]["ferun"]
        self.assertEqual(native["metrics"]["native_stats"]["peak_rss_kb"], 4096)
        self.assertEqual(len(ferun["metrics"]["checkpoints"]), 7)
        self.assertEqual(
            ferun["metrics"]["checkpoints"][0],
            {"name": "pre-install", "used_kb": PRE_INSTALL_KB, "growth_kb": 0},
        )
        self.assertEqual(ferun["metrics"]["new_worktree_delta_kb"], 40_000)
        self.assertEqual(
            [stage["name"] for stage in ferun["metrics"]["stages"]],
            list(WORKLOADS["nsh-five-worktree"]["stage_keys"]),
        )
        self.assertEqual(
            ferun["metrics"]["campaign"]["pinned_commit"],
            COMMIT,
        )

    def test_debug_mismatch_is_diagnostic_only(self):
        observations = _full_observations()
        _patch(
            observations,
            "nsh-local-v1",
            "local-nsh",
            "ferun",
            debug_matched=False,
        )
        run = _run(observations, "nsh-local-v1", "local-nsh")
        self.assertEqual(run["status"], "pass", run)
        self.assertTrue(
            any("diagnostic only" in item and "debug" in item for item in run["diagnostics"])
        )

    def test_report_is_json_serializable_with_a_stable_digest(self):
        report = _report(_full_observations(), run_id="fixture")
        encoded = json.dumps(report, sort_keys=True)
        self.assertIn(PARITY_SCHEMA, encoded)
        decoded = json.loads(encoded)
        self.assertEqual(decoded["schema"], PARITY_SCHEMA)
        self.assertEqual(len(decoded["report_sha256"]), 64)
        recomputed = parity.sha256_json(
            {key: value for key, value in decoded.items() if key != "report_sha256"}
        )
        self.assertEqual(decoded["report_sha256"], recomputed)

    def test_empty_evidence_is_unknown_not_pass(self):
        report = _report([])
        self.assertEqual(report["status"], "unknown")
        self.assertFalse(report["proven"])
        self.assertFalse(
            any(
                run["status"] == "pass"
                for scenario in report["scenarios"]
                for run in scenario["runs"]
            )
        )

    def test_arm_observation_missing_measurement_is_unproven(self):
        run_spec = _run_spec("nsh-local-v1", "local-nsh")
        value = _observation("nsh-local-v1", run_spec, "ferun")
        value["df_kp"]["pre_install_used_kb"] = None
        value["df_kp"]["final_quiescence_used_kb"] = None
        evidence = evaluate_arm_observation(run_spec, "ferun", value)
        self.assertTrue(evidence["present"])
        self.assertFalse(evidence["proven"])
        self.assertTrue(evidence["measurement_issues"])

    def test_unexpected_and_duplicate_observations_are_explicit(self):
        observations = _full_observations()
        observations.append(
            _observation(
                "nsh-local-v1",
                scenario_runs(scenario_spec("nsh-local-v1"))[0],
                "ferun",
            )
        )
        unexpected = _observation(
            "nsh-local-v1",
            scenario_runs(scenario_spec("nsh-local-v1"))[0],
            "ferun",
        )
        unexpected["scenario"] = "not-a-scenario"
        observations.append(unexpected)
        report = _report(observations)
        self.assertEqual(len(report["duplicate_observations"]), 1)
        self.assertEqual(len(report["unexpected_observations"]), 1)
        self.assertEqual(report["status"], "incomparable")
        self.assertFalse(report["proven"])

    def test_markdown_contains_integer_decision_and_scope(self):
        markdown = render_parity_markdown(
            _report(_full_observations(), run_id="fixture")
        )
        self.assertIn("Status: **pass**", markdown)
        self.assertIn("10*ferun_growth_kb <= 11*", markdown)
        self.assertIn("hosted-medium", markdown)
        self.assertIn("does not", markdown)
        self.assertIn("Primary decisions", markdown)

    def test_write_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = _report(_full_observations(), run_id="fixture")
            paths = write_parity_outputs(tmp, report)
            json_path = Path(paths["json"])
            markdown_path = Path(paths["markdown"])
            self.assertTrue(json_path.is_file())
            self.assertTrue(markdown_path.is_file())
            self.assertEqual(
                json.loads(json_path.read_text(encoding="utf-8"))["schema"],
                PARITY_SCHEMA,
            )
            self.assertIn(
                "Ferun parity experiment evidence",
                markdown_path.read_text(encoding="utf-8"),
            )


if __name__ == "__main__":
    unittest.main()
