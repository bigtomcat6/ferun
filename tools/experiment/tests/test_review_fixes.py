import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from experiment.arms import (
    DiskSampler,
    ExperimentError,
    _fault_capability_for_filesystem,
    arm_order_for,
    dedupe_fault_capability,
    dedupe_only_verdict,
    edit_marker,
    execute_step,
    fault_landed,
    maintenance_costs,
    run_arm,
    run_all,
    run_dedupe_only,
)
from experiment.audit import validate_audit
from experiment.cargo import CargoRunner
from experiment.ferun_cli import (
    apply_capability,
    validate_apply_target_roots,
    validate_audit_parent,
    validate_ferun_config,
)
from experiment.process import ProcessRegistry, find_progress, run_process, start_process
from experiment.report import build_summary, render_summary_markdown
from experiment.repos import load_pins

CACHEDIR_SIGNATURE = b"Signature: 8a477f597d28d172789f06886806bc55"
CONFIRMED_KILL = {
    "alive_at_kill": True, "killed": True, "exit_code": -9,
    "process_id": 1234,
    "kill_trigger": "activity", "progress_evidence": [{"path": "/tmp/progress", "mtime_ns": 2}],
    "termination": {"confirmed": True, "natural_exit": False, "returncode": -9,
                    "pid": 1234, "signal_sent": True, "group_extinct": True},
}


def _tagged_target(root: Path) -> Path:
    target = root / "target"
    target.mkdir(parents=True)
    (target / "CACHEDIR.TAG").write_bytes(CACHEDIR_SIGNATURE + b"\n")
    return target


def _applied_report(**overrides):
    report = {
        "schema": "ferun.report/v1",
        "command": "dedupe",
        "status": "applied",
        "complete": True,
        "generated_at_unix_ms": 1500,
        "audit_path": "/tmp/audit.jsonl",
        "totals": {"planned": {"items": 0, "bytes": 0}},
        "items": [],
    }
    report.update(overrides)
    return report


def _invocation(**overrides):
    value = {
        "command": "dedupe",
        "apply": True,
        "started_unix_ms": 1000,
        "ended_unix_ms": 2000,
        "exit_code": 0,
        "report": _applied_report(),
        "report_fresh": True,
        "audit_path": "/tmp/audit.jsonl",
        "argv": ["ferun", "dedupe", "--apply"],
        "stdout_path": "/tmp/stdout.log",
        "stderr_path": "/tmp/stderr.log",
    }
    value.update(overrides)
    return value


class AuditTerminalTests(unittest.TestCase):
    def test_planned_interruption_does_not_waive_a_refusal(self):
        verdict = validate_audit(
            [], _invocation(**dict(CONFIRMED_KILL, exit_code=2, report=None)), expected_complete=False
        )
        self.assertFalse(verdict["ok"], verdict)

    def test_empty_audit_with_refusal_is_not_ok(self):
        invocation = _invocation(
            exit_code=2,
            report=None,
            report_fresh=None,
            report_uncertain="missing/invalid JSON report",
        )
        result = validate_audit([], invocation)
        self.assertFalse(result["ok"], result)
        self.assertTrue(result["uncertain"])

    def test_empty_audit_with_complete_noop_report_is_ok(self):
        result = validate_audit([], _invocation())
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["records"], 0)

    def test_empty_audit_with_report_claiming_a_clone_is_not_ok(self):
        with tempfile.TemporaryDirectory() as tmp:
            claimed = Path(tmp) / "clone"
            claimed.write_bytes(b"claim")
            report = _applied_report(
                items=[
                    {
                        "path": str(claimed),
                        "action": "dedupe-clone",
                        "status": "cloned",
                    }
                ]
            )
            result = validate_audit([], _invocation(report=report))
            self.assertFalse(result["ok"], result)
            self.assertTrue(result["uncertain"])

    def test_report_uncertainty_blocks_success(self):
        result = validate_audit(
            [], _invocation(report_uncertain="non-complete report status 'refused'")
        )
        self.assertFalse(result["ok"], result)

    def test_missing_freshness_on_complete_apply_is_not_ok(self):
        result = validate_audit([], _invocation(report_fresh=None))
        self.assertFalse(result["ok"], result)

    def test_report_audit_path_must_match_invocation(self):
        result = validate_audit(
            [],
            _invocation(
                report=_applied_report(audit_path="/elsewhere/audit.jsonl"),
                audit_path="/tmp/audit.jsonl",
            ),
        )
        self.assertFalse(result["ok"], result)

    def test_complete_apply_with_planned_operations_but_no_records_is_not_ok(self):
        report = _applied_report(totals={"planned": {"items": 3, "bytes": 100}})
        result = validate_audit([], _invocation(report=report))
        self.assertFalse(result["ok"], result)

    @unittest.skipUnless(os.name == "posix", "requires POSIX interruption evidence")
    def test_killed_slice_without_report_is_not_penalized_for_completeness(self):
        result = validate_audit(
            [],
            _invocation(
                **CONFIRMED_KILL,
                report=None,
                report_fresh=None,
                report_uncertain="missing/invalid JSON report",
            ),
            expected_complete=False,
        )
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["clones"], 0)

    def test_report_free_external_audit_inspection_is_allowed(self):
        # The standalone validate-audit command has no process invocation.
        invocation = {
            "command": "dedupe",
            "apply": True,
            "started_unix_ms": 1000,
            "ended_unix_ms": 2000,
            "exit_code": 0,
            "report": None,
            "report_fresh": True,
        }
        result = validate_audit([], invocation)
        self.assertTrue(result["ok"], result)

    def test_killed_slice_passed_as_complete_is_rejected(self):
        result = validate_audit(
            [],
            _invocation(
                killed=True,
                exit_code=-9,
                report=None,
                report_fresh=None,
                report_uncertain="missing/invalid JSON report",
            ),
        )
        self.assertFalse(result["ok"], result)
        self.assertTrue(result["uncertain"])


class DedupeOnlyVerdictTests(unittest.TestCase):
    def _baseline(self):
        return [
            {
                "exit_code": 0,
                "zero_rebuild": {
                    "ok": True,
                    "artifacts": 4,
                    "compiled_artifacts": 0,
                    "fresh_artifacts": 4,
                },
            }
        ]

    def _after(self):
        return [
            {
                "worktree": 0,
                "exit_code": 0,
                "zero_rebuild": {
                    "ok": True,
                    "artifacts": 4,
                    "compiled_artifacts": 0,
                    "fresh_artifacts": 4,
                },
            }
        ]

    def test_no_audited_clone_fails_even_with_zero_rebuild(self):
        verdict = dedupe_only_verdict(
            self._baseline(),
            {"audit": {"ok": True, "clones": 0}},
            self._after(),
        )
        self.assertFalse(verdict["ok"], verdict)

    def test_audited_clone_with_warm_baseline_and_zero_rebuild_passes(self):
        verdict = dedupe_only_verdict(
            self._baseline(),
            {"audit": {"ok": True, "clones": 2}},
            self._after(),
        )
        self.assertTrue(verdict["ok"], verdict)
        self.assertEqual(verdict["audited_clones"], 2)

    def test_baseline_recompile_does_not_support_zero_rebuild_evidence(self):
        baseline = self._baseline()
        baseline[0]["zero_rebuild"]["ok"] = False
        baseline[0]["zero_rebuild"]["compiled_artifacts"] = 2
        verdict = dedupe_only_verdict(
            baseline,
            {"audit": {"ok": True, "clones": 2}},
            self._after(),
        )
        self.assertFalse(verdict["ok"], verdict)
        self.assertFalse(verdict["baseline_warm"])


class PairingTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("cargo"), "requires Cargo")
    def test_scheduled_test_collects_rebuilds_and_then_fresh_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp)
            wt = run / "worktrees" / "wt-00"
            (wt / "src").mkdir(parents=True)
            (wt / "Cargo.toml").write_text('[package]\nname = "leptos"\nversion = "0.1.0"\nedition = "2021"\n')
            (wt / "Cargo.lock").write_text('version = 4\n\n[[package]]\nname = "leptos"\nversion = "0.1.0"\n')
            (wt / "src" / "lib.rs").write_text('#[test]\nfn fixture() { assert_eq!(2 + 2, 4); }\n')
            pins = Path(__file__).resolve().parents[1] / "pins.json"
            cargo = CargoRunner(load_pins(pins), "cargo", run / "home", run / "logs", offline=True, jobs=1)
            for index, counter in ((1, "compiled_artifacts"), (2, "fresh_artifacts")):
                result = execute_step({"pins_path": str(pins)}, {"index": index, "kind": "test", "worktree": 0},
                                      cargo, run, run / "results", arm="a")["result"]
                self.assertEqual(result["exit_code"], 0, result)
                self.assertEqual(result["tests"]["passed"], 1)
                self.assertGreater(result.get("cargo_messages", {}).get(counter, 0), 0, result)

    @unittest.skipUnless(os.name == "posix", "requires POSIX interruption evidence")
    def test_build_kill_observes_staged_dep_info_before_cargo_exits(self):
        # Current Cargo stages the crate dep-info under
        # target/<profile>/build/<package>/<hash>/out and only uplifts it to
        # the profile root after the unit exits.  Watching the profile root or
        # deps alone misses the live build window, so the build-kill
        # checkpoint must see the staged file and terminate the process while
        # it is still running.
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp)
            wt = run / "worktrees" / "wt-00"
            wt.mkdir(parents=True)
            fake = run / "fake-cargo"
            fake.write_text(
                f"#!{sys.executable}\n"
                "import pathlib, time\n"
                "out = pathlib.Path.cwd() / 'target' / 'debug' / 'build' / 'app' / 'deadbeef' / 'out'\n"
                "out.mkdir(parents=True, exist_ok=True)\n"
                "(out / 'app-deadbeef.d').write_text('app: src/lib.rs\\n')\n"
                "print('{\"reason\": \"build-finished\", \"success\": true}')\n"
                "time.sleep(5)\n"
            )
            fake.chmod(0o700)
            pins = Path(__file__).resolve().parents[1] / "pins.json"
            cargo = CargoRunner(
                load_pins(pins), str(fake), run / "home", run / "logs",
                offline=True, jobs=1,
            )
            result = execute_step(
                {"pins_path": str(pins)},
                {"index": 1, "kind": "build", "worktree": 0},
                cargo,
                run,
                run / "results",
                arm="a",
                kill_build={"step": 1, "delay_ms": 0, "activity_timeout_s": 5},
            )["result"]
            self.assertTrue(fault_landed(result), result)
            self.assertTrue(result["killed"], result)
            self.assertEqual(result["exit_code"], -signal.SIGKILL, result)
            self.assertTrue(
                any(
                    "/build/app/deadbeef/out/app-deadbeef.d" in str(item.get("path"))
                    for item in result["progress_evidence"]
                ),
                result,
            )

    def _step(
        self,
        index,
        kind,
        *,
        passed=1,
        failed=0,
        compiled=0,
        fresh=1,
        worktree=0,
    ):
        result = {
            "exit_code": 0,
            "duration_ms": 10.0,
            "argv": ["cargo", kind, "--locked"],
            "tests": {
                "observable": kind == "test",
                "passed": passed,
                "failed": failed,
            },
            "cargo_messages": {
                "fresh_artifacts": fresh,
                "compiled_artifacts": compiled,
                "artifacts": fresh + compiled,
                "finished": {"success": True},
            },
        }
        return {
            "index": index,
            "kind": kind,
            "worktree": worktree,
            "duration_ms": 10,
            "result": result,
        }

    def _arm(self, arm, *, passed=10, compiled=0, kind="ok", build_landed=None):
        steps = [
            self._step(1, "build", compiled=compiled, fresh=5),
            self._step(2, "test", passed=passed),
        ]
        dedupe_faults = {
            "label": "dedupe-kill",
            "applicable": arm == "b",
            "required": 2 if arm == "b" else 0,
            "landed": 2 if arm == "b" else 0,
            "landed_steps": [5, 7] if arm == "b" else [],
            "status": "ok",
            "ok": True,
        }
        build_faults = {
            "label": "build-kill",
            "required": 1,
            "landed": 1 if (build_landed or [5]) == [5] else 0,
            "landed_steps": build_landed if build_landed is not None else [5],
            "status": "ok",
            "ok": True,
        }
        return {
            "arm": arm,
            "repeat": 0,
            "status": kind,
            "steps": steps,
            "maintenance_total_ms": 0.0,
            "maintenance_ms_by_command": {},
            "df": {"raw": [], "samples": 0},
            "build_faults": build_faults,
            "dedupe_faults": dedupe_faults,
            "failures": [],
            "uncertainties": [],
            "audit_totals": {},
        }

    def _summary(self, a, b):
        return build_summary({"root": "/tmp/experiment"}, [a, b], None)

    def test_matched_pair_is_ok(self):
        summary = self._summary(self._arm("a"), self._arm("b"))
        self.assertEqual(summary["status"], "ok", summary["regressions"])
        self.assertEqual(summary["regressions"], [])

    def test_two_parallel_spawn_errors_are_not_matching_evidence(self):
        arms = [self._arm(arm) for arm in ("a", "b")]
        for arm in arms:
            arm["steps"].append({
                "index": 3, "kind": "clean_parallel", "worktree": 0,
                "result": {
                    "clean": {"argv": ["cargo", "clean"], "exit_code": 0},
                    "parallel": [{"exit_code": None, "error": "spawn failed"}] * 2,
                },
            })
        summary = self._summary(*arms)
        self.assertEqual(summary["status"], "failed", summary["regressions"])

    def test_missing_test_artifacts_in_both_arms_are_not_evidence(self):
        arms = [self._arm(arm) for arm in ("a", "b")]
        for arm in arms:
            del arm["steps"][1]["result"]["cargo_messages"]
        summary = self._summary(*arms)
        self.assertEqual(summary["status"], "failed", summary["regressions"])

    def test_pair_with_fewer_tests_fails(self):
        summary = self._summary(self._arm("a"), self._arm("b", passed=4))
        self.assertEqual(summary["status"], "failed", summary["regressions"])
        self.assertTrue(
            any(
                item.get("metric") == "command_series.tests_passed"
                for item in summary["regressions"]
            )
        )

    def test_pair_with_more_compiled_artifacts_fails(self):
        summary = self._summary(self._arm("a"), self._arm("b", compiled=3))
        self.assertEqual(summary["status"], "failed", summary["regressions"])
        self.assertTrue(
            any(
                item.get("metric") == "command_series.compiled_artifacts"
                for item in summary["regressions"]
            )
        )

    def test_missing_arm_is_incomplete_not_ok(self):
        summary = build_summary({"root": "/tmp/experiment"}, [self._arm("a")], None)
        self.assertEqual(summary["status"], "incomplete", summary)

    def test_declared_smoke_fault_omission_is_not_a_pair_regression(self):
        a = self._arm("a")
        b = self._arm("b")
        for arm in (a, b):
            arm["build_faults"] = {
                "label": "build-kill",
                "applicable": False,
                "status": "not-certified",
                "certified": False,
                "required": 0,
                "landed": 0,
                "attempts": [],
                "landed_steps": [],
                "ok": None,
            }
            arm["dedupe_faults"] = {
                "label": "dedupe-kill",
                "applicable": False,
                "status": "not-certified",
                "certified": False,
                "required": 0,
                "landed": 0,
                "attempts": [],
                "landed_steps": [],
                "ok": None,
            }
        summary = build_summary(
            {
                "root": "/tmp/experiment",
                "mode": "smoke",
                "schedule_profile": "smoke",
                "faults_certified": False,
                "smoke_subset": {"selected_step_indices": list(range(1, 11))},
            },
            [a, b],
            None,
        )
        self.assertEqual(summary["status"], "ok", summary["regressions"])
        self.assertFalse(
            any(
                item.get("metric") == "build_kill_match"
                for item in summary["regressions"]
            )
        )
        self.assertFalse(summary["faults_certified"])
        self.assertIn(
            "This is a separate 10-step smoke subset",
            " ".join(summary["hosted_blockers"]),
        )
        markdown = render_summary_markdown(summary)
        self.assertIn("Not certified by this short smoke", markdown)
        self.assertIn("does not certify dedupe-only zero-rebuild", markdown)

    def test_mismatched_build_kill_fails(self):
        summary = self._summary(
            self._arm("a"),
            self._arm("b", build_landed=[7]),
        )
        self.assertEqual(summary["status"], "failed", summary["regressions"])
        self.assertTrue(
            any(
                item.get("metric") == "build_kill_match"
                for item in summary["regressions"]
            )
        )

    def test_history_head_is_part_of_paired_identity(self):
        def history_arm(arm, head):
            return {
                "arm": arm,
                "repeat": 0,
                "status": "ok",
                "steps": [
                    {
                        "index": 1,
                        "kind": "history",
                        "worktree": 0,
                        "duration_ms": 10,
                        "result": {"git": {"target": "deadbeef", "head": head}},
                    }
                ],
                "maintenance_total_ms": 0.0,
                "maintenance_ms_by_command": {},
                "df": {"raw": [], "samples": 0},
                "dedupe_faults": {
                    "label": "dedupe-kill",
                    "applicable": False,
                    "status": "not-applicable",
                    "required": 0,
                    "landed": 0,
                    "landed_steps": [],
                    "ok": True,
                },
                "build_faults": {
                    "label": "build-kill",
                    "status": "not-certified",
                    "required": 0,
                    "landed": 0,
                    "landed_steps": [],
                    "ok": None,
                },
                "failures": [],
                "uncertainties": [],
                "audit_totals": {},
            }

        summary = self._summary(
            history_arm("a", "a" * 40),
            history_arm("b", "b" * 40),
        )
        self.assertEqual(summary["status"], "failed", summary["regressions"])
        self.assertTrue(
            any(
                item.get("metric") == "command_series.history_head"
                for item in summary["regressions"]
            )
        )


class OrderAndEditTests(unittest.TestCase):
    def test_seed_drives_arm_order_and_repeats_alternate(self):
        first = arm_order_for(20261203, 0)
        second = arm_order_for(20261203, 1)
        self.assertEqual(sorted(first), ["a", "b"])
        self.assertEqual(first, list(reversed(second)))
        self.assertEqual(first, arm_order_for(20261203, 0))
        self.assertNotEqual(arm_order_for(20261203, 0), arm_order_for(20261204, 0))

    def test_edit_marker_is_byte_identical_for_both_arms(self):
        self.assertEqual(edit_marker(7, 3), edit_marker(7, 3))
        marker = edit_marker(7, 3)
        self.assertNotIn(" arm ", marker)


class CapabilityTests(unittest.TestCase):
    def test_windows_cli_apply_is_explicitly_blocked(self):
        capability = apply_capability("Windows")
        self.assertFalse(capability["supported"])
        self.assertEqual(capability["status"], "blocked")
        self.assertTrue(capability["reason"])

    def test_unix_cli_apply_is_supported(self):
        for system in ("Darwin", "Linux"):
            capability = apply_capability(system)
            self.assertTrue(capability["supported"], capability)
            self.assertEqual(capability["status"], "supported")

    def test_linux_own_child_dedupe_fault_witness_is_supported(self):
        capability = dedupe_fault_capability("Linux")
        self.assertTrue(capability["supported"], capability)
        self.assertEqual(capability["status"], "supported")
        self.assertEqual(capability["method"], "linux-fideduperange-ptrace")
        self.assertIn("ptrace", capability["reason"])

    def test_macos_staged_dedupe_fault_is_supported(self):
        capability = dedupe_fault_capability("Darwin")
        self.assertTrue(capability["supported"], capability)
        self.assertEqual(capability["status"], "supported")
        self.assertEqual(capability["method"], "apfs-staged-clone")

    def test_local_test_double_exposes_a_checkpoint(self):
        capability = dedupe_fault_capability("Linux", mode="local")
        self.assertTrue(capability["supported"], capability)
        self.assertEqual(capability["status"], "supported")

    def test_unsupported_linux_filesystem_blocks_before_fixture_setup(self):
        capability = dedupe_fault_capability("Linux")
        with patch(
            "experiment.arms.fixture_volume_root",
            side_effect=RuntimeError("fixture mount is btrfs, not xfs"),
        ):
            blocked = _fault_capability_for_filesystem(capability, Path("/measured"))
        self.assertFalse(blocked["supported"])
        self.assertEqual(blocked["status"], "blocked")
        self.assertIn("XFS", blocked["reason"])
        self.assertIn("btrfs", blocked["reason"])


class KillEvidenceTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "requires POSIX process groups")
    def test_registry_stops_child_after_group_leader_exits(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            registry = ProcessRegistry()
            code = (
                "import subprocess, sys\n"
                "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(20)'])\n"
                "print(child.pid, flush=True)\n"
            )
            result = run_process(
                [sys.executable, "-c", code], root, os.environ.copy(),
                root / "out", root / "err", registry=registry,
            )
            self.assertEqual(result.exit_code, 0)
            pid = int((root / "out").read_text())

            def live():
                state = subprocess.run(
                    ["/bin/ps", "-o", "stat=", "-p", str(pid)],
                    capture_output=True, text=True,
                ).stdout.strip()
                return bool(state) and not state.startswith("Z")

            try:
                registry.cancel_all()
                self.assertFalse(live(), "child could still write during restore")
            finally:
                if live():
                    os.kill(pid, signal.SIGKILL)

    @unittest.skipUnless(os.name == "posix", "requires POSIX signals")
    def test_macos_checkpoint_requires_a_staged_payload_through_termination(self):
        from experiment.ferun_cli import FerunRunner

        for state in ("intent", "bad-id", "staged"):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as tmp:
                self._check_staging_child(Path(tmp), state, FerunRunner)

    @unittest.skipUnless(os.name == "posix", "requires POSIX signals")
    def test_committed_without_a_live_staging_marker_is_not_a_landed_fault(self):
        from experiment.ferun_cli import FerunRunner

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = _tagged_target(root / "wt-00")
            binary = root / "fake-ferun"
            binary.write_text(
                f"#!{sys.executable}\n"
                "import sys, time\nfrom pathlib import Path\n"
                "Path(sys.argv[-1], 'committed.lock').write_bytes(b'committed')\n"
                "time.sleep(2)\n"
            )
            binary.chmod(0o700)
            config = root / "config.toml"
            config.write_text("idle_days = 0\n")
            with patch("experiment.ferun_cli.apply_capability", return_value={"supported": True}):
                runner = FerunRunner(str(binary), config, logs_dir=root / "logs", allow_apply=True,
                                     allowed_target_parent=root)
                invoked = runner.mutate(
                    "dedupe", [target], root / "audit.jsonl", 1, "b", apply=True,
                    kill_after_activity_ms=0, kill_activity_timeout_s=0.3,
                    activity_paths=[target], staged_progress=True,
                )
            self.assertEqual(invoked["progress_evidence"], [])
            self.assertFalse(fault_landed(invoked), invoked)
            self.assertEqual(invoked["kill_trigger"], "activity-timeout")
            self.assertFalse(invoked["freeze"]["verified"])
            self.assertEqual(invoked["freeze"]["verification"], "not-performed")

    def _check_staging_child(self, root, state, runner_class):
            target = _tagged_target(root / "wt-00")
            binary = root / "fake-ferun"
            binary.write_text(
                f"#!{sys.executable}\n"
                "import os, sys, time\nfrom pathlib import Path\n"
                f"state = {state!r}\n"
                "parent = Path(sys.argv[-1])\n"
                "name = f'.ferun-clone-v1.{os.getpid():08x}.0000000000000001.00000001'\n"
                "p = parent.stat(); tx = parent / name; tx.mkdir()\n"
                "t = tx.stat(); payload = tx / 'staged.lock'; identity = ''\n"
                "if state != 'intent':\n"
                "    payload.write_bytes(b'clone'); s = payload.stat()\n"
                "    identity = f'staged-id {s.st_dev} {s.st_ino} {s.st_size + (state == \"bad-id\")}\\n'\n"
                "(parent / (name + '.owner')).write_text('ferun-clone-stage-v1\\nversion 1\\n'\n"
                "    f'state {\"staged\" if identity else \"intent\"}\\nparent {p.st_dev} {p.st_ino}\\ntransaction {name}\\n'\n"
                "    f'transaction-id {t.st_dev} {t.st_ino}\\nstaged staged.lock\\n{identity}end\\n')\n"
                "time.sleep(3)\n"
            )
            binary.chmod(0o700)
            config = root / "config.toml"
            config.write_text("idle_days = 0\n")
            with patch("experiment.ferun_cli.apply_capability", return_value={"supported": True}):
                runner = runner_class(str(binary), config, logs_dir=root / "logs", allow_apply=True,
                                     allowed_target_parent=root)
                invoked = runner.mutate(
                    "dedupe", [target], root / "audit.jsonl", 1, "b", apply=True,
                    kill_after_activity_ms=0, kill_activity_timeout_s=0.5,
                    activity_paths=[target], staged_progress=True,
                )
            self.assertEqual(fault_landed(invoked), state == "staged", invoked)
            if state in ("intent", "bad-id"):
                self.assertEqual(invoked["progress_evidence"], [])
            if state == "staged":
                self.assertTrue(invoked["freeze"]["verified"], invoked["freeze"])
                self.assertEqual(invoked["freeze"]["pid"], invoked["process_id"])
                self.assertTrue(invoked["termination"]["frozen_at_kill"])

    def _landed(self, **overrides):
        return fault_landed(dict(CONFIRMED_KILL, **overrides))

    @unittest.skipUnless(os.name == "posix", "requires POSIX interruption evidence")
    def test_landed_requires_filesystem_progress_and_confirmed_termination(self):
        self.assertTrue(self._landed())
        self.assertFalse(self._landed(progress_evidence=[]))
        self.assertFalse(self._landed(termination={"confirmed": False}))
        self.assertFalse(
            self._landed(
                termination={"confirmed": True, "natural_exit": True, "returncode": 0}
            )
        )
        self.assertFalse(self._landed(alive_at_kill=False))
        self.assertFalse(self._landed(kill_trigger="activity-timeout"))

    def test_output_alone_is_not_progress(self):
        with tempfile.TemporaryDirectory() as tmp:
            now = time.time_ns()
            evidence = find_progress([Path(tmp)], since_ns=now)
            self.assertEqual(evidence, [])
            (Path(tmp) / "in-flight").write_bytes(b"x")
            evidence = find_progress([Path(tmp)], since_ns=now - 1_000_000)
            self.assertTrue(evidence)

    def test_silent_child_with_no_progress_is_not_a_landed_fault(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = run_process(
                [sys.executable, "-c", "import time; time.sleep(0.6)"],
                Path(tmp),
                os.environ.copy(),
                Path(tmp) / "out",
                Path(tmp) / "err",
                timeout_s=10,
                kill_after_activity_ms=20,
                activity_paths=[Path(tmp) / "watched"],
                kill_activity_timeout_s=0.2,
            )
            self.assertEqual(result.progress_evidence, [])
            self.assertEqual(result.kill_trigger, "activity-timeout")
            self.assertFalse(
                fault_landed(
                    {
                        "alive_at_kill": result.alive_at_kill,
                        "killed": result.killed,
                        "timed_out": result.timed_out,
                        "kill_trigger": result.kill_trigger,
                        "progress_evidence": result.progress_evidence,
                        "termination": result.termination,
                    }
                )
            )

    @unittest.skipUnless(os.name == "posix", "requires POSIX process groups")
    def test_registry_cancel_stops_active_process(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = ProcessRegistry()
            proc = start_process(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                Path(tmp),
                os.environ.copy(),
                Path(tmp) / "out",
                Path(tmp) / "err",
            )
            registry.add(proc)
            self.assertEqual(len(registry.active()), 1)
            self.assertEqual(registry.cancel_all(), 1)
            self.assertIsNotNone(proc.wait(timeout=10))
            proc.finish()
            registry.remove(proc)
            self.assertEqual(registry.active(), [])
            with patch("experiment.process.os.killpg") as killpg:
                self.assertFalse(proc.kill())
                killpg.assert_not_called()


class BlockedArmTests(unittest.TestCase):
    def _context(self, tmp: Path) -> dict:
        return {
            "root": str(tmp / "root"),
            "run": str(tmp / "root" / "run"),
            "results": str(tmp / "root" / "results"),
            "logs": str(tmp / "root" / "logs"),
            "mode": "local",
        }

    def test_arm_b_without_apply_is_blocked_not_ok(self):
        with tempfile.TemporaryDirectory() as tmp:
            context = self._context(Path(tmp))
            result = run_arm(
                context,
                "b",
                repeat_index=0,
                ferun_bin="/nonexistent/ferun",
                allow_apply=False,
            )
            self.assertEqual(result["status"], "blocked", result)
            self.assertNotEqual(result["status"], "ok")
            self.assertTrue(result.get("blocked_reason"))
            self.assertTrue(
                any(cell.get("status") == "blocked" for cell in result["blocked_cells"])
            )

    def test_dedupe_only_without_apply_is_blocked_not_ok(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = run_dedupe_only(
                self._context(Path(tmp)),
                ferun_bin="/nonexistent/ferun",
                allow_apply=False,
            )
            self.assertEqual(result["status"], "blocked", result)
            self.assertFalse(result["verdict"]["ok"])
            self.assertTrue(result.get("blocked_reason"))


class AuditPathTests(unittest.TestCase):
    def test_config_overrides_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ferun.toml"
            path.write_text('idle_days = 0\nstale_days = 30\nmin_file_size = "16KiB"\n')
            config = validate_ferun_config(path)
            self.assertEqual(set(config), {"idle_days", "stale_days", "min_file_size"})
            path.write_text('roots = ["/tmp/nope"]\nidle_days = 0\n')
            with self.assertRaises(Exception):
                validate_ferun_config(path)

    def test_audit_parent_must_exist_outside_targets_and_is_not_created(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = _tagged_target(root)
            external = root / "audit"
            external.mkdir()
            audit = external / "events.jsonl"
            resolved = validate_audit_parent(audit, [target])
            self.assertFalse(audit.exists())
            self.assertEqual(Path(resolved).parent, external.resolve())

            missing = root / "missing" / "events.jsonl"
            with self.assertRaises(Exception):
                validate_audit_parent(missing, [target])
            self.assertFalse((root / "missing").exists())

            inside = target / "audit" / "events.jsonl"
            with self.assertRaises(Exception):
                validate_audit_parent(inside, [target])

    def test_apply_target_roots_must_be_direct_tagged_targets(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = _tagged_target(root)
            resolved = validate_apply_target_roots([target])
            self.assertEqual(len(resolved), 1)
            self.assertEqual(Path(resolved[0]), target.resolve())

            project = root / "project"
            (project / "target").mkdir(parents=True)
            with self.assertRaises(Exception):
                validate_apply_target_roots([project])


class MaintenanceEvidenceTests(unittest.TestCase):
    def test_raw_df_samples_are_retained_without_local_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            sampler = DiskSampler(Path(tmp), interval_s=0.01)
            sampler.sample_once()
            sampler.sample_once()
            summary = sampler.summary()
            self.assertEqual(summary["samples"], 2)
            self.assertEqual(len(summary["raw"]), 2)
            self.assertNotIn("path", summary)
            for sample in summary["raw"]:
                self.assertNotIn("path", sample)
                self.assertIn("used_bytes", sample)
                self.assertIn("free_bytes", sample)

    def test_gc_cost_is_reported_separately_from_total_maintenance(self):
        costs = maintenance_costs(
            [
                {"command": "gc", "duration_ms": 10},
                {"command": "dedupe", "duration_ms": 25},
                {"command": "gc", "duration_ms": 5},
                {"command": "gc", "error": "failed"},
            ]
        )
        self.assertEqual(costs["by_command"]["gc"]["invocations"], 3)
        self.assertEqual(costs["by_command"]["gc"]["duration_ms"], 15.0)
        self.assertEqual(costs["by_command"]["dedupe"]["duration_ms"], 25.0)
        self.assertEqual(costs["total_ms"], 40.0)
        self.assertEqual(costs["errors"], 1)


class BackgroundStopTests(unittest.TestCase):
    def test_unproven_shutdown_aborts_before_the_next_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pins = Path(__file__).resolve().parents[1] / "pins.json"
            context = {"root": tmp, "run": tmp, "results": root / "results", "logs": root / "logs",
                       "seed": 2, "repeats": 1, "pins_path": pins, "cargo_bin": "cargo",
                       "cargo_home": root / "home", "config_path": root / "config"}
            schedule = {"steps": [], "faults": {"certified": False,
                        "dedupe_kills": {"candidates": []}, "build_kills": {"candidates": []}}}
            with (
                patch("experiment.arms.load_context", return_value=context),
                patch("experiment.arms.load_schedule", return_value=schedule),
                patch("experiment.arms.reset_run", return_value={"structural_equal": True}) as restore,
                patch.object(ProcessRegistry, "active", return_value=[object()]),
            ):
                with self.assertRaisesRegex(ExperimentError, "refusing another restore"):
                    run_all(root, ferun_bin=None, allow_apply=False, include_dedupe_only=False)
            self.assertEqual(restore.call_count, 1)

    def test_background_stop_cancels_an_inflight_invocation_before_returning(self):
        release = threading.Event()
        started = threading.Event()

        class Runner:
            allow_apply = True
            cancelled = 0

            def mutate(self, *args, **kwargs):
                started.set()
                release.wait(5)
                raise RuntimeError("cancelled")

            def cancel_active(self):
                Runner.cancelled += 1
                release.set()
                return 1

        from experiment.arms import BackgroundMaintenance

        thread = BackgroundMaintenance(Runner(), [Path("/tmp")], Path("/tmp"), Path("/tmp"))
        thread.interval_s = 0.01
        thread.start()
        self.assertTrue(started.wait(5))
        status = thread.stop()
        self.assertTrue(status["stopped"], status)
        self.assertGreaterEqual(status["cancelled"], 1)
        self.assertGreaterEqual(Runner.cancelled, 1)


class DiskSamplerPauseTests(unittest.TestCase):
    def test_paused_sampler_takes_no_measurement_of_fixture_allocation(self):
        with tempfile.TemporaryDirectory() as tmp:
            sampler = DiskSampler(Path(tmp))
            sampler.sample_once()
            before = len(sampler.samples)
            sampler.pause()
            sampler.sample_once()
            self.assertEqual(len(sampler.samples), before)
            sampler.resume()
            sampler.sample_once()
            self.assertEqual(len(sampler.samples), before + 1)
            self.assertEqual(sampler.pause_count, 1)


if __name__ == "__main__":
    unittest.main()
