"""Inert regression coverage for the fourth experiment-evidence review.

No test builds or runs Ferun.  Process tests use short disposable Python
children (and a simulated signal race); audit tests use temporary files and
injected fixtures only.
"""

from __future__ import annotations

import os
import signal
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from experiment.arms import (
    dedupe_kill_credit,
    destination_recovery,
    destination_snapshot,
    overlapping_window,
    zero_rebuild_evidence,
)
from experiment.audit import (
    PARTIAL_DEDUPE_ERROR,
    PARTIAL_DEDUPE_REASON,
    validate_audit,
)
from experiment.ferun_cli import AuditRecords
from experiment.process import RunningProcess
from experiment.repos import PinCommit, PinSet
from experiment.schedule import generate_schedule

CONCURRENT_PARTIAL = {"kind": "background-maintenance", "verified": True}


def _pins() -> PinSet:
    commits = tuple(
        PinCommit(
            tag=f"v0.{index}.0",
            sha=f"{index:040x}",
            build_rs=("app/build.rs",),
            proc_macro_manifest=("macros/Cargo.toml",),
        )
        for index in range(5)
    )
    return PinSet(
        name="unit",
        url="https://example.invalid/unit.git",
        why="unit test",
        commits=commits,
        worktrees=5,
        cargo={
            "build": ["build"],
            "check": ["check"],
            "test_no_run": ["test", "--no-run"],
            "test": ["test"],
            "clippy": ["clippy"],
            "release": ["build", "--release"],
            "clean_p": ["clean", "-p", "app"],
            "clean_package": "app",
        },
        update={"package": "libc"},
        edit_files=("app/src/lib.rs",),
    )


def _bucket(items: int, byte_count: int) -> dict:
    return {"items": items, "bytes": byte_count}


def _refusal(root: Path, *, command: str = "dedupe", **overrides) -> dict:
    lock = root / "target" / ".cargo-lock"
    detail = f"preflight lock failure: Cargo lock is busy: {lock}"
    item = {
        "action": "dedupe-clone",
        "status": "skipped",
        "path": str(root / "target" / "debug" / "a"),
        "source": str(root / "other" / "debug" / "a"),
        "bytes": 10,
        "reason": f"skip locked: Cargo lock is busy: {lock}",
    }
    report = {
        "schema": "ferun.report/v1",
        "command": command,
        "mode": "apply",
        "status": "refused",
        "complete": False,
        "generated_at_unix_ms": 1500,
        "config": {"audit": str(root / "audit.jsonl")},
        "refusal": {
            "operation": command,
            "target": str(root / "target"),
            "reason": "lock-unavailable",
            "detail": detail,
        },
        "errors": [detail],
        "totals": {
            "planned": _bucket(1, 10),
            "evicted": _bucket(0, 0),
            "skipped": _bucket(1, 10),
            "failed": _bucket(0, 0),
        },
        "items": [item],
    }
    invocation = {
        "command": command,
        "apply": True,
        "argv": ["ferun", command, "--apply"],
        "stdout_path": "/tmp/out",
        "stderr_path": "/tmp/err",
        "started_unix_ms": 1000,
        "ended_unix_ms": 2000,
        "exit_code": 1,
        "report": report,
        "report_fresh": True,
        "report_uncertain": "report is not complete",
        "audit_path": str(root / "audit.jsonl"),
        "audit_offset_before": 0,
        "audit_offset_after": 0,
        "audit_growth_bytes": 0,
        "audit_file_before": {"exists": False, "size": None, "dev": None, "ino": None},
        "audit_file_after": {"exists": False, "size": None, "dev": None, "ino": None},
    }
    invocation.update(overrides)
    return invocation


def _empty_audit(root: Path, **kwargs) -> AuditRecords:
    return AuditRecords(
        [],
        raw_bytes=b"",
        path=str(root / "audit.jsonl"),
        offset=0,
        missing=True,
        **kwargs,
    )


def _partial_fixture(root: Path) -> tuple:
    source1 = root / "src1"
    dest1 = root / "dst1"
    source2 = root / "src2"
    dest2 = root / "dst2"
    for source, dest in ((source1, dest1), (source2, dest2)):
        source.write_bytes(b"identical clone payload")
        dest.write_bytes(source.read_bytes())
    skipped_source = root / "src3"
    skipped_dest = root / "dst3"
    skipped_source.write_bytes(b"skip")
    skipped_dest.write_bytes(b"skip")
    skipped = {
        "action": "dedupe-clone",
        "status": "skipped",
        "path": str(skipped_dest),
        "source": str(skipped_source),
        "bytes": 4,
        "reason": PARTIAL_DEDUPE_REASON,
    }
    evicted = [
        {
            "action": "dedupe-clone",
            "status": "evicted",
            "path": str(dest1),
            "source": str(source1),
            "bytes": dest1.stat().st_size,
        },
        {
            "action": "dedupe-clone",
            "status": "evicted",
            "path": str(dest2),
            "source": str(source2),
            "bytes": dest2.stat().st_size,
        },
    ]
    records = [
        {
            "schema": "ferun.audit/v1",
            "ts_unix_ms": 1500,
            "command": "dedupe",
            "action": "dedupe-clone",
            "status": "ok",
            "path": item["path"],
            "source": item["source"],
            "bytes": item["bytes"],
            "reclaimable_bytes": 16,
        }
        for item in evicted
    ]
    evicted_bytes = sum(item["bytes"] for item in evicted)
    skipped_bytes = skipped["bytes"]
    report = {
        "schema": "ferun.report/v1",
        "command": "dedupe",
        "mode": "apply",
        "status": "incomplete",
        "complete": False,
        "generated_at_unix_ms": 1500,
        "audit_path": str(root / "audit.jsonl"),
        "errors": [PARTIAL_DEDUPE_ERROR],
        "totals": {
            "planned": _bucket(3, evicted_bytes + skipped_bytes),
            "evicted": _bucket(2, evicted_bytes),
            "skipped": _bucket(1, skipped_bytes),
            "failed": _bucket(0, 0),
        },
        "items": evicted + [skipped],
    }
    invocation = {
        "command": "dedupe",
        "apply": True,
        "argv": ["ferun", "dedupe", "--apply"],
        "stdout_path": "/tmp/out",
        "stderr_path": "/tmp/err",
        "started_unix_ms": 1000,
        "ended_unix_ms": 2000,
        "exit_code": 1,
        "report": report,
        "report_fresh": True,
        "report_uncertain": "report is not complete",
        "audit_path": str(root / "audit.jsonl"),
    }
    return invocation, records, report, skipped


class PartialConcurrencyTests(unittest.TestCase):
    def test_partial_is_uncertain_without_verified_overlap(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            invocation, records, _, _ = _partial_fixture(root)
            verdict = validate_audit(records, invocation)
            self.assertFalse(verdict["ok"], verdict)
            self.assertFalse(verdict["expected"], verdict)
            self.assertTrue(
                any("verified concurrent" in item.get("reason", "") for item in verdict["uncertain"]),
                verdict["uncertain"],
            )

    def test_partial_is_accepted_only_with_verified_background_overlap(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            invocation, records, _, _ = _partial_fixture(root)
            verdict = validate_audit(
                records, invocation, concurrent_partial=CONCURRENT_PARTIAL
            )
            self.assertTrue(verdict["ok"], verdict["uncertain"])
            self.assertEqual(verdict["outcome"], "expected_partial")
            self.assertEqual(verdict["partial_context"], CONCURRENT_PARTIAL)

    def test_partial_requires_one_execute_and_one_exact_skip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            invocation, records, report, skipped = _partial_fixture(root)
            skipped_only = _partial_fixture(root)[2]
            skipped_only["totals"] = {
                "planned": _bucket(1, skipped["bytes"]),
                "evicted": _bucket(0, 0),
                "skipped": _bucket(1, skipped["bytes"]),
                "failed": _bucket(0, 0),
            }
            skipped_only["items"] = [skipped]
            invocation["report"] = skipped_only
            verdict = validate_audit(
                [], invocation, concurrent_partial=CONCURRENT_PARTIAL
            )
            self.assertFalse(verdict["ok"], verdict)
            self.assertTrue(
                any("no actually executed" in item.get("reason", "") for item in verdict["uncertain"]),
                verdict["uncertain"],
            )

            executed_only = _partial_fixture(root)[2]
            executed_only["totals"] = {
                "planned": _bucket(2, report["totals"]["evicted"]["bytes"]),
                "evicted": report["totals"]["evicted"],
                "skipped": _bucket(0, 0),
                "failed": _bucket(0, 0),
            }
            executed_only["items"] = [
                item for item in report["items"] if item["status"] == "evicted"
            ]
            invocation["report"] = executed_only
            verdict = validate_audit(
                records, invocation, concurrent_partial=CONCURRENT_PARTIAL
            )
            self.assertFalse(verdict["ok"], verdict)
            self.assertTrue(
                any("no skipped" in item.get("reason", "") for item in verdict["uncertain"]),
                verdict["uncertain"],
            )

    def test_partial_audit_bytes_must_be_exact_int(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            invocation, records, _, _ = _partial_fixture(root)
            records[0]["bytes"] = str(records[0]["bytes"])
            verdict = validate_audit(
                records, invocation, concurrent_partial=CONCURRENT_PARTIAL
            )
            self.assertFalse(verdict["ok"], verdict)
            self.assertTrue(
                any("integer bytes" in item.get("reason", "") for item in verdict["uncertain"]),
                verdict["uncertain"],
            )
            records = _partial_fixture(root)[1]
            records[0]["bytes"] = float(records[0]["bytes"])
            verdict = validate_audit(
                records, invocation, concurrent_partial=CONCURRENT_PARTIAL
            )
            self.assertFalse(verdict["ok"], verdict)

    def test_partial_rejects_unknown_concurrency_kind(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            invocation, records, _, _ = _partial_fixture(root)
            verdict = validate_audit(
                records,
                invocation,
                concurrent_partial={"kind": "standalone", "verified": True},
            )
            self.assertFalse(verdict["ok"], verdict)


class LockBusyEvidenceTests(unittest.TestCase):
    def test_gc_inventory_rows_are_typed_and_distinct(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            invocation = _refusal(root, command="gc")
            report = invocation["report"]
            report["refusal"] = dict(report["refusal"], operation="gc")
            report["totals"] = {
                "planned": _bucket(0, 0),
                "evicted": _bucket(0, 0),
                "skipped": _bucket(0, 0),
                "failed": _bucket(0, 0),
            }
            report["items"] = [
                {
                    "action": "legacy-unit",
                    "status": "report-only",
                    "path": str(root / "target" / "debug" / ".fingerprint" / "a"),
                    "bytes": 10,
                    "reason": "legacy unit candidate; report-only in v0.1",
                }
            ]
            verdict = validate_audit(_empty_audit(root), invocation)
            self.assertTrue(verdict["ok"], verdict["uncertain"])
            self.assertEqual(verdict["inventory_items"], 1)
            report["items"][0].pop("reason")
            verdict = validate_audit(_empty_audit(root), invocation)
            self.assertFalse(verdict["ok"], verdict)
            self.assertTrue(
                any("inventory row has no reason" in item.get("reason", "") for item in verdict["uncertain"]),
                verdict["uncertain"],
            )

    def test_inventory_and_skipped_plan_rows_are_counted_separately(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            invocation = _refusal(root)
            report = invocation["report"]
            report["items"].append(
                {
                    "action": "legacy-unit",
                    "status": "report-only",
                    "path": str(root / "target" / "debug" / ".fingerprint" / "i"),
                    "bytes": 99,
                    "reason": "legacy unit candidate; report-only in v0.1",
                }
            )
            verdict = validate_audit(_empty_audit(root), invocation)
            self.assertTrue(verdict["ok"], verdict["uncertain"])
            self.assertEqual(verdict["inventory_items"], 1)
            self.assertEqual(verdict["expected_partial"], None)

    def test_skipped_reason_must_match_native_cargo_lock_detail(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            invocation = _refusal(root)
            invocation["report"]["items"][0]["reason"] = "some other skip"
            verdict = validate_audit(_empty_audit(root), invocation)
            self.assertFalse(verdict["ok"], verdict)
            self.assertTrue(
                any("native Cargo lock detail" in item.get("reason", "") for item in verdict["uncertain"]),
                verdict["uncertain"],
            )

    def test_refused_item_bytes_are_typed_and_match_totals(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            invocation = _refusal(root)
            invocation["report"]["items"][0]["bytes"] = "10"
            verdict = validate_audit(_empty_audit(root), invocation)
            self.assertFalse(verdict["ok"], verdict)
            invocation = _refusal(root)
            invocation["report"]["items"][0]["bytes"] = 5
            verdict = validate_audit(_empty_audit(root), invocation)
            self.assertFalse(verdict["ok"], verdict)
            self.assertTrue(
                any("planned/skipped byte" in item.get("reason", "") for item in verdict["uncertain"]),
                verdict["uncertain"],
            )

    def test_report_audit_path_must_match_invocation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            invocation = _refusal(root)
            invocation["report"]["config"]["audit"] = str(root / "other.jsonl")
            verdict = validate_audit(_empty_audit(root), invocation)
            self.assertFalse(verdict["ok"], verdict)
            self.assertTrue(
                any("report audit path" in item.get("reason", "") for item in verdict["uncertain"]),
                verdict["uncertain"],
            )

    def test_absent_live_read_does_not_override_existing_audit_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = {"exists": True, "size": 0, "dev": 7, "ino": 11}
            invocation = _refusal(
                root, audit_file_before=state, audit_file_after=dict(state)
            )
            verdict = validate_audit(_empty_audit(root), invocation)
            self.assertTrue(verdict["ok"], verdict["uncertain"])
            mismatched = _refusal(
                root, audit_file_before=state, audit_file_after=dict(state)
            )
            records = _empty_audit(
                root,
                fd_before={"dev": 7, "ino": 11, "size": 0},
                fd_after={"dev": 7, "ino": 12, "size": 0},
            )
            verdict = validate_audit(records, mismatched)
            self.assertFalse(verdict["ok"], verdict)

    def test_audit_record_types_are_not_coerced(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            invocation = _refusal(root)
            invocation["report"]["totals"] = {
                "planned": _bucket(0, 0),
                "evicted": _bucket(0, 0),
                "skipped": _bucket(0, 0),
                "failed": _bucket(0, 0),
            }
            invocation["report"]["items"] = []
            record = {
                "schema": "ferun.audit/v1",
                "ts_unix_ms": True,
                "command": "dedupe",
                "action": "remove-loose-object",
                "status": "ok",
                "path": str(root / "already-removed"),
                "bytes": 1,
                "reclaimable_bytes": 0,
            }
            verdict = validate_audit([record], invocation)
            self.assertFalse(verdict["ok"], verdict)


class ScheduledOverlapTests(unittest.TestCase):
    def test_schedule_reserves_a_non_kill_check_overlap_control(self):
        schedule = generate_schedule(
            _pins(), seed=11, iterations=60, repeats=1, update_plans={}
        )
        control = schedule["faults"]["overlap_control"]
        self.assertIsInstance(control, dict)
        self.assertEqual(control["kind"], "check")
        by_index = {step["index"]: step for step in schedule["steps"]}
        step = by_index[control["step"]]
        self.assertTrue(step["concurrent_dedupe"])
        self.assertNotIn(
            control["step"],
            [candidate["step"] for candidate in schedule["faults"]["dedupe_kills"]["candidates"]],
        )
        self.assertNotIn(
            control["step"],
            [candidate["step"] for candidate in schedule["faults"]["build_kills"]["candidates"]],
        )
        self.assertEqual(schedule["faults"]["dedupe_kills"]["required"], 2)
        self.assertEqual(schedule["faults"]["build_kills"]["required"], 1)
        self.assertGreaterEqual(
            len(schedule["faults"]["dedupe_kills"]["candidates"]), 2
        )

    def test_twenty_step_schedule_also_reserves_control(self):
        schedule = generate_schedule(
            _pins(), seed=3, iterations=20, repeats=1, update_plans={}
        )
        control = schedule["faults"]["overlap_control"]
        self.assertIsInstance(control, dict)
        self.assertEqual(control["kind"], "check")

    def test_overlap_window_requires_real_intersection(self):
        first = {"started_unix_ms": 100, "ended_unix_ms": 200}
        self.assertFalse(
            overlapping_window(first, {"started_unix_ms": 200, "ended_unix_ms": 300})[
                "overlapped"
            ]
        )
        self.assertFalse(
            overlapping_window(first, {"started_unix_ms": 1, "ended_unix_ms": 100})[
                "overlapped"
            ]
        )
        overlap = overlapping_window(
            first, {"started_unix_ms": 150, "ended_unix_ms": 250}
        )
        self.assertTrue(overlap["overlapped"])
        self.assertEqual(overlap["overlap_ms"], 50)


class DedupeKillRecoveryTests(unittest.TestCase):
    def _invoked(self) -> dict:
        return {
            "alive_at_kill": True,
            "killed": True,
            "exit_code": -signal.SIGKILL,
            "process_id": 1234,
            "kill_trigger": "activity",
            "cancelled": False,
            "progress_evidence": [
                {
                    "kind": "macos-staged-clone",
                    "path": "/tmp/run/worktrees/wt-00/target/debug/deps/.ferun-clone-v1.000004d2.0000000000000001.00000001.owner",
                }
            ],
            "checkpoint_integrity": {"ok": True, "unchanged": True},
            "termination": {
                "confirmed": True,
                "natural_exit": False,
                "returncode": -signal.SIGKILL,
                "pid": 1234,
                "signal_sent": True,
                "group_extinct": True,
            },
        }

    def _recovery(self) -> dict:
        return {
            "checkpoint": {
                "ok": True,
                "unchanged": True,
                "after_build": {"ok": True, "unchanged": True},
            },
            "destinations": {"ok": True, "checked": 2, "changed": []},
            "warm_build": {"ok": True, "compiled_artifacts": 0, "artifacts": 5},
        }

    def _isolation(self) -> dict:
        return {
            "drained": True,
            "drained_after": True,
            "background_paused": True,
        }

    def test_kill_is_credit_only_after_all_recovery_evidence(self):
        credit = dedupe_kill_credit(
            self._invoked(), self._recovery(), self._isolation()
        )
        self.assertTrue(credit["ok"], credit)
        self.assertEqual(credit["reasons"], [])

    def test_missing_or_changed_recovery_is_not_credit(self):
        cases = {
            "checkpoint": lambda r: r["checkpoint"].update(ok=False),
            "after_build": lambda r: r["checkpoint"].update(
                after_build={"ok": False, "reason": "staged content changed"}
            ),
            "destinations": lambda r: r["destinations"].update(ok=False),
            "warm_build": lambda r: r["warm_build"].update(
                ok=False, compiled_artifacts=1
            ),
        }
        for name, mutate in cases.items():
            with self.subTest(name=name):
                recovery = self._recovery()
                mutate(recovery)
                credit = dedupe_kill_credit(
                    self._invoked(), recovery, self._isolation()
                )
                self.assertFalse(credit["ok"], credit)
                self.assertTrue(credit["reasons"], credit)
        for isolation in (
            {"drained": False, "drained_after": True, "background_paused": True},
            {"drained": True, "drained_after": False, "background_paused": True},
            {"drained": True, "drained_after": True, "background_paused": False},
        ):
            credit = dedupe_kill_credit(
                self._invoked(), self._recovery(), isolation
            )
            self.assertFalse(credit["ok"], credit)

    def test_destination_identity_and_content_survive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            one = root / "deps" / "one.rlib"
            two = root / "deps" / "two.rlib"
            one.parent.mkdir(parents=True)
            one.write_bytes(b"one")
            two.write_bytes(b"two")
            before = destination_snapshot([one, two])
            after = destination_snapshot([one, two])
            verdict = destination_recovery(
                before, after, committed=[], checkpoint_parent=one.parent
            )
            self.assertTrue(verdict["ok"], verdict)
            self.assertEqual(verdict["checked"], 2)
            self.assertEqual(verdict["checkpoint_parent_checked"], 2)

            two.write_bytes(b"TWO")
            verdict = destination_recovery(
                destination_snapshot([one, two]),
                after,
                committed=[],
                checkpoint_parent=one.parent,
            )
            self.assertFalse(verdict["ok"], verdict)
            self.assertTrue(
                any("identity/content changed" in item["reason"] for item in verdict["changed"]),
                verdict,
            )

            two.write_bytes(b"two")
            changed_after = destination_snapshot([one, two])
            verdict = destination_recovery(
                before,
                changed_after,
                committed=[str(two)],
                checkpoint_parent=one.parent,
            )
            self.assertTrue(verdict["ok"], verdict)
            self.assertEqual(verdict["checked"], 1)

    def test_zero_rebuild_requires_real_compiler_artifacts(self):
        result = {
            "exit_code": 0,
            "cargo_messages": {
                "artifacts": 5,
                "fresh_artifacts": 5,
                "compiled_artifacts": 0,
                "compilations": [{"fresh": True}],
                "errors": [],
                "finished": {"success": True},
            },
        }
        evidence = zero_rebuild_evidence(result)
        self.assertTrue(evidence["ok"], evidence)
        self.assertEqual(evidence["compiled_artifacts"], 0)
        result["cargo_messages"]["compiled_artifacts"] = 1
        result["cargo_messages"]["fresh_artifacts"] = 4
        self.assertFalse(zero_rebuild_evidence(result)["ok"])
        result["cargo_messages"]["compiled_artifacts"] = "0"
        self.assertFalse(zero_rebuild_evidence(result)["ok"])


@unittest.skipUnless(os.name == "posix", "requires POSIX process groups")
class CancelRaceTests(unittest.TestCase):
    def test_cancel_request_losing_to_natural_exit_keeps_terminal_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proc = RunningProcess(
                [sys.executable, "-c", "import time; time.sleep(0.10)"],
                root,
                os.environ.copy(),
                None,
                None,
            )
            time.sleep(0.02)
            calls = {"count": 0}

            def group_stopped():
                calls["count"] += 1
                if calls["count"] == 1:
                    return False
                return proc._exited

            def lose_signal_race():
                self.assertTrue(proc._wait_exit(5.0))
                return False

            with patch.object(proc, "_group_stopped", side_effect=group_stopped), patch.object(
                proc, "_signal_group", side_effect=lose_signal_race
            ):
                self.assertFalse(proc.kill(cancel=True))
                result = proc.finish()
            self.assertEqual(result.exit_code, 0)
            self.assertFalse(result.cancelled, result)
            self.assertTrue(result.cancel_requested, result)
            self.assertTrue(result.cancel_race, result)
            self.assertTrue(result.termination.get("natural_exit"), result.termination)

    def test_verified_cancel_kill_remains_cancelled(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proc = RunningProcess(
                [sys.executable, "-c", "import time; time.sleep(5)"],
                root,
                os.environ.copy(),
                None,
                None,
            )
            time.sleep(0.05)
            self.assertTrue(proc.kill(cancel=True))
            result = proc.finish()
            self.assertTrue(result.cancelled, result)
            self.assertTrue(result.cancel_requested, result)
            self.assertFalse(result.cancel_race, result)
            self.assertEqual(result.exit_code, -signal.SIGKILL)
            self.assertTrue(result.termination.get("confirmed"), result.termination)


if __name__ == "__main__":
    unittest.main()
