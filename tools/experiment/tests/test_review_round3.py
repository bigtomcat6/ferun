"""Inert regression coverage for the third experiment-evidence review.

No test builds or runs Ferun.  The audit, barrier, and report tests use
temporary files and injected callables only.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from experiment.arms import (
    execute_step,
    fault_landed,
    counted_background_invocations,
)
from experiment.audit import (
    PARTIAL_DEDUPE_ERROR,
    PARTIAL_DEDUPE_REASON,
    PARTIAL_DEDUPE_SOURCE_REASON,
    validate_audit,
)

CONCURRENT_PARTIAL = {
    "kind": "background-maintenance", "verified": True,
    "overlap": [{"overlapped": True, "overlap_ms": 5}],
}
from experiment.ferun_cli import AuditRecords, staged_clone_checkpoint, verify_staged_checkpoint
from experiment.process import ProcessRegistry, RootBarrier, run_process
from experiment.report import _arm_metrics, build_summary


def _totals(*, planned=0, skipped=0, evicted=0, failed=0) -> dict:
    def bucket(items, byte_count):
        return {"items": items, "bytes": byte_count}
    return {
        "planned": bucket(planned, planned * 10),
        "evicted": bucket(evicted, evicted * 10),
        "skipped": bucket(skipped, skipped * 10),
        "failed": bucket(failed, failed * 10),
        "known": bucket(0, 0),
        "unclaimed": bucket(0, 0),
    }


def _refusal_invocation(root: Path, **overrides) -> dict:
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
        "command": "dedupe",
        "mode": "apply",
        "status": "refused",
        "complete": False,
        "generated_at_unix_ms": 1500,
        "refusal": {
            "operation": "dedupe",
            "target": str(root / "target"),
            "reason": "lock-unavailable",
            "detail": detail,
        },
        "errors": [detail],
        "config": {"audit": str(root / "audit.jsonl")},
        "totals": _totals(planned=1, skipped=1),
        "items": [item],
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
        "audit_offset_before": 0,
        "audit_offset_after": 0,
        "audit_growth_bytes": 0,
        "audit_file_before": {"exists": False, "size": None, "dev": None, "ino": None},
        "audit_file_after": {"exists": False, "size": None, "dev": None, "ino": None},
    }
    invocation.update(overrides)
    return invocation


def _empty_audit(root: Path) -> AuditRecords:
    return AuditRecords([], raw_bytes=b"", path=str(root / "audit.jsonl"), offset=0, missing=True)


def _partial_fixture(root: Path):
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
    records = []
    for item in evicted:
        records.append(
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
        )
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
            "planned": {"items": 3, "bytes": evicted_bytes + skipped_bytes},
            "evicted": {"items": 2, "bytes": evicted_bytes},
            "skipped": {"items": 1, "bytes": skipped_bytes},
            "failed": {"items": 0, "bytes": 0},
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


class NativeRefusalClassificationTests(unittest.TestCase):
    def test_structured_cargo_busy_refusal_is_expected_and_not_an_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            verdict = validate_audit(_empty_audit(root), _refusal_invocation(root))
            self.assertTrue(verdict["ok"], verdict["uncertain"])
            self.assertEqual(verdict["outcome"], "expected_refusal")
            self.assertTrue(verdict["expected"])
            self.assertEqual(verdict["native_refusals"], 1)
            self.assertEqual(verdict["records"], 0)
            self.assertEqual(verdict["attributed"], 0)
            self.assertEqual(verdict["executed"], 0)
            self.assertEqual(verdict["counts"], {"ok": 0, "failed": 0, "skipped": 0})
            self.assertEqual(verdict["actions"], {})
            self.assertEqual(verdict["clones"], 0)
            self.assertEqual(verdict["native_refusal"]["lock_path"], str(root / "target" / ".cargo-lock"))

    def test_gc_inventory_rows_are_distinct_from_eligible_operations(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            invocation = _refusal_invocation(root)
            invocation["command"] = "gc"
            report = invocation["report"]
            report["command"] = "gc"
            report["refusal"] = dict(report["refusal"], operation="gc")
            report["items"] = [
                {
                    "action": "legacy-unit",
                    "status": "report-only",
                    "path": str(root / "target" / "debug" / ".fingerprint" / "a"),
                    "bytes": 10,
                    "reason": "report-only",
                },
                {
                    "action": "legacy-unit",
                    "status": "report-only",
                    "path": str(root / "target" / "debug" / ".fingerprint" / "b"),
                    "bytes": 20,
                    "reason": "report-only",
                },
            ]
            report["totals"] = _totals()
            verdict = validate_audit(_empty_audit(root), invocation)
            self.assertTrue(verdict["ok"], verdict["uncertain"])
            self.assertEqual(verdict["outcome"], "expected_refusal")
            self.assertEqual(verdict["inventory_items"], 2)
            self.assertEqual(verdict["attributed"], 0)
            self.assertEqual(verdict["executed"], 0)

    def test_unchanged_existing_audit_requires_live_fd(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = {"exists": True, "size": 0, "dev": 7, "ino": 11}
            invocation = _refusal_invocation(
                root,
                audit_file_before=state,
                audit_file_after=dict(state),
            )
            verdict = validate_audit(_empty_audit(root), invocation)
            self.assertFalse(verdict["ok"], verdict)

    def test_missing_or_inconsistent_evidence_stays_uncertain(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cases = {}
            base = _refusal_invocation(root)
            cases["relative lock"] = _refusal_invocation(
                root,
                report={
                    **base["report"],
                    "refusal": {
                        **base["report"]["refusal"],
                        "detail": "preflight lock failure: Cargo lock is busy: relative/.cargo-lock",
                    },
                },
            )
            cases["wrong reason"] = _refusal_invocation(
                root,
                report={
                    **base["report"],
                    "refusal": {**base["report"]["refusal"], "reason": "other"},
                },
            )
            cases["exit zero"] = _refusal_invocation(root, exit_code=0)
            cases["complete"] = _refusal_invocation(
                root, report={**base["report"], "complete": True}
            )
            failed = _refusal_invocation(root)
            failed["report"]["totals"] = _totals(planned=1, skipped=1, failed=1)
            cases["failed counter"] = failed
            applied_item = _refusal_invocation(root)
            applied_item["report"]["items"] = [
                {**applied_item["report"]["items"][0], "status": "evicted"}
            ]
            cases["executed row"] = applied_item
            replacement = _refusal_invocation(
                root,
                audit_file_before={"exists": True, "size": 0, "dev": 1, "ino": 2},
                audit_file_after={"exists": True, "size": 0, "dev": 1, "ino": 3},
            )
            cases["replacement"] = replacement
            growth = _refusal_invocation(
                root,
                audit_file_before={"exists": True, "size": 3, "dev": 1, "ino": 2},
                audit_file_after={"exists": True, "size": 4, "dev": 1, "ino": 2},
            )
            cases["growth"] = growth
            mismatch = _refusal_invocation(
                root, audit_path=str(root / "other.jsonl")
            )
            mismatch["report"]["audit_path"] = str(root / "audit.jsonl")
            cases["audit path mismatch"] = mismatch
            relative_item = _refusal_invocation(root)
            relative_item["report"]["items"] = [
                {**relative_item["report"]["items"][0], "path": "relative/path"}
            ]
            cases["relative item path"] = relative_item
            malformed_item = _refusal_invocation(root)
            malformed_item["report"]["items"] = malformed_item["report"]["items"] + [
                "not-an-object"
            ]
            cases["malformed item"] = malformed_item
            for name, invocation in cases.items():
                with self.subTest(name=name):
                    verdict = validate_audit(_empty_audit(root), invocation)
                    self.assertFalse(verdict["ok"], (name, verdict))
                    self.assertFalse(verdict["expected"], (name, verdict))
                    self.assertTrue(verdict["uncertain"], name)
            parser_only = validate_audit(
                [],
                _refusal_invocation(
                    root,
                    audit_file_before=None,
                    audit_file_after=None,
                ),
            )
            self.assertFalse(parser_only["ok"], parser_only)
            self.assertFalse(parser_only["expected"], parser_only)


class PartialDedupeClassificationTests(unittest.TestCase):
    def test_exact_destination_identity_partial_is_expected_one_to_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            invocation, records, report, _ = _partial_fixture(root)
            verdict = validate_audit(records, invocation, concurrent_partial=CONCURRENT_PARTIAL)
            self.assertTrue(verdict["ok"], verdict["uncertain"])
            self.assertEqual(verdict["outcome"], "expected_partial")
            self.assertTrue(verdict["expected"])
            self.assertEqual(verdict["records"], 2)
            self.assertEqual(verdict["attributed"], 2)
            self.assertEqual(verdict["executed"], 2)
            self.assertEqual(verdict["counts"]["ok"], 2)
            self.assertEqual(verdict["expected_partial"]["evicted_items"], 2)
            self.assertEqual(verdict["expected_partial"]["skipped_items"], 1)
            self.assertEqual(verdict["expected_partial"]["skipped_reason"], PARTIAL_DEDUPE_REASON)
            self.assertEqual(verdict["bytes"], report["totals"]["evicted"]["bytes"])

    def test_destination_identity_skip_is_expected_and_records_its_reason(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            invocation, records, _, skipped = _partial_fixture(root)
            self.assertEqual(skipped["reason"], PARTIAL_DEDUPE_REASON)
            verdict = validate_audit(records, invocation, concurrent_partial=CONCURRENT_PARTIAL)
            self.assertTrue(verdict["ok"], verdict["uncertain"])
            self.assertEqual(verdict["outcome"], "expected_partial")
            self.assertEqual(
                verdict["expected_partial"]["skipped_reason"],
                PARTIAL_DEDUPE_REASON,
            )

    def test_source_identity_skip_is_expected_and_records_its_reason(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            invocation, records, _, skipped = _partial_fixture(root)
            skipped["reason"] = PARTIAL_DEDUPE_SOURCE_REASON
            verdict = validate_audit(records, invocation, concurrent_partial=CONCURRENT_PARTIAL)
            self.assertTrue(verdict["ok"], verdict["uncertain"])
            self.assertEqual(verdict["outcome"], "expected_partial")
            self.assertEqual(
                verdict["expected_partial"]["skipped_reason"],
                PARTIAL_DEDUPE_SOURCE_REASON,
            )

    def test_mixed_identity_skips_are_expected_and_record_both_reasons(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            invocation, records, report, _ = _partial_fixture(root)
            extra_source = root / "src4"
            extra_dest = root / "dst4"
            extra_source.write_bytes(b"skip")
            extra_dest.write_bytes(b"skip")
            extra = {
                "action": "dedupe-clone",
                "status": "skipped",
                "path": str(extra_dest),
                "source": str(extra_source),
                "bytes": 4,
                "reason": PARTIAL_DEDUPE_SOURCE_REASON,
            }
            report["items"].append(extra)
            report["totals"]["planned"]["items"] += 1
            report["totals"]["planned"]["bytes"] += extra["bytes"]
            report["totals"]["skipped"]["items"] += 1
            report["totals"]["skipped"]["bytes"] += extra["bytes"]
            verdict = validate_audit(records, invocation, concurrent_partial=CONCURRENT_PARTIAL)
            self.assertTrue(verdict["ok"], verdict["uncertain"])
            self.assertEqual(verdict["outcome"], "expected_partial")
            self.assertEqual(verdict["expected_partial"]["skipped_items"], 2)
            self.assertEqual(
                verdict["expected_partial"]["skipped_reason"],
                sorted([PARTIAL_DEDUPE_REASON, PARTIAL_DEDUPE_SOURCE_REASON]),
            )

    def test_third_skip_reason_stays_uncertain(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            invocation, records, _, skipped = _partial_fixture(root)
            skipped["reason"] = "source content changed before clone"
            verdict = validate_audit(records, invocation, concurrent_partial=CONCURRENT_PARTIAL)
            self.assertFalse(verdict["ok"], verdict)
            self.assertFalse(verdict["expected"], verdict)
            self.assertIsNone(verdict["expected_partial"])
            self.assertTrue(
                any(
                    "recognized source or destination" in item.get("reason", "")
                    for item in verdict["uncertain"]
                ),
                verdict["uncertain"],
            )

    def test_unknown_skip_reason_extra_error_or_unowned_audit_is_uncertain(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            invocation, records, report, skipped = _partial_fixture(root)
            cases = {}
            changed = _partial_fixture(root)
            changed[3]["reason"] = "some other reason"
            cases["unknown skip reason"] = changed
            extra_error = _partial_fixture(root)
            extra_error[2]["errors"] = extra_error[2]["errors"] + ["audit write failed"]
            cases["extra error"] = extra_error
            extra_record = _partial_fixture(root)
            duplicated = dict(extra_record[1][0])
            extra_record[1].append(duplicated)
            cases["duplicate audit record"] = extra_record
            wrong_bytes = _partial_fixture(root)
            wrong_bytes[1][0]["bytes"] = 1
            cases["wrong audit bytes"] = wrong_bytes
            failed_record = _partial_fixture(root)
            failed = dict(failed_record[1][0], status="failed", error="boom")
            failed_record[1][0] = failed
            cases["failed audit"] = failed_record
            relative_source = _partial_fixture(root)
            relative_source[2]["items"][0]["source"] = "relative/source"
            cases["relative source"] = relative_source
            for name, fixture in cases.items():
                with self.subTest(name=name):
                    verdict = validate_audit(fixture[1], fixture[0], concurrent_partial=CONCURRENT_PARTIAL)
                    self.assertFalse(verdict["ok"], (name, verdict))
                    self.assertTrue(verdict["uncertain"], name)
            missing = _partial_fixture(root)
            Path(missing[1][0]["path"]).unlink()
            verdict = validate_audit(missing[1], missing[0], concurrent_partial=CONCURRENT_PARTIAL)
            self.assertFalse(verdict["ok"], verdict)
            self.assertTrue(
                any("endpoint missing" in json.dumps(item) for item in verdict["uncertain"]),
                verdict,
            )


class BarrierTests(unittest.TestCase):
    def _wait(self, event: threading.Event, timeout: float = 3.0) -> None:
        self.assertTrue(event.wait(timeout), "barrier event timed out")

    def test_exclusive_waits_for_shared_and_writer_blocks_new_readers(self):
        barrier = RootBarrier()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            released = threading.Event()
            writer_acquired = threading.Event()
            reader_acquired = threading.Event()

            def writer():
                with barrier.exclusive([root]):
                    writer_acquired.set()
                    released.wait(3)

            def reader():
                with barrier.shared([root]):
                    reader_acquired.set()

            with barrier.shared([root]):
                writer_thread = threading.Thread(target=writer)
                writer_thread.start()
                time.sleep(0.05)
                self.assertFalse(writer_acquired.is_set())
                reader_thread = threading.Thread(target=reader)
                reader_thread.start()
                time.sleep(0.05)
                self.assertFalse(reader_acquired.is_set(), "writer preference was not honored")
            self._wait(writer_acquired)
            released.set()
            writer_thread.join(3)
            reader_thread.join(3)
            self.assertTrue(reader_acquired.is_set())

    def test_narrow_root_does_not_block_unrelated_shared_work(self):
        barrier = RootBarrier()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            other = root / "other"
            with barrier.exclusive([root / "target"]):
                with barrier.shared([other]):
                    pass

    def test_clean_uses_exclusive_root_after_live_audit_validation(self):
        barrier = RootBarrier()
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp)
            target = run / "worktrees" / "wt-00" / "target"
            events = []

            class FakeCargo:
                def command(self, name):
                    return ["cargo", "clean"]

                def run_argv(self, *args, **kwargs):
                    events.append("clean")
                    return {"exit_code": 0}

                def run_parallel(self, *args, **kwargs):
                    events.append("parallel")
                    return []

            step = {
                "index": 20,
                "kind": "clean_parallel",
                "worktree": 0,
                "subcommands": [
                    {"kind": "clean_p", "worktree": 0},
                    {"kind": "parallel_check", "worktrees": [0, 1, 2]},
                ],
            }
            with patch(
                "experiment.arms.load_pins",
                return_value=SimpleNamespace(worktrees=5),
            ):
                with barrier.shared([target]):
                    writer = threading.Thread(
                        target=execute_step,
                        args=({"pins_path": "unused"}, step, FakeCargo(), run, run / "results"),
                        kwargs={"arm": "b", "barrier": barrier},
                    )
                    writer.start()
                    time.sleep(0.1)
                    self.assertEqual(events, [])
                writer.join(3)
            self.assertEqual(events, ["clean", "parallel"])

    def test_process_registry_waits_for_real_completion(self):
        registry = ProcessRegistry()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def sleeper():
                run_process(
                    [sys.executable, "-c", "import time; time.sleep(0.3)"],
                    root,
                    os.environ.copy(),
                    root / "out",
                    root / "err",
                    registry=registry,
                )

            thread = threading.Thread(target=sleeper)
            thread.start()
            time.sleep(0.05)
            self.assertFalse(registry.wait_idle(0.01))
            self.assertTrue(registry.wait_idle(3))
            thread.join(3)


def _marker_state(root: Path, state: str = "staged"):
    target = root / "target"
    target.mkdir(parents=True)
    name = ".ferun-clone-v1.00012345.0000000000000001.00000001"
    transaction = target / name
    transaction.mkdir()
    marker = target / (name + ".owner")
    parent = target.stat()
    tx = transaction.stat()
    payload = transaction / "staged.lock"
    payload.write_bytes(b"clone")
    staged = payload.stat()
    identity = f"staged-id {staged.st_dev} {staged.st_ino} {staged.st_size}\n"
    record = (
        "ferun-clone-stage-v1\nversion 1\nstate staged\n"
        f"parent {parent.st_dev} {parent.st_ino}\ntransaction {name}\n"
        f"transaction-id {tx.st_dev} {tx.st_ino}\nstaged staged.lock\n"
        f"{identity}end\n"
    )
    marker.write_text(record)
    return target, marker, payload


class CheckpointIntegrityTests(unittest.TestCase):
    def test_captured_staged_identity_and_content_must_survive_the_kill(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target, marker, payload = _marker_state(root)
            checkpoint = staged_clone_checkpoint([target], 0x12345, 0)
            self.assertIsNotNone(checkpoint)
            self.assertTrue(verify_staged_checkpoint(checkpoint, roots=[target])["ok"])
            payload.write_bytes(b"changed")
            self.assertFalse(verify_staged_checkpoint(checkpoint, roots=[target])["ok"])

    def test_replaced_marker_or_transaction_is_not_integrity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target, marker, _ = _marker_state(root)
            checkpoint = staged_clone_checkpoint([target], 0x12345, 0)
            self.assertIsNotNone(checkpoint)
            marker.write_text(marker.read_text() + "extra")
            self.assertFalse(verify_staged_checkpoint(checkpoint, roots=[target])["ok"])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target, _, payload = _marker_state(root)
            checkpoint = staged_clone_checkpoint([target], 0x12345, 0)
            payload.unlink()
            self.assertFalse(verify_staged_checkpoint(checkpoint, roots=[target])["ok"])

    def test_synthetic_staged_progress_without_integrity_is_not_a_landed_fault(self):
        confirmed = {
            "alive_at_kill": True,
            "killed": True,
            "exit_code": -9,
            "process_id": 1234,
            "kill_trigger": "activity",
            "cancelled": False,
            "progress_evidence": [{"kind": "macos-staged-clone", "path": "/tmp/x"}],
            "termination": {
                "confirmed": True,
                "natural_exit": False,
                "returncode": -9,
                "pid": 1234,
                "signal_sent": True,
                "group_extinct": True,
            },
        }
        self.assertFalse(fault_landed(confirmed))
        confirmed["checkpoint_integrity"] = {"ok": True, "unchanged": True}
        # A staged checkpoint also needs the frozen exact-PID kill evidence.
        self.assertFalse(fault_landed(confirmed))
        confirmed["freeze"] = {
            "verified": True,
            "verification": "performed",
            "pid": 1234,
        }
        self.assertTrue(fault_landed(confirmed))


class BackgroundAccountingTests(unittest.TestCase):
    def test_only_the_invocation_itself_cancelled_is_dropped(self):
        values = [
            {"invocation_id": "a", "cancelled": False},
            {"invocation_id": "b", "cancelled": True},
            {"invocation_id": "c", "cancelled": False},
        ]
        self.assertEqual(
            [item["invocation_id"] for item in counted_background_invocations(values)],
            ["a", "c"],
        )

    def test_background_uncertainty_is_exposed_once_and_outcomes_are_counted(self):
        arm = {
            "arm": "b",
            "repeat": 0,
            "steps": [],
            "audit_totals": {
                "records": 5,
                "bytes": 50,
                "executed": 5,
                "native_refusals": 1,
                "actions": {"dedupe-clone": 5},
                "by_status": {"ok": 5},
                "outcomes": {
                    "expected_refusal": 1,
                    "expected_partial": 1,
                    "unexpected": 1,
                },
            },
            "concurrent_maintenance_results": [
                {
                    "invocation_id": "1",
                    "sequence": 1,
                    "command": "dedupe",
                    "audit_outcome": "expected_refusal",
                    "audit_ok": True,
                },
                {
                    "invocation_id": "2",
                    "sequence": 2,
                    "command": "dedupe",
                    "audit_outcome": "expected_partial",
                    "audit_ok": True,
                },
                {
                    "invocation_id": "3",
                    "sequence": 3,
                    "command": "dedupe",
                    "audit_outcome": "unexpected",
                    "audit_ok": False,
                    "audit_uncertain": [{"reason": "endpoint missing"}],
                },
            ],
        }
        metrics = _arm_metrics(arm)
        self.assertEqual(metrics["native_refusals"], 1)
        self.assertEqual(metrics["concurrent_maintenance_results"], 3)
        self.assertEqual(metrics["audit_outcomes"]["expected_refusal"], 1)
        self.assertEqual(len(metrics["audit_uncertain"]), 1)
        self.assertEqual(metrics["audit_uncertain"][0]["invocation_id"], "3")
        self.assertEqual(metrics["audit_totals"]["records"], 5)
        # The metric view never mutates or re-adds the arm totals.
        self.assertEqual(arm["audit_totals"]["records"], 5)

    def _fault_arm(self, name: str) -> dict:
        return {
            "arm": name,
            "repeat": 0,
            "status": "ok",
            "steps": [],
            "audit_totals": {},
            "dedupe_faults": {
                "label": "dedupe-kill",
                "applicable": name == "b",
                "required": 2 if name == "b" else 0,
                "landed": 2 if name == "b" else 0,
                "landed_steps": [5, 7] if name == "b" else [],
                "status": "ok",
                "ok": True,
            },
            "build_faults": {
                "label": "build-kill",
                "required": 1,
                "landed": 1,
                "landed_steps": [5],
                "status": "ok",
                "ok": True,
            },
            "failures": [],
            "uncertainties": [],
        }

    def test_dedupe_only_failure_stays_separate_from_credited_kills(self):
        summary = build_summary(
            {"root": "/tmp/experiment"},
            [self._fault_arm("a"), self._fault_arm("b")],
            {
                "status": "failed",
                "all_zero_rebuild": False,
                "dedupe": {"audit": {"ok": True}},
                "verdict": {"ok": False},
            },
        )
        self.assertEqual(summary["status"], "failed", summary["regressions"])
        self.assertFalse(summary["dedupe_only_ok"])
        self.assertEqual(summary["pairs"][0]["b"]["dedupe_faults"]["landed"], 2)
        self.assertNotIn("dedupe_fault_zero_rebuild", [r["metric"] for r in summary["regressions"]])


if __name__ == "__main__":
    unittest.main()
