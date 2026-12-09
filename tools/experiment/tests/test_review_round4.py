"""Inert regression coverage for the fourth experiment-evidence review.

No test builds or runs Ferun.  Process tests use short disposable Python
children (and a simulated signal race); audit tests use temporary files and
injected fixtures only.
"""

from __future__ import annotations

import hashlib
import os
import signal
import sys
import tempfile
import threading
import time
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from experiment.arms import (
    dedupe_kill_credit,
    destination_recovery,
    destination_snapshot,
    overlapping_window,
    run_arm,
    zero_rebuild_evidence,
)
from experiment.audit import (
    PARTIAL_DEDUPE_ERROR,
    PARTIAL_DEDUPE_REASON,
    validate_audit,
)
from experiment.ferun_cli import AuditRecords, read_audit_slice
from experiment.invocation_evidence import audit_file_state
from experiment.process import ProcessRegistry, ProcessResult, RunningProcess, run_process
from experiment.repos import PinCommit, PinSet
from experiment.schedule import generate_schedule

CONCURRENT_PARTIAL = {
    "kind": "background-maintenance", "verified": True,
    "overlap": [{"overlapped": True, "overlap_ms": 5}],
}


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

    def test_existing_snapshots_require_matching_live_fd_and_bounds(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "audit.jsonl"
            path.write_bytes(b"previous audit bytes\n")
            state = audit_file_state(path)
            size = state["size"]
            invocation = _refusal(
                root, audit_file_before=state, audit_file_after=dict(state),
                audit_offset_before=size, audit_offset_after=size,
            )
            self.assertTrue(validate_audit(read_audit_slice(path, size), invocation)["ok"])
            self.assertFalse(validate_audit(read_audit_slice(path, size + 1), invocation)["ok"])
            path.rename(root / "old-audit.jsonl")
            self.assertFalse(validate_audit(read_audit_slice(path, size), invocation)["ok"])
            path.write_bytes(b"previous audit bytes\n")
            self.assertFalse(validate_audit(read_audit_slice(path, size), invocation)["ok"])

    def test_absent_snapshots_need_a_live_missing_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "audit.jsonl"
            invocation = _refusal(root)
            self.assertTrue(validate_audit(read_audit_slice(path, 0), invocation)["ok"])
            self.assertFalse(validate_audit([], invocation)["ok"])
            path.touch()
            self.assertFalse(validate_audit(read_audit_slice(path, 0), invocation)["ok"])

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
    def test_registry_only_reports_observed_subprocess_overlap(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            registry = ProcessRegistry()

            def run(label, argv):
                return run_process(
                    [sys.executable, "-c", argv], root, os.environ.copy(),
                    root / f"{label}.out", root / f"{label}.err", registry=registry,
                    extra={"overlap_role": label}, timeout_s=5,
                ).as_dict()

            # Writing a file in the wrapper is not a Cargo process.
            early = run("background", "import time; time.sleep(0.04)")
            (root / "edit").touch()
            run("cargo", "import time; time.sleep(0.04)")
            self.assertEqual(registry.overlaps(early["process_window"], {"cargo"}), [])

            # Keep a real peer alive until the actual foreground child exits.
            ready, done = root / "ready", root / "done"
            peer = threading.Thread(target=run, args=("cargo", (
                "import time; from pathlib import Path\n"
                "Path('ready').touch()\n"
                "while not Path('done').exists(): time.sleep(0.01)\n"
            )))
            peer.start()
            try:
                foreground = run("background", (
                    "import time; from pathlib import Path\n"
                    "while not Path('ready').exists(): time.sleep(0.01)\n"
                    "time.sleep(0.05)\n"
                ))
                overlaps = registry.overlaps(foreground["process_window"], {"cargo"})
                self.assertEqual(len(overlaps), 1, overlaps)
                self.assertGreater(overlaps[0]["overlap_ms"], 0)
                self.assertEqual(registry.overlaps(foreground["process_window"], {"between"}), [])
            finally:
                done.touch()
                peer.join(timeout=7)
            self.assertFalse(peer.is_alive())
            self.assertEqual(len(registry.overlaps(foreground["process_window"], {"cargo"})), 1)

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
    @unittest.skipUnless(os.name == "posix", "requires POSIX kill evidence")
    def test_arm_isolates_native_fault_on_fresh_warm_fixture_and_keeps_control(self):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            temp = Path(tmp).resolve()
            root = temp / "measured"
            run = root / "run"
            measured = run / "worktrees" / "wt-01"
            measured_parent = measured / "target" / "debug" / "deps"
            measured_parent.mkdir(parents=True)
            measured_dest = measured_parent / "lib.rlib"
            measured_dest.write_bytes(b"measured artifact")
            schedule = {"steps": [
                {"index": 1, "kind": "check", "worktree": 0, "concurrent_dedupe": True},
                {"index": 2, "kind": "build", "worktree": 0},
                {"index": 3, "kind": "check", "worktree": 0, "concurrent_dedupe": True},
            ], "faults": {
                "dedupe_kills": {"required": 2, "candidates": [{"step": 1, "delay_ms": 0}]},
                "build_kills": {"required": 1, "candidates": [{"step": 2, "delay_ms": 0}]},
                "overlap_control": {"step": 3},
            }}
            context = dict(root=str(root), run=str(run), logs=str(root / "logs"),
                           results=str(root / "results"), config_path=str(root / "config"),
                           pins_path=str(root / "pins"), cargo_bin="fake-cargo",
                           cargo_home=str(root / "cargo-home"), mode="formal",
                           snapshot=str(root / "snapshot-initial"))
            fixture_base = root / "fault-fixture"
            fixture_dest_paths = []
            fixture_worktrees = []
            measurement_events = []
            calibration_logs = []
            staging = temp / "artifact-cargo-fingerprint"
            stack.enter_context(patch.dict(os.environ, {
                "FERUN_EXPERIMENT_ARTIFACT_ROOT": str(temp / "artifact"),
            }))
            stack.enter_context(patch(
                "experiment.report._device", side_effect=lambda path: 7 if path == root else 8,
            ))

            class FakeFixture:
                def __init__(
                    self,
                    root_arg,
                    *,
                    source_snapshot,
                    cargo_home_source=None,
                    cargo_factory=None,
                    registry=None,
                ):
                    self.base = fixture_base
                    self.run = fixture_base / "run"
                    self.snapshot = fixture_base / "snapshot-warm"
                    self.cargo_factory = cargo_factory
                    self.cargo = None

                def materialize(self):
                    measurement_events.append("allocate fixture")
                    self.snapshot.mkdir(parents=True, exist_ok=True)
                    self._worktrees = []
                    for index in range(2):
                        worktree = self.run / "worktrees" / f"wt-{index:02d}"
                        parent = worktree / "target" / "debug" / "deps"
                        parent.mkdir(parents=True)
                        dest = parent / "lib.rlib"
                        dest.write_bytes(b"fixture artifact %d" % index)
                        self._worktrees.append(worktree)
                        fixture_worktrees.append(worktree)
                        fixture_dest_paths.append(dest)
                    self.ensure_calls = 0
                    self.restore_calls = 0
                    self.selected = [0, 1]

                def worktrees(self):
                    return list(self._worktrees)

                def worktree(self, index):
                    return self._worktrees[index]

                def roots(self):
                    return [worktree / "target" for worktree in self._worktrees]

                def ensure(self, cargo, step_index, selector=None):
                    self.materialize()
                    self.cargo = self.cargo_factory(self.base / "cargo-home", self.base / "logs")
                    self.ensure_calls += 1
                    return {"warm": "fake"}

                def restore(self):
                    self.restore_calls += 1
                    return {"structural_equal": True}

                def verify_warm(self):
                    return {"ok": True}

                def reclaim(self):
                    measurement_events.append("reclaim fixture")
                    return {"path": str(self.base), "reclaimed": True}

            events = []
            builds = []
            cargo_calls = [0]
            fixture_calls = [0]
            measured_registry = []

            def cargo_process(argv, cwd, env, stdout, stderr, **kwargs):
                cargo_calls[0] += 1
                if not measured_registry:
                    measured_registry.append(kwargs["registry"])
                stdout.touch()
                stderr.touch()
                if str(fixture_base) in str(cwd):
                    calibration_logs.extend((stdout, stderr))
                    self.assertIs(kwargs["registry"], measured_registry[0])
                    fixture_calls[0] += 1
                    if fixture_calls[0] == 1:
                        window = dict(started_unix_ms=10, ended_unix_ms=90)
                    else:
                        window = dict(started_unix_ms=400, ended_unix_ms=450)
                elif "step-003-" in stdout.name:
                    window = dict(started_unix_ms=111, ended_unix_ms=140)
                elif cargo_calls[0] <= 2:
                    window = dict(started_unix_ms=10, ended_unix_ms=90)
                else:
                    window = dict(started_unix_ms=210, ended_unix_ms=250)
                builds.append((tuple(argv), str(cwd), window))
                return ProcessResult(argv, str(cwd), window["started_unix_ms"],
                                     window["ended_unix_ms"], 10, 0,
                                     str(stdout), str(stderr), pid=2345,
                                     process_window=window)

            def disk_usage(_):
                measurement_events.append("df")
                used = 80 if fixture_base.exists() else 30
                return dict(total_bytes=100, used_bytes=used, free_bytes=100 - used)

            def stop_maintenance():
                measurement_events.append("stop maintenance")
                return {"stopped": True}

            def mutate(command, roots, audit, **kwargs):
                call_site = kwargs["call_site"]
                events.append(
                    (call_site, kwargs.get("label"), tuple(str(value) for value in roots))
                )
                if call_site == "dedupe-fault-plan":
                    return {"exit_code": 0, "report_fresh": True, "report": {
                        "status": "dry-run", "complete": True, "items": [
                            {"status": "planned", "action": "dedupe-clone", "path": str(path)}
                            for path in fixture_dest_paths
                        ]
                    }}
                if call_site != "concurrent-dedupe":
                    return {"command": command}
                if kwargs["step_index"] == 3:
                    invoked = _refusal(audit.parent, audit_path=str(audit))
                    invoked["report"]["config"]["audit"] = str(audit)
                    invoked["process_window"] = dict(started_unix_ms=101, ended_unix_ms=145)
                    return invoked
                invoked = self._invoked()
                invoked.update(
                    command=command,
                    apply=True,
                    started_unix_ms=200,
                    ended_unix_ms=300,
                )
                checkpoint = fixture_dest_paths[0]
                invoked["progress_evidence"][0]["path"] = str(checkpoint.parent / "marker.owner")
                invoked["progress_evidence"][0]["staged_sha256"] = hashlib.sha256(
                    checkpoint.read_bytes()
                ).hexdigest()
                return invoked

            values = {
                "load_pins": _pins(), "load_schedule": schedule,
                "reset_run": {"structural_equal": True},
                "dedupe_fault_capability": {"supported": True},
                "apply_capability": {"supported": True},
                "verify_staged_checkpoint": {"ok": True, "unchanged": True},
                "git": {"stdout": ""}, "tree_usage": {},
                "BackgroundMaintenance.start": None,
                "DiskSampler.start": None, "DiskSampler.stop": None,
                "InvocationEvidence.from_context": None,
            }
            for name, value in values.items():
                stack.enter_context(patch(f"experiment.arms.{name}", return_value=value))
            stack.enter_context(patch("experiment.arms.disk_usage", side_effect=disk_usage))
            stack.enter_context(patch("experiment.arms.BackgroundMaintenance.stop", side_effect=stop_maintenance))
            stack.enter_context(patch("experiment.arms.FaultFixture", FakeFixture))
            ferun = stack.enter_context(patch("experiment.arms.FerunRunner")).return_value
            ferun.evidence = None
            ferun.registry = None
            ferun.mutate.side_effect = mutate
            ferun.probe.return_value = {"help_exit": 0, "help_stdout": "du gc dedupe"}
            stack.enter_context(patch("experiment.cargo.run_process", side_effect=cargo_process))
            validate = stack.enter_context(patch("experiment.arms.validate_audit", wraps=validate_audit))
            stack.enter_context(patch("experiment.cargo.parse_cargo_json", return_value={
                "artifacts": 1, "fresh_artifacts": 1, "compiled_artifacts": 0,
                "finished": {"success": True}, "errors": [],
                "compilations": [{"fresh": True}],
            }))
            result = run_arm(context, "b", repeat_index=0, ferun_bin="unused", allow_apply=True)
            attempt = result["dedupe_faults"]["attempts"][0]
            self.assertTrue(attempt["landed"], attempt)
            self.assertEqual(attempt["fixture"]["root"], str(fixture_base))
            self.assertEqual(attempt["freeze"]["verified"], True)
            calibration = attempt["calibration"]
            self.assertTrue(calibration["sampler_paused"])
            self.assertIn("df_before", calibration)
            self.assertIn("df_after", calibration)
            self.assertTrue(calibration["warm_after"]["ok"])
            self.assertTrue(calibration["reclaim"]["reclaimed"])
            self.assertEqual(result["df"]["final_used_bytes"], 30, measurement_events)
            self.assertLess(measurement_events.index("stop maintenance"), measurement_events.index("df"))
            self.assertLess(measurement_events.index("df"), measurement_events.index("allocate fixture"))
            self.assertTrue(calibration_logs)
            self.assertTrue(all(path.is_relative_to(staging) and path.is_file() for path in calibration_logs))
            argv = ("fake-cargo", "build", "--message-format", "json-render-diagnostics")
            # Baselines and the recovery build all run inside the isolated
            # fixture after the measured steps; no measured worktree is built
            # by the fault cell.
            fixture_builds = [
                build for build in builds if str(fixture_base) in build[1]
            ]
            measured_indexes = [
                index for index, build in enumerate(builds)
                if str(run / "worktrees") in build[1]
            ]
            fixture_indexes = [
                index for index, build in enumerate(builds)
                if str(fixture_base) in build[1]
            ]
            self.assertTrue(measured_indexes, builds)
            self.assertTrue(fixture_indexes, builds)
            self.assertLess(max(measured_indexes), min(fixture_indexes), builds)
            self.assertEqual([build[:2] for build in fixture_builds[:3]], [
                (argv, str(fixture_worktrees[0])),
                (argv, str(fixture_worktrees[1])),
                (argv, str(fixture_worktrees[0])),
            ])
            fault_roots = [
                roots for call_site, label, roots in events
                if call_site == "dedupe-fault-plan"
                or (call_site == "concurrent-dedupe" and label == "kill-dedupe-1")
            ]
            self.assertEqual(len(fault_roots), 2, events)
            self.assertTrue(all(
                all(str(fixture_base) in root for root in roots)
                for roots in fault_roots
            ), fault_roots)
            self.assertFalse(any(
                str(run / "worktrees") in root
                for roots in fault_roots for root in roots
            ), fault_roots)
            control = result["scheduled_dedupe_overlap"]
            self.assertTrue(control["ok"], control)
            self.assertEqual(control["overlap"]["overlap_ms"], 29)
            self.assertEqual(control["dedupe_outcome"], "expected_refusal")
            self.assertEqual(sum("kill-dedupe-003-" in call.args[1].get("audit_path", "")
                                 for call in validate.call_args_list), 1)

    def _invoked(self) -> dict:
        return {
            "alive_at_kill": True,
            "killed": True,
            "exit_code": -signal.SIGKILL,
            "started_unix_ms": 100,
            "ended_unix_ms": 200,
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
            "freeze": {
                "verified": True,
                "verification": "performed",
                "pid": 1234,
            },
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
        workload = {
            "ok": True, "compiled_artifacts": 0, "artifacts": 5,
            "argv": ["cargo", "build"], "worktree": "/tmp/wt-00", "profile": "debug",
        }
        return {
            "checkpoint": {
                "ok": True,
                "unchanged": True,
                "after_build": {"ok": True, "unchanged": True},
            },
            "destinations": {"ok": True, "checked": 2, "changed": []},
            "baseline_build": dict(workload, started_unix_ms=10, ended_unix_ms=90),
            "warm_build": dict(workload, started_unix_ms=210, ended_unix_ms=250),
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
            "baseline_missing": lambda r: r.pop("baseline_build"),
            "baseline_compiled": lambda r: r["baseline_build"].update(ok=False, compiled_artifacts=1),
            "baseline_after_kill": lambda r: r["baseline_build"].update(ended_unix_ms=110),
            "wrong_workload": lambda r: r["warm_build"].update(argv=["cargo", "check"]),
            "wrong_worktree": lambda r: r["warm_build"].update(worktree="/tmp/wt-01"),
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
            self.assertFalse(destination_recovery(
                before, after, checkpoint_parent=one.parent, checkpoint_sha256="0" * 64,
            )["ok"])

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
