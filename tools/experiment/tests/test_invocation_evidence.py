"""Per-invocation evidence writer tests.

These tests use inert local files and a small fake executable.  They never run
the product Ferun binary, apply a mutation to a user project, or touch an APFS
fixture volume.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from experiment.audit import validate_audit
from experiment.ferun_cli import FerunRunner, read_audit_slice
from experiment.invocation_evidence import (
    InvocationEvidence,
    InvocationEvidenceError,
)

CACHEDIR_SIGNATURE = b"Signature: 8a477f597d28d172789f06886806bc55"


def _audit_state(path: Path) -> dict:
    try:
        info = path.stat()
    except FileNotFoundError:
        return {"exists": False, "size": None, "dev": None, "ino": None}
    return {
        "exists": True,
        "size": info.st_size,
        "dev": info.st_dev,
        "ino": info.st_ino,
    }


def _report(command: str, status: str, **overrides) -> dict:
    report = {
        "schema": "ferun.report/v1",
        "command": command,
        "mode": "apply",
        "status": status,
        "complete": status == "applied",
        "generated_at_unix_ms": int(time.time() * 1000),
        "totals": {"planned": {"items": 0, "bytes": 0}},
        "items": [],
    }
    report.update(overrides)
    return report


def _invocation(
    root: Path,
    *,
    command: str = "dedupe",
    stdout: bytes = b"",
    stderr: bytes = b"",
    report=None,
    exit_code: int = 0,
    killed: bool = False,
    audit_path: Path | None = None,
    audit_before: dict | None = None,
    audit_after: dict | None = None,
    **overrides,
) -> dict:
    stdout_path = root / f"stdout-{time.monotonic_ns()}.txt"
    stderr_path = root / f"stderr-{time.monotonic_ns()}.txt"
    stdout_path.write_bytes(stdout)
    stderr_path.write_bytes(stderr)
    invocation = {
        "command": command,
        "apply": True,
        "argv": ["ferun", command, "--json", "--apply"],
        "cwd": str(root),
        "started_unix_ms": 1_000,
        "ended_unix_ms": 2_000,
        "duration_ms": 1_000,
        "exit_code": exit_code,
        "killed": killed,
        "cancelled": False,
        "alive_at_kill": True if killed else None,
        "timed_out": False,
        "activity_observed": True if killed else None,
        "kill_trigger": "activity" if killed else None,
        "termination": (
            {
                "confirmed": True,
                "natural_exit": False,
                "signal_sent": True,
                "returncode": -9,
                "group_extinct": True,
                "timed_out": False,
            }
            if killed
            else {
                "confirmed": True,
                "natural_exit": True,
                "signal_sent": False,
                "returncode": exit_code,
                "group_extinct": None,
                "timed_out": False,
            }
        ),
        "progress_evidence": [],
        "stdout_path": str(stdout_path),
        "stderr_path": str(stderr_path),
        "report": report,
        "report_parse": "ok" if report is not None else "empty stdout where JSON was expected",
        "report_fresh": None,
        "report_error": None if report is not None else "empty stdout where JSON was expected",
        "audit_path": str(audit_path) if audit_path is not None else None,
        "audit_file_before": audit_before,
        "audit_file_after": audit_after,
    }
    invocation.update(overrides)
    return invocation


class EvidenceSessionTests(unittest.TestCase):
    def _context(self, measured: Path) -> dict:
        return {
            "root": str(measured),
            "run": str(measured / "run"),
            "seed": 20261203,
            "schedule_sha256": "a" * 64,
            "mode": "formal",
            "pins": {"name": "unit"},
        }

    def _writer(
        self,
        root: Path,
        *,
        device_probe=None,
        free_probe=None,
        scope=None,
    ) -> tuple[InvocationEvidence, Path, Path]:
        measured = root / "measured"
        measured.mkdir(parents=True, exist_ok=True)
        evidence_root = root / "evidence"
        writer = InvocationEvidence(
            evidence_root,
            context=self._context(measured),
            scope=scope or {"arm": "b", "repeat": 0},
            device_probe=device_probe
            or (lambda path: 2 if str(path).startswith(str(measured.resolve())) else 1),
            free_probe=free_probe,
            platform="macos-26-intel",
        )
        return writer, evidence_root, measured

    def test_evidence_root_must_not_be_inside_the_measured_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            measured = root / "measured"
            measured.mkdir()
            with self.assertRaises(InvocationEvidenceError):
                InvocationEvidence(
                    measured / "evidence",
                    context=self._context(measured),
                    scope={"arm": "b"},
                )

    def test_evidence_root_must_not_contain_the_measured_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            measured = root / "measured"
            measured.mkdir()
            with self.assertRaises(InvocationEvidenceError):
                InvocationEvidence(
                    root,
                    context=self._context(measured),
                    scope={"arm": "b"},
                )

    def test_evidence_root_must_be_on_an_independent_device(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            measured = root / "measured"
            measured.mkdir()
            with self.assertRaisesRegex(
                InvocationEvidenceError, "measured device"
            ):
                InvocationEvidence(
                    root / "evidence",
                    context=self._context(measured),
                    scope={"arm": "b"},
                    device_probe=lambda _path: 7,
                )

    def test_session_metadata_records_containment_and_devices(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            writer, evidence_root, measured = self._writer(Path(tmp))
            try:
                meta = json.loads((writer.session_root / "meta.json").read_text())
                self.assertEqual(meta["schema"], "ferun.experiment.invocation-session/v1")
                self.assertEqual(meta["measured_root"], str(measured.resolve()))
                self.assertEqual(meta["evidence_root"], str(evidence_root.resolve()))
                self.assertTrue(meta["containment"]["independent"])
                self.assertEqual(meta["device"]["measured"], 2)
                self.assertEqual(meta["device"]["evidence"], 1)
                self.assertGreaterEqual(meta["volume"]["minimum_free_bytes"], 1)
                self.assertEqual(meta["scope"], {"arm": "b", "repeat": 0})
                self.assertEqual(meta["seed"], 20261203)
                self.assertEqual(meta["platform"], "macos-26-intel")
            finally:
                writer.finish()

    def test_capture_preserves_full_streams_report_refusal_and_audit_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            writer, evidence_root, measured = self._writer(root)
            audit = root / "audit" / "invocation.jsonl"
            audit.parent.mkdir()
            audit.write_bytes(b'{"schema":"ferun.audit/v1","old":true}\n')
            before = _audit_state(audit)
            new_record = {
                "schema": "ferun.audit/v1",
                "ts_unix_ms": 1500,
                "command": "gc",
                "action": "evict-unit",
                "status": "skipped",
                "path": str(root / "gone"),
                "bytes": 1,
                "reason": "test skipped",
            }
            audit.write_bytes(
                b'{"schema":"ferun.audit/v1","old":true}\n'
                + json.dumps(new_record, sort_keys=True).encode()
                + b"\n"
            )
            after = _audit_state(audit)
            report = _report(
                "gc",
                "refused",
                refusal={
                    "operation": "gc",
                    "target": str(root / "target"),
                    "reason": "report-only-modern-layout",
                    "detail": "complete locks are report-only",
                },
            )
            stdout = (json.dumps(report, indent=2) + "\n").encode()
            stderr = b"ferun gc: structured refusal\n"
            invocation = _invocation(
                root,
                command="gc",
                stdout=stdout,
                stderr=stderr,
                report=report,
                exit_code=2,
                audit_path=audit,
                audit_before=before,
                audit_after=after,
                report_uncertain="non-complete report status 'refused'",
            )
            before_entries = {p for p in measured.rglob("*")}
            writer.capture(
                invocation,
                step_index=10,
                arm="b",
                label="between-gc",
                call_site="maintenance-between",
            )
            try:
                record_path = Path(invocation["evidence_record"])
                record = json.loads(record_path.read_text())
                self.assertEqual(record["schema"], "ferun.experiment.invocation/v1")
                self.assertEqual(record["invocation_id"], invocation["invocation_id"])
                self.assertEqual(record["seed"], 20261203)
                self.assertEqual(record["platform"], "macos-26-intel")
                self.assertEqual(record["arm"], "b")
                self.assertEqual(record["repeat"], 0)
                self.assertEqual(record["step"], 10)
                self.assertEqual(record["call_site"], "maintenance-between")
                self.assertEqual(record["command"], "gc")
                self.assertEqual(record["exit_code"], 2)
                self.assertFalse(record["killed"])
                self.assertEqual(record["report"], report)
                self.assertEqual(record["report_refusal"], report["refusal"])
                self.assertEqual(record["report_parse"], "ok")
                self.assertEqual(record["report_uncertain"], "non-complete report status 'refused'")
                self.assertEqual(record["stdout"]["status"], "copied")
                self.assertEqual(record["stdout"]["bytes"], len(stdout))
                self.assertEqual(
                    record["stdout"]["sha256"], hashlib.sha256(stdout).hexdigest()
                )
                self.assertEqual(
                    (evidence_root / record["stdout"]["path"]).read_bytes(), stdout
                )
                self.assertEqual(
                    (evidence_root / record["stderr"]["path"]).read_bytes(), stderr
                )
                audit_record = record["audit"]
                self.assertEqual(audit_record["path"], str(audit))
                self.assertEqual(audit_record["slice"]["offset"], before["size"])
                self.assertEqual(
                    audit_record["slice"]["length"], after["size"] - before["size"]
                )
                self.assertEqual(audit_record["slice"]["records"], 1)
                self.assertEqual(audit_record["slice"]["json_errors"], 0)
                self.assertTrue(audit_record["slice"]["bounds_valid"])
                self.assertEqual(
                    audit_record["slice"]["sha256"],
                    hashlib.sha256(
                        json.dumps(new_record, sort_keys=True).encode() + b"\n"
                    ).hexdigest(),
                )
                self.assertEqual(
                    audit_record["ownership"]["state"], "exclusive-path"
                )
                self.assertFalse(audit_record["ownership"]["slice_empty"])
                self.assertFalse(audit_record["ownership"]["no_op_observed"])
                self.assertEqual(audit_record["ownership"]["overlap_with"], [])
                self.assertEqual(record["audit_validation"], None)
                self.assertEqual({p for p in measured.rglob("*")}, before_entries)
            finally:
                writer.finish()

    def test_missing_structured_refusal_stays_null_without_inference(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            writer, _, _ = self._writer(root)
            audit = root / "audit.jsonl"
            invocation = _invocation(
                root,
                stdout=b"not json\n",
                stderr=b"ferun gc: exit 64\n",
                report=None,
                exit_code=64,
                audit_path=audit,
                audit_before={"exists": False, "size": None, "dev": None, "ino": None},
                audit_after={"exists": False, "size": None, "dev": None, "ino": None},
            )
            writer.capture(
                invocation,
                step_index=7,
                arm="b",
                label="kill-dedupe-7",
                call_site="concurrent-dedupe",
            )
            try:
                record = json.loads(Path(invocation["evidence_record"]).read_text())
                self.assertIsNone(record["report"])
                self.assertIsNone(record["report_refusal"])
                self.assertEqual(record["exit_code"], 64)
                self.assertIn("JSON", record["report_parse"])
                self.assertTrue(record["audit"]["slice"]["bounds_valid"])
                self.assertFalse(record["audit"]["slice"]["file_present"])
                self.assertEqual(record["audit"]["slice"]["length"], 0)
                self.assertTrue(record["audit"]["ownership"]["no_op_observed"])
            finally:
                writer.finish()

    def test_low_space_skips_streams_but_keeps_every_record(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            free = {"bytes": 1024 * 1024 * 1024}
            writer, evidence_root, _ = self._writer(
                root, free_probe=lambda _path: free["bytes"]
            )
            free["bytes"] = 0
            first = _invocation(root, stdout=b"first stdout\n", stderr=b"first stderr\n")
            writer.capture(
                first, step_index=1, arm="b", label="between-gc", call_site="maintenance-between"
            )
            first_record = json.loads(Path(first["evidence_record"]).read_text())
            self.assertEqual(first_record["stdout"]["status"], "skipped-low-space")
            self.assertEqual(first_record["stderr"]["status"], "skipped-low-space")
            self.assertIsNone(first_record["stdout"]["path"])
            self.assertIsNone(first_record["stderr"]["path"])

            free["bytes"] = 1024 * 1024 * 1024
            second = _invocation(root, stdout=b"second stdout\n")
            writer.capture(
                second, step_index=2, arm="b", label="between-dedupe", call_site="maintenance-between"
            )
            try:
                self.assertTrue(Path(first["evidence_record"]).is_file())
                second_record = json.loads(Path(second["evidence_record"]).read_text())
                self.assertEqual(second_record["stdout"]["status"], "copied")
                self.assertTrue(
                    (evidence_root / second_record["stdout"]["path"]).is_file()
                )
            finally:
                writer.finish()

    def test_concurrent_captures_get_unique_ids_and_complete_records(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            writer, _, _ = self._writer(root)
            invocations = []
            errors = []

            def capture(index: int) -> None:
                try:
                    invocation = _invocation(
                        root,
                        command="gc" if index % 2 else "dedupe",
                        stdout=f"stdout {index}\n".encode(),
                        stderr=f"stderr {index}\n".encode(),
                    )
                    invocations.append(invocation)
                    writer.capture(
                        invocation,
                        step_index=index,
                        arm="b",
                        label=f"worker-{index}",
                        call_site="maintenance-background",
                    )
                except Exception as err:  # pragma: no cover - asserted below
                    errors.append(err)

            threads = [threading.Thread(target=capture, args=(i,)) for i in range(12)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            try:
                self.assertEqual(errors, [])
                ids = {item["invocation_id"] for item in invocations}
                self.assertEqual(len(ids), len(invocations))
                records = [
                    json.loads(Path(item["evidence_record"]).read_text())
                    for item in invocations
                ]
                self.assertEqual(len({record["sequence"] for record in records}), len(records))
                self.assertTrue(all(record["stdout"]["status"] == "copied" for record in records))
            finally:
                writer.finish()

    def test_audit_ownership_marks_reused_paths_and_overlapping_slices(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            writer, _, _ = self._writer(root)
            audit = root / "audit.jsonl"
            audit.write_bytes(b"0123456789")
            first_before = _audit_state(audit)
            audit.write_bytes(b"0123456789abcdefghij")
            first_after = _audit_state(audit)
            first = _invocation(
                root,
                command="gc",
                stdout=b"{}\n",
                report=_report("gc", "applied"),
                audit_path=audit,
                audit_before=first_before,
                audit_after=first_after,
            )
            writer.capture(
                first, step_index=1, arm="b", label="one", call_site="maintenance-between"
            )
            second_before = first_after
            audit.write_bytes(b"0123456789abcdefghijKLMNOPQRST")
            second_after = _audit_state(audit)
            second = _invocation(
                root,
                command="gc",
                stdout=b"{}\n",
                report=_report("gc", "applied"),
                audit_path=audit,
                audit_before=second_before,
                audit_after=second_after,
            )
            writer.capture(
                second, step_index=2, arm="b", label="two", call_site="maintenance-between"
            )
            # A third interval reuses an already-recorded range to exercise the
            # overlap flag, not a range the harness itself would generate.
            third_before = {"exists": True, "size": 15, "dev": audit.stat().st_dev,
                            "ino": audit.stat().st_ino}
            third_after = {"exists": True, "size": 25, "dev": audit.stat().st_dev,
                           "ino": audit.stat().st_ino}
            third = _invocation(
                root,
                command="gc",
                stdout=b"{}\n",
                report=_report("gc", "applied"),
                audit_path=audit,
                audit_before=third_before,
                audit_after=third_after,
            )
            writer.capture(
                third, step_index=3, arm="b", label="three", call_site="maintenance-between"
            )
            try:
                first_record = json.loads(Path(first["evidence_record"]).read_text())
                second_record = json.loads(Path(second["evidence_record"]).read_text())
                third_record = json.loads(Path(third["evidence_record"]).read_text())
                self.assertEqual(
                    first_record["audit"]["ownership"]["state"], "exclusive-path"
                )
                self.assertEqual(
                    second_record["audit"]["ownership"]["state"], "shared-path"
                )
                self.assertEqual(
                    second_record["audit"]["ownership"]["overlap_with"], []
                )
                self.assertEqual(
                    set(third_record["audit"]["ownership"]["overlap_with"]),
                    {first["invocation_id"], second["invocation_id"]},
                )
            finally:
                writer.finish()

    def test_attach_audit_validation_updates_the_same_record(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            writer, _, _ = self._writer(root)
            invocation = _invocation(
                root, command="gc", stdout=b"{}\n", report=_report("gc", "applied")
            )
            writer.capture(
                invocation, step_index=1, arm="b", label="one", call_site="maintenance-between"
            )
            validation = {
                "ok": False,
                "command": "gc",
                "records": 1,
                "counts": {"ok": 0, "failed": 0, "skipped": 1},
                "actions": {"evict-unit": 1},
                "uncertain": [{"reason": "skipped record lacks reason"}],
            }
            writer.attach_audit(invocation, validation)
            try:
                record_path = Path(invocation["evidence_record"])
                record = json.loads(record_path.read_text())
                self.assertEqual(record["audit_validation"], validation)
                self.assertEqual(len(list(record_path.parent.glob("*.json"))), 1)
            finally:
                writer.finish()


class FerunRunnerEvidenceTests(unittest.TestCase):
    def _setup(self, root: Path, mode: str) -> tuple[FerunRunner, InvocationEvidence, Path, Path]:
        binary = root / "fake-ferun"
        binary.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys, time\n"
            "from pathlib import Path\n"
            f"mode = {mode!r}\n"
            "command = sys.argv[1]\n"
            "audit = Path(sys.argv[sys.argv.index('--audit') + 1])\n"
            "target = Path(sys.argv[-1])\n"
            "now = int(time.time() * 1000)\n"
            "if mode == 'success':\n"
            "    audit.parent.mkdir(parents=True, exist_ok=True)\n"
            "    audit.write_text(json.dumps({'schema': 'ferun.audit/v1',\n"
            "        'ts_unix_ms': now, 'command': command, 'action': 'evict-unit',\n"
            "        'status': 'skipped', 'path': str(target / 'gone'), 'bytes': 1,\n"
            "        'reason': 'fake'}) + '\\n')\n"
            "    report = {'schema': 'ferun.report/v1', 'command': command,\n"
            "        'mode': 'apply', 'status': 'applied', 'complete': True,\n"
            "        'generated_at_unix_ms': now, 'audit_path': str(audit),\n"
            "        'totals': {'planned': {'items': 0, 'bytes': 0}}, 'items': []}\n"
            "    print(json.dumps(report, indent=2))\n"
            "elif mode == 'refused':\n"
            "    report = {'schema': 'ferun.report/v1', 'command': command,\n"
            "        'mode': 'apply', 'status': 'refused', 'complete': False,\n"
            "        'generated_at_unix_ms': now,\n"
            "        'refusal': {'operation': command, 'target': str(target),\n"
            "            'reason': 'report-only-modern-layout', 'detail': 'fake'},\n"
            "        'totals': {'planned': {'items': 0, 'bytes': 0}}, 'items': []}\n"
            "    print(json.dumps(report), file=sys.stdout)\n"
            "    print('ferun: refused', file=sys.stderr)\n"
            "    sys.exit(2)\n"
            "elif mode == 'malformed':\n"
            "    print('this is not JSON')\n"
            "    print('malformed stderr', file=sys.stderr)\n"
            "    sys.exit(64)\n"
            "elif mode == 'killed':\n"
            "    (target / 'progress.tmp').write_text('progress')\n"
            "    time.sleep(10)\n"
        )
        binary.chmod(0o700)
        config = root / "ferun.toml"
        config.write_text('idle_days = 0\nstale_days = 30\nmin_file_size = "16KiB"\n')
        target = root / "worktrees" / "wt-00" / "target"
        (target / "debug" / "deps").mkdir(parents=True)
        (target / "CACHEDIR.TAG").write_bytes(CACHEDIR_SIGNATURE + b"\n")
        (root / "audit").mkdir()
        measured = root / "measured"
        measured.mkdir()
        evidence = InvocationEvidence(
            root / "evidence",
            context={
                "root": str(measured),
                "run": str(measured / "run"),
                "seed": 20261203,
                "schedule_sha256": "b" * 64,
                "mode": "formal",
            },
            scope={"arm": "b", "repeat": 0},
            device_probe=lambda path: 2 if str(path).startswith(str(measured.resolve())) else 1,
            platform="macos-26-intel",
        )
        runner = FerunRunner(
            binary,
            config,
            logs_dir=root / "logs",
            allow_apply=True,
            allowed_target_parent=root / "worktrees",
            evidence=evidence,
        )
        return runner, evidence, target, root / "audit" / "invocation.jsonl"

    def test_wrapper_records_success_refusal_and_malformed_reports(self) -> None:
        for mode in ("success", "refused", "malformed"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                runner, evidence, target, audit = self._setup(root, mode)
                invoked = runner.mutate(
                    "gc",
                    [target],
                    audit,
                    7,
                    "b",
                    apply=True,
                    label=f"case-{mode}",
                    call_site="maintenance-between",
                )
                try:
                    records = read_audit_slice(audit, 0)
                    evidence.attach_audit(invoked, validate_audit(records, invoked), audit_records=records)
                    self.assertTrue(invoked.get("invocation_id"))
                    record = json.loads(Path(invoked["evidence_record"]).read_text())
                    self.assertEqual(record["call_site"], "maintenance-between")
                    self.assertEqual(record["step"], 7)
                    self.assertEqual(record["arm"], "b")
                    self.assertEqual(record["repeat"], 0)
                    self.assertEqual(
                        record["stdout"]["sha256"],
                        hashlib.sha256(Path(invoked["stdout_path"]).read_bytes()).hexdigest(),
                    )
                    self.assertEqual(
                        (Path(invoked["evidence_record"]).parents[2]
                         / record["stdout"]["path"]).read_bytes(),
                        Path(invoked["stdout_path"]).read_bytes(),
                    )
                    if mode == "success":
                        self.assertEqual(record["exit_code"], 0)
                        self.assertEqual(record["report"]["status"], "applied")
                        self.assertIsNone(record["report_refusal"])
                        self.assertEqual(
                            record["audit"]["slice"]["records"], 1
                        )
                    elif mode == "refused":
                        self.assertEqual(record["exit_code"], 2)
                        self.assertEqual(record["report"]["status"], "refused")
                        self.assertEqual(
                            record["report_refusal"]["reason"],
                            "report-only-modern-layout",
                        )
                    else:
                        self.assertEqual(record["exit_code"], 64)
                        self.assertIsNone(record["report"])
                        self.assertIsNone(record["report_refusal"])
                        self.assertIn("not JSON", record["report_parse"])
                finally:
                    evidence.finish()

    @unittest.skipUnless(os.name == "posix", "requires POSIX process-group kills")
    def test_wrapper_records_a_killed_invocation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner, evidence, target, audit = self._setup(root, "killed")
            invoked = runner.mutate(
                "dedupe",
                [target],
                audit,
                7,
                "b",
                apply=True,
                label="kill-dedupe-7",
                call_site="concurrent-dedupe",
                kill_after_activity_ms=0,
                activity_paths=[target],
                kill_activity_timeout_s=2,
            )
            try:
                summary = evidence.finish()
                record = json.loads(Path(invoked["evidence_record"]).read_text())
                self.assertIn(invoked["invocation_id"], summary["incomplete_records"])
                self.assertFalse(record["evidence_complete"])
                self.assertTrue(record["killed"])
                self.assertEqual(record["exit_code"], -9)
                self.assertTrue(record["termination"]["confirmed"])
                self.assertEqual(record["call_site"], "concurrent-dedupe")
                self.assertTrue(
                    record["stdout"]["status"]
                    in ("spooled", "copied", "skipped-low-space")
                )
            finally:
                evidence.finish()


if __name__ == "__main__":
    unittest.main()
