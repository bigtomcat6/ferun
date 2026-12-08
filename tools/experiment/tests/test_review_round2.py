"""Targeted regression coverage for the second experiment-evidence review.

These tests stay inert: they use small fake executables, temporary files, and
injected device/free probes.  They never run the real Ferun binary, touch an
APFS/ReFS fixture, or invoke a scheduler.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import stat
import sys
import tempfile
import time
import textwrap
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from experiment.arms import _maintenance, run_dedupe_only
from experiment.audit import validate_audit
from experiment.ferun_cli import FerunRunner, read_audit_slice
from experiment.invocation_evidence import (
    InvocationEvidence,
    InvocationEvidenceError,
    audit_file_state,
)
from experiment.report import (
    publish_failed_bundle,
    validate_artifact_destination,
    write_reports,
)
from experiment.windows_refusal import (
    WINDOWS_PAIRED_SPACE_EXPERIMENT,
    WindowsRefusalError,
    prepare_inert_fixture,
    run_hosted_refusal,
    validate_native_refusal_evidence,
    verify_expected_refusal,
)

CACHEDIR_SIGNATURE = b"Signature: 8a477f597d28d172789f06886806bc55"
MIB = 1024 * 1024


def _report(command: str, status: str = "applied") -> dict:
    return {
        "schema": "ferun.report/v1",
        "command": command,
        "mode": "apply",
        "status": status,
        "complete": True,
        "generated_at_unix_ms": int(time.time() * 1000),
        "totals": {"planned": {"items": 0, "bytes": 0}},
        "items": [],
    }


def _attach(writer, invoked, audit):
    records = read_audit_slice(audit, 0)
    writer.attach_audit(invoked, validate_audit(records, invoked), audit_records=records)


def _writer(
    root: Path,
    *,
    free_probe=None,
) -> tuple[InvocationEvidence, Path, Path]:
    measured = root / "measured"
    measured.mkdir(parents=True)
    writer = InvocationEvidence(
        root / "evidence",
        context={
            "root": str(measured),
            "run": str(measured / "run"),
            "seed": 20261203,
            "schedule_sha256": "a" * 64,
            "mode": "formal",
        },
        scope={"arm": "b", "repeat": 0},
        device_probe=lambda path: (
            2 if str(path).startswith(str(measured.resolve())) else 1
        ),
        free_probe=free_probe or (lambda _path: 1024 * MIB),
        platform="macos-26-intel",
    )
    return writer, root / "evidence", measured


def _invocation(
    root: Path,
    *,
    command: str = "gc",
    stdout: bytes = b"",
    stderr: bytes = b"",
    audit: Path | None = None,
    before: dict | None = None,
    after: dict | None = None,
) -> dict:
    stdout_path = root / f"stdout-{time.monotonic_ns()}"
    stderr_path = root / f"stderr-{time.monotonic_ns()}"
    stdout_path.write_bytes(stdout)
    stderr_path.write_bytes(stderr)
    report = _report(command)
    return {
        "command": command,
        "apply": True,
        "argv": ["ferun", command, "--json", "--apply"],
        "cwd": str(root),
        "started_unix_ms": 1_000,
        "ended_unix_ms": 2_000,
        "duration_ms": 1_000,
        "exit_code": 0,
        "killed": False,
        "cancelled": False,
        "alive_at_kill": None,
        "timed_out": False,
        "activity_observed": None,
        "kill_trigger": None,
        "termination": {"confirmed": True, "natural_exit": True},
        "progress_evidence": [],
        "stream_errors": {"stdout": None, "stderr": None},
        "stdout_path": str(stdout_path),
        "stderr_path": str(stderr_path),
        "report": report,
        "report_parse": "ok",
        "report_fresh": True,
        "report_uncertain": None,
        "audit_path": str(audit) if audit is not None else None,
        "audit_file_before": before,
        "audit_file_after": after,
    }


class DirectStreamSpoolTests(unittest.TestCase):
    def _setup(self, root: Path, *, free_probe=None):
        binary = root / "fake-ferun"
        binary.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys, time\n"
            "from pathlib import Path\n"
            "command = sys.argv[1]\n"
            "audit = Path(sys.argv[sys.argv.index('--audit') + 1])\n"
            "target = Path(sys.argv[-1])\n"
            "now = int(time.time() * 1000)\n"
            "audit.parent.mkdir(parents=True, exist_ok=True)\n"
            "audit.write_text(json.dumps({'schema': 'ferun.audit/v1',\n"
            "    'ts_unix_ms': now, 'command': command, 'action': 'evict-unit',\n"
            "    'status': 'skipped', 'path': str(target / 'gone'), 'bytes': 1,\n"
            "    'reason': 'fake'}) + '\\n')\n"
            "report = {'schema': 'ferun.report/v1', 'command': command,\n"
            "    'mode': 'apply', 'status': 'applied', 'complete': True,\n"
            "    'generated_at_unix_ms': now, 'audit_path': str(audit),\n"
            "    'totals': {'planned': {'items': 0, 'bytes': 0}}, 'items': []}\n"
            "print(json.dumps(report, indent=2))\n"
            "print('spooled stderr', file=sys.stderr)\n",
            encoding="utf-8",
        )
        binary.chmod(0o700)
        config = root / "ferun.toml"
        config.write_text('idle_days = 0\nstale_days = 30\nmin_file_size = "16KiB"\n')
        target = root / "worktrees" / "wt-00" / "target"
        (target / "debug" / "deps").mkdir(parents=True)
        (target / "CACHEDIR.TAG").write_bytes(CACHEDIR_SIGNATURE + b"\n")
        (root / "audit").mkdir()
        writer, _, _ = _writer(root, free_probe=free_probe)
        runner = FerunRunner(
            binary,
            config,
            logs_dir=root / "logs",
            allow_apply=True,
            allowed_target_parent=root / "worktrees",
            evidence=writer,
        )
        return runner, writer, target, root / "audit" / "invocation.jsonl"

    def test_runner_spools_raw_streams_directly_to_the_evidence_device(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner, writer, target, audit = self._setup(root)
            invoked = runner.mutate(
                "gc",
                [target],
                audit,
                7,
                "b",
                apply=True,
                label="direct-spool",
                call_site="maintenance-between",
            )
            try:
                _attach(writer, invoked, audit)
                invocation_id = invoked["invocation_id"]
                self.assertEqual(
                    Path(invoked["stdout_path"]),
                    writer.session_root / "raw" / f"{invocation_id}.stdout",
                )
                self.assertEqual(
                    Path(invoked["stderr_path"]),
                    writer.session_root / "raw" / f"{invocation_id}.stderr",
                )
                logs = root / "logs"
                measured_streams = (
                    [
                        path
                        for path in logs.rglob("*")
                        if path.name.endswith((".stdout", ".stderr"))
                    ]
                    if logs.exists()
                    else []
                )
                self.assertEqual(measured_streams, [])
                record = json.loads(Path(invoked["evidence_record"]).read_text())
                self.assertEqual(record["stdout"]["status"], "spooled")
                self.assertEqual(record["stderr"]["status"], "spooled")
                self.assertTrue(record["stdout"]["direct"])
                self.assertTrue(record["evidence_complete"])
                summary = writer.finish()
                self.assertTrue(summary["complete"], summary)
                self.assertEqual(summary["streams"].get("spooled"), 2)
            finally:
                writer.finish()

    def test_low_space_reservation_falls_back_and_marks_evidence_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            free = {"bytes": 1024 * MIB}
            runner, writer, target, audit = self._setup(
                root, free_probe=lambda _path: free["bytes"]
            )
            free["bytes"] = 0
            invoked = runner.mutate(
                "gc",
                [target],
                audit,
                7,
                "b",
                apply=True,
                label="low-space",
                call_site="maintenance-between",
            )
            try:
                _attach(writer, invoked, audit)
                record = json.loads(Path(invoked["evidence_record"]).read_text())
                self.assertEqual(record["stdout"]["status"], "skipped-low-space")
                self.assertIsNone(record["stdout"]["path"])
                self.assertFalse(record["evidence_complete"])
                self.assertFalse((root / "logs").exists())
                self.assertEqual(invoked["exit_code"], 0)
                self.assertEqual(invoked["report"]["status"], "applied")
                summary = writer.finish()
                self.assertFalse(summary["complete"], summary)
                self.assertEqual(summary["incomplete_records"], [invoked["invocation_id"]])
                self.assertTrue(summary["errors"])
            finally:
                writer.finish()

    def test_failed_spool_open_keeps_the_report_without_measured_logs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner, writer, target, audit = self._setup(root)
            original_open = Path.open

            def fail_spool_open(path, *args, **kwargs):
                if path.parent == writer.session_root / "raw" and path.suffix == ".stderr":
                    raise OSError(errno.ENOSPC, "injected evidence stream open failure")
                return original_open(path, *args, **kwargs)

            with patch.object(Path, "open", fail_spool_open):
                invoked = runner.mutate("gc", [target], audit, 7, "b", apply=True, label="open")
            self.assertFalse((root / "logs").exists())
            self.assertEqual(invoked["exit_code"], 0)
            self.assertEqual(invoked["report"]["status"], "applied")
            self.assertFalse(writer.finish()["complete"])
            record = json.loads(Path(invoked["evidence_record"]).read_text())
            self.assertEqual(record["stderr"]["status"], "spool-open-failed")
            self.assertFalse(record["evidence_complete"])

    def test_unconsumed_reservation_is_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            writer, _, _ = _writer(Path(tmp))
            reservation = writer.reserve()
            summary = writer.finish()
            self.assertFalse(summary["complete"], summary)
            self.assertIn(reservation["invocation_id"], summary["incomplete_records"])

    def test_live_validator_reads_append_before_evidence_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner, writer, target, _ = self._setup(root)
            (root / "audit").chmod(0o700)
            appended = b"broken after the snapshot\n"
            observed = []

            def append_before_live_read(path, offset):
                self.assertFalse((writer.session_root / "audit").exists())
                self.assertFalse(list((writer.session_root / "invocations").glob("*.json")))
                observed.append(path.read_bytes())
                with path.open("ab") as handle:
                    handle.write(appended)
                return read_audit_slice(path, offset)

            with patch("experiment.arms.read_audit_slice", side_effect=append_before_live_read):
                invoked = _maintenance(runner, [target], root, 7, [0], phase="before")[0]
            self.assertIn("audit", invoked, invoked)
            self.assertIn("invalid JSON", str(invoked["audit"]))
            record = json.loads(Path(invoked["evidence_record"]).read_text())
            audit = record["audit"]
            validation = audit["validation_input"]
            self.assertEqual((writer.evidence_root / audit["slice"]["evidence_path"]).read_bytes(), observed[0])
            self.assertEqual((writer.evidence_root / validation["evidence_path"]).read_bytes(), observed[0] + appended)
            self.assertEqual(validation["fd_before"]["ino"], audit["after"]["ino"])
            self.assertEqual(validation["fd_after"]["dev"], audit["after"]["dev"])
            self.assertEqual((validation["start"], validation["end"]), (0, len(observed[0] + appended)))
            self.assertTrue(validation["uncertain"])
            self.assertFalse(record["evidence_complete"])

    def test_unexpected_session_setup_error_does_not_stop_dedupe_control(self):
        from types import SimpleNamespace

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            context = {key: str(root / key) for key in (
                "run", "results", "logs", "pins_path", "cargo_bin", "cargo_home", "config_path"
            )}
            with (
                patch("experiment.arms.apply_capability", return_value={"supported": True}),
                patch("experiment.arms.load_pins", return_value=SimpleNamespace(worktrees=0)),
                patch("experiment.arms.reset_run", return_value={"structural_equal": True}),
                patch("experiment.arms.CargoRunner"),
                patch("experiment.arms.FerunRunner") as runner,
                patch.object(InvocationEvidence, "from_context", side_effect=OSError("session mkdir failed")),
                patch("experiment.arms.validate_audit", return_value={"ok": True}),
                patch("experiment.arms.dedupe_only_verdict", return_value={"ok": True, "zero_after": True}),
            ):
                runner.return_value.mutate.return_value = {}
                runner.return_value.evidence = None
                result = run_dedupe_only(context, ferun_bin="never-executed", allow_apply=True)
            self.assertEqual(result["status"], "ok")
            self.assertFalse(result["invocation_evidence"]["complete"])
            self.assertIn("session mkdir failed", result["invocation_evidence"]["setup_error"])

    def test_timeout_stream_is_spooled_directly_and_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner, writer, target, audit = self._setup(root)
            Path(runner.binary).write_text(
                f"#!{sys.executable}\nimport time\ntime.sleep(10)\n",
                encoding="utf-8",
            )
            Path(runner.binary).chmod(0o700)
            invoked = runner.mutate(
                "gc",
                [target],
                audit,
                7,
                "b",
                apply=True,
                label="timeout",
                call_site="maintenance-between",
                timeout_s=0.3,
            )
            try:
                _attach(writer, invoked, audit)
                self.assertTrue(invoked["timed_out"])
                self.assertEqual(invoked["stream_capture"], "direct-evidence")
                record = json.loads(Path(invoked["evidence_record"]).read_text())
                self.assertTrue(record["timed_out"])
                self.assertEqual(record["stdout"]["status"], "spooled")
                self.assertEqual(record["stderr"]["status"], "spooled")
                self.assertTrue(record["evidence_complete"])
            finally:
                writer.finish()

    def test_copy_failure_never_claims_a_complete_stream(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            writer, evidence_root, _ = _writer(root)
            invocation = _invocation(root, stdout=b"payload\n")
            with patch(
                "experiment.invocation_evidence.shutil.copyfile",
                side_effect=OSError(28, "No space left on device"),
            ):
                writer.capture(
                    invocation,
                    step_index=1,
                    arm="b",
                    label="enospc",
                    call_site="maintenance-between",
                )
            try:
                record = json.loads(Path(invocation["evidence_record"]).read_text())
                self.assertEqual(record["stdout"]["status"], "copy-failed")
                self.assertFalse(record["stdout"]["direct"])
                self.assertIn("No space left", record["stdout"]["error"])
                self.assertFalse(record["evidence_complete"])
                self.assertIsNone(record["stdout"]["path"])
                summary = writer.finish()
                self.assertFalse(summary["complete"])
                self.assertIn("copy-failed", summary["streams"])
            finally:
                writer.finish()


class AuditIdentityTests(unittest.TestCase):
    def test_retains_slice_bytes_and_reuses_live_validator_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            writer, evidence_root, _ = _writer(root)
            audit = root / "audit.jsonl"
            prefix = b'{"schema":"ferun.audit/v1","old":true}\n'
            audit.write_bytes(prefix)
            before = audit_file_state(audit)
            new_record = {
                "schema": "ferun.audit/v1",
                "ts_unix_ms": 1500,
                "command": "gc",
                "action": "evict-unit",
                "status": "skipped",
                "path": str(root / "gone"),
                "bytes": 1,
                "reason": "fake",
            }
            new_bytes = json.dumps(new_record, sort_keys=True).encode() + b"\n"
            audit.write_bytes(prefix + new_bytes)
            after = audit_file_state(audit)
            invocation = _invocation(
                root, audit=audit, before=before, after=after
            )
            writer.capture(
                invocation,
                step_index=1,
                arm="b",
                label="audit-bytes",
                call_site="maintenance-between",
            )
            try:
                record = json.loads(Path(invocation["evidence_record"]).read_text())
                slice_meta = record["audit"]["slice"]
                self.assertTrue(slice_meta["attributable"])
                self.assertTrue(slice_meta["fd_identity"]["matched"])
                self.assertEqual(slice_meta["fd_identity"]["fd_dev"], after["dev"])
                retained = evidence_root / slice_meta["evidence_path"]
                self.assertEqual(retained.read_bytes(), new_bytes)
                self.assertEqual(
                    slice_meta["sha256"], hashlib.sha256(new_bytes).hexdigest()
                )
                live = read_audit_slice(audit, len(prefix))
                writer.attach_audit(
                    invocation, {"ok": True}, audit_records=live
                )
                updated = json.loads(Path(invocation["evidence_record"]).read_text())
                self.assertEqual(
                    updated["audit"]["slice"]["validation_sha256"],
                    hashlib.sha256(new_bytes).hexdigest(),
                )
                self.assertTrue(updated["evidence_complete"])
            finally:
                writer.finish()

    def test_identity_mismatch_is_uncertain_and_not_attributed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            writer, evidence_root, _ = _writer(root)
            audit = root / "audit.jsonl"
            audit.write_bytes(b'{"schema":"ferun.audit/v1"}\n')
            state = audit_file_state(audit)
            forged_before = dict(state, ino=int(state["ino"]) + 1)
            forged_after = dict(forged_before, size=state["size"])
            invocation = _invocation(
                root,
                audit=audit,
                before=forged_before,
                after=forged_after,
            )
            writer.capture(
                invocation,
                step_index=1,
                arm="b",
                label="audit-identity",
                call_site="maintenance-between",
            )
            try:
                record = json.loads(Path(invocation["evidence_record"]).read_text())
                slice_meta = record["audit"]["slice"]
                self.assertFalse(slice_meta["attributable"])
                self.assertFalse(slice_meta["fd_identity"]["matched"])
                self.assertIn("identity", slice_meta["uncertain"])
                self.assertIsNone(slice_meta["evidence_path"])
                self.assertEqual(record["audit"]["ownership"]["state"], "uncertain")
                self.assertFalse(record["evidence_complete"])
                self.assertEqual(
                    list(writer.session_root.rglob("*.jsonl")),
                    [],
                )
            finally:
                writer.finish()

    def test_replacement_between_snapshots_is_uncertain(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            writer, _, _ = _writer(root)
            audit = root / "audit.jsonl"
            audit.write_bytes(b"old\n")
            before = audit_file_state(audit)
            replaced = root / "replacement.jsonl"
            replaced.write_bytes(b"new\n")
            os.replace(replaced, audit)
            after = audit_file_state(audit)
            invocation = _invocation(
                root, audit=audit, before=before, after=after
            )
            writer.capture(
                invocation,
                step_index=1,
                arm="b",
                label="replacement",
                call_site="maintenance-between",
            )
            try:
                record = json.loads(Path(invocation["evidence_record"]).read_text())
                slice_meta = record["audit"]["slice"]
                self.assertFalse(slice_meta["bounds_valid"])
                self.assertIn("identity", slice_meta["error"])
                self.assertEqual(record["audit"]["ownership"]["state"], "uncertain")
                self.assertFalse(record["evidence_complete"])
            finally:
                writer.finish()

    def test_overlapping_slices_are_uncertain_even_when_bytes_exist(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            writer, evidence_root, _ = _writer(root)
            audit = root / "audit.jsonl"
            audit.write_bytes(b"0123456789")
            first_before = audit_file_state(audit)
            audit.write_bytes(b"0123456789abcdefghij")
            first_after = audit_file_state(audit)
            first = _invocation(
                root, audit=audit, before=first_before, after=first_after
            )
            writer.capture(
                first, step_index=1, arm="b", label="one", call_site="between"
            )
            audit.write_bytes(b"0123456789abcdefghijKLMNOPQRST")
            third_before = {
                "exists": True,
                "size": 15,
                "dev": audit.stat().st_dev,
                "ino": audit.stat().st_ino,
            }
            third_after = dict(third_before, size=25)
            third = _invocation(
                root, audit=audit, before=third_before, after=third_after
            )
            writer.capture(
                third, step_index=2, arm="b", label="three", call_site="between"
            )
            try:
                record = json.loads(Path(third["evidence_record"]).read_text())
                slice_meta = record["audit"]["slice"]
                self.assertEqual(
                    record["audit"]["ownership"]["state"], "shared-path"
                )
                self.assertTrue(
                    record["audit"]["ownership"]["overlap_uncertain"]
                )
                self.assertEqual(
                    record["audit"]["ownership"]["overlap_with"],
                    [first["invocation_id"]],
                )
                self.assertIn("overlaps", slice_meta["uncertain"])
                self.assertFalse(record["evidence_complete"])
                retained = evidence_root / slice_meta["evidence_path"]
                self.assertTrue(retained.is_file())
            finally:
                writer.finish()

    def test_invalid_destination_is_not_created(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            measured = root / "measured"
            measured.mkdir()
            invalid = measured / "nested" / "evidence"
            with self.assertRaises(InvocationEvidenceError):
                InvocationEvidence(
                    invalid,
                    context={"root": str(measured)},
                    scope={},
                )
            self.assertFalse(invalid.exists())
            same_device = root / "same-device"
            with self.assertRaises(InvocationEvidenceError):
                InvocationEvidence(
                    same_device,
                    context={"root": str(measured)},
                    scope={},
                    device_probe=lambda _path: 7,
                )
            self.assertFalse(same_device.exists())


class ArtifactBundleTests(unittest.TestCase):
    def _measured(self, root: Path) -> Path:
        measured = root / "experiment"
        (measured / "results" / "prepare").mkdir(parents=True)
        (measured / "logs" / "repeat-000" / "a").mkdir(parents=True)
        (measured / "results" / "prepare" / "value.json").write_text(
            json.dumps({"ok": True})
        )
        (measured / "logs" / "repeat-000" / "a" / "step.log").write_text("log\n")
        return measured

    def _device_probe(self, root: Path, external: Path):
        resolved = str(external.resolve())
        return lambda path: (
            1 if str(path).startswith(str(external)) or str(path).startswith(resolved) else 2
        )

    def test_external_bundle_is_written_directly_off_the_measured_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            measured = self._measured(root)
            external = root / "runner-temp"
            external.mkdir()
            bundle = external / "artifact"
            with patch(
                "experiment.report._device",
                side_effect=self._device_probe(root, external),
            ):
                summary = write_reports(
                    {"root": str(measured)},
                    [],
                    None,
                    artifact=True,
                    artifact_root=bundle,
                )
            self.assertFalse((measured / "artifact").exists())
            self.assertTrue((bundle / "artifact-manifest.json").is_file())
            self.assertTrue((bundle / "results" / "prepare" / "value.json").is_file())
            self.assertTrue((bundle / "logs" / "repeat-000" / "a" / "step.log").is_file())
            self.assertEqual(summary["artifact"]["root"], str(bundle.resolve()))
            manifest = json.loads((bundle / "artifact-manifest.json").read_text())
            paths = {entry["path"] for entry in manifest["files"]}
            self.assertIn("results/prepare/value.json", paths)
            self.assertIn("logs/repeat-000/a/step.log", paths)
            self.assertIn("summary.json", paths)

    def test_bundle_inside_measured_is_rejected_before_creation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            measured = self._measured(root)
            bundle = measured / "nested" / "artifact"
            with self.assertRaises(RuntimeError):
                validate_artifact_destination(bundle, measured)
            self.assertFalse(bundle.exists())

    def test_bundle_on_the_measured_device_is_rejected_before_creation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            measured = self._measured(root)
            external = root / "runner-temp"
            external.mkdir()
            bundle = external / "artifact"
            with patch("experiment.report._device", return_value=7):
                with self.assertRaises(RuntimeError):
                    validate_artifact_destination(bundle, measured)
            self.assertFalse(bundle.exists())

    def test_failure_bundle_publishes_available_files_without_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            measured = self._measured(root)
            external = root / "runner-temp"
            external.mkdir()
            bundle = external / "artifact"
            with patch(
                "experiment.report._device",
                side_effect=self._device_probe(root, external),
            ):
                summary = publish_failed_bundle(
                    {"root": str(measured)},
                    RuntimeError("all failed before summary"),
                    bundle,
                )
            status = json.loads((bundle / "bundle-status.json").read_text())
            self.assertEqual(status["status"], "failed")
            self.assertIn("all failed before summary", status["error"])
            self.assertFalse((measured / "summary.json").exists())
            self.assertFalse((measured / "artifact").exists())
            self.assertTrue((bundle / "results" / "prepare" / "value.json").is_file())
            self.assertTrue((bundle / "artifact-manifest.json").is_file())
            self.assertEqual(summary["status"], "failed")

    def test_all_failure_publishes_bundle_through_the_cli_env(self):
        from experiment import cli

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            measured = self._measured(root)
            external = root / "runner-temp"
            external.mkdir()
            bundle = external / "artifact"
            (measured / "experiment.json").write_text(
                json.dumps({"mode": "local", "root": str(measured)})
            )
            args = argparse.Namespace(
                root=str(measured),
                mode="local",
                pins=None,
                seed=20261203,
                iterations=20,
                repeats=1,
                cargo_bin="cargo",
                jobs=4,
                require_cargo_version=None,
                require_legacy_initial_locks=False,
                ferun_bin=None,
                allow_apply=False,
                repeats_override=None,
                iterations_override=None,
            )
            with patch("experiment.cli.run_all", side_effect=RuntimeError("boom")), patch(
                "experiment.report._device",
                side_effect=self._device_probe(root, external),
            ), patch.dict(
                os.environ,
                {"FERUN_EXPERIMENT_ARTIFACT_ROOT": str(bundle)},
                clear=False,
            ):
                with self.assertRaises(RuntimeError):
                    cli.cmd_all(args)
            status = json.loads((bundle / "bundle-status.json").read_text())
            self.assertEqual(status["status"], "failed")
            self.assertIn("boom", status["error"])


class WorkflowBundleTests(unittest.TestCase):
    def test_always_run_staging_collects_standalone_prepare_output(self):
        repo = Path(__file__).resolve().parents[3]
        workflow = (repo / ".github/workflows/experiment.yml").read_text()
        stages = workflow.split("      - name: Stage evidence for upload\n")[1:]
        self.assertEqual(len(stages), 2)
        for stage in stages:
            self.assertIn("if: always()", stage.split("      - name:", 1)[0])
            script = textwrap.dedent(stage.split("        run: |\n", 1)[1].split("\n      - name:", 1)[0])
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                source = root / "volume/experiment"
                (source / "logs/prepare").mkdir(parents=True)
                (source / "logs/prepare/clone.stderr").write_bytes(b"inert prepare error\n")
                (source / "results/prepare").mkdir(parents=True)
                (source / "results/prepare/clone.json").write_text("{}")
                artifact = root / "runner/ferun-evidence/artifact"
                with (
                    patch.dict(os.environ, {"FERUN_EXPERIMENT_ROOT": str(source.parent), "RUNNER_TEMP": str(root / "runner")}),
                    patch("experiment.report._device", side_effect=lambda path: 2 if path == source.resolve() else 1),
                    patch.object(sys, "path", [str(repo / "tools/experiment"), *sys.path]),
                ):
                    exec(script, {})
                    self.assertTrue((artifact / "logs/prepare/clone.stderr").is_file())
                    self.assertTrue((artifact / "results/prepare/clone.json").is_file())
                    (artifact / "marker").touch()
                    exec(script, {})
                self.assertTrue((artifact / "marker").is_file())
                self.assertFalse((source / "artifact").exists())

    def test_workflow_bundles_off_volume_and_uploads_failure_evidence(self):
        workflow = (
            Path(__file__).resolve().parents[3]
            / ".github"
            / "workflows"
            / "experiment.yml"
        ).read_text(encoding="utf-8")
        self.assertGreaterEqual(
            workflow.count(
                "FERUN_EXPERIMENT_ARTIFACT_ROOT: ${{ runner.temp }}/ferun-evidence/artifact"
            ),
            2,
        )
        regression_start = workflow.index("  regression:")
        regression_end = workflow.index("\n  xcode-27-smoke:", regression_start)
        regression = workflow[regression_start:regression_end]
        self.assertIn("ferun-evidence/artifact", regression)
        stage = regression.index("Stage evidence for upload")
        upload = regression.index("Upload regression artifact")
        self.assertNotIn("source / \"artifact\"", regression[stage:upload])
        self.assertIn("ferun-evidence/native-refusal", regression)


class WindowsByteExactTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        expected = (
            "ferun {command}: --apply is unavailable on Windows in this v0.1 trial: "
            "audited-handle privacy is not implemented, so no filesystem change was "
            "attempted. Read-only preview remains available; native backend tests "
            "remain available."
        )
        self.expected = expected
        self.audit_state = self.root / "localappdata" / "ferun" / "audit.jsonl"
        self.audit_state.parent.mkdir(parents=True)
        self.audit_state.write_bytes(b"existing audit\n")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _binary(self, mode: str) -> Path:
        script = self.root / f"fake-{mode}.py"
        script.write_text(
            "#!/usr/bin/env python3\n"
            "import sys, time\n"
            f"expected = {self.expected!r}.format(command=sys.argv[1])\n"
            f"mode = {mode!r}\n"
            "if mode == 'ok':\n"
            "    sys.stderr.write(expected + '\\n')\n"
            "    sys.stderr.flush()\n"
            "    sys.exit(2)\n"
            "if mode == 'crlf':\n"
            "    sys.stderr.buffer.write(expected.encode() + b'\\r\\n')\n"
            "    sys.exit(2)\n"
            "if mode == 'bad-bytes':\n"
            "    sys.stderr.buffer.write(expected.encode() + b'\\xff\\n')\n"
            "    sys.stderr.buffer.flush()\n"
            "    sys.exit(2)\n"
            "if mode == 'timeout':\n"
            "    sys.stderr.buffer.write(b'partial stderr\\n')\n"
            "    sys.stderr.buffer.flush()\n"
            "    time.sleep(10)\n"
            "    sys.exit(2)\n"
            "if mode == 'wrong-exit':\n"
            "    sys.stderr.write(expected + '\\n')\n"
            "    sys.stderr.flush()\n"
            "    sys.exit(1)\n",
            encoding="utf-8",
        )
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
        return script

    def _fixture(self) -> Path:
        return prepare_inert_fixture(self.root / f"fixture-{os.urandom(4).hex()}")

    def _verify(self, fixture: Path, *, mode: str = "ok", **kwargs):
        kwargs.setdefault("audit_state_probe", lambda: self.audit_state)
        kwargs.setdefault("filesystem_probe", lambda _: "ReFS")
        kwargs.setdefault("evidence_dir", self.root / "diagnostics")
        return verify_expected_refusal(self._binary(mode), fixture, **kwargs)

    def test_successful_refusal_persists_raw_bytes_and_null_reason(self):
        evidence = self._verify(self._fixture())
        self.assertEqual(evidence["status"], "expected_refusal")
        for item in evidence["commands"]:
            stdout_path = Path(item["stdout_path"])
            stderr_path = Path(item["stderr_path"])
            self.assertEqual(stdout_path.read_bytes(), b"")
            self.assertEqual(
                stderr_path.read_bytes(),
                (self.expected.format(command=item["command"]) + "\n").encode(),
            )
            self.assertEqual(item["stdout_bytes_sha256"], hashlib.sha256(b"").hexdigest())
            self.assertEqual(
                item["stderr_bytes_sha256"],
                hashlib.sha256(stderr_path.read_bytes()).hexdigest(),
            )
            self.assertIsNone(item["structured_reason"])
            self.assertFalse(item["timed_out"])
            self.assertIsNone(item["run_error"])
        self.assertEqual(
            validate_native_refusal_evidence(
                evidence, WINDOWS_PAIRED_SPACE_EXPERIMENT
            ),
            [],
        )

    def test_non_utf8_stderr_is_rejected_on_bytes_but_persisted_raw(self):
        with self.assertRaisesRegex(WindowsRefusalError, "stderr mismatch"):
            self._verify(self._fixture(), mode="bad-bytes")
        diagnostics = self.root / "diagnostics"
        record = json.loads((diagnostics / "gc.json").read_text())
        self.assertTrue(Path(record["stderr_path"]).read_bytes().endswith(b"\xff\n"))
        self.assertIn("\ufffd", record["stderr"])
        failure = json.loads((diagnostics / "failure.json").read_text())
        self.assertEqual(failure["status"], "failed")
        self.assertTrue(any("stderr mismatch" in issue for issue in failure["issues"]))

    def test_timeout_persists_partial_bytes_and_failure_record(self):
        with self.assertRaisesRegex(WindowsRefusalError, "timed out"):
            self._verify(self._fixture(), mode="timeout", timeout_s=0.2)
        diagnostics = self.root / "diagnostics"
        record = json.loads((diagnostics / "gc.json").read_text())
        self.assertTrue(record["timed_out"])
        self.assertEqual(Path(record["stderr_path"]).read_bytes(), b"partial stderr\n")
        self.assertEqual(record["structured_reason"], None)
        failure = json.loads((diagnostics / "failure.json").read_text())
        self.assertEqual(failure["status"], "failed")

    def test_run_hosted_refusal_publishes_a_failed_shard(self):
        root = self.root / "hosted"
        root.mkdir()
        out = self.root / "evidence" / "shard.json"
        with self.assertRaises(WindowsRefusalError):
            run_hosted_refusal(
                root,
                self._binary("wrong-exit"),
                out,
                kind="regression",
                platform="windows-refs",
                fs="refs",
                seed=20261203,
                iterations=20,
                repeats=1,
                filesystem_probe=lambda _: "ReFS",
                audit_state_probe=lambda: self.audit_state,
                timeout_s=5,
            )
        shard = json.loads(out.read_text())
        self.assertEqual(shard["status"], "failed")
        self.assertIsNone(shard["native_refusal"])
        self.assertIn("diagnostics", shard)
        self.assertTrue((self.root / "evidence" / "native-refusal" / "gc.json").is_file())

    def test_crlf_is_accepted_but_persisted_byte_exactly(self):
        evidence = self._verify(self._fixture(), mode="crlf")
        for item in evidence["commands"]:
            self.assertTrue(Path(item["stderr_path"]).read_bytes().endswith(b"\r\n"))
            self.assertTrue(item["stderr"].endswith(".\n"))
        self.assertEqual(validate_native_refusal_evidence(evidence, WINDOWS_PAIRED_SPACE_EXPERIMENT), [])

    def test_streams_survive_post_run_snapshot_error(self):
        from experiment.windows_refusal import snapshot_fixture

        fixture = self._fixture()
        with patch("experiment.windows_refusal.snapshot_fixture", side_effect=[
            snapshot_fixture(fixture), OSError("post-run snapshot failed")
        ]):
            with self.assertRaisesRegex(OSError, "post-run snapshot failed"):
                self._verify(fixture)
        diagnostics = self.root / "diagnostics"
        self.assertEqual((diagnostics / "gc.stdout.bin").read_bytes(), b"")
        self.assertEqual((diagnostics / "gc.stderr.bin").read_bytes(),
                         (self.expected.format(command="gc") + "\n").encode())

    def test_aggregate_accepts_legacy_gate_fields_without_diagnostics(self):
        evidence = self._verify(self._fixture())
        del evidence["diagnostics"]
        for item in evidence["commands"]:
            for key in ("stderr_bytes_sha256", "stdout_bytes_sha256", "expected_stderr_sha256", "timed_out", "run_error", "structured_reason"):
                del item[key]
        self.assertEqual(validate_native_refusal_evidence(evidence, WINDOWS_PAIRED_SPACE_EXPERIMENT), [])


if __name__ == "__main__":
    unittest.main()
