"""Inert round-5 coverage for frozen native fault cells and fingerprint logs.

No test builds the pinned sample or invokes a real Ferun binary.  Process
tests use short disposable Python children; fixture tests use tiny temporary
trees and a fake Cargo runner.
"""

from __future__ import annotations

import hashlib
import json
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
    ExperimentError,
    FaultFixture,
    fault_landed,
    reset_run,
    select_fault_fixture_worktrees,
)
from experiment.cargo import (
    CARGO_FINGERPRINT_FILTER,
    CargoRunner,
    cargo_fingerprint_root,
    cargo_fingerprint_staging_root,
)
from experiment.ferun_cli import (
    finalize_staged_checkpoint,
    staged_clone_sighting,
    verify_staged_checkpoint,
)
from experiment.materialize import structural_manifest
from experiment.process import (
    ProcessRegistry,
    process_stopped_state,
    run_process,
    start_process,
)
from experiment.repos import PinCommit, PinSet

CACHEDIR_SIGNATURE = b"Signature: 8a477f597d28d172789f06886806bc55"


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


def _staging_state(root: Path, *, state: str = "staged") -> tuple:
    target = root / "target"
    target.mkdir(parents=True)
    (target / "CACHEDIR.TAG").write_bytes(CACHEDIR_SIGNATURE + b"\n")
    name = ".ferun-clone-v1.00012345.0000000000000001.00000001"
    transaction = target / name
    transaction.mkdir()
    parent = target.stat()
    tx = transaction.stat()
    payload = transaction / "staged.lock"
    payload.write_bytes(b"clone-bytes")
    staged = payload.stat()
    identity = ""
    if state != "intent":
        identity = f"staged-id {staged.st_dev} {staged.st_ino} {staged.st_size}\n"
    record = (
        "ferun-clone-stage-v1\nversion 1\n"
        f"state {state}\n"
        f"parent {parent.st_dev} {parent.st_ino}\ntransaction {name}\n"
        f"transaction-id {tx.st_dev} {tx.st_ino}\nstaged staged.lock\n"
        f"{identity}end\n"
    )
    marker = target / (name + ".owner")
    marker.write_text(record)
    return target, marker, payload


@unittest.skipUnless(os.name == "posix", "requires POSIX signals")
class FreezeTests(unittest.TestCase):
    def test_freeze_stops_exact_unreaped_pid_without_stopping_grandchild(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pidfile = root / "grandchild.pid"
            script = root / "child.py"
            script.write_text(
                "import os, sys, time\n"
                "from pathlib import Path\n"
                "pid = os.fork()\n"
                "if pid == 0:\n"
                "    time.sleep(30)\n"
                "    os._exit(0)\n"
                "target = Path(sys.argv[1])\n"
                "tmp = target.with_name(target.name + '.tmp')\n"
                "tmp.write_text(str(pid))\n"
                "os.replace(tmp, target)\n"
                "time.sleep(30)\n"
            )
            proc = start_process(
                [sys.executable, str(script), str(pidfile)],
                root,
                os.environ.copy(),
                root / "out",
                root / "err",
            )
            grandchild = None
            try:
                deadline = time.monotonic() + 5
                grandchild = None
                while grandchild is None and time.monotonic() < deadline:
                    try:
                        grandchild = int(pidfile.read_text().strip())
                    except (OSError, ValueError):
                        time.sleep(0.01)
                self.assertIsNotNone(grandchild)
                frozen = proc.freeze()
                self.assertTrue(frozen["stopped"], frozen)
                self.assertEqual(frozen["pid"], proc.pid)
                self.assertEqual(frozen["method"], "SIGSTOP-exact-pid")
                self.assertTrue((process_stopped_state(proc.pid) or "").startswith("T"))
                grandchild_state = None
                deadline = time.monotonic() + 5
                while grandchild_state is None and time.monotonic() < deadline:
                    grandchild_state = process_stopped_state(grandchild)
                    if grandchild_state is None:
                        time.sleep(0.01)
                self.assertIsNotNone(grandchild_state)
                self.assertFalse(grandchild_state.startswith("T"), grandchild_state)
                # The unreaped leader is still the waitable child, not reaped.
                self.assertIsNone(proc.popen.returncode)
                os.kill(proc.pid, 0)
                resumed = proc.resume()
                self.assertTrue(resumed["resumed"], resumed)
                self.assertFalse(proc.frozen)
                self.assertEqual(resumed["pid"], proc.pid)
            finally:
                proc.kill()
                proc.finish()
                if grandchild is not None:
                    try:
                        os.kill(grandchild, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    def test_freeze_loss_resumes_and_rearms_to_the_next_marker(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            counter = root / "counter"
            child = root / "child.py"
            child.write_text(
                "import os, sys, time\n"
                "from pathlib import Path\n"
                "c = Path(sys.argv[1])\n"
                "for i in range(2):\n"
                "    tmp = c.with_name(c.name + '.tmp')\n"
                "    tmp.write_text(str(i + 1))\n"
                "    os.replace(tmp, c)\n"
                "    time.sleep(0.20)\n"
            )
            verify_calls = []
            stopped_states = []
            pids = []

            def probe(pid, started):
                pids.append(pid)
                try:
                    value = counter.read_text().strip()
                except OSError:
                    return None
                stopped_states.append(process_stopped_state(pid))
                return {"path": str(counter), "value": value}

            def verify(sighting):
                verify_calls.append(sighting["value"])
                self.assertTrue(
                    (process_stopped_state(pids[-1]) or "").startswith("T")
                )
                if len(verify_calls) == 1:
                    return None
                return {
                    "kind": "test-checkpoint",
                    "path": sighting["path"],
                    "value": sighting["value"],
                }

            result = run_process(
                [sys.executable, str(child), str(counter)],
                root,
                os.environ.copy(),
                root / "out",
                root / "err",
                timeout_s=10,
                kill_after_activity_ms=0,
                freeze_probe=probe,
                freeze_verify=verify,
                kill_activity_timeout_s=5,
                activity_poll_s=0.005,
            )
            self.assertEqual(result.kill_trigger, "activity", result.freeze_evidence)
            self.assertTrue(result.freeze_evidence["verified"])
            self.assertEqual(result.freeze_evidence["verification"], "performed")
            attempts = result.freeze_evidence["attempts"]
            self.assertEqual(len(attempts), 2, attempts)
            self.assertEqual([item["verification"] for item in attempts], [
                "performed", "performed",
            ])
            self.assertEqual(len(result.freeze_evidence["losses"]), 1)
            self.assertEqual(attempts[0]["resume"]["resumed"], True)
            self.assertEqual(attempts[0]["freeze"]["pid"], result.pid)
            self.assertEqual(attempts[1]["freeze"]["pid"], result.pid)
            self.assertEqual(result.progress_evidence[0]["value"], "2")
            self.assertEqual(result.exit_code, -signal.SIGKILL)
            self.assertIsNone(process_stopped_state(result.pid))

    def test_freeze_attempt_budget_resumes_and_cleanup_never_credits(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            counter = root / "counter"
            child = root / "child.py"
            child.write_text(
                "import os, sys, time\n"
                "from pathlib import Path\n"
                "c = Path(sys.argv[1])\n"
                "for i in range(20):\n"
                "    tmp = c.with_name(c.name + '.tmp')\n"
                "    tmp.write_text(str(i + 1))\n"
                "    os.replace(tmp, c)\n"
                "    time.sleep(0.02)\n"
            )

            def probe(pid, started):
                try:
                    return {"path": str(counter), "value": counter.read_text().strip()}
                except OSError:
                    return None

            result = run_process(
                [sys.executable, str(child), str(counter)],
                root,
                os.environ.copy(),
                root / "out",
                root / "err",
                timeout_s=10,
                kill_after_activity_ms=0,
                freeze_probe=probe,
                freeze_verify=lambda sighting: None,
                freeze_max_attempts=3,
                kill_activity_timeout_s=5,
                activity_poll_s=0.005,
            )
            self.assertEqual(result.kill_trigger, "activity-freeze-lost")
            self.assertFalse(result.freeze_evidence["verified"])
            self.assertEqual(result.freeze_evidence["verification"], "performed")
            self.assertEqual(len(result.freeze_evidence["attempts"]), 3)
            self.assertEqual(len(result.freeze_evidence["losses"]), 3)
            self.assertTrue(all(
                item["resume"]["resumed"] for item in result.freeze_evidence["attempts"]
            ))
            self.assertEqual(result.exit_code, -signal.SIGKILL)
            self.assertIsNone(process_stopped_state(result.pid))
            invoked = {
                "alive_at_kill": result.alive_at_kill,
                "killed": result.killed,
                "exit_code": result.exit_code,
                "process_id": result.pid,
                "kill_trigger": result.kill_trigger,
                "cancelled": result.cancelled,
                "progress_evidence": [{"kind": "macos-staged-clone", "path": "/tmp/x"}],
                "checkpoint_integrity": {"ok": True, "unchanged": True},
                "freeze": result.freeze_evidence,
                "termination": result.termination,
            }
            self.assertFalse(fault_landed(invoked), invoked)

    def test_verification_after_the_deadline_resumes_and_never_credits(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            counter = root / "counter"
            child = root / "child.py"
            child.write_text(
                "import os, sys, time\n"
                "from pathlib import Path\n"
                "c = Path(sys.argv[1])\n"
                "for i in range(200):\n"
                "    tmp = c.with_name(c.name + '.tmp')\n"
                "    tmp.write_text(str(i + 1))\n"
                "    os.replace(tmp, c)\n"
                "    time.sleep(0.01)\n"
            )

            def probe(pid, started):
                try:
                    return {"path": str(counter), "value": counter.read_text().strip()}
                except OSError:
                    return None

            def slow_verify(sighting):
                time.sleep(0.2)
                return {"kind": "test-checkpoint", "path": sighting["path"]}

            result = run_process(
                [sys.executable, str(child), str(counter)],
                root,
                os.environ.copy(),
                root / "out",
                root / "err",
                timeout_s=10,
                kill_after_activity_ms=0,
                freeze_probe=probe,
                freeze_verify=slow_verify,
                kill_activity_timeout_s=0.05,
                activity_poll_s=0.005,
            )
            self.assertEqual(result.kill_trigger, "activity-freeze-lost")
            self.assertFalse(result.freeze_evidence["verified"])
            self.assertEqual(result.freeze_evidence["verification"], "performed")
            self.assertEqual(len(result.freeze_evidence["attempts"]), 1)
            attempt = result.freeze_evidence["attempts"][0]
            self.assertEqual(attempt["deadline_remaining_s"], 0.0)
            self.assertTrue(attempt["resume"]["resumed"])
            self.assertIn("deadline", attempt["reason"])
            self.assertEqual(result.exit_code, -signal.SIGKILL)
            self.assertIsNone(process_stopped_state(result.pid))
            invoked = {
                "alive_at_kill": result.alive_at_kill,
                "killed": result.killed,
                "exit_code": result.exit_code,
                "process_id": result.pid,
                "kill_trigger": result.kill_trigger,
                "cancelled": result.cancelled,
                "progress_evidence": [{"kind": "macos-staged-clone", "path": "/tmp/x"}],
                "checkpoint_integrity": {"ok": True, "unchanged": True},
                "freeze": result.freeze_evidence,
                "termination": result.termination,
            }
            self.assertFalse(fault_landed(invoked), invoked)

    def test_verifier_receives_the_remaining_activity_deadline(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            counter = root / "counter"
            child = root / "child.py"
            child.write_text(
                "import os, sys, time\n"
                "from pathlib import Path\n"
                "c = Path(sys.argv[1])\n"
                "for i in range(20):\n"
                "    tmp = c.with_name(c.name + '.tmp')\n"
                "    tmp.write_text(str(i + 1))\n"
                "    os.replace(tmp, c)\n"
                "    time.sleep(0.02)\n"
            )
            seen = []

            def probe(pid, started):
                try:
                    return {"path": str(counter), "value": counter.read_text().strip()}
                except OSError:
                    return None

            def verify(sighting, deadline=None):
                seen.append(deadline)
                return {"kind": "test-checkpoint", "path": sighting["path"]}

            result = run_process(
                [sys.executable, str(child), str(counter)],
                root,
                os.environ.copy(),
                root / "out",
                root / "err",
                timeout_s=10,
                kill_after_activity_ms=0,
                freeze_probe=probe,
                freeze_verify=verify,
                kill_activity_timeout_s=5,
                activity_poll_s=0.005,
            )
            self.assertEqual(result.kill_trigger, "activity")
            self.assertTrue(seen)
            self.assertIsInstance(seen[0], float)
            self.assertGreater(seen[0], time.monotonic() - 5)

    def test_activity_delay_past_deadline_resumes_before_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            result = run_process(
                [sys.executable, "-c", "import time; time.sleep(10)"],
                root, os.environ.copy(), root / "out", root / "err",
                timeout_s=5, kill_after_activity_ms=1500,
                freeze_probe=lambda pid, started: {"path": "test"},
                freeze_verify=lambda sighting: sighting,
                kill_activity_timeout_s=0.5,
            )
            self.assertEqual(result.kill_trigger, "activity-freeze-lost")
            self.assertFalse(result.freeze_evidence["verified"])
            self.assertFalse(result.termination["frozen_at_kill"])
            self.assertEqual(result.exit_code, -signal.SIGKILL)

    def test_late_status_result_never_credits_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            seen_deadlines = []
            post_verify_checks = 0

            def verify(sighting, *, deadline):
                seen_deadlines.append(deadline)
                return sighting

            def stopped_state(pid, **kwargs):
                nonlocal post_verify_checks
                state = process_stopped_state(pid, **kwargs)
                if seen_deadlines:
                    post_verify_checks += 1
                    if post_verify_checks == 2:  # Final pre-signal status check.
                        time.sleep(max(0, seen_deadlines[0] - time.monotonic()) + 0.01)
                return state

            with patch("experiment.process.process_stopped_state", side_effect=stopped_state):
                result = run_process(
                    [sys.executable, "-c", "import time; time.sleep(10)"],
                    root, os.environ.copy(), root / "out", root / "err",
                    timeout_s=5, kill_after_activity_ms=0,
                    freeze_probe=lambda pid, started: {"path": "test"},
                    freeze_verify=verify, kill_activity_timeout_s=0.5,
                )
            self.assertEqual(post_verify_checks, 2)
            self.assertEqual(result.kill_trigger, "activity-freeze-lost")
            self.assertFalse(result.freeze_evidence["verified"])
            self.assertFalse(result.termination["frozen_at_kill"])

    def test_unobserved_freeze_is_recorded_as_not_performed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            result = run_process(
                [sys.executable, "-c", "import time; time.sleep(2)"],
                root,
                os.environ.copy(),
                root / "out",
                root / "err",
                timeout_s=10,
                kill_after_activity_ms=0,
                freeze_probe=lambda pid, started: None,
                freeze_verify=lambda sighting: {"kind": "never"},
                kill_activity_timeout_s=0.25,
                activity_poll_s=0.005,
            )
            self.assertEqual(result.kill_trigger, "activity-timeout")
            self.assertFalse(result.freeze_evidence["sighted"])
            self.assertFalse(result.freeze_evidence["verified"])
            self.assertEqual(result.freeze_evidence["verification"], "not-performed")
            self.assertEqual(result.freeze_evidence["probe_errors"], 0)
            self.assertEqual(result.freeze_evidence["attempts"], [])
            self.assertIsNone(process_stopped_state(result.pid))


class StagedSightingTests(unittest.TestCase):
    def test_sighting_is_metadata_only_and_finalize_hashes_the_frozen_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            target, marker, payload = _staging_state(Path(tmp))
            sighting = staged_clone_sighting([target], 0x12345, 0)
            self.assertIsNotNone(sighting)
            self.assertEqual(sighting["kind"], "macos-staged-clone-sighting")
            self.assertNotIn("staged_sha256", sighting)
            finalized = finalize_staged_checkpoint(sighting, roots=[target])
            self.assertIsNotNone(finalized)
            self.assertEqual(finalized["kind"], "macos-staged-clone")
            self.assertEqual(
                finalized["staged_sha256"], hashlib.sha256(b"clone-bytes").hexdigest()
            )
            self.assertTrue(verify_staged_checkpoint(finalized, roots=[target])["ok"])
            payload.write_bytes(b"changed")
            self.assertFalse(verify_staged_checkpoint(finalized, roots=[target])["ok"])

    def test_finalize_refuses_to_hash_past_the_activity_deadline(self):
        with tempfile.TemporaryDirectory() as tmp:
            target, marker, _payload = _staging_state(Path(tmp))
            sighting = staged_clone_sighting([target], 0x12345, 0)
            self.assertIsNotNone(sighting)
            self.assertIsNone(
                finalize_staged_checkpoint(
                    sighting,
                    roots=[target],
                    deadline=time.monotonic() - 1.0,
                )
            )

    def test_intent_only_record_is_not_a_staged_sighting(self):
        with tempfile.TemporaryDirectory() as tmp:
            target, marker, _ = _staging_state(Path(tmp), state="intent")
            self.assertIsNone(
                staged_clone_sighting([target], 0x12345, 0)
            )

    def test_staged_credit_requires_the_same_frozen_pid(self):
        confirmed = {
            "alive_at_kill": True,
            "killed": True,
            "exit_code": -signal.SIGKILL,
            "process_id": 1234,
            "kill_trigger": "activity",
            "cancelled": False,
            "progress_evidence": [{"kind": "macos-staged-clone", "path": "/tmp/x"}],
            "checkpoint_integrity": {"ok": True, "unchanged": True},
            "freeze": {"verified": True, "verification": "performed", "pid": 9999},
            "termination": {
                "confirmed": True,
                "natural_exit": False,
                "returncode": -signal.SIGKILL,
                "pid": 1234,
                "signal_sent": True,
                "group_extinct": True,
            },
        }
        self.assertFalse(fault_landed(confirmed))
        confirmed["freeze"]["pid"] = 1234
        self.assertTrue(fault_landed(confirmed))


class CargoFingerprintTests(unittest.TestCase):
    def _fake_cargo(self, root: Path) -> Path:
        binary = root / "fake-cargo"
        binary.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys\n"
            "assert os.environ.get('CARGO_LOG') == "
            f"{CARGO_FINGERPRINT_FILTER!r}, os.environ.get('CARGO_LOG')\n"
            "print(json.dumps({'reason': 'compiler-artifact', 'fresh': True, "
            "'target': {'name': 'app', 'kind': ['bin']}}))\n"
            "print(json.dumps({'reason': 'build-finished', 'success': True}))\n"
            "sys.stderr.write('fingerprint trace for ' + ' '.join(sys.argv[1:]) + '\\n')\n"
            "sys.stderr.flush()\n"
        )
        binary.chmod(0o700)
        return binary

    def test_symmetric_off_volume_fingerprint_stderr_keeps_json_stdout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            worktree = root / "wt-00"
            worktree.mkdir()
            binary = self._fake_cargo(root)
            fingerprint_root = root / "off-volume" / "cargo-fingerprint"
            logs = root / "logs"
            records = {}
            stdout_paths = set()
            for arm in ("a", "b"):
                cargo = CargoRunner(
                    _pins(),
                    str(binary),
                    root / "cargo-home",
                    logs,
                    offline=True,
                    jobs=1,
                    fingerprint_root=fingerprint_root / arm,
                )
                result = cargo.run(
                    4,
                    arm,
                    0,
                    "build",
                    worktree,
                    message_format="json-render-diagnostics",
                    log_label=f"measure-{arm}",
                )
                self.assertEqual(result["exit_code"], 0, result)
                self.assertEqual(result["cargo_messages"]["fresh_artifacts"], 1)
                self.assertEqual(result["cargo_messages"]["compiled_artifacts"], 0)
                record = result["cargo_fingerprint_log"]
                self.assertEqual(record["status"], "captured")
                path = Path(record["path"])
                self.assertTrue(path.is_file())
                self.assertTrue(str(path).startswith(str(fingerprint_root / arm)))
                self.assertEqual(
                    path.read_text(), f"fingerprint trace for {' '.join(result['argv'][1:])}\n"
                )
                self.assertEqual(record["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
                self.assertEqual(record["bytes"], path.stat().st_size)
                self.assertEqual(record["filter"], CARGO_FINGERPRINT_FILTER)
                self.assertEqual(result["cargo"]["stderr_path"], str(path))
                self.assertTrue(str(result["cargo"]["stdout_path"]).startswith(str(logs / arm)))
                stdout_paths.add(result["cargo"]["stdout_path"])
                records[arm] = record
            self.assertNotEqual(records["a"]["relative"], records["b"]["relative"])
            self.assertTrue(records["a"]["relative"].endswith("measure-a.stderr"))
            self.assertTrue(records["b"]["relative"].endswith("measure-b.stderr"))

    def test_fingerprint_root_uses_existing_artifact_sibling_and_rejects_same_device(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            measured = root / "measured"
            measured.mkdir()
            artifact = root / "evidence" / "artifact"
            context = {"root": str(measured)}
            with patch.dict(
                os.environ,
                {"FERUN_EXPERIMENT_ARTIFACT_ROOT": str(artifact)},
                clear=False,
            ), patch("experiment.report._device", return_value=7):
                resolved, reason = cargo_fingerprint_root(context)
                self.assertIsNone(resolved)
                self.assertIn("measured device", reason)
            with patch.dict(
                os.environ,
                {"FERUN_EXPERIMENT_ARTIFACT_ROOT": str(artifact)},
                clear=False,
            ), patch(
                "experiment.report._device",
                side_effect=lambda path: 7 if Path(path).name == "measured" else 8,
            ):
                resolved, reason = cargo_fingerprint_root(context)
                self.assertIsNone(reason)
                self.assertEqual(resolved, cargo_fingerprint_staging_root(artifact).resolve())
                self.assertFalse(resolved.is_relative_to(measured.resolve()))

    def test_report_bundle_copies_off_volume_cargo_logs_on_failure(self):
        from experiment.report import publish_failed_bundle

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            measured = root / "measured"
            measured.mkdir()
            artifact = root / "evidence" / "artifact"
            staging = cargo_fingerprint_staging_root(artifact)
            target = staging / "repeat-000" / "a" / "step-001.stderr"
            target.parent.mkdir(parents=True)
            target.write_text("real fingerprint stderr\n")
            calibration_log = staging / "repeat-000" / "b" / "fault-cargo-logs" / "b" / "warm.stdout"
            calibration_log.parent.mkdir(parents=True)
            calibration_log.write_text("calibration stdout\n")
            context = {"root": str(measured)}
            with patch(
                "experiment.report._device",
                side_effect=lambda path: 7 if Path(path).name == "measured" else 8,
            ):
                bundle = publish_failed_bundle(context, RuntimeError("stop"), artifact)
            copied = Path(bundle["root"]) / "cargo-fingerprint" / "repeat-000" / "a" / "step-001.stderr"
            self.assertEqual(copied.read_text(), "real fingerprint stderr\n")
            copied_calibration = Path(bundle["root"]) / "cargo-fingerprint" / calibration_log.relative_to(staging)
            self.assertEqual(copied_calibration.read_text(), "calibration stdout\n")


class FaultFixtureTests(unittest.TestCase):
    class FakeCargo:
        def __init__(self) -> None:
            self.calls = []

        def run(self, step_index, arm, index, command, worktree, **kwargs):
            self.calls.append((command, str(worktree), kwargs.get("log_label")))
            marker = worktree / "target" / "debug" / "warm-marker"
            marker.write_text("warm")
            return {
                "exit_code": 0,
                "argv": ["fake-cargo", command],
                "duration_ms": 1.0,
                "cargo_messages": {
                    "finished": {"success": True},
                    "artifacts": 1,
                    "fresh_artifacts": 0,
                    "compiled_artifacts": 1,
                },
            }

    def test_selection_uses_a_real_debug_deps_pair(self):
        run = Path("/experiment/fault-fixture/run")
        report = {
            "items": [
                {
                    "status": "planned",
                    "action": "dedupe-clone",
                    "path": str(run / "worktrees" / "wt-00" / "target" / "release" / "deps" / "x"),
                    "source": str(run / "worktrees" / "wt-01" / "target" / "release" / "deps" / "y"),
                },
                {
                    "status": "skipped",
                    "action": "dedupe-clone",
                    "path": str(run / "worktrees" / "wt-02" / "target" / "debug" / "deps" / "x"),
                    "source": str(run / "worktrees" / "wt-03" / "target" / "debug" / "deps" / "y"),
                },
                {
                    "status": "planned",
                    "action": "dedupe-clone",
                    "path": str(run / "worktrees" / "wt-02" / "target" / "debug" / "deps" / "x"),
                    "source": str(run / "worktrees" / "wt-04" / "target" / "debug" / "deps" / "y"),
                },
            ]
        }
        self.assertEqual(select_fault_fixture_worktrees(run, report), [2, 4])
        with self.assertRaises(Exception):
            select_fault_fixture_worktrees(run, {"items": []})

    def test_fixture_expands_to_all_candidates_when_the_warm_pair_loses_its_clone(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            measured = root / "measured"
            measured.mkdir()
            source = root / "snapshot-initial"
            for index in range(3):
                worktree = source / "worktrees" / f"wt-{index:02d}"
                (worktree / "target" / "debug" / "deps").mkdir(parents=True)
                (worktree / "target" / "debug" / "deps" / "lib.rlib").write_bytes(
                    b"artifact-%d" % index
                )
            cargo = self.FakeCargo()
            fixture = FaultFixture(measured, source_snapshot=source)
            calls = []

            def selector(candidate_run, candidate_roots):
                calls.append(len(candidate_roots))
                if len(calls) == 1:
                    return [0]
                raise ExperimentError("no pair survived the warm rebuild")

            state = fixture.ensure(cargo, 7, selector)
            self.assertEqual(calls, [3, 1])
            self.assertEqual(state["selected_worktrees"], [0, 1, 2])
            self.assertEqual(len(cargo.calls), 3)
            self.assertEqual(
                [path.parent.name for path in fixture.roots()],
                ["wt-00", "wt-01", "wt-02"],
            )
            self.assertTrue(fixture.restore()["structural_equal"])

    def test_fixture_uses_a_private_cargo_home_and_reclaims_owned_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            measured = root / "measured"
            measured.mkdir()
            source = root / "snapshot-initial"
            source_home = root / "measured-cargo-home"
            for index in range(2):
                worktree = source / "worktrees" / f"wt-{index:02d}"
                (worktree / "target" / "debug" / "deps").mkdir(parents=True)
                (worktree / "target" / "debug" / "deps" / "lib.rlib").write_bytes(
                    b"artifact-%d" % index
                )
            source_home.mkdir()
            (source_home / "config.toml").write_text("[net]\noffline = true\n")
            (source_home / "registry-marker").write_text("registry")
            cargo = self.FakeCargo()
            created = []

            def factory(home, logs):
                created.append((home, logs))
                return cargo

            fixture = FaultFixture(
                measured,
                source_snapshot=source,
                cargo_home_source=source_home,
                cargo_factory=factory,
            )
            state = fixture.ensure(cargo, 7, lambda run, roots: [0, 1])
            self.assertEqual(len(created), 1)
            self.assertEqual(created[0][0], fixture.base / "cargo-home")
            self.assertTrue((fixture.base / "cargo-home" / "registry-marker").is_file())
            self.assertEqual(
                state["cargo_home"]["isolated_from"], str(source_home)
            )
            self.assertIs(fixture.cargo, cargo)
            self.assertTrue(fixture.verify_warm()["ok"])
            reclaimed = fixture.reclaim()
            self.assertTrue(reclaimed["reclaimed"])
            self.assertFalse(fixture.base.exists())

    def test_fixture_setup_failure_reclaims_its_owned_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            measured = root / "measured"
            measured.mkdir()
            source = root / "snapshot-initial"
            (source / "worktrees" / "wt-00" / "target" / "debug" / "deps").mkdir(
                parents=True
            )
            fixture = FaultFixture(
                measured,
                source_snapshot=source,
                cargo_home_source=root / "missing-cargo-home",
                cargo_factory=lambda home, logs: object(),
            )
            with self.assertRaises(ExperimentError):
                fixture.ensure(self.FakeCargo(), 7, lambda run, roots: [0])
            self.assertFalse(fixture.base.exists())

    @unittest.skipUnless(os.name == "posix", "requires POSIX process groups")
    def test_fixture_retains_owned_tree_until_registered_child_stops(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "snapshot-initial"
            deps = source / "worktrees" / "wt-00" / "target" / "debug" / "deps"
            deps.mkdir(parents=True)
            registry = ProcessRegistry()
            cargo = self.FakeCargo()
            fixture = FaultFixture(root, source_snapshot=source, registry=registry)
            fixture.ensure(cargo, 7)
            residue = fixture.run / "owned-residue"
            residue.write_text("keep while shutdown is unproven")
            child = start_process(
                [sys.executable, "-c", "import time; time.sleep(10)"],
                fixture.run, os.environ.copy(), root / "out", root / "err",
            )
            registry.add(child)
            try:
                with self.assertRaisesRegex(ExperimentError, "shutdown unproven"):
                    fixture.restore()
                with self.assertRaisesRegex(ExperimentError, "shutdown unproven"):
                    fixture.reclaim()
                with self.assertRaisesRegex(ExperimentError, "retained fault calibration"):
                    reset_run({"root": root, "run": fixture.run, "snapshot": source})
                self.assertTrue(residue.is_file())
            finally:
                child.finish()
                registry.remove(child)
            self.assertTrue(fixture.reclaim()["reclaimed"])

    def test_fixture_warm_snapshot_restores_same_paths_and_never_measured(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            measured = root / "measured"
            measured.mkdir()
            source = root / "snapshot-initial"
            for index in range(3):
                worktree = source / "worktrees" / f"wt-{index:02d}"
                (worktree / "target" / "debug" / "deps").mkdir(parents=True)
                (worktree / "Cargo.toml").write_text("[package]\nname = 'unit'\n")
                (worktree / "target" / "debug" / "deps" / "lib.rlib").write_bytes(
                    b"artifact-%d" % index
                )
            cargo = self.FakeCargo()
            fixture = FaultFixture(measured, source_snapshot=source)
            selection = []

            def selector(candidate_run, candidate_roots):
                selection.extend(root.name for root in candidate_roots)
                return [1, 2]

            state = fixture.ensure(cargo, 7, selector)
            self.assertEqual(len(selection), 5)
            self.assertEqual(len(cargo.calls), 2)
            self.assertTrue(all(str(fixture.base) in call[1] for call in cargo.calls))
            self.assertFalse(any(str(source) in call[1] for call in cargo.calls))
            self.assertEqual(
                [path.name for path in fixture.roots()],
                ["target", "target"],
            )
            self.assertEqual(
                [path.parent.name for path in fixture.roots()],
                ["wt-01", "wt-02"],
            )
            self.assertFalse((fixture.run / "worktrees" / "wt-00").exists())
            self.assertTrue(all(str(fixture.base) in str(path) for path in fixture.roots()))
            marker = fixture.worktree(1) / "target" / "debug" / "warm-marker"
            self.assertEqual(marker.read_text(), "warm")
            warm_hash = structural_manifest(fixture.run)["entries_sha256"]
            self.assertEqual(state["warm_entries_sha256"], warm_hash)
            self.assertEqual(state["selected_worktrees"], [1, 2])

            # A killed attempt leaves residue; the next attempt is restored
            # from the same warm snapshot at the same stable paths.
            marker.unlink()
            (fixture.run / "residue").write_text("lost clone")
            restored = fixture.restore()
            self.assertTrue(restored["structural_equal"], restored)
            self.assertEqual(marker.read_text(), "warm")
            self.assertFalse((fixture.run / "residue").exists())
            self.assertEqual(
                structural_manifest(fixture.run)["entries_sha256"], warm_hash
            )
            self.assertFalse(
                any(str(path).startswith(str(measured / "worktrees")) for path in fixture.roots())
            )
            self.assertFalse((fixture.run / "worktrees" / "wt-00").exists())


if __name__ == "__main__":
    unittest.main()
