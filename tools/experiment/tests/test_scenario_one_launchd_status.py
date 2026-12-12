"""Inert status-only launchd proof regressions.

No Ferun install, seed, maintain, ``--apply``, mount, network, or launchctl
mutation is performed.  The production ``LAUNCHD_RUN_PY`` is extracted from
the scenario script and its ``launch_status`` boundary is replaced with an
in-process stub, so only the receipt/ownership/status/envelope logic runs.

The receipt fixture follows the actual PR4 ``e1106f8``
``ferun.install.receipt/v1`` schema: ``scheduler.files[0].contents/sha256``,
``launchd_argv`` and ``launchd_evidence.stdout_log/stderr_log``.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import plistlib
import shlex
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "tools" / "experiment" / "scripts" / "scenario-one-apfs.sh"
MARKER = 'LAUNCHD_RUN_PY="$(cat <<\'PY\'\n'
PRODUCT = ROOT / "tools" / "experiment" / "tests" / "fixtures" / "hosted-raw" / "product"
RUNNER_PREFIX = "/Users/runner/work/_temp/scenario-one/ferun-members"


def _trust_code() -> str:
    text = SCRIPT.with_name("launchd-evidence.sh").read_text(encoding="utf-8")
    marker = 'LAUNCHD_TRUST_PY="$(cat <<\'PY\'\n'
    return text.split(marker, 1)[1].split('\nPY\n)"', 1)[0]


def _module() -> dict:
    text = SCRIPT.read_text(encoding="utf-8")
    start = text.index(MARKER) + len(MARKER)
    end = text.index('\nPY\n)"', start)
    body = text[start:end].split(
        "\ntry:\n    mode, service, *args = sys.argv[1:]", 1
    )[0]
    module = {"__name__": "launchd-status-only"}
    exec(compile(_trust_code() + "\n" + body, "LAUNCHD_RUN_PY", "exec"), module)
    return module


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class LaunchdStatusOnlyProofTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve()
        self.module = _module()
        self.uid = os.getuid()
        self.nonce = "0123456789abcdef0123456789abcdef"
        self.label = f"io.github.ferun.maintenance.{self.nonce}"
        self.service = f"gui/{self.uid}/{self.label}"
        self.state = self.root / "state"
        self.state.mkdir()
        os.chmod(self.state, 0o700)
        self.worktree = self.root / "wt"
        self.worktree.mkdir()
        self.target = self.worktree / "target"
        self.target.mkdir()
        self.audit = self.target / "audit.json"
        self.sidecar = self.target / "audit.maintenance.jsonl"
        self.stdout = self.state / f"{self.label}.stdout.log"
        self.stderr = self.state / f"{self.label}.stderr.log"
        self.definition = self.root / "io.github.ferun.maintenance.plist"
        self.receipt = self.state / "install-receipt.json"
        self.ferun = self.root / "bin" / "ferun"
        self.inputs = self.root / "inputs.json"
        self.inputs.write_text("{}", encoding="utf-8")
        self.argv = [str(self.ferun), "maintain", "--inputs", str(self.inputs)]
        self.prefix = b'{"schema":"prior"}\n'
        self.stdout.write_bytes(self.prefix)
        self.stderr.write_bytes(b"")
        os.chmod(self.stdout, 0o600)
        os.chmod(self.stderr, 0o600)
        self._write_definition(self._plist_document())
        self._write_receipt()
        self.envelope = {
            "schema": "ferun.maintenance/v1",
            "targets": [{
                "worktree": str(self.worktree),
                "target": str(self.target),
                "gc": {
                    "schema": "ferun.report/v1", "schema_version": 1,
                    "command": "gc", "mode": "apply", "status": "applied",
                    "complete": True, "roots": [os.path.realpath(self.target)],
                    "audit_path": str(self.audit),
                },
                "dedupe": {
                    "schema": "ferun.report/v1", "schema_version": 1,
                    "command": "dedupe", "mode": "apply", "status": "refused",
                    "complete": False, "roots": [os.path.realpath(self.target)],
                    "refusal": "modern-layout",
                },
                "outcomes": [
                    {"operation": "gc", "outcome": "executed"},
                    {"operation": "dedupe", "outcome": "refused-no-change",
                     "evidence_path": str(self.sidecar),
                     "refusal": "modern-layout", "zero_change": True},
                ],
            }],
        }

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _plist_document(self) -> dict:
        return {
            "Label": self.label,
            "ProgramArguments": self.argv,
            "EnvironmentVariables": {},
            "StandardOutPath": str(self.stdout),
            "StandardErrorPath": str(self.stderr),
            "StartInterval": 3600,
        }

    def _write_definition(self, document: dict) -> None:
        data = plistlib.dumps(document, fmt=plistlib.FMT_XML, sort_keys=True)
        self.definition.write_bytes(data)
        os.chmod(self.definition, 0o600)
        self.definition_bytes = data

    def _write_receipt(self) -> None:
        stdout_stat = os.lstat(self.stdout)
        stderr_stat = os.lstat(self.stderr)
        data = self.definition_bytes
        document = {
            "schema": "ferun.install.receipt/v1",
            "pending": False,
            "inputs": str(self.inputs),
            "ferun_executable": str(self.ferun),
            "cargo": "/bin/true",
            "no_local_reuse": True,
            "platform": "launchd",
            "argv": self.argv,
            "scheduler": {
                "platform": "launchd",
                "definition_dir": str(self.root),
                "registered": True,
                "files": [{
                    "path": str(self.definition),
                    "sha256": _sha(data),
                    "contents": list(data),
                    "launchd_nonce": self.nonce,
                    "launchd_argv": self.argv,
                    "launchd_evidence": {
                        "service_target": self.service,
                        "environment": [],
                        "stdout_path": str(self.stdout),
                        "stderr_path": str(self.stderr),
                        "stdout_log": {
                            "path": str(self.stdout),
                            "device": stdout_stat.st_dev,
                            "inode": stdout_stat.st_ino,
                            "mode": stdout_stat.st_mode,
                        },
                        "stderr_log": {
                            "path": str(self.stderr),
                            "device": stderr_stat.st_dev,
                            "inode": stderr_stat.st_ino,
                            "mode": stderr_stat.st_mode,
                        },
                    },
                }],
            },
        }
        self.receipt.write_text(json.dumps(document), encoding="utf-8")
        self.receipt.chmod(0o600)

    def _reset_logs(self) -> None:
        # Truncate in place so the receipt-bound inode/mode stay valid.
        with self.stdout.open("r+b") as stream:
            stream.truncate(0)
            stream.write(self.prefix)
        with self.stderr.open("r+b") as stream:
            stream.truncate(0)
        for path in (self.audit, self.sidecar):
            if path.exists():
                path.unlink()

    def _sidecar_row(self) -> bytes:
        return (json.dumps({
            "schema": "ferun.maintenance.evidence/v1", "schema_version": 1,
            "kind": "refused-no-change", "operation": "dedupe",
            "worktree": str(self.worktree), "target": str(self.target),
            "refusal": "modern-layout", "zero_change": True,
        }, sort_keys=True) + "\n").encode()

    def _run(self, launch, wait: int = 5, anchor: int | None = None) -> dict:
        self.module["launch_status"] = launch
        with contextlib.redirect_stdout(io.StringIO()):
            self.module["run"](
                self.service, "0", str(self.state), str(self.stdout),
                str(self.stderr), wait, 0, 0, 0, str(self.receipt),
                str(self.definition), str(self.inputs), str(self.audit),
                str(self.sidecar), str(self.worktree), str(self.target),
                str(anchor if anchor is not None else time.monotonic_ns()),
            )
        return json.loads((self.state / "maintenance-0.appended.json").read_text())

    def test_one_fresh_valid_envelope_is_accepted(self) -> None:
        self._reset_logs()

        def launch(args, timeout):
            if args[:1] == ["kickstart"]:
                self.audit.write_text("{}\n", encoding="utf-8")
                self.sidecar.write_bytes(self._sidecar_row())
                with self.stdout.open("ab") as stream:
                    stream.write((
                        json.dumps(self.envelope, sort_keys=True) + "\n"
                    ).encode())
            return 0

        proof = self._run(launch)
        self.assertEqual(proof["targets"][0]["worktree"], str(self.worktree))
        self.assertEqual(proof["targets"][0]["target"], str(self.target))

    def test_default_summary_is_accepted_and_appends_the_full_report(self) -> None:
        self._reset_logs()
        reports = self.state / "maintenance-reports"
        reports.mkdir()
        report_name = (
            "maintenance-0000000000000000001-"
            "0123456789abcdef0123456789abcdef.json"
        )
        (reports / report_name).write_bytes(
            (json.dumps(self.envelope, sort_keys=True) + "\n").encode()
        )

        def launch(args, timeout):
            if args[:1] == ["kickstart"]:
                self.audit.write_text("{}\n", encoding="utf-8")
                self.sidecar.write_bytes(self._sidecar_row())
                summary = {
                    "schema": "ferun.maintenance.summary/v1",
                    "status": "refused",
                    "targets": 1,
                    "executed": 1,
                    "refused": 0,
                    "refused_no_change": 1,
                    "report": report_name,
                    "report_relative": True,
                }
                with self.stdout.open("ab") as stream:
                    stream.write((json.dumps(summary, sort_keys=True) + "\n").encode())
            return 0

        proof = self._run(launch)
        # The appended evidence always carries the complete envelope, never only
        # the summary.
        self.assertEqual(proof["schema"], "ferun.maintenance/v1")
        self.assertEqual(proof["targets"][0]["target"], str(self.target))
        self.assertEqual(proof["targets"][0]["worktree"], str(self.worktree))

    def test_rotated_log_is_rejected(self) -> None:
        self._reset_logs()

        def launch(args, timeout):
            if args[:1] == ["kickstart"]:
                self.audit.write_text("{}\n", encoding="utf-8")
                self.sidecar.write_bytes(self._sidecar_row())
                replacement = self.stdout.with_suffix(".new")
                replacement.write_bytes(
                    self.prefix
                    + (json.dumps(self.envelope, sort_keys=True) + "\n").encode()
                )
                os.chmod(replacement, 0o600)
                os.replace(replacement, self.stdout)
            return 0

        with self.assertRaises(ValueError) as caught:
            self._run(launch)
        self.assertIn("differs from the receipt", str(caught.exception))

    def test_partial_envelope_is_not_completion(self) -> None:
        self._reset_logs()

        def launch(args, timeout):
            if args[:1] == ["kickstart"]:
                with self.stdout.open("ab") as stream:
                    stream.write(b'{"schema":"ferun.maintenance/v1"')
            return 0

        with self.assertRaises(ValueError) as caught:
            self._run(launch, wait=1)
        self.assertIn("deadline", str(caught.exception))

    def test_two_envelopes_are_rejected(self) -> None:
        self._reset_logs()

        def launch(args, timeout):
            if args[:1] == ["kickstart"]:
                self.audit.write_text("{}\n", encoding="utf-8")
                self.sidecar.write_bytes(self._sidecar_row())
                row = (json.dumps(self.envelope, sort_keys=True) + "\n").encode()
                with self.stdout.open("ab") as stream:
                    stream.write(row + row)
            return 0

        with self.assertRaises(ValueError) as caught:
            self._run(launch)
        self.assertIn("more than one", str(caught.exception))

    def test_preexisting_proof_sidecar_blocks_before_kickstart(self) -> None:
        self._reset_logs()
        self.sidecar.write_bytes(self._sidecar_row())
        calls = []

        def launch(args, timeout):
            calls.append(args)
            return 0

        with self.assertRaises(ValueError) as caught:
            self._run(launch)
        self.assertIn("already exists", str(caught.exception))
        self.assertEqual(calls, [])

    def test_receipt_requires_exact_gui_uid_and_plist_label(self) -> None:
        self._reset_logs()
        self._write_definition({**self._plist_document(),
                                "Label": "io.github.ferun.maintenance." + "b" * 32})
        self._write_receipt()
        with self.assertRaises(ValueError) as caught:
            self.module["receipt_ownership"](
                str(self.receipt), str(self.definition), str(self.inputs),
                self.service, str(self.stdout), str(self.stderr),
            )
        self.assertIn("Label differs", str(caught.exception))

        self._write_definition(self._plist_document())
        wrong = f"gui/{self.uid + 1}/{self.label}"
        document = json.loads(self.receipt.read_text(encoding="utf-8"))
        document["scheduler"]["files"][0]["launchd_evidence"]["service_target"] = wrong
        self.receipt.write_text(json.dumps(document), encoding="utf-8")
        with self.assertRaises(ValueError) as caught:
            self.module["receipt_ownership"](
                str(self.receipt), str(self.definition), str(self.inputs),
                wrong, str(self.stdout), str(self.stderr),
            )
        self.assertIn("exact GUI UID", str(caught.exception))

    def test_definition_bytes_must_match_receipt_contents(self) -> None:
        self._reset_logs()
        self._write_definition(self._plist_document())
        self.definition.write_bytes(self.definition_bytes + b"\n")
        os.chmod(self.definition, 0o600)
        with self.assertRaises(ValueError) as caught:
            self.module["receipt_ownership"](
                str(self.receipt), str(self.definition), str(self.inputs),
                self.service, str(self.stdout), str(self.stderr),
            )
        self.assertIn("size differs", str(caught.exception))

    def test_receipt_rejects_non_hourly_or_extra_trigger(self) -> None:
        self._reset_logs()
        for document, expected in (
            ({**self._plist_document(), "StartInterval": 60}, "StartInterval=3600"),
            ({**self._plist_document(), "RunAtLoad": True}, "extra automatic trigger"),
        ):
            with self.subTest(document=document):
                self._write_definition(document)
                self._write_receipt()
                with self.assertRaises(ValueError) as caught:
                    self.module["receipt_ownership"](
                        str(self.receipt), str(self.definition), str(self.inputs),
                        self.service, str(self.stdout), str(self.stderr),
                    )
                self.assertIn(expected, str(caught.exception))

    def test_log_identity_must_match_receipt(self) -> None:
        self._reset_logs()
        replacement = self.stdout.with_suffix(".replacement")
        replacement.write_bytes(self.stdout.read_bytes())
        os.chmod(replacement, 0o600)
        os.replace(replacement, self.stdout)
        with self.assertRaises(ValueError) as caught:
            self.module["receipt_ownership"](
                str(self.receipt), str(self.definition), str(self.inputs),
                self.service, str(self.stdout), str(self.stderr),
            )
        self.assertIn("differs from the receipt", str(caught.exception))

    def test_receipt_must_be_private_and_not_aliased(self) -> None:
        calls = []
        launch = lambda args, timeout: calls.append(args) or 0
        original = self.receipt.with_name("original-receipt.json")
        self.receipt.rename(original)
        self.receipt.symlink_to(original)
        with self.assertRaises(ValueError):
            self._run(launch)
        self.assertEqual(calls, [])
        self.receipt.unlink()
        self.receipt.hardlink_to(original)
        with self.assertRaises(ValueError):
            self._run(launch)
        self.assertEqual(calls, [])
        original.unlink()
        self.receipt.chmod(0o644)
        with self.assertRaises(ValueError):
            self._run(launch)
        self.assertEqual(calls, [])

    def test_both_receipt_bound_logs_must_exist_before_probing(self) -> None:
        for log in (self.stdout, self.stderr):
            with self.subTest(log=log):
                calls = []
                saved = log.with_name("saved")
                log.rename(saved)
                try:
                    with self.assertRaisesRegex(ValueError, "scheduler log.*missing"):
                        self._run(lambda args, timeout: calls.append(args) or 0)
                    self.assertEqual(calls, [])
                finally:
                    saved.rename(log)

    def test_hourly_deadline_bounds_each_probe_and_kickstart(self) -> None:
        limit = 3600 * 1_000_000_000
        domain = ["print", f"gui/{self.uid}"]
        target = ["print", self.service]
        for completed, expected in ((domain, [domain]), (target, [domain, target])):
            with self.subTest(crossing=completed):
                now = limit
                calls = []
                self.module["time"] = SimpleNamespace(
                    time=lambda: 1000.0, monotonic=lambda: now / 1e9,
                    monotonic_ns=lambda: now,
                )

                def launch(args, timeout):
                    nonlocal now
                    calls.append(args)
                    if args == completed:
                        now = limit + 1_000_000_000
                    self.assertLessEqual(timeout, 1.0, args)
                    return 0

                with self.assertRaisesRegex(ValueError, "exclusive kickstart window"):
                    self._run(launch, anchor=1_000_000_000)
                self.assertEqual(calls, expected)

    def test_cannot_publish_success_if_stderr_observation_crosses_hour(self) -> None:
        limit = 3600 * 1_000_000_000
        now = limit
        self.module["time"] = SimpleNamespace(
            time=lambda: 1000.0, monotonic=lambda: now / 1e9,
            monotonic_ns=lambda: now,
        )
        snapshot = self.module["log_snapshot"]

        def observed(path, *args):
            nonlocal now
            if path == str(self.stderr) and self.sidecar.exists():
                now = limit + 1_000_000_000
            return snapshot(path, *args)

        self.module["log_snapshot"] = observed

        def launch(args, timeout):
            if args[0] == "kickstart":
                self.audit.write_text("{}\n", encoding="utf-8")
                self.sidecar.write_bytes(self._sidecar_row())
                with self.stdout.open("ab") as stream:
                    stream.write((json.dumps(self.envelope) + "\n").encode())
            return 0

        with self.assertRaisesRegex(ValueError, "exclusive kickstart window"):
            self._run(launch, anchor=1_000_000_000)

    def test_exclusive_window_rejects_stale_or_unknown_anchor(self) -> None:
        self._reset_logs()
        calls = []

        def launch(args, timeout):
            calls.append(args)
            return 0

        stale = time.monotonic_ns() - 3600 * 1_000_000_000 - 1
        with self.assertRaises(ValueError) as caught:
            self._run(launch, anchor=stale)
        self.assertIn("exclusive kickstart window", str(caught.exception))
        self.assertEqual(calls, [])

        with self.assertRaises(ValueError) as caught:
            self._run(launch, anchor=0)
        self.assertIn("anchor is unknown", str(caught.exception))
        self.assertEqual(calls, [])

    def test_authentic_old_envelope_and_sidecar(self) -> None:
        runner = Path(os.path.realpath(self.root)) / "runner"
        worktree = runner / "apfs" / "leptos" / "wt-0"
        target = worktree / "target"
        target.mkdir(parents=True)
        audit = runner / "maintenance" / "audit-0.json"
        audit.parent.mkdir(parents=True)
        audit.write_bytes(b"")
        sidecar = Path(str(audit) + ".maintenance.jsonl")
        envelope = (PRODUCT / "raw" / "product.maintenance_envelope.stdout").read_bytes()
        sidecar_bytes = (PRODUCT / "raw" / "product.maintenance_sidecar.stdout").read_bytes()
        envelope = envelope.replace(RUNNER_PREFIX.encode(), str(runner).encode())
        sidecar_bytes = sidecar_bytes.replace(RUNNER_PREFIX.encode(), str(runner).encode())
        sidecar.write_bytes(sidecar_bytes)
        # The older baseline binary writes the complete envelope to stdout; the
        # parser must keep accepting that shape.
        proof = self.module["validate_envelope"](
            envelope, str(worktree), str(target), str(audit), str(sidecar)
        )
        self.assertIsNotNone(proof)
        self.assertEqual(proof["envelope_target"], str(target))
        self.assertIsNone(proof["summary"])
        self.assertEqual(proof["envelope_bytes"], envelope)

    def test_default_summary_binds_the_private_report(self) -> None:
        runner = Path(os.path.realpath(self.root)) / "runner"
        worktree = runner / "apfs" / "leptos" / "wt-0"
        target = worktree / "target"
        target.mkdir(parents=True)
        audit = runner / "maintenance" / "audit-0.json"
        audit.parent.mkdir(parents=True)
        audit.write_bytes(b"")
        sidecar = Path(str(audit) + ".maintenance.jsonl")
        envelope = (PRODUCT / "raw" / "product.maintenance_envelope.stdout").read_bytes()
        sidecar_bytes = (PRODUCT / "raw" / "product.maintenance_sidecar.stdout").read_bytes()
        envelope = envelope.replace(RUNNER_PREFIX.encode(), str(runner).encode())
        sidecar_bytes = sidecar_bytes.replace(RUNNER_PREFIX.encode(), str(runner).encode())
        sidecar.write_bytes(sidecar_bytes)
        # The verified receipt's actual Support directory is distinct from the
        # raw-artifact logs dir; the report is read from the former only.
        support = self.root / "home" / "Library" / "Application Support" / "ferun"
        reports = support / "maintenance-reports"
        reports.mkdir(parents=True)
        report_name = "maintenance-0000000000000000001-0123456789abcdef0123456789abcdef.json"
        (reports / report_name).write_bytes(envelope)
        summary = {
            "schema": "ferun.maintenance.summary/v1",
            "status": "refused",
            "targets": 1,
            "executed": 1,
            "refused": 0,
            "refused_no_change": 1,
            "report": report_name,
            "report_relative": True,
        }
        fresh = (json.dumps(summary, sort_keys=True) + "\n").encode()
        # Reuse the base fixture's raw-artifact logs dir so the old complete-
        # envelope shape can still be accepted there, but never the summary's
        # report. The artifact dir has no maintenance-reports copy, so the new
        # summary must fail closed against only that dir.
        logs = self.state
        wrong_support = self.root / "wrong Support" / "ferun"
        (wrong_support / "maintenance-reports").mkdir(parents=True)
        with self.assertRaisesRegex(ValueError, "not a regular file|verified report directory"):
            self.module["validate_envelope"](
                fresh, str(worktree), str(target), str(audit), str(sidecar), str(logs),
                state_dir=str(wrong_support),
            )
        # A report-shaped copy that exists only under the artifact dir is not a
        # source for a summary that names it from the verified Support dir.
        artifact_reports = logs / "maintenance-reports"
        artifact_reports.mkdir()
        (artifact_reports / report_name).write_bytes(b'{"schema":"forged"}')
        with self.assertRaisesRegex(ValueError, "not a regular file|verified report directory"):
            self.module["validate_envelope"](
                fresh, str(worktree), str(target), str(audit), str(sidecar), str(logs),
                state_dir=str(wrong_support),
            )

        proof = self.module["validate_envelope"](
            fresh, str(worktree), str(target), str(audit), str(sidecar), str(runner),
            state_dir=str(support),
        )
        self.assertIsNotNone(proof)
        self.assertEqual(proof["summary"], summary)
        self.assertEqual(proof["envelope_bytes"], envelope)
        self.assertEqual(proof["summary_bytes"], len(fresh))

        absolute = dict(summary, report=str(reports / report_name), report_relative=False)
        proof = self.module["validate_envelope"](
            (json.dumps(absolute, sort_keys=True) + "\n").encode(),
            str(worktree), str(target), str(audit), str(sidecar), str(runner),
            state_dir=str(support),
        )
        self.assertEqual(proof["envelope_bytes"], envelope)

        # A summary that lies about its own status fails closed.
        lying = dict(summary, status="ok")
        with self.assertRaisesRegex(ValueError, "status does not match"):
            self.module["validate_envelope"](
                (json.dumps(lying, sort_keys=True) + "\n").encode(),
                str(worktree), str(target), str(audit), str(sidecar), str(runner),
                state_dir=str(support),
            )
        # An escaping relative report name fails closed.
        escaping = dict(summary, report="../audit-0.json")
        with self.assertRaisesRegex(ValueError, "escapes|verified report directory"):
            self.module["validate_envelope"](
                (json.dumps(escaping, sort_keys=True) + "\n").encode(),
                str(worktree), str(target), str(audit), str(sidecar), str(runner),
                state_dir=str(support),
            )
        # An absolute report outside the verified report directory fails closed.
        outside = dict(summary, report=str(audit), report_relative=False)
        with self.assertRaisesRegex(ValueError, "verified report directory"):
            self.module["validate_envelope"](
                (json.dumps(outside, sort_keys=True) + "\n").encode(),
                str(worktree), str(target), str(audit), str(sidecar), str(runner),
                state_dir=str(support),
            )
        # An oversized summary fails closed.
        padded = dict(summary, padding="x" * 2000)
        with self.assertRaisesRegex(ValueError, "budget"):
            self.module["validate_envelope"](
                (json.dumps(padded, sort_keys=True) + "\n").encode(),
                str(worktree), str(target), str(audit), str(sidecar), str(runner),
                state_dir=str(support),
            )

    def test_verified_state_dir_comes_from_the_receipt_bound_log(self) -> None:
        self._reset_logs()
        owned = self.module["receipt_ownership"](
            str(self.receipt), str(self.definition), str(self.inputs),
            self.service, str(self.stdout), str(self.stderr),
        )
        self.assertEqual(
            owned["state_dir"], os.path.realpath(str(self.state))
        )


class FormalUninstallAbsenceTests(unittest.TestCase):
    """The formal EXIT absence proof is domain rc0 + exact target rc113."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve()
        text = SCRIPT.read_text(encoding="utf-8")
        start = text.index("ferun_uninstall() {")
        marker = "<<'PY'\n"
        start = text.index(marker, start) + len(marker)
        end = text.index("\nPY\n", start)
        self.body = text[start:end]
        self.uid = os.getuid()
        self.label = "io.github.ferun.maintenance." + "a" * 32
        self.service = f"gui/{self.uid}/{self.label}"
        self.stub = self.root / "launchctl-stub.py"
        self.stub.write_text(
            "#!/usr/bin/env python3\n"
            "import os, sys\n"
            "rc = 127\n"
            "if len(sys.argv) >= 3 and sys.argv[1] == 'print':\n"
            "    if sys.argv[2] == os.environ['STUB_DOMAIN']:\n"
            "        rc = int(os.environ['STUB_DOMAIN_RC'])\n"
            "    elif sys.argv[2] == os.environ['STUB_TARGET']:\n"
            "        rc = int(os.environ['STUB_TARGET_RC'])\n"
            "sys.exit(rc)\n",
            encoding="utf-8",
        )
        os.chmod(self.stub, 0o755)
        self.home = self.root / "home"
        (self.home / "Library" / "Application Support" / "ferun").mkdir(parents=True)
        (self.home / "Library" / "LaunchAgents").mkdir(parents=True)
        self.cargo_home = self.home / ".cargo"
        self.cargo_home.mkdir()
        self.out = self.root / "uninstall.json"
        self.report = self.root / "uninstall.stdout.json"
        self.raw = (ROOT / "tools/experiment/tests/fixtures/hosted-raw/formal-47956854960"
                    / "raw/uninstall.stdout.json").read_bytes()
        self.report.write_bytes(self.raw)
        self.report.chmod(0o600)
        self.stderr = self.root / "uninstall.stderr.log"
        self.stderr.write_bytes(b"")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _run(self, domain_rc: int, target_rc: int, *, known: bool = True,
             product_rc: int = 0) -> tuple[int, dict]:
        state = self.home / "Library" / "Application Support" / "ferun"
        code = _trust_code() + "\n" + self.body.replace('"/bin/launchctl"', repr(str(self.stub)))
        argv = [
            sys.executable, "-c", code,
            str(self.out), str(self.report), str(self.stderr), str(product_rc),
            str(self.root / "hook"), str(self.cargo_home / "config.toml"),
            str(state / "install-receipt.json"),
            str(self.home / "Library" / "LaunchAgents" / "io.github.ferun.maintenance.plist"),
            self.service if known else "",
            str(state / (self.label + ".stdout.log")) if known else "",
            str(state / (self.label + ".stderr.log")) if known else "",
            str(self.home), str(self.cargo_home),
        ]
        env = dict(
            os.environ,
            HOME=str(self.home),
            STUB_DOMAIN=f"gui/{self.uid}",
            STUB_DOMAIN_RC=str(domain_rc),
            STUB_TARGET=self.service,
            STUB_TARGET_RC=str(target_rc),
        )
        completed = subprocess.run(argv, text=True, capture_output=True, env=env)
        payload = json.loads(self.out.read_text()) if self.out.exists() else {}
        return completed.returncode, payload

    def _recovery_report(self) -> dict:
        # Relocate only the modeled run paths in the genuine successful report.
        report = json.loads(self.raw)
        state = self.home / "Library" / "Application Support" / "ferun"
        agents = self.home / "Library" / "LaunchAgents"
        report.update(receipt=str(state / "install-receipt.json"), recovered_pending=True)
        report["scheduler"].update(
            service_target=self.service, definition_dir=str(agents),
            files=[str(agents / "io.github.ferun.maintenance.plist")],
            stdout_path=str(state / (self.label + ".stdout.log")),
            stderr_path=str(state / (self.label + ".stderr.log")),
        )
        return report

    def test_early_verification_failure_recovers_exact_uninstalled_target(self) -> None:
        report = self._recovery_report()
        self.report.write_text(json.dumps(report), encoding="utf-8")
        for target_rc, expected in ((113, "absent"), (5, "unknown"), (0, "present")):
            with self.subTest(target_rc=target_rc):
                rc, payload = self._run(0, target_rc, known=False)
                self.assertEqual(payload["launchd_absence"]["status"], expected, payload)
                self.assertEqual(rc, 0 if expected == "absent" else 3, payload)
        Path(report["scheduler"]["stderr_path"]).touch()
        rc, payload = self._run(0, 113, known=False)
        self.assertEqual(rc, 3, payload)
        self.assertFalse(payload["verified_absent"]["owned_stderr"], payload)

    def test_missing_or_untrusted_recovery_target_keeps_cleanup_unproven(self) -> None:
        for reason in ("no-op", "wrong receipt", "wrong log", "nonzero", "symlink"):
            with self.subTest(reason=reason):
                report = self._recovery_report()
                if reason == "no-op":
                    report.update(removed=False, scheduler=None)
                elif reason == "wrong receipt":
                    report["receipt"] += ".other"
                elif reason == "wrong log":
                    report["scheduler"]["stdout_path"] += ".other"
                self.report.write_text(json.dumps(report), encoding="utf-8")
                if reason == "symlink":
                    other = self.report.with_suffix(".other")
                    self.report.rename(other)
                    self.report.symlink_to(other)
                rc, payload = self._run(0, 113, known=False, product_rc=int(reason == "nonzero"))
                self.assertEqual(rc, 3, payload)
                self.assertFalse(payload["verified_absent"]["launchd_job"], payload)

    def test_confirmed_domain_and_exact_113_is_absence(self) -> None:
        rc, payload = self._run(0, 113)
        self.assertEqual(rc, 0, payload)
        self.assertEqual(payload["launchd_absence"]["status"], "absent")
        self.assertTrue(payload["verified_absent"]["launchd_job"])

    def test_present_and_unknown_statuses_are_not_absence(self) -> None:
        for domain_rc, target_rc, status in (
            (0, 0, "present"),
            (0, 5, "unknown"),
            (2, 113, "unknown"),
        ):
            with self.subTest(domain_rc=domain_rc, target_rc=target_rc):
                rc, payload = self._run(domain_rc, target_rc)
                self.assertEqual(rc, 3, payload)
                self.assertEqual(payload["launchd_absence"]["status"], status)
                self.assertFalse(payload["verified_absent"]["launchd_job"])
                self.assertTrue(payload["errors"])


class MaintenanceInputDeadlineTests(unittest.TestCase):
    def test_expired_window_leaves_installed_inputs_unchanged(self) -> None:
        script = SCRIPT.read_text(encoding="utf-8")
        functions = []
        for name in ("exclusive_kickstart_window_ok", "write_maintenance_inputs"):
            start = script.index(f"\n{name}() {{")
            end = script.index("\n}\n\n", start)
            functions.append(script[start:end + 2])
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            inputs = root / "inputs.json"
            inputs.write_text("original")
            body = "\n".join([
                "set -euo pipefail", *functions, "INSTALL_ACTIVE=1",
                'JOB_INSTALL_MONOTONIC_NS=""', "STOCK_CARGO=/bin/true",
                f"PYTHON={shlex.quote(sys.executable)}", f"MAINTENANCE_INPUTS={shlex.quote(str(inputs))}",
                "block() { exit 3; }",
                f"write_maintenance_inputs /work /target {shlex.quote(str(root / 'audit.json'))}",
            ])
            completed = subprocess.run(["bash", "-c", body], text=True, capture_output=True)
            self.assertEqual(inputs.read_text(), "original")
            self.assertEqual(completed.returncode, 3, completed.stderr)


if __name__ == "__main__":
    unittest.main()
