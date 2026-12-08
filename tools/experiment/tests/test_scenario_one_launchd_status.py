"""Inert status-only launchd proof regressions.

No Ferun install, seed, maintain, ``--apply``, mount, network, or launchctl
mutation is performed.  The production ``LAUNCHD_RUN_PY`` is extracted from
the scenario script and its ``launch_status`` boundary is replaced with an
in-process stub, so only the receipt/ownership/status/envelope logic runs.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import plistlib
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "tools" / "experiment" / "scripts" / "scenario-one-apfs.sh"
MARKER = 'LAUNCHD_RUN_PY="$(cat <<\'PY\'\n'


def _module() -> dict:
    text = SCRIPT.read_text(encoding="utf-8")
    start = text.index(MARKER) + len(MARKER)
    end = text.index('\nPY\n)"', start)
    body = text[start:end].split(
        "\ntry:\n    mode, service, *args = sys.argv[1:]", 1
    )[0]
    module = {"__name__": "launchd-status-only"}
    exec(compile(body, "LAUNCHD_RUN_PY", "exec"), module)
    return module


class LaunchdStatusOnlyProofTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.module = _module()
        self.uid = os.getuid()
        self.nonce = "0123456789abcdef0123456789abcdef"
        self.label = f"io.github.ferun.maintenance.{self.nonce}"
        self.service = f"gui/{self.uid}/{self.label}"
        self.state = self.root / "state"
        self.state.mkdir()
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
        self.inputs = self.root / "inputs.json"
        self.inputs.write_text("{}", encoding="utf-8")
        self.prefix = b'{"schema":"prior"}\n'
        with self.definition.open("wb") as stream:
            plistlib.dump(
                {"Label": self.label, "ProgramArguments": ["/bin/true"]}, stream
            )
        self.receipt.write_text(json.dumps({
            "schema": "ferun.install.receipt/v1",
            "pending": False,
            "inputs": str(self.inputs),
            "argv": ["/bin/ferun", "install"],
            "scheduler": {"files": [{"launchd_evidence": {
                "service_target": self.service,
                "stdout_path": str(self.stdout),
                "stderr_path": str(self.stderr),
            }}]},
        }), encoding="utf-8")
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
                    {"operation": "gc", "status": "executed"},
                    {"evidence_path": str(self.sidecar),
                     "refusal": "modern-layout", "zero_change": True},
                ],
            }],
        }

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _reset_logs(self) -> None:
        self.stdout.write_bytes(self.prefix)
        self.stderr.write_bytes(b"")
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

    def _run(self, launch, wait: int = 5) -> dict:
        self.module["launch_status"] = launch
        with contextlib.redirect_stdout(io.StringIO()):
            self.module["run"](
                self.service, "0", str(self.state), str(self.stdout),
                str(self.stderr), wait, 0, 0, 0, str(self.receipt),
                str(self.definition), str(self.inputs), str(self.audit),
                str(self.sidecar), str(self.worktree), str(self.target),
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
                os.replace(replacement, self.stdout)
            return 0

        with self.assertRaises(ValueError) as caught:
            self._run(launch)
        self.assertIn("rotated", str(caught.exception))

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
        with self.definition.open("wb") as stream:
            plistlib.dump(
                {"Label": "io.github.ferun.maintenance." + "b" * 32,
                 "ProgramArguments": ["/bin/true"]}, stream
            )
        with self.assertRaises(ValueError) as caught:
            self.module["receipt_ownership"](
                str(self.receipt), str(self.definition), str(self.inputs),
                self.service, str(self.stdout), str(self.stderr),
            )
        self.assertIn("Label differs", str(caught.exception))

        with self.definition.open("wb") as stream:
            plistlib.dump(
                {"Label": self.label, "ProgramArguments": ["/bin/true"]}, stream
            )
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


if __name__ == "__main__":
    unittest.main()