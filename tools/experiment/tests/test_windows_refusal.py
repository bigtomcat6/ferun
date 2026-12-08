"""Hosted Windows expected-refusal contract tests.

These tests never mount ReFS or run the product.  They execute a fake binary
that reproduces the real CLI's refusal boundary, with an injected filesystem
probe, so the exact status/reason/no-side-effect guard can be checked on any
host.
"""

import json
import os
import re
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from experiment.windows_refusal import (
    WINDOWS_BLOCKED_REASON,
    WINDOWS_PAIRED_SPACE_EXPERIMENT,
    WINDOWS_REFUSAL_SCHEMA,
    WINDOWS_REFUSAL_STATUS,
    WindowsRefusalError,
    build_blocked_shard,
    expected_apply_refusal,
    prepare_inert_fixture,
    run_hosted_refusal,
    validate_native_refusal_evidence,
    verify_expected_refusal,
)


def _fake_binary(root: Path, expected: str) -> Path:
    script = root / "fake-ferun.py"
    script.write_text(
        "#!/usr/bin/env python3\n"
        "import os, pathlib, sys\n"
        "command = sys.argv[1]\n"
        f"expected = {expected!r}.format(command=command)\n"
        "mode = os.environ.get('FERUN_FAKE_MODE', 'ok')\n"
        "if mode == 'wrong-exit':\n"
        "    sys.exit(1)\n"
        "if '--audit' in sys.argv:\n"
        "    audit = pathlib.Path(sys.argv[sys.argv.index('--audit') + 1])\n"
        "    if mode == 'audit':\n"
        "        audit.write_text('side effect\\n', encoding='utf-8')\n"
        "if mode == 'cwd':\n"
        "    (pathlib.Path.cwd() / 'unexpected-side-effect').write_text('x')\n"
        "if mode == 'stdout':\n"
        "    print('unexpected stdout')\n"
        "if mode == 'wrong-reason':\n"
        "    expected = expected.replace('no filesystem change was attempted',\n"
        "                                'a filesystem change was attempted')\n"
        "print(expected, file=sys.stderr)\n"
        "sys.exit(2)\n",
        encoding="utf-8",
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return script


class WindowsRefusalTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.expected = (
            "ferun {command}: --apply is unavailable on Windows in this v0.1 trial: "
            "audited-handle privacy is not implemented, so no filesystem change was "
            "attempted. Read-only preview remains available; native backend tests "
            "remain available."
        )
        self.binary = _fake_binary(self.root, self.expected)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _fixture(self) -> Path:
        return prepare_inert_fixture(self.root / f"fixture-{os.urandom(4).hex()}")

    def _verify(self, fixture: Path, **kwargs):
        return verify_expected_refusal(
            self.binary,
            fixture,
            filesystem_probe=lambda _: "ReFS",
            **kwargs,
        )

    def test_expected_refusal_text_matches_the_native_contract(self):
        for command in ("gc", "dedupe"):
            with self.subTest(command=command):
                self.assertEqual(
                    expected_apply_refusal(command),
                    self.expected.format(command=command),
                )

    def test_expected_refusal_text_matches_the_product_source(self):
        source = (
            Path(__file__).resolve().parents[3] / "src" / "cli.rs"
        ).read_text(encoding="utf-8")
        # Join Rust's backslash-newline string continuations and collapse
        # whitespace so the exact sentence is checked without depending on the
        # source file's line wrapping.
        joined = re.sub(r"\\\n\s*", " ", source)
        joined = re.sub(r"\s+", " ", joined)
        self.assertIn(
            expected_apply_refusal("{}"),
            joined,
        )

    def test_both_commands_refuse_exactly_and_leave_the_fixture_untouched(self):
        evidence = self._verify(self._fixture())
        self.assertEqual(evidence["schema"], WINDOWS_REFUSAL_SCHEMA)
        self.assertEqual(evidence["status"], WINDOWS_REFUSAL_STATUS)
        self.assertEqual(evidence["fixture_filesystem"], "refs")
        self.assertTrue(evidence["no_side_effects"])
        self.assertEqual(
            [item["command"] for item in evidence["commands"]],
            ["gc", "dedupe"],
        )
        for item in evidence["commands"]:
            self.assertEqual(item["exit_code"], 2)
            self.assertEqual(item["stdout"], "")
            self.assertEqual(
                item["stderr"], self.expected.format(command=item["command"]) + "\n"
            )
            self.assertFalse(item["audit_created"])
            self.assertTrue(item["fixture_unchanged"])
            self.assertTrue(item["no_side_effects"])

    def test_non_refs_fixture_is_refused(self):
        with self.assertRaisesRegex(WindowsRefusalError, "ReFS fixture"):
            verify_expected_refusal(
                self.binary,
                self._fixture(),
                filesystem_probe=lambda _: "NTFS",
            )

    def test_wrong_exit_is_rejected(self):
        with self.assertRaisesRegex(WindowsRefusalError, "exit 1"):
            self._verify(self._fixture(), environment={"FERUN_FAKE_MODE": "wrong-exit"})

    def test_wrong_reason_is_rejected(self):
        with self.assertRaisesRegex(WindowsRefusalError, "stderr mismatch"):
            self._verify(self._fixture(), environment={"FERUN_FAKE_MODE": "wrong-reason"})

    def test_unexpected_stdout_is_rejected(self):
        with self.assertRaisesRegex(WindowsRefusalError, "unexpected stdout"):
            self._verify(self._fixture(), environment={"FERUN_FAKE_MODE": "stdout"})

    def test_audit_creation_is_rejected(self):
        with self.assertRaisesRegex(WindowsRefusalError, "audit path was created"):
            self._verify(self._fixture(), environment={"FERUN_FAKE_MODE": "audit"})

    def test_any_fixture_change_is_rejected(self):
        with self.assertRaisesRegex(WindowsRefusalError, "fixture changed"):
            self._verify(self._fixture(), environment={"FERUN_FAKE_MODE": "cwd"})

    def test_blocker_marks_the_paired_space_experiment_not_run(self):
        evidence = self._verify(self._fixture())
        shard = build_blocked_shard(
            kind="regression",
            platform="windows-refs",
            fs="refs",
            seed=20261203,
            iterations=20,
            repeats=1,
            refusal=evidence,
        )
        self.assertEqual(shard["status"], "blocked")
        self.assertEqual(shard["reason"], WINDOWS_BLOCKED_REASON)
        self.assertEqual(shard["paired_space_experiment"], WINDOWS_PAIRED_SPACE_EXPERIMENT)
        self.assertFalse(shard["paired_space_experiment"]["supported"])
        self.assertEqual(shard["paired_space_experiment"]["metrics"], [])
        self.assertEqual(validate_native_refusal_evidence(evidence, shard["paired_space_experiment"]), [])

    def test_evidence_validation_rejects_missing_and_mismatched_refusal(self):
        evidence = self._verify(self._fixture())
        paired = dict(WINDOWS_PAIRED_SPACE_EXPERIMENT)
        self.assertEqual(validate_native_refusal_evidence(evidence, paired), [])

        broken = json.loads(json.dumps(evidence))
        broken["commands"][0]["exit_code"] = 0
        self.assertTrue(validate_native_refusal_evidence(broken, paired))
        broken = json.loads(json.dumps(evidence))
        broken["commands"][0]["stderr"] = "refused\n"
        self.assertTrue(validate_native_refusal_evidence(broken, paired))
        broken = json.loads(json.dumps(evidence))
        broken["no_side_effects"] = False
        self.assertTrue(validate_native_refusal_evidence(broken, paired))
        broken = json.loads(json.dumps(evidence))
        broken["commands"].pop()
        self.assertTrue(validate_native_refusal_evidence(broken, paired))
        self.assertTrue(validate_native_refusal_evidence(evidence, {"status": "ran"}))
        self.assertTrue(
            validate_native_refusal_evidence(
                evidence,
                {
                    **WINDOWS_PAIRED_SPACE_EXPERIMENT,
                    "status": "ran",
                },
            )
        )

    def test_run_hosted_refusal_writes_the_strict_blocker(self):
        root = self.root / "hosted-root"
        root.mkdir()
        base = self.root / "runner-spec-base.json"
        volume = self.root / "runner-spec-volume.json"
        base.write_text(json.dumps({"root": "D:\\a\\_temp"}), encoding="utf-8")
        volume.write_text(json.dumps({"root": "E:\\ferun-experiment"}), encoding="utf-8")
        out = self.root / "evidence" / "shard.json"
        shard = run_hosted_refusal(
            root,
            self.binary,
            out,
            kind="regression",
            platform="windows-refs",
            fs="refs",
            seed=20261203,
            iterations=20,
            repeats=1,
            runner_spec_base=base,
            runner_spec_volume=volume,
            filesystem_probe=lambda _: "ReFS",
        )
        self.assertEqual(json.loads(out.read_text(encoding="utf-8")), shard)
        self.assertEqual(shard["runner_spec_base"], {"root": "D:\\a\\_temp"})
        self.assertEqual(shard["native_refusal"]["status"], WINDOWS_REFUSAL_STATUS)
        self.assertEqual(validate_native_refusal_evidence(shard["native_refusal"], shard["paired_space_experiment"]), [])


if __name__ == "__main__":
    unittest.main()