"""Hosted Windows expected-refusal contract tests.

These tests never mount ReFS or run the product.  They execute a fake binary
that reproduces the real CLI's refusal boundary, with an injected filesystem
probe, so the exact status/reason/no-side-effect guard can be checked on any
host.
"""

import hashlib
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
    FERUN_AUDIT_FILE_NAME,
    FERUN_STATE_APP_DIR,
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
        "if mode == 'state':\n"
        "    state = pathlib.Path(os.environ['FERUN_FAKE_STATE_PATH'])\n"
        "    state.parent.mkdir(parents=True, exist_ok=True)\n"
        "    state.write_text('unexpected audit state\\n', encoding='utf-8')\n"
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
        # The authoritative Windows state path is the LocalAppData known-folder
        # Ferun audit file, not FERUN_STATE_DIR/XDG_STATE_HOME. These tests use
        # an inert injected probe and a sentinel byte sequence so the "no
        # writes" check is exercised without touching a real Ferun install.
        self.audit_state = (
            self.root / "localappdata" / FERUN_STATE_APP_DIR / FERUN_AUDIT_FILE_NAME
        )
        self.audit_state.parent.mkdir(parents=True)
        self.audit_state_bytes = b"existing local app data audit\n"
        self.audit_state.write_bytes(self.audit_state_bytes)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _fixture(self) -> Path:
        return prepare_inert_fixture(self.root / f"fixture-{os.urandom(4).hex()}")

    def _verify(self, fixture: Path, **kwargs):
        kwargs.setdefault("audit_state_probe", lambda: self.audit_state)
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

    def test_actual_audit_state_bytes_are_recorded_and_unchanged(self):
        evidence = self._verify(self._fixture())
        state = evidence["audit_state"]
        digest = hashlib.sha256(self.audit_state_bytes).hexdigest()
        self.assertEqual(state["path"], str(self.audit_state))
        self.assertEqual(state["state_dir"], str(self.audit_state.parent))
        self.assertEqual(state["before"]["kind"], "file")
        self.assertEqual(state["before"]["sha256"], digest)
        self.assertEqual(state["before"], state["after"])
        self.assertTrue(state["unchanged"])
        self.assertEqual(
            self.audit_state.read_bytes(),
            self.audit_state_bytes,
        )
        self.assertEqual(
            validate_native_refusal_evidence(
                evidence, WINDOWS_PAIRED_SPACE_EXPERIMENT
            ),
            [],
        )

    def test_absent_actual_audit_state_stays_absent(self):
        absent = (
            self.root
            / "absent-localappdata"
            / FERUN_STATE_APP_DIR
            / FERUN_AUDIT_FILE_NAME
        )
        evidence = self._verify(
            self._fixture(), audit_state_probe=lambda: absent
        )
        state = evidence["audit_state"]
        self.assertEqual(state["before"]["kind"], "absent")
        self.assertEqual(state["before"]["sha256"], None)
        self.assertEqual(state["before"], state["after"])
        self.assertTrue(state["unchanged"])
        self.assertFalse(absent.exists())
        self.assertEqual(
            validate_native_refusal_evidence(
                evidence, WINDOWS_PAIRED_SPACE_EXPERIMENT
            ),
            [],
        )

    def test_actual_audit_state_write_is_rejected(self):
        with self.assertRaisesRegex(WindowsRefusalError, "audit state changed"):
            self._verify(
                self._fixture(),
                environment={
                    "FERUN_FAKE_MODE": "state",
                    "FERUN_FAKE_STATE_PATH": str(self.audit_state),
                },
            )

    def test_audit_state_constants_match_the_product_source(self):
        source = (
            Path(__file__).resolve().parents[3] / "src" / "audit_state.rs"
        ).read_text(encoding="utf-8")
        self.assertIn(
            f'pub const STATE_APP_DIR: &str = "{FERUN_STATE_APP_DIR}";',
            source,
        )
        self.assertIn(
            f'pub const AUDIT_FILE_NAME: &str = "{FERUN_AUDIT_FILE_NAME}";',
            source,
        )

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

    def test_evidence_validation_rejects_malformed_root_and_command_paths(self):
        evidence = self._verify(self._fixture())
        paired = dict(WINDOWS_PAIRED_SPACE_EXPERIMENT)

        def fixture_root_removed(value):
            del value["fixture_root"]

        def fixture_root_relative(value):
            value["fixture_root"] = "relative\\fixture"

        def argv_removed(value):
            del value["commands"][0]["argv"]

        def argv_short(value):
            value["commands"][0]["argv"].pop()

        def argv_flags_changed(value):
            value["commands"][0]["argv"][2] = "--apply"

        def argv_audit_changed(value):
            value["commands"][0]["argv"][5] = "C:\\elsewhere\\audit.jsonl"

        def argv_target_changed(value):
            value["commands"][0]["argv"][6] = "C:\\elsewhere\\target"

        def audit_path_removed(value):
            del value["commands"][0]["audit_path"]

        def audit_path_outside_fixture(value):
            value["commands"][0]["audit_path"] = "C:\\elsewhere\\audit-gc.jsonl"

        def fixture_digest_removed(value):
            del value["fixture_sha256"]

        def fixture_digest_malformed(value):
            value["fixture_sha256"] = "not-a-sha256"

        def before_digest_malformed(value):
            value["commands"][0]["fixture_sha256_before"] = "not-a-sha256"

        def after_digest_missing(value):
            del value["commands"][0]["fixture_sha256_after"]

        def digests_differ(value):
            value["commands"][0]["fixture_sha256_after"] = "b" * 64

        def digest_not_recorded_fixture_hash(value):
            value["commands"][0]["fixture_sha256_before"] = "b" * 64

        def expected_stderr_removed(value):
            del value["commands"][0]["expected_stderr"]

        def expected_stderr_wrong(value):
            value["commands"][0]["expected_stderr"] = "different\n"

        def audit_state_removed(value):
            del value["audit_state"]

        def audit_state_changed(value):
            value["audit_state"]["unchanged"] = False

        def audit_state_before_after_differ(value):
            value["audit_state"]["after"]["sha256"] = "b" * 64

        def audit_state_path_relative(value):
            value["audit_state"]["path"] = "ferun\\audit.jsonl"

        def audit_state_dir_wrong(value):
            value["audit_state"]["state_dir"] = "C:\\elsewhere\\ferun"

        def audit_state_kind_bad(value):
            value["audit_state"]["before"]["kind"] = "directory"
            value["audit_state"]["after"]["kind"] = "directory"

        def audit_state_empty_snapshots(value):
            value["audit_state"]["before"] = {}
            value["audit_state"]["after"] = {}

        mutations = (
            ("missing fixture_root", fixture_root_removed),
            ("relative fixture_root", fixture_root_relative),
            ("missing argv", argv_removed),
            ("short argv", argv_short),
            ("changed argv flags", argv_flags_changed),
            ("changed argv audit path", argv_audit_changed),
            ("changed argv target", argv_target_changed),
            ("missing audit_path", audit_path_removed),
            ("audit path outside fixture", audit_path_outside_fixture),
            ("missing fixture digest", fixture_digest_removed),
            ("malformed fixture digest", fixture_digest_malformed),
            ("malformed before digest", before_digest_malformed),
            ("missing after digest", after_digest_missing),
            ("before/after differ", digests_differ),
            ("digest differs from fixture hash", digest_not_recorded_fixture_hash),
            ("missing expected stderr", expected_stderr_removed),
            ("wrong expected stderr", expected_stderr_wrong),
            ("missing audit state", audit_state_removed),
            ("changed audit state flag", audit_state_changed),
            ("before/after audit state differ", audit_state_before_after_differ),
            ("relative audit state path", audit_state_path_relative),
            ("wrong audit state dir", audit_state_dir_wrong),
            ("bad audit state kind", audit_state_kind_bad),
            ("empty audit state snapshots", audit_state_empty_snapshots),
        )
        for name, mutate in mutations:
            with self.subTest(name=name):
                broken = json.loads(json.dumps(evidence))
                mutate(broken)
                self.assertTrue(
                    validate_native_refusal_evidence(broken, paired),
                    f"{name} was accepted",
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
            audit_state_probe=lambda: self.audit_state,
        )
        self.assertEqual(json.loads(out.read_text(encoding="utf-8")), shard)
        self.assertEqual(shard["runner_spec_base"], {"root": "D:\\a\\_temp"})
        self.assertEqual(shard["native_refusal"]["status"], WINDOWS_REFUSAL_STATUS)
        self.assertEqual(validate_native_refusal_evidence(shard["native_refusal"], shard["paired_space_experiment"]), [])


if __name__ == "__main__":
    unittest.main()