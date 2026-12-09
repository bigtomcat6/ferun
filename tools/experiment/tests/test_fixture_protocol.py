"""Inert checks for the short-regression fixture Cargo/lock protocol."""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from experiment.cli import cmd_prepare
from experiment.fixture_protocol import (
    COMPANION_LOCKS,
    FixtureProtocolError,
    fixture_toolchain_problem,
    verify_legacy_initial_locks,
)
from experiment.report import build_summary, write_reports
from experiment.util import write_json


def _toolchain(
    *,
    version="1.91.1",
    rustc_version="1.91.1",
    clippy_version="0.1.91",
    cargo_bin="/opt/ferun-toolchain/bin/cargo",
    rustc_bin="/opt/ferun-toolchain/bin/rustc",
    rustc_source="RUSTC",
    clippy_bin="/opt/ferun-toolchain/bin/cargo-clippy",
):
    return {
        "cargo_bin": cargo_bin,
        "rustc_bin": rustc_bin,
        "rustc_bin_source": rustc_source,
        "clippy_bin": clippy_bin,
        "cargo": {
            "exit_code": 0,
            "stdout": f"cargo {version} (ea2d97820 2025-10-10)",
            "stderr": "",
        },
        "rustc": {
            "exit_code": 0,
            "stdout": (
                f"rustc {rustc_version} (ed61e7d7e 2025-11-07)\n"
                "binary: rustc\ncommit-hash: ed61e7d7e2"
            ),
            "stderr": "",
        },
        "clippy": {
            "exit_code": 0,
            "stdout": f"clippy {clippy_version} (ed61e7d7e2 2025-11-07)",
            "stderr": "",
        },
    }


def _worktree(root: Path, index: int = 0, locks=(".cargo-lock",)) -> Path:
    worktree = root / f"wt-{index:02d}"
    debug = worktree / "target" / "debug"
    (debug / "deps").mkdir(parents=True)
    (debug / "deps" / "libprobe.rlib").write_bytes(b"rlib")
    for name in locks:
        (debug / name).write_bytes(b"")
    return worktree


class ToolchainEvidenceTests(unittest.TestCase):
    def test_exact_legacy_toolchain_is_accepted(self):
        self.assertIsNone(
            fixture_toolchain_problem(_toolchain(), "1.91.1")
        )

    def test_version_mismatch_is_rejected_for_each_tool(self):
        self.assertIsNotNone(
            fixture_toolchain_problem(_toolchain(version="1.98.0"), "1.91.1")
        )
        self.assertIsNotNone(
            fixture_toolchain_problem(_toolchain(rustc_version="1.98.0"), "1.91.1")
        )
        self.assertIsNotNone(
            fixture_toolchain_problem(_toolchain(clippy_version="0.1.98"), "1.91.1")
        )

    def test_relative_cargo_or_path_rustc_is_rejected(self):
        self.assertIsNotNone(
            fixture_toolchain_problem(_toolchain(cargo_bin="cargo"), "1.91.1")
        )
        self.assertIsNotNone(
            fixture_toolchain_problem(_toolchain(rustc_source="PATH"), "1.91.1")
        )

    def test_clippy_must_match_the_cargo_toolchain_directory(self):
        self.assertIsNotNone(
            fixture_toolchain_problem(
                _toolchain(clippy_bin="/usr/local/bin/cargo-clippy"), "1.91.1"
            )
        )

    def test_failed_version_command_is_rejected(self):
        evidence = _toolchain()
        evidence["cargo"]["exit_code"] = 101
        self.assertIsNotNone(fixture_toolchain_problem(evidence, "1.91.1"))

    def test_no_expected_version_is_report_only(self):
        self.assertIsNone(fixture_toolchain_problem(_toolchain(version="1.98.0"), None))


class InitialLockProtocolTests(unittest.TestCase):
    def test_legacy_only_profiles_are_proven_per_worktree(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            worktrees = [_worktree(root, 0), _worktree(root, 1)]
            evidence = verify_legacy_initial_locks(worktrees)
            self.assertEqual(evidence["kind"], "legacy-only")
            self.assertEqual(evidence["profile_count"], 2)
            self.assertEqual(
                [entry["worktree"] for entry in evidence["worktrees"]], [0, 1]
            )
            for entry in evidence["worktrees"]:
                self.assertEqual(
                    entry["profiles"],
                    [{"path": "target/debug", "locks": [".cargo-lock"]}],
                )

    def test_every_transitional_companion_lock_is_rejected(self):
        for companion in COMPANION_LOCKS:
            with self.subTest(companion=companion), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                with self.assertRaises(FixtureProtocolError):
                    verify_legacy_initial_locks(
                        [_worktree(root, 0, (".cargo-lock", companion))]
                    )

    def test_missing_legacy_lock_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(FixtureProtocolError):
                verify_legacy_initial_locks([_worktree(root, 0, ())])

    def test_missing_target_directory_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            worktree = root / "wt-00"
            worktree.mkdir()
            with self.assertRaises(FixtureProtocolError):
                verify_legacy_initial_locks([worktree])

    def test_symlinked_lock_is_rejected(self):
        if os.name == "nt":
            self.skipTest("symlink creation needs privileges on Windows")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            worktree = _worktree(root, 0, ())
            debug = worktree / "target" / "debug"
            (debug / "real").write_bytes(b"")
            os.symlink("real", debug / ".cargo-lock")
            with self.assertRaises(FixtureProtocolError):
                verify_legacy_initial_locks([worktree])


class PrepareFlagWiringTests(unittest.TestCase):
    def test_prepare_forwards_fixture_requirements(self):
        context = {
            "root": "/tmp/unit-experiment",
            "schedule_sha256": "a" * 64,
            "snapshot_method": "copy",
            "fixture_toolchain": {"cargo_bin": "/opt/toolchain/bin/cargo"},
            "initial_lock_protocol": {"kind": "legacy-only"},
        }
        args = Namespace(
            root="/tmp/unit-experiment",
            pins=None,
            seed=20261203,
            iterations=20,
            repeats=1,
            cargo_bin="/opt/toolchain/bin/cargo",
            jobs=4,
            mode="formal",
            allow_missing_updates=False,
            require_cargo_version="1.91.1",
            require_legacy_initial_locks=True,
        )
        stdout = io.StringIO()
        with mock.patch(
            "experiment.cli.prepare_experiment", return_value=context
        ) as prepare, contextlib.redirect_stdout(stdout):
            self.assertEqual(cmd_prepare(args), 0)
        kwargs = prepare.call_args.kwargs
        self.assertEqual(kwargs["cargo_bin"], "/opt/toolchain/bin/cargo")
        self.assertEqual(kwargs["require_cargo_version"], "1.91.1")
        self.assertTrue(kwargs["require_legacy_initial_locks"])
        output = json.loads(stdout.getvalue())
        self.assertEqual(output["fixture_toolchain"], context["fixture_toolchain"])
        self.assertEqual(
            output["initial_lock_protocol"], context["initial_lock_protocol"]
        )


class ReportEvidenceTests(unittest.TestCase):
    def test_summary_and_regression_artifact_publish_fixture_evidence(self):
        fixture = _toolchain()
        fixture["cargo_bin_sha256"] = "0" * 64
        protocol = {
            "kind": "legacy-only",
            "profile_count": 5,
            "worktrees": [{"worktree": index} for index in range(5)],
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            results = root / "results"
            write_json(results / "prepare" / "fixture-toolchain.json", fixture)
            write_json(results / "prepare" / "initial-lock-protocol.json", protocol)
            context = {
                "root": str(root),
                "run": str(root / "run"),
                "snapshot": str(root / "snapshot-initial"),
                "results": str(results),
                "logs": str(root / "logs"),
                "pins_path": str(root / "pins.json"),
                "pins": {
                    "repo": {
                        "url": "https://example.invalid/unit.git",
                        "commits": [],
                    }
                },
                "seed": 20261203,
                "iterations": 20,
                "repeats": 1,
                "schedule_sha256": "a" * 64,
                "mode": "formal",
                "fixture_toolchain": fixture,
                "initial_lock_protocol": protocol,
            }
            summary = build_summary(context, [], None)
            self.assertEqual(summary["fixture_toolchain"], fixture)
            self.assertEqual(summary["initial_lock_protocol"], protocol)

            write_reports(context, [], None, artifact=True)
            artifact = root / "artifact"
            copied = json.loads(
                (artifact / "results" / "prepare" / "fixture-toolchain.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(copied["cargo"]["stdout"], fixture["cargo"]["stdout"])
            copied_protocol = json.loads(
                (
                    artifact
                    / "results"
                    / "prepare"
                    / "initial-lock-protocol.json"
                ).read_text(encoding="utf-8")
            )
            self.assertEqual(copied_protocol["kind"], "legacy-only")
            packaged_summary = json.loads(
                (artifact / "summary.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                packaged_summary["initial_lock_protocol"]["profile_count"], 5
            )
            self.assertIn(
                "Fixture Cargo", (artifact / "summary.md").read_text(encoding="utf-8")
            )
            self.assertIn(
                "Initial fixture lock protocol",
                (artifact / "summary.md").read_text(encoding="utf-8"),
            )


if __name__ == "__main__":
    unittest.main()
