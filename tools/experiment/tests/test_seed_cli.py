"""CLI glue tests for the disposable seed-poison command.

These tests never run a real Ferun binary or the real Cargo poisoning oracle.
They use a patched ``run_seed_cases`` double and disposable temporary roots,
so they validate only the additive CLI contract: explicit executable, safe
empty work root, four-case status/evidence summary, redacted stdout, and
fail-closed exit codes.  A real verified result requires the built Ferun
``seed`` implementation and is not claimed here.
"""

import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from experiment.arms import ExperimentError
from experiment.cli import build_parser, cmd_seed_poison
from experiment.seed_cases import CASE_NAMES


def _stub_binary(root: Path) -> Path:
    path = root / "ferun-stub"
    path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _phase(root: Path, name: str, *, fresh: bool = False) -> dict:
    return {
        "argv": ["cargo", "test", "--message-format=json"],
        "cwd": str(root / name / "dst"),
        "exit_code": 0,
        "timed_out": False,
        "error": None,
        "stdout_path": str(root / name / "logs" / "checked.stdout"),
        "stderr_path": str(root / name / "logs" / "checked.stderr"),
        "stderr_tail": "",
        "units": [],
        "build_scripts": [],
        "errors": [],
        "json_errors": [],
        "finished": {"success": True},
        "test": {"observable": True, "passed": 1, "failed": 0},
        "required_units": [
            {
                "label": "library",
                "name": "seed_changed",
                "kind": ["lib"],
                "fresh": fresh,
                "expected_fresh": False,
                "package_id": "seed_changed 0.1.0",
                "manifest_path": str(root / name / "dst" / "Cargo.toml"),
                "profile_test": False,
                "executable": str(root / name / "target" / "debug" / "libseed_changed.rlib"),
            }
        ],
    }


def _case(root: Path, name: str, status: str = "ok", *, unsafe: bool = False) -> dict:
    case_root = root / name
    issue = f"destination input check failed near {case_root}/dst" if unsafe else None
    return {
        "name": name,
        "description": f"stub case {name}",
        "status": status,
        "issues": [issue] if issue else [],
        "fixture": {
            "case_root": str(case_root),
            "source_worktree": "src",
            "destination_worktree": "dst",
            "destination_target_absent_before_seed": True,
            "inputs_untouched": not unsafe,
            "worktree_before": {"destination": str(case_root / "dst")},
            "worktree_after": {"destination": str(case_root / "dst")},
            "mtime_poison_established": True,
            "destination_source_mtime_ns": 100,
            "donor_artifact_mtime_ns": 200,
            "destination_artifact_mtime_ns": 300,
        },
        "source": _phase(root, name),
        "candidate": {
            "argv": ["/host/bin/ferun", "seed", str(case_root / "dst")],
            "cwd": str(case_root),
            "exit_code": 0 if status == "ok" else 3,
            "timed_out": False,
            "error": None,
            "stdout_path": str(case_root / "logs" / "seed.stdout"),
            "stderr_path": str(case_root / "logs" / "seed.stderr"),
            "stdout_tail": "stub output",
            "stderr_tail": "",
            "seed_observed": status == "ok",
        },
        "checked": _phase(root, name) if status != "blocked" else {},
        "baseline": _phase(root, name, fresh=True) if status == "ok" else {},
        "evidence": {
            "source_json": str(case_root / "logs" / "source.stdout"),
            "seed_stdout": str(case_root / "logs" / "seed.stdout"),
            "seed_stderr": str(case_root / "logs" / "seed.stderr"),
            "checked_json": str(case_root / "logs" / "checked.stdout"),
            "baseline_json": str(case_root / "logs" / "baseline.stdout"),
        },
    }


def _payload(
    root: Path,
    *,
    status: str = "ok",
    case_statuses=None,
    all_cases_run: bool = True,
    verified: bool = True,
    unsafe: bool = False,
) -> dict:
    selected = (
        {name: "ok" for name in CASE_NAMES}
        if case_statuses is None
        else dict(case_statuses)
    )
    cases = [
        _case(root, name, selected.get(name, "ok"), unsafe=unsafe and index == 0)
        for index, name in enumerate(CASE_NAMES)
        if name in selected
    ]
    return {
        "schema": "ferun.experiment.seed-cases/v1",
        "generated_at": "2026-12-04T00:00:00+00:00",
        "generated_unix_ms": 1,
        "work_root": str(root),
        "candidate": {
            "argv": ["/host/bin/ferun"],
            "command": "/host/bin/ferun",
        },
        "requested_cases": list(selected),
        "all_cases_run": all_cases_run,
        "status": status,
        "verified": verified,
        "cases": cases,
        "reason": "stub reason at " + str(root / "dst"),
        "evidence_path": str(root / "seed-cases.json"),
    }


def _fake_runner(payload_factory):
    calls = []

    def runner(candidate, *, work_root=None, cases=None, cargo="cargo", timeout_s=600.0):
        root = Path(work_root)
        candidate_argv = [os.fspath(candidate)]
        root.mkdir(parents=True, exist_ok=True)
        for name in cases or CASE_NAMES:
            (root / name / "logs").mkdir(parents=True, exist_ok=True)
            (root / name / "logs" / "seed.stdout").write_text(
                f"raw stdout for {candidate_argv[0]} at {root}\n", encoding="utf-8"
            )
        payload = payload_factory(root, cases)
        (root / "seed-cases.json").write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        calls.append({"candidate": candidate_argv, "root": root, "cases": cases})
        return payload

    return runner, calls


def _args(binary: Path, root: Path, *extra: str):
    return build_parser().parse_args(
        ["seed-poison", "--ferun-bin", str(binary), "--root", str(root), *extra]
    )


class SeedPoisonCliTests(unittest.TestCase):
    def test_parser_requires_explicit_executable_and_root(self):
        parser = build_parser()
        with self.assertRaises(SystemExit):
            parser.parse_args(["seed-poison", "--root", "/tmp/disposable"])
        with self.assertRaises(SystemExit):
            parser.parse_args(["seed-poison", "--ferun-bin", "/tmp/ferun"])
        alias = parser.parse_args(
            [
                "seed-poison",
                "--ferun-bin",
                "/tmp/ferun",
                "--work-root",
                "/tmp/disposable",
            ]
        )
        self.assertEqual(alias.root, "/tmp/disposable")

    def test_success_surfaces_four_cases_and_redacted_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "disposable"
            base.mkdir()
            binary = _stub_binary(base)
            root = base / "run"
            payload = _payload(root)
            runner, calls = _fake_runner(lambda r, _cases: _payload(r))

            args = _args(binary, root)
            out = io.StringIO()
            with patch("experiment.cli.run_seed_cases", runner):
                with contextlib.redirect_stdout(out):
                    code = cmd_seed_poison(args)

            self.assertEqual(code, 0)
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0]["root"], root.resolve())
            self.assertEqual(tuple(calls[0]["cases"]), CASE_NAMES)

            summary = json.loads(out.getvalue())
            self.assertEqual(summary["schema"], "ferun.experiment.seed-poison-summary/v1")
            self.assertEqual(summary["status"], "ok")
            self.assertTrue(summary["verified"])
            self.assertTrue(summary["all_cases_run"])
            self.assertFalse(summary["unsafe"])
            self.assertEqual([item["name"] for item in summary["cases"]], list(CASE_NAMES))
            for item in summary["cases"]:
                self.assertEqual(item["status"], "ok")
                self.assertIn("checked", item)
                self.assertIn("baseline", item)
                self.assertIn("evidence", item)
                self.assertTrue(item["checked"]["build_finished"])
                self.assertEqual(
                    item["checked"]["required_units"][0]["fresh"], False
                )
                self.assertNotIn(
                    "manifest_path", item["checked"]["required_units"][0]
                )
                for path in item["evidence"].values():
                    self.assertFalse(str(path).startswith("/"), path)

            # Raw per-case evidence and absolute process paths stay only under
            # the disposable root; neither stdout nor the redacted local
            # summary may echo them.
            raw = json.loads((root / "seed-cases.json").read_text(encoding="utf-8"))
            self.assertEqual(
                raw["cases"][0]["candidate"]["stdout_path"],
                str(root.resolve() / CASE_NAMES[0] / "logs" / "seed.stdout"),
            )
            self.assertTrue((root / CASE_NAMES[0] / "logs" / "seed.stdout").exists())
            self.assertTrue((root / "seed-poison-summary.json").exists())
            local = (root / "seed-poison-summary.json").read_text(encoding="utf-8")
            for text in (
                out.getvalue(),
                local,
                json.dumps(summary, sort_keys=True),
            ):
                self.assertNotIn(str(root), text)
                self.assertNotIn(str(Path.home()), text)
                self.assertNotIn("/host/bin/ferun", text)

    def test_blocked_or_incomplete_results_are_nonzero(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "disposable"
            base.mkdir()
            binary = _stub_binary(base)

            root = base / "blocked"
            runner, _ = _fake_runner(
                lambda r, _cases: _payload(
                    r,
                    status="blocked",
                    case_statuses={},
                    all_cases_run=False,
                    verified=False,
                )
            )
            args = _args(binary, root)
            with patch("experiment.cli.run_seed_cases", runner):
                with contextlib.redirect_stdout(io.StringIO()):
                    code = cmd_seed_poison(args)
            self.assertEqual(code, 2)
            summary = json.loads((root / "seed-poison-summary.json").read_text())
            self.assertEqual(len(summary["cases"]), len(CASE_NAMES))
            self.assertTrue(all(item["status"] == "not_run" for item in summary["cases"]))

            root = base / "subset"
            runner, calls = _fake_runner(
                lambda r, cases: _payload(
                    r,
                    status="ok",
                    case_statuses={name: "ok" for name in cases},
                    all_cases_run=False,
                    verified=False,
                )
            )
            args = _args(binary, root, "--case", "sibling_changed_source")
            with patch("experiment.cli.run_seed_cases", runner):
                with contextlib.redirect_stdout(io.StringIO()):
                    code = cmd_seed_poison(args)
            self.assertEqual(code, 2)
            self.assertEqual(calls[0]["cases"], ("sibling_changed_source",))
            summary = json.loads((root / "seed-poison-summary.json").read_text())
            self.assertFalse(summary["all_cases_run"])
            self.assertEqual(summary["status"], "incomplete")
            self.assertEqual(summary["raw_status"], "ok")
            self.assertEqual(
                [item["name"] for item in summary["cases"]], list(CASE_NAMES)
            )
            self.assertEqual(
                [item["status"] for item in summary["cases"]],
                ["ok", "not_run", "not_run", "not_run"],
            )

    def test_failed_and_unsafe_results_are_nonzero(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "disposable"
            base.mkdir()
            binary = _stub_binary(base)

            root = base / "failed"
            statuses = {name: "ok" for name in CASE_NAMES}
            statuses[CASE_NAMES[0]] = "failed"
            runner, _ = _fake_runner(
                lambda r, _cases: _payload(
                    r,
                    status="failed",
                    case_statuses=statuses,
                    verified=False,
                )
            )
            args = _args(binary, root)
            with patch("experiment.cli.run_seed_cases", runner):
                with contextlib.redirect_stdout(io.StringIO()):
                    code = cmd_seed_poison(args)
            self.assertEqual(code, 1)
            summary = json.loads((root / "seed-poison-summary.json").read_text())
            self.assertEqual(summary["status"], "failed")

            root = base / "unsafe"
            runner, _ = _fake_runner(
                lambda r, _cases: _payload(
                    r,
                    status="failed",
                    case_statuses={name: "ok" for name in CASE_NAMES},
                    verified=False,
                    unsafe=True,
                )
            )
            args = _args(binary, root)
            with patch("experiment.cli.run_seed_cases", runner):
                with contextlib.redirect_stdout(io.StringIO()):
                    code = cmd_seed_poison(args)
            self.assertEqual(code, 1)
            summary = json.loads((root / "seed-poison-summary.json").read_text())
            self.assertTrue(summary["unsafe"])
            self.assertTrue(summary["cases"][0]["unsafe"])

    def test_root_and_binary_preflight_are_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "disposable"
            base.mkdir()
            binary = _stub_binary(base)
            runner, calls = _fake_runner(lambda r, _cases: _payload(r))

            nonempty = base / "nonempty"
            nonempty.mkdir()
            (nonempty / "owner.txt").write_text("do not touch", encoding="utf-8")
            with self.assertRaises(ExperimentError) as caught:
                with patch("experiment.cli.run_seed_cases", runner):
                    cmd_seed_poison(_args(binary, nonempty))
            self.assertIn("not empty", str(caught.exception))
            self.assertEqual((nonempty / "owner.txt").read_text(encoding="utf-8"), "do not touch")
            self.assertEqual(calls, [])

            relative = _args(binary, Path("relative-run"))
            with self.assertRaises(ExperimentError) as caught:
                with patch("experiment.cli.run_seed_cases", runner):
                    cmd_seed_poison(relative)
            self.assertIn("absolute", str(caught.exception))

            source_tree = Path(__file__).resolve().parents[1]
            protected = source_tree / "disposable-not-created"
            args = _args(binary, protected)
            with self.assertRaises(ExperimentError) as caught:
                with patch("experiment.cli.run_seed_cases", runner):
                    cmd_seed_poison(args)
            self.assertIn("live source/experiment worktree", str(caught.exception))
            self.assertFalse(protected.exists())

            link_root = base / "link-root"
            link_root.symlink_to(base / "elsewhere")
            with self.assertRaises(ExperimentError) as caught:
                with patch("experiment.cli.run_seed_cases", runner):
                    cmd_seed_poison(_args(binary, link_root))
            self.assertIn("symlink", str(caught.exception))

            not_executable = base / "not-executable"
            not_executable.write_text("not a program\n", encoding="utf-8")
            not_executable.chmod(0o600)
            with self.assertRaises(ExperimentError) as caught:
                with patch("experiment.cli.run_seed_cases", runner):
                    cmd_seed_poison(_args(not_executable, base / "run"))
            self.assertIn("executable", str(caught.exception))

            args = _args(Path("ferun-stub"), base / "run")
            with self.assertRaises(ExperimentError) as caught:
                with patch("experiment.cli.run_seed_cases", runner):
                    cmd_seed_poison(args)
            self.assertIn("absolute", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
