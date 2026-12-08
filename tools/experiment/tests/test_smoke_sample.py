import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from experiment.smoke_sample import run_smoke_sample


def _temporary_directory() -> tempfile.TemporaryDirectory:
    """Place disposable test roots where the hosted-root guard expects them."""
    runner_temp = os.environ.get("RUNNER_TEMP")
    hosted = os.environ.get("GITHUB_ACTIONS") == "true"
    if hosted and runner_temp and Path(runner_temp).is_dir():
        return tempfile.TemporaryDirectory(dir=runner_temp)
    return tempfile.TemporaryDirectory()


def _write_pins(path: Path, *, url: str, name: str = "generated-smoke") -> None:
    path.write_text(
        json.dumps(
            {
                "schema": "ferun.experiment.pins/v1",
                "repo": {
                    "name": name,
                    "url": url,
                    "commits": [],
                },
            }
        ),
        encoding="utf-8",
    )


class SmokeSampleSafetyTests(unittest.TestCase):
    def test_report_only_ten_step_pair_is_not_verified(self):
        with _temporary_directory() as tmp:
            root = Path(tmp) / "smoke-root"
            pins = Path(tmp) / "pins.json"
            _write_pins(pins, url="https://example.invalid/repo", name="test")
            binary = Path(tmp) / "ferun"
            binary.write_text(f"#!{sys.executable}\nprint('ferun 0.1.0 du gc dedupe')\n")
            binary.chmod(0o700)
            report_only = [
                {"command": command, "apply": True, "exit_code": 0,
                 "report": {"status": "applied", "complete": True},
                 "audit": {"ok": True, "records": 0, "actions_ok": {}}}
                for command in ("gc", "dedupe")
            ]
            arms = [
                {"arm": "a", "steps": [{} for _ in range(10)]},
                {"arm": "b", "steps": [{"maintenance": report_only} for _ in range(10)]},
            ]
            with (
                patch("experiment.smoke_sample.prepare_experiment", return_value={}),
                patch("experiment.smoke_sample.run_all", return_value={"arms": arms, "dedupe_only": None}),
                patch("experiment.smoke_sample.write_reports", return_value={"status": "ok"}),
            ):
                result = run_smoke_sample(root, pins, seed=20261203, ferun_bin=binary, jobs=1)
            self.assertFalse(result["verified"], result)
            self.assertNotEqual(result["status"], "ok")

    def test_generated_pins_and_stub_binary_are_refused_before_cargo(self):
        with _temporary_directory() as tmp:
            root = Path(tmp) / "smoke-root"
            pins = Path(tmp) / "generated-pins.json"
            stub = Path(tmp) / "stub-ferun.py"
            _write_pins(pins, url="file:///tmp/generated-smoke")
            stub.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
            result = run_smoke_sample(
                root,
                pins,
                seed=20261203,
                ferun_bin=stub,
                jobs=1,
            )
            self.assertEqual(result["status"], "blocked")
            self.assertFalse(result["generated_fixture"])
            self.assertFalse(result["formal_acceptance"])
            self.assertFalse(result["verified"])
            evidence = json.loads((root / "smoke.json").read_text(encoding="utf-8"))
            self.assertEqual(evidence["schema"], result["schema"])
            self.assertEqual(evidence["status"], "blocked")
            self.assertIn("generated/test-only pins", evidence["reason"])
            self.assertFalse((root / "run").exists())

    def test_stub_binary_is_refused_for_real_pins(self):
        with _temporary_directory() as tmp:
            root = Path(tmp) / "smoke-root"
            pins = Path(tmp) / "pins.json"
            pins_source = Path(__file__).resolve().parents[1] / "pins.json"
            pins.write_text(pins_source.read_text(encoding="utf-8"), encoding="utf-8")
            stub = Path(tmp) / "stub-ferun.py"
            stub.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
            result = run_smoke_sample(
                root,
                pins,
                seed=20261203,
                ferun_bin=stub,
                jobs=1,
            )
            self.assertEqual(result["status"], "blocked")
            self.assertTrue(result["test_double"])
            self.assertIn("stub", result["reason"].lower())
            self.assertFalse((root / "run").exists())

    def test_bootstrap_binary_without_command_surface_is_blocked_before_prepare(self):
        with _temporary_directory() as tmp:
            root = Path(tmp) / "smoke-root"
            pins = Path(tmp) / "pins.json"
            pins_source = Path(__file__).resolve().parents[1] / "pins.json"
            pins.write_text(pins_source.read_text(encoding="utf-8"), encoding="utf-8")
            binary = Path(tmp) / "ferun"
            binary.write_text(
                "#!/usr/bin/env python3\n"
                "print('ferun 0.1.0 (bootstrap; no commands implemented)')\n",
                encoding="utf-8",
            )
            binary.chmod(binary.stat().st_mode | stat.S_IXUSR)
            result = run_smoke_sample(
                root,
                pins,
                seed=20261203,
                ferun_bin=binary,
                jobs=1,
            )
            self.assertEqual(result["status"], "blocked")
            self.assertFalse(result["verified"])
            self.assertFalse(result["formal_acceptance"])
            self.assertIn("missing:", result["reason"])
            self.assertFalse((root / "run").exists())
            evidence = json.loads((root / "smoke.json").read_text(encoding="utf-8"))
            self.assertEqual(evidence["status"], "blocked")
            self.assertEqual(evidence["ferun_commands"], [])

    def test_non_empty_root_is_refused_without_writing(self):
        with _temporary_directory() as tmp:
            root = Path(tmp) / "smoke-root"
            root.mkdir()
            (root / "keep.txt").write_text("do not replace", encoding="utf-8")
            with self.assertRaises(Exception) as caught:
                run_smoke_sample(
                    root,
                    Path(tmp) / "missing-pins.json",
                    seed=20261203,
                    ferun_bin=Path(tmp) / "missing-ferun",
                    jobs=1,
                )
            self.assertIn("not empty", str(caught.exception))
            self.assertEqual((root / "keep.txt").read_text(encoding="utf-8"), "do not replace")
            self.assertFalse((root / "smoke.json").exists())


if __name__ == "__main__":
    unittest.main()
