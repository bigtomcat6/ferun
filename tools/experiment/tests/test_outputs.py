import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from experiment.cargo import parse_cargo_json, parse_test_counts, parse_update_output
from experiment.ferun_cli import extract_json


class CargoParsingTests(unittest.TestCase):
    def test_parse_cargo_json_counts_fresh_and_compiled(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "messages.jsonl"
            messages = [
                {
                    "reason": "compiler-artifact",
                    "package_id": "app 0.1.0",
                    "target": {"name": "app", "kind": ["lib"]},
                    "fresh": False,
                },
                {
                    "reason": "compiler-artifact",
                    "package_id": "dep 1.0.0",
                    "target": {"name": "dep", "kind": ["lib"]},
                    "fresh": True,
                },
                {
                    "reason": "build-script-executed",
                    "package_id": "app 0.1.0",
                    "out_dir": "/tmp/out",
                },
                {"reason": "build-finished", "success": True},
            ]
            path.write_text("\n".join(json.dumps(m) for m in messages) + "\n")
            parsed = parse_cargo_json(path)
            self.assertEqual(parsed["artifacts"], 2)
            self.assertEqual(parsed["fresh_artifacts"], 1)
            self.assertEqual(parsed["compiled_artifacts"], 1)
            self.assertEqual(len(parsed["build_scripts"]), 1)
            self.assertTrue(parsed["finished"]["success"])

    def test_test_counts_sum_multiple_suites(self):
        stdout = (
            "running 2 tests\n"
            "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
            "running 1 test\n"
            "test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out\n"
        )
        parsed = parse_test_counts(stdout, "")
        self.assertTrue(parsed["observable"])
        self.assertEqual(parsed["passed"], 3)
        self.assertEqual(parsed["ignored"], 1)
        self.assertEqual(parsed["suites"], 2)

    def test_update_output(self):
        parsed = parse_update_output(
            "",
            "Downgrading libc v0.2.176 -> v0.2.175\n",
        )
        self.assertEqual(parsed["changes"][0]["action"], "downgrading")
        self.assertEqual(parsed["changes"][0]["to"], "0.2.175")

    def test_extract_json_ignores_prefix(self):
        text = 'warning: something\n{"schema":"ferun.report/v1","complete":true}\n'
        value = extract_json(text)
        self.assertEqual(value["schema"], "ferun.report/v1")


if __name__ == "__main__":
    unittest.main()
