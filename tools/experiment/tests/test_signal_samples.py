"""Authentic replay of the run 47977579704 and 47978735621 signal captures.

The raw bytes under ``fixtures/signal-samples-47977579704-1`` and
``fixtures/signal-samples-47978735621-1`` are exact public hosted artifact
content.  They are never rewritten.

Run 47977579704 is kept as the historical, failed capture: its manifest keeps
the wrong ``nonzero`` expectation for the known-missing mdutil path, and
``replays.json`` records the corrected status-zero interpretation.

Run 47978735621 is the corrected collector's green capture.  It is the first
artifact with the ``mdutil.usage_no_argv`` streams; that sample is explicitly
usage-only (exit 64, usage text), so it exercises the non-zero status branch
without pretending to be a normal ``mdutil -s path`` non-zero.  A normal
``mdutil -s <missing>`` still exits zero, and no normal-path non-zero stream is
fabricated.

The stat stream is replayed through the production ``stat_size`` shell helper.
The mdutil streams are replayed through the production
``mdutil_reports_disabled`` parser.  No Ferun install, service mutation,
preflight, or benchmark runs here.
"""

from __future__ import annotations

import hashlib
import json
import os
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
CAPTURE = ROOT / "tools" / "experiment" / "capture"
SCRIPT = ROOT / "tools" / "experiment" / "scripts" / "scenario-one-apfs.sh"
FIXTURE = (
    Path(__file__).resolve().parent
    / "fixtures"
    / "signal-samples-47977579704-1"
)
MANIFEST = FIXTURE / "manifest.json"
REPLAYS = FIXTURE / "replays.json"
USAGE_FIXTURE = (
    Path(__file__).resolve().parent
    / "fixtures"
    / "signal-samples-47978735621-1"
)

sys.path.insert(0, str(CAPTURE))
import capture_signal_samples as collector  # noqa: E402


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_exact(root: Path, relative: Path) -> bytes:
    """Read only an exactly spelled path, even on a case-insensitive host."""

    current = root
    for part in relative.parts:
        entries = os.listdir(current)
        if part not in entries:
            raise AssertionError(
                f"fixture path is missing with exact spelling: {relative} "
                f"(component {part!r} under {current})"
            )
        current = current / part
    return current.read_bytes()


def _embedded(name: str) -> str:
    text = SCRIPT.read_text(encoding="utf-8")
    marker = f'{name}="$(cat <<\'PY\'\n'
    start = text.index(marker) + len(marker)
    end = text.index("\nPY\n", start)
    return text[start:end]


def _module(body: str, name: str) -> dict:
    namespace = {"__name__": f"signal_replay_{name}"}
    exec(compile(body, f"<signal-replay-{name}>", "exec"), namespace)
    return namespace


def _shell_function_body(name: str) -> str:
    lines = SCRIPT.read_text(encoding="utf-8").splitlines()
    try:
        start = next(
            index for index, line in enumerate(lines)
            if line.startswith(f"{name}() {{")
        )
    except StopIteration as error:
        raise AssertionError(f"shell function is missing: {name}") from error
    end = start
    while not lines[end].rstrip().endswith("}"):
        end += 1
        if end >= len(lines):
            raise AssertionError(f"shell function is unterminated: {name}")
    return "\n".join(lines[start:end + 1])


class SignalSampleReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest = json.loads(_read_exact(FIXTURE, Path("manifest.json")))
        cls.replays = json.loads(_read_exact(FIXTURE, Path("replays.json")))
        cls.samples = {
            record["id"]: record for record in cls.manifest["samples"]
        }
        cls.raw = {}
        for sample_id, record in cls.samples.items():
            for stream in ("stdout", "stderr"):
                cls.raw[(sample_id, stream)] = _read_exact(
                    FIXTURE, Path(record[stream]["path"])
                )
            cls.raw[(sample_id, "status")] = _read_exact(
                FIXTURE, Path(record["status_path"])
            )

    def test_manifest_and_streams_are_byte_exact(self) -> None:
        self.assertEqual(self.manifest["schema"], collector.SCHEMA)
        self.assertEqual(self.manifest["status"], "partial")
        self.assertFalse(self.manifest["ok"])
        self.assertEqual(
            self.manifest["errors"],
            ["required sample expectation not met: mdutil.missing_path"],
        )
        provenance = self.manifest["provenance"]
        github = provenance["github"]
        self.assertEqual(provenance["runner"]["environment"], "github-hosted")
        self.assertEqual(provenance["image"]["ImageOS"], "macos26")
        self.assertEqual(provenance["machine_assertion"]["expected"], "x86_64")
        self.assertEqual(provenance["machine_assertion"]["observed"], "x86_64")
        self.assertTrue(provenance["machine_assertion"]["ok"])
        self.assertEqual(github["run_id"], "47977579704")
        self.assertEqual(github["run_attempt"], "1")
        self.assertEqual(github["workflow"], "experiment-capture")
        self.assertEqual(github["job"], "capture-signals")
        self.assertEqual(github["ref_name"], "trial/b4-signals")
        self.assertEqual(
            github["sha"], "eb76a9f72377ee77b79f66bcf787c2ba81ed7a48"
        )
        self.assertEqual(
            set(self.samples), {"mdutil.missing_path", "stat.size_exact"}
        )

        for sample_id, record in self.samples.items():
            with self.subTest(sample=sample_id):
                self.assertTrue(record["published"])
                self.assertTrue(record["required"])
                self.assertIsNone(record["spawn_error"])
                self.assertFalse(record["timed_out"])
                status_file = self.raw[(sample_id, "status")]
                self.assertEqual(
                    status_file, f"{record['status']}\n".encode("ascii")
                )
                self.assertEqual(
                    int(status_file.decode("ascii")), record["status"]
                )
                for stream in ("stdout", "stderr"):
                    data = self.raw[(sample_id, stream)]
                    self.assertEqual(len(data), record[stream]["bytes"])
                    self.assertEqual(_sha256(data), record[stream]["sha256"])

    def test_historical_nonzero_expectation_was_wrong_but_preserved(self) -> None:
        record = self.samples["mdutil.missing_path"]
        self.assertEqual(record["expected"], "nonzero")
        self.assertFalse(record["expectation_met"])
        self.assertEqual(record["status"], 0)
        self.assertEqual(
            self.raw[("mdutil.missing_path", "status")], b"0\n"
        )

        replay = {
            item["id"]: item for item in self.replays["replays"]
        }["mdutil.missing_path"]
        self.assertEqual(replay["historical_manifest_expected"], "nonzero")
        self.assertFalse(replay["historical_expectation_met"])
        self.assertEqual(replay["expected"], "zero")
        self.assertEqual(
            replay["expected_stdout_sha256"],
            record["stdout"]["sha256"],
        )

    def test_stat_size_exact_stream_replays_through_production_helper(self) -> None:
        record = self.samples["stat.size_exact"]
        stdout = self.raw[("stat.size_exact", "stdout")]
        self.assertEqual(record["status"], 0)
        self.assertEqual(stdout, b"6\n")
        self.assertEqual(self.raw[("stat.size_exact", "stderr")], b"")
        self.assertEqual(
            record["argv"],
            ["/usr/bin/stat", "-f", "%z", record["subject"]["path"]],
        )
        self.assertEqual(record["expected_stdout"]["text"], "6\n")
        self.assertEqual(record["expected_stdout"]["sha256"], _sha256(stdout))
        self.assertEqual(record["subject"]["bytes"], 6)
        self.assertEqual(record["subject"]["content_utf8"], "ferun\n")
        self.assertEqual(
            record["subject"]["sha256"], _sha256(b"ferun\n")
        )
        self.assertTrue(collector.expectation_met(
            status=0,
            stdout=stdout,
            timed_out=False,
            spawn_error=None,
            expected="zero",
            expected_stdout=b"6\n",
        ))

        body = _shell_function_body("stat_size")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            captured = root / "stat.stdout"
            captured.write_bytes(stdout)
            log = root / "stat.args"
            command = bin_dir / "stat"
            command.write_text(
                "#!/bin/sh\n"
                f"printf '%s\\n' \"$@\" > {shlex.quote(str(log))}\n"
                f"cat {shlex.quote(str(captured))}\n",
                encoding="utf-8",
            )
            command.chmod(0o755)
            env = dict(os.environ)
            env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
            run = subprocess.run(
                ["bash", "-c", f"set -euo pipefail\n{body}\nstat_size /fixture"],
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
            self.assertEqual(
                run.returncode, 0,
                f"stat_size failed: stdout={run.stdout!r} "
                f"stderr={run.stderr!r}",
            )
            self.assertEqual(run.stdout.strip(), "6")
            self.assertEqual(
                log.read_text().splitlines(), ["-f", "%z", "/fixture"]
            )

    def test_missing_path_status_zero_is_a_useful_negative(self) -> None:
        record = self.samples["mdutil.missing_path"]
        stdout = self.raw[("mdutil.missing_path", "stdout")]
        path = Path(record["subject"]["path"])
        self.assertEqual(record["status"], 0)
        self.assertEqual(
            record["argv"], ["/usr/bin/mdutil", "-s", str(path)]
        )
        self.assertFalse(record["subject"]["exists_before"])
        self.assertEqual(self.raw[("mdutil.missing_path", "stderr")], b"")
        self.assertEqual(stdout, collector.invalid_path_stdout(path))
        self.assertIsNone(record["expected_stdout"])
        replay = {
            item["id"]: item for item in self.replays["replays"]
        }["mdutil.missing_path"]
        self.assertEqual(replay["expected_stdout_sha256"], _sha256(stdout))

        original = collector.expectation_met(
            status=0,
            stdout=stdout,
            timed_out=False,
            spawn_error=None,
            expected="nonzero",
            expected_stdout=None,
        )
        corrected = collector.expectation_met(
            status=0,
            stdout=stdout,
            timed_out=False,
            spawn_error=None,
            expected="zero",
            expected_stdout=collector.invalid_path_stdout(path),
        )
        self.assertFalse(original)
        self.assertTrue(corrected)

        module = _module(_embedded("VOLUME_VERIFY_PY"), "mdutil-negative")
        result = {
            "returncode": record["status"],
            "stdout": stdout.decode("utf-8"),
            "stderr": "",
        }
        self.assertFalse(module["mdutil_reports_disabled"](result))
        nonzero = dict(result, returncode=1)
        self.assertFalse(module["mdutil_reports_disabled"](nonzero))

    def test_collector_plan_uses_corrected_expectations_and_usage_gate(self) -> None:
        missing = Path(self.samples["mdutil.missing_path"]["subject"]["path"])
        specs = {
            spec["sample_id"]: spec
            for spec in collector.signal_sample_specs(
                missing, Path("/private/tmp/stat-size-scratch.txt")
            )
        }
        self.assertEqual(
            set(specs),
            {"mdutil.usage_no_argv", "mdutil.missing_path", "stat.size_exact"},
        )
        self.assertEqual(specs["mdutil.missing_path"]["expected"], "zero")
        self.assertEqual(
            specs["mdutil.missing_path"]["expected_stdout"],
            collector.invalid_path_stdout(missing),
        )
        self.assertEqual(
            specs["mdutil.usage_no_argv"]["argv"], [collector.MDUTIL]
        )
        self.assertEqual(specs["mdutil.usage_no_argv"]["expected"], "nonzero")
        self.assertIn(
            "not a normal", specs["mdutil.usage_no_argv"]["notes"]
        )
        self.assertTrue(collector.expectation_met(
            status=64,
            stdout=b"Usage: mdutil ...\n",
            timed_out=False,
            spawn_error=None,
            expected="nonzero",
            expected_stdout=None,
        ))
        self.assertFalse(collector.expectation_met(
            status=0,
            stdout=b"Usage: mdutil ...\n",
            timed_out=False,
            spawn_error=None,
            expected="nonzero",
            expected_stdout=None,
        ))

        gaps = {gap["id"]: gap for gap in self.replays["gaps"]}
        self.assertIn("mdutil.nonzero_status_path", gaps)
        self.assertIn("usage probe", gaps["mdutil.nonzero_status_path"]["reason"])


class UsageOnlyCaptureReplayTests(unittest.TestCase):
    """Replay run 47978735621, whose usage probe is explicitly usage-only.

    The no-argv usage sample is not a normal ``mdutil -s path`` observation: it
    exits 64 with usage text, so it only exercises the non-zero status branch.
    A normal ``mdutil -s <missing>`` still exits zero, and no normal-path
    non-zero stream is fabricated.
    """

    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest = json.loads(
            _read_exact(USAGE_FIXTURE, Path("manifest.json"))
        )
        cls.replays = json.loads(
            _read_exact(USAGE_FIXTURE, Path("replays.json"))
        )
        cls.samples = {
            record["id"]: record for record in cls.manifest["samples"]
        }
        cls.raw = {}
        for sample_id, record in cls.samples.items():
            for stream in ("stdout", "stderr"):
                cls.raw[(sample_id, stream)] = _read_exact(
                    USAGE_FIXTURE, Path(record[stream]["path"])
                )
            cls.raw[(sample_id, "status")] = _read_exact(
                USAGE_FIXTURE, Path(record["status_path"])
            )

    def test_green_corrected_capture_manifest_and_provenance(self) -> None:
        self.assertEqual(self.manifest["schema"], collector.SCHEMA)
        self.assertEqual(self.manifest["status"], "complete")
        self.assertTrue(self.manifest["ok"])
        self.assertEqual(self.manifest["errors"], [])
        provenance = self.manifest["provenance"]
        github = provenance["github"]
        self.assertEqual(provenance["runner"]["environment"], "github-hosted")
        self.assertEqual(provenance["image"]["ImageOS"], "macos26")
        self.assertEqual(provenance["machine_assertion"]["observed"], "x86_64")
        self.assertTrue(provenance["machine_assertion"]["ok"])
        self.assertEqual(github["run_id"], "47978735621")
        self.assertEqual(github["run_attempt"], "1")
        self.assertEqual(github["workflow"], "experiment-capture")
        self.assertEqual(github["job"], "capture-signals")
        self.assertEqual(github["ref_name"], "trial/b4-signals")
        self.assertEqual(
            github["sha"], "c006a71c0e4fd9387cde4425b650e5615f3674df"
        )
        self.assertEqual(
            set(self.samples),
            {"mdutil.usage_no_argv", "mdutil.missing_path", "stat.size_exact"},
        )

        for sample_id, record in self.samples.items():
            with self.subTest(sample=sample_id):
                self.assertTrue(record["published"])
                self.assertTrue(record["required"])
                self.assertTrue(record["expectation_met"])
                self.assertIsNone(record["spawn_error"])
                self.assertFalse(record["timed_out"])
                status_file = self.raw[(sample_id, "status")]
                self.assertEqual(
                    status_file, f"{record['status']}\n".encode("ascii")
                )
                for stream in ("stdout", "stderr"):
                    data = self.raw[(sample_id, stream)]
                    self.assertEqual(len(data), record[stream]["bytes"])
                    self.assertEqual(_sha256(data), record[stream]["sha256"])

    def test_usage_no_argv_is_status_64_and_labelled_usage_only(self) -> None:
        record = self.samples["mdutil.usage_no_argv"]
        self.assertEqual(record["argv"], [collector.MDUTIL])
        self.assertEqual(record["expected"], "nonzero")
        self.assertEqual(record["status"], 64)
        self.assertEqual(
            self.raw[("mdutil.usage_no_argv", "status")], b"64\n"
        )
        self.assertEqual(self.raw[("mdutil.usage_no_argv", "stderr")], b"")
        stdout = self.raw[("mdutil.usage_no_argv", "stdout")]
        self.assertEqual(len(stdout), 1280)
        self.assertIn(b"Usage: mdutil", stdout)
        self.assertEqual(record["subject"]["kind"], "usage_error")
        self.assertIsNone(record["expected_stdout"])
        self.assertIn("not a normal", record["notes"])

        replay = {
            item["id"]: item for item in self.replays["replays"]
        }["mdutil.usage_no_argv"]
        self.assertEqual(replay["scope"], "usage-only")
        self.assertEqual(replay["expected"], "refused")
        self.assertEqual(replay["captured_status"], 64)
        self.assertFalse(replay["normal_path_nonzero"])
        self.assertEqual(replay["normal_path_missing_status"], 0)
        self.assertEqual(
            replay["expected_stdout_sha256"], record["stdout"]["sha256"]
        )

        gaps = {gap["id"]: gap for gap in self.replays["gaps"]}
        self.assertIn("mdutil.nonzero_status_path", gaps)

    def test_production_status_gate_refuses_usage_only_stream(self) -> None:
        record = self.samples["mdutil.usage_no_argv"]
        stdout = self.raw[("mdutil.usage_no_argv", "stdout")]
        module = _module(_embedded("VOLUME_VERIFY_PY"), "mdutil-usage-only")
        captured = {
            "returncode": record["status"],
            "stdout": stdout.decode("utf-8"),
            "stderr": "",
        }
        self.assertFalse(module["mdutil_reports_disabled"](captured))
        # The usage text never claims "disabled"/"not indexed"; even a zero
        # status must not turn it into disabled evidence.
        self.assertFalse(
            module["mdutil_reports_disabled"](dict(captured, returncode=0))
        )
        # The only accepted shape is exit zero plus explicit disabled text.
        self.assertTrue(
            module["mdutil_reports_disabled"](
                {"returncode": 0, "stdout": "Indexing disabled.\n", "stderr": ""}
            )
        )

    def test_normal_missing_path_stays_status_zero(self) -> None:
        record = self.samples["mdutil.missing_path"]
        self.assertEqual(record["status"], 0)
        self.assertEqual(
            self.raw[("mdutil.missing_path", "status")], b"0\n"
        )
        path = Path(record["subject"]["path"])
        stdout = self.raw[("mdutil.missing_path", "stdout")]
        self.assertEqual(stdout, collector.invalid_path_stdout(path))
        self.assertFalse(record["subject"]["exists_before"])


if __name__ == "__main__":
    unittest.main()