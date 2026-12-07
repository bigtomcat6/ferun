import contextlib
import io
import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from capture_hosted_samples import (
    Collector, SampleSpec, capture_launchctl, capture_rust_and_macho, main,
)


class CaptureBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.collector = Collector(self.root / "artifact", self.root / "work")

    def test_print_samples_publish_only_exact_gui_absence_and_keep_status(self):
        label = "io.github.ferun.capture." + "a" * 32
        gui = f"gui/501/{label}"
        system = f"system/{label}"
        absent = f'Bad request.\r\nCould not find service "{label}" in domain for user gui: 501\r\n'.encode()
        marker = b"untrusted-field-name = untrusted-value"
        rows = [
            (gui, "nonzero", 113, b"", absent, True),
            (gui, "nonzero", 0, marker, b"", False),
            (gui, "zero", 0, marker, b"", False),
            (gui, "nonzero", 113, marker, absent, False),
            (gui, "nonzero", 113, b"", absent + marker, False),
            (gui, "nonzero", 113, b"", absent.replace(b"501", b"502"), False),
            (gui, "nonzero", 1, b"", absent, False),
            (system, "nonzero", 113, b"", marker, False),
        ]
        log = io.StringIO()
        with contextlib.redirect_stdout(log):
            for n, (target, expected, status, stdout, stderr, published) in enumerate(rows):
                with self.subTest(n=n):
                    sample_id = f"launchctl.print_{n}"
                    argv = ("/bin/launchctl", "print", target)
                    result = subprocess.CompletedProcess(argv, status, stdout, stderr)
                    with patch("capture_hosted_samples.subprocess.run", return_value=result):
                        record = self.collector.capture(SampleSpec(
                            sample_id, "launchctl", argv, str(self.root), expected=expected,
                        ))
                    self.assertEqual(record["published"], published)
                    self.assertEqual((self.collector.out / record["status_path"]).read_bytes(), f"{status}\n".encode())
                    for suffix, data in (("stdout", stdout), ("stderr", stderr)):
                        path = self.collector.raw / f"{sample_id}.{suffix}"
                        if published:
                            self.assertEqual(path.read_bytes(), data)
                        else:
                            self.assertFalse(path.exists())
                            self.assertNotIn(suffix, record)
        manifest = self.collector.write_artifacts()
        self.assertNotIn("untrusted-", json.dumps(manifest) + log.getvalue())

    def test_collision_does_not_mutate_the_target(self):
        def live_job(argv, **kwargs):
            self.assertEqual(argv[:2], ["/bin/launchctl", "print"])
            return subprocess.CompletedProcess(argv, 0, b"synthetic live job", b"")

        with patch("capture_hosted_samples.subprocess.run", side_effect=live_job):
            with self.assertRaisesRegex(RuntimeError, "refusing to bootstrap"):
                capture_launchctl(self.collector, self.collector.work)
        self.assertEqual(len(self.collector.records), 1)
        self.assertFalse(self.collector.records[0]["published"])

    def test_cargo_invocations_use_the_pinned_compiler(self):
        with patch.dict(os.environ, {"CAPTURE_CARGO": "/usr/bin/true", "CAPTURE_RUSTC": "/usr/bin/false"}), \
             patch.object(self.collector, "capture", return_value={"expectation_met": False}) as capture:
            capture_rust_and_macho(self.collector, self.collector.work, want_cargo=True,
                                   want_macho=False, want_dwarfdump=False, want_lldb=False)
        specs = [call.args[0] for call in capture.call_args_list if call.args[0].argv[0] == "/usr/bin/true"]
        self.assertTrue(specs)
        for spec in specs:
            self.assertEqual(spec.env.get("RUSTC"), "/usr/bin/false")

    def test_budget_clips_probe_timeout_and_prevents_further_spawns(self):
        self.collector.deadline = time.monotonic() + 1
        argv = ("/usr/bin/true",)
        with patch("capture_hosted_samples.subprocess.run", return_value=subprocess.CompletedProcess(argv, 0, b"", b"")) as run:
            self.collector.capture(SampleSpec("meta.first", "meta", argv, str(self.root)))
            self.assertGreater(run.call_args.kwargs["timeout"], 0)
            self.assertLessEqual(run.call_args.kwargs["timeout"], 1)
            self.collector.deadline = time.monotonic() - 1
            with self.assertRaises(TimeoutError):
                self.collector.capture(SampleSpec("meta.second", "meta", argv, str(self.root)))
            self.assertEqual(run.call_count, 1)

    def test_rejects_unhosted_or_existing_output_before_collecting(self):
        env = {"GITHUB_ACTIONS": "true", "RUNNER_TEMP": str(self.root)}
        for runner, out in (("self-hosted", self.root / "fresh"),
                            ("github-hosted", self.collector.out),
                            ("github-hosted", self.root)):
            with self.subTest(runner=runner, out=out):
                with (patch.dict(os.environ, {**env, "RUNNER_ENVIRONMENT": runner}),
                      patch("capture_hosted_samples.platform.system", return_value="Darwin"),
                      patch("capture_hosted_samples.Collector", side_effect=AssertionError("must fail before capture")),
                      contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error):
                    main(["--out", str(out)])
                self.assertEqual(error.exception.code, 2)
