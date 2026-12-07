"""Inert checks for the shared measured Cargo env and hosted binary seam.

The scenario runner must not hand the installed Git hook a different Cargo
world from the measured builds: the hook can then seed with an ambient
``CARGO_HOME``/``CARGO_INCREMENTAL`` that the build never used.  These tests
inspect the script and tracked fixture only; they never mount, install, build,
or run Ferun.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "tools" / "experiment" / "scripts" / "scenario-one-apfs.sh"
FIXTURE = ROOT / "tools" / "experiment" / "fixtures" / "scenario-one-workspace"


def _function_body(text: str, name: str) -> str:
    start = text.index(f"\n{name}() {{")
    end = text.index("\n}\n", start) + 3
    return text[start:end]


class SharedCargoEnvironmentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = SCRIPT.read_text(encoding="utf-8")

    def test_git_measured_inherits_the_same_sanitized_cargo_env(self) -> None:
        body = _function_body(self.text, "git_measured")
        self.assertIn('"${measured_env[@]}"', body)
        self.assertIn('GIT_CONFIG_NOSYSTEM=1', body)
        self.assertIn('GIT_CONFIG_GLOBAL="$MEASURED_HOME/.gitconfig"', body)
        self.assertIn('GIT_TERMINAL_PROMPT=0', body)
        self.assertIn('/usr/bin/git "$@"', body)

    def test_measured_env_contains_ci_incremental_compiler_and_path_policy(self) -> None:
        start = self.text.index("measured_unset=()")
        end = self.text.index("\ncase \"$ARM\" in ferun|ferun-members)", start)
        block = self.text[start:end]
        for required in (
            'CARGO_HOME="$MEASURED_CARGO_HOME"',
            "CI=1",
            "CARGO_CACHE_RUSTC_INFO=0",
            'PATH="$MEASURED_PATH"',
            'RUSTC="$STOCK_RUSTC"',
            'RUSTDOC="$STOCK_RUSTDOC"',
            "RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
            "RUSTC_WRAPPER",
            "CARGO_TARGET_DIR",
            "CARGO_BUILD_TARGET",
            "RUSTC_BOOTSTRAP",
        ):
            self.assertIn(required, block)
        self.assertIn("measured_unset+=(CARGO_INCREMENTAL)", block)
        self.assertIn("measured_export+=(CARGO_INCREMENTAL=1)", block)
        self.assertIn('measured_env+=(-u "$name")', block)
        self.assertIn("enter_measured_env()", block)

    def test_prefetch_is_host_scoped_and_rejects_a_windows_only_download(self) -> None:
        self.assertRegex(
            self.text,
            r'fetch --locked \\\n\s+--target "\$STOCK_HOST_TRIPLE"',
        )
        self.assertRegex(
            self.text,
            r'metadata --locked --offline --filter-platform '
            r'"\$STOCK_HOST_TRIPLE"',
        )
        self.assertIn("windows-link-0.2.1.crate", self.text)
        self.assertIn("windows_only_crate_not_downloaded", self.text)

    def test_hosted_binary_is_verified_and_tests_run_without_cargo(self) -> None:
        self.assertIn('FERUN_HOSTED_BINARY="${FERUN_HOSTED_BINARY:-}"', self.text)
        self.assertIn('FERUN_HOSTED_TEST_DIR="${FERUN_HOSTED_TEST_DIR:-}"', self.text)
        self.assertIn("FERUN_HOSTED_BINARY_SHA256", self.text)
        self.assertIn("run_hosted_test_process()", self.text)
        body = _function_body(self.text, "run_hosted_test_process")
        self.assertIn('cd "$A_SRC"', body)
        self.assertIn('export FERUN_HOSTED_SOURCE_ROOT="$A_SRC"', body)
        self.assertIn('"$binary" "$@"', body)
        self.assertIn('"$STOCK_CARGO" test --locked --test "$test" -- "$@"', body)
        self.assertIn("enter_measured_env", self.text)
        self.assertIn("SCENARIO_ALLOW_LOCAL_BUILD", self.text)
        for line in self.text.splitlines():
            self.assertFalse(
                "measured_env[@]" in line and "run_hosted_test_process" in line,
                line,
            )


class ScenarioFixtureWindowsDependencyTests(unittest.TestCase):
    def test_fixture_has_one_pinned_windows_only_registry_dependency(self) -> None:
        manifest = tomllib.loads((FIXTURE / "Cargo.toml").read_text(encoding="utf-8"))
        self.assertEqual(manifest["workspace"]["members"], ["leptos", "leptos-core"])
        leptos = tomllib.loads(
            (FIXTURE / "leptos" / "Cargo.toml").read_text(encoding="utf-8")
        )
        self.assertEqual(
            leptos["target"]["cfg(windows)"]["dependencies"],
            {"windows-link": "=0.2.1"},
        )

        lock = tomllib.loads((FIXTURE / "Cargo.lock").read_text(encoding="utf-8"))
        packages = {package["name"]: package for package in lock["package"]}
        self.assertEqual(packages["windows-link"]["version"], "0.2.1")
        self.assertEqual(
            packages["windows-link"]["source"],
            "registry+https://github.com/rust-lang/crates.io-index",
        )
        self.assertIn("windows-link", packages["leptos"]["dependencies"])


TEST_NAMES = (
    "hosted_seed_env",
    "hosted_gc_modern",
    "hosted_gc_loose",
    "hosted_maintenance",
    "hosted_seed_platforms",
)


class HostedArtifactVerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "hosted"
        self.root.mkdir()
        self.ferun = self.root / "ferun"
        self.ferun.write_bytes(b"#!/bin/sh\nexit 0\n")
        self.ferun.chmod(0o755)
        self.tests = {}
        for index, name in enumerate(TEST_NAMES):
            path = self.root / name
            path.write_bytes(b"\xcf\xfa\xed\xfe" + bytes([index]) + b"test" * 32)
            path.chmod(0o755)
            self.tests[name] = path

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _digest(self, path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def _test_digests(self) -> str:
        return ",".join(
            f"{name}={self._digest(path)}" for name, path in self.tests.items()
        )

    def _run(self, ferun_sha: str, tests: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [
                os.environ.get("BASH", "bash"),
                str(SCRIPT),
                "--hosted-artifact-verify",
                str(self.root),
                ferun_sha,
                tests,
            ],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_exact_producer_digests_are_accepted(self) -> None:
        result = self._run(self._digest(self.ferun), self._test_digests())
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["ferun"]["sha256"], self._digest(self.ferun))
        self.assertEqual(set(payload["tests"]), set(TEST_NAMES))

    def test_wrong_or_missing_digest_is_rejected(self) -> None:
        result = self._run("0" * 64, self._test_digests())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("published Ferun digest", result.stderr)
        wrong = self._test_digests().replace(
            f"hosted_gc_modern={self._digest(self.tests['hosted_gc_modern'])}",
            f"hosted_gc_modern={'1' * 64}",
        )
        result = self._run(self._digest(self.ferun), wrong)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("hosted_gc_modern digest", result.stderr)
        missing = ",".join(
            entry
            for entry in self._test_digests().split(",")
            if not entry.startswith("hosted_gc_loose=")
        )
        result = self._run(self._digest(self.ferun), missing)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("allowlist is missing", result.stderr)

    def test_zero_harness_allowlist_is_fatal(self) -> None:
        result = self._run(self._digest(self.ferun), "")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("allowlist is missing", result.stderr)
        self.assertIn("exactly 5 executables", result.stderr)

    def test_missing_executable_is_rejected_even_with_a_plausible_digest(self) -> None:
        expected = self._test_digests()
        self.tests["hosted_gc_modern"].unlink()
        result = self._run(self._digest(self.ferun), expected)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing or not executable", result.stderr)


if __name__ == "__main__":
    unittest.main()
