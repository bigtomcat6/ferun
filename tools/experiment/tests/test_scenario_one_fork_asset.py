"""Inert regression for the scenario-one pinned fork asset download.

No network, GitHub API, cargo, mount, or install is used.  A stub ``curl`` on
PATH returns scripted HTTP statuses while the real tar/hash tools validate the
archive.  The tests cover a retry after HTTP 403, a persistent 403 whose
literal final URL+status is reported, and a digest mismatch that stops before
extraction/install.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "scenario-one-apfs.sh"
BASH = os.environ.get("BASH", "bash")
FORK_URL = (
    "https://github.com/huacnlee/cargo/releases/download/v0.103.0-2/"
    "cargo-0.103.0-2-x86_64-apple-darwin.tar.gz"
)
STUB_CURL = """#!/usr/bin/env bash
set -euo pipefail
state="$STUB_STATE"
count_file="$state/count"
count=0
[ ! -f "$count_file" ] || count="$(cat "$count_file")"
count=$((count + 1))
printf '%s\\n' "$count" > "$count_file"
status="$(sed -n "${count}p" "$state/statuses")"
[ -n "$status" ] || status="$(tail -n 1 "$state/statuses")"
out=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "-o" ]; then out="$arg"; fi
  prev="$arg"
done
if [ "$status" = "200" ]; then
  cp "$STUB_ARCHIVE" "$out"
fi
printf '%s\\n%s\\n' "$status" "$STUB_EFFECTIVE_URL"
"""


class ForkAssetTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.state = self.root / "state"
        self.state.mkdir()
        stub = self.bin / "curl"
        stub.write_text(STUB_CURL, encoding="utf-8")
        stub.chmod(0o755)
        self.source_archive = self.root / "source.tar.gz"
        self.archive = self.root / "asset.tar.gz"

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _make_archive(self) -> str:
        source = self.root / "source"
        source.mkdir()
        payload = source / "cargo"
        payload.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        payload.chmod(0o755)
        subprocess.run(
            ["tar", "-czf", str(self.source_archive), "-C", str(source), "cargo"],
            check=True,
        )
        return hashlib.sha256(self.source_archive.read_bytes()).hexdigest()

    def _run(self, statuses: list[str], expected: str) -> subprocess.CompletedProcess:
        (self.state / "statuses").write_text(
            "\n".join(statuses) + "\n", encoding="utf-8"
        )
        env = os.environ.copy()
        env.update(
            {
                "PATH": str(self.bin) + os.pathsep + env["PATH"],
                "STUB_STATE": str(self.state),
                "STUB_ARCHIVE": str(self.source_archive),
                "STUB_EFFECTIVE_URL": FORK_URL,
                "SCENARIO_FORK_FETCH_ATTEMPTS": "3",
                "SCENARIO_FORK_FETCH_DELAY": "0",
            }
        )
        return subprocess.run(
            [
                BASH,
                str(SCRIPT),
                "--fork-asset-verify",
                FORK_URL,
                expected,
                str(self.archive),
            ],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def _attempts(self) -> int:
        return int((self.state / "count").read_text(encoding="utf-8").strip())

    def test_retry_after_403_then_success(self) -> None:
        digest = self._make_archive()
        result = self._run(["403", "200"], digest)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self._attempts(), 2)
        self.assertEqual(hashlib.sha256(self.archive.read_bytes()).hexdigest(), digest)
        self.assertIn(f"observed_sha256={digest}", result.stdout)
        self.assertTrue((self.root / "asset.tar.gz.extract" / "cargo").is_file())

    def test_persistent_403_reports_literal_url_and_status(self) -> None:
        self._make_archive()
        result = self._run(["403", "403", "403"], "0" * 64)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self._attempts(), 3)
        self.assertIn(f"url={FORK_URL}", result.stderr)
        self.assertIn("status=403", result.stderr)
        self.assertFalse(self.archive.exists())

    def test_hash_mismatch_blocks_before_extraction(self) -> None:
        self._make_archive()
        result = self._run(["200"], "0" * 64)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self._attempts(), 1)
        self.assertIn("SHA-256 mismatch", result.stderr)
        self.assertFalse((self.root / "asset.tar.gz.extract").exists())


if __name__ == "__main__":
    unittest.main()