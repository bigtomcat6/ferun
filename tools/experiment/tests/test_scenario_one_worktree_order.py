"""Inert regressions for the scenario-one worktree add / install order.

The donor ``wt-0`` must be added before the product install because the
owner-controlled inputs document names that worktree.  That donor add therefore
cannot carry installed-hook evidence.  Only post-install recipient adds may be
gated on the actual ``--reuse-members`` hook flag captured from the validated
install report.

These tests extract the production shell function and exercise it with inert
stubs: no Git, cargo, mount, launchd, ferun binary or scheduler is used.
"""

from __future__ import annotations

import os
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "scenario-one-apfs.sh"
BASH = os.environ.get("BASH", "bash")


def _function_body(name: str) -> str:
    text = SCRIPT.read_text(encoding="utf-8")
    start = text.index(f"\n{name}() {{")
    end = text.index("\n}\n\n", start)
    return text[start:end + 2]


class WorktreeInstallOrderTests(unittest.TestCase):
    def _run(self, *, arm: str, install_active: str,
             install_member_reuse: str, index: int, measure: str,
             stop_after_guard: bool = False) -> subprocess.CompletedProcess:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            for relative in ("raw/logs", "report/seed", "report/df",
                             "maintenance", "git", "mount"):
                (root / relative).mkdir(parents=True)
            sentinel = (
                'write_maintenance_inputs() { echo REACHED_POST_GUARD; exit 42; }'
                if stop_after_guard
                else 'write_maintenance_inputs() { return 0; }'
            )
            body = "\n".join([
                "set -euo pipefail",
                _function_body("create_worktree"),
                f"ARM={shlex.quote(arm)}",
                "ferun_arm=1",
                f"INSTALL_ACTIVE={shlex.quote(install_active)}",
                f"INSTALL_MEMBER_REUSE={shlex.quote(install_member_reuse)}",
                "INSTALL_REUSE_FLAG=--reuse-members",
                "INSTALL_PROFILE_SHA256=pin",
                f"GIT_ROOT={shlex.quote(str(root / 'git'))}",
                f"RAW_DIR={shlex.quote(str(root / 'raw'))}",
                f"REPORT_DIR={shlex.quote(str(root / 'report'))}",
                f"BASE={shlex.quote(str(root / 'base'))}",
                f"GIT_DIR={shlex.quote(str(root / 'git.git'))}",
                "LEPTOS_COMMIT=deadbeef",
                f"MOUNT={shlex.quote(str(root / 'mount'))}",
                "MEASUREMENT_DEVICE=/dev/inert",
                "MEASUREMENT_ST_DEV=1",
                "cargo_canonical=/inert/cargo",
                "PYTHON=python3",
                "log() { :; }",
                "emit() { :; }",
                "block() { echo BLOCK; exit 90; }",
                'fail_arm() { printf "FAILED: %s\\n" "$*"; exit 1; }',
                sentinel,
                "df_used_stable() { echo 1024; }",
                'git_measured() { mkdir -p "$GIT_ROOT/wt-0" "$GIT_ROOT/wt-1"; }',
                "mkdir -p \"$RAW_DIR/logs\" \"$REPORT_DIR/df\"",
                f"create_worktree {index} {shlex.quote(measure)}",
            ])
            return subprocess.run(
                [BASH, "-c", body], text=True, capture_output=True, check=False
            )

    def test_production_order_adds_the_donor_before_install(self) -> None:
        text = SCRIPT.read_text(encoding="utf-8")
        donor = text.index("\ncreate_worktree 0 pre-post-fetch\n")
        install = text.index(
            'case "$ARM" in ferun|ferun-members) ferun_install ;; esac'
        )
        recipient = text.index('\n  create_worktree "$i" post-fetch\n')
        self.assertLess(donor, install)
        self.assertLess(install, recipient)

    def test_member_donor_add_before_install_is_not_gated_on_later_evidence(
        self,
    ) -> None:
        result = self._run(
            arm="ferun-members", install_active="0",
            install_member_reuse="0", index=0, measure="pre-post-fetch",
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_member_recipient_without_captured_opt_in_fails_closed(self) -> None:
        result = self._run(
            arm="ferun-members", install_active="1",
            install_member_reuse="0", index=1, measure="post-fetch",
            stop_after_guard=True,
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(
            "ferun-members requires the explicit --reuse-members "
            "install/hook flag before wt-1 is added",
            result.stdout,
        )
        self.assertNotIn("REACHED_POST_GUARD", result.stdout)

    def test_member_recipient_with_captured_opt_in_passes_the_gate(self) -> None:
        result = self._run(
            arm="ferun-members", install_active="1",
            install_member_reuse="1", index=1, measure="post-fetch",
            stop_after_guard=True,
        )
        self.assertEqual(result.returncode, 42, result.stderr)
        self.assertIn("REACHED_POST_GUARD", result.stdout)

    def test_basic_recipient_rejects_unexpected_member_enablement(self) -> None:
        result = self._run(
            arm="ferun", install_active="1",
            install_member_reuse="1", index=1, measure="post-fetch",
            stop_after_guard=True,
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(
            "ferun basic arm must stay cold; the installed hook unexpectedly "
            "enables member reuse before wt-1",
            result.stdout,
        )
        self.assertNotIn("REACHED_POST_GUARD", result.stdout)


if __name__ == "__main__":
    unittest.main()