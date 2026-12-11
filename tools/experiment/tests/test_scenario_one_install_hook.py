"""Inert regressions for the scenario-one product install / hook seam.

No network, cargo, mount, launchd, ferun binary, or scheduler is used.  The
tests feed the exact contract shapes to the runner's inert entry points:

* ``--install-report-verify`` validates the public install report plus the
  durable receipt, the pinned slim-debuginfo bytes, and the measured Git hook;
* ``--hook-evidence-verify`` reconciles the real post-checkout hook evidence line with the Git
  boundary and refuses a silent best-effort miss;
* ``--maintenance-outcomes-verify`` enforces Task1's additive outcomes: a
  refused/no-change row is never executed, and the measured dedupe is only the
  proven report-only-modern-layout zero change.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "scenario-one-apfs.sh"
BASH = os.environ.get("BASH", "bash")
PIN = "cb4bf3a38bf1eb7bb19d5a72ea171f2a56ed04652653ff4fe82fa372fa2c1d24"
HOOK_NAME = "post-checkout"
MANAGED_BLOCK = (
    b"# >>> ferun-managed slim-debuginfo v1 begin >>>\n"
    b"[profile.dev]\n"
    b'debug = "line-tables-only"\n'
    b"\n"
    b'[profile.dev.package."*"]\n'
    b"debug = false\n"
    b"# <<< ferun-managed slim-debuginfo v1 end <<<\n"
)
TAG = b"Signature: 8a477f597d28d172789f06886806bc55\n"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


class ScenarioInstallHookTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.home = self.root / "home"
        self.cargo_home = self.home / ".cargo"
        self.state = self.home / "Library" / "Application Support" / "ferun"
        self.launch_agents = self.home / "Library" / "LaunchAgents"
        self.hook_root = self.root / "git-root"
        self.ferun = self.root / "bin" / "ferun"
        self.cargo = self.root / "toolchain" / "cargo"
        self.inputs = self.root / "maintenance" / "inputs.json"
        self.nonce = "0123456789abcdef0123456789abcdef"
        self.label = f"io.github.ferun.maintenance.{self.nonce}"
        for path in (self.cargo_home, self.launch_agents, self.hook_root,
                     self.inputs.parent, self.state):
            path.mkdir(parents=True, exist_ok=True)
        self.ferun.parent.mkdir(parents=True, exist_ok=True)
        self.cargo.parent.mkdir(parents=True, exist_ok=True)
        self.ferun.write_text("#!/bin/sh\nexit 0\n")
        self.ferun.chmod(0o755)
        self.cargo.write_text("#!/bin/sh\nexit 0\n")
        self.cargo.chmod(0o755)
        self.worktree = self.root / "worktree"
        self.worktree.mkdir()
        (self.worktree / "Cargo.toml").write_text("[workspace]\n")
        self.target = self.worktree / "target"
        self.audit = self.inputs.parent / "audit.json"
        self.inputs.write_text(json.dumps({
            "schema": "ferun.maintenance.inputs/v1",
            "targets": [{
                "worktree": str(self.worktree),
                "target": str(self.target),
                "cargo": str(self.cargo),
                "audit": str(self.audit),
            }],
        }, indent=2, sort_keys=True) + "\n")
        (self.cargo_home / "config.toml").write_bytes(MANAGED_BLOCK)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [BASH, str(SCRIPT), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def _install_fixture(self, mode: str = "basic",
                         reuse_flag: str | None = None) -> tuple[Path, Path]:
        hook_path = self.hook_root / HOOK_NAME
        if reuse_flag is None:
            reuse_flag = (
                "--no-local-reuse" if mode == "basic" else "--reuse-members"
            )
        reuse = f"local_reuse_flag='{reuse_flag}'"
        hook_path.write_text(
            "#!/bin/sh\n"
            "# >>> ferun-managed git post-checkout v1 begin >>>\n"
            f"ferun_executable='{self.ferun}'\n"
            f"maintenance_inputs='{self.inputs}'\n"
            f"pinned_cargo='{self.cargo}'\n"
            f"{reuse}\n"
            "# <<< ferun-managed git post-checkout v1 end <<<\n"
        )
        hook_sha = sha256_file(hook_path)
        definition = self.launch_agents / "io.github.ferun.maintenance.plist"
        definition.write_text("<plist/>\n")
        stdout = self.state / f"{self.label}.stdout.log"
        stderr = self.state / f"{self.label}.stderr.log"
        stdout.write_bytes(b"")
        stderr.write_bytes(b"")
        service_target = f"gui/{os.geteuid()}/{self.label}"
        receipt = {
            "schema": "ferun.install.receipt/v1",
            "pending": False,
            "version": "0.1.0",
            "argv": [str(self.ferun), "maintain", "--inputs", str(self.inputs)],
            "inputs": str(self.inputs),
            "ferun_executable": str(self.ferun),
            "cargo": str(self.cargo),
            "no_local_reuse": mode == "basic",
            "platform": "launchd",
            "hook": {
                "hooks_dir": str(self.hook_root),
                "hook_path": str(hook_path),
                "contents": list(hook_path.read_bytes()),
                "sha256": hook_sha,
                "chained": ["repository_default"],
                "original": None,
                "forwarders": [],
            },
            "git": {
                "effective_hooks_path": str(self.hook_root),
                "set_global": True,
            },
            "profile": {
                "path": str(self.cargo_home / "config.toml"),
                "inserted": list(MANAGED_BLOCK),
                "inserted_sha256": PIN,
                "original_was_absent": True,
            },
            "scheduler": {
                "platform": "launchd",
                "definition_dir": str(self.launch_agents),
                "files": [{
                    "path": str(definition),
                    "sha256": sha256_file(definition),
                    "contents": list(definition.read_bytes()),
                    "launchd_nonce": self.nonce,
                    "launchd_argv": [
                        str(self.ferun), "maintain", "--inputs", str(self.inputs)
                    ],
                    "launchd_evidence": {
                        "service_target": service_target,
                        "environment": [
                            {"name": "HOME", "value": str(self.home)},
                            {"name": "CARGO_HOME", "value": str(self.cargo_home)},
                        ],
                        "stdout_path": str(stdout),
                        "stderr_path": str(stderr),
                        "stdout_log": {
                            "path": str(stdout),
                            "device": os.lstat(stdout).st_dev,
                            "inode": os.lstat(stdout).st_ino,
                            "mode": os.lstat(stdout).st_mode,
                        },
                        "stderr_log": {
                            "path": str(stderr),
                            "device": os.lstat(stderr).st_dev,
                            "inode": os.lstat(stderr).st_ino,
                            "mode": os.lstat(stderr).st_mode,
                        },
                    },
                }],
                "registered": True,
            },
        }
        receipt_path = self.state / "install-receipt.json"
        receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
        report = {
            "schema": "ferun.install/v1",
            "action": "install",
            "changed": True,
            "argv": receipt["argv"],
            "inputs": str(self.inputs),
            "hook": {
                "hooks_dir": str(self.hook_root),
                "hook_path": str(hook_path),
                "sha256": hook_sha,
                "chained": ["repository_default"],
                "original_backup": None,
                "forwarders": [],
                "set_global_hooks_path": True,
            },
            "profile": {
                "path": str(self.cargo_home / "config.toml"),
                "sha256": PIN,
                "installed": True,
            },
            "scheduler": {
                "platform": "launchd",
                "definition_dir": str(self.launch_agents),
                "files": [str(definition)],
                "registered": True,
                "service_target": service_target,
                "stdout_path": str(stdout),
                "stderr_path": str(stderr),
            },
            "receipt": str(receipt_path),
            "maintenance_apply_supported": True,
        }
        report_path = self.root / "install.json"
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        return report_path, receipt_path

    def _verify_install(self, report: Path, mode: str = "basic") -> subprocess.CompletedProcess:
        return self._run(
            "--install-report-verify",
            "--report", str(report),
            "--pin", PIN,
            "--ferun", str(self.ferun),
            "--hook-root", str(self.hook_root),
            "--inputs", str(self.inputs),
            "--cargo", str(self.cargo),
            "--cargo-home", str(self.cargo_home),
            "--home", str(self.home),
            "--state-dir", str(self.state),
            "--mode", mode,
            "--inputs-worktree", str(self.worktree),
            "--inputs-target", str(self.target),
            "--inputs-audit", str(self.audit),
        )

    def test_exact_product_install_report_and_receipt_are_accepted(self) -> None:
        report, _ = self._install_fixture("basic")
        result = self._verify_install(report, "basic")
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["profile_sha256"], PIN)
        self.assertEqual(payload["receipt_label"], self.label)
        self.assertTrue(payload["service_target"].startswith("gui/"))
        self.assertEqual(payload["install_reuse_flag"], "--no-local-reuse")
        self.assertFalse(payload["member_reuse_enabled"])

    def test_basic_default_cold_hook_is_accepted(self) -> None:
        report, _ = self._install_fixture("basic", reuse_flag="")
        result = self._verify_install(report, "basic")
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["install_reuse_flag"], "")
        self.assertFalse(payload["member_reuse_enabled"])

    def test_members_mode_requires_the_explicit_reuse_hook(self) -> None:
        report, _ = self._install_fixture("members")
        result = self._verify_install(report, "members")
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["install_reuse_flag"], "--reuse-members")
        self.assertTrue(payload["member_reuse_enabled"])

    def test_members_hook_without_the_explicit_flag_is_rejected(self) -> None:
        report, _ = self._install_fixture("members", reuse_flag="")
        result = self._verify_install(report, "members")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("local_reuse_flag", result.stderr)
        self.assertIn("never member reuse", result.stderr)

    def test_profile_pin_mismatch_is_rejected(self) -> None:
        report, _ = self._install_fixture("basic")
        document = json.loads(report.read_text())
        document["profile"]["sha256"] = "0" * 64
        report.write_text(json.dumps(document))
        result = self._verify_install(report)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("profile pin", result.stderr)

    def test_missing_scheduler_service_target_is_rejected(self) -> None:
        report, _ = self._install_fixture("basic")
        document = json.loads(report.read_text())
        document["scheduler"].pop("service_target")
        report.write_text(json.dumps(document))
        result = self._verify_install(report)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("service_target", result.stderr)

    def test_receipt_launchd_evidence_must_match_the_report(self) -> None:
        report, receipt_path = self._install_fixture("basic")
        receipt = json.loads(receipt_path.read_text())
        receipt["scheduler"]["files"][0]["launchd_evidence"]["stdout_path"] = (
            str(self.state / "other.log")
        )
        receipt_path.write_text(json.dumps(receipt))
        result = self._verify_install(report)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("receipt launchd_evidence.stdout_path", result.stderr)

    # -- hook evidence -----------------------------------------------------

    def _hook_fixture(self) -> tuple[Path, Path, Path]:
        donor = self.root / "wt-0"
        donor.mkdir(exist_ok=True)
        (donor / "Cargo.toml").write_text("[workspace]\n")
        donor_target = donor / "target"
        donor_target.mkdir(exist_ok=True)
        (donor_target / "CACHEDIR.TAG").write_bytes(TAG)
        self.target.mkdir(exist_ok=True)
        (self.target / "CACHEDIR.TAG").write_bytes(TAG)
        (self.target / "artifact.bin").write_bytes(b"seed" * 16)
        seed = {
            "schema": "ferun.seed/v1",
            "complete": True,
            "mode": "basic",
            "destination_worktree": str(self.worktree),
            "donor_worktree": str(donor),
            "published_target": str(self.target),
            "whole_target_clone": True,
            "admitted": 2,
            "excluded": 1,
            "reasons": {"unverified": 1},
            "status": "complete",
        }
        evidence = {
            "schema": "ferun.hook.seed-evidence/v1",
            "effective_cargo_home": str(self.cargo_home.resolve()),
            "worktree": str(self.worktree),
            "donor": str(donor),
            "used_before_kib": 110,
            "used_after_kib": 150,
            "before_df": {
                "samples_used_kib": [109, 110, 110],
                "used_kib": 110,
                "read_count": 3,
                "drift_kib": 1,
            },
            "after_df": {
                "samples_used_kib": [149, 150, 150],
                "used_kib": 150,
                "read_count": 3,
                "drift_kib": 1,
            },
            "seed_exit_code": 0,
            "seed": seed,
        }
        stderr = self.root / "worktree-add.stderr"
        stderr.write_text(
            "noise\nFERUN_HOOK_SEED_EVIDENCE "
            + json.dumps(evidence, sort_keys=True)
            + "\n"
        )
        return stderr, donor, self.worktree

    def _verify_hook(self, stderr: Path, donor: Path, mode: str = "basic",
                     before_git: int = 100, after_git: int = 155,
                     index: int = 1,
                     install_reuse_flag: str | None = None
                     ) -> subprocess.CompletedProcess:
        args = [
            "--stderr", str(stderr),
            "--recipient", str(self.worktree),
            "--donor", str(donor),
            "--before-git", str(before_git),
            "--after-git", str(after_git),
            "--mode", mode,
            "--index", str(index),
            "--profile-pin", PIN,
            "--cargo-home", str(self.cargo_home.resolve()),
            "--out", str(self.root / "hook-accounting.json"),
            "--seed-out", str(self.root / "seed-record.json"),
        ]
        if install_reuse_flag is not None:
            args.extend(["--install-reuse-flag", install_reuse_flag])
        return self._run("--hook-evidence-verify", *args)

    def test_hook_evidence_reconciles_git_boundary_and_seed_delta(self) -> None:
        stderr, donor, _ = self._hook_fixture()
        result = self._verify_hook(stderr, donor)
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["worktree_delta_kib"], 10)
        self.assertEqual(payload["seed_delta_kib"], 40)
        self.assertEqual(payload["git_delta_kib"], 55)
        self.assertEqual(payload["overhead_kib"], 5)
        self.assertTrue(payload["tag_verified"])
        self.assertEqual(payload["install_profile_sha256"], PIN)
        seed = json.loads((self.root / "seed-record.json").read_text())
        self.assertEqual(seed["schema"], "ferun.scenario-one.seed/v1")
        self.assertEqual(seed["growth_kib"], 40)
        self.assertEqual(seed["worktree_delta_kib"], 10)
        self.assertEqual(seed["source"], "git-post-checkout-hook")

    def test_hook_evidence_requires_before_after_df_objects_and_scalar_match(self) -> None:
        stderr, donor, _ = self._hook_fixture()
        line = stderr.read_text()
        payload = json.loads(line.split("FERUN_HOOK_SEED_EVIDENCE ", 1)[1])
        payload.pop("before_df")
        stderr.write_text("FERUN_HOOK_SEED_EVIDENCE " + json.dumps(payload) + "\n")
        result = self._verify_hook(stderr, donor)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("before_df", result.stderr)

        stderr, donor, _ = self._hook_fixture()
        line = stderr.read_text()
        payload = json.loads(line.split("FERUN_HOOK_SEED_EVIDENCE ", 1)[1])
        payload["after_df"]["used_kib"] = 151
        stderr.write_text("FERUN_HOOK_SEED_EVIDENCE " + json.dumps(payload) + "\n")
        result = self._verify_hook(stderr, donor)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("after_df.used_kib", result.stderr)

        stderr, donor, _ = self._hook_fixture()
        line = stderr.read_text()
        payload = json.loads(line.split("FERUN_HOOK_SEED_EVIDENCE ", 1)[1])
        payload["before_df"]["drift_kib"] = 99
        stderr.write_text("FERUN_HOOK_SEED_EVIDENCE " + json.dumps(payload) + "\n")
        result = self._verify_hook(stderr, donor)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("drift_kib", result.stderr)

        stderr, donor, _ = self._hook_fixture()
        line = stderr.read_text()
        payload = json.loads(line.split("FERUN_HOOK_SEED_EVIDENCE ", 1)[1])
        payload["before_df"]["samples_used_kib"] = [109, 111, 110]
        payload["before_df"]["used_kib"] = 110
        payload["before_df"]["drift_kib"] = 2
        stderr.write_text("FERUN_HOOK_SEED_EVIDENCE " + json.dumps(payload) + "\n")
        result = self._verify_hook(stderr, donor)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("consecutive equal", result.stderr)

    def test_hook_evidence_retains_exact_signed_df_split(self) -> None:
        stderr, donor, _ = self._hook_fixture()
        result = self._verify_hook(stderr, donor)
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(
            payload["seed_delta_kib"],
            payload["after_df"]["used_kib"] - payload["before_df"]["used_kib"],
        )
        seed = json.loads((self.root / "seed-record.json").read_text())
        self.assertEqual(seed["before_df"], payload["before_df"])
        self.assertEqual(seed["after_df"], payload["after_df"])

    def test_hook_evidence_requires_exact_canonical_effective_cargo_home(self) -> None:
        stderr, donor, _ = self._hook_fixture()
        line = stderr.read_text()
        payload = json.loads(line.split("FERUN_HOOK_SEED_EVIDENCE ", 1)[1])
        payload.pop("effective_cargo_home")
        stderr.write_text("FERUN_HOOK_SEED_EVIDENCE " + json.dumps(payload) + "\n")
        result = self._verify_hook(stderr, donor)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("effective_cargo_home", result.stderr)

        stderr, donor, _ = self._hook_fixture()
        line = stderr.read_text()
        payload = json.loads(line.split("FERUN_HOOK_SEED_EVIDENCE ", 1)[1])
        payload["effective_cargo_home"] = str(self.cargo_home.parent / "other-cargo")
        stderr.write_text("FERUN_HOOK_SEED_EVIDENCE " + json.dumps(payload) + "\n")
        result = self._verify_hook(stderr, donor)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("effective_cargo_home", result.stderr)

    def test_missing_hook_evidence_is_not_a_silent_success(self) -> None:
        _, donor, _ = self._hook_fixture()
        empty = self.root / "empty.stderr"
        empty.write_text("")
        result = self._verify_hook(empty, donor)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("expected exactly one", result.stderr)

    def test_nonzero_seed_exit_and_wrong_donor_are_rejected(self) -> None:
        stderr, donor, _ = self._hook_fixture()
        line = stderr.read_text()
        payload = json.loads(line.split("FERUN_HOOK_SEED_EVIDENCE ", 1)[1])
        payload["seed_exit_code"] = 2
        stderr.write_text("FERUN_HOOK_SEED_EVIDENCE " + json.dumps(payload) + "\n")
        result = self._verify_hook(stderr, donor)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("seed_exit_code", result.stderr)

        stderr, donor, _ = self._hook_fixture()
        wrong = self.root / "wrong-donor"
        wrong.mkdir()
        result = self._verify_hook(stderr, wrong)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("evidence donor", result.stderr)

    def test_members_hook_requires_positive_admission(self) -> None:
        stderr, donor, _ = self._hook_fixture()
        line = stderr.read_text()
        payload = json.loads(line.split("FERUN_HOOK_SEED_EVIDENCE ", 1)[1])
        payload["seed"]["mode"] = "members"
        payload["seed"]["admitted"] = 0
        payload["seed"]["excluded"] = 2
        payload["seed"]["reasons"] = {"no-candidate": 2}
        stderr.write_text("FERUN_HOOK_SEED_EVIDENCE " + json.dumps(payload) + "\n")
        result = self._verify_hook(stderr, donor, "members")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no-op", result.stderr)

    def test_child_seed_mode_must_follow_the_actual_install_flag(self) -> None:
        stderr, donor, _ = self._hook_fixture()
        line = stderr.read_text()
        payload = json.loads(line.split("FERUN_HOOK_SEED_EVIDENCE ", 1)[1])
        payload["seed"]["mode"] = "members"
        stderr.write_text("FERUN_HOOK_SEED_EVIDENCE " + json.dumps(payload) + "\n")
        result = self._verify_hook(
            stderr, donor, "members", install_reuse_flag=""
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("omission is cold", result.stderr)

        result = self._verify_hook(
            stderr, donor, "members", install_reuse_flag="--reuse-members"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        accepted = json.loads(result.stdout)
        self.assertEqual(accepted["install_reuse_flag"], "--reuse-members")
        self.assertTrue(accepted["child_seed_reuse_members"])

    def test_scenario_install_and_hook_use_the_actual_reuse_flag(self) -> None:
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertIn("install_args+=(--no-local-reuse)", text)
        self.assertIn("install_args+=(--reuse-members)", text)
        self.assertIn('--install-reuse-flag "$INSTALL_REUSE_FLAG"', text)
        self.assertIn("FERUN_SCENARIO_INSTALL_REUSE_FLAG=", text)
        # The install validator accepts the explicit member flag and the cold
        # spellings, but never treats an omitted flag as member reuse.
        self.assertIn('("--reuse-members",)', text)
        self.assertIn('("--no-local-reuse", "")', text)

    # -- Task1 outcomes ----------------------------------------------------

    def _hash_state(self) -> dict:
        return {
            "algorithm": "blake3-anchored-metadata-v1",
            "digest": "a" * 64,
            "entries": 10,
            "files": 6,
            "directories": 3,
            "links": 1,
            "bytes": 4096,
            "locks": 2,
        }

    def _outcomes(self, dedupe_outcome: str = "refused-no-change",
                  reason: str = "report-only-modern-layout",
                  equal: bool = True,
                  same_hash: bool = True) -> Path:
        state = self._hash_state()
        after = dict(state)
        after["digest"] = "b" * 64 if not same_hash else state["digest"]
        outcomes = [
            {"operation": "gc", "outcome": "executed"},
            {
                "operation": "dedupe",
                "outcome": dedupe_outcome,
                "evidence_path": str(self.audit) + ".maintenance.jsonl",
                "refusal": {
                    "operation": "dedupe",
                    "target": str(self.target),
                    "reason": reason,
                    "detail": "v0.1 reports the modern layout without mutation",
                },
                "zero_change": {
                    "operation": "dedupe",
                    "target": str(self.target),
                    "scope": [str(self.target.resolve())],
                    "includes_roots_and_locks": True,
                    "before": state,
                    "after": after,
                    "equal": equal,
                },
            },
        ]
        path = self.root / "outcomes.json"
        path.write_text(json.dumps(outcomes))
        return path

    def _verify_outcomes(self, outcomes: Path) -> subprocess.CompletedProcess:
        return self._run(
            "--maintenance-outcomes-verify",
            "--outcomes", str(outcomes),
            "--target", str(self.target),
        )

    def test_refused_dedupe_zero_change_is_accepted_but_not_executed(self) -> None:
        result = self._verify_outcomes(self._outcomes())
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["executed_count"], 1)
        self.assertEqual(payload["refused_count"], 1)
        self.assertFalse(payload["refused_is_executed"])

    def test_dedupe_executed_is_rejected(self) -> None:
        result = self._verify_outcomes(self._outcomes(dedupe_outcome="executed"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("dedupe was reported executed", result.stderr)

    def test_unaccepted_dedupe_refusal_reason_is_rejected(self) -> None:
        result = self._verify_outcomes(self._outcomes(reason="no-candidate"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unaccepted reason", result.stderr)

    def test_zero_change_equal_with_different_hashes_is_rejected(self) -> None:
        result = self._verify_outcomes(self._outcomes(same_hash=False))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("hashes differ", result.stderr)

    def test_zero_change_equal_false_is_rejected(self) -> None:
        result = self._verify_outcomes(self._outcomes(equal=False))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("equal is not true", result.stderr)

    def test_legacy_blake3_content_state_still_parses(self) -> None:
        """An older baseline binary's content digest remains a valid shape."""
        outcomes = self._outcomes()
        document = json.loads(outcomes.read_text())
        document[1]["zero_change"]["before"]["algorithm"] = "blake3"
        document[1]["zero_change"]["after"]["algorithm"] = "blake3"
        outcomes.write_text(json.dumps(document))
        result = self._verify_outcomes(outcomes)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_unknown_state_algorithm_is_rejected(self) -> None:
        outcomes = self._outcomes()
        document = json.loads(outcomes.read_text())
        document[1]["zero_change"]["before"]["algorithm"] = "sha256"
        outcomes.write_text(json.dumps(document))
        result = self._verify_outcomes(outcomes)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("algorithm", result.stderr)

    def test_launchd_deadline_protects_whole_job_budget(self) -> None:
        """The status-only helper still refuses to run past the whole budget.

        The launchd proof no longer parses ``launchctl print`` text; this test
        keeps the surviving deadline math inert and launchctl-free.
        """
        text = SCRIPT.read_text(encoding="utf-8")
        marker = 'LAUNCHD_RUN_PY="$(cat <<\'PY\'\n'
        start = text.index(marker) + len(marker)
        end = text.index('\nPY\n)"', start)
        body = text[start:end].split(
            "\ntry:\n    mode, service, *args = sys.argv[1:]", 1
        )[0]
        module = {"__name__": "launchd-deadline"}
        exec(compile(body, "LAUNCHD_RUN_PY", "exec"), module)
        deadline = module["deadline"]
        self.assertEqual(deadline(450, 600, 0, 600, 90), 510)
        with self.assertRaises(ValueError):
            deadline(510, 600, 0, 600, 90)


if __name__ == "__main__":
    unittest.main()
