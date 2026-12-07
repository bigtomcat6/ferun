"""Inert preflight regression for the scenario-one scoped GC evidence seam.

These tests never mount anything, run cargo/Ferun, read a registry, or mutate
the repository.  They feed the exact report/audit row shapes emitted by A
``29935c1`` to the runner's ``--gc-evidence`` parser entry point and assert the
same rules the benchmark uses:

* the raw actual ``remove-loose-object`` / ``evicted`` report row is replayed
  against its raw actual ``remove-loose-object`` / ``ok`` audit row;
* stdout ``evict-modern-unit`` maps to audit ``evict-unit``;
* stdout ``evict-incremental`` / ``evicted`` maps to audit
  ``evict-incremental`` / ``ok``;
* report-only ``legacy-unit`` is allowed but is not a mutation;
* unknown action names are rejected with the literal name;
* action+path+bytes+reclaimable accounting mismatches are rejected.

The only change to the raw replay rows is the disposable target-root prefix.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "scenario-one-apfs.sh"
BASH = os.environ.get("BASH", "bash")
RUNNER_TARGET = (
    "/Users/runner/work/_temp/scenario-one/ferun/apfs/leptos/wt-1/target"
)
RAW_REPORT_ITEM = """{
  "path": "/Users/runner/work/_temp/scenario-one/ferun/apfs/leptos/wt-1/target/debug/build/any_spawner/f2769fe94553ab0f/out/any_spawner-f2769fe94553ab0f.any_spawner.5bcf2d40df333f51-cgu.0.rcgu.o",
  "action": "remove-loose-object",
  "status": "evicted",
  "bytes": 174624,
  "reclaimable_bytes": 174624,
  "reclaim_basis": "logical",
  "reason": "modern lib unit /Users/runner/work/_temp/scenario-one/ferun/apfs/leptos/wt-1/target/debug/build/any_spawner/f2769fe94553ab0f is the exclusive owner of /Users/runner/work/_temp/scenario-one/ferun/apfs/leptos/wt-1/target/debug/build/any_spawner/f2769fe94553ab0f/out/libany_spawner-f2769fe94553ab0f.rlib; the rlib embeds the unique identical member any_spawner-f2769fe94553ab0f.any_spawner.5bcf2d40df333f51-cgu.0.rcgu.o and no managed loadable references the loose path directly",
  "unit": {
    "stable_id": "loose:any_spawner:f2769fe94553ab0f:any_spawner-f2769fe94553ab0f.any_spawner.5bcf2d40df333f51-cgu.0.rcgu.o",
    "package": "any_spawner",
    "crate_name": "any_spawner",
    "layout": "loose-object",
    "layout_hash": "f2769fe94553ab0f",
    "artifact_paths": [
      "/Users/runner/work/_temp/scenario-one/ferun/apfs/leptos/wt-1/target/debug/build/any_spawner/f2769fe94553ab0f/out/any_spawner-f2769fe94553ab0f.any_spawner.5bcf2d40df333f51-cgu.0.rcgu.o",
      "/Users/runner/work/_temp/scenario-one/ferun/apfs/leptos/wt-1/target/debug/build/any_spawner/f2769fe94553ab0f/out/libany_spawner-f2769fe94553ab0f.rlib"
    ]
  },
  "layout": "/Users/runner/work/_temp/scenario-one/ferun/apfs/leptos/wt-1/target"
}"""
RAW_AUDIT_ROW = """{
  "schema": "ferun.audit/v1",
  "ts_unix_ms": 1796533035859,
  "command": "gc",
  "action": "remove-loose-object",
  "status": "ok",
  "path": "/Users/runner/work/_temp/scenario-one/ferun/apfs/leptos/wt-1/target/debug/build/any_spawner/f2769fe94553ab0f/out/any_spawner-f2769fe94553ab0f.any_spawner.5bcf2d40df333f51-cgu.0.rcgu.o",
  "bytes": 174624,
  "reclaimable_bytes": 174624,
  "reclaim_basis": "logical",
  "reason": "modern lib unit /Users/runner/work/_temp/scenario-one/ferun/apfs/leptos/wt-1/target/debug/build/any_spawner/f2769fe94553ab0f is the exclusive owner of /Users/runner/work/_temp/scenario-one/ferun/apfs/leptos/wt-1/target/debug/build/any_spawner/f2769fe94553ab0f/out/libany_spawner-f2769fe94553ab0f.rlib; the rlib embeds the unique identical member any_spawner-f2769fe94553ab0f.any_spawner.5bcf2d40df333f51-cgu.0.rcgu.o and no managed loadable references the loose path directly",
  "unit": {
    "stable_id": "loose:any_spawner:f2769fe94553ab0f:any_spawner-f2769fe94553ab0f.any_spawner.5bcf2d40df333f51-cgu.0.rcgu.o",
    "package": "any_spawner",
    "crate_name": "any_spawner",
    "layout": "loose-object",
    "layout_hash": "f2769fe94553ab0f",
    "artifact_paths": [
      "/Users/runner/work/_temp/scenario-one/ferun/apfs/leptos/wt-1/target/debug/build/any_spawner/f2769fe94553ab0f/out/any_spawner-f2769fe94553ab0f.any_spawner.5bcf2d40df333f51-cgu.0.rcgu.o",
      "/Users/runner/work/_temp/scenario-one/ferun/apfs/leptos/wt-1/target/debug/build/any_spawner/f2769fe94553ab0f/out/libany_spawner-f2769fe94553ab0f.rlib"
    ]
  }
}"""


def _replay(raw: str, target: Path) -> dict:
    return json.loads(raw.replace(RUNNER_TARGET, str(target)))


def _path(target: Path, *parts: str) -> str:
    path = target.joinpath(*parts)
    path.parent.mkdir(parents=True, exist_ok=True)
    return str(path)


def _synthetic_item(action: str, path: str) -> dict:
    return {
        "path": path,
        "action": action,
        "status": "evicted",
        "bytes": 174624,
        "reclaimable_bytes": 174624,
        "reclaim_basis": "logical",
        "reason": "scoped product GC",
        "unit": {
            "stable_id": f"{action}:pkg",
            "package": "pkg",
            "crate_name": "pkg",
            "layout": "modern",
            "layout_hash": "hash",
            "artifact_paths": [path],
        },
        "layout": str(Path(path).parents[4]),
    }


def _fixture(root: Path):
    target = root.joinpath("target")
    target.mkdir()
    loose = _replay(RAW_REPORT_ITEM, target)
    modern = {
        **_synthetic_item(
            "evict-modern-unit",
            _path(target, "debug", "deps", "libpkg-hash.rlib"),
        ),
        "status": "report-only",
    }
    incremental = _synthetic_item(
        "evict-incremental", _path(target, "debug", "incremental", "pkg-hash")
    )
    quarantine = {
        **_synthetic_item(
            "cleanup-quarantine",
            _path(target, "debug", ".ferun-quarantine", "pkg-hash"),
        ),
        "status": "report-only",
    }
    legacy = {
        **_synthetic_item(
            "legacy-unit", _path(target, "debug", ".fingerprint", "pkg-hash")
        ),
        "status": "report-only",
    }
    audit = root / "audit.jsonl"

    items = [loose, modern, incremental, quarantine, legacy]
    mutations = [loose, incremental]
    logical_bytes = sum(item["bytes"] for item in mutations)
    reclaimed_bytes = sum(item["reclaimable_bytes"] for item in mutations)
    report = {
        "schema": "ferun.report/v1",
        "schema_version": 1,
        "command": "gc",
        "mode": "apply",
        "status": "applied",
        "complete": True,
        # A 29935c1 report serializes no errors as JSON null.
        "errors": None,
        "roots": [str(target)],
        "excludes": [],
        "layouts": [],
        "generated_at_unix_ms": 1796533034828,
        "config": {
            "idle_days": 7,
            "stale_days": 30,
            "min_file_size": 16384,
            "audit": str(audit),
        },
        "audit_path": str(audit),
        "totals": {
            "known": {"items": 0, "bytes": 0},
            "unresolved": {"items": 0, "bytes": 0},
            "planned": {"items": 2, "bytes": logical_bytes},
            "evicted": {"items": 2, "bytes": logical_bytes},
            "reclaimed": {"items": 2, "bytes": reclaimed_bytes},
            "skipped": {"items": 0, "bytes": 0},
            "failed": {"items": 0, "bytes": 0},
        },
        "items": items,
    }
    audit_rows = [
        _replay(RAW_AUDIT_ROW, target),
        {
            **_synthetic_item("evict-incremental", incremental["path"]),
            "action": "evict-incremental",
        },
    ]
    for row in audit_rows:
        row.update({
            "schema": "ferun.audit/v1",
            "ts_unix_ms": 1796533035859,
            "command": "gc",
            "status": "ok",
        })
    return target, report, audit_rows


def _run(root: Path, target: Path, report: dict, rows: list[dict]):
    report_path = root / "report.json"
    audit_path = root / "audit.jsonl"
    out_path = root / "evidence.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")
    audit_path.write_text(
        "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
    )
    completed = subprocess.run(
        [
            BASH,
            str(SCRIPT),
            "--gc-evidence",
            "--out",
            str(out_path),
            str(audit_path),
            str(report_path),
            str(target),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    evidence = json.loads(out_path.read_text(encoding="utf-8"))
    return completed, evidence


class ScenarioOneGcEvidenceTests(unittest.TestCase):
    def test_golden_29935c1_rows_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target, report, rows = _fixture(root)
            completed, evidence = _run(root, target, report, rows)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertTrue(evidence["ok"], evidence["errors"])
            self.assertEqual(evidence["mutation_count"], 2)
            self.assertEqual(
                evidence["report_action_counts"],
                {
                    "cleanup-quarantine": 1,
                    "evict-incremental": 1,
                    "evict-modern-unit": 1,
                    "legacy-unit": 1,
                    "remove-loose-object": 1,
                },
            )
            self.assertEqual(
                evidence["audit_action_counts"],
                {
                    "evict-incremental": 1,
                    "remove-loose-object": 1,
                },
            )
            self.assertEqual(evidence["requested_proof_count"], 1)
            self.assertEqual(
                evidence["mutation_report_actions"],
                ["evict-incremental", "remove-loose-object"],
            )
            self.assertIn("evict-modern-unit", evidence["report_only_report_actions"])
            self.assertIn("evict-unit", evidence["recognized_audit_actions"])
            self.assertIn("cleanup-quarantine",
                          evidence["report_only_report_actions"])

    def test_unknown_audit_action_is_rejected_with_literal_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target, report, rows = _fixture(root)
            rows[0]["action"] = "not-a-product-action"
            completed, evidence = _run(root, target, report, rows)
            self.assertEqual(completed.returncode, 3)
            self.assertFalse(evidence["ok"])
            joined = "\n".join(evidence["errors"])
            self.assertIn("not-a-product-action", joined)
            self.assertIn("unsupported GC audit action", joined)

    def test_action_path_bytes_mismatch_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target, report, rows = _fixture(root)
            rows[1]["bytes"] = 1
            completed, evidence = _run(root, target, report, rows)
            self.assertEqual(completed.returncode, 3)
            self.assertFalse(evidence["ok"])
            joined = "\n".join(evidence["errors"])
            self.assertIn("evict-incremental", joined)
            self.assertIn("bytes", joined)

    def test_modern_unit_evicted_claim_is_denied_with_literal_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target, report, rows = _fixture(root)
            modern = next(
                item for item in report["items"]
                if item["action"] == "evict-modern-unit"
            )
            modern["status"] = "evicted"
            completed, evidence = _run(root, target, report, rows)
            self.assertEqual(completed.returncode, 3)
            joined = "\n".join(evidence["errors"])
            self.assertIn("evict-modern-unit", joined)
            self.assertIn("report-only", joined)

    def test_legacy_unit_evicted_claim_is_denied_with_literal_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target, report, rows = _fixture(root)
            legacy = next(
                item for item in report["items"]
                if item["action"] == "legacy-unit"
            )
            legacy["status"] = "evicted"
            completed, evidence = _run(root, target, report, rows)
            self.assertEqual(completed.returncode, 3)
            joined = "\n".join(evidence["errors"])
            self.assertIn("legacy-unit", joined)
            self.assertIn("report-only", joined)

    def test_evict_unit_audit_row_is_denied_with_literal_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target, report, rows = _fixture(root)
            legacy_path = next(
                item["path"] for item in report["items"]
                if item["action"] == "evict-modern-unit"
            )
            rows.append({
                **_synthetic_item("evict-unit", legacy_path),
                "schema": "ferun.audit/v1",
                "ts_unix_ms": 1796533035860,
                "command": "gc",
                "action": "evict-unit",
                "status": "ok",
            })
            completed, evidence = _run(root, target, report, rows)
            self.assertEqual(completed.returncode, 3)
            joined = "\n".join(evidence["errors"])
            self.assertIn("evict-unit", joined)
            self.assertIn("report-only", joined)

    def test_cleanup_quarantine_audit_row_is_denied_with_literal_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target, report, rows = _fixture(root)
            path = next(
                item["path"] for item in report["items"]
                if item["action"] == "cleanup-quarantine"
            )
            rows.append({
                **_synthetic_item("cleanup-quarantine", path),
                "schema": "ferun.audit/v1",
                "ts_unix_ms": 1796533035861,
                "command": "gc",
                "action": "cleanup-quarantine",
                "status": "ok",
            })
            completed, evidence = _run(root, target, report, rows)
            self.assertEqual(completed.returncode, 3)
            joined = "\n".join(evidence["errors"])
            self.assertIn("cleanup-quarantine", joined)
            self.assertIn("report-only", joined)


class ScenarioOneEnvironmentOrderTests(unittest.TestCase):
    def test_darwin_env_rejects_option_after_assignment(self):
        # This is the exact regression: BSD/Darwin /usr/bin/env treats an
        # option after the first assignment as the executable name.
        old_order = subprocess.run(
            [
                "/usr/bin/env",
                "FERUN_PROBE=1",
                "-u",
                "CARGO_INCREMENTAL",
                "/usr/bin/env",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(old_order.returncode, 0, old_order.stdout)

    def test_ci_option_precedes_assignments_and_on_sets_one(self):
        os.environ.pop("CARGO_INCREMENTAL", None)
        ci = subprocess.run(
            [
                "/usr/bin/env",
                "-u",
                "CARGO_INCREMENTAL",
                "FERUN_PROBE=1",
                "/usr/bin/env",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ci.returncode, 0, ci.stderr)
        self.assertIn("FERUN_PROBE=1", ci.stdout)
        self.assertNotIn("CARGO_INCREMENTAL=", ci.stdout)
        on = subprocess.run(
            [
                "/usr/bin/env",
                "CARGO_INCREMENTAL=1",
                "FERUN_PROBE=1",
                "/usr/bin/env",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(on.returncode, 0, on.stderr)
        self.assertIn("CARGO_INCREMENTAL=1", on.stdout)

    def test_script_places_ci_unset_before_first_assignment(self):
        text = SCRIPT.read_text(encoding="utf-8")
        start = text.index("measured_unset=()")
        env_start = text.index("measured_env=(env)", start)
        before_env = text[start:env_start]
        self.assertIn("measured_unset+=(CARGO_INCREMENTAL)", before_env)
        self.assertIn("measured_export+=(CARGO_INCREMENTAL=1)", text)
        self.assertIn('measured_env+=(-u "$name")', text)


class ScenarioOneMaintainProbeTests(unittest.TestCase):
    def _probe(self, body: str):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "ferun"
            binary.write_text("#!/bin/sh\n" + body, encoding="utf-8")
            binary.chmod(0o755)
            return subprocess.run(
                [BASH, str(SCRIPT), "--maintain-probe", str(binary)],
                capture_output=True,
                text=True,
                check=False,
            )

    def test_help_with_maintain_inputs_is_accepted(self):
        completed = self._probe(
            'echo "ferun maintain --inputs FILE"\nexit 0\n'
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_global_help_without_maintain_is_rejected(self):
        completed = self._probe(
            'echo "ferun {du,gc,seed,dedupe} [PATH ...] --json"\nexit 0\n'
        )
        self.assertEqual(completed.returncode, 3)
        self.assertNotIn("--inputs", completed.stdout)


class ScenarioOneIncrementalInventoryTests(unittest.TestCase):
    def _probe(self, worktree: Path, build_log: Path, cargo_home: Path,
               arm: str, detail: Path):
        return subprocess.run(
            [
                BASH,
                str(SCRIPT),
                "--incremental-probe",
                str(worktree),
                str(build_log),
                str(cargo_home),
                arm,
                str(detail),
            ],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_real_invocation_root_and_inode_dedupe(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            worktree = root / "wt"
            local = worktree / "target" / "debug" / "incremental" / "pkg-hash"
            local.mkdir(parents=True)
            (local / "data.bin").write_bytes(b"x" * 100)
            shared = root / "shared-incremental"
            shared.mkdir()
            os.link(local / "data.bin", shared / "data.bin")
            build_log = root / "build.log"
            build_log.write_text(
                "   Running `/usr/bin/rustc --crate-name pkg "
                f"-C incremental={shared}`\n",
                encoding="utf-8",
            )
            cargo_home = root / "cargo-home"
            cargo_home.mkdir()
            detail = root / "detail.json"
            completed = self._probe(
                worktree, build_log, cargo_home, "stock", detail
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            payload = json.loads(completed.stdout)
            self.assertTrue(payload["measured"])
            self.assertEqual(payload["files"], 1)
            self.assertEqual(payload["logical_bytes"], 100)
            self.assertEqual(payload["unique_inodes"], 1)
            self.assertEqual(payload["duplicate_inode_files_skipped"], 1)
            self.assertTrue(detail.is_file())

    def test_fork_shared_target_without_known_root_is_unmeasured(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            worktree = root / "wt"
            worktree.mkdir()
            build_log = root / "build.log"
            build_log.write_text("", encoding="utf-8")
            cargo_home = root / "cargo-home"
            (cargo_home / "targets").mkdir(parents=True)
            completed = self._probe(
                worktree, build_log, cargo_home, "fork",
                root / "detail.json",
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            payload = json.loads(completed.stdout)
            self.assertFalse(payload["measured"])
            self.assertTrue(payload["unmeasured"])
            self.assertIsNone(payload["files"])
            self.assertIsNone(payload["logical_bytes"])
            self.assertIn("unmeasured", payload["uncertainty"])


class ScenarioOneSignedAccountingTests(unittest.TestCase):
    """Run the script's own physical bucket arithmetic on synthetic records.

    The embedded report generator is extracted verbatim, so this is the signed
    accounting the benchmark uses: per-worktree buckets are consecutive df
    checkpoints, each post-fetch JIT add is subtracted once, and the build-only
    sum must equal the build-only headline exactly.
    """

    @staticmethod
    def _report_python() -> str:
        text = SCRIPT.read_text(encoding="utf-8")
        marker = '"${WORKTREE_ADD_KIB[*]}" <<\'PY\''
        start = text.index(marker) + len(marker)
        start = text.index("\n", start) + 1
        end = text.index("\nPY\n", start)
        return text[start:end] + "\n"

    def test_signed_buckets_reconcile_exactly(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            report = root / "report"
            for name in ("builds", "seed", "gc", "df"):
                (report / name).mkdir(parents=True)
            header = "Filesystem 1024-blocks Used Available Capacity Mounted on\n"
            (report / "df" / "post-fetch.txt").write_text(
                header + "fs 10000 1000 9000 10% /x\n", encoding="utf-8"
            )
            (report / "df" / "final.txt").write_text(
                header + "fs 10000 1930 8070 19% /x\n", encoding="utf-8"
            )

            def build(index, before, after):
                (report / "builds" / f"build-{index}.json").write_text(
                    json.dumps({
                        "schema": "ferun.scenario-one.build/v1",
                        "index": index,
                        "worktree": f"/wt-{index}",
                        "used_kib_before": before,
                        "used_kib_after": after,
                        "metadata": {"used_kib_delta": 0},
                    }),
                    encoding="utf-8",
                )

            def seed(index, before, after):
                (report / "seed" / f"seed-{index}.json").write_text(
                    json.dumps({
                        "schema": "ferun.scenario-one.seed/v1",
                        "index": index,
                        "destination": f"/wt-{index}",
                        "used_kib_before": before,
                        "used_kib_after": after,
                    }),
                    encoding="utf-8",
                )

            def gc(index, before, after):
                (report / "gc" / f"gc-{index}.json").write_text(
                    json.dumps({
                        "schema": "ferun.scenario-one.gc/v1",
                        "index": index,
                        "worktree": f"/wt-{index}",
                        "used_kib_before": before,
                        "used_kib_after": after,
                        "maintenance_impl": "maintain",
                    }),
                    encoding="utf-8",
                )

            build(0, 1000, 1200)
            gc(0, 1200, 1150)
            seed(1, 1160, 1170)
            build(1, 1170, 1300)
            gc(1, 1300, 1280)
            seed(2, 1300, 1310)
            build(2, 1310, 1500)
            gc(2, 1500, 1480)
            seed(3, 1510, 1520)
            build(3, 1520, 1700)
            gc(3, 1700, 1680)
            seed(4, 1720, 1730)
            build(4, 1730, 1950)
            gc(4, 1950, 1930)

            script = root / "report.py"
            script.write_text(self._report_python(), encoding="utf-8")
            completed = subprocess.run(
                [
                    "python3",
                    str(script),
                    str(report),
                    "ferun",
                    "ok",
                    "",
                    "0",
                    "seed-contract",
                    "gc-contract",
                    "unset 10 20 30 40",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            physical = json.loads(
                (report / "physical-deltas.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                physical["headline"]["value_kib"],
                830,
                physical["headline"],
            )
            self.assertEqual(
                physical["headline"]["raw_final_minus_post_fetch_kib"],
                930,
            )
            self.assertEqual(
                physical["headline"]["residual_kib"],
                0,
                physical["reconciliation"],
            )
            self.assertEqual(physical["headline"]["raw_residual_kib"], 0)
            self.assertTrue(physical["reconciliation"]["exact"])
            self.assertTrue(physical["reconciliation"]["raw_exact"])
            self.assertEqual(
                [
                    row["build_only_wt_total_kib"]
                    for row in physical["worktrees"]
                ],
                [150, 120, 180, 170, 210],
            )


if __name__ == "__main__":
    unittest.main()