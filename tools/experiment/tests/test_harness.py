import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from experiment.audit import validate_audit
from experiment.materialize import (
    compare_structural,
    probe_cow,
    snapshot_tree,
    structural_manifest,
    tree_usage,
)
from experiment.schedule import (
    SMOKE_ITERATIONS,
    generate_schedule,
    generate_smoke_schedule,
)
from experiment.repos import PinSet, PinCommit
from experiment.util import sha256_json


def _pins() -> PinSet:
    commits = []
    for index in range(5):
        commits.append(
            PinCommit(
                tag=f"v0.{index}.0",
                sha=f"{index:040x}",
                build_rs=("app/build.rs",),
                proc_macro_manifest=("macros/Cargo.toml",),
            )
        )
    return PinSet(
        name="unit",
        url="https://example.invalid/unit.git",
        why="unit test",
        commits=tuple(commits),
        worktrees=5,
        cargo={
            "build": ["build"],
            "check": ["check"],
            "test_no_run": ["test", "--no-run"],
            "test": ["test"],
            "clippy": ["clippy"],
            "release": ["build", "--release"],
            "clean_p": ["clean", "-p", "app"],
            "clean_package": "app",
        },
        update={"package": "libc"},
        edit_files=("app/src/lib.rs",),
    )


class MaterializeTests(unittest.TestCase):
    def test_snapshot_preserves_mtime_mode_symlink_and_hardlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            dst = root / "dst"
            (src / "nested").mkdir(parents=True)
            (src / "file.txt").write_bytes(b"hello world\n")
            (src / "nested" / "link.rs").symlink_to("file.txt")
            os.link(src / "file.txt", src / "nested" / "hard.txt")
            os.chmod(src / "file.txt", 0o640)
            os.utime(src / "file.txt", ns=(1_700_000_000_123_456_789,) * 2)
            manifest = snapshot_tree(src, dst, method="auto")
            probe = manifest["probe"]
            if not probe.get("supported"):
                self.assertEqual(manifest["method"], "copy")
            actual = structural_manifest(dst)
            expected = structural_manifest(src)
            comparison = compare_structural(expected, actual)
            self.assertTrue(comparison["equal"], comparison)
            self.assertTrue((dst / "nested" / "link.rs").is_symlink())
            stat = os.stat(dst / "file.txt")
            self.assertEqual(stat.st_mtime_ns, 1_700_000_000_123_456_789)
            self.assertEqual(stat.st_nlink, 2)

    def test_probe_reports_filesystem(self):
        with tempfile.TemporaryDirectory() as tmp:
            probe = probe_cow(Path(tmp))
            self.assertTrue(probe.filesystem)
            self.assertTrue(probe.method)

    def test_tree_usage_counts_hardlinks_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            payload = b"x" * 4096
            (root / "a").write_bytes(payload)
            os.link(root / "a", root / "b")
            usage = tree_usage(root)
            self.assertEqual(usage["files"], 2)
            self.assertEqual(usage["logical_bytes"], 8192)


class ScheduleTests(unittest.TestCase):
    def test_schedule_is_deterministic_and_contains_required_operations(self):
        pins = _pins()
        update_plans = {
            i: {"available": True, "package": "libc", "precise": "0.2.1"}
            for i in range(5)
        }
        first = generate_schedule(pins, seed=11, iterations=60, repeats=2, update_plans=update_plans)
        second = generate_schedule(pins, seed=11, iterations=60, repeats=2, update_plans=update_plans)
        self.assertEqual(first["steps"], second["steps"])
        self.assertEqual(len(first["steps"]), 60)
        kinds = {step["kind"] for step in first["steps"]}
        required = {
            "edit",
            "check",
            "test",
            "revert",
            "build",
            "history",
            "revert_history",
            "update",
            "revert_update",
            "release",
            "clean_parallel",
        }
        self.assertEqual(kinds, required)
        self.assertGreaterEqual(
            len(first["faults"]["dedupe_kills"]["candidates"]), 2
        )
        self.assertGreaterEqual(len(first["faults"]["build_kills"]["candidates"]), 1)
        self.assertEqual(first["faults"]["dedupe_kills"]["required"], 2)
        self.assertEqual(first["faults"]["build_kills"]["required"], 1)
        self.assertNotIn("certified", first["faults"])
        self.assertEqual(
            first["schedule_sha256"],
            sha256_json(
                {k: v for k, v in first.items() if k not in ("schedule_sha256", "generated_unix_ms")}
            ),
        )

    def test_twenty_iteration_profile_has_full_cycle(self):
        pins = _pins()
        update_plans = {i: {"available": False, "reason": "none"} for i in range(5)}
        schedule = generate_schedule(pins, seed=3, iterations=20, repeats=1, update_plans=update_plans)
        self.assertEqual(len(schedule["steps"]), 20)
        self.assertEqual(schedule["steps"][-1]["kind"], "clean_parallel")

    def test_invalid_iterations_rejected(self):
        for value in (10, 30):
            with self.subTest(value=value), self.assertRaises(Exception):
                generate_schedule(
                    _pins(), seed=1, iterations=value, repeats=1, update_plans={}
                )

    def test_smoke_schedule_is_a_separate_verified_ten_step_subset(self):
        pins = _pins()
        first = generate_smoke_schedule(pins, seed=11)
        second = generate_smoke_schedule(pins, seed=11)
        self.assertEqual(first["steps"], second["steps"])
        self.assertEqual(first["iterations"], SMOKE_ITERATIONS)
        self.assertEqual(len(first["steps"]), SMOKE_ITERATIONS)
        self.assertEqual(
            [step["index"] for step in first["steps"]], list(range(1, 11))
        )
        self.assertEqual(
            [step["smoke_source_index"] for step in first["steps"]],
            [1, 3, 4, 5, 6, 7, 8, 9, 11, 12],
        )
        kinds = {step["kind"] for step in first["steps"]}
        self.assertTrue(
            {"edit", "check", "test", "revert", "build", "history", "revert_history"}
            <= kinds
        )
        self.assertFalse(kinds & {"update", "revert_update", "release", "clean_parallel"})
        self.assertEqual(first["smoke_subset"]["selected_step_indices"], [1, 3, 4, 5, 6, 7, 8, 9, 11, 12])
        self.assertEqual(first["profile"], "smoke")
        self.assertFalse(first["faults"]["certified"])
        self.assertEqual(first["faults"]["dedupe_kills"]["required"], 0)
        self.assertEqual(first["faults"]["build_kills"]["required"], 0)
        self.assertEqual(first["faults"]["dedupe_kills"]["candidates"], [])
        self.assertEqual(first["faults"]["build_kills"]["candidates"], [])
        self.assertEqual(
            first["schedule_sha256"],
            sha256_json(
                {
                    key: value
                    for key, value in first.items()
                    if key not in ("schedule_sha256", "generated_unix_ms")
                }
            ),
        )

    def test_smoke_schedule_seed_changes_worktree_assignment_but_not_coverage(self):
        pins = _pins()
        first = generate_smoke_schedule(pins, seed=11)
        second = generate_smoke_schedule(pins, seed=12)
        self.assertNotEqual(first["steps"], second["steps"])
        self.assertEqual(
            [step["smoke_source_index"] for step in first["steps"]],
            [step["smoke_source_index"] for step in second["steps"]],
        )
        self.assertEqual(first["smoke_subset"], second["smoke_subset"])


class AuditTests(unittest.TestCase):
    def _invocation(self, **overrides):
        value = {
            "command": "dedupe",
            "apply": True,
            "started_unix_ms": 1000,
            "ended_unix_ms": 2000,
            "exit_code": 0,
            "report": {
                "schema": "ferun.report/v1",
                "command": "dedupe",
                "status": "applied",
                "complete": True,
                "generated_at_unix_ms": 1500,
                "items": [],
            },
            "report_fresh": True,
        }
        value.update(overrides)
        return value

    def test_valid_dedupe_record_is_attributed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "source"
            dst = root / "dest"
            src.write_bytes(b"same bytes")
            dst.write_bytes(b"same bytes")
            record = {
                "schema": "ferun.audit/v1",
                "ts_unix_ms": 1500,
                "command": "dedupe",
                "action": "dedupe-clone",
                "status": "ok",
                "path": str(dst),
                "source": str(src),
                "bytes": 10,
                "reason": "duplicate",
            }
            result = validate_audit([record], self._invocation())
            self.assertTrue(result["ok"], result)
            self.assertEqual(result["attributed"], 1)

    def test_unknown_schema_is_uncertain(self):
        record = {
            "schema": "ferun.audit/v2",
            "ts_unix_ms": 1500,
            "command": "dedupe",
            "action": "dedupe-clone",
            "status": "ok",
            "path": "/nope",
            "bytes": 1,
        }
        result = validate_audit([record], self._invocation())
        self.assertFalse(result["ok"])
        self.assertTrue(result["uncertain"])

    def test_out_of_window_is_uncertain(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "s"
            dst = root / "d"
            src.write_bytes(b"x")
            dst.write_bytes(b"x")
            record = {
                "schema": "ferun.audit/v1",
                "ts_unix_ms": 9000,
                "command": "dedupe",
                "action": "dedupe-clone",
                "status": "ok",
                "path": str(dst),
                "source": str(src),
                "bytes": 1,
            }
            result = validate_audit([record], self._invocation())
            self.assertFalse(result["ok"])

    def test_dedupe_content_mismatch_is_uncertain(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "s"
            dst = root / "d"
            src.write_bytes(b"x")
            dst.write_bytes(b"y")
            record = {
                "schema": "ferun.audit/v1",
                "ts_unix_ms": 1500,
                "command": "dedupe",
                "action": "dedupe-clone",
                "status": "ok",
                "path": str(dst),
                "source": str(src),
                "bytes": 1,
            }
            result = validate_audit([record], self._invocation())
            self.assertFalse(result["ok"])

    def test_report_item_without_audit_is_uncertain(self):
        with tempfile.TemporaryDirectory() as tmp:
            record = {
                "schema": "ferun.audit/v1",
                "ts_unix_ms": 1500,
                "command": "gc",
                "action": "evict-unit",
                "status": "ok",
                "path": str(Path(tmp) / "gone"),
                "bytes": 1,
            }
            invocation = self._invocation(
                command="gc",
                report={
                    "schema": "ferun.report/v1",
                    "command": "gc",
                    "status": "applied",
                    "complete": True,
                    "generated_at_unix_ms": 1500,
                    "items": [{"path": str(Path(tmp) / "other"), "status": "evicted"}],
                },
            )
            result = validate_audit([record], invocation)
            self.assertFalse(result["ok"])


if __name__ == "__main__":
    unittest.main()
