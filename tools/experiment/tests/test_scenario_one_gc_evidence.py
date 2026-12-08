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
import sys
import time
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


def _gnu_archive(path: Path, member: str, payload: bytes) -> None:
    """Write a minimal GNU ar archive with one long-named member."""
    long_names = member.encode("utf-8") + b"/\n"

    def member_bytes(name: bytes, body: bytes) -> bytes:
        header = (
            name.ljust(16, b" ")
            + b"0".ljust(12, b" ")
            + b"0".ljust(6, b" ")
            + b"0".ljust(6, b" ")
            + b"100644".ljust(8, b" ")
            + str(len(body)).encode("ascii").ljust(10, b" ")
            + bytes((96, 10))
        )
        assert len(header) == 60
        return header + body + (b"\n" if len(body) % 2 else b"")

    data = b"!<arch>\n"
    data += member_bytes(b"//", long_names)
    data += member_bytes(b"/0", payload)
    path.write_bytes(data)


def _loose_fixture(
    root: Path,
    *,
    nlink: int = 1,
    member_payload: bytes | None = b"exact-object-bytes",
    sibling: bool = True,
    local: bool = True,
):
    target = root / "target"
    unit = target / "debug" / "build" / "localpkg" / "0123456789abcdef" / "out"
    unit.mkdir(parents=True)
    object_path = (
        unit
        / "localpkg-0123456789abcdef.localpkg.1111111111111111-cgu.0.rcgu.o"
    )
    object_path.write_bytes(b"exact-object-bytes")
    if sibling:
        _gnu_archive(
            unit / "liblocalpkg-0123456789abcdef.rlib",
            object_path.name,
            object_path.read_bytes() if member_payload is None else member_payload,
        )
    if nlink > 1:
        incremental = (
            target / "debug" / "incremental" / "localpkg"
            / "0123456789abcdef" / "s-session"
        )
        incremental.mkdir(parents=True)
        os.link(object_path, incremental / "unrelated-inode-name.bin")
    else:
        (target / "debug" / "incremental").mkdir(parents=True)
    package_id = "path+file:///tmp/fake/Cargo.toml#localpkg@0.1.0"
    package_index = {
        "schema": "ferun.scenario-one.package-index/v1",
        "packages": [{
            "id": package_id,
            "name": "localpkg",
            "version": "0.1.0",
            "source": None,
            "kind": "local" if local else "registry",
            "manifest_path": "/tmp/fake/Cargo.toml",
            "targets": [{"name": "localpkg", "kind": ["lib"]}],
        }],
    }
    package_path = root / "package-index.json"
    package_path.write_text(json.dumps(package_index), encoding="utf-8")
    build_jsonl = root / "build.jsonl"
    build_jsonl.write_text(
        json.dumps({
            "reason": "compiler-artifact",
            "package_id": package_id,
            "target": {"name": "build-script-build", "kind": ["custom-build"]},
            "executable": str(
                target / "debug" / "build"
                / "localpkg-0123456789abcdef" / "build-script-build"
            ),
            "filenames": [],
            "fresh": False,
        }) + "\n",
        encoding="utf-8",
    )
    return target, object_path, package_path, build_jsonl


def _embedded(name: str) -> str:
    text = SCRIPT.read_text(encoding="utf-8")
    start = text.index(f'{name}="$(cat <<\'PY\'\n')
    start += len(f'{name}="$(cat <<\'PY\'\n')
    end = text.index("\nPY\n)\"", start)
    return text[start:end]


def _embedded_negative_promotion() -> str:
    text = SCRIPT.read_text(encoding="utf-8")
    marker = "run_hosted_gc_modern_negative_control() {"
    start = text.index(marker)
    start = text.index("<<'PY'\n", start) + len("<<'PY'\n")
    end = text.index("\nPY\n", start)
    return text[start:end]


def _embedded_kept_capture() -> str:
    text = SCRIPT.read_text(encoding="utf-8")
    start = text.index("import json, os, runpy, sys, time\nhelper, mount, log, report, out")
    return text[start:text.index("\nPY\n", start)]


def _embedded_wrapper() -> str:
    text = SCRIPT.read_text(encoding="utf-8")
    marker = 'cat > "$FIXTURE_GC_MODERN_WRAPPER" <<\'SH\'\n'
    start = text.index(marker) + len(marker)
    end = text.index("\nSH\n", start)
    return text[start:end]


def _run_loose_diagnostic(
    root: Path,
    target: Path,
    package_path: Path,
    build_jsonl: Path,
    index: int = 0,
    **extra: str,
):
    out_path = root / f"loose-diagnostic-{index}.json"
    argv = [
        BASH, str(SCRIPT), "--loose-diagnostic",
        "--target", str(target),
        "--worktree", str(root),
        "--index", str(index),
        "--package-index", str(package_path),
        "--build-jsonl", str(build_jsonl),
        "--out", str(out_path),
    ]
    for key, value in extra.items():
        argv.extend([f"--{key.replace('_', '-')}", str(value)])
    completed = subprocess.run(
        argv,
        capture_output=True,
        text=True,
        check=False,
    )
    return completed, json.loads(out_path.read_text(encoding="utf-8"))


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

    def test_unknown_action_copy_pattern_is_the_only_negative_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target, report, rows = _fixture(root)
            altered = dict(rows[0])
            altered["action"] = "not-a-product-action"
            completed, evidence = _run(root, target, report, rows + [altered])
            self.assertEqual(completed.returncode, 3)
            self.assertFalse(evidence["ok"])
            self.assertEqual(len(evidence["errors"]), 1, evidence["errors"])
            self.assertIn(
                "unsupported GC audit action 'not-a-product-action'",
                evidence["errors"][0],
            )

    def _run_with_audit_path(self, root, target, report, audit_path):
        report = json.loads(json.dumps(report))
        report["config"]["audit"] = str(audit_path)
        report["audit_path"] = str(audit_path)
        report_path = root / "malicious-report.json"
        report_path.write_text(json.dumps(report), encoding="utf-8")
        out_path = root / "malicious-evidence.json"
        completed = subprocess.run(
            [
                BASH, str(SCRIPT), "--gc-evidence",
                "--out", str(out_path),
                str(audit_path), str(report_path), str(target),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        return completed, json.loads(out_path.read_text(encoding="utf-8"))

    def test_audit_fifo_is_rejected_without_reading(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target, report, _ = _fixture(root)
            fifo = root / "audit.fifo"
            os.mkfifo(fifo)
            completed, evidence = self._run_with_audit_path(
                root, target, report, fifo
            )
            self.assertEqual(completed.returncode, 3)
            self.assertFalse(evidence["ok"])
            joined = "\n".join(evidence["errors"])
            self.assertIn("not a regular file", joined)

    def test_audit_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target, report, rows = _fixture(root)
            real_audit = root / "real-audit.jsonl"
            real_audit.write_text(
                "".join(json.dumps(row) + "\n" for row in rows),
                encoding="utf-8",
            )
            link = root / "audit-link.jsonl"
            os.symlink(real_audit, link)
            completed, evidence = self._run_with_audit_path(
                root, target, report, link
            )
            self.assertEqual(completed.returncode, 3)
            self.assertFalse(evidence["ok"])
            joined = "\n".join(evidence["errors"])
            self.assertTrue(
                "cannot open a safe regular file" in joined
                or "not a regular file" in joined,
                joined,
            )

    def test_require_nonempty_audit_rejects_empty_zero_plan(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target = root / "target"
            target.mkdir()
            report = {
                "schema": "ferun.report/v1",
                "schema_version": 1,
                "command": "gc",
                "mode": "apply",
                "status": "applied",
                "complete": True,
                "errors": None,
                "roots": [str(target)],
                "excludes": [],
                "layouts": [],
                "generated_at_unix_ms": 1796533034828,
                "config": {
                    "idle_days": 7,
                    "stale_days": 30,
                    "min_file_size": 16384,
                    "audit": str(root / "audit.jsonl"),
                },
                "audit_path": str(root / "audit.jsonl"),
                "totals": {
                    name: {"items": 0, "bytes": 0}
                    for name in (
                        "known", "unresolved", "planned", "evicted",
                        "reclaimed", "skipped", "failed",
                    )
                },
                "items": [],
            }
            completed, evidence = _run(root, target, report, [])
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertFalse(evidence["require_nonempty_audit"])
            self.assertTrue(evidence["structured_zero"])
            report_path = root / "report.json"
            audit_path = root / "audit.jsonl"
            out_path = root / "required-evidence.json"
            completed = subprocess.run(
                [
                    BASH, str(SCRIPT), "--gc-evidence",
                    "--require-nonempty-audit",
                    "--out", str(out_path),
                    str(audit_path), str(report_path), str(target),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            required = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(completed.returncode, 3)
            self.assertFalse(required["ok"])
            self.assertTrue(required["require_nonempty_audit"])
            self.assertFalse(required["nonempty_audit"])
            joined = "\n".join(required["errors"])
            self.assertIn("real nonempty audit", joined)
            self.assertIn("missing=False rows=0", joined)

    def test_require_nonempty_audit_accepts_real_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target, report, rows = _fixture(root)
            report_path = root / "report.json"
            audit_path = root / "audit.jsonl"
            out_path = root / "required-evidence.json"
            report_path.write_text(json.dumps(report), encoding="utf-8")
            audit_path.write_text(
                "".join(json.dumps(row) + "\n" for row in rows),
                encoding="utf-8",
            )
            completed = subprocess.run(
                [
                    BASH, str(SCRIPT), "--gc-evidence",
                    "--require-nonempty-audit",
                    "--out", str(out_path),
                    str(audit_path), str(report_path), str(target),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            evidence = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(completed.returncode, 0, evidence["errors"])
            self.assertTrue(evidence["require_nonempty_audit"])
            self.assertTrue(evidence["nonempty_audit"])
            self.assertGreater(evidence["audit_rows"], 0)

    def test_require_nonempty_audit_rejects_missing_and_malformed_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target, report, rows = _fixture(root)
            report_path = root / "report.json"
            audit_path = root / "audit.jsonl"
            out_path = root / "required-evidence.json"
            report_path.write_text(json.dumps(report), encoding="utf-8")
            completed = subprocess.run(
                [
                    BASH, str(SCRIPT), "--gc-evidence",
                    "--require-nonempty-audit",
                    "--out", str(out_path),
                    str(audit_path), str(report_path), str(target),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            missing = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(completed.returncode, 3)
            self.assertIn("real nonempty audit", "\n".join(missing["errors"]))
            audit_path.write_text("{not-json}\n", encoding="utf-8")
            completed = subprocess.run(
                [
                    BASH, str(SCRIPT), "--gc-evidence",
                    "--require-nonempty-audit",
                    "--out", str(out_path),
                    str(audit_path), str(report_path), str(target),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            malformed = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(completed.returncode, 3)
            self.assertFalse(malformed["nonempty_audit"])
            joined = "\n".join(malformed["errors"])
            self.assertIn("real nonempty audit", joined)
            self.assertIn("Expecting property name", joined)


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


class ScenarioOneLooseDiagnosticTests(unittest.TestCase):
    def test_plain_lib_out_artifact_proves_local_unit_not_incremental_origin(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target, obj, packages, messages = _loose_fixture(root)
            os.link(obj, root / "non-incremental-link")
            (target / "debug" / "incremental" / obj.name).write_bytes(obj.read_bytes())
            rlib = next(obj.parent.glob("*.rlib"))
            uplift = target / "debug" / "liblocalpkg.rlib"
            os.link(rlib, uplift)
            message = json.loads(messages.read_text())
            message.update(target={"name": "localpkg", "kind": ["lib"]},
                           executable=None, filenames=[str(uplift)])
            messages.write_text(json.dumps(message) + "\n")
            result, diagnostic = _run_loose_diagnostic(root, target, packages, messages)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(diagnostic["nlink_histogram"], {"2": 1})
            self.assertEqual(diagnostic["nlink_histogram_by_unit"][0]["unit_hash"],
                             "0123456789abcdef")
            self.assertEqual(diagnostic["incremental_same_inode_match_count"], 0)
            self.assertNotIn("incremental", diagnostic["zero_reason"])
            uplift.unlink()
            uplift.write_bytes(rlib.read_bytes())
            messages.write_text(json.dumps(message) + "\n")
            _, unverified = _run_loose_diagnostic(root, target, packages, messages)
            self.assertEqual(unverified["nlink_histogram"], {})

    def test_nlink_two_reports_histogram_incremental_inode_and_reason(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target, object_path, package_path, build_jsonl = _loose_fixture(
                root, nlink=2
            )
            completed, payload = _run_loose_diagnostic(
                root, target, package_path, build_jsonl
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertTrue(payload["diagnostic_only"])
            self.assertTrue(payload["logical_only"])
            self.assertTrue(payload["not_used_as_df"])
            self.assertFalse(payload["physical_reclaim_measured"])
            self.assertTrue(payload["before_kickstart"])
            self.assertEqual(payload["candidate_count"], 1)
            self.assertEqual(payload["local_candidate_count"], 1)
            self.assertEqual(payload["nlink_histogram"], {"2": 1})
            self.assertIn("verified local Cargo units only",
                          payload["nlink_histogram_scope"])
            self.assertEqual(len(payload["nlink_histogram_by_unit"]), 1)
            group = payload["nlink_histogram_by_unit"][0]
            self.assertEqual(group["unit_hash"], "0123456789abcdef")
            self.assertEqual(group["nlink_histogram"], {"2": 1})
            self.assertEqual(group["candidate_count"], 1)
            self.assertEqual(group["reason_codes"], {"nlink_not_one": 1})
            self.assertEqual(payload["nlink_histogram_unverified_or_nonlocal"], {})
            self.assertEqual(
                payload["incremental_same_inode_basis"],
                "exact (st_dev, st_ino) equality only; no filename or basename match",
            )
            candidate = payload["candidates"][0]
            info = os.lstat(object_path)
            self.assertEqual(candidate["dev"], info.st_dev)
            self.assertEqual(candidate["ino"], info.st_ino)
            self.assertEqual(candidate["nlink"], 2)
            self.assertEqual(candidate["reason_code"], "nlink_not_one")
            self.assertTrue(candidate["resolved"])
            self.assertFalse(candidate["unresolved"])
            self.assertEqual(candidate["incremental_same_inode_count"], 1)
            self.assertIn(
                "unrelated-inode-name.bin",
                candidate["incremental_same_inode"][0],
            )
            self.assertEqual(payload["incremental_same_inode_match_count"], 1)
            self.assertIn("nlink>1", payload["zero_reason"])
            self.assertEqual(
                payload["incremental_snapshot"]["match_basis"],
                "actual (st_dev, st_ino) from lstat",
            )

    def test_nlink_one_exact_member_is_unresolved_not_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target, _, package_path, build_jsonl = _loose_fixture(root)
            completed, payload = _run_loose_diagnostic(
                root, target, package_path, build_jsonl
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(payload["nlink_histogram"], {"1": 1})
            candidate = payload["candidates"][0]
            self.assertEqual(
                candidate["reason_code"], "unresolved_product_specific_gate"
            )
            self.assertTrue(candidate["unresolved"])
            self.assertFalse(candidate["resolved"])
            self.assertTrue(
                candidate["archive_member"]["byte_identical"]
            )
            self.assertEqual(
                candidate["archive_member"]["sha256"],
                candidate["archive_member"]["object_sha256"],
            )
            self.assertEqual(payload["unresolved_count"], 1)
            self.assertEqual(payload["unresolved_single_link_count"], 1)
            self.assertIn("reported unresolved", payload["zero_reason"])
            self.assertFalse(payload["zero_candidates"])

    def test_archive_member_index_is_cached_per_unit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target, object_path, package_path, build_jsonl = _loose_fixture(root)
            second = object_path.parent / (
                "localpkg-0123456789abcdef.localpkg.2222222222222222-cgu.0.rcgu.o"
            )
            second.write_bytes(b"second-object")
            completed, payload = _run_loose_diagnostic(
                root, target, package_path, build_jsonl
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(payload["candidate_count"], 2)
            self.assertEqual(payload["archive_member_index_cache_hits"], 1)
            self.assertIn(
                "one parsed member index per actual sibling rlib",
                payload["archive_member_index_cache_basis"],
            )

    def test_registry_candidate_is_not_pooled_into_verified_local_histogram(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target, _, package_path, build_jsonl = _loose_fixture(
                root, local=False
            )
            completed, payload = _run_loose_diagnostic(
                root, target, package_path, build_jsonl
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertFalse(payload["candidates"][0]["verified_local_cargo_unit"])
            self.assertEqual(payload["nlink_histogram"], {})
            self.assertEqual(
                payload["nlink_histogram_unverified_or_nonlocal"], {"1": 1}
            )
            self.assertEqual(payload["nlink_histogram_by_unit"], [])

    def test_nlink_one_member_mismatch_and_missing_sibling(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target, _, package_path, build_jsonl = _loose_fixture(
                root, member_payload=b"different-bytes"
            )
            completed, payload = _run_loose_diagnostic(
                root, target, package_path, build_jsonl
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            candidate = payload["candidates"][0]
            self.assertEqual(candidate["reason_code"], "member_bytes_differ")
            self.assertTrue(candidate["resolved"])
            self.assertFalse(candidate["archive_member"]["byte_identical"])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target, _, package_path, build_jsonl = _loose_fixture(
                root, sibling=False
            )
            completed, payload = _run_loose_diagnostic(
                root, target, package_path, build_jsonl
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            candidate = payload["candidates"][0]
            self.assertEqual(candidate["reason_code"], "sibling_rlib_missing")
            self.assertTrue(candidate["resolved"])

    def test_zero_candidates_have_structured_reason_without_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target = root / "target"
            (target / "debug" / "build").mkdir(parents=True)
            package_path = root / "package.json"
            package_path.write_text(
                json.dumps({"schema": "x", "packages": []}), encoding="utf-8"
            )
            build_jsonl = root / "build.jsonl"
            build_jsonl.write_text("", encoding="utf-8")
            completed, payload = _run_loose_diagnostic(
                root, target, package_path, build_jsonl
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertTrue(payload["zero_candidates"])
            self.assertEqual(payload["candidate_count"], 0)
            self.assertEqual(payload["nlink_histogram"], {})
            self.assertIn("no modern local-unit loose .o", payload["zero_reason"])
            self.assertEqual(payload["unresolved_count"], 0)

    def test_legacy_deps_loose_object_is_counted_without_filename_mapping(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target, _, package_path, build_jsonl = _loose_fixture(root)
            deps = target / "debug" / "deps"
            deps.mkdir()
            legacy = deps / "legacy-name-0123456789abcdef.legacy.1111111111111111-cgu.0.rcgu.o"
            legacy.write_bytes(b"legacy")
            completed, payload = _run_loose_diagnostic(
                root, target, package_path, build_jsonl
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(payload["legacy_deps_loose_object_count"], 1)
            self.assertEqual(payload["legacy_deps_nlink_histogram"], {"1": 1})
            self.assertEqual(
                payload["legacy_deps_incremental_same_inode_match_count"], 0
            )
            self.assertEqual(payload["candidate_count"], 1)
            self.assertIn("never mapped by filename guess", payload["legacy_deps_note"])

    def test_symlinked_candidate_is_not_followed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target, object_path, package_path, build_jsonl = _loose_fixture(
                root, sibling=False
            )
            object_path.unlink()
            os.symlink("/bin/ls", object_path)
            completed, payload = _run_loose_diagnostic(
                root, target, package_path, build_jsonl
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(payload["candidate_count"], 0)
            self.assertGreaterEqual(payload["symlink_skip_count"], 1)
            self.assertTrue(payload["zero_candidates"])


class ScenarioOnePostKickstartDecisionTests(unittest.TestCase):
    def _evidence(self, root: Path, object_path: Path) -> Path:
        path = root / "gc-audit.jsonl"
        path.write_text(json.dumps({
            "schema": "ferun.audit/v1",
            "command": "gc",
            "action": "remove-loose-object",
            "status": "ok",
            "path": str(object_path),
            "bytes": 1,
            "ts_unix_ms": 1,
        }) + "\n", encoding="utf-8")
        return path

    def _seed(self, root: Path, target: Path) -> Path:
        path = root / "seed.json"
        path.write_text(json.dumps({
            "schema": "ferun.scenario-one.seed/v1",
            "mode": "members",
            "source": "git-post-checkout-hook",
            "exit_code": 0,
            "tag_verified": True,
            "seed_stdout_json_valid": True,
            "no_op_seed": False,
            "published_target": str(target),
            "published_target_exists": True,
            "published_target_matches_expected": True,
            "seeded_regular_files": 1,
            "whole_target_clone": True,
            "hook_evidence": {
                "schema": "ferun.hook.seed-evidence/v1",
                "seed": {
                    "schema": "ferun.seed/v1",
                    "mode": "members",
                    "member": {"report": {"admitted": [{
                        "package": "localpkg",
                        "unit_hash": "0123456789abcdef",
                        "origin": "local",
                        "files": 1,
                        "bytes": 1,
                    }]}},
                },
            },
        }), encoding="utf-8")
        return path

    def test_surviving_nlink_one_is_joined_then_reported_unresolved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target, object_path, package_path, build_jsonl = _loose_fixture(root)
            _, before = _run_loose_diagnostic(
                root, target, package_path, build_jsonl
            )
            audit = self._evidence(root, object_path)
            seed = self._seed(root, target)
            completed, after = _run_loose_diagnostic(
                root, target, package_path, build_jsonl, index=1,
                phase="post-kickstart",
                previous=str(root / "loose-diagnostic-0.json"),
                audit=str(audit), seed=str(seed),
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertFalse(after["before_kickstart"])
            self.assertTrue(after["after_kickstart"])
            self.assertEqual(after["phase"], "post-launchctl-kickstart")
            self.assertEqual(after["decision_count"], 1)
            decision = after["loose_object_decisions"][0]
            self.assertEqual(decision["target_root"], str(target))
            self.assertEqual(decision["path"], str(object_path.relative_to(target)))
            self.assertFalse(os.path.isabs(decision["path"]))
            for key in ("layout", "dev", "ino", "nlink", "status",
                        "reason_code", "reason"):
                self.assertIn(key, decision)
            self.assertEqual(decision["nlink"], 1)
            self.assertEqual(decision["status"], "unresolved")
            self.assertTrue(decision["join"]["all_required_proven"])
            self.assertTrue(decision["join"]["worktree"]["exact"])
            self.assertTrue(decision["join"]["unit"]["exact"])
            self.assertEqual(decision["join"]["cargo"]["state"], "rebuilt")
            self.assertTrue(decision["join"]["seed"]["proven"])
            self.assertTrue(decision["worktree_exact"])
            self.assertTrue(decision["unit_exact"])
            self.assertEqual(decision["cargo_state"], "rebuilt")
            self.assertTrue(decision["cargo_state_proven"])
            self.assertTrue(decision["seed_admission_applicable"])
            self.assertTrue(decision["seed_admission_proven"])
            self.assertEqual(after["unresolved_decision_count"], 1)
            self.assertEqual(before["loose_object_decisions"], [])

    def test_removed_path_requires_a_matching_remove_audit_row(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target, object_path, package_path, build_jsonl = _loose_fixture(root)
            _run_loose_diagnostic(root, target, package_path, build_jsonl)
            audit = self._evidence(root, object_path)
            seed = self._seed(root, target)
            object_path.unlink()
            completed, after = _run_loose_diagnostic(
                root, target, package_path, build_jsonl, index=1,
                phase="post-kickstart",
                previous=str(root / "loose-diagnostic-0.json"),
                audit=str(audit), seed=str(seed),
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            decision = after["loose_object_decisions"][0]
            self.assertEqual(decision["status"], "removed_audited")
            self.assertEqual(decision["reason_code"], "removed_audited")

            untrusted = root / "untrusted-audit.json"
            untrusted.write_text(json.dumps({"audit_rows": []}), encoding="utf-8")
            completed, after = _run_loose_diagnostic(
                root, target, package_path, build_jsonl, index=2,
                phase="post-kickstart",
                previous=str(root / "loose-diagnostic-0.json"),
                audit=str(untrusted), seed=str(seed),
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            decision = after["loose_object_decisions"][0]
            self.assertEqual(decision["status"], "unresolved")
            self.assertEqual(decision["reason_code"], "missing_without_audit")

    def test_same_path_with_new_inode_is_not_a_survivor(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target, object_path, package_path, build_jsonl = _loose_fixture(root)
            _run_loose_diagnostic(root, target, package_path, build_jsonl)
            original = object_path.read_bytes()
            # Create the replacement while the original still exists so the
            # filesystem cannot hand back the freed inode.  Unlinking first can
            # reuse the same inode on Linux/overlayfs and would turn this into
            # a survivor test by accident.
            replacement = object_path.with_name(object_path.name + ".replacement")
            replacement.write_bytes(original)
            os.replace(replacement, object_path)
            audit = self._evidence(root, object_path)
            seed = self._seed(root, target)
            completed, after = _run_loose_diagnostic(
                root, target, package_path, build_jsonl, index=1,
                phase="post-kickstart",
                previous=str(root / "loose-diagnostic-0.json"),
                audit=str(audit), seed=str(seed),
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            decision = after["loose_object_decisions"][0]
            self.assertEqual(decision["status"], "unresolved")
            self.assertEqual(decision["reason_code"], "identity_changed")

    def test_invalid_hook_seed_record_cannot_supply_seed_admission(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target, object_path, package_path, build_jsonl = _loose_fixture(root)
            _run_loose_diagnostic(root, target, package_path, build_jsonl)
            audit = self._evidence(root, object_path)
            seed = self._seed(root, target)
            document = json.loads(seed.read_text())
            document["seed_stdout_json_valid"] = False
            seed.write_text(json.dumps(document), encoding="utf-8")
            completed, after = _run_loose_diagnostic(
                root, target, package_path, build_jsonl, index=1,
                phase="post-kickstart",
                previous=str(root / "loose-diagnostic-0.json"),
                audit=str(audit), seed=str(seed),
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            decision = after["loose_object_decisions"][0]
            self.assertEqual(decision["status"], "unresolved")
            self.assertFalse(decision["seed_admission_proven"])

    def test_missing_previous_scan_is_explicitly_unresolved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target, object_path, package_path, build_jsonl = _loose_fixture(root)
            audit = self._evidence(root, object_path)
            seed = self._seed(root, target)
            completed, after = _run_loose_diagnostic(
                root, target, package_path, build_jsonl,
                phase="post-kickstart",
                previous=str(root / "absent.json"),
                audit=str(audit), seed=str(seed),
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertFalse(after["loose_join_evidence"]["previous_available"])
            self.assertIn(
                "previous loose scan unavailable",
                "\n".join(after["walk_errors"]),
            )
            decision = after["loose_object_decisions"][0]
            self.assertEqual(decision["status"], "unresolved")
            self.assertEqual(
                decision["reason_code"], "unexpected_after_without_baseline"
            )


class ScenarioOnePreflightGateTests(unittest.TestCase):
    def test_running_preflight_command_kills_its_child_group_at_reserve(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "child-escaped"
            text = SCRIPT.read_text()
            start = text.index("run_before_preflight_reserve() {")
            helpers = text[start:text.index("\n}\n", start) + 3]
            supervisor = _embedded("PREFLIGHT_PROCESS_PY")
            start_time = time.monotonic()
            completed = subprocess.run(
                [BASH, "-c", helpers + '\nPREFLIGHT=1; PYTHON="$1"; PREFLIGHT_PROCESS_PY="$2"; '
                 'JOB_START_EPOCH="$3"; PREFLIGHT_BUDGET_SECONDS=93; PREFLIGHT_RESERVE_SECONDS=90; '
                 'run_before_preflight_reserve "$PYTHON" -c "$4" "$5"', "test", sys.executable,
                 supervisor, str(int(time.time())),
                 'import subprocess,sys; subprocess.Popen([sys.executable,"-c",'
                 '"import pathlib,sys,time; time.sleep(3.2); pathlib.Path(sys.argv[1]).touch()",sys.argv[1]]);'
                 'import time; time.sleep(4)', str(marker)],
                capture_output=True, text=True, timeout=8,
            )
            self.assertEqual(completed.returncode, 124, completed.stderr)
            time.sleep(max(0, 3.5 - (time.monotonic() - start_time)))
            self.assertFalse(marker.exists())

    def test_structured_zero_is_accepted_without_measured_loose_gate(self):
        text = SCRIPT.read_text(encoding="utf-8")
        marker = '<<\'PY\' || fail_arm "preflight scoped GC evidence gate failed"'
        start = text.index(marker)
        start = text.index("\n", start) + 1
        end = text.index("\nPY\n", start)
        gate_source = text[start:end]
        with tempfile.TemporaryDirectory() as tmp:
            report_dir = Path(tmp).resolve()
            (report_dir / "gc").mkdir()
            (report_dir / "gc" / "gc-0.json").write_text(
                json.dumps({
                    "index": 0,
                    "worktree": "/wt-0",
                    "maintenance_impl": "launchd-kickstart",
                    "exit_code": 0,
                    "evidence_ok": True,
                    "removed": 0,
                    "structured_zero": True,
                    "action_counts": {},
                    "report_action_counts": {},
                    "loose_object_zero_reason": "no loose candidate",
                }),
                encoding="utf-8",
            )
            completed = subprocess.run(
                [
                    "python3", "-c", gate_source,
                    str(report_dir), "ferun", "ci", "2",
                    "false", "false", "false", "false",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            evidence = json.loads(
                (report_dir / "preflight-evidence.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertTrue(evidence["gc_records"][0]["structured_zero"])
            self.assertEqual(evidence["removed_total"], 0)
            self.assertNotIn("require_loose", evidence)
            self.assertFalse(evidence["require_loose_fixture"])


    def test_hosted_loose_positive_proof_is_required_when_configured(self):
        text = SCRIPT.read_text(encoding="utf-8")
        marker = '<<\'PY\' || fail_arm "preflight scoped GC evidence gate failed"'
        start = text.index(marker)
        start = text.index("\n", start) + 1
        end = text.index("\nPY\n", start)
        gate_source = text[start:end]
        with tempfile.TemporaryDirectory() as tmp:
            report_dir = Path(tmp).resolve()
            (report_dir / "gc").mkdir()
            (report_dir / "gc" / "gc-0.json").write_text(
                json.dumps({
                    "index": 0,
                    "worktree": "/wt-0",
                    "maintenance_impl": "launchd-kickstart",
                    "exit_code": 0,
                    "evidence_ok": True,
                    "removed": 0,
                    "structured_zero": True,
                    "action_counts": {},
                    "report_action_counts": {},
                }),
                encoding="utf-8",
            )
            completed = subprocess.run(
                [
                    "python3", "-c", gate_source,
                    str(report_dir), "ferun", "ci", "2",
                    "false", "false", "true", "false",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(completed.returncode, 0)
            self.assertIn("hosted_gc_loose positive", completed.stderr)


class ScenarioOneImmediateControlOrderingTests(unittest.TestCase):
    def test_immediate_and_post_capture_reject_unsafe_or_bad_kept_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            mount = Path(tmp).resolve()
            root = mount / "ferun-hosted-gc-modern-test"
            workspace = root / "workspace"
            workspace.mkdir(parents=True)
            target, report, rows = _fixture(workspace)
            audit = root / "gc-audit.jsonl"
            report["config"]["audit"] = report["audit_path"] = str(audit)
            control = mount / "control"
            control.mkdir(mode=0o700)
            capture = control / "fixture-gc-modern-report.json"
            capture.write_text(json.dumps(report))
            log = control / "fixture-gc-modern.stderr.log"
            helper = control / "immediate-control.py"
            helper.write_text(_embedded("IMMEDIATE_CONTROL_PY"))
            outside = mount / "other-audit.jsonl"
            outside.write_text("".join(json.dumps(row) + "\n" for row in rows))
            out = control / "fixture-gc-modern-fixture.json"
            immediate = control / "immediate-control.json"
            command = [sys.executable, str(helper), "--directory", str(control),
                       "--mount", str(mount), "--keep-log", str(log), "--report", str(capture),
                       "--", "gc", str(target), "--worktree", str(workspace), "--audit", str(audit)]
            post = [sys.executable, "-c", _embedded_kept_capture(), str(helper), str(mount),
                    str(log), str(capture), str(out)]
            for case in ("missing", "empty", "malformed", "fifo", "symlink", "wrong-root", "linked-target"):
                with self.subTest(case=case):
                    reported = mount / "ferun-hosted-gc-modern-other" if case == "wrong-root" else root
                    log.write_text(f"hosted_gc_modern: keeping fixture {reported} (FERUN_HOSTED_TEST_KEEP=1)\n")
                    if case == "empty":
                        audit.touch()
                    elif case == "malformed":
                        audit.write_bytes(b"not JSON\n")
                    elif case == "fifo":
                        os.mkfifo(audit)
                    elif case == "symlink":
                        audit.symlink_to(outside)
                    elif case in ("wrong-root", "linked-target"):
                        audit.write_bytes(outside.read_bytes())
                    if case == "linked-target":
                        moved = workspace / "moved"
                        target.rename(moved)
                        target.symlink_to(moved, target_is_directory=True)
                    for args, evidence in ((command, immediate), (post, out)):
                        result = subprocess.run(args, cwd=workspace, capture_output=True, text=True, timeout=3)
                        self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
                        payload = json.loads(evidence.read_bytes())
                        self.assertFalse(payload.get("ok", payload.get("valid")))
                        if case == "wrong-root" and evidence == immediate:
                            self.assertIn("exact kept root", payload["error"])
                        evidence.unlink()
                    audit.unlink(missing_ok=True)

    def test_promotion_rejects_unbound_success_claims(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            root.chmod(0o700)
            (root / "immediate-control.py").write_text(_embedded("IMMEDIATE_CONTROL_PY"))
            immediate = root / "immediate-control.json"
            final = root / "negative-control.json"
            modern = root / "fixture-gc-modern.json"
            kept = root / "fixture-gc-modern-fixture.json"
            immediate.write_text(json.dumps({
                "schema": "ferun.scenario-one.immediate-negative-control/v1",
                "ok": True,
                "pending": True,
                "fixture_complete": False,
                "control_pass": False,
                "executed_before_fixture_rebuild": True,
                "baseline_validation": {"ok": True},
                "negative_validation": {"exit_code": 3},
            }), encoding="utf-8")
            modern.write_text(json.dumps({
                "status": "passed",
                "proof_supported": True,
            }), encoding="utf-8")
            kept.write_text(json.dumps({
                "valid": True,
                "fixture_root": "/fixture",
                "audit_path": "/fixture/gc-audit.jsonl",
                "report_path": "/report.json",
                "target": "/fixture/workspace/target",
                "audit_row_count": 1,
                "report_sha256": "abc",
            }), encoding="utf-8")
            source = _embedded_negative_promotion()
            completed = subprocess.run(
                [
                    "python3", "-c", source,
                    str(immediate), str(final), str(modern), str(kept),
                    "preflight", "ferun", "ci", str(root),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(completed.returncode, 3, completed.stderr)
            promoted = json.loads(final.read_text(encoding="utf-8"))
            self.assertFalse(promoted["control_pass"])

    def test_immediate_validation_runs_before_fixture_rebuild(self):
        with tempfile.TemporaryDirectory() as tmp:
            mount = Path(tmp).resolve()
            fixture_root = mount / "ferun-hosted-gc-modern-ordering"
            workspace = fixture_root / "workspace"
            workspace.mkdir(parents=True)
            target, report, rows = _fixture(workspace)
            audit = fixture_root / "gc-audit.jsonl"
            audit.write_text(
                "".join(json.dumps(row) + "\n" for row in rows),
                encoding="utf-8",
            )
            report["config"]["audit"] = str(audit)
            report["audit_path"] = str(audit)
            source_report = mount / "source-report.json"
            source_report.write_text(json.dumps(report), encoding="utf-8")
            fake_product = mount / "fake-ferun"
            fake_product.write_text(
                "#!/bin/bash\n"
                f"cat {json.dumps(str(source_report))}\n",
                encoding="utf-8",
            )
            fake_product.chmod(0o755)
            control_dir = mount / "preflight-negative-control"
            control_dir.mkdir(mode=0o700)
            report_capture = control_dir / "fixture-gc-modern-report.json"
            keep_log = control_dir / "fixture-gc-modern.stderr.log"
            keep_log.write_text(f"hosted_gc_modern: keeping fixture {fixture_root} (FERUN_HOSTED_TEST_KEEP=1)\n")
            sentinel = mount / "untouched"
            sentinel.write_text("original")
            (control_dir / "original-audit.jsonl").symlink_to(sentinel)
            (control_dir / "gc-evidence-validator.py").write_text(
                _embedded("GC_EVIDENCE_PY"), encoding="utf-8"
            )
            (control_dir / "immediate-control.py").write_text(
                _embedded("IMMEDIATE_CONTROL_PY"), encoding="utf-8"
            )
            wrapper = mount / "wrapper.sh"
            wrapper.write_text(_embedded_wrapper(), encoding="utf-8")
            wrapper.chmod(0o755)
            env = os.environ.copy()
            env.update({
                "FERUN_HOSTED_REAL_BINARY": str(fake_product),
                "FERUN_HOSTED_REPORT_CAPTURE": str(report_capture),
                "FERUN_HOSTED_PYTHON": "python3",
                "FERUN_HOSTED_IMMEDIATE_HELPER": str(
                    control_dir / "immediate-control.py"
                ),
                "FERUN_HOSTED_IMMEDIATE_DIR": str(control_dir),
                "FERUN_HOSTED_KEEP_LOG": str(keep_log),
                "FERUN_HOSTED_PHASE": "preflight",
                "FERUN_HOSTED_ARM": "ferun",
                "FERUN_HOSTED_MODE": "ci",
                "FERUN_HOSTED_TEST_VOLUME": str(mount),
            })
            completed = subprocess.run(
                [
                    BASH, str(wrapper), "gc", str(target),
                    "--worktree", str(workspace),
                    "--cargo", "/bin/true", "--apply",
                    "--config", str(fixture_root / "gc-config.toml"),
                    "--audit", str(audit), "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
                env=env,
                cwd=workspace,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(sentinel.read_text(), "original")
            immediate = json.loads(
                (control_dir / "immediate-control.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertTrue(immediate["ok"], immediate)
            self.assertTrue(immediate["pending"])
            self.assertFalse(immediate["fixture_complete"])
            self.assertFalse(immediate["control_pass"])
            self.assertTrue(immediate["executed_before_fixture_rebuild"])
            self.assertTrue(immediate["baseline_validation"]["ok"])
            self.assertEqual(
                immediate["negative_validation"]["exit_code"], 3
            )
            self.assertTrue(
                (control_dir / "replay" / "original-audit.jsonl").is_file()
            )
            # Simulate the fixture's post-GC rebuild only after the wrapper has
            # returned.  The same validator now sees the recreated path and
            # must fail, proving why the immediate ordering is required.
            rebuilt = Path(rows[0]["path"])
            rebuilt.parent.mkdir(parents=True, exist_ok=True)
            rebuilt.write_bytes(b"rebuilt-after-immediate-control")
            delayed_out = mount / "delayed-evidence.json"
            delayed = subprocess.run(
                [
                    "python3",
                    str(control_dir / "gc-evidence-validator.py"),
                    "--require-nonempty-audit",
                    "--out", str(delayed_out),
                    str(audit), str(report_capture), str(target),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            delayed_evidence = json.loads(
                delayed_out.read_text(encoding="utf-8")
            )
            self.assertEqual(delayed.returncode, 3)
            self.assertIn(
                "audited eviction path still exists",
                "\n".join(delayed_evidence["errors"]),
            )
            kept = control_dir / "fixture-gc-modern-fixture.json"
            modern = mount / "fixture-gc-modern.json"
            final = control_dir / "negative-control.json"
            helper = control_dir / "immediate-control.py"
            capture = subprocess.run(
                [sys.executable, "-c", _embedded_kept_capture(), str(helper), str(mount),
                 str(keep_log), str(report_capture), str(kept)], capture_output=True, text=True,
            )
            self.assertEqual(capture.returncode, 0, capture.stderr)
            passing = {
                "schema": "ferun.scenario-one.fixture-gc-modern/v1",
                "test_name": "hosted_gc_modern", "status": "passed", "exit_code": 0,
                "tests_passed": 1, "tests_failed": 0, "tests_ignored": 0,
                "proof_supported": True, "positive_df_evidence": True,
                "evict_incremental_evidence_count": 1,
                "evict_incremental_evidence_audit_rows": len(rows), "stderr_path": str(keep_log),
                "kept_fixture": {"path": str(kept), "valid": True, "error": None,
                                 "root": str(fixture_root), "audit_path": str(audit),
                                 "report_path": str(report_capture)},
            }
            modern.write_text(json.dumps(passing))

            def promote():
                return subprocess.run(
                    [sys.executable, "-c", _embedded_negative_promotion(),
                     str(control_dir / "immediate-control.json"), str(final), str(modern), str(kept),
                     "preflight", "ferun", "ci", str(mount)], capture_output=True, text=True,
                )

            done = promote()
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            self.assertTrue(json.loads(final.read_bytes())["control_pass"])
            saved = final.read_bytes()
            self.assertNotEqual(promote().returncode, 0)
            self.assertEqual(final.read_bytes(), saved)
            final.unlink()

            for path in (report_capture, audit, control_dir / "replay" / "original-audit.jsonl",
                         control_dir / "replay" / "unknown-action-evidence.json"):
                with self.subTest(path=path.name):
                    saved = path.read_bytes()
                    path.write_bytes(saved + b" ")
                    rejected = promote()
                    self.assertEqual(rejected.returncode, 3, rejected.stdout + rejected.stderr)
                    self.assertFalse(json.loads(final.read_bytes())["control_pass"])
                    path.write_bytes(saved)
                    final.unlink()
            for change in ({"status": "not_run"}, {"evict_incremental_evidence_audit_rows": 1},
                           {"kept_fixture": dict(passing["kept_fixture"], root=str(mount))}):
                modern.write_text(json.dumps(dict(passing, **change)))
                rejected = promote()
                self.assertEqual(rejected.returncode, 3, rejected.stdout + rejected.stderr)
                self.assertFalse(json.loads(final.read_bytes())["control_pass"])
                final.unlink()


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
            def sample(label: str, used: int) -> None:
                (report / "df" / f"sample-{label}.json").write_text(
                    json.dumps({
                        "schema": "ferun.scenario-one.df-sample/v1",
                        "label": label,
                        "ok": True,
                        "stable": True,
                        "samples_used_kib": [used, used],
                        "used_kib": used,
                        "read_count": 2,
                        "drift_kib": 0,
                        "synced_before_sampling": True,
                    }),
                    encoding="utf-8",
                )

            sample("post-fetch", 1000)
            sample("final", 1930)

            def build(index, before, after):
                (report / "builds" / f"build-{index}.json").write_text(
                    json.dumps({
                        "schema": "ferun.scenario-one.build/v1",
                        "index": index,
                        "worktree": f"/wt-{index}",
                        "used_kib_before": before,
                        "used_kib_after": after,
                        "net_df_delta_kib": after - before,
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

            summary = (report / "summary.md").read_text(encoding="utf-8")
            self.assertIn("build-only net df KiB", summary)
            self.assertIn(
                "signed workspace total (build-only, incl. maintenance) KiB",
                summary,
            )
            self.assertNotIn("| net df KiB |", summary)
            build_only_totals = [
                row["build_only_wt_total_kib"]
                for row in physical["worktrees"]
            ]
            net_df_deltas = [200, 130, 190, 180, 220]
            for index, (net_df, workspace_total) in enumerate(
                zip(net_df_deltas, build_only_totals)
            ):
                self.assertIn(
                    f"| {net_df} | {workspace_total} |",
                    summary,
                    f"row {index} must carry its own build-only net df and "
                    "signed workspace total",
                )

            final_sample = report / "df" / "sample-final.json"
            unstable = json.loads(final_sample.read_text())
            unstable.update({
                "ok": False,
                "stable": False,
                "samples_used_kib": [1930, 1931],
                "used_kib": 1931,
                "drift_kib": 1,
            })
            final_sample.write_text(json.dumps(unstable), encoding="utf-8")
            completed = subprocess.run(
                [
                    "python3", str(script), str(report), "ferun", "ok", "",
                    "0", "seed-contract", "gc-contract", "unset 10 20 30 40",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            document = json.loads(
                (report / "report.json").read_text(encoding="utf-8")
            )
            self.assertFalse(document["df_sampling_stable_only"])
            self.assertTrue(
                any(
                    item.get("label") == "final"
                    for item in document["df_sampling_failures"]
                ),
                document["df_sampling_failures"],
            )
            rejected = json.loads(
                (report / "physical-deltas.json").read_text(encoding="utf-8")
            )
            self.assertIsNone(rejected["headline"]["value_kib"])


if __name__ == "__main__":
    unittest.main()
