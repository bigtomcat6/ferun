"""Byte-exact hosted samples for the generic production parsers.

The files under ``tests/fixtures/raw-outputs`` are unmodified copies of
artifacts captured by genuine GitHub-hosted scenario runs.  Each sample's
source run, command, macOS version, runner image, artifact path, byte count,
and SHA-256 are recorded in ``provenance.json``.  This module verifies those
bytes before feeding them to the production implementations in
:mod:`experiment.ferun_cli`, :mod:`experiment.audit`, and
:mod:`experiment.seed_cases`; it does not reimplement any parser.

No path substitution, reserialization, or redaction is applied here.  The
fixtures are static: this module never runs Ferun install/seed/maintain,
``--apply``, launchctl, Cargo, or Git.

The GC report/audit pair is additionally tied to the hosted harness's own
capture record (``gc-capture-attestation.json``), whose recorded SHA-256 values
match the bytes below.  The earlier seed-fixture outputs are kept both as they
actually passed and as they actually failed; the failed values are asserted,
not repaired.
"""

from __future__ import annotations

import hashlib
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from experiment.audit import validate_audit
from experiment.ferun_cli import (
    FerunRunner,
    audit_summary,
    extract_json,
    read_audit_slice,
)
from experiment.seed_cases import _parse_cargo_stream, _parse_test_output

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "raw-outputs"
PROVENANCE = json.loads((FIXTURES / "provenance.json").read_text(encoding="utf-8"))
SAMPLE_SCHEMA = "ferun.parser-raw-outputs/v1"


class RawOutputTests(unittest.TestCase):
    def sample(self, name: str):
        """Return declared metadata and bytes after exact-integrity checks."""
        spec = PROVENANCE["samples"][name]
        data = (FIXTURES / spec["file"]).read_bytes()
        self.assertEqual(len(data), spec["bytes"], name)
        self.assertEqual(hashlib.sha256(data).hexdigest(), spec["sha256"], name)
        for marker in spec["raw_markers"]:
            self.assertIn(marker.encode("utf-8"), data, (name, marker))
        return spec, data

    def text(self, name: str):
        spec, data = self.sample(name)
        text = data.decode("utf-8")
        self.assertEqual(text.encode("utf-8"), data, name)
        return spec, text


class FerunCliRawOutputTests(RawOutputTests):
    def test_actual_gc_stdout_parses_into_the_expected_report(self):
        _, text = self.text("ferun_gc_report")
        report = extract_json(text)
        self.assertEqual(report, json.loads(text))
        self.assertEqual(report["schema"], "ferun.report/v1")
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["command"], "gc")
        self.assertEqual(report["mode"], "apply")
        self.assertEqual(report["status"], "applied")
        self.assertIs(report["complete"], True)
        self.assertEqual(len(report["roots"]), 1)
        self.assertEqual(report["totals"]["planned"], {"items": 1, "bytes": 6549614})
        self.assertEqual(report["totals"]["evicted"], {"items": 1, "bytes": 6549614})
        self.assertEqual(report["totals"]["reclaimed"], {"items": 1, "bytes": 5906432})
        self.assertEqual(len(report["items"]), 1)
        item = report["items"][0]
        self.assertEqual(item["action"], "evict-incremental")
        self.assertEqual(item["status"], "evicted")
        self.assertEqual(item["bytes"], 6549614)
        self.assertEqual(item["reclaimable_bytes"], 5906432)
        self.assertEqual(item["reclaim_basis"], "logical")
        self.assertEqual(report["audit_path"], report["config"]["audit"])

    def test_actual_gc_stdout_is_accepted_by_the_report_validator(self):
        spec, text = self.text("ferun_gc_report")
        report = extract_json(text)
        result = {
            "report": report,
            "exit_code": spec["product_exit_code"],
            "report_fresh": None,
        }
        generated = report["generated_at_unix_ms"]
        FerunRunner.__new__(FerunRunner)._validate_report(
            result,
            "gc",
            apply=True,
            step_start=generated - 5000,
            step_end=generated + 5000,
        )
        self.assertIsNone(result.get("report_uncertain"))
        self.assertIs(result["report_fresh"], True)

    def test_actual_gc_stdout_keeps_the_product_key_order(self):
        # The scenario script's gc-N.stdout.json copy is sorted and starts with
        # audit_path.  The raw tee begins with the product's schema field, so
        # this sample is not the reserialized harness copy.
        _, text = self.text("ferun_gc_report")
        report = extract_json(text)
        self.assertEqual(next(iter(report)), "schema")
        self.assertTrue(text.startswith('{\n  "schema": "ferun.report/v1"'))
        self.assertTrue(text.endswith("\n"))


class AuditRawOutputTests(RawOutputTests):
    def _records(self):
        spec = PROVENANCE["samples"]["ferun_gc_audit"]
        return read_audit_slice(FIXTURES / spec["file"], 0)

    def _invocation(self):
        records = self._records()
        report = extract_json(self.text("ferun_gc_report")[1])
        timestamps = [
            record["ts_unix_ms"]
            for record in records
            if isinstance(record.get("ts_unix_ms"), int)
        ] + [report["generated_at_unix_ms"]]
        return report, {
            "command": "gc",
            "apply": True,
            "started_unix_ms": min(timestamps) - 5000,
            "ended_unix_ms": max(timestamps) + 5000,
            "exit_code": 0,
            "report": report,
            "report_fresh": True,
            "audit_path": report["audit_path"],
            "argv": ["ferun", "gc"],
            "stdout_path": "/tmp/ferun-gc.stdout",
            "stderr_path": "/tmp/ferun-gc.stderr",
        }

    def test_actual_gc_audit_slice_is_attributed(self):
        records = self._records()
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record["schema"], "ferun.audit/v1")
        self.assertEqual(record["command"], "gc")
        self.assertEqual(record["action"], "evict-incremental")
        self.assertEqual(record["status"], "ok")
        self.assertTrue(Path(record["path"]).is_absolute())
        self.assertEqual(record["bytes"], 6549614)
        self.assertEqual(record["reclaimable_bytes"], 5906432)
        self.assertEqual(record["reclaim_basis"], "logical")

        _, invocation = self._invocation()
        verdict = validate_audit(records, invocation)
        self.assertTrue(verdict["ok"], verdict["uncertain"])
        self.assertEqual(verdict["records"], 1)
        self.assertEqual(verdict["attributed"], 1)
        self.assertEqual(verdict["counts"], {"ok": 1, "failed": 0, "skipped": 0})
        self.assertEqual(verdict["actions"], {"evict-incremental": 1})
        self.assertEqual(verdict["actions_ok"], {"evict-incremental": 1})
        self.assertEqual(verdict["bytes"], 6549614)
        self.assertEqual(verdict["reclaimable_bytes"], 5906432)
        self.assertEqual(verdict["reclaimable_by_action"], {"evict-incremental": 5906432})
        self.assertEqual(verdict["clones"], 0)
        self.assertEqual(verdict["uncertain"], [])
        self.assertTrue(verdict["completed"])

    def test_actual_gc_audit_is_not_dedupe_clone_proof(self):
        records = self._records()
        _, invocation = self._invocation()
        verdict = validate_audit(records, invocation, require_clone=True)
        self.assertFalse(verdict["ok"])
        self.assertEqual(verdict["clones"], 0)
        self.assertIn(
            "dedupe-only evidence requires at least one attributed ok dedupe-clone record",
            [item["reason"] for item in verdict["uncertain"]],
        )

    def test_actual_gc_audit_summary_values(self):
        self.assertEqual(
            audit_summary(self._records()),
            {
                "records": 1,
                "by_action": {"evict-incremental": 1},
                "by_status": {"ok": 1},
                "bytes": 6549614,
            },
        )


class SeedCasesRawOutputTests(RawOutputTests):
    def test_actual_cargo_build_stream_cold_values(self):
        _, text = self.text("cargo_build_cold")
        parsed = _parse_cargo_stream(text)
        self.assertEqual(parsed["json_errors"], [])
        self.assertEqual(parsed["errors"], [])
        self.assertEqual(parsed["trailing"], [])
        self.assertEqual(parsed["finished"], {"reason": "build-finished", "success": True})
        self.assertEqual(
            [
                (unit["name"], unit["kind"], unit["fresh"])
                for unit in parsed["units"]
            ],
            [
                ("itoa", ["lib"], False),
                ("leptos_core", ["lib"], False),
                ("build-script-build", ["custom-build"], False),
                ("leptos", ["lib"], False),
            ],
        )
        self.assertEqual(len(parsed["build_scripts"]), 1)
        self.assertIs(type(parsed["units"][0]["fresh"]), bool)

    def test_actual_cargo_build_stream_warm_keeps_the_real_fresh_boolean(self):
        _, text = self.text("cargo_build_warm")
        parsed = _parse_cargo_stream(text)
        self.assertEqual(parsed["json_errors"], [])
        self.assertEqual(parsed["errors"], [])
        self.assertEqual(parsed["finished"], {"reason": "build-finished", "success": True})
        self.assertEqual(
            [(unit["name"], unit["fresh"]) for unit in parsed["units"]],
            [
                ("itoa", True),
                ("leptos_core", False),
                ("build-script-build", False),
                ("leptos", False),
            ],
        )
        self.assertIs(type(parsed["units"][0]["fresh"]), bool)

    def test_actual_seed_fixture_failed_test_values(self):
        _, text = self.text("cargo_test_seed_env_failed")
        parsed = _parse_test_output(text.splitlines())
        self.assertEqual(parsed["suites"], 1)
        self.assertEqual(parsed["passed"], 2)
        self.assertEqual(parsed["failed"], 1)
        self.assertEqual(parsed["ignored"], 0)
        self.assertEqual(parsed["failed_suites"], 1)
        self.assertFalse(parsed["ok"])
        self.assertIn("test result: FAILED.", parsed["output_tail"])

    def test_actual_seed_fixture_passed_test_values(self):
        _, text = self.text("cargo_test_seed_env_passed")
        parsed = _parse_test_output(text.splitlines())
        self.assertEqual(parsed["suites"], 1)
        self.assertEqual(parsed["passed"], 4)
        self.assertEqual(parsed["failed"], 0)
        self.assertEqual(parsed["ignored"], 0)
        self.assertEqual(parsed["failed_suites"], 0)
        self.assertTrue(parsed["ok"])
        self.assertIn("test result: ok.", parsed["output_tail"])


class ProvenanceTests(RawOutputTests):
    def test_every_sample_declares_run_command_macos_and_image(self):
        self.assertEqual(PROVENANCE["schema"], SAMPLE_SCHEMA)
        for name, spec in PROVENANCE["samples"].items():
            with self.subTest(sample=name):
                run = PROVENANCE["runs"][spec["run"]]
                self.assertRegex(run["head_sha"], r"^[0-9a-f]{40}$")
                self.assertTrue(spec["command"])
                self.assertTrue(spec["capture"])
                self.assertEqual(run["runner"]["image"], "macos-26")
                self.assertEqual(run["runner"]["image_os"], "macos26")
                self.assertEqual(run["runner"]["product_version"], "26.6.1")
                self.assertEqual(run["runner"]["build_version"], "25G76")
                self.assertIn(run["runner"]["machine"], {"x86_64", "arm64"})

    def test_gc_capture_attestation_matches_the_raw_report_and_audit(self):
        _, text = self.text("gc_capture_attestation")
        attestation = json.loads(text)
        self.assertEqual(
            attestation["schema"], "ferun.scenario-one.fixture-gc-modern-kept/v1"
        )
        self.assertTrue(attestation["valid"])
        self.assertTrue(attestation["report_is_ferun_gc_apply"])
        for sample_name, field in (
            ("ferun_gc_report", "report_sha256"),
            ("ferun_gc_audit", "audit_sha256"),
        ):
            spec = PROVENANCE["samples"][sample_name]
            digest = hashlib.sha256((FIXTURES / spec["file"]).read_bytes()).hexdigest()
            self.assertEqual(attestation[field], spec["sha256"])
            self.assertEqual(attestation[field], digest)

    def test_actual_failed_preflight_cell_values_are_preserved(self):
        _, text = self.text("scenario_cell_failed")
        cell = json.loads(text)
        self.assertEqual(cell["status"], "failed")
        self.assertEqual(cell["exit_code"], 1)
        self.assertEqual(cell["mode"], "on")
        recorded = PROVENANCE["runs"]["47802709615"]["cells"]["on-ferun"]
        self.assertEqual(recorded["status"], cell["status"])
        self.assertEqual(recorded["exit_code"], cell["exit_code"])
        self.assertIn("measured APFS", recorded["failure_reason"])
        self.assertIn("measured APFS by -64 KiB", recorded["failure_reason"])


if __name__ == "__main__":
    unittest.main()
