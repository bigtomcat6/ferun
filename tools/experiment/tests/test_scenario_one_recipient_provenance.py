"""Inert checks for the scenario-one C recipient debug-provenance wiring.

These tests never mount a volume, run Cargo/Ferun/LLDB/dwarfdump, or mutate the
repository.  They extract the embedded provenance helper from the scenario-one
runner and exercise only its pure selection and summary wording with synthetic
actual-JSON-shaped inputs:

* the exact C split is hydration_context Fresh/reuse and reactive_stores
  recompiled, not merely one fresh and one rebuilt unit in any order;
* a swapped split or pinned source drift is rejected;
* the summary carries the absolute recipient file:line and both comp_dir
  observations (before and after donor removal).
"""

from __future__ import annotations

import json
import sys
import tempfile
import types
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "scenario-one-apfs.sh"


def _provenance_namespace() -> types.SimpleNamespace:
    text = SCRIPT.read_text(encoding="utf-8")
    marker = "run_recipient_debug_provenance() {"
    start = text.index(marker)
    heredoc = "<<'PY'"
    start = text.index(heredoc, start) + len(heredoc)
    start = text.index("\n", start) + 1
    end = text.index("\nPY\n", start)
    namespace = {"__name__": "scenario_one_provenance_under_test"}
    exec(compile(text[start:end], str(SCRIPT), "exec"), namespace)
    return types.SimpleNamespace(**namespace)


def _write_source(path: Path, line: int, line_text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = ["// synthetic line"] * 80
    lines[line - 1] = line_text
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _fixture(root: Path, *, hydration_fresh: bool = True,
             reactive_fresh: bool = False):
    wt1 = root / "wt-1"
    wt1.mkdir()
    packages = []
    artifacts = []
    for crate, rel, line, line_text, fresh in (
        (
            "hydration_context",
            "hydration_context/src/lib.rs",
            50,
            "SerializedDataId(id)",
            hydration_fresh,
        ),
        (
            "reactive_stores",
            "reactive_stores/src/path.rs",
            32,
            "Self(Vec::new())",
            reactive_fresh,
        ),
    ):
        package_dir = wt1 / crate
        manifest = package_dir / "Cargo.toml"
        manifest.parent.mkdir(parents=True, exist_ok=True)
        manifest.write_text("[package]\nname = \"fixture\"\n", encoding="utf-8")
        source = wt1 / rel
        _write_source(source, line, line_text)
        rlib = wt1 / "target" / "debug" / "deps" / f"lib{crate}-synthetic.rlib"
        rlib.parent.mkdir(parents=True, exist_ok=True)
        rlib.write_bytes(b"synthetic rlib\n")
        package_id = f"path+file://{wt1}/{crate}#{crate}@0.3.0"
        packages.append({
            "id": package_id,
            "kind": "local",
            "manifest_path": str(manifest),
        })
        artifacts.append({
            "reason": "compiler-artifact",
            "package_id": package_id,
            "target": {"name": crate, "kind": ["lib"]},
            "filenames": [str(rlib)],
            "fresh": fresh,
        })
    build_json = root / "build-1.json"
    build_json.write_text(json.dumps({
        "schema": "ferun.scenario-one.build/v1",
        "index": 1,
        "worktree": str(wt1),
        "metadata": {"workspace_root_matches": True},
        "fresh_local": 1,
        "compiled_local": 1,
    }), encoding="utf-8")
    build_jsonl = root / "build-1.jsonl"
    build_jsonl.write_text(
        "".join(json.dumps(item) + "\n" for item in artifacts),
        encoding="utf-8",
    )
    package_index = root / "package-index-1.json"
    package_index.write_text(json.dumps({"packages": packages}), encoding="utf-8")
    return {
        "build_json": str(build_json),
        "build_jsonl": str(build_jsonl),
        "package_index": str(package_index),
        "wt1": str(wt1),
        "donor": str(root / "wt-0"),
        "arm": "ferun-members",
        "leptos_commit": "7f4b5eb4d1f89ab8fadfa1adca6b2acb7557e66d",
    }


class RecipientProvenanceSelectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.provenance = _provenance_namespace()

    def test_exact_hydration_reuse_and_reactive_recompile_are_selected(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _fixture(Path(tmp))
            selection = self.provenance.select_units(ctx)
            units = {
                unit["label"]: unit for unit in selection["selected_units"]
            }
            self.assertTrue(units["fresh-hydration_context"]["json_fresh"])
            self.assertEqual(
                units["fresh-hydration_context"]["kind"], "fresh"
            )
            self.assertFalse(units["rebuilt-reactive_stores"]["json_fresh"])
            self.assertEqual(
                units["rebuilt-reactive_stores"]["kind"], "rebuilt"
            )
            self.assertTrue(units["fresh-hydration_context"]["kind_matches_expected"])
            self.assertTrue(units["rebuilt-reactive_stores"]["kind_matches_expected"])

    def test_swapped_fresh_flags_are_rejected_even_with_one_fresh_one_rebuilt(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _fixture(
                Path(tmp), hydration_fresh=False, reactive_fresh=True
            )
            with self.assertRaises(self.provenance.SelectionError) as caught:
                self.provenance.select_units(ctx)
            self.assertIn("required C case", str(caught.exception))

    def test_pinned_source_drift_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ctx = _fixture(root)
            source = root / "wt-1" / "hydration_context" / "src" / "lib.rs"
            lines = source.read_text(encoding="utf-8").splitlines()
            lines[49] = "SerializedDataId(changed)"
            source.write_text("\n".join(lines) + "\n", encoding="utf-8")
            with self.assertRaises(self.provenance.SelectionError) as caught:
                self.provenance.select_units(ctx)
            self.assertIn("pinned source drift", str(caught.exception))


class LooseObjectRegressionWiringTests(unittest.TestCase):
    def test_deleted_o_lldb_and_call_stack_case_is_selected_exactly(self):
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertIn(
            'HOSTED_GC_LOOSE_CASE="ordinary_cli_gc_apply_prunes_embedded_loose_object"',
            text,
        )
        start = text.index("run_hosted_gc_loose_fixture() {")
        body = text[start:text.index("\nrun_hosted_maintenance_fixture() {", start)]
        self.assertIn(
            '--ignored --exact "$HOSTED_GC_LOOSE_CASE" --nocapture', body
        )
        self.assertIn("exact_case_ok", body)
        self.assertIn("deleted-.o LLDB", body)
        self.assertIn("call-stack", body)


class BoundedFseventsWiringTests(unittest.TestCase):
    def test_fsevents_observation_is_bounded_and_never_global(self):
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertIn('"scope": "bounded-1s-observation-only"', text)
        self.assertIn('"proven_globally": False', text)
        self.assertIn('"source_journal_conclusion": "inconclusive"', text)
        self.assertIn("time.sleep(1.0)", text)
        self.assertIn('"source_journal_unchanged"', text)


class RecipientProvenanceOutcomeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.provenance = _provenance_namespace()

    def test_missing_tools_are_incomplete_and_not_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "provenance.json"
            prov = root / "provenance"
            argv = [
                "provenance",
                "ferun-members",
                str(root),
                str(root / "wt-0"),
                str(root / "git"),
                "/stock/rustc",
                str(prov),
                str(out),
                str(root / "build-1.json"),
                str(root / "build-1.jsonl"),
                str(root / "package-index-1.json"),
                "",
                "",
                str(root / "mount"),
                str(root),
                "123",
                "7f4",
                "on",
            ]
            original = sys.argv
            try:
                sys.argv = argv
                rc = self.provenance.main()
            finally:
                sys.argv = original
            self.assertEqual(rc, 7)
            payload = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(payload["status"], "not_run")
            self.assertIn("required", payload["reason"])

    def test_compile_failure_skips_donor_removal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ctx = _fixture(root)
            donor = root / "wt-0"
            donor.mkdir()
            out = root / "provenance.json"
            prov = root / "provenance"
            argv = [
                "provenance",
                "ferun-members",
                ctx["wt1"],
                str(donor),
                str(root / "git"),
                "/bin/false",
                str(prov),
                str(out),
                ctx["build_json"],
                ctx["build_jsonl"],
                ctx["package_index"],
                "/bin/true",
                "/bin/true",
                str(root / "mount"),
                str(root),
                "123",
                "7f4",
                "on",
            ]
            original = sys.argv
            try:
                sys.argv = argv
                rc = self.provenance.main()
            finally:
                sys.argv = original
            self.assertEqual(rc, 7)
            payload = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(payload["status"], "compile_failed")
            self.assertFalse(payload["donor_removal"]["attempted"])
            self.assertTrue(donor.is_dir())
            self.assertIn("phase 2 are skipped", payload["reason"])

    def test_genuine_ran_and_exited_no_hit_is_complete_output(self):
        parsed = self.provenance.parse_lldb(
            "Process 1 launched: '/tmp/probe' (x86_64)\n"
            "PROVENANCE_CALLED unit=fresh-hydration_context value=7\n"
            "Process 1 exited with status = 0 (0x00000000)\n",
            "SerializedDataId(id)",
        )
        self.assertTrue(parsed["launched"])
        self.assertTrue(parsed["exited_zero"])
        self.assertTrue(parsed["caller_completed"])
        self.assertFalse(parsed["stopped"])
        self.assertFalse(parsed["no_locations"])


class RecipientProvenanceSummaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.provenance = _provenance_namespace()

    def test_summary_reports_absolute_file_line_and_both_comp_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            summary = root / "summary.md"
            recipient = "/recipient/wt-1/reactive_stores/src/path.rs"
            unit = {
                "label": "rebuilt-reactive_stores",
                "kind": "rebuilt",
                "expect_fresh": False,
                "kind_matches_expected": True,
                "function": "reactive_stores::StorePath::new",
                "source_rel": "reactive_stores/src/path.rs",
                "source_abs_recipient": recipient,
                "line": 32,
                "expected_line_text": "Self(Vec::new())",
                "json_fresh": False,
                "rlib": "/recipient/wt-1/target/debug/deps/libreactive_stores-x.rlib",
                "rlib_sha256_at_selection": "abc",
                "rlib_unchanged": True,
                "dwarfdump_phase1": {
                    "cu_name": "phase1-cu",
                    "comp_dir": "/donor/wt-0/reactive_stores",
                    "comp_dir_scope": "donor",
                    "producer": "rustc",
                    "matching_cu_dies": 1,
                    "belongs_to_selected_actual_json_unit": True,
                    "recorded_source_for_selected_file": "/donor/wt-0/reactive_stores/src/path.rs",
                    "recorded_source_exists": True,
                },
                "dwarfdump_phase2": {
                    "cu_name": "phase2-cu",
                    "comp_dir": "/recipient/wt-1/reactive_stores",
                    "comp_dir_scope": "recipient",
                    "producer": "rustc",
                    "matching_cu_dies": 1,
                    "belongs_to_selected_actual_json_unit": True,
                    "recorded_source_for_selected_file": "/recipient/wt-1/reactive_stores/src/path.rs",
                    "recorded_source_exists": True,
                },
                "phase1": {
                    "recipient_breakpoint": {
                        "status": "ran_no_hit",
                        "resolved": False,
                        "stopped": False,
                        "no_hit": True,
                        "no_source": False,
                    },
                    "recorded_path_breakpoint": {
                        "status": "ran_no_hit",
                        "resolved": False,
                        "stopped": False,
                        "no_hit": True,
                        "no_source": False,
                    },
                },
                "phase2": {
                    "recipient_breakpoint": {
                        "status": "ran_no_hit",
                        "resolved": False,
                        "stopped": False,
                        "no_hit": True,
                        "no_source": False,
                    },
                    "recorded_path_breakpoint": {
                        "status": "ran_no_hit",
                        "resolved": False,
                        "stopped": False,
                        "no_hit": True,
                        "no_source": False,
                    },
                },
                "compile": {"status": "compiled", "rc": 0, "log": "/tmp/compile.log"},
            }
            result = {
                "status": "ok",
                "phase": "after-final-df-and-all-measurement",
                "final_df_recorded_before_diagnostics": True,
                "leptos": {"commit": "7f4"},
                "tools": {"rustc": "/rustc", "dwarfdump": "/dwarfdump", "lldb": "/lldb"},
                "units": [unit],
                "donor_removal": {
                    "attempted": True,
                    "method": "git-worktree-remove-only",
                    "removed": True,
                    "donor_gone": True,
                    "still_registered_in_git_worktrees": False,
                },
                "recipient_measurement": {
                    "selected_rlib_hashes_unchanged": True,
                    "recipient_measurement_mutated": False,
                },
                "integrity_errors": [],
                "summary_path": str(summary),
            }
            ctx = {"donor": "/donor/wt-0"}
            self.provenance.write_summary(ctx, result)
            text = summary.read_text(encoding="utf-8")
            self.assertIn(recipient, text)
            self.assertIn("/donor/wt-0/reactive_stores", text)
            self.assertIn("/recipient/wt-1/reactive_stores", text)
            self.assertIn("(scope `donor`)", text)
            self.assertIn("(scope `recipient`)", text)
            self.assertIn("still registered in git worktrees `False`", text)
            self.assertIn("phase2 (donor removed)", text)
            self.assertIn("| rebuilt-reactive_stores | rebuilt |", text)
            self.assertIn("no-hit `True`", text)


if __name__ == "__main__":
    unittest.main()
