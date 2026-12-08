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
import os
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

    def test_fork_control_observes_the_actual_unit_even_without_the_exact_split(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Both actual units are Fresh: the factory split cannot supply the
            # ferun-members rebuilt case, so the fork control must observe the
            # actual units instead of inventing a split or failing a no-hit.
            ctx = _fixture(root, hydration_fresh=True, reactive_fresh=True)
            ctx["arm"] = "fork"
            ctx["control"] = True
            selection = self.provenance.select_units(ctx)
            self.assertTrue(selection["control"])
            self.assertEqual(
                sorted(unit["label"] for unit in selection["selected_units"]),
                ["fresh-hydration_context", "rebuilt-reactive_stores"],
            )
            self.assertEqual(
                {unit["kind"] for unit in selection["selected_units"]},
                {"fresh"},
            )
            self.assertEqual(
                [unit["kind_matches_expected"] for unit in selection["selected_units"]],
                [True, False],
            )
            self.assertIn("fork observational control", selection["selection_rule"])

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


def _fake_tool(path: Path, body: str) -> str:
    path.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
    path.chmod(0o755)
    return str(path)


def _lldb_ctx(root: Path, fake_lldb: str) -> dict:
    prov = root / "prov"
    (prov / "unit-fresh-hydration_context").mkdir(parents=True, exist_ok=True)
    (root / "wt-1").mkdir(exist_ok=True)
    return {
        "prov_dir": str(prov),
        "wt1": str(root / "wt-1"),
        "donor": str(root / "wt-0"),
        "lldb_path": fake_lldb,
    }


def _lldb_unit(root: Path) -> dict:
    return {
        "label": "fresh-hydration_context",
        "line": 50,
        "source_abs_recipient": str(root / "source.rs"),
        "expected_line_text": "SerializedDataId(id)",
    }


class LldbPlainCliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.provenance = _provenance_namespace()

    def test_plain_cli_runs_from_receiver_cwd_without_debugger_overrides(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake = _fake_tool(root / "lldb", """pwd
cat <<'LOG'
Process 123 launched: '/tmp/probe' (arm64)
PROVENANCE_CALLED unit=fresh-hydration_context value=7
Process 123 exited with status = 0 (0x00000000)
LOG""")
            ctx = _lldb_ctx(root, fake)
            result = self.provenance.run_lldb(
                ctx, _lldb_unit(root), "/tmp/probe",
                str(root / "source.rs"), 50, "SerializedDataId(id)", "plain",
            )
            self.assertEqual(result["cwd"], ctx["wt1"])
            self.assertTrue(result["cwd_is_recipient_worktree"])
            self.assertIsNone(result["debugger_settings_overrides"])
            self.assertIsNone(result["target_source_map"])
            commands = Path(result["commands"]).read_text(encoding="utf-8")
            self.assertNotIn("settings set", commands)
            self.assertNotIn("target.source-map", commands)
            self.assertIn("breakpoint set --file", commands)
            raw = Path(result["raw_log"]).read_text(encoding="utf-8")
            self.assertIn(os.path.realpath(ctx["wt1"]), raw)


class LldbCompletionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.provenance = _provenance_namespace()

    def test_clean_exit_without_selected_caller_marker_is_not_a_no_hit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake = _fake_tool(root / "lldb", """cat <<'LOG'
Process 123 launched: '/tmp/probe' (arm64)
Process 123 exited with status = 0 (0x00000000)
LOG""")
            result = self.provenance.run_lldb(
                _lldb_ctx(root, fake), _lldb_unit(root), "/tmp/probe",
                str(root / "source.rs"), 50, "SerializedDataId(id)", "test",
            )
            self.assertFalse(result["no_hit"])
            self.assertTrue(result["tool_failure"])
            self.assertEqual(result["status"], "tool_failure")

    def test_clean_exit_with_caller_marker_is_a_valid_no_hit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake = _fake_tool(root / "lldb", """cat <<'LOG'
Process 123 launched: '/tmp/probe' (arm64)
PROVENANCE_CALLED unit=fresh-hydration_context value=7
Process 123 exited with status = 0 (0x00000000)
LOG""")
            result = self.provenance.run_lldb(
                _lldb_ctx(root, fake), _lldb_unit(root), "/tmp/probe",
                str(root / "source.rs"), 50, "SerializedDataId(id)", "test",
            )
            self.assertTrue(result["no_hit"])
            self.assertFalse(result["tool_failure"])
            self.assertEqual(result["status"], "ran_no_hit")

    def _stopped_output(self, *, frame: bool = True, source: bool = True,
                        source_err: bool = True) -> str:
        lines = [
            "Process 123 launched: '/tmp/probe' (arm64)",
            "stop reason = breakpoint 1.1",
        ]
        if frame:
            lines.append("frame #0: 0x0000000100003f50 diagnostic`hydration_context::SerializedDataId::new")
        lines.append("PROVENANCE_DISPLAYED=/tmp/source.rs:50")
        if source:
            lines.extend(["PROVENANCE_SOURCE_BEGIN", "PROVENANCE_SOURCE_END"])
        if source_err:
            lines.extend([
                "PROVENANCE_SOURCE_ERR_BEGIN",
                "PROVENANCE_SOURCE_ERR_END",
            ])
        lines.append("Process 123 exited with status = 0 (0x00000000)")
        return "\n".join(lines)

    def _run_stopped(self, root: Path, text: str) -> dict:
        fake = _fake_tool(root / "lldb", "cat <<'LOG'\n" + text + "\nLOG")
        return self.provenance.run_lldb(
            _lldb_ctx(root, fake), _lldb_unit(root), "/tmp/probe",
            str(root / "source.rs"), 50, "SerializedDataId(id)", "test",
        )

    def test_successful_stop_requires_complete_empty_render_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            result = self._run_stopped(root, self._stopped_output())
            self.assertEqual(result["status"], "stopped")
            self.assertFalse(result["tool_failure"])
            self.assertTrue(result["frame_info_present"])
            self.assertTrue(result["source_markers_present"])
            self.assertTrue(result["source_render_completed"])
            self.assertTrue(result["source_empty_render"])
            self.assertTrue(result["no_source"])
            self.assertFalse(result["source_available"])
            self.assertFalse(result["source_rendered"])

    def test_stop_with_missing_source_markers_is_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            result = self._run_stopped(
                root, self._stopped_output(source=False)
            )
            self.assertTrue(result["tool_failure"])
            self.assertEqual(result["status"], "tool_failure")
            self.assertFalse(result["source_render_completed"])

    def test_stop_with_missing_frame_info_is_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            result = self._run_stopped(
                root, self._stopped_output(frame=False)
            )
            self.assertTrue(result["tool_failure"])
            self.assertEqual(result["status"], "tool_failure")
            self.assertFalse(result["frame_info_present"])

    def test_tool_failure_is_not_displayed_as_a_stop(self):
        self.assertEqual(
            self.provenance.breakpoint_cell(
                {"status": "tool_failure", "stopped": True}
            ),
            "tool-failure",
        )


class DwarfdumpExitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.provenance = _provenance_namespace()

    def _ctx(self, root: Path, dwarfdump: str) -> dict:
        prov = root / "prov"
        (prov / "unit-fresh-hydration_context").mkdir(parents=True, exist_ok=True)
        return {
            "wt1": str(root / "wt-1"),
            "donor": str(root / "wt-0"),
            "dwarfdump_path": dwarfdump,
            "prov_dir": str(prov),
        }

    def _unit(self, root: Path) -> dict:
        return {
            "label": "fresh-hydration_context",
            "crate": "hydration_context",
            "source_rel": "hydration_context/src/lib.rs",
            "rlib": str(root / "libhydration_context.rlib"),
            "line": 50,
        }

    def _cu_text(self, root: Path) -> str:
        return (
            "Compile Unit: DW_TAG_compile_unit\n"
            f'    DW_AT_name ("{root}/wt-1/hydration_context/src/lib.rs/@/abc-cgu.0")\n'
            f'    DW_AT_comp_dir ("{root}/wt-1/hydration_context")\n'
            '    DW_AT_producer ("clang LLVM (rustc version 1.100.1)")\n'
        )

    def test_nonzero_dwarfdump_exit_rejects_comp_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "wt-1").mkdir()
            text = self._cu_text(root)
            accepted = self.provenance.inspect_cu(
                self._ctx(root, "/usr/bin/dwarfdump"), self._unit(root),
                text, str(root / "dump.log"), 0, "phase1",
            )
            rejected = self.provenance.inspect_cu(
                self._ctx(root, "/usr/bin/dwarfdump"), self._unit(root),
                text, str(root / "dump.log"), 1, "phase1",
            )
            self.assertTrue(accepted["belongs_to_selected_actual_json_unit"])
            self.assertTrue(accepted["dwarfdump_exit_zero"])
            self.assertFalse(rejected["belongs_to_selected_actual_json_unit"])
            self.assertFalse(rejected["dwarfdump_exit_zero"])
            self.assertIn("dwarfdump_rc=1", rejected["assertion_error"])

    def test_failed_dwarfdump_raw_text_is_retained(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "wt-1").mkdir()
            text = self._cu_text(root)
            fake = _fake_tool(
                root / "dwarfdump",
                "cat <<'LOG'\n" + text + "LOG\nexit 1",
            )
            unit = self._unit(root)
            Path(unit["rlib"]).write_bytes(b"rlib")
            Path(str(root / "probe")).write_bytes(b"probe")
            payload = self.provenance.run_dwarfdump(
                self._ctx(root, fake), unit, str(root / "probe"), "phase1"
            )
            self.assertEqual(payload["dump_rc"], 1)
            self.assertFalse(payload["dwarfdump_exit_zero"])
            self.assertFalse(payload["belongs_to_selected_actual_json_unit"])
            logged = Path(payload["dump_path"]).read_text(encoding="utf-8")
            self.assertIn("DW_AT_comp_dir", logged)


class GcLooseInitializationTests(unittest.TestCase):
    def test_exact_case_flag_is_initialized_before_the_test_branch(self):
        text = SCRIPT.read_text(encoding="utf-8")
        start = text.index("run_hosted_gc_loose_fixture() {")
        end = text.index("\nrun_hosted_maintenance_fixture() {", start)
        body = text[start:end]
        init = body.index('local FIXTURE_GC_LOOSE_EXACT_CASE_OK="false"')
        branch = body.index('if [ ! -f "$FIXTURE_GC_LOOSE_TEST_PATH" ]; then')
        self.assertLess(init, branch)
        self.assertIn('"$FIXTURE_GC_LOOSE_EXACT_CASE_OK"', body)
        self.assertIn('"$A_SRC"', body)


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

    def test_fork_control_missing_evidence_is_explicit_not_a_fake_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "provenance.json"
            prov = root / "provenance"
            wt1 = root / "wt-1"
            wt1.mkdir()
            argv = [
                "provenance",
                "fork",
                str(wt1),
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
            # The fork control does not fail the arm, but it must never claim
            # a clean pass or a fabricated hit.
            self.assertEqual(rc, 0)
            payload = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(payload["status"], "observational_not_run")
            self.assertTrue(payload["observational_control"])
            self.assertIn("required", payload["reason"])
            self.assertNotEqual(payload["status"], "ok")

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


class RecipientProvenanceGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.provenance = _provenance_namespace()

    def _by_unit(self, phase1: dict, phase2: dict,
                 label: str = "fresh-hydration_context") -> dict:
        unit = {
            "phase1": {"recipient_breakpoint": phase1},
            "phase2": {"recipient_breakpoint": phase2},
        }
        return {
            label: {
                "phase1_donor_present": self.provenance.exact_hit(unit, "phase1"),
                "phase2_donor_removed": self.provenance.exact_hit(unit, "phase2"),
            }
        }

    def test_exact_hits_before_and_after_open_the_a6_gate(self):
        gate = self.provenance.before_after_gate(
            self._by_unit(_stopped_hit(), _stopped_hit())
        )
        self.assertTrue(gate["all_selected_probes_hit_both_phases"])
        self.assertEqual(gate["phase1_exact_hits"], 1)
        self.assertEqual(gate["phase2_exact_hits"], 1)

    def test_phase1_miss_with_phase2_hit_is_rejected(self):
        gate = self.provenance.before_after_gate(
            self._by_unit(_genuine_miss(), _stopped_hit())
        )
        self.assertFalse(gate["all_selected_probes_hit_both_phases"])
        self.assertEqual(gate["phase1_exact_hits"], 0)
        self.assertEqual(gate["phase2_exact_hits"], 1)

    def test_phase2_stop_without_rendered_source_is_rejected(self):
        gate = self.provenance.before_after_gate(
            self._by_unit(
                _stopped_hit(),
                _stopped_hit(source_available=False, no_source=True),
            )
        )
        self.assertFalse(gate["all_selected_probes_hit_both_phases"])
        self.assertEqual(gate["phase2_exact_hits"], 0)

    def test_expected_line_text_must_be_rendered_in_both_phases(self):
        gate = self.provenance.before_after_gate(
            self._by_unit(
                _stopped_hit(),
                _stopped_hit(expected_line_in_rendered_excerpt=False),
            )
        )
        self.assertFalse(gate["all_selected_probes_hit_both_phases"])

    def test_every_selected_probe_must_hit_in_both_phases(self):
        by_unit = self._by_unit(_stopped_hit(), _stopped_hit())
        by_unit["rebuilt-reactive_stores"] = {
            "phase1_donor_present": self.provenance.exact_hit(
                {"phase1": {"recipient_breakpoint": _stopped_hit()}}, "phase1"
            ),
            "phase2_donor_removed": self.provenance.exact_hit(
                {"phase2": {"recipient_breakpoint": _genuine_miss()}}, "phase2"
            ),
        }
        gate = self.provenance.before_after_gate(by_unit)
        self.assertFalse(gate["all_selected_probes_hit_both_phases"])
        self.assertEqual(gate["unit_count"], 2)
        self.assertEqual(gate["phase1_exact_hits"], 2)
        self.assertEqual(gate["phase2_exact_hits"], 1)

    def test_mapping_off_never_verifies_a6_even_with_hits(self):
        treatment = self.provenance.treatment_verification(
            "ferun-members", "--reuse-members", "off", False, True
        )
        self.assertTrue(treatment["enabled"])
        self.assertTrue(treatment["measured_member_arm_opted_in"])
        self.assertFalse(treatment["verified"])

    def test_mapping_on_with_the_full_gate_verifies_the_opt_in_arm(self):
        treatment = self.provenance.treatment_verification(
            "ferun-members", "--reuse-members", "on", False, True
        )
        self.assertTrue(treatment["enabled"])
        self.assertTrue(treatment["measured_member_arm_opted_in"])
        self.assertTrue(treatment["verified"])

    def test_mapping_on_without_the_before_after_gate_is_not_verified(self):
        treatment = self.provenance.treatment_verification(
            "ferun-members", "--reuse-members", "on", False, False
        )
        self.assertFalse(treatment["verified"])

    def test_cold_default_and_legacy_opt_out_are_not_member_reuse(self):
        for flag in ("", "--no-local-reuse"):
            treatment = self.provenance.treatment_verification(
                "ferun-members", flag, "on", False, True
            )
            self.assertFalse(treatment["enabled"], flag)
            self.assertFalse(treatment["verified"], flag)

    def test_fork_control_never_verifies_the_a6_treatment(self):
        treatment = self.provenance.treatment_verification(
            "fork", "", "on", True, True
        )
        self.assertFalse(treatment["enabled"])
        self.assertFalse(treatment["verified"])


class ForkStopClassificationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.provenance = _provenance_namespace()

    def test_shifted_stop_is_not_reported_as_observational_no_hit(self):
        status = self.provenance.classify_fork_status([
            _stopped_hit(stopped_at_requested_line=False, bp_moved=True)
        ])
        self.assertEqual(status, "observational_stopped_unexpected_line")
        self.assertNotEqual(status, "observational_no_hit")

    def test_stop_without_rendered_source_is_not_a_no_hit(self):
        status = self.provenance.classify_fork_status([
            _stopped_hit(source_available=False, no_source=True)
        ])
        self.assertEqual(status, "observational_stopped_no_source")
        self.assertNotEqual(status, "observational_no_hit")

    def test_stop_without_expected_rendered_text_is_not_a_no_hit(self):
        status = self.provenance.classify_fork_status([
            _stopped_hit(expected_line_in_rendered_excerpt=False)
        ])
        self.assertEqual(status, "observational_stopped_unexpected_source")
        self.assertNotEqual(status, "observational_no_hit")

    def test_genuine_caller_completed_miss_is_the_only_no_hit(self):
        status = self.provenance.classify_fork_status([_genuine_miss()])
        self.assertEqual(status, "observational_no_hit")

    def test_mixed_caller_miss_and_real_stop_is_not_a_no_hit(self):
        status = self.provenance.classify_fork_status([
            _genuine_miss(),
            _stopped_hit(stopped_at_requested_line=False, bp_moved=True),
        ])
        self.assertEqual(status, "observational_stopped_unexpected_line")

    def test_exact_hit_is_reported_as_an_observational_hit(self):
        status = self.provenance.classify_fork_status([_stopped_hit()])
        self.assertEqual(status, "observational_hit")

    def test_skipped_recorded_path_probe_is_not_counted(self):
        status = self.provenance.classify_fork_status([
            {"status": "skipped"}, _genuine_miss()
        ])
        self.assertEqual(status, "observational_no_hit")


def _genuine_miss(**overrides) -> dict:
    probe = {
        "status": "ran_no_hit",
        "resolved": False,
        "stopped": False,
        "no_hit": True,
        "caller_completed": True,
        "no_source": False,
        "bp_moved": False,
        "resolved_only": False,
        "stopped_at_requested_line": False,
        "source_available": None,
        "expected_line_in_rendered_excerpt": False,
    }
    probe.update(overrides)
    return probe


def _stopped_hit(**overrides) -> dict:
    probe = {
        "status": "stopped",
        "resolved": True,
        "stopped": True,
        "no_hit": False,
        "caller_completed": False,
        "no_source": False,
        "bp_moved": False,
        "resolved_only": False,
        "stopped_at_requested_line": True,
        "source_available": True,
        "expected_line_in_rendered_excerpt": True,
    }
    probe.update(overrides)
    return probe


if __name__ == "__main__":
    unittest.main()
