"""Summary, artifact, and regression-reproduction reports."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from . import EXPERIMENT_SCHEMA
from .cargo import cargo_evidence_problem, cargo_fingerprint_staging_root, cargo_step_invocations
from .util import (
    human_bytes,
    median,
    now_unix_ms,
    percentile,
    read_json,
    sha256_file,
    sha256_json,
    utc_now_iso,
    write_json,
)

HOSTED_BLOCKERS = [
    "Task 1 is not squash-merged yet, so the repository's current main has no ferun CLI; formal hosted A/B execution is gated.",
    "The ferun report schema is provisional; audit parsing is pinned to ferun.audit/v1 and any mismatch is reported as uncertain, never success.",
    "No formal 20/60-step hosted A/B run was performed in this change; generated local smoke and the separate xcode-27 10-step smoke are not formal acceptance.",
    "Linux XFS/btrfs jobs need loop devices and sudo, and Windows ReFS needs an elevated VHDX/Dev Drive; those provisioning paths are implemented but unobserved on hosted runners.",
    "The full 60-step, three-seed matrix consumes substantial hosted-runner time and disk; it must be dispatched manually after the Task 1 verify-first gate.",
    "xcode-27 is an optional, separate 10-step paired real-sample smoke with the built Ferun binary; it is not a formal shard and does not certify the formal fault minimum, update/release/clean operations, or dedupe-only zero-rebuild.",
]


def _step_duration(step: dict) -> float:
    result = step.get("result")
    if isinstance(result, dict) and isinstance(result.get("duration_ms"), (int, float)):
        return float(result["duration_ms"])
    if isinstance(result, dict):
        total = 0.0
        for value in result.values():
            if isinstance(value, dict) and isinstance(value.get("duration_ms"), (int, float)):
                total += float(value["duration_ms"])
            elif isinstance(value, list):
                for item in value:
                    if isinstance(item, dict) and isinstance(item.get("duration_ms"), (int, float)):
                        total += float(item["duration_ms"])
        return total
    return float(step.get("duration_ms") or 0.0)


def _step_command(step: dict, result: dict, problem: Optional[str] = None) -> dict:
    """Stable identity and outcome for one ordered Cargo invocation."""
    argv = result.get("argv")
    if not isinstance(argv, list):
        argv = []
    tests = result.get("tests") or {}
    messages = result.get("cargo_messages") or {}
    plan = result.get("plan") if isinstance(result.get("plan"), dict) else {}
    update = result.get("update") if isinstance(result.get("update"), dict) else {}
    git_result = result.get("git") if isinstance(result.get("git"), dict) else {}
    return {
        "index": step.get("index"),
        "kind": step.get("kind"),
        "worktree": step.get("worktree"),
        "argv": [str(a) for a in argv],
        "exit_code": result.get("exit_code"),
        "evidence_problem": problem,
        "expected_kill": bool(result.get("expected_kill")),
        "tests_observable": bool(tests.get("observable")),
        "tests_passed": int(tests.get("passed") or 0),
        "tests_failed": int(tests.get("failed") or 0),
        "fresh_artifacts": messages.get("fresh_artifacts"),
        "compiled_artifacts": messages.get("compiled_artifacts"),
        "artifacts": messages.get("artifacts"),
        "edit_marker_sha256": result.get("marker_sha256"),
        "file": result.get("file"),
        "restored": result.get("restored"),
        "history_head": git_result.get("head"),
        "update_precise": plan.get("precise"),
        "update_changes": update.get("changes"),
        "skipped": bool(result.get("skipped")),
    }


def _ordered_commands(arm: dict) -> List[dict]:
    commands: List[dict] = []
    for step in arm.get("steps") or []:
        invocations = cargo_step_invocations(step)
        if invocations:
            for command, worktree, invocation in invocations:
                commands.append(_step_command(
                    dict(step, kind=command, worktree=worktree), invocation,
                    cargo_evidence_problem(command, invocation),
                ))
        else:
            result = step.get("result")
            problem = "missing step evidence" if step.get("error") or not isinstance(result, dict) else None
            commands.append(_step_command(step, result or {}, problem))
    return commands


def _command_mismatches(a: dict, b: dict) -> List[dict]:
    a_commands = _ordered_commands(a)
    b_commands = _ordered_commands(b)
    mismatches: List[dict] = []
    if len(a_commands) != len(b_commands):
        mismatches.append(
            {
                "metric": "command_series.length",
                "a": len(a_commands),
                "b": len(b_commands),
            }
        )
    for index, (left, right) in enumerate(zip(a_commands, b_commands)):
        identity = {
            "series_index": index,
            "step": left.get("index"),
            "kind": left.get("kind"),
            "worktree": left.get("worktree"),
        }
        for key in ("index", "kind", "worktree", "argv"):
            if left.get(key) != right.get(key):
                mismatches.append(
                    {
                        "metric": f"command_series.identity.{key}",
                        **identity,
                        "a": left.get(key),
                        "b": right.get(key),
                    }
                )
        if left.get("evidence_problem") or right.get("evidence_problem"):
            mismatches.append({
                "metric": "command_series.missing_evidence", **identity,
                "a": left.get("evidence_problem"), "b": right.get("evidence_problem"),
            })
            continue
        # A matched build/release kill is allowed to have a non-zero exit in
        # both arms; any other unmatched exit is a mismatch.
        if left.get("expected_kill") != right.get("expected_kill"):
            mismatches.append(
                {
                    "metric": "command_series.expected_kill",
                    **identity,
                    "a": left.get("expected_kill"),
                    "b": right.get("expected_kill"),
                }
            )
        if not left.get("expected_kill") and left.get("exit_code") != right.get(
            "exit_code"
        ):
            mismatches.append(
                {
                    "metric": "command_series.exit_code",
                    **identity,
                    "a": left.get("exit_code"),
                    "b": right.get("exit_code"),
                }
            )
        if left.get("expected_kill") or right.get("expected_kill"):
            # A killed build/release step is intentionally incomplete, so
            # partial artifact/message counts are timing-dependent.  The
            # matched kill itself is checked by build_kill_match.
            continue
        for key in (
            "tests_observable",
            "tests_passed",
            "tests_failed",
            "fresh_artifacts",
            "compiled_artifacts",
            "artifacts",
            "edit_marker_sha256",
            "file",
            "restored",
            "history_head",
            "update_precise",
            "update_changes",
            "skipped",
        ):
            if left.get(key) != right.get(key):
                mismatches.append(
                    {
                        "metric": f"command_series.{key}",
                        **identity,
                        "a": left.get(key),
                        "b": right.get(key),
                    }
                )
    return mismatches


def _redact_paths(value: Any) -> Any:
    """Recursively shorten path-valued fields for a packaged summary."""
    if isinstance(value, dict):
        return {
            key: (
                Path(str(item)).name
                if key in (
                    "path",
                    "worktree",
                    "run",
                    "snapshot",
                    "source_snapshot",
                    "isolated_from",
                    "root",
                )
                and isinstance(item, str)
                else (
                    [Path(str(part)).name for part in item]
                    if key == "argv" and isinstance(item, list)
                    else _redact_paths(item)
                )
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact_paths(item) for item in value]
    return value


def _redact_fault(fault: Optional[dict]) -> Optional[dict]:
    """Strip absolute local paths from fault evidence in packaged summaries."""
    if not isinstance(fault, dict):
        return fault
    result = dict(fault)
    attempts = []
    for attempt in fault.get("attempts") or []:
        if not isinstance(attempt, dict):
            continue
        clean = dict(attempt)
        if isinstance(clean.get("freeze"), dict):
            clean["freeze"] = _redact_paths(clean["freeze"])
        if isinstance(clean.get("fixture"), dict):
            clean["fixture"] = _redact_paths(clean["fixture"])
        if isinstance(clean.get("calibration"), dict):
            calibration = _redact_paths(clean["calibration"])
            owned = calibration.get("owned_paths")
            if isinstance(owned, list):
                calibration["owned_paths"] = [
                    Path(str(path)).name for path in owned
                ]
            clean["calibration"] = calibration
        isolation = clean.get("isolation")
        if isinstance(isolation, dict):
            isolation = dict(isolation)
            if isinstance(isolation.get("calibration"), dict):
                isolation_calibration = _redact_paths(
                    isolation["calibration"]
                )
                owned = isolation_calibration.get("owned_paths")
                if isinstance(owned, list):
                    isolation_calibration["owned_paths"] = [
                        Path(str(path)).name for path in owned
                    ]
                isolation["calibration"] = isolation_calibration
            clean["isolation"] = isolation
        argv = clean.get("argv")
        if isinstance(argv, list):
            clean["argv"] = [Path(str(item)).name for item in argv]
        evidence = clean.get("progress_evidence")
        if isinstance(evidence, list):
            clean["progress_evidence"] = [
                {
                    "kind": item.get("kind"),
                    "name": Path(str(item.get("path") or "")).name,
                    "size": item.get("size"),
                }
                for item in evidence
                if isinstance(item, dict)
            ]
        recovery = clean.get("recovery")
        if isinstance(recovery, dict):
            redacted = dict(recovery)
            if isinstance(redacted.get("fixture"), dict):
                redacted["fixture"] = _redact_paths(redacted["fixture"])
            if isinstance(redacted.get("freeze"), dict):
                redacted["freeze"] = _redact_paths(redacted["freeze"])
            checkpoint = redacted.get("checkpoint")
            if isinstance(checkpoint, dict):
                checkpoint = dict(checkpoint)
                if checkpoint.get("marker_path"):
                    checkpoint["marker_path"] = Path(str(checkpoint["marker_path"])).name
                after_build = checkpoint.get("after_build")
                if isinstance(after_build, dict) and after_build.get("marker_path"):
                    after_build = dict(after_build)
                    after_build["marker_path"] = Path(str(after_build["marker_path"])).name
                    checkpoint["after_build"] = after_build
                redacted["checkpoint"] = checkpoint
            mutant = redacted.get("staged_mutant")
            if isinstance(mutant, dict) and mutant.get("marker_path"):
                mutant = dict(mutant)
                mutant["marker_path"] = Path(str(mutant["marker_path"])).name
                redacted["staged_mutant"] = mutant
            affected = redacted.get("affected_worktree")
            if isinstance(affected, dict) and affected.get("path"):
                affected = dict(affected)
                affected["path"] = Path(str(affected["path"])).name
                redacted["affected_worktree"] = affected
            destinations = redacted.get("destinations")
            if isinstance(destinations, dict):
                destinations = dict(destinations)
                for key in ("committed", "changed"):
                    value = destinations.get(key)
                    if isinstance(value, list):
                        destinations[key] = [
                            Path(str(item)).name if not isinstance(item, dict) else
                            {**item, "path": Path(str(item.get("path") or "")).name}
                            for item in value
                        ]
                redacted["destinations"] = destinations
            for key in ("baseline_build", "warm_build"):
                build = redacted.get(key)
                if not isinstance(build, dict):
                    continue
                build = dict(build)
                argv = build.get("argv")
                if isinstance(argv, list):
                    build["argv"] = [Path(str(item)).name for item in argv]
                if build.get("worktree"):
                    build["worktree"] = Path(str(build["worktree"])).name
                redacted[key] = build
            clean["recovery"] = redacted
        attempts.append(clean)
    result["attempts"] = attempts
    return result


def _arm_metrics(arm: dict) -> dict:
    steps = arm.get("steps") or []
    by_kind: Dict[str, List[float]] = {}
    for step in steps:
        kind = str(step.get("kind"))
        by_kind.setdefault(kind, []).append(_step_duration(step))
    maintenance = []
    audit_uncertain: List[dict] = []
    for step in steps:
        for item in step.get("maintenance") or []:
            maintenance.append(item)
            audit = item.get("audit") or {}
            if item.get("error") or not audit.get("ok", True):
                audit_uncertain.append(
                    {
                        "step": step.get("index"),
                        "command": item.get("command"),
                        "error": item.get("error"),
                        "uncertain": audit.get("uncertain"),
                    }
                )
        concurrent = step.get("concurrent_dedupe")
        if concurrent:
            audit = concurrent.get("audit") or {}
            if concurrent.get("error") or not audit.get("ok", True):
                audit_uncertain.append(
                    {
                        "step": step.get("index"),
                        "command": "concurrent-dedupe",
                        "error": concurrent.get("error"),
                        "uncertain": audit.get("uncertain"),
                    }
                )
    background = arm.get("concurrent_maintenance_results") or []
    for item in background:
        if not isinstance(item, dict):
            continue
        if item.get("error") or item.get("audit_ok") is not True:
            audit_uncertain.append(
                {
                    "step": item.get("sequence"),
                    "command": item.get("command"),
                    "scope": "maintenance-background",
                    "invocation_id": item.get("invocation_id"),
                    "error": item.get("error"),
                    "uncertain": item.get("audit_uncertain"),
                }
            )
    total = sum(_step_duration(s) for s in steps)
    tests_passed = 0
    tests_failed = 0
    fresh_artifacts = 0
    compiled_artifacts = 0
    cargo_failures = 0
    exit_codes = {}
    for step in steps:
        result = step.get("result") or {}
        if isinstance(result, dict):
            tests = result.get("tests") or {}
            if tests.get("observable"):
                tests_passed += int(tests.get("passed") or 0)
                tests_failed += int(tests.get("failed") or 0)
            messages = result.get("cargo_messages") or {}
            fresh_artifacts += int(messages.get("fresh_artifacts") or 0)
            compiled_artifacts += int(messages.get("compiled_artifacts") or 0)
            code = result.get("exit_code")
            if code is not None:
                exit_codes[str(code)] = exit_codes.get(str(code), 0) + 1
            if code not in (None, 0) and not result.get("expected_kill"):
                cargo_failures += 1
            if step.get("kind") == "clean_parallel":
                for item in result.get("parallel") or []:
                    messages = item.get("cargo_messages") or {}
                    fresh_artifacts += int(messages.get("fresh_artifacts") or 0)
                    compiled_artifacts += int(messages.get("compiled_artifacts") or 0)
                    code = item.get("exit_code")
                    if code is not None:
                        exit_codes[str(code)] = exit_codes.get(str(code), 0) + 1
                    if code not in (None, 0):
                        cargo_failures += 1
    maintenance_ms = float(arm.get("maintenance_total_ms") or 0.0)
    commands = _ordered_commands(arm)
    series = [
        {
            "index": command.get("index"),
            "kind": command.get("kind"),
            "worktree": command.get("worktree"),
            "argv": command.get("argv"),
            "exit_code": command.get("exit_code"),
            "expected_kill": command.get("expected_kill"),
            "tests_passed": command.get("tests_passed"),
            "tests_failed": command.get("tests_failed"),
            "fresh_artifacts": command.get("fresh_artifacts"),
            "compiled_artifacts": command.get("compiled_artifacts"),
        }
        for command in commands
    ]
    return {
        "arm": arm.get("arm"),
        "repeat": arm.get("repeat"),
        "status": arm.get("status"),
        "baseline_status": arm.get("baseline_status"),
        "blocked_cells": arm.get("blocked_cells") or [],
        "step_count": len(steps),
        "total_step_ms": total,
        "maintenance_ms": maintenance_ms,
        "maintenance_ms_by_command": arm.get("maintenance_ms_by_command") or {},
        "concurrent_maintenance_ms_by_command": arm.get(
            "concurrent_maintenance_ms_by_command"
        )
        or {},
        "total_work_ms": total + maintenance_ms,
        "wall_ms": arm.get("wall_ms"),
        "tests_passed": tests_passed,
        "tests_failed": tests_failed,
        "fresh_artifacts": fresh_artifacts,
        "compiled_artifacts": compiled_artifacts,
        "cargo_failures": cargo_failures,
        "exit_codes": exit_codes,
        # Keep only a digest here: the raw series contains absolute build
        # paths, and the summary is packaged as evidence.
        "command_series_sha256": sha256_json(series),
        "audit_totals": arm.get("audit_totals"),
        "reclaim_totals": arm.get("reclaim_totals"),
        "step_ms_by_kind": {k: {"median": median(v), "p95": percentile(v, 0.95), "n": len(v)} for k, v in by_kind.items()},
        "df": arm.get("df"),
        "dedupe_faults": _redact_fault(arm.get("dedupe_faults")),
        "build_faults": _redact_fault(arm.get("build_faults")),
        "maintenance_invocations": arm.get("maintenance_invocations"),
        "concurrent_maintenance": arm.get("concurrent_maintenance"),
        "concurrent_maintenance_results": len(background),
        "scheduled_dedupe_overlap": arm.get("scheduled_dedupe_overlap"),
        "audit_outcomes": (arm.get("audit_totals") or {}).get("outcomes") or {},
        "native_refusals": (arm.get("audit_totals") or {}).get("native_refusals") or 0,
        "concurrent_maintenance_stop": arm.get("concurrent_maintenance_stop"),
        "apply_capability": arm.get("apply_capability"),
        "audit_uncertain": audit_uncertain,
        "failures": arm.get("failures") or [],
        "uncertainties": arm.get("uncertainties") or [],
    }


def _compare_pair(a: Optional[dict], b: Optional[dict]) -> dict:
    if not a or not b:
        return {"available": False, "reason": "both arms are required for a paired comparison"}
    am = _arm_metrics(a)
    bm = _arm_metrics(b)
    regressions: List[dict] = []
    if am["step_count"] == 0 or bm["step_count"] == 0:
        return {
            "available": False,
            "reason": "one arm has no completed steps",
            "a": am,
            "b": bm,
        }
    if am["command_series_sha256"] != bm["command_series_sha256"]:
        regressions.append(
            {
                "metric": "command_series_sha256",
                "a": am["command_series_sha256"],
                "b": bm["command_series_sha256"],
            }
        )
    regressions.extend(_command_mismatches(a, b))
    if am["total_step_ms"] > 0:
        ratio = bm["total_step_ms"] / am["total_step_ms"]
        if ratio > 1.05:
            regressions.append(
                {
                    "metric": "total_step_ms",
                    "a": am["total_step_ms"],
                    "b": bm["total_step_ms"],
                    "ratio": ratio,
                    "threshold": 1.05,
                }
            )
    for kind, av in am["step_ms_by_kind"].items():
        bv = bm["step_ms_by_kind"].get(kind)
        if not bv:
            continue
        amed = av.get("median") or 0
        bmed = bv.get("median") or 0
        if amed >= 50 and bmed / amed > 1.05:
            regressions.append(
                {
                    "metric": f"step_ms_by_kind.{kind}.median",
                    "a": amed,
                    "b": bmed,
                    "ratio": bmed / amed,
                    "threshold": 1.05,
                }
            )
    for item in bm["failures"]:
        if item not in am["failures"]:
            regressions.append({"metric": "arm_failure", "detail": item})
    a_build_fault = am.get("build_faults") or {}
    b_build_fault = bm.get("build_faults") or {}
    build_kills_not_certified = (
        a_build_fault.get("status") == "not-certified"
        and b_build_fault.get("status") == "not-certified"
    )
    a_build = a_build_fault.get("landed_steps") or []
    b_build = b_build_fault.get("landed_steps") or []
    a_build_ok = a_build_fault.get("ok") is True
    b_build_ok = b_build_fault.get("ok") is True
    if not build_kills_not_certified and (
        a_build != b_build or not a_build_ok or not b_build_ok
    ):
        regressions.append(
            {
                "metric": "build_kill_match",
                "detail": (
                    f"A landed at {a_build} (ok={a_build_ok}), "
                    f"B landed at {b_build} (ok={b_build_ok})"
                ),
            }
        )
    b_dedupe = bm.get("dedupe_faults") or {}
    if b_dedupe.get("status") == "not-certified":
        # The short smoke explicitly does not certify the formal fault
        # minimum.  It is labelled in the summary/evidence; do not turn that
        # declared omission into a paired correctness regression.
        pass
    elif b_dedupe.get("applicable") and b_dedupe.get("status") == "blocked":
        # The blocked cell is surfaced by blocked_cells and the summary
        # status; do not also report it as a paired regression.
        pass
    elif b_dedupe.get("applicable") and b_dedupe.get("ok") is not True:
        regressions.append(
            {
                "metric": "dedupe_fault_cell",
                "detail": "dedupe-kill cell did not land the required checkpoints",
            }
        )
    for label, metrics in (("A", am), ("B", bm)):
        control = metrics.get("scheduled_dedupe_overlap")
        if isinstance(control, dict) and control.get("ok") is not True:
            regressions.append(
                {
                    "metric": "dedupe_overlap_control",
                    "detail": f"{label} scheduled ordinary Cargo/dedupe overlap was not real: {control}",
                }
            )
    if bm["audit_uncertain"]:
        regressions.append(
            {
                "metric": "audit_uncertain",
                "detail": f"{len(bm['audit_uncertain'])} unattributed/uncertain audit record group(s)",
            }
        )
    return {
        "available": True,
        "a": am,
        "b": bm,
        "total_ratio_b_over_a": (bm["total_step_ms"] / am["total_step_ms"]) if am["total_step_ms"] else None,
        "regressions": regressions,
    }


def build_summary(context: Dict[str, Any], arms: Sequence[dict], dedupe_only: Optional[dict]) -> dict:
    repeats: Dict[int, Dict[str, dict]] = {}
    for arm in arms:
        repeats.setdefault(int(arm.get("repeat") or 0), {})[str(arm.get("arm"))] = arm
    pairs = []
    for repeat in sorted(repeats):
        pair = _compare_pair(repeats[repeat].get("a"), repeats[repeat].get("b"))
        pair["repeat"] = repeat
        pair["order"] = (repeats[repeat].get("a") or repeats[repeat].get("b") or {}).get("order")
        pairs.append(pair)
    regressions = []
    for pair in pairs:
        for regression in pair.get("regressions", []):
            item = dict(regression)
            item["repeat"] = pair["repeat"]
            regressions.append(item)
    all_uncertain = []
    for arm in arms:
        metrics = _arm_metrics(arm)
        for item in metrics["audit_uncertain"]:
            item["arm"] = arm.get("arm")
            item["repeat"] = arm.get("repeat")
            all_uncertain.append(item)
    dedupe_ok = None
    if dedupe_only is not None:
        dedupe_ok = bool(
            dedupe_only.get("all_zero_rebuild")
            and (dedupe_only.get("dedupe") or {}).get("audit", {}).get("ok")
            and ((dedupe_only.get("verdict") or {}).get("ok") is True)
        )
    arm_status = [str(a.get("status")) for a in arms]
    dedupe_status = str((dedupe_only or {}).get("status") or "not-run")
    fatal_regressions = [
        regression
        for pair in pairs
        for regression in (pair.get("regressions") or [])
        if str(regression.get("metric")) == "command_series_sha256"
        or str(regression.get("metric")).startswith(
            (
                "command_series.",
                "build_kill_match",
                "audit_uncertain",
                "arm_failure",
                "dedupe_overlap_control",
            )
        )
        or str(regression.get("metric")) == "dedupe_fault_cell"
    ]
    # Timing deltas stay in ``regressions`` for interpretation.  At N=1 on a
    # shared runner they are noise; only identity/outcome mismatches fail.
    blocked_cells = []
    for arm in arms:
        for cell in arm.get("blocked_cells") or []:
            entry = dict(cell, arm=arm.get("arm"), repeat=arm.get("repeat"))
            if entry not in blocked_cells:
                blocked_cells.append(entry)
    status = "ok"
    if not arms:
        status = "incomplete"
    elif any(s == "failed" for s in arm_status) or dedupe_status == "failed":
        status = "failed"
    elif fatal_regressions:
        status = "failed"
    elif blocked_cells or any(s == "blocked" for s in arm_status) or dedupe_status == "blocked":
        status = "blocked"
    elif any(pair.get("available") is not True for pair in pairs):
        status = "incomplete"
    elif all_uncertain or any(s == "uncertain" for s in arm_status):
        status = "uncertain"
    # Timing regressions are reported as candidates for interpretation, not
    # as correctness failures: a single repeat on a shared runner is noise.
    # Mismatched workloads/outcomes are already fatal via command_series.
    if status == "ok" and dedupe_only is not None and not dedupe_ok:
        status = "failed"
    blockers = list(HOSTED_BLOCKERS)
    if blocked_cells:
        blockers = blockers + [
            "Blocked mutation cell: "
            + ", ".join(
                sorted(
                    {
                        str(cell.get("cell")) + " (" + str(cell.get("status")) + ")"
                        for cell in blocked_cells
                    }
                )
            )
        ]
    fixture_toolchain = context.get("fixture_toolchain")
    initial_lock_protocol = context.get("initial_lock_protocol")
    mode = context.get("mode") or "unspecified"
    if mode in ("formal", "smoke"):
        blockers = [
            blocker
            for blocker in blockers
            if "Task 1 is not squash-merged" not in blocker
        ]
    if mode == "formal":
        blockers = [
            blocker
            for blocker in blockers
            if "No formal 20/60-step hosted A/B run" not in blocker
        ]
    if context.get("smoke_subset"):
        blockers.append(
            "This is a separate 10-step smoke subset; it does not exercise "
            "update/revert_update, release, clean -p, or the three-worktree "
            "parallel-check tail, and it does not replace the formal matrix."
        )
    summary = {
        "schema": EXPERIMENT_SCHEMA,
        "generated_at": utc_now_iso(),
        "generated_unix_ms": now_unix_ms(),
        "status": status,
        "mode": context.get("mode") or "unspecified",
        "root": context.get("root"),
        "seed": context.get("seed"),
        "iterations": context.get("iterations"),
        "repeats": context.get("repeats"),
        "schedule_profile": context.get("schedule_profile") or "formal",
        "smoke_subset": context.get("smoke_subset"),
        "faults_certified": context.get("faults_certified", True),
        "faults_not_certified": context.get("faults_not_certified") or [],
        "schedule_sha256": context.get("schedule_sha256"),
        "snapshot": {
            "method": context.get("snapshot_method"),
            "probe": context.get("snapshot_probe"),
            "structural_sha256": context.get("snapshot_structural_sha256"),
            "counts": context.get("snapshot_structural_counts"),
        },
        "pins": context.get("pins"),
        "update_plans": context.get("update_plans"),
        "update_failures": context.get("update_failures") or [],
        "arms": [_arm_metrics(a) for a in arms],
        "pairs": pairs,
        "regressions": regressions,
        "uncertain": all_uncertain,
        "dedupe_only": dedupe_only,
        "dedupe_only_ok": dedupe_ok,
        "blocked_cells": blocked_cells,
        "hosted_blockers": blockers,
        "evidence": {
            "experiment": str(Path(context["root"]) / "experiment.json"),
            "schedule": str(Path(context["root"]) / "schedule.json"),
            "prepare": str(Path(context["root"]) / "prepare.json"),
            "results": str(Path(context["root"]) / "results"),
            "logs": str(Path(context["root"]) / "logs"),
        },
    }
    if fixture_toolchain:
        summary["fixture_toolchain"] = fixture_toolchain
    if initial_lock_protocol:
        summary["initial_lock_protocol"] = initial_lock_protocol
    return summary


def render_summary_markdown(summary: dict) -> str:
    lines: List[str] = []
    lines.append("# Ferun experiment summary\n")
    lines.append(f"- Status: **{summary.get('status')}**")
    lines.append(f"- Mode: `{summary.get('mode')}`")
    lines.append(f"- Seed: `{summary.get('seed')}`")
    lines.append(f"- Iterations: `{summary.get('iterations')}`; repeats: `{summary.get('repeats')}`")
    lines.append(f"- Schedule profile: `{summary.get('schedule_profile') or 'formal'}`")
    lines.append(f"- Schedule SHA-256: `{summary.get('schedule_sha256')}`")
    snap = summary.get("snapshot") or {}
    lines.append(f"- Initial snapshot: `{snap.get('method')}` ({snap.get('counts')})")
    fixture = summary.get("fixture_toolchain") or {}
    if fixture:
        cargo_line = str((fixture.get("cargo") or {}).get("stdout") or "missing")
        rustc_line = str((fixture.get("rustc") or {}).get("stdout") or "missing")
        clippy_line = str((fixture.get("clippy") or {}).get("stdout") or "missing")
        lines.append(f"- Fixture Cargo: `{cargo_line.splitlines()[0]}` (`{fixture.get('cargo_bin')}`)")
        lines.append(f"- Fixture rustc: `{rustc_line.splitlines()[0]}` (`{fixture.get('rustc_bin')}`)")
        lines.append(f"- Fixture clippy: `{clippy_line.splitlines()[0]}` (`{fixture.get('clippy_bin')}`)")
    protocol = summary.get("initial_lock_protocol") or {}
    if protocol:
        lines.append(
            f"- Initial fixture lock protocol: `{protocol.get('kind')}` across "
            f"{protocol.get('profile_count')} profile(s); "
            f"no transitional companion locks"
        )
    lines.append("")
    lines.append("## Arms\n")
    lines.append("| Repeat | Arm | Status | Steps | Step wall (s) | Maint. (s) | Tests pass/fail | Fresh/compiled artifacts | DF peak / final |")
    lines.append("|---:|---|---|---:|---:|---:|---:|---:|---:|")
    for arm in summary.get("arms") or []:
        df = arm.get("df") or {}
        lines.append(
            f"| {arm.get('repeat')} | {arm.get('arm')} | {arm.get('status')} | "
            f"{arm.get('step_count')} | {float(arm.get('total_step_ms') or 0)/1000:.1f} | "
            f"{float(arm.get('maintenance_ms') or 0)/1000:.1f} | "
            f"{arm.get('tests_passed', 0)}/{arm.get('tests_failed', 0)} | "
            f"{arm.get('fresh_artifacts', 0)}/{arm.get('compiled_artifacts', 0)} | "
            f"{human_bytes(df.get('peak_used_bytes'))} / "
            f"{human_bytes(df.get('final_used_bytes'))} |"
        )
    lines.append("")
    lines.append("## Paired A/B comparison\n")
    if not summary.get("pairs"):
        lines.append("No paired comparison was produced.\n")
    for pair in summary.get("pairs") or []:
        if not pair.get("available"):
            lines.append(f"- Repeat {pair.get('repeat')}: {pair.get('reason')}")
            continue
        lines.append(
            f"- Repeat {pair.get('repeat')}: B/A total wall ratio "
            f"`{pair.get('total_ratio_b_over_a')}`; "
            f"regressions: `{len(pair.get('regressions') or [])}`"
        )
    lines.append("")
    lines.append("## Fault injection\n")
    short_smoke = summary.get("faults_certified") is False
    if short_smoke:
        lines.append(
            "**Not certified by this short smoke.** The formal 20/60-step "
            "matrix retains the two dedupe-kill and one build-kill minimum. "
            "The smoke does not attempt those cells and does not claim them.\n"
        )
        for label in summary.get("faults_not_certified") or []:
            lines.append(f"- Not certified: {label}")
        lines.append("")
        for arm in summary.get("arms") or []:
            lines.append(
                f"- Repeat {arm.get('repeat')} {str(arm.get('arm')).upper()}: "
                "fault cells not certified; formal minimum remains in force"
            )
        lines.append("")
    for arm in ([] if short_smoke else summary.get("arms") or []):
        arm_name = str(arm.get("arm")).upper()
        dedupe_note = " (not applicable to the control arm)" if arm_name == "A" else ""
        lines.append(
            f"- Repeat {arm.get('repeat')} {arm_name}: "
            f"dedupe kills {((arm.get('dedupe_faults') or {}).get('landed'))}/"
            f"{(arm.get('dedupe_faults') or {}).get('required')}{dedupe_note}; "
            f"build kills {((arm.get('build_faults') or {}).get('landed'))}/"
            f"{(arm.get('build_faults') or {}).get('required')} "
            f"at {((arm.get('build_faults') or {}).get('landed_steps'))}"
        )
    lines.append("")
    lines.append("## Dedupe-only zero-rebuild evidence\n")
    if summary.get("dedupe_only") is None:
        if summary.get("faults_certified") is False:
            lines.append(
                "Not run: the separate short smoke does not certify "
                "dedupe-only zero-rebuild.\n"
            )
        else:
            lines.append("Not run (no Ferun binary in this mode).\n")
    else:
        lines.append(f"- All zero-rebuild checks: `{summary.get('dedupe_only_ok')}`")
        for item in (summary.get("dedupe_only") or {}).get("after") or []:
            lines.append(
                f"- wt-{item.get('worktree'):02d}: `{json.dumps(item.get('zero_rebuild'), sort_keys=True)}`"
            )
    lines.append("")
    lines.append("## Audit attribution\n")
    native_refusals = sum(
        int((arm.get("native_refusals") or 0))
        for arm in summary.get("arms") or []
    )
    background_invocations = sum(
        int((arm.get("concurrent_maintenance_results") or 0))
        for arm in summary.get("arms") or []
    )
    lines.append(
        f"- Native Cargo-busy refusals (expected, not executions/audit operations): "
        f"{native_refusals}"
    )
    lines.append(f"- Background maintenance invocations accounted: {background_invocations}")
    if not summary.get("uncertain"):
        lines.append("No uncertain or unattributed audit records.\n")
    else:
        for item in summary["uncertain"][:50]:
            lines.append(f"- {json.dumps(item, sort_keys=True)}")
    lines.append("")
    lines.append("## Regressions\n")
    if not summary.get("regressions"):
        lines.append("No regression candidate exceeded the configured threshold and no audit uncertainty was found.\n")
    else:
        for item in summary["regressions"]:
            lines.append(f"- {json.dumps(item, sort_keys=True)}")
    lines.append("")
    lines.append("## Hosted blockers\n")
    for blocker in summary.get("hosted_blockers") or []:
        lines.append(f"- {blocker}")
    lines.append("")
    return "\n".join(lines) + "\n"


def render_repro_markdown(summary: dict) -> str:
    ctx = summary.get("evidence") or {}
    pins = summary.get("pins") or {}
    repo = pins.get("repo") or {}
    commits = repo.get("commits") or []
    lines = [
        "# Reproduce / regression report",
        "",
        "This document is generated from the same schedule and pinned inputs as the summary.",
        "",
        "## Pinned sample",
        "",
        f"- Repository: `{repo.get('url')}`",
        f"- Worktrees: {len(commits)}",
        "",
        "| # | Tag | Commit | build.rs | proc-macro manifest |",
        "|---:|---|---|---|---|",
    ]
    for index, commit in enumerate(commits):
        lines.append(
            f"| {index} | {commit.get('tag')} | `{commit.get('sha')}` | "
            f"`{', '.join(commit.get('build_rs') or [])}` | "
            f"`{', '.join(commit.get('proc_macro_manifest') or [])}` |"
        )
    lines += [
        "",
        "## Seed and schedule",
        "",
        f"- Seed: `{summary.get('seed')}`",
        f"- Iterations: `{summary.get('iterations')}`",
        f"- Repeats: `{summary.get('repeats')}`",
        f"- Schedule SHA-256: `{summary.get('schedule_sha256')}`",
        f"- Schedule file: `{ctx.get('schedule')}`",
        "",
    ]
    fixture = summary.get("fixture_toolchain") or {}
    protocol = summary.get("initial_lock_protocol") or {}
    if fixture or protocol:
        lines += ["## Fixture toolchain and initial lock protocol", ""]
        if fixture:
            cargo_line = str((fixture.get("cargo") or {}).get("stdout") or "missing")
            rustc_line = str((fixture.get("rustc") or {}).get("stdout") or "missing")
            clippy_line = str((fixture.get("clippy") or {}).get("stdout") or "missing")
            lines += [
                f"- Cargo: `{cargo_line.splitlines()[0]}` (`{fixture.get('cargo_bin')}`)",
                f"- rustc: `{rustc_line.splitlines()[0]}` (`{fixture.get('rustc_bin')}`)",
                f"- clippy: `{clippy_line.splitlines()[0]}` (`{fixture.get('clippy_bin')}`)",
            ]
        if protocol:
            lines += [
                f"- Initial lock protocol: `{protocol.get('kind')}` across "
                f"{protocol.get('profile_count')} profile(s); every recorded profile "
                "carries only `.cargo-lock`",
            ]
        lines.append("")
    lines += [
        "## Local smoke (generated temporary directory only)",
        "",
        "```bash",
        "python3 -m unittest discover -s tools/experiment/tests -v",
        "python3 tools/experiment/run.py smoke --work-dir \"${TMPDIR:-/tmp}/ferun-experiment-smoke\"",
        "```",
        "",
        "The generated smoke run creates its own Cargo workspace with a build.rs, a proc-macro crate, five git commits, and a test-only Ferun stub. It never runs `--apply` against a user project and is not hosted real acceptance.",
        "",
        "The separate xcode-27 hosted smoke uses the real `pins.json` sample and the repository's built Ferun binary for a 10-step paired subset. It does not use the generated stub.",
        "",
        "## Hosted matrix (manual dispatch; path-filtered PR regression)",
        "",
        "```text",
        "mode=formal, confirm=run-ferun-formal-experiment, base seed expands to three distinct seeds",
        "macos-26-intel (APFS): 60 x 1 for base, base+1, base+2",
        "ubuntu-latest (XFS loop): 60 x 1 for base, base+1, base+2",
        "macos-26 (arm64 APFS): 20 x 1 (base seed)",
        "windows-latest (ReFS VHDX): 20 x 1 (base seed, blocked by explicit Windows apply policy)",
        "ubuntu-latest (btrfs loop): 20 x 1 (base seed)",
        "separate optional: xcode-27 (macOS 27 arm64, disposable runner temp APFS): 10-step paired real-sample smoke with the built Ferun binary; not aggregated",
        "pull_request to main on gc/dedupe/native-backend paths: three 20 x 1 mini cells; never the full matrix",
        "```",
        "",
        "The workflow is `.github/workflows/experiment.yml`. It uses pinned action SHAs, has no secrets, has no `pull_request_target` and no push trigger, and adds only a path-filtered `pull_request` short regression. The full matrix is manual and confirmed.",
        "",
        "## Reproduce a regression",
        "",
        "1. Use the same seed, iteration count, repeat index, and pinned commits from the table above.",
        "2. Restore the canonical snapshot at the same absolute path; do not rename the run root.",
        "3. Re-run only the affected arm with the same `--ferun-bin` and generated `ferun-config.toml`.",
        "4. Preserve `logs/`, `results/`, the audit JSONL files, and the summary/artifact directories.",
        "",
        "Raw evidence roots:",
        f"- `{ctx.get('results')}`",
        f"- `{ctx.get('logs')}`",
        "",
        "## Explicit blockers",
        "",
    ]
    for blocker in summary.get("hosted_blockers") or []:
        lines.append(f"- {blocker}")
    lines.append("")
    return "\n".join(lines) + "\n"


ARTIFACT_SCHEMA = "ferun.experiment.artifact/v1"
ARTIFACT_BUNDLE_STATUS_SCHEMA = "ferun.experiment.bundle-status/v1"


def _device(path: Path) -> int:
    return path.stat().st_dev


def _open_ancestor(path: Path) -> Path:
    current = path
    while True:
        try:
            current.lstat()
            return current
        except FileNotFoundError:
            parent = current.parent
            if parent == current:
                raise
            current = parent


def validate_artifact_destination(
    destination: os.PathLike,
    measured_root: os.PathLike,
) -> Path:
    """Validate an explicit off-run artifact bundle before creating it.

    The bundle must not be inside the measured experiment tree, must not
    contain it, and must be created on an independent device so packaging
    cannot inflate the measured APFS/loop volume.
    """
    raw = Path(destination).absolute()
    if any(part == ".." for part in raw.parts):
        raise RuntimeError(f"artifact bundle path contains a '..' component: {raw}")
    measured = Path(measured_root).resolve(strict=True)
    try:
        ancestor = _open_ancestor(raw)
        resolved_ancestor = ancestor.resolve(strict=True)
    except OSError as err:
        raise RuntimeError(
            f"cannot resolve the artifact bundle destination {raw}: {err}"
        ) from err
    if raw == ancestor:
        intended = resolved_ancestor
    else:
        intended = resolved_ancestor / raw.relative_to(ancestor)
    if intended == measured or intended.is_relative_to(measured):
        raise RuntimeError(
            "artifact bundle must be outside the measured experiment tree: "
            f"{intended} is inside {measured}"
        )
    if measured.is_relative_to(intended):
        raise RuntimeError(
            "artifact bundle must not contain the measured experiment tree: "
            f"{intended} contains {measured}"
        )
    try:
        if _device(resolved_ancestor) == _device(measured):
            raise RuntimeError(
                "artifact bundle is on the measured device; refusing to create "
                f"packaging copies there ({intended})"
            )
    except OSError as err:
        raise RuntimeError(
            f"cannot inspect the artifact bundle filesystem: {err}"
        ) from err
    if intended.is_symlink():
        raise RuntimeError(f"artifact bundle destination is a symlink: {intended}")
    if intended.exists() and not intended.is_dir():
        raise RuntimeError(
            f"artifact bundle destination is not a directory: {intended}"
        )
    return intended


def _prepare_artifact_dir(artifact_dir: Path) -> None:
    if artifact_dir.is_symlink():
        raise RuntimeError(f"artifact directory is a symlink: {artifact_dir}")
    if artifact_dir.exists() and not artifact_dir.is_dir():
        raise RuntimeError(f"artifact path is not a directory: {artifact_dir}")
    if artifact_dir.exists():
        shutil.rmtree(artifact_dir)
    artifact_dir.mkdir(parents=True)


def _populate_artifact(
    artifact_dir: Path,
    root: Path,
    *,
    fingerprint_staging: Optional[Path] = None,
) -> None:
    for rel in (
        "summary.json",
        "summary.md",
        "repro.md",
        "regression-repro.md",
        "experiment.json",
        "prepare.json",
        "schedule.json",
        "pins.json",
    ):
        src = root / rel
        if src.exists():
            shutil.copy2(src, artifact_dir / rel)
    for sub in ("specs", "results"):
        src = root / sub
        if src.exists():
            dst = artifact_dir / sub
            shutil.copytree(src, dst, symlinks=True)
    # Raw logs can be large; keep only a bounded tail per file and the
    # complete audit JSONL files.
    logs_src = root / "logs"
    logs_dst = artifact_dir / "logs"
    if logs_src.exists():
        for path in logs_src.rglob("*"):
            if not path.is_file():
                continue
            rel = path.relative_to(logs_src)
            dest = logs_dst / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            if path.suffix.lower() in (".jsonl", ".log") or path.name.endswith(
                (".stdout", ".stderr")
            ):
                # Keep the artifact bounded; complete audit JSONL lives
                # under results/ and is copied in full there.
                if path.stat().st_size > 512 * 1024:
                    with path.open("rb") as handle:
                        handle.seek(-256 * 1024, 2)
                        data = b"[truncated tail]\n" + handle.read()
                    dest.write_bytes(data)
                else:
                    shutil.copy2(path, dest)
    # Genuine Cargo stderr files (CARGO_LOG fingerprint trace) were written
    # directly off the measured volume during the run.  Copy them into the
    # bundle after its destination has been prepared.
    if fingerprint_staging is not None and fingerprint_staging.is_dir():
        shutil.copytree(
            fingerprint_staging,
            artifact_dir / "cargo-fingerprint",
            symlinks=True,
        )


def _write_artifact_manifest(artifact_dir: Path) -> List[dict]:
    manifest_entries = []
    for path in sorted(artifact_dir.rglob("*")):
        if path.is_file():
            manifest_entries.append(
                {
                    "path": str(path.relative_to(artifact_dir)),
                    "size": path.stat().st_size,
                    "sha256": sha256_file(path),
                }
            )
    write_json(
        artifact_dir / "artifact-manifest.json",
        {
            "schema": ARTIFACT_SCHEMA,
            "generated_at": utc_now_iso(),
            "root": str(artifact_dir),
            "files": manifest_entries,
        },
    )
    return manifest_entries


def write_reports(
    context: Dict[str, Any],
    arms: Sequence[dict],
    dedupe_only: Optional[dict],
    *,
    artifact: bool = True,
    artifact_root: Optional[os.PathLike] = None,
) -> dict:
    root = Path(context["root"])
    summary = build_summary(context, arms, dedupe_only)
    write_json(root / "summary.json", summary)
    (root / "summary.md").write_text(render_summary_markdown(summary), encoding="utf-8")
    (root / "regression-repro.md").write_text(render_repro_markdown(summary), encoding="utf-8")
    (root / "repro.md").write_text(render_repro_markdown(summary), encoding="utf-8")
    if artifact:
        if artifact_root is None:
            artifact_dir = root / "artifact"
        else:
            artifact_dir = validate_artifact_destination(artifact_root, root)
        _prepare_artifact_dir(artifact_dir)
        fingerprint_staging = (
            cargo_fingerprint_staging_root(artifact_root)
            if artifact_root is not None
            else None
        )
        _populate_artifact(
            artifact_dir, root, fingerprint_staging=fingerprint_staging
        )
        summary["artifact"] = {
            "root": str(artifact_dir),
            "manifest": str(artifact_dir / "artifact-manifest.json"),
            "files": 0,
        }
        write_json(root / "summary.json", summary)
        if (artifact_dir / "summary.json").exists():
            write_json(artifact_dir / "summary.json", summary)
        manifest_entries = _write_artifact_manifest(artifact_dir)
        summary["artifact"]["files"] = len(manifest_entries)
        write_json(root / "summary.json", summary)
        if (artifact_dir / "summary.json").exists():
            write_json(artifact_dir / "summary.json", summary)
            # Keep the manifest consistent with the rewritten summary.
            _write_artifact_manifest(artifact_dir)
    return summary


def publish_failed_bundle(
    context: Dict[str, Any],
    error: BaseException,
    artifact_root: os.PathLike,
) -> Dict[str, Any]:
    """Publish whatever evidence exists even when ``all`` fails early.

    The bundle is created directly on the caller-supplied off-volume
    destination.  No summary is fabricated: a bundle-status record states the
    failure, and any already-written results/logs/specs are copied for
    inspection.
    """
    root = Path(context["root"])
    artifact_dir = validate_artifact_destination(artifact_root, root)
    _prepare_artifact_dir(artifact_dir)
    status = {
        "schema": ARTIFACT_BUNDLE_STATUS_SCHEMA,
        "status": "failed",
        "generated_at": utc_now_iso(),
        "error": str(error),
        "root": str(artifact_dir),
        "measured_root": str(root),
    }
    write_json(artifact_dir / "bundle-status.json", status)
    _populate_artifact(
        artifact_dir,
        root,
        fingerprint_staging=cargo_fingerprint_staging_root(artifact_root),
    )
    manifest_entries = _write_artifact_manifest(artifact_dir)
    return {
        "schema": ARTIFACT_BUNDLE_STATUS_SCHEMA,
        "status": "failed",
        "error": str(error),
        "root": str(artifact_dir),
        "manifest": str(artifact_dir / "artifact-manifest.json"),
        "files": len(manifest_entries),
    }


def load_results(root: os.PathLike) -> tuple[dict, List[dict], Optional[dict]]:
    base = Path(root)
    context = read_json(base / "experiment.json")
    if not context:
        raise RuntimeError(f"no experiment.json under {base}")
    arms: List[dict] = []
    for path in sorted((base / "results").glob("repeat-*/[ab]/arm.json")):
        arms.append(read_json(path))
    dedupe_path = base / "results" / "dedupe-only" / "result.json"
    dedupe = read_json(dedupe_path) if dedupe_path.exists() else None
    return context, arms, dedupe
