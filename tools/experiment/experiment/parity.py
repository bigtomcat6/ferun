"""Strict parity evidence and physical-accounting engine (fixture validated).

This module is the single accounting surface for the approved parity matrix.
It deliberately does **not** create guests or snapshots, run a network
installer, apply/seed a project, run Cargo, or publish anything.  It consumes
already-recorded observations and returns strict, fail-closed verdicts plus
economical JSON/Markdown suitable for the existing harness aggregator/upload.

Approved matrix
---------------
Exactly three scenarios, each with a local ``nsh`` run:

* ``nsh-local-v1`` - local nsh variant 1 plus one hosted pinned medium project.
* ``nsh-local-v2`` - local nsh variant 2 plus one hosted pinned medium project.
* ``nsh-local-v3-second`` - local nsh variant 3 plus the distinct local second
  public project.  The second public project appears only in scenario 3.

Three arms (``ARMS``):

* ``native`` - stock Cargo control, reported as native statistics only.
* ``huacnlee`` - the positive reference Cargo fork; this is the baseline of the
  primary ratio and must use the separately pinned fork executable.
* ``ferun`` - the candidate under test.

Scenario-specific ordered evidence
----------------------------------
Every nsh run must prove five distinct worktrees building the same full pinned
commit.  The second worktree must show exactly two distinct core edits, a build
after each edit, then a revert whose content digest and state pin restore the
pristine state.  Scenario 3 must additionally show the nsh build completing
before the distinct second public repository build.  Full 40/64-hex commit IDs
are required; branch names such as ``main`` are rejected.

Every arm in the same run must record the same ordered stage and checkpoint
keys derived from the run's workload contract (``WORKLOADS``), the same
timing-free workload identity, the same pins/starting measurements, the same
APFS cap, backing total and backing measurement contract, and the same
immutable release record.

Immutable release and compiler identities
-----------------------------------------
A run has one immutable official-latest installer/archive/payload release
record.  Native and Ferun must use the recorded stock Cargo digest; the
positive arm must use the fork executable digest extracted from that exact
pinned archive, and the fork must differ from stock.  Rustc digest, stable
``1.100`` patch, and architecture must match throughout a comparable
architecture domain.  Intentionally distinct architectures are kept as
separate comparable domains and their executable bytes are never compared as
one equal domain.

Primary gate
------------
For each run and scenario independently, the physical retention growth from
*pre-install* to *final quiescence before uninstall* is decided with exact
integer arithmetic, never float division::

    10 * ferun_growth_kb <= 11 * huacnlee_growth_kb

Integer division (a displayed ratio) is informational only.  A missing,
invalid, or non-positive positive baseline is never a pass.

Hard setup gates
----------------
A verdict cannot be a pass unless every observation proves:

* a completed run, a zero exit, and affirmative guard records that are
  enabled, executed, and ``ok`` (missing/stopped/error guards never pass),
* a separate, immutable macOS guest snapshot instance whose base identity is
  coherent across arms and whose instance identity is isolated per arm,
* a dedicated, capped APFS disk that includes the fork caches and all measured
  writes,
* exact compiler binary hashes on stable Cargo/rustc ``1.100`` and one
  architecture per comparable run,
* pinned sample commit, dependency graph, workload, starting bytes, and clock,
* the official latest resolved exactly once, with immutable installer, archive,
  payload, and fork-executable hashes (a self-reported mutable checksum is never
  trusted),
* at least ``MIN_HEADROOM_BYTES`` (40 GiB) in every recorded backing sample,
* complete teardown that restores the actual original stock rustup proxy and
  rustup setting identities (before/after SHA-256 equality, not just flags).

Any failed gate yields ``blocked``; unequal comparable inputs yield
``incomparable``; absent/unproven evidence yields ``unknown``.  The
matched-debug comparison is explicitly diagnostic and non-gating.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from .util import human_bytes, now_unix_ms, sha256_json, utc_now_iso, write_json

PARITY_SCHEMA = "ferun.experiment.parity/v1"
PARITY_MATRIX_SCHEMA = "ferun.experiment.parity.matrix/v1"
PARITY_JSON_NAME = "parity.json"
PARITY_MARKDOWN_NAME = "parity.md"

ARM_NATIVE = "native"
ARM_POSITIVE = "huacnlee"
ARM_FERUN = "ferun"
ARMS: Tuple[str, ...] = (ARM_NATIVE, ARM_POSITIVE, ARM_FERUN)

PRIMARY_ARM = ARM_FERUN
BASELINE_ARM = ARM_POSITIVE
PRIMARY_RATIO_LIMIT = 1.10
PRIMARY_INEQUALITY = "10*ferun_growth_kb <= 11*huacnlee_growth_kb"

MIN_HEADROOM_BYTES = 40 * 1024 ** 3
MIN_BACKING_SAMPLES = 2
PINNED_TOOLCHAIN = "1.100"
PINNED_TOOLCHAIN_CHANNEL = "stable"

_PASS = "pass"
_FAILED = "failed"
_UNKNOWN = "unknown"
_INCOMPARABLE = "incomparable"
_BLOCKED = "blocked"

_STATUS_SEVERITY = {
    _BLOCKED: 0,
    _FAILED: 1,
    _UNKNOWN: 2,
    _INCOMPARABLE: 3,
    _PASS: 4,
}

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_COMMIT_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_TOOLCHAIN_RE = re.compile(r"^1\.100(?:\.\d+)?$")
_CARGO_RELEASE_RE = re.compile(
    r"^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$"
)
_GUARD_OK = "ok"


def _run(run_id: str, environment: str, project: str, workload: str) -> Dict[str, Any]:
    return {
        "id": run_id,
        "environment": environment,
        "project": project,
        "workload": workload,
    }


def _nsh_run() -> Dict[str, Any]:
    return _run("local-nsh", "local", "nsh", "nsh-five-worktree")


def _hosted_medium_run() -> Dict[str, Any]:
    return _run("hosted-medium", "hosted", "medium-pinned", "medium-pinned")


def _local_second_run() -> Dict[str, Any]:
    return _run("local-second", "local", "secondary-public", "secondary-public")


# Exactly the requested matrix: three local nsh variants; hosted medium only on
# scenarios 1/2; the distinct second public project only in scenario 3.
SCENARIOS: Tuple[Dict[str, Any], ...] = (
    {
        "id": "nsh-local-v1",
        "variant": 1,
        "runs": (_nsh_run(), _hosted_medium_run()),
    },
    {
        "id": "nsh-local-v2",
        "variant": 2,
        "runs": (_nsh_run(), _hosted_medium_run()),
    },
    {
        "id": "nsh-local-v3-second",
        "variant": 3,
        "runs": (_nsh_run(), _local_second_run()),
    },
)
SCENARIO_IDS = tuple(spec["id"] for spec in SCENARIOS)

# A project that appears in more than one scenario must stay one pinned medium
# sample across those runs.  The same local nsh repository at one immutable
# commit is used by all three local scenario records; the local variants differ
# only in their campaign variant, not in the nsh pin.
NSH_PROJECT = "nsh"
SHARED_PINNED_PROJECTS = ("medium-pinned",)

# Ordered workload contracts.  The stage and checkpoint key lists are what every
# arm in the run must reproduce; they are the same keys across all three arms.
WORKLOADS: Dict[str, Dict[str, Any]] = {
    "nsh-five-worktree": {
        "project": "nsh",
        "worktrees": 5,
        "second_worktree_index": 1,
        "core_edits": 2,
        "stage_keys": (
            "install",
            "warm",
            "core-edit-1",
            "core-edit-2",
            "revert",
            "quiesce",
        ),
        "checkpoint_keys": (
            "pre-install",
            "after-install",
            "after-warm",
            "after-edit-1",
            "after-edit-2",
            "after-revert",
            "final-quiescence",
        ),
        "build_sequence": ("nsh",),
    },
    "medium-pinned": {
        "project": "medium-pinned",
        "worktrees": 5,
        "stage_keys": ("install", "warm", "build", "quiesce"),
        "checkpoint_keys": (
            "pre-install",
            "after-install",
            "after-warm",
            "final-quiescence",
        ),
        "build_sequence": ("medium-pinned",),
        # The hosted Leptos pin is used by the first two approved scenarios.
        # Their real workloads differ: scenario 1 builds five same-commit
        # worktrees, while scenario 2 builds two worktrees and applies two
        # pinned source-only core edits with a build after each, then reverts
        # and builds again.  Callers must select the contract by variant rather
        # than silently shrinking both scenarios to the old one-worktree warm.
        "variants": {
            1: {
                "worktrees": 5,
                "stage_keys": ("install", "warm", "build", "quiesce"),
                "checkpoint_keys": (
                    "pre-install",
                    "after-install",
                    "after-warm",
                    "final-quiescence",
                ),
            },
            2: {
                "worktrees": 2,
                "second_worktree_index": 1,
                "core_edits": 2,
                "stage_keys": (
                    "install",
                    "warm",
                    "build",
                    "core-edit-1",
                    "core-edit-2",
                    "revert",
                    "quiesce",
                ),
                "checkpoint_keys": (
                    "pre-install",
                    "after-install",
                    "after-warm",
                    "after-build",
                    "after-edit-1",
                    "after-edit-2",
                    "after-revert",
                    "final-quiescence",
                ),
            },
        },
    },
    "secondary-public": {
        "project": "secondary-public",
        "worktrees": 1,
        "stage_keys": ("install", "warm", "build", "quiesce"),
        "checkpoint_keys": (
            "pre-install",
            "after-install",
            "after-warm",
            "final-quiescence",
        ),
        "build_sequence": ("nsh", "secondary-public"),
        "requires_distinct_repos": True,
    },
}


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _is_sha256(value: Any) -> bool:
    return isinstance(value, str) and _SHA256_RE.fullmatch(value) is not None


def _is_commit_id(value: Any) -> bool:
    return isinstance(value, str) and _COMMIT_RE.fullmatch(value) is not None


def _is_nonempty(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def scenario_spec(scenario_id: str) -> Dict[str, Any]:
    for spec in SCENARIOS:
        if spec["id"] == scenario_id:
            return spec
    raise ValueError(f"unknown parity scenario {scenario_id!r}")


def scenario_runs(spec: Mapping[str, Any]) -> Tuple[Dict[str, Any], ...]:
    return tuple(spec["runs"])


def scenario_projects(spec: Mapping[str, Any]) -> Tuple[str, ...]:
    return tuple(str(run["project"]) for run in scenario_runs(spec))


def workload_contract(workload: str, variant: Optional[int] = None) -> Dict[str, Any]:
    """Return the workload contract for the given workload and optional variant.

    For workloads without variant-specific overrides (nsh, secondary-public),
    the base contract is returned regardless of variant.  For medium-pinned,
    the variant selects the exact stage/checkpoint/worktree shape required by
    the approved scenario (variant 1: five same-commit worktrees; variant 2:
    two worktrees with core edits).  If variant is None, the base contract is
    used (backwards compatible for existing tests that do not pass variant).
    """
    base = WORKLOADS[workload]
    if workload == "medium-pinned" and variant is not None:
        override = base["variants"].get(variant)
        if override is not None:
            merged = dict(base)
            merged.update(override)
            return merged
    return base


def plan_parity_matrix() -> Dict[str, Any]:
    """Return the approved scenario/run/arm plan for aggregators and uploads."""
    scenarios = [
        {
            "id": spec["id"],
            "variant": spec["variant"],
            "runs": [dict(run) for run in scenario_runs(spec)],
        }
        for spec in SCENARIOS
    ]
    cells = [
        {"scenario": spec["id"], "run": run["id"], "arm": arm}
        for spec in SCENARIOS
        for run in scenario_runs(spec)
        for arm in ARMS
    ]
    return {
        "schema": PARITY_MATRIX_SCHEMA,
        "scenarios": scenarios,
        "arms": list(ARMS),
        "cells": cells,
        "primary_arm": PRIMARY_ARM,
        "baseline_arm": BASELINE_ARM,
        "primary_ratio_limit": PRIMARY_RATIO_LIMIT,
        "primary_inequality": PRIMARY_INEQUALITY,
        "min_headroom_bytes": MIN_HEADROOM_BYTES,
        "min_backing_samples": MIN_BACKING_SAMPLES,
        "pinned_toolchain": PINNED_TOOLCHAIN,
        "pinned_toolchain_channel": PINNED_TOOLCHAIN_CHANNEL,
        "workloads": {
            key: {
                "project": value["project"],
                "worktrees": value["worktrees"],
                "stage_keys": list(value["stage_keys"]),
                "checkpoint_keys": list(value["checkpoint_keys"]),
                "build_sequence": list(value["build_sequence"]),
                "variants": {
                    int(variant): {
                        "worktrees": contract["worktrees"],
                        "stage_keys": list(contract["stage_keys"]),
                        "checkpoint_keys": list(contract["checkpoint_keys"]),
                        "second_worktree_index": contract.get(
                            "second_worktree_index"
                        ),
                        "core_edits": contract.get("core_edits"),
                    }
                    for variant, contract in value.get("variants", {}).items()
                },
            }
            for key, value in WORKLOADS.items()
        },
    }


def _arm_skeleton(run_spec: Mapping[str, Any], arm: str) -> Dict[str, Any]:
    return {
        "scenario": run_spec["scenario"],
        "run": run_spec["id"],
        "environment": run_spec["environment"],
        "project": run_spec["project"],
        "workload": run_spec["workload"],
        "arm": arm,
        "present": False,
        "proven": False,
        "blockers": [],
        "measurement_issues": [],
        "diagnostics": [],
        "identity": {},
        "metrics": {},
    }


def _validate_worktrees(
    campaign: Mapping[str, Any],
    expected_count: int,
    pinned_commit: Any,
    blockers: List[str],
) -> List[Dict[str, Any]]:
    raw = campaign.get("worktrees")
    if not isinstance(raw, (list, tuple)) or len(raw) != expected_count:
        blockers.append(
            f"campaign requires exactly {expected_count} worktrees; "
            f"got {len(raw) if isinstance(raw, (list, tuple)) else 'none'}"
        )
        raw = []
    out: List[Dict[str, Any]] = []
    ids: List[str] = []
    for index, worktree in enumerate(raw):
        if not isinstance(worktree, Mapping):
            blockers.append(f"worktree {index} is not an object")
            continue
        worktree_id = worktree.get("id")
        head = worktree.get("head_sha")
        if not _is_nonempty(worktree_id):
            blockers.append(f"worktree {index} identity is missing")
        else:
            ids.append(str(worktree_id))
        if not _is_commit_id(head):
            blockers.append(
                f"worktree {index} head is not a full immutable commit id"
            )
        elif _is_commit_id(pinned_commit) and head != pinned_commit:
            blockers.append(
                f"worktree {index} does not build the same pinned commit"
            )
        if worktree.get("built") is not True:
            blockers.append(f"worktree {index} build is not recorded")
        elapsed = worktree.get("build_elapsed_ms")
        if not _is_number(elapsed) or elapsed < 0:
            blockers.append(f"worktree {index} build elapsed is missing/invalid")
        lock_sha = worktree.get("lock_sha256")
        if not _is_sha256(lock_sha):
            blockers.append(
                f"worktree {index} pinned dependency graph digest is missing/invalid"
            )
        out.append(
            {
                "id": str(worktree_id) if _is_nonempty(worktree_id) else None,
                "head_sha": head,
                "built": worktree.get("built") is True,
                "build_elapsed_ms": float(elapsed)
                if _is_number(elapsed) and elapsed >= 0
                else None,
                "lock_sha256": lock_sha if _is_sha256(lock_sha) else None,
            }
        )
    if ids and len(set(ids)) != len(ids):
        blockers.append("campaign worktrees are not distinct")
    return out


def _validate_second_worktree(
    campaign: Mapping[str, Any],
    worktrees: Sequence[Mapping[str, Any]],
    blockers: List[str],
) -> Dict[str, Any]:
    second = campaign.get("second_worktree")
    if not isinstance(second, Mapping):
        blockers.append("second-worktree edit evidence is missing")
        return {}
    worktree_id = second.get("worktree_id")
    if len(worktrees) >= 2 and worktree_id != worktrees[1].get("id"):
        blockers.append(
            "second-worktree identity does not match the second of five worktrees"
        )
    original_content = second.get("original_content_sha256")
    original_pin = second.get("original_state_pin")
    if not _is_sha256(original_content):
        blockers.append(
            "second-worktree pristine content digest is missing/invalid"
        )
    if not _is_nonempty(original_pin):
        blockers.append("second-worktree pristine state pin is missing")

    edits = second.get("edits")
    if not isinstance(edits, (list, tuple)) or len(edits) != 2:
        blockers.append(
            "second-worktree requires exactly two distinct core edits"
        )
        edits = []
    normalized_edits: List[Dict[str, Any]] = []
    seen_ids: set = set()
    seen_after: set = set()
    seen_pins: set = set()
    previous_after = original_content
    for index, edit in enumerate(edits):
        if not isinstance(edit, Mapping):
            blockers.append(f"core edit {index} is not an object")
            continue
        edit_id = edit.get("edit_id")
        if not _is_nonempty(edit_id):
            blockers.append(f"core edit {index} identity is missing")
        elif edit_id in seen_ids:
            blockers.append(f"core edit {edit_id!r} is not distinct")
        else:
            seen_ids.add(str(edit_id))
        if edit.get("core") is not True:
            blockers.append(f"core edit {index} is not marked as a core edit")
        before = edit.get("before_sha256")
        after = edit.get("after_sha256")
        state_pin = edit.get("state_pin_after")
        if not _is_sha256(before) or not _is_sha256(after):
            blockers.append(f"core edit {index} content digests are missing/invalid")
        elif before == after:
            blockers.append(f"core edit {index} does not change content")
        if _is_sha256(before) and _is_sha256(previous_after) and before != previous_after:
            blockers.append(
                f"core edit {index} does not apply to the preceding content state"
            )
        if _is_sha256(after):
            if after in seen_after:
                blockers.append(f"core edit {index} is not a distinct content state")
            seen_after.add(after)
        if not _is_nonempty(state_pin):
            blockers.append(f"core edit {index} state pin is missing")
        elif state_pin == original_pin or state_pin in seen_pins:
            blockers.append(
                f"core edit {index} state pin does not prove a changed state"
            )
        else:
            seen_pins.add(str(state_pin))
        if edit.get("built") is not True:
            blockers.append(f"core edit {index} build is not recorded")
        elapsed = edit.get("build_elapsed_ms")
        if not _is_number(elapsed) or elapsed < 0:
            blockers.append(f"core edit {index} build elapsed is missing/invalid")
        previous_after = after
        normalized_edits.append(
            {
                "edit_id": str(edit_id) if _is_nonempty(edit_id) else None,
                "core": edit.get("core") is True,
                "before_sha256": before,
                "after_sha256": after,
                "state_pin_after": state_pin,
                "built": edit.get("built") is True,
                "build_elapsed_ms": float(elapsed)
                if _is_number(elapsed) and elapsed >= 0
                else None,
            }
        )

    revert = second.get("revert")
    if not isinstance(revert, Mapping):
        blockers.append("second-worktree revert evidence is missing")
        revert = {}
    if revert.get("reverted") is not True:
        blockers.append("second-worktree revert is not recorded")
    restored_content = revert.get("restored_content_sha256")
    restored_pin = revert.get("restored_state_pin")
    if not _is_sha256(restored_content):
        blockers.append("second-worktree restored content digest is missing/invalid")
    elif _is_sha256(original_content) and restored_content != original_content:
        blockers.append(
            "second-worktree restored content does not match the pristine state"
        )
    if not _is_nonempty(restored_pin):
        blockers.append("second-worktree restored state pin is missing")
    elif _is_nonempty(original_pin) and restored_pin != original_pin:
        blockers.append(
            "second-worktree restored state pin does not match the pristine state"
        )
    revert_elapsed = revert.get("build_elapsed_ms")
    if not _is_number(revert_elapsed) or revert_elapsed < 0:
        blockers.append("second-worktree revert build elapsed is missing/invalid")

    return {
        "worktree_id": worktree_id,
        "original_content_sha256": original_content,
        "original_state_pin": original_pin,
        "edits": normalized_edits,
        "revert": {
            "reverted": revert.get("reverted") is True,
            "restored_content_sha256": restored_content,
            "restored_state_pin": restored_pin,
            "build_elapsed_ms": float(revert_elapsed)
            if _is_number(revert_elapsed) and revert_elapsed >= 0
            else None,
        },
    }


def _validate_build_item(
    item: Any, position: int, expected_project: str, blockers: List[str]
) -> Dict[str, Any]:
    if not isinstance(item, Mapping):
        blockers.append(f"build sequence item {position} is not an object")
        return {}
    project = item.get("project")
    repo_sha = item.get("repo_sha256")
    commit = item.get("commit")
    started = item.get("started_unix_ms")
    ended = item.get("ended_unix_ms")
    elapsed = item.get("elapsed_ms")
    if project != expected_project:
        blockers.append(
            f"build sequence position {position} must be {expected_project!r}"
        )
    if not _is_sha256(repo_sha):
        blockers.append(f"build sequence item {position} repository id is missing/invalid")
    if not _is_commit_id(commit):
        blockers.append(
            f"build sequence item {position} commit is not a full immutable commit id"
        )
    if not _is_int(started) or not _is_int(ended) or ended < started:
        blockers.append(f"build sequence item {position} timestamps are invalid")
    if not _is_number(elapsed) or elapsed < 0:
        blockers.append(f"build sequence item {position} elapsed is missing/invalid")
    return {
        "project": project,
        "repo_sha256": repo_sha,
        "commit": commit,
        "started_unix_ms": started if _is_int(started) else None,
        "ended_unix_ms": ended if _is_int(ended) else None,
        "elapsed_ms": float(elapsed)
        if _is_number(elapsed) and elapsed >= 0
        else None,
    }


def _validate_campaign(
    run_spec: Mapping[str, Any],
    campaign: Any,
    blockers: List[str],
) -> Dict[str, Any]:
    workload = workload_contract(
        run_spec["workload"], run_spec.get("variant")
    )
    normalized: Dict[str, Any] = {"workload": run_spec["workload"]}
    if not isinstance(campaign, Mapping):
        blockers.append("scenario/workload campaign evidence is missing")
        return normalized

    variant = campaign.get("variant")
    if not _is_int(variant) or variant != run_spec.get("variant"):
        blockers.append(
            f"campaign variant {variant!r} does not match approved scenario "
            f"variant {run_spec.get('variant')!r}"
        )
    normalized["variant"] = variant

    pinned_commit = campaign.get("pinned_commit")
    if not _is_commit_id(pinned_commit):
        blockers.append(
            "pinned commit is not a full immutable commit id (40/64 lowercase hex)"
        )
    normalized["pinned_commit"] = pinned_commit
    worktrees = _validate_worktrees(
        campaign, int(workload["worktrees"]), pinned_commit, blockers
    )
    normalized["worktrees"] = worktrees
    if "second_worktree_index" in workload:
        normalized["second_worktree"] = _validate_second_worktree(
            campaign, worktrees, blockers
        )

    raw_sequence = campaign.get("build_sequence")
    expected_sequence = tuple(workload["build_sequence"])
    if not isinstance(raw_sequence, (list, tuple)) or len(raw_sequence) != len(
        expected_sequence
    ):
        blockers.append(
            f"ordered build sequence must contain exactly {expected_sequence}"
        )
        raw_sequence = []
    sequence = [
        _validate_build_item(item, index, expected_sequence[index], blockers)
        for index, item in enumerate(raw_sequence)
    ]
    normalized["build_sequence"] = sequence
    if workload.get("requires_distinct_repos") and len(sequence) >= 2:
        first = sequence[0]
        second = sequence[1]
        if first.get("repo_sha256") == second.get("repo_sha256"):
            blockers.append(
                "nsh and the second public project are not distinct repositories"
            )
        if first.get("commit") == second.get("commit"):
            blockers.append(
                "nsh and the second public project do not build distinct commits"
            )
        if (
            _is_commit_id(pinned_commit)
            and second.get("commit") != pinned_commit
        ):
            blockers.append(
                "second public build commit does not match its pinned commit"
            )
        if (
            _is_int(first.get("ended_unix_ms"))
            and _is_int(second.get("started_unix_ms"))
            and first["ended_unix_ms"] > second["started_unix_ms"]
        ):
            blockers.append(
                "nsh build did not complete before the second public project build"
            )
    elif len(sequence) == 1 and _is_commit_id(pinned_commit):
        if sequence[0].get("commit") != pinned_commit:
            blockers.append(
                "build sequence commit does not match the pinned commit"
            )
    return normalized


def primary_ratio_verdict(
    positive_growth_kb: Any, ferun_growth_kb: Any
) -> Dict[str, Any]:
    """Exact integer primary decision; ratio division is display-only."""
    if not _is_int(positive_growth_kb) or not _is_int(ferun_growth_kb):
        return {
            "ok": False,
            "comparable": False,
            "reason": "physical df -kP growth is missing/invalid",
            "left": None,
            "right": None,
            "ratio": None,
            "inequality": PRIMARY_INEQUALITY,
        }
    if positive_growth_kb <= 0:
        return {
            "ok": False,
            "comparable": False,
            "reason": "positive baseline growth is missing/invalid/zero",
            "left": None,
            "right": None,
            "ratio": None,
            "inequality": PRIMARY_INEQUALITY,
        }
    if ferun_growth_kb < 0:
        return {
            "ok": False,
            "comparable": False,
            "reason": "Ferun growth is negative/invalid",
            "left": None,
            "right": None,
            "ratio": None,
            "inequality": PRIMARY_INEQUALITY,
        }
    left = 10 * ferun_growth_kb
    right = 11 * positive_growth_kb
    within = left <= right
    return {
        "ok": within,
        "comparable": True,
        "reason": None
        if within
        else "Ferun growth exceeds 110% of the positive baseline",
        "left": left,
        "right": right,
        "ratio": ferun_growth_kb / positive_growth_kb,
        "inequality": PRIMARY_INEQUALITY,
    }


def _timing_free_workload_identity(campaign: Mapping[str, Any]) -> Dict[str, Any]:
    """Return the cross-arm workload identity with every timing removed.

    Wall-clock timestamps and elapsed durations belong to one arm's
    measurement; they must never make two otherwise identical workloads
    incomparable.  Ordered worktree/edit/step content, repository/commit
    pins, locked dependency digests, content/state pins and retained build
    success remain part of the identity.
    """
    worktrees = [
        {
            "id": item.get("id"),
            "head_sha": item.get("head_sha"),
            "built": item.get("built"),
            "lock_sha256": item.get("lock_sha256"),
        }
        for item in campaign.get("worktrees") or []
        if isinstance(item, Mapping)
    ]
    second = campaign.get("second_worktree")
    second_identity: Optional[Dict[str, Any]] = None
    if isinstance(second, Mapping):
        second_identity = {
            "worktree_id": second.get("worktree_id"),
            "original_content_sha256": second.get("original_content_sha256"),
            "original_state_pin": second.get("original_state_pin"),
            "edits": [
                {
                    "edit_id": edit.get("edit_id"),
                    "core": edit.get("core"),
                    "before_sha256": edit.get("before_sha256"),
                    "after_sha256": edit.get("after_sha256"),
                    "state_pin_after": edit.get("state_pin_after"),
                    "built": edit.get("built"),
                }
                for edit in second.get("edits") or []
                if isinstance(edit, Mapping)
            ],
            "revert": {
                "reverted": (second.get("revert") or {}).get("reverted")
                if isinstance(second.get("revert"), Mapping)
                else None,
                "restored_content_sha256": (
                    second.get("revert") or {}
                ).get("restored_content_sha256")
                if isinstance(second.get("revert"), Mapping)
                else None,
                "restored_state_pin": (second.get("revert") or {}).get(
                    "restored_state_pin"
                )
                if isinstance(second.get("revert"), Mapping)
                else None,
            },
        }
    return {
        "variant": campaign.get("variant"),
        "pinned_commit": campaign.get("pinned_commit"),
        "worktrees": worktrees,
        "second_worktree": second_identity,
        "build_sequence": [
            {
                "project": item.get("project"),
                "repo_sha256": item.get("repo_sha256"),
                "commit": item.get("commit"),
            }
            for item in campaign.get("build_sequence") or []
            if isinstance(item, Mapping)
        ],
    }


def _native_directory_on_device(identity: Any, device: Any) -> bool:
    return (
        _is_int(device)
        and isinstance(identity, str)
        and re.fullmatch(rf"{device}:[1-9][0-9]*", identity) is not None
    )


def _validate_build_routes(
    observation: Mapping[str, Any],
    arm: str,
    volume_id: Optional[str],
    device: Any,
    worktrees: Sequence[Mapping[str, Any]],
    blockers: List[str],
) -> List[Dict[str, Any]]:
    """Validate stock/fork build/cache route evidence.

    This checks consistency of trusted runner evidence, not the guest filesystem.
    The fork needs distinct shared build/cache and metadata-backed local targets;
    stock native/Ferun arms keep the existing no-sharing restriction.
    """
    raw = observation.get("routes")
    if raw is None:
        raw = observation.get("build_routes")
    if not isinstance(raw, (list, tuple)) or not raw:
        blockers.append(
            "build/cache route evidence is missing; route placement is unproven"
        )
        return []
    normalized: List[Dict[str, Any]] = []
    for index, entry in enumerate(raw):
        if not isinstance(entry, Mapping):
            blockers.append(f"build route {index} is not an object")
            continue
        route_arm = entry.get("arm")
        if route_arm is not None and route_arm != arm:
            blockers.append(
                f"build route {index} arm {route_arm!r} does not match {arm!r}"
            )
        kind = entry.get("kind")
        if not _is_nonempty(kind) or kind not in {"target", "build", "cache"}:
            blockers.append(f"build route {index} kind is missing/invalid")
        shared = entry.get("shared")
        if not isinstance(shared, bool):
            blockers.append(f"build route {index} shared flag is missing/invalid")
            shared = None
        if arm != ARM_POSITIVE and shared is not False:
            blockers.append(
                f"stock arm {arm!r} must not use a shared build/cache route"
            )
        controlled = (
            entry.get("controlled_by_runner") is True
            or entry.get("runner_controlled") is True
            or entry.get("controlled") is True
            or str(entry.get("evidence_source") or "").lower()
            in {"runner", "controlled-runner", "ci-runner"}
        )
        if arm == ARM_POSITIVE and shared is True and (
            not controlled or entry.get("controlled_by_runner", True) is not True
        ):
            blockers.append(
                f"shared fork route {index} lacks controlled runner evidence"
            )
        measured = (
            entry.get("measured") is True
            or entry.get("on_measured_volume") is True
            or entry.get("inside_measured_volume") is True
            or entry.get("inside_dedicated_volume") is True
        )
        if not measured or entry.get("measured", True) is not True:
            blockers.append(
                f"build route {index} is not proven on the dedicated measured volume"
            )
        route_volume = entry.get("volume_id")
        if isinstance(route_volume, Mapping):
            route_volume = route_volume.get("id")
        if not _is_nonempty(route_volume):
            blockers.append(f"build route {index} volume identity is missing")
        elif volume_id is not None and str(route_volume) != volume_id:
            blockers.append(
                f"build route {index} volume identity does not match the "
                "dedicated disk volume"
            )
        directory_id = (
            entry.get("directory_id")
            or entry.get("directory_identity")
            or entry.get("dir_id")
        )
        if not _is_nonempty(directory_id):
            blockers.append(f"build route {index} directory identity is missing")
        path = entry.get("path")
        if path is not None and not _is_nonempty(path):
            blockers.append(f"build route {index} path is malformed")
        worktree_id = entry.get("worktree_id")
        path_sha = entry.get("path_sha256")
        observed_path_sha = entry.get("observed_path_sha256")
        if arm == ARM_POSITIVE:
            if not _native_directory_on_device(directory_id, device):
                blockers.append(f"fork route {index} directory identity is not on the measured device")
            if not _is_nonempty(path) or not _is_sha256(path_sha) or observed_path_sha != path_sha:
                blockers.append(f"fork route {index} path does not match observed route evidence")
        normalized.append(
            {
                "arm": arm,
                "kind": str(kind) if _is_nonempty(kind) else None,
                "shared": shared,
                "path": path,
                "volume_id": route_volume,
                "directory_id": directory_id,
                "controlled_by_runner": controlled,
                "measured": measured,
                "worktree_id": worktree_id,
                "path_sha256": path_sha,
                "observed_path_sha256": observed_path_sha,
            }
        )
    if arm == ARM_POSITIVE:
        shared = [route for route in normalized if route["shared"] is True]
        if sorted(route["kind"] or "" for route in shared) != ["build", "cache"]:
            blockers.append("official fork requires one shared build and one shared cache route")
        local = [route for route in normalized if route["shared"] is not True]
        actual_ids = [route["worktree_id"] for route in local]
        expected_ids = [worktree["id"] for worktree in worktrees]
        if (
            any(route["kind"] != "target" for route in local)
            or any(route["worktree_id"] is not None for route in shared)
            or not all(_is_nonempty(item) for item in actual_ids + expected_ids)
            or sorted(actual_ids) != sorted(expected_ids)
        ):
            blockers.append("official fork requires one local target route per campaign worktree")
        for key in ("path_sha256", "directory_id"):
            identities = [route[key] for route in normalized if _is_nonempty(route[key])]
            if len(identities) != len(set(identities)):
                blockers.append(f"fork routes must have distinct {key} values")
    return normalized


def evaluate_arm_observation(
    run_spec: Mapping[str, Any],
    arm: str,
    observation: Optional[Mapping[str, Any]],
) -> Dict[str, Any]:
    """Validate one arm observation for one scenario run."""
    result = _arm_skeleton(run_spec, arm)
    if observation is None:
        result["blockers"].append("missing observation")
        return result
    if not isinstance(observation, Mapping):
        result["present"] = True
        result["blockers"].append("observation is not an object")
        return result

    result["present"] = True
    blockers: List[str] = result["blockers"]
    issues: List[str] = result["measurement_issues"]
    diagnostics: List[str] = result["diagnostics"]
    identity: Dict[str, Any] = result["identity"]
    metrics: Dict[str, Any] = result["metrics"]

    if arm not in ARMS:
        blockers.append(f"unknown arm {arm!r}")
    if observation.get("environment") != run_spec["environment"]:
        blockers.append(
            f"observation environment {observation.get('environment')!r} does "
            f"not match scenario run {run_spec['environment']!r}"
        )
    if observation.get("project") != run_spec["project"]:
        blockers.append(
            f"observation project {observation.get('project')!r} does not match "
            f"scenario run {run_spec['project']!r}"
        )

    run = observation.get("run_state")
    if not isinstance(run, Mapping):
        blockers.append("run status is missing")
    else:
        if run.get("status") != "completed":
            blockers.append(f"run status {run.get('status')!r} is not 'completed'")
        if run.get("stopped") is True:
            blockers.append("run reports stopped")
        if run.get("failed") is True:
            blockers.append("run reports failed")
        if not _is_int(run.get("exit_code")) or run.get("exit_code") != 0:
            blockers.append("run exit code is missing or non-zero")

    guards = observation.get("guards")
    if not isinstance(guards, (list, tuple)) or not guards:
        blockers.append(
            "affirmative guard evidence is missing; missing guards cannot pass"
        )
        guards = []
    for index, guard in enumerate(guards):
        if not isinstance(guard, Mapping):
            blockers.append(f"guard {index} is not an object")
            continue
        name = guard.get("name")
        status = guard.get("status")
        if not _is_nonempty(name):
            blockers.append(f"guard {index} name is missing")
        if guard.get("enabled") is not True:
            blockers.append(f"guard {guard.get('name')!r} is not enabled")
        if guard.get("executed") is not True:
            blockers.append(f"guard {guard.get('name')!r} was not executed")
        if str(status or "").lower() != _GUARD_OK:
            blockers.append(
                f"guard {guard.get('name')!r} status {status!r} is not ok"
            )

    guest = observation.get("guest") or {}
    if not isinstance(guest, Mapping):
        blockers.append("guest identity is not an object")
        guest = {}
    base_sha = guest.get("base_sha256")
    instance_id = guest.get("instance_id")
    if not _is_sha256(base_sha):
        blockers.append("guest base snapshot identity is not a valid sha256")
    if not _is_nonempty(instance_id):
        blockers.append("guest instance identity is missing")
    if guest.get("immutable") is not True:
        blockers.append("guest snapshot is not marked immutable")
    if guest.get("separate") is not True:
        blockers.append("guest snapshot is not separate per arm")
    identity["guest_base_sha256"] = base_sha
    identity["guest_instance_id"] = instance_id

    disk = observation.get("disk") or {}
    if not isinstance(disk, Mapping):
        blockers.append("disk record is not an object")
        disk = {}
    cap_bytes = disk.get("cap_bytes")
    volume_id = disk.get("volume_id")
    if volume_id is None:
        volume_id = disk.get("volume_identity")
    if volume_id is None:
        volume_id = disk.get("volume")
    if isinstance(volume_id, Mapping):
        volume_id = volume_id.get("id")
    if disk.get("dedicated") is not True:
        blockers.append("disk is not a dedicated experiment disk")
    if not _is_nonempty(volume_id):
        blockers.append(
            "dedicated measured volume identity is missing/invalid"
        )
    if str(disk.get("fs") or "").lower() != "apfs":
        blockers.append("dedicated disk is not APFS")
    if disk.get("capped") is not True:
        blockers.append("dedicated APFS disk is not capped")
    if not _is_int(cap_bytes) or cap_bytes <= 0:
        blockers.append("APFS disk cap is missing/invalid")
    if disk.get("includes_fork_caches") is not True:
        blockers.append("dedicated disk does not include fork caches")
    if disk.get("all_writes_measured") is not True:
        blockers.append("not all measured writes are on the dedicated disk")
    metrics["disk"] = {
        "fs": disk.get("fs"),
        "dedicated": disk.get("dedicated"),
        "capped": disk.get("capped"),
        "cap_bytes": cap_bytes if _is_int(cap_bytes) else None,
        "includes_fork_caches": disk.get("includes_fork_caches"),
        "all_writes_measured": disk.get("all_writes_measured"),
        "volume_id": volume_id,
        "device": disk.get("device"),
        "root_directory_id": disk.get("root_directory_id"),
    }
    identity["disk_volume_id"] = volume_id
    identity["disk_device"] = disk.get("device")
    identity["root_directory_id"] = disk.get("root_directory_id")

    toolchain = observation.get("toolchain") or {}
    if not isinstance(toolchain, Mapping):
        blockers.append("toolchain record is not an object")
        toolchain = {}
    version = str(toolchain.get("version") or "")
    channel = str(toolchain.get("channel") or "").lower()
    arch = toolchain.get("arch")
    rustc_sha = toolchain.get("rustc_sha256")
    cargo_sha = toolchain.get("cargo_sha256")
    cargo_version = toolchain.get("cargo_version")
    if _TOOLCHAIN_RE.fullmatch(version) is None:
        blockers.append(
            f"toolchain version {toolchain.get('version')!r} is not stable "
            f"{PINNED_TOOLCHAIN}"
        )
    if channel != PINNED_TOOLCHAIN_CHANNEL:
        blockers.append(
            f"toolchain channel {toolchain.get('channel')!r} is not "
            f"{PINNED_TOOLCHAIN_CHANNEL}"
        )
    if not _is_nonempty(arch):
        blockers.append("toolchain architecture is missing")
    if not _is_sha256(rustc_sha):
        blockers.append("exact rustc binary sha256 is missing/invalid")
    if not _is_sha256(cargo_sha):
        blockers.append("exact cargo binary sha256 is missing/invalid")
    if cargo_version is not None and (
        not isinstance(cargo_version, str)
        or _CARGO_RELEASE_RE.fullmatch(cargo_version) is None
    ):
        blockers.append("Cargo release identity is malformed")
    elif (
        cargo_version is not None
        and arm != ARM_POSITIVE
        and cargo_version != version
    ):
        blockers.append(
            f"stock arm {arm!r} Cargo release {cargo_version!r} does not match "
            f"stable rustc release {version!r}"
        )
    identity["arch"] = arch
    identity["rustc_sha256"] = rustc_sha
    identity["rustc_version"] = version
    identity["cargo_sha256"] = cargo_sha
    identity["cargo_version"] = cargo_version

    pins = observation.get("pins") or {}
    if not isinstance(pins, Mapping):
        blockers.append("pins record is not an object")
        pins = {}
    sample_commit = pins.get("sample_commit")
    dependency_graph_sha = pins.get("dependency_graph_sha256")
    workload_id = pins.get("workload_id")
    clock_unix_ms = pins.get("clock_unix_ms")
    starting_bytes = pins.get("starting_bytes")
    repo_sha256 = pins.get("repo_sha256")
    if not _is_commit_id(sample_commit):
        blockers.append(
            "pinned sample commit is not a full immutable commit id"
        )
    if not _is_sha256(repo_sha256):
        blockers.append("pinned repository identity is missing/invalid")
    if not _is_sha256(dependency_graph_sha):
        blockers.append("pinned dependency graph hash is missing/invalid")
    if not _is_nonempty(workload_id):
        blockers.append("pinned workload identity is missing")
    elif workload_id != run_spec["workload"]:
        blockers.append(
            f"pinned workload {workload_id!r} does not match scenario workload "
            f"{run_spec['workload']!r}"
        )
    if not _is_int(clock_unix_ms):
        blockers.append("pinned clock is missing")
    if not _is_int(starting_bytes) or starting_bytes < 0:
        issues.append("starting bytes are missing/invalid")
    identity["sample_commit"] = sample_commit
    identity["dependency_graph_sha256"] = dependency_graph_sha
    identity["repo_sha256"] = repo_sha256
    identity["workload_id"] = workload_id
    identity["clock_unix_ms"] = clock_unix_ms
    identity["starting_bytes"] = starting_bytes

    release = observation.get("release") or {}
    if not isinstance(release, Mapping):
        blockers.append("release record is not an object")
        release = {}
    installer_sha = release.get("installer_sha256")
    archive_sha = release.get("archive_sha256")
    payload_sha = release.get("payload_sha256")
    stock_cargo_sha = release.get("stock_cargo_sha256")
    fork_cargo_sha = release.get("fork_cargo_sha256")
    fork_executable_sha = release.get("fork_executable_sha256")
    stock_proxy_sha = release.get("stock_proxy_sha256")
    self_reported = release.get("self_reported_sha256")
    release_route = release.get("release_route") or {}
    if not isinstance(release_route, Mapping):
        release_route = {}
    fork_executable_arch = (
        release.get("fork_executable_arch")
        or release.get("fork_arch")
        or release.get("arch")
    )

    if release.get("official") is not True:
        blockers.append("release is not the official latest")
    if release.get("resolved_once") is not True:
        blockers.append("official latest was not resolved exactly once")
    if not _is_int(release.get("resolved_at_unix_ms")):
        blockers.append("release resolution timestamp is missing")
    if not _is_sha256(installer_sha):
        blockers.append("resolved installer sha256 is missing/invalid")
    if not _is_sha256(archive_sha):
        blockers.append("resolved archive sha256 is missing/invalid")
    if not _is_sha256(payload_sha):
        blockers.append("resolved payload sha256 is missing/invalid")
    if not _is_sha256(stock_cargo_sha):
        blockers.append("stock Cargo digest is missing/invalid")
    if not _is_sha256(fork_cargo_sha):
        blockers.append("fork Cargo digest is missing/invalid")
    if not _is_sha256(fork_executable_sha):
        blockers.append("pinned fork executable digest is missing/invalid")
    if not _is_nonempty(fork_executable_arch):
        blockers.append(
            "pinned fork executable architecture is missing/invalid"
        )
    elif _is_nonempty(arch) and fork_executable_arch != arch:
        blockers.append(
            f"pinned fork executable architecture {fork_executable_arch!r} "
            f"does not match the measured toolchain architecture {arch!r}"
        )
    if not _is_sha256(stock_proxy_sha):
        blockers.append("original stock rustup proxy identity is missing/invalid")
    if _is_sha256(fork_cargo_sha) and fork_cargo_sha == stock_cargo_sha:
        blockers.append("fork Cargo digest does not differ from stock")
    if _is_sha256(fork_executable_sha) and fork_executable_sha != fork_cargo_sha:
        blockers.append(
            "fork executable extracted from the pinned archive does not match "
            "the separately pinned fork Cargo digest"
        )
    if (
        _is_sha256(payload_sha)
        and _is_sha256(fork_executable_sha)
        and payload_sha != fork_executable_sha
    ):
        blockers.append(
            "pinned archive payload digest does not match the extracted fork "
            "executable digest"
        )
    if self_reported is not None and (
        not _is_sha256(installer_sha) or self_reported != installer_sha
    ):
        blockers.append(
            "self-reported installer checksum disagrees with the resolved "
            "immutable record"
        )
    expected_cargo = (
        fork_executable_sha if arm == ARM_POSITIVE else stock_cargo_sha
    )
    if _is_sha256(cargo_sha) and _is_sha256(expected_cargo) and cargo_sha != expected_cargo:
        blockers.append(
            f"{arm} uses Cargo digest {cargo_sha} but the release requires "
            f"{expected_cargo}"
        )
    identity["release_installer_sha256"] = installer_sha
    identity["release_archive_sha256"] = archive_sha
    identity["release_payload_sha256"] = payload_sha
    identity["stock_cargo_sha256"] = stock_cargo_sha
    identity["fork_cargo_sha256"] = fork_cargo_sha
    identity["fork_executable_sha256"] = fork_executable_sha
    identity["fork_executable_arch"] = fork_executable_arch
    identity["stock_proxy_sha256"] = stock_proxy_sha
    identity["release_resolved_once"] = release.get("resolved_once")
    identity["release_resolved_at_unix_ms"] = release.get("resolved_at_unix_ms")
    metrics["release"] = {
        "official": release.get("official"),
        "resolved_once": release.get("resolved_once"),
        "resolved_at_unix_ms": release.get("resolved_at_unix_ms"),
        "installer_sha256": installer_sha,
        "archive_sha256": archive_sha,
        "payload_sha256": payload_sha,
        "stock_cargo_sha256": stock_cargo_sha,
        "fork_cargo_sha256": fork_cargo_sha,
        "fork_executable_sha256": fork_executable_sha,
        "fork_executable_arch": fork_executable_arch,
        "stock_proxy_sha256": stock_proxy_sha,
        "self_reported_sha256": self_reported,
    }
    identity["release_digest"] = sha256_json(
        {
            "installer_sha256": installer_sha,
            "archive_sha256": archive_sha,
            "payload_sha256": payload_sha,
            "stock_cargo_sha256": stock_cargo_sha,
            "fork_cargo_sha256": fork_cargo_sha,
            "fork_executable_sha256": fork_executable_sha,
            "fork_executable_arch": fork_executable_arch,
            "stock_proxy_sha256": stock_proxy_sha,
            "resolved_once": release.get("resolved_once"),
            "resolved_at_unix_ms": release.get("resolved_at_unix_ms"),
        }
    )

    backing = observation.get("backing") or {}
    if not isinstance(backing, Mapping):
        blockers.append("backing measurement contract is not an object")
        backing = {}
    total_bytes = backing.get("total_bytes")
    contract = backing.get("contract")
    samples = backing.get("samples")
    if not _is_int(total_bytes) or total_bytes <= 0:
        blockers.append("backing total bytes are missing/invalid")
    if not _is_nonempty(contract):
        blockers.append("backing measurement contract is missing")
    normalized_samples: List[Dict[str, Any]] = []
    minimum_free: Optional[int] = None
    if not isinstance(samples, (list, tuple)) or len(samples) < MIN_BACKING_SAMPLES:
        blockers.append(
            f"at least {MIN_BACKING_SAMPLES} recorded backing samples are required"
        )
        samples = []
    for index, sample in enumerate(samples):
        if not isinstance(sample, Mapping):
            blockers.append(f"backing sample {index} is not an object")
            continue
        free = sample.get("free_bytes")
        if not _is_int(free) or free < 0:
            blockers.append(f"backing sample {index} free bytes are missing/invalid")
            continue
        if minimum_free is None or free < minimum_free:
            minimum_free = free
        normalized_samples.append({"free_bytes": free})
    if minimum_free is not None and minimum_free < MIN_HEADROOM_BYTES:
        blockers.append(
            f"minimum backing sample {human_bytes(minimum_free)} is below the "
            "40 GiB floor"
        )
    metrics["headroom_bytes"] = minimum_free
    metrics["backing"] = {
        "total_bytes": total_bytes if _is_int(total_bytes) else None,
        "contract": contract,
        "samples": normalized_samples,
        "minimum_free_bytes": minimum_free,
    }

    df_kp = observation.get("df_kp") or {}
    if not isinstance(df_kp, Mapping):
        issues.append("df -kP record is missing/invalid")
        df_kp = {}
    pre_install = df_kp.get("pre_install_used_kb")
    final_quiescence = df_kp.get("final_quiescence_used_kb")
    if not _is_int(pre_install) or pre_install < 0:
        issues.append("pre-install df -kP used KiB is missing/invalid")
    if not _is_int(final_quiescence) or final_quiescence < 0:
        issues.append("final-quiescence df -kP used KiB is missing/invalid")
    growth_kb: Optional[int] = None
    if _is_int(pre_install) and _is_int(final_quiescence):
        growth_kb = final_quiescence - pre_install
        if growth_kb < 0:
            issues.append("negative df -kP growth is not a valid retention measurement")
    metrics["pre_install_used_kb"] = pre_install if _is_int(pre_install) else None
    metrics["final_quiescence_used_kb"] = (
        final_quiescence if _is_int(final_quiescence) else None
    )
    metrics["physical_growth_kb"] = growth_kb
    uninstall_used = df_kp.get("uninstall_used_kb")
    if uninstall_used is not None and not _is_int(uninstall_used):
        issues.append("uninstall df -kP used KiB is invalid")
    metrics["uninstall_used_kb"] = uninstall_used if _is_int(uninstall_used) else None

    expected_checkpoints = tuple(
        workload_contract(run_spec["workload"], run_spec.get("variant"))[
            "checkpoint_keys"
        ]
    )
    checkpoints = df_kp.get("checkpoints")
    normalized_checkpoints: List[Dict[str, Any]] = []
    if not isinstance(checkpoints, (list, tuple)):
        blockers.append("ordered checkpoint evidence is missing")
        checkpoints = []
    checkpoint_names = tuple(
        checkpoint.get("name") if isinstance(checkpoint, Mapping) else None
        for checkpoint in checkpoints
    )
    if checkpoint_names != expected_checkpoints:
        blockers.append(
            f"checkpoint keys must be {expected_checkpoints} in order; "
            f"got {checkpoint_names}"
        )
    for index, checkpoint in enumerate(checkpoints):
        if not isinstance(checkpoint, Mapping):
            blockers.append(f"checkpoint {index} is not an object")
            continue
        used = checkpoint.get("used_kb")
        if not _is_int(used) or used < 0:
            blockers.append(f"checkpoint {checkpoint.get('name')!r} used KiB is invalid")
            continue
        normalized_checkpoints.append(
            {
                "name": checkpoint.get("name"),
                "used_kb": used,
                "growth_kb": (used - pre_install)
                if _is_int(pre_install) and pre_install >= 0
                else None,
            }
        )
    if (
        _is_int(pre_install)
        and normalized_checkpoints
        and expected_checkpoints
        and normalized_checkpoints[0]["used_kb"] != pre_install
    ):
        blockers.append("pre-install checkpoint does not match actual pre-install df used")
    if (
        _is_int(final_quiescence)
        and normalized_checkpoints
        and expected_checkpoints
        and normalized_checkpoints[-1]["used_kb"] != final_quiescence
    ):
        blockers.append(
            "final-quiescence checkpoint does not match actual final df used"
        )
    metrics["checkpoints"] = normalized_checkpoints

    new_worktree_delta = observation.get("new_worktree_delta_kb")
    if new_worktree_delta is not None and (
        not _is_int(new_worktree_delta) or new_worktree_delta < 0
    ):
        issues.append("new worktree delta is invalid")
        new_worktree_delta = None
    metrics["new_worktree_delta_kb"] = new_worktree_delta

    expected_stages = tuple(
        workload_contract(run_spec["workload"], run_spec.get("variant"))[
            "stage_keys"
        ]
    )
    stages = observation.get("stages")
    normalized_stages: List[Dict[str, Any]] = []
    stage_names = tuple(
        stage.get("name") if isinstance(stage, Mapping) else None
        for stage in stages or []
    ) if isinstance(stages, (list, tuple)) else tuple()
    if stage_names != expected_stages:
        blockers.append(
            f"stage keys must be {expected_stages} in order; got {stage_names}"
        )
    if not isinstance(stages, (list, tuple)) or not stages:
        blockers.append("per-stage build elapsed is missing")
        stages = []
    for stage in stages:
        if not isinstance(stage, Mapping):
            blockers.append("stage entry is not an object")
            continue
        name = stage.get("name")
        elapsed = stage.get("elapsed_ms")
        if not _is_nonempty(name) or not _is_number(elapsed) or elapsed < 0:
            blockers.append("stage entry has an invalid name or elapsed_ms")
            continue
        normalized_stages.append({"name": str(name), "elapsed_ms": float(elapsed)})
    metrics["stages"] = normalized_stages

    campaign = _validate_campaign(run_spec, observation.get("campaign"), blockers)
    normalized_routes = _validate_build_routes(
        observation, arm, volume_id if _is_nonempty(volume_id) else None,
        identity["disk_device"], campaign.get("worktrees", []), blockers,
    )
    metrics["build_routes"] = normalized_routes
    identity["build_routes_digest"] = sha256_json(normalized_routes)
    if (
        _is_commit_id(sample_commit)
        and _is_commit_id(campaign.get("pinned_commit"))
        and sample_commit != campaign.get("pinned_commit")
    ):
        blockers.append(
            "pinned sample commit does not match the campaign pinned commit"
        )
    identity["campaign_evidence_digest"] = sha256_json(campaign)
    identity["workload_identity"] = _timing_free_workload_identity(campaign)
    identity["workload_identity_digest"] = sha256_json(
        identity["workload_identity"]
    )
    # Backwards-compatible name for consumers that used to compare a campaign
    # digest.  It is deliberately the timing-free identity, never the full
    # per-arm measurement record.
    identity["campaign_digest"] = identity["workload_identity_digest"]
    metrics["campaign"] = campaign

    teardown = observation.get("teardown") or {}
    if not isinstance(teardown, Mapping):
        blockers.append("teardown record is not an object")
        teardown = {}
    if teardown.get("completed") is not True:
        blockers.append("teardown did not complete")
    proxy_before = teardown.get("rustup_proxy_before_sha256")
    proxy_after = teardown.get("rustup_proxy_after_sha256")
    setting_before = teardown.get("rustup_setting_before_sha256")
    setting_after = teardown.get("rustup_setting_after_sha256")
    if not _is_sha256(proxy_before) or not _is_sha256(proxy_after):
        blockers.append("guest rustup proxy before/after identities are missing")
    elif proxy_before != proxy_after:
        blockers.append("guest rustup proxy was not restored to the original identity")
    if (
        _is_sha256(proxy_before)
        and _is_sha256(stock_proxy_sha)
        and proxy_before != stock_proxy_sha
    ):
        blockers.append(
            "guest rustup proxy was not restored to the original stock proxy identity"
        )
    if not _is_sha256(setting_before) or not _is_sha256(setting_after):
        blockers.append("guest rustup setting before/after identities are missing")
    elif setting_before != setting_after:
        blockers.append("guest rustup setting was not restored to the original identity")
    # Identity equality above is the rollback proof.  Optional flags, when
    # present, must agree rather than contradict it.
    if "rustup_proxy_restored" in teardown and teardown.get(
        "rustup_proxy_restored"
    ) is not True:
        blockers.append("teardown flag contradicts rustup proxy restoration")
    if "settings_restored" in teardown and teardown.get(
        "settings_restored"
    ) is not True:
        blockers.append("teardown flag contradicts settings restoration")
    metrics["teardown"] = {
        "completed": teardown.get("completed"),
        "rustup_proxy_before_sha256": proxy_before,
        "rustup_proxy_after_sha256": proxy_after,
        "rustup_setting_before_sha256": setting_before,
        "rustup_setting_after_sha256": setting_after,
        "rustup_proxy_restored": teardown.get("rustup_proxy_restored"),
        "settings_restored": teardown.get("settings_restored"),
    }

    native_stats = observation.get("native_stats")
    if native_stats is not None:
        if isinstance(native_stats, Mapping):
            metrics["native_stats"] = dict(native_stats)
        else:
            diagnostics.append("native statistics are malformed; diagnostic only")

    debug_matched = observation.get("debug_matched")
    metrics["debug_matched"] = debug_matched
    if debug_matched is False:
        diagnostics.append(
            "debug information differs between arms; diagnostic only, non-gating"
        )
    elif debug_matched is None:
        diagnostics.append(
            "debug information match was not recorded; diagnostic only, non-gating"
        )

    result["proven"] = bool(
        result["present"]
        and not blockers
        and not issues
        and growth_kb is not None
        and growth_kb >= 0
    )
    return result


def _values(
    present_arms: Sequence[str],
    arms: Mapping[str, Mapping[str, Any]],
    field: str,
) -> List[Any]:
    return [arms[arm]["identity"].get(field) for arm in present_arms]


def _metric_values(
    present_arms: Sequence[str],
    arms: Mapping[str, Mapping[str, Any]],
    path: Sequence[str],
) -> List[Any]:
    values: List[Any] = []
    for arm in present_arms:
        current: Any = arms[arm]
        for key in path:
            current = current.get(key) if isinstance(current, Mapping) else None
        values.append(current)
    return values


def _unequal(values: Sequence[Any]) -> bool:
    if len(values) < 2:
        return False
    first = values[0]
    return any(value != first for value in values[1:]) or any(
        value is None for value in values
    )


def evaluate_run(
    run_spec: Mapping[str, Any],
    arm_observations: Mapping[str, Optional[Mapping[str, Any]]],
) -> Dict[str, Any]:
    """Evaluate one approved scenario run across the three arms."""
    arms = {
        arm: evaluate_arm_observation(run_spec, arm, arm_observations.get(arm))
        for arm in ARMS
    }
    blockers: List[str] = []
    unknown: List[str] = []
    incomparable: List[str] = []
    diagnostics: List[str] = []

    present_arms: List[str] = []
    for arm in ARMS:
        evidence = arms[arm]
        if not evidence["present"]:
            unknown.append(f"missing {arm} observation")
            continue
        present_arms.append(arm)
        blockers.extend(f"{arm}: {reason}" for reason in evidence["blockers"])
        incomparable.extend(
            f"{arm}: {reason}" for reason in evidence["measurement_issues"]
        )
        diagnostics.extend(f"{arm}: {reason}" for reason in evidence["diagnostics"])

    instance_ids = [
        arms[arm]["identity"].get("guest_instance_id") for arm in present_arms
    ]
    instance_ids = [value for value in instance_ids if _is_nonempty(value)]
    if len(instance_ids) != len(set(instance_ids)):
        blockers.append(
            "arm guest instances are not isolated (duplicate instance identity)"
        )

    arch_values = _values(present_arms, arms, "arch")
    arch_equal = not _unequal(arch_values)

    # Architecture-independent identities gate every run.
    _hard_identity = (
        ("guest_base_sha256", "guest base snapshot identity"),
        ("rustc_version", "rustc 1.100 patch version"),
    )
    _comparable_identity = (
        ("sample_commit", "pinned sample commit"),
        ("dependency_graph_sha256", "dependency graph"),
        ("workload_id", "workload"),
        ("repo_sha256", "pinned repository identity"),
        ("clock_unix_ms", "pinned clock"),
        ("starting_bytes", "starting bytes"),
    )
    for field, label in _hard_identity:
        if _unequal(_values(present_arms, arms, field)):
            blockers.append(f"{label} differs across arms")
    for field, label in _comparable_identity:
        if _unequal(_values(present_arms, arms, field)):
            incomparable.append(f"{label} differs across arms")

    # Executable bytes are only one comparable domain when every arm reports
    # the same architecture.  Intentionally distinct architectures stay
    # separate and are never compared as one equal identity.
    if arch_equal:
        _arch_specific_identity = (
            ("rustc_sha256", "rustc binary hash"),
            ("release_installer_sha256", "resolved installer hash"),
            ("release_archive_sha256", "resolved archive hash"),
            ("release_payload_sha256", "resolved payload hash"),
            ("stock_cargo_sha256", "stock Cargo digest"),
            ("fork_cargo_sha256", "fork Cargo digest"),
            ("fork_executable_sha256", "fork executable digest"),
            ("fork_executable_arch", "fork executable architecture"),
            ("stock_proxy_sha256", "stock rustup proxy identity"),
            ("release_digest", "immutable release record"),
        )
        for field, label in _arch_specific_identity:
            if _unequal(_values(present_arms, arms, field)):
                blockers.append(f"{label} differs across arms")
    else:
        incomparable.append(
            "architecture differs across arms; executable bytes are not compared "
            "as one equal domain"
        )

    metric_comparable = (
        (("metrics", "pre_install_used_kb"), "actual pre-install df -kP used"),
        (("metrics", "disk", "cap_bytes"), "guest APFS cap"),
        (("metrics", "backing", "total_bytes"), "backing total bytes"),
        (("metrics", "backing", "contract"), "backing measurement contract"),
    )
    for path, label in metric_comparable:
        if _unequal(_metric_values(present_arms, arms, path)):
            incomparable.append(f"{label} differs across arms")

    workload_identities = _values(
        present_arms, arms, "workload_identity_digest"
    )
    if _unequal(workload_identities):
        incomparable.append(
            "scenario-specific ordered workload identity differs across arms"
        )

    stage_name_sets = {
        tuple(stage.get("name") for stage in arms[arm]["metrics"].get("stages") or [])
        for arm in present_arms
    }
    checkpoint_name_sets = {
        tuple(
            checkpoint.get("name")
            for checkpoint in arms[arm]["metrics"].get("checkpoints") or []
        )
        for arm in present_arms
    }
    if len(stage_name_sets) > 1:
        incomparable.append("ordered stage keys differ across arms")
    if len(checkpoint_name_sets) > 1:
        incomparable.append("ordered checkpoint keys differ across arms")

    positive = arms[ARM_POSITIVE]
    ferun = arms[ARM_FERUN]
    native = arms[ARM_NATIVE]
    positive_growth = positive["metrics"].get("physical_growth_kb")
    ferun_growth = ferun["metrics"].get("physical_growth_kb")
    native_growth = native["metrics"].get("physical_growth_kb")

    verdict = primary_ratio_verdict(positive_growth, ferun_growth)
    if (
        verdict["reason"] is not None
        and not verdict["comparable"]
        and ARM_POSITIVE in present_arms
        and ARM_FERUN in present_arms
    ):
        incomparable.append(verdict["reason"])

    if (
        ARM_NATIVE in present_arms
        and _is_int(native_growth)
        and _is_int(positive_growth)
        and positive_growth > 0
    ):
        diagnostics.append(
            "native growth "
            f"{native_growth} KiB vs positive {positive_growth} KiB "
            f"(informational ratio {native_growth / positive_growth:.3f})"
        )

    if blockers:
        status = _BLOCKED
    elif unknown:
        status = _UNKNOWN
    elif incomparable:
        status = _INCOMPARABLE
    elif not verdict["comparable"]:
        status = _UNKNOWN
    elif verdict["ok"]:
        status = _PASS
    else:
        status = _FAILED

    proven = bool(
        not blockers
        and not unknown
        and not incomparable
        and verdict["comparable"]
    )
    arch = (
        arch_values[0] if arch_values and not _unequal(arch_values) else "mixed"
    )
    release_digests = _values(present_arms, arms, "release_digest")
    release_digest = (
        release_digests[0]
        if release_digests and not _unequal(release_digests)
        else None
    )
    pinned_commits = _values(present_arms, arms, "sample_commit")
    dependency_graphs = _values(present_arms, arms, "dependency_graph_sha256")
    primary = {
        "arm": PRIMARY_ARM,
        "baseline_arm": BASELINE_ARM,
        "positive_growth_kb": positive_growth
        if _is_int(positive_growth)
        else None,
        "ferun_growth_kb": ferun_growth if _is_int(ferun_growth) else None,
        "native_growth_kb": native_growth if _is_int(native_growth) else None,
        "ratio": verdict["ratio"],
        "limit": PRIMARY_RATIO_LIMIT,
        "inequality": PRIMARY_INEQUALITY,
        "left": verdict["left"],
        "right": verdict["right"],
        "passed": status == _PASS,
        "comparable": verdict["comparable"],
        "threshold_ok": verdict["ok"] if verdict["comparable"] else None,
    }
    return {
        "scenario": run_spec["scenario"],
        "run": run_spec["id"],
        "environment": run_spec["environment"],
        "project": run_spec["project"],
        "workload": run_spec["workload"],
        "arch": arch,
        "pinned_commit": (
            pinned_commits[0]
            if pinned_commits and not _unequal(pinned_commits)
            else None
        ),
        "dependency_graph_sha256": (
            dependency_graphs[0]
            if dependency_graphs and not _unequal(dependency_graphs)
            else None
        ),
        "release_digest": release_digest,
        "rustc_identity_digest": sha256_json(
            {
                "arch": arch,
                "rustc_sha256": _values(present_arms, arms, "rustc_sha256")[0]
                if present_arms
                else None,
                "rustc_version": _values(present_arms, arms, "rustc_version")[0]
                if present_arms
                else None,
            }
        )
        if present_arms
        else None,
        "status": status,
        "proven": proven,
        "arms": arms,
        "primary": primary,
        "blockers": blockers,
        "unknown": unknown,
        "incomparable": incomparable,
        "diagnostics": diagnostics,
    }


def _worst_status(statuses: Iterable[str]) -> str:
    values = list(statuses)
    if not values:
        return _UNKNOWN
    return min(values, key=lambda value: _STATUS_SEVERITY.get(value, 99))


def evaluate_scenario(
    spec: Mapping[str, Any],
    observations_by_run: Mapping[str, Mapping[str, Optional[Mapping[str, Any]]]],
) -> Dict[str, Any]:
    """Evaluate one approved scenario; every run must pass for the scenario."""
    runs = [
        evaluate_run(
            {
                "scenario": spec["id"],
                "variant": spec["variant"],
                "id": run["id"],
                "environment": run["environment"],
                "project": run["project"],
                "workload": run["workload"],
            },
            observations_by_run.get(run["id"]) or {},
        )
        for run in scenario_runs(spec)
    ]
    _check_scenario_sequence(runs)
    return {
        "id": spec["id"],
        "variant": spec["variant"],
        "runs": runs,
        "status": _worst_status(run["status"] for run in runs),
        "proven": all(run["proven"] for run in runs),
        "primary_ratio_limit": PRIMARY_RATIO_LIMIT,
        "primary_inequality": PRIMARY_INEQUALITY,
    }


def _check_scenario_sequence(runs: Sequence[Dict[str, Any]]) -> None:
    """Cross-run check for the ordered nsh -> second-public scenario evidence.

    The secondary run already proves ordering internally.  This additionally
    requires its recorded nsh build to be the same nsh build as the scenario's
    local nsh run, so a scenario cannot splice two unrelated sequences.
    """
    nsh_run = next((run for run in runs if run["workload"] == "nsh-five-worktree"), None)
    secondary_run = next(
        (run for run in runs if run["workload"] == "secondary-public"), None
    )
    if nsh_run is None or secondary_run is None:
        return
    for arm in ARMS:
        prior = nsh_run["arms"][arm]
        secondary = secondary_run["arms"][arm]
        if not (prior["present"] and secondary["present"]):
            continue
        first_id, second_id = prior["identity"], secondary["identity"]
        volume = first_id.get("disk_volume_id")
        root = first_id.get("root_directory_id")
        if not _is_nonempty(volume) or volume != second_id.get("disk_volume_id"):
            secondary_run["blockers"].append(f"{arm}: secondary run is not on the prior nsh measured volume")
        if (
            not _native_directory_on_device(root, first_id.get("disk_device"))
            or not _native_directory_on_device(second_id.get("root_directory_id"), second_id.get("disk_device"))
            or root != second_id.get("root_directory_id")
        ):
            secondary_run["blockers"].append(f"{arm}: secondary run is not on the prior nsh live root directory")
        if secondary_run["blockers"]:
            secondary_run["status"] = _BLOCKED
            secondary_run["proven"] = False
            secondary_run["primary"]["passed"] = False

        nsh_campaign = prior["metrics"].get("campaign") or {}
        secondary_campaign = secondary["metrics"].get("campaign") or {}
        nsh_sequence = nsh_campaign.get("build_sequence") or []
        secondary_sequence = secondary_campaign.get("build_sequence") or []
        if not nsh_sequence or len(secondary_sequence) < 2:
            continue
        if nsh_sequence[0] != secondary_sequence[0]:
            reason = (
                f"{arm}: ordered secondary sequence does not contain the same "
                "nsh build as the local nsh run"
            )
            if reason not in secondary_run["incomparable"]:
                secondary_run["incomparable"].append(reason)
            secondary_run["status"] = _worst_status(
                [secondary_run["status"], _INCOMPARABLE]
            )
            secondary_run["proven"] = False
            secondary_run["primary"]["passed"] = False


def _group_observations(
    observations: Iterable[Mapping[str, Any]],
) -> Tuple[
    Dict[str, Dict[str, Dict[str, Mapping[str, Any]]]], List[str], List[str]
]:
    grouped: Dict[str, Dict[str, Dict[str, Mapping[str, Any]]]] = {
        spec["id"]: {run["id"]: {} for run in scenario_runs(spec)}
        for spec in SCENARIOS
    }
    unexpected: List[str] = []
    duplicates: List[str] = []
    for observation in observations:
        if not isinstance(observation, Mapping):
            unexpected.append("observation is not an object")
            continue
        scenario_id = observation.get("scenario")
        spec = next(
            (candidate for candidate in SCENARIOS if candidate["id"] == scenario_id),
            None,
        )
        if spec is None:
            unexpected.append(f"unknown scenario {scenario_id!r}")
            continue
        run_id = observation.get("run")
        run_spec = next(
            (run for run in scenario_runs(spec) if run["id"] == run_id), None
        )
        if run_spec is None:
            unexpected.append(
                f"unexpected run {run_id!r} for scenario {scenario_id!r}"
            )
            continue
        arm = observation.get("arm")
        if arm not in ARMS:
            unexpected.append(f"unknown arm {arm!r} in run {scenario_id}/{run_id}")
            continue
        if observation.get("environment") != run_spec["environment"]:
            unexpected.append(
                f"environment {observation.get('environment')!r} does not match "
                f"approved run {scenario_id}/{run_id}"
            )
            continue
        if observation.get("project") != run_spec["project"]:
            unexpected.append(
                f"project {observation.get('project')!r} does not match approved "
                f"run {scenario_id}/{run_id}"
            )
            continue
        target = grouped[scenario_id][run_id]
        if arm in target:
            duplicates.append(f"duplicate observation for {scenario_id}/{run_id}/{arm}")
            continue
        target[arm] = observation
    return grouped, unexpected, duplicates


def _nsh_build_identity(run: Mapping[str, Any]) -> Optional[Tuple[str, str]]:
    """Return the one valid nsh repository/commit identity recorded by the run.

    A comparable run's present arms must record the same ``nsh`` build sequence
    entry.  Runs whose arms disagree have no single identity here and are left
    to the per-run campaign comparison, which already makes them incomparable.
    """
    identities = set()
    for arm in ARMS:
        campaign = run["arms"][arm]["metrics"].get("campaign") or {}
        sequence = campaign.get("build_sequence") or []
        item = next(
            (
                candidate
                for candidate in sequence
                if isinstance(candidate, Mapping)
                and candidate.get("project") == NSH_PROJECT
            ),
            None,
        )
        if item is None:
            continue
        repo = item.get("repo_sha256")
        commit = item.get("commit")
        if _is_sha256(repo) and _is_commit_id(commit):
            identities.add((str(repo), str(commit)))
    if len(identities) != 1:
        return None
    return next(iter(identities))


def _check_project_identity(scenarios: List[Dict[str, Any]]) -> None:
    """Shared pins keep one identity per campaign.

    The hosted medium project appears in scenarios 1 and 2 and must stay one
    pinned sample there.  The local nsh project is also one fixed
    repository/commit across the three local scenario records because the
    approved brief runs longbridge/nsh at a fixed commit for every local
    situation.  The hosted medium sample is an independent pin and is never
    forced equal to nsh.  A different commit, graph, repository, or build
    identity would silently turn the parity campaign into unrelated builds.
    """
    by_project: Dict[str, List[Dict[str, Any]]] = {}
    for scenario in scenarios:
        for run in scenario["runs"]:
            if run["project"] not in SHARED_PINNED_PROJECTS:
                continue
            by_project.setdefault(str(run["project"]), []).append(run)
    for project, runs in by_project.items():
        evidenced = [
            run
            for run in runs
            if run.get("pinned_commit")
            and run.get("dependency_graph_sha256")
            and run["status"] != _BLOCKED
        ]
        if len(evidenced) < 2:
            continue
        commit_mismatch = len(
            {run["pinned_commit"] for run in evidenced}
        ) > 1
        graph_mismatch = len(
            {run["dependency_graph_sha256"] for run in evidenced}
        ) > 1
        if not commit_mismatch and not graph_mismatch:
            continue
        for run in evidenced:
            reason = (
                f"project {project!r} is pinned to multiple commits/graphs "
                "across scenario runs"
            )
            if reason not in run["incomparable"]:
                run["incomparable"].append(reason)
            run["status"] = _worst_status([run["status"], _INCOMPARABLE])
            run["proven"] = False
            run["primary"]["passed"] = False

    # nsh is shared by its ordered build-sequence repository/commit rather than
    # the run's top-level pinned_commit: in scenario 3 the pinned project is the
    # distinct second public repository.
    nsh_records: List[Tuple[Dict[str, Any], Tuple[str, str]]] = []
    for scenario in scenarios:
        for run in scenario["runs"]:
            if (
                run["project"] != NSH_PROJECT
                or run["environment"] != "local"
                or run["status"] == _BLOCKED
            ):
                continue
            identity = _nsh_build_identity(run)
            if identity is not None:
                nsh_records.append((run, identity))
    if len(nsh_records) >= 2 and len(
        {identity for _, identity in nsh_records}
    ) > 1:
        for run, _ in nsh_records:
            reason = (
                "nsh repository/commit is not one fixed pin across local "
                "scenario runs"
            )
            if reason not in run["incomparable"]:
                run["incomparable"].append(reason)
            run["status"] = _worst_status([run["status"], _INCOMPARABLE])
            run["proven"] = False
            run["primary"]["passed"] = False

    for scenario in scenarios:
        scenario["status"] = _worst_status(
            run["status"] for run in scenario["runs"]
        )
        scenario["proven"] = all(run["proven"] for run in scenario["runs"])


def _apply_arch_domains(scenarios: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    domains: Dict[str, List[Dict[str, Any]]] = {}
    for scenario in scenarios:
        for run in scenario["runs"]:
            domains.setdefault(str(run.get("arch") or "unknown"), []).append(run)
    summaries: List[Dict[str, Any]] = []
    for arch, runs in sorted(domains.items()):
        # A blocked run is not part of a comparable campaign; it must not
        # poison otherwise comparable sibling runs in the same domain.
        evidenced_runs = [
            run
            for run in runs
            if run.get("release_digest") is not None
            and run.get("rustc_identity_digest") is not None
            and run["status"] != _BLOCKED
        ]
        release_digests = sorted(
            {run["release_digest"] for run in evidenced_runs}
        )
        rustc_digests = sorted(
            {run["rustc_identity_digest"] for run in evidenced_runs}
        )
        incomplete = any(
            run.get("release_digest") is None
            or run.get("rustc_identity_digest") is None
            for run in runs
            if run["status"] != _BLOCKED
        )
        consistent = (
            len(release_digests) <= 1
            and len(rustc_digests) <= 1
            and not incomplete
        )
        # Only fully evidenced runs can be downgraded.  Missing/unknown
        # evidence stays unknown rather than being called incomparable.
        if len(evidenced_runs) > 1 and not consistent:
            for run in evidenced_runs:
                if run["status"] != _BLOCKED:
                    run["incomparable"].append(
                        f"same architecture domain {arch!r} has inconsistent "
                        "release/rustc identity; separate comparable runs are required"
                    )
                    run["status"] = _worst_status([run["status"], _INCOMPARABLE])
                    run["proven"] = False
                    run["primary"]["passed"] = False
        summaries.append(
            {
                "arch": arch,
                "runs": [f"{run['scenario']}/{run['run']}" for run in runs],
                "release_digests": release_digests,
                "rustc_identity_digests": rustc_digests,
                "consistent": consistent,
            }
        )
    for scenario in scenarios:
        scenario["status"] = _worst_status(
            run["status"] for run in scenario["runs"]
        )
        scenario["proven"] = all(run["proven"] for run in scenario["runs"])
    return summaries


def build_parity_report(
    observations: Iterable[Mapping[str, Any]],
    *,
    run_id: Optional[str] = None,
    generated_unix_ms: Optional[int] = None,
) -> Dict[str, Any]:
    """Build the strict JSON evidence object from recorded observations."""
    grouped, unexpected, duplicates = _group_observations(observations)
    scenarios = [
        evaluate_scenario(spec, grouped[spec["id"]]) for spec in SCENARIOS
    ]
    _check_project_identity(scenarios)
    arch_domains = _apply_arch_domains(scenarios)
    status = _worst_status(scenario["status"] for scenario in scenarios)
    if unexpected or duplicates:
        status = _worst_status([status, _INCOMPARABLE])
    diagnostics: List[str] = []
    for scenario in scenarios:
        for run in scenario["runs"]:
            for item in run["diagnostics"]:
                diagnostics.append(f"{scenario['id']}/{run['run']}: {item}")
    if len(arch_domains) > 1:
        diagnostics.append(
            "multiple architecture domains are present; executable bytes are "
            "compared only within the same architecture domain"
        )
    report: Dict[str, Any] = {
        "schema": PARITY_SCHEMA,
        "generated_at": utc_now_iso(),
        "generated_unix_ms": (
            generated_unix_ms if _is_int(generated_unix_ms) else now_unix_ms()
        ),
        "run_id": run_id,
        "status": status,
        "proven": bool(
            all(scenario["proven"] for scenario in scenarios)
            and not unexpected
            and not duplicates
        ),
        "primary_arm": PRIMARY_ARM,
        "baseline_arm": BASELINE_ARM,
        "primary_ratio_limit": PRIMARY_RATIO_LIMIT,
        "primary_inequality": PRIMARY_INEQUALITY,
        "min_headroom_bytes": MIN_HEADROOM_BYTES,
        "min_backing_samples": MIN_BACKING_SAMPLES,
        "pinned_toolchain": PINNED_TOOLCHAIN,
        "pinned_toolchain_channel": PINNED_TOOLCHAIN_CHANNEL,
        "scenarios": scenarios,
        "arch_domains": arch_domains,
        "unexpected_observations": unexpected,
        "duplicate_observations": duplicates,
        "diagnostics": diagnostics,
        "scope": {
            "executes": False,
            "creates_vm_or_snapshot": False,
            "runs_installer_or_network": False,
            "applies_or_seeds": False,
            "publishes": False,
            "validates_recorded_evidence_only": True,
        },
        "note": (
            "Strict parity accounting only. A missing/invalid/non-positive "
            "positive baseline, an unproven guest/disk/toolchain/pin/release/"
            "guard/teardown gate, or a stopped/failed guard is never a pass."
        ),
    }
    report["report_sha256"] = sha256_json(
        {key: value for key, value in report.items() if key != "report_sha256"}
    )
    return report


def _growth_label(value: Any) -> str:
    return f"{value} KiB" if _is_int(value) else "unknown"


def render_parity_markdown(report: Mapping[str, Any]) -> str:
    """Render an economical human summary alongside the JSON evidence."""
    lines: List[str] = []
    lines.append("# Ferun parity experiment evidence\n")
    lines.append(f"- Status: **{report.get('status')}**")
    lines.append(f"- Evidence proven: **{report.get('proven')}**")
    lines.append(
        f"- Decision: `{report.get('primary_inequality')}` "
        "(integer; ratio display only)"
    )
    lines.append(
        f"- Backing headroom floor: {human_bytes(report.get('min_headroom_bytes'))} "
        f"in at least {report.get('min_backing_samples')} samples"
    )
    lines.append(
        f"- Pinned toolchain: `{report.get('pinned_toolchain_channel')} "
        f"{report.get('pinned_toolchain')}`"
    )
    if report.get("run_id") is not None:
        lines.append(f"- Run: `{report.get('run_id')}`")
    lines.append(f"- Evidence digest: `{report.get('report_sha256')}`")
    lines.append("")
    lines.append("## Scenario runs\n")
    lines.append(
        "| Scenario | Run | Environment | Project | Status | Positive growth | "
        "Ferun growth | Ratio (display) | Native growth | Arch |"
    )
    lines.append("|---|---|---|---|---|---:|---:|---:|---:|---|")
    for scenario in report.get("scenarios") or []:
        for run in scenario.get("runs") or []:
            primary = run.get("primary") or {}
            ratio = primary.get("ratio")
            ratio_text = f"{ratio:.3f}" if isinstance(ratio, (int, float)) else "n/a"
            lines.append(
                f"| `{scenario.get('id')}` | `{run.get('run')}` | "
                f"`{run.get('environment')}` | `{run.get('project')}` | "
                f"**{run.get('status')}** | "
                f"{_growth_label(primary.get('positive_growth_kb'))} | "
                f"{_growth_label(primary.get('ferun_growth_kb'))} | "
                f"{ratio_text} | "
                f"{_growth_label(primary.get('native_growth_kb'))} | "
                f"`{run.get('arch')}` |"
            )
    lines.append("")
    lines.append("## Primary decisions\n")
    for scenario in report.get("scenarios") or []:
        for run in scenario.get("runs") or []:
            primary = run.get("primary") or {}
            lines.append(
                f"- `{scenario.get('id')}` / `{run.get('run')}`: "
                f"`{primary.get('left')} <= {primary.get('right')}` -> "
                f"**{run.get('status')}**"
            )
    lines.append("")
    for key, title in (
        ("blockers", "Blocked gates"),
        ("incomparable", "Incomparable evidence"),
        ("unknown", "Unknown / unproven evidence"),
    ):
        entries = []
        for scenario in report.get("scenarios") or []:
            for run in scenario.get("runs") or []:
                entries.extend(
                    f"{scenario.get('id')}/{run.get('run')}: {item}"
                    for item in run.get(key) or []
                )
        lines.append(f"## {title}\n")
        if not entries:
            lines.append("None.\n")
        else:
            for item in entries[:100]:
                lines.append(f"- {item}")
            lines.append("")
    diagnostic_entries: List[str] = list(report.get("diagnostics") or [])
    lines.append("## Diagnostics (non-gating)\n")
    if not diagnostic_entries:
        lines.append("None.\n")
    else:
        for item in diagnostic_entries[:100]:
            lines.append(f"- {item}")
        lines.append("")
    lines.append("## Scope\n")
    lines.append(
        "This evidence object validates recorded observations only. It does not "
        "create VMs or snapshots, execute an installer over the network, apply "
        "or seed a project, run Cargo, or publish results."
    )
    lines.append("")
    return "\n".join(lines) + "\n"


def write_parity_outputs(root: os.PathLike, report: Mapping[str, Any]) -> Dict[str, str]:
    """Write ``parity.json`` and ``parity.md`` under root."""
    base = Path(root)
    base.mkdir(parents=True, exist_ok=True)
    json_path = base / PARITY_JSON_NAME
    markdown_path = base / PARITY_MARKDOWN_NAME
    write_json(json_path, report)
    markdown_path.write_text(render_parity_markdown(report), encoding="utf-8")
    return {"json": str(json_path), "markdown": str(markdown_path)}
