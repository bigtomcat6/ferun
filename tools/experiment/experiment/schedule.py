"""Deterministic operation schedule shared by both arms and all repeats.

The schedule is generated once during preparation, stored as JSON, and
replayed byte-for-byte by Arm A and Arm B.  No PRNG state is shared at run
time; every decision comes from this file.

There are 20 logical operations in one cycle.  A 60-iteration profile runs
three cycles with deterministic worktree/file rotations; a 20-iteration
profile runs one cycle.  Both contain every required operation family:

edit, check, test, revert (source and history and lock), build, history,
cargo update -p, release, clean -p, and a three-worktree parallel check.

The separate hosted xcode-27 smoke uses a fixed 10-step subset of one cycle
(see :func:`generate_smoke_schedule`); it is not a formal iteration count.
"""

from __future__ import annotations

from typing import Dict, List, Optional

from . import SCHEDULE_SCHEMA
from .repos import PinSet
from .util import now_unix_ms, sha256_json

CYCLE_LENGTH = 20
SMOKE_ITERATIONS = 10
# A fixed subset of the canonical cycle.  It keeps the source edit/check/test/
# revert/build families, a second worktree, a history switch plus its restore,
# and two build steps.  It deliberately omits dependency update, release,
# clean -p, and the parallel-check tail.
SMOKE_SOURCE_STEPS = (1, 3, 4, 5, 6, 7, 8, 9, 11, 12)
STABLE_UPDATE_KEYS = ("available", "package", "current", "precise", "spec", "command", "reason")


class ScheduleError(RuntimeError):
    pass


def _file_for(pins: PinSet, worktree_index: int, cycle: int) -> str:
    files = list(pins.edit_files)
    return files[(worktree_index + cycle) % len(files)]


def _step(
    index: int,
    kind: str,
    worktree: int,
    *,
    description: str,
    package: Optional[str] = None,
    file: Optional[str] = None,
    target_worktree: Optional[int] = None,
    history_commit: Optional[int] = None,
    concurrent_dedupe: bool = False,
    update: Optional[dict] = None,
    subcommands: Optional[List[dict]] = None,
) -> dict:
    step = {
        "index": index,
        "kind": kind,
        "worktree": worktree,
        "description": description,
        "package": package,
        "file": file,
        "target_worktree": target_worktree,
        "history_commit": history_commit,
        "concurrent_dedupe": bool(concurrent_dedupe),
        "subcommands": subcommands or [],
    }
    if update is not None:
        step["update"] = update
    return step


def _cycle(pins: PinSet, cycle: int, base_index: int, update_plans: Dict[int, dict]) -> List[dict]:
    def wt(offset: int) -> int:
        return (base_index + offset) % 5

    def file(offset: int) -> str:
        return _file_for(pins, (base_index + offset) % 5, cycle)

    steps: List[dict] = []
    n = base_index
    steps.append(_step(n + 1, "edit", wt(0), description="edit primary crate", file=file(0)))
    steps.append(_step(n + 2, "check", wt(0), description="check after edit"))
    steps.append(_step(n + 3, "test", wt(0), description="run crate tests after edit"))
    steps.append(_step(n + 4, "revert", wt(0), description="revert source edit", file=file(0)))
    steps.append(
        _step(
            n + 5,
            "build",
            wt(0),
            description="incremental build after revert",
            concurrent_dedupe=True,
        )
    )
    steps.append(_step(n + 6, "edit", wt(1), description="edit second worktree", file=file(1)))
    steps.append(
        _step(
            n + 7,
            "check",
            wt(1),
            description="check concurrent worktree",
            concurrent_dedupe=True,
        )
    )
    steps.append(_step(n + 8, "revert", wt(1), description="revert second worktree edit", file=file(1)))
    steps.append(
        _step(
            n + 9,
            "history",
            wt(2),
            description="switch pinned worktree to next historical commit",
            history_commit=1,
            target_worktree=wt(2),
        )
    )
    steps.append(
        _step(
            n + 10,
            "check",
            wt(2),
            description="check historical commit",
            concurrent_dedupe=True,
        )
    )
    steps.append(
        _step(
            n + 11,
            "revert_history",
            wt(2),
            description="restore pinned base commit",
            history_commit=0,
            target_worktree=wt(2),
        )
    )
    steps.append(
        _step(
            n + 12,
            "build",
            wt(1),
            description="incremental build second worktree",
            concurrent_dedupe=True,
        )
    )
    steps.append(_step(n + 13, "edit", wt(3), description="edit third worktree", file=file(2)))
    steps.append(
        _step(
            n + 14,
            "check",
            wt(3),
            description="check third worktree",
            concurrent_dedupe=True,
        )
    )
    steps.append(_step(n + 15, "revert", wt(3), description="revert third worktree edit", file=file(2)))
    update = update_plans.get(wt(4)) or {"available": False, "reason": "not resolved"}
    steps.append(
        _step(
            n + 16,
            "update",
            wt(4),
            description="deterministic cargo update -p",
            update=update,
        )
    )
    steps.append(
        _step(
            n + 17,
            "check",
            wt(4),
            description="check after dependency update",
            concurrent_dedupe=True,
        )
    )
    steps.append(
        _step(
            n + 18,
            "revert_update",
            wt(4),
            description="restore Cargo.lock after update",
        )
    )
    steps.append(
        _step(
            n + 19,
            "release",
            wt(2),
            description="release build",
            concurrent_dedupe=True,
        )
    )
    steps.append(
        _step(
            n + 20,
            "clean_parallel",
            wt(4),
            description="cargo clean -p followed by three parallel checks",
            target_worktree=wt(0),
            subcommands=[
                {"kind": "clean_p", "worktree": wt(4)},
                {
                    "kind": "parallel_check",
                    "worktrees": [wt(0), wt(1), wt(2)],
                },
            ],
        )
    )
    return steps


def _stable_update_plan(step: dict, update_plans: Dict[int, dict]) -> None:
    # Rotation changes the physical worktree; use that worktree's resolved
    # plan rather than the pre-rotation cycle index.
    plan = update_plans.get(int(step["worktree"]), {})
    step["update"] = {key: plan.get(key) for key in STABLE_UPDATE_KEYS}


def _apply_seed_rotation(
    all_steps: List[dict],
    *,
    seed: int,
    update_plans: Dict[int, dict],
) -> None:
    # Seed rotates cycle-to-cycle worktree assignment while keeping the same
    # operation sequence.  The seed is recorded for auditability; no values
    # here depend on Python's random implementation.
    rotation = seed % 5
    for step in all_steps:
        if step.get("worktree") is not None:
            step["worktree"] = (step["worktree"] + rotation) % 5
        if step.get("target_worktree") is not None:
            step["target_worktree"] = (step["target_worktree"] + rotation) % 5
        for sub in step.get("subcommands") or []:
            if "worktree" in sub:
                sub["worktree"] = (sub["worktree"] + rotation) % 5
            if "worktrees" in sub:
                sub["worktrees"] = [(w + rotation) % 5 for w in sub["worktrees"]]
        if step.get("kind") == "history":
            step["history_commit"] = (int(step["worktree"]) + 1) % 5
        elif step.get("kind") == "revert_history":
            step["history_commit"] = int(step["worktree"])
        elif step.get("history_commit") is not None:
            step["history_commit"] = int(step["history_commit"])
        if step.get("kind") == "update":
            _stable_update_plan(step, update_plans)


def _overlap_control(all_steps: List[dict]) -> Optional[dict]:
    """Reserve one ordinary Cargo/dedupe overlap outside kill retries.

    A check step is intentionally chosen: it is not a build-kill candidate and
    therefore remains a genuine, non-faulted scheduled control even when every
    build-kill retry is consumed.  The same step is excluded from the dedupe
    kill candidate list below.
    """
    concurrent = [
        step
        for step in all_steps
        if step.get("concurrent_dedupe") and step["kind"] == "check"
    ]
    if not concurrent:
        return None
    step = concurrent[-1]
    return {
        "step": int(step["index"]),
        "kind": step["kind"],
        "worktree": step.get("worktree"),
    }


def _fault_config(all_steps: List[dict], *, label: str) -> dict:
    # Both arms must attempt kills at the same schedule positions.  Dedupe
    # candidates are concurrent-dedupe steps; build candidates are actual
    # builds.  The runner retries later candidates until the required count is
    # reached, so a fast process that already exited is never counted.  One
    # check step is reserved as a normal (non-kill) overlap control so fault
    # retries can never consume the scheduled Cargo/dedupe-overlap proof.
    overlap_control = _overlap_control(all_steps)
    reserved = overlap_control["step"] if overlap_control else None
    dedupe_candidates = [
        s["index"]
        for s in all_steps
        if s.get("concurrent_dedupe")
        and s["kind"] in ("check", "build", "release")
        and s["index"] != reserved
    ][:8]
    build_candidates = [
        s["index"] for s in all_steps if s["kind"] in ("build", "release")
    ][:8]
    if len(dedupe_candidates) < 2:
        raise ScheduleError(f"{label} schedule needs at least two dedupe-kill candidates")
    if not build_candidates:
        raise ScheduleError(f"{label} schedule needs a build-kill candidate")
    return {
        "overlap_control": overlap_control,
        "dedupe_kills": {
            "required": 2,
            # The staged clone itself is the post-mutation checkpoint.  Once
            # its identity/content has been captured there is no need to wait
            # before the kill; a delay only lets the transaction commit and
            # turns a real checkpoint into ``checkpoint-lost``.
            "delay_ms": 0,
            "candidates": [
                {"step": idx, "delay_ms": 0, "activity_timeout_s": 30}
                for idx in dedupe_candidates
            ],
        },
        "build_kills": {
            "required": 1,
            "attempts": 3,
            "delay_ms": 0,
            "candidates": [
                {"step": idx, "delay_ms": 0, "activity_timeout_s": 30}
                for idx in build_candidates
            ],
        },
    }


def _finish_schedule(
    all_steps: List[dict],
    *,
    seed: int,
    iterations: int,
    repeats: int,
    pins: PinSet,
) -> dict:
    # Only the stable, behaviour-relevant parts of an update plan belong in
    # the schedule.  Probe attempts, stderr tails and lockfile hashes are
    # preparation evidence, not reproducible schedule inputs.
    for step in all_steps:
        if "update" in step and isinstance(step["update"], dict):
            step["update"] = {
                key: step["update"].get(key) for key in STABLE_UPDATE_KEYS
            }
    schedule = {
        "schema": SCHEDULE_SCHEMA,
        "generated_unix_ms": now_unix_ms(),
        "seed": seed,
        "iterations": iterations,
        "repeats": repeats,
        "cycle_length": CYCLE_LENGTH,
        "pin_repo": pins.name,
        "steps": all_steps,
        "faults": _fault_config(all_steps, label="formal"),
    }
    schedule["schedule_sha256"] = sha256_json(
        {k: v for k, v in schedule.items() if k not in ("schedule_sha256", "generated_unix_ms")}
    )
    return schedule


def _not_certified_fault_config() -> dict:
    """Fault cells explicitly not part of the short smoke's acceptance.

    The 10-step smoke cannot certify the formal minimum across the full
    cycle.  The arm and report code honour ``certified: false`` by not
    attempting kills and by labelling the fault cells as not-certified rather
    than failed or ok.  The formal schedule's own fault configuration is
    untouched.
    """
    return {
        "certified": False,
        "not_certified": [
            "two verified dedupe checkpoint kills",
            "one verified build checkpoint kill",
        ],
        "reason": (
            "the separate 10-step xcode-27 smoke does not attempt or certify "
            "the formal fault minimum; the formal 20/60-step matrix retains "
            "that requirement"
        ),
        "dedupe_kills": {
            "required": 0,
            "delay_ms": 0,
            "candidates": [],
        },
        "build_kills": {
            "required": 0,
            "attempts": 0,
            "delay_ms": 0,
            "candidates": [],
        },
    }


def generate_schedule(
    pins: PinSet,
    *,
    seed: int,
    iterations: int,
    repeats: int,
    update_plans: Dict[int, dict],
) -> dict:
    if iterations not in (20, 60):
        raise ScheduleError("iterations must be 20 or 60 for the approved matrix")
    if iterations % CYCLE_LENGTH:
        raise ScheduleError("iterations must be a multiple of the 20-operation cycle")
    if repeats < 1:
        raise ScheduleError("repeats must be >= 1")
    cycles = iterations // CYCLE_LENGTH
    all_steps: List[dict] = []
    offset = 0
    for cycle in range(cycles):
        all_steps.extend(_cycle(pins, cycle, offset, update_plans))
        offset += CYCLE_LENGTH
    _apply_seed_rotation(all_steps, seed=seed, update_plans=update_plans)
    return _finish_schedule(
        all_steps,
        seed=seed,
        iterations=iterations,
        repeats=repeats,
        pins=pins,
    )


def generate_smoke_schedule(
    pins: PinSet,
    *,
    seed: int,
    update_plans: Optional[Dict[int, dict]] = None,
) -> dict:
    """A separate, non-formal 10-step subset of the canonical 20-step cycle.

    The subset keeps source edit/test/revert, two incremental builds, a second
    worktree edit/check/revert, and a pinned-history switch plus restore.  It
    never counts as a formal matrix shard and does not exercise the dependency
    update, release, clean -p, or three-worktree parallel-check operations.
    Fault injection is deliberately not attempted: the smoke cannot certify
    the formal two-dedupe-kill and one-build-kill minimum across a full cycle,
    so those cells are labelled not-certified instead of reported as ok. The
    formal schedule's fault requirements and candidates are untouched.
    """
    if not isinstance(seed, int) or isinstance(seed, bool) or seed < 0:
        raise ScheduleError("smoke seed must be a non-negative integer")
    cycle = _cycle(pins, 0, 0, update_plans or {})
    by_index = {step["index"]: step for step in cycle}
    all_steps = [dict(by_index[index]) for index in SMOKE_SOURCE_STEPS]
    if len(all_steps) != SMOKE_ITERATIONS:
        raise ScheduleError("canonical cycle does not contain the smoke subset")
    uncovered = sorted(
        {step["kind"] for step in cycle} - {step["kind"] for step in all_steps}
    )
    # Keep canonical operation identity, but number the smoke execution 1..10 so
    # a short report cannot be mistaken for a 20-step cycle with gaps.
    for smoke_index, step in enumerate(all_steps, start=1):
        step["smoke_source_index"] = step["index"]
        step["index"] = smoke_index
    selected_indices = [step["smoke_source_index"] for step in all_steps]
    _apply_seed_rotation(all_steps, seed=seed, update_plans=update_plans or {})
    schedule = _finish_schedule(
        all_steps,
        seed=seed,
        iterations=SMOKE_ITERATIONS,
        repeats=1,
        pins=pins,
    )
    schedule["faults"] = _not_certified_fault_config()
    schedule["profile"] = "smoke"
    schedule["smoke_subset"] = {
        "source_cycle_length": CYCLE_LENGTH,
        "selected_step_indices": selected_indices,
        "uncovered_operation_kinds": uncovered,
        "note": (
            "A verified 10-step subset of the canonical 20-step cycle on the "
            "real pinned sample; a separate hosted-runner smoke, not a "
            "formal shard."
        ),
    }
    schedule["schedule_sha256"] = sha256_json(
        {k: v for k, v in schedule.items() if k not in ("schedule_sha256", "generated_unix_ms")}
    )
    return schedule


def save_schedule(schedule: dict, path) -> None:
    from .util import write_json

    write_json(path, schedule)


def load_schedule(path) -> dict:
    from .util import read_json

    schedule = read_json(path)
    if not schedule or schedule.get("schema") != SCHEDULE_SCHEMA:
        raise ScheduleError(f"invalid schedule at {path}")
    copy = dict(schedule)
    recorded = copy.pop("schedule_sha256", None)
    copy.pop("generated_unix_ms", None)
    actual = sha256_json(copy)
    if recorded and recorded != actual:
        raise ScheduleError(
            f"schedule hash mismatch: recorded {recorded}, actual {actual}"
        )
    return schedule
