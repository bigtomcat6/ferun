"""Experiment preparation, Arm A/B execution, maintenance, and fault injection."""

from __future__ import annotations

import contextlib
import os
import platform
import re
import signal
import stat
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from . import EXPERIMENT_SCHEMA
from .audit import validate_audit
from .cargo import (
    CargoRunner,
    cargo_evidence_problem,
    cargo_fingerprint_root,
    cargo_step_invocations,
)
from .ferun_cli import (
    FerunRunner,
    apply_capability,
    read_audit_slice,
    verify_staged_checkpoint,
)
from .fixture_protocol import capture_fixture_toolchain, verify_legacy_initial_locks
from .invocation_evidence import InvocationEvidence
from .linux_dedupe_fault import (
    LinuxDedupeFaultError,
    load_plan,
    run_linux_dedupe_fault,
)
from .linux_dedupe_recovery import (
    LinuxLockMonitor,
    audit_summary,
    canonical_plan_pairs,
    expected_fixture_locks,
    fault_evidence_paths,
    fixture_volume_root,
    linux_dedupe_credit,
    linux_witness_landed,
    ptrace_gate,
    reacquire_locks,
    write_plan_document,
)
from .process import ProcessRegistry, RootBarrier, confirmed_interruption, overlapping_window
from .materialize import (
    compare_structural,
    disk_usage,
    remove_tree,
    snapshot_tree,
    structural_manifest,
    tree_usage,
)
from .repos import PinSet, clone_and_worktrees, git, load_pins, resolve_update_plan
from .schedule import (
    SMOKE_ITERATIONS,
    generate_schedule,
    generate_smoke_schedule,
    load_schedule,
    save_schedule,
)
from .spec import capture_spec
from .util import (
    append_jsonl,
    now_unix_ms,
    read_json,
    sha256_file,
    tail_text,
    utc_now_iso,
    write_json,
)


class ExperimentError(RuntimeError):
    pass


def log(message: str) -> None:
    print(f"[experiment] {message}", flush=True)


def arm_order_for(seed: int, repeat: int) -> List[str]:
    """Deterministic, seed-derived A/B order that alternates by repeat."""
    if (int(seed) + int(repeat)) % 2 == 0:
        return ["a", "b"]
    return ["b", "a"]


def edit_marker(seed: int, step_index: int) -> str:
    """Byte-identical source-edit marker for both arms."""
    return f"\n// ferun-experiment {seed} step {step_index}\n"


def dedupe_fault_capability(
    system: Optional[str] = None,
    mode: Optional[str] = None,
) -> Dict[str, Any]:
    """Whether the platform exposes an attributable checkpoint for a clone kill."""
    name = system or platform.system()
    if mode == "local":
        return {
            "status": "supported",
            "supported": True,
            "system": name,
            "method": "local-test-double",
            "reason": (
                "local mode uses the generated test double, which exposes a "
                "staging/audit checkpoint; this is not formal backend evidence"
            ),
        }
    if name == "Linux":
        return {
            "status": "supported",
            "supported": True,
            "system": name,
            "method": "linux-fideduperange-ptrace",
            "reason": (
                "an unprivileged own-child PTRACE_SYSCALL/GET_SYSCALL_INFO "
                "witness observes the later FIDEDUPERANGE entry and SIGKILL/reap; "
                "ptrace EPERM/EACCES/ENOSYS is a blocked gate, never retried or elevated"
            ),
        }
    if name != "Darwin":
        return {
            "status": "blocked",
            "supported": False,
            "system": name,
            "reason": (
                f"{name} has no externally attributable clone staging checkpoint in "
                "this harness; the dedupe-kill cell is blocked"
            ),
        }
    return {
        "status": "supported",
        "supported": True,
        "system": name,
        "method": "apfs-staged-clone",
        "reason": "APFS owner records can expose a post-clone, pre-commit checkpoint",
    }


def _fault_capability_for_filesystem(
    capability: Dict[str, Any], measured_root: Path
) -> Dict[str, Any]:
    """Reject an unsupported measured filesystem before any fixture exists.

    The Linux witness is defined only for the XFS reflink path.  btrfs (and
    any other mounted filesystem) must become an explicit blocked cell, not a
    fixture-creation failure that is later reported as an ordinary uncertain
    attempt or, worse, a pass.
    """

    if capability.get("method") != "linux-fideduperange-ptrace":
        return capability
    try:
        volume = fixture_volume_root(measured_root)
    except Exception as err:
        return {
            **capability,
            "status": "blocked",
            "supported": False,
            "reason": (
                "native dedupe fault fixture requires an XFS measured volume; "
                f"filesystem preflight failed: {err}"
            ),
        }
    return {**capability, "volume_root": str(volume)}


def fault_landed(invoked: Dict[str, Any]) -> bool:
    """True only for a verified checkpoint followed by forced termination.

    A built-in macOS staged-clone checkpoint additionally has to be captured
    by an exact-PID freeze/verification and survive the kill with its captured
    identity and content unchanged.  A synthetic, unfrozen, or lost checkpoint
    is never credit for fault injection.  A Linux witness must independently
    report a completed full-file pair, a distinct later ``FIDEDUPERANGE``
    entry, and a real reaped SIGKILL; its report is never replaced by a bool.
    """
    progress = invoked.get("progress_evidence") or []
    linux = any(
        isinstance(item, dict) and item.get("kind") == "linux-fideduperange"
        for item in progress
    )
    if linux:
        witness = invoked.get("linux_witness")
        return bool(
            isinstance(witness, dict)
            and linux_witness_landed(witness)
            and confirmed_interruption(invoked)
            and not invoked.get("cancelled")
            and invoked.get("kill_trigger") == "activity"
        )
    staged = any(
        isinstance(item, dict) and item.get("kind") == "macos-staged-clone"
        for item in progress
    )
    integrity_ok = True
    freeze_ok = True
    if staged:
        integrity = invoked.get("checkpoint_integrity") or {}
        integrity_ok = integrity.get("ok") is True and integrity.get("unchanged") is True
        freeze = invoked.get("freeze") or {}
        freeze_ok = bool(
            freeze.get("verified") is True
            and freeze.get("verification") == "performed"
            and freeze.get("pid") == invoked.get("process_id")
        )
    return bool(
        confirmed_interruption(invoked)
        and not invoked.get("cancelled")
        and invoked.get("kill_trigger") == "activity"
        and progress
        and integrity_ok
        and freeze_ok
    )


def counted_background_invocations(results: Sequence[dict]) -> List[dict]:
    """Only an invocation that itself was cancelled is excluded.

    A shutdown that cancels one in-flight operation must not discard other
    background results that already completed and validated.
    """
    return [
        invocation
        for invocation in results
        if not invocation.get("cancelled")
    ]


def _path_key(path: Any) -> str:
    return os.path.normcase(os.path.abspath(str(path)))


def _fault_path_key(path: Any) -> str:
    """Path identity for plan comparisons across resolved/symlinked roots."""
    return os.path.normcase(os.path.realpath(str(path)))


def destination_snapshot(paths: Sequence[os.PathLike]) -> List[dict]:
    """Capture identity and content of the destinations a kill may interrupt."""
    out: List[dict] = []
    for path in paths:
        p = Path(path)
        try:
            info = p.lstat()
        except OSError as err:
            out.append({"path": str(p), "exists": False, "error": str(err)})
            continue
        if not stat.S_ISREG(info.st_mode):
            out.append(
                {
                    "path": str(p),
                    "exists": True,
                    "regular": False,
                    "dev": int(info.st_dev),
                    "ino": int(info.st_ino),
                    "size": int(info.st_size),
                    "mtime_ns": int(info.st_mtime_ns),
                }
            )
            continue
        try:
            digest = sha256_file(p)
        except OSError as err:
            out.append({"path": str(p), "exists": True, "regular": True, "error": str(err)})
            continue
        out.append(
            {
                "path": str(p),
                "exists": True,
                "regular": True,
                "dev": int(info.st_dev),
                "ino": int(info.st_ino),
                "size": int(info.st_size),
                "mtime_ns": int(info.st_mtime_ns),
                "sha256": digest,
            }
        )
    return out


def destination_recovery(
    before: Sequence[dict],
    after: Sequence[dict],
    committed: Sequence[str] = (),
    *,
    checkpoint_parent: Optional[os.PathLike] = None,
    checkpoint_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify every not-yet-committed planned destination survived the kill.

    A committed clone legitimately owns a new destination identity.  The
    staged destination (and any later plan item the kill prevented from
    running) must still be the original file, by inode identity and content.
    The staged digest ties the checkpoint to an uncommitted plan candidate.
    """
    committed_keys = {_path_key(path) for path in committed}
    after_by_key = {
        _path_key(item.get("path")): item
        for item in after
        if isinstance(item, dict) and item.get("path")
    }
    parent_key = (
        _fault_path_key(checkpoint_parent) if checkpoint_parent is not None else None
    )
    checked = 0
    parent_checked = 0
    changed: List[dict] = []
    fields = ("exists", "regular", "dev", "ino", "size", "mtime_ns", "sha256")
    for item in before:
        if not isinstance(item, dict) or not item.get("path"):
            changed.append({"path": None, "reason": "malformed destination snapshot"})
            continue
        key = _path_key(item.get("path"))
        if key in committed_keys:
            continue
        checked += 1
        if (
            parent_key is not None
            and _fault_path_key(Path(str(item["path"])).parent) == parent_key
            and (checkpoint_sha256 is None or item.get("sha256") == checkpoint_sha256)
        ):
            parent_checked += 1
        if item.get("exists") is not True or item.get("regular") is not True:
            changed.append(
                {
                    "path": item["path"],
                    "reason": "planned destination was not a regular original file",
                }
            )
            continue
        current = after_by_key.get(key)
        if current is None:
            changed.append({"path": item["path"], "reason": "destination missing after kill"})
            continue
        mismatch = [field for field in fields if item.get(field) != current.get(field)]
        if mismatch:
            changed.append(
                {
                    "path": item["path"],
                    "reason": "destination identity/content changed after kill",
                    "fields": mismatch,
                }
            )
    ok = checked >= 1 and not changed and (parent_key is None or parent_checked >= 1)
    return {
        "ok": ok,
        "checked": checked,
        "checkpoint_parent_checked": parent_checked,
        "committed": sorted(committed_keys),
        "changed": changed,
    }


def zero_rebuild_evidence(result: Any) -> Dict[str, Any]:
    """Evidence from real Cargo JSON messages that no compiler ran."""
    if not isinstance(result, dict):
        return {"ok": False, "reason": "missing recovery Cargo result"}
    messages = result.get("cargo_messages")
    if not isinstance(messages, dict):
        return {"ok": False, "reason": "missing Cargo JSON message stream"}
    artifacts = messages.get("artifacts")
    fresh = messages.get("fresh_artifacts")
    compiled = messages.get("compiled_artifacts")
    finished = messages.get("finished")
    errors = messages.get("errors") or []
    compilations = messages.get("compilations") or []
    compiled_units = [item for item in compilations if isinstance(item, dict) and item.get("fresh") is False]
    exact_ints = all(type(value) is int and value >= 0 for value in (artifacts, fresh, compiled))
    ok = bool(
        result.get("exit_code") == 0
        and not any(result.get(key) for key in ("cancelled", "killed", "timed_out"))
        and exact_ints
        and compiled == 0
        and artifacts > 0
        and fresh + compiled == artifacts
        and not errors
        and messages.get("invalid_artifacts", 0) == 0
        and not compiled_units
        and isinstance(finished, dict)
        and finished.get("success") is True
    )
    return {
        "ok": ok,
        "command": result.get("command_name") or result.get("cargo_name"),
        "argv": result.get("argv"),
        "exit_code": result.get("exit_code"),
        "artifacts": artifacts,
        "fresh_artifacts": fresh,
        "compiled_artifacts": compiled,
        "compiled_units": compiled_units,
        "errors": errors,
        "finished": finished,
    }


def _fault_build(
    cargo: CargoRunner,
    index: int,
    root_index: int,
    parent: Path,
    phase: str,
    label_suffix: str = "",
) -> dict:
    profile = parent.parent.name
    command = "release" if profile == "release" else "build"
    worktree = parent.parents[2]
    result = cargo.run(
        index, "b", root_index, command, worktree,
        message_format="json-render-diagnostics", timeout_s=3600.0,
        log_label=f"dedupe-{phase}-{command}{label_suffix}",
        fingerprint=False,
    )
    process = result["cargo"]
    return {
        **zero_rebuild_evidence(result), "command": command, "profile": profile,
        "worktree": str(worktree), "worktree_index": root_index,
        "started_unix_ms": process.get("started_unix_ms"),
        "ended_unix_ms": process.get("ended_unix_ms"),
    }


def _linux_content_paths(pairs: Sequence[Dict[str, Any]]) -> List[str]:
    paths: List[str] = []
    seen: set[str] = set()
    for pair in pairs:
        for role in ("source", "destination"):
            path = str(pair[role])
            key = os.path.normcase(os.path.realpath(path))
            if key in seen:
                continue
            seen.add(key)
            paths.append(path)
    return paths


def _linux_failed_warm(reason: str) -> dict:
    return {
        "ok": False,
        "reason": reason,
        "compiled_artifacts": None,
        "artifacts": None,
        "argv": None,
        "worktree": None,
        "worktree_index": None,
        "profile": None,
        "started_unix_ms": None,
        "ended_unix_ms": None,
    }


def _run_linux_fault_attempt(
    *,
    cargo: CargoRunner,
    fault_ferun: FerunRunner,
    fault_fixture: FaultFixture,
    plan_report: Dict[str, Any],
    step_index: int,
    attempt_sequence: int,
    baselines: Dict[Path, dict],
    isolation: Dict[str, Any],
    measured_root: Path,
    registry: Optional[ProcessRegistry],
) -> tuple[Dict[str, Any], Dict[str, Any]]:
    """Run one Linux witness attempt on the isolated fixture and prove recovery.

    The witness forks and waits for the exact Ferun child itself.  This
    function never launches the mutation through ``run_process``, so no
    registry/cleanup path can race the tracer or signal a stale pid.
    """

    fixture_root = Path(os.path.realpath(fault_fixture.run))
    volume_root = fixture_volume_root(fixture_root)
    pairs = canonical_plan_pairs(fixture_root, plan_report, fixture_root=fixture_root)
    locks = expected_fixture_locks(fault_fixture.worktrees())
    paths = fault_evidence_paths(
        fault_ferun, step_index=step_index, attempt_index=attempt_sequence
    )
    document = write_plan_document(
        paths["plan"],
        fixture_root=fixture_root,
        volume_root=volume_root,
        pairs=pairs,
        locks=locks,
    )
    mutation = fault_ferun.mutation_argv(
        "dedupe", fault_fixture.roots(), paths["audit"], apply=True
    )
    content_paths = _linux_content_paths(pairs)
    content_before = destination_snapshot(content_paths)
    witness: Dict[str, Any] = {}
    error: Optional[LinuxDedupeFaultError] = None
    monitor_evidence: Dict[str, Any] = {}
    monitor = LinuxLockMonitor(locks)
    try:
        monitor.start()
        try:
            witness = run_linux_dedupe_fault(
                command=mutation["argv"],
                plan=document,
                audit_path=mutation["audit"],
                evidence_dir=paths["evidence"],
                timeout_s=300.0,
                env=mutation["env"],
                cwd=Path.cwd(),
            )
        except LinuxDedupeFaultError as err:
            error = err
            witness = dict(err.report or {})
    finally:
        monitor_evidence = monitor.stop()
    after_reap = bool((witness.get("child") or {}).get("reaped") is True)
    reacquire = reacquire_locks(locks, after_reap=after_reap)
    content_after_kill = destination_snapshot(content_paths)

    completed = [
        item
        for item in (witness.get("completed_pairs") or [])
        if isinstance(item, dict) and type(item.get("index")) is int
    ]
    completed_index = int(completed[0]["index"]) if completed else None
    baseline = {}
    warm: Dict[str, Any] = _linux_failed_warm(
        "no verified completed pair, owned-child SIGKILL, and exact audit bijection"
    )
    if completed_index is not None and 0 <= completed_index < len(pairs):
        destination = str(pairs[completed_index]["destination"])
        worktree_index = _fixture_worktree_index(fault_fixture.run, destination)
        if worktree_index is not None:
            worktree = fault_fixture.worktree(worktree_index)
            parent = worktree / "target" / "debug" / "deps"
            baseline = dict(baselines.get(parent) or {})
            if (
                linux_witness_landed(witness)
                and baseline.get("ok") is True
                and (witness.get("kill") or {}).get("reaped") is True
            ):
                warm = _fault_build(
                    cargo,
                    step_index,
                    worktree_index,
                    parent,
                    "after",
                    f"-attempt{attempt_sequence}",
                )
    content_after_build = destination_snapshot(content_paths)
    if registry is not None:
        drain_after = registry.drain(timeout=30.0)
        isolation["drain_after"] = drain_after
        isolation["drained_after"] = bool(
            drain_after.get("idle")
            and drain_after.get("cancelled") == 0
            and drain_after.get("remaining") == 0
        )

    audit_bytes = b""
    raw_audit = ((witness.get("evidence") or {}).get("audit") or {}).get("raw") or {}
    raw_audit_path = raw_audit.get("path")
    for candidate in (raw_audit_path, str(mutation["audit"])):
        if not isinstance(candidate, str) or not candidate:
            continue
        try:
            audit_bytes = Path(candidate).read_bytes()
            break
        except OSError:
            continue

    recovery = linux_dedupe_credit(
        witness=witness,
        pairs=pairs,
        audit_bytes=audit_bytes,
        content_before=content_before,
        content_after_kill=content_after_kill,
        content_after_build=content_after_build,
        lock_monitor=monitor_evidence,
        lock_reacquire=reacquire,
        expected_locks=locks,
        baseline_build=baseline,
        warm_build=warm,
        isolation=isolation,
        fixture_root=fixture_root,
        measured_root=measured_root,
    )
    kill = witness.get("kill") or {}
    kill_status = kill.get("status") or {}
    child = witness.get("child") or {}
    termination = {
        "confirmed": bool(
            kill_status.get("signaled") is True
            and kill_status.get("term_signal") == signal.SIGKILL
            and kill.get("reaped") is True
        ),
        "natural_exit": False,
        "returncode": -signal.SIGKILL if kill_status.get("signaled") is True else None,
        "pid": kill.get("pid") or child.get("pid"),
        "signal_sent": kill.get("reaped") is True,
        "group_extinct": True,
        "source": "linux-owned-child-ptrace",
        "term_signal": kill_status.get("term_signal"),
    }
    gate = ptrace_gate(error) if error is not None else None
    invoked: Dict[str, Any] = {
        "command": "dedupe",
        "apply": True,
        "argv": list(mutation["argv"]),
        "cwd": str(Path.cwd()),
        "started_unix_ms": witness.get("started_unix_ms"),
        "ended_unix_ms": witness.get("ended_unix_ms"),
        "duration_ms": (
            int(witness.get("ended_unix_ms") or 0)
            - int(witness.get("started_unix_ms") or 0)
            if witness.get("ended_unix_ms") and witness.get("started_unix_ms")
            else None
        ),
        "exit_code": -signal.SIGKILL if kill_status.get("signaled") is True else None,
        "process_id": kill.get("pid") or child.get("pid"),
        "process_window": {
            "started_unix_ms": witness.get("started_unix_ms"),
            "ended_unix_ms": witness.get("ended_unix_ms"),
        },
        "killed": kill.get("signal") == signal.SIGKILL and kill.get("reaped") is True,
        "alive_at_kill": kill.get("credit_eligible") is True,
        "cancelled": False,
        "timed_out": bool(
            (witness.get("error") or {}).get("code") == "syscall_trace_timeout"
        ),
        "kill_trigger": "activity" if linux_witness_landed(witness) else None,
        "activity_observed": bool(witness.get("stopped_at")),
        "progress_evidence": (
            [
                {
                    "kind": "linux-fideduperange",
                    "path": str(paths["audit"]),
                    "ioctl": 0xC0189436,
                    "entry": dict(witness.get("stopped_at") or {}),
                }
            ]
            if witness.get("stopped_at")
            else []
        ),
        "checkpoint_integrity": None,
        "freeze": None,
        "termination": termination,
        "audit_path": str(mutation["audit"]),
        "audit": audit_summary(recovery.get("audit") or {}),
        "linux_witness": witness,
        "linux_recovery": recovery,
        "linux_evidence": {
            "dir": str(paths["base"]),
            "plan": str(paths["plan"]),
            "witness_evidence": str(paths["evidence"]),
            "audit": str(mutation["audit"]),
            "locks": [str(lock) for lock in locks],
        },
        "report": None,
        "report_parse": "not-applicable",
        "stream_capture": "witness-evidence",
        "error": str(error) if error is not None else None,
    }
    if gate is not None:
        invoked["ptrace_gate"] = gate
    return invoked, recovery


FAULT_FIXTURE_SCHEMA = "ferun.experiment.fault-fixture/v1"
FAULT_FIXTURE_WORKTREES = 2


def fault_fixture_paths(root: Path) -> Dict[str, Path]:
    base = root / "fault-fixture"
    return {
        "base": base,
        "run": base / "run",
        "snapshot": base / "snapshot-warm",
        "state": base / "state.json",
    }


class FaultFixture:
    """Independently materialized, warm Cargo fixture for native fault cells.

    The measured A/B worktrees are never warmed, planned against, or built by
    a fault cell.  Candidate worktrees are materialized from the canonical
    snapshot below a distinct path, a read-only plan selects a pair that still
    contains a byte-identical destination, and only those worktrees are warmed
    once at their exact path.  Every attempt is restored from that warm CoW
    snapshot, so a baseline and its recovery build use the same
    worktree/command/profile and can prove a real zero rebuild.
    """

    def __init__(
        self,
        root: Path,
        *,
        source_snapshot: Path,
        cargo_home_source: Optional[Path] = None,
        cargo_factory: Optional[Callable[[Path, Path], CargoRunner]] = None,
    ) -> None:
        paths = fault_fixture_paths(root)
        self.base = paths["base"]
        self.run = paths["run"]
        self.snapshot = paths["snapshot"]
        self.state_path = paths["state"]
        self.source_snapshot = Path(source_snapshot)
        # A fault cell never reuses the measured CARGO_HOME.  A private home is
        # seeded from the prepared registry cache, used for the warm build and
        # recovery, and reclaimed with the rest of the owned fixture tree.
        self.cargo_home_source = (
            Path(cargo_home_source) if cargo_home_source is not None else None
        )
        self.cargo_home = self.base / "cargo-home"
        self._cargo_factory = cargo_factory
        self.cargo: Optional[CargoRunner] = None
        self.selected: List[int] = list(range(FAULT_FIXTURE_WORKTREES))
        self._prepared = False
        self._error: Optional[str] = None

    def worktree(self, index: int) -> Path:
        return self.run / "worktrees" / f"wt-{index:02d}"

    def worktrees(self) -> List[Path]:
        return [self.worktree(index) for index in self.selected]

    def roots(self) -> List[Path]:
        return [worktree / "target" for worktree in self.worktrees()]

    def candidate_indexes(self) -> List[int]:
        indexes: List[int] = []
        for candidate in sorted((self.source_snapshot / "worktrees").iterdir()):
            if candidate.is_dir() and re.fullmatch(r"wt-[0-9]{2}", candidate.name):
                indexes.append(int(candidate.name.removeprefix("wt-")))
        return indexes

    def _state(self) -> Optional[dict]:
        try:
            value = read_json(self.state_path)
        except (OSError, ValueError):
            return None
        if not isinstance(value, dict):
            return None
        selected = value.get("selected_worktrees")
        if (
            isinstance(selected, list)
            and selected
            and all(type(index) is int for index in selected)
        ):
            self.selected = list(selected)
        return value

    def ensure(
        self,
        cargo: CargoRunner,
        step_index: int,
        selector: Optional[Any] = None,
    ) -> dict:
        if self._error is not None:
            raise ExperimentError(self._error)
        state = self._state()
        if state is not None and self.snapshot.is_dir():
            self._prepared = True
            return state
        try:
            state = self._materialize(cargo, step_index, selector)
        except Exception as err:
            self._error = f"isolated fault fixture is unavailable: {err}"
            self.reclaim()
            raise ExperimentError(self._error) from err
        self._prepared = True
        return state

    def _materialize(
        self,
        cargo: CargoRunner,
        step_index: int,
        selector: Optional[Any],
    ) -> dict:
        remove_tree(self.base)
        self.base.mkdir(parents=True, exist_ok=True)
        try:
            if os.stat(self.base).st_dev != os.stat(self.source_snapshot).st_dev:
                raise ExperimentError(
                    "isolated fault fixture is not on the canonical/measured filesystem"
                )
        except OSError as err:
            raise ExperimentError(
                f"cannot verify the isolated fault fixture filesystem: {err}"
            ) from err
        fixture_cargo = cargo
        cargo_home_manifest: Optional[dict] = None
        if self.cargo_home_source is not None:
            if not self.cargo_home_source.is_dir():
                raise ExperimentError(
                    f"prepared Cargo home is unavailable: {self.cargo_home_source}"
                )
            if self._cargo_factory is None:
                raise ExperimentError(
                    "an isolated Cargo home requires an isolated CargoRunner factory"
                )
            cargo_home_manifest = snapshot_tree(
                self.cargo_home_source, self.cargo_home, method="auto"
            )
            fixture_cargo = self._cargo_factory(
                self.cargo_home, self.base / "logs"
            )
            self.cargo = fixture_cargo
        else:
            self.cargo = None
        candidates = self.candidate_indexes()
        if not candidates:
            raise ExperimentError(
                f"canonical snapshot has no wt-* worktrees under {self.source_snapshot}"
            )
        for index in candidates:
            source = self.source_snapshot / "worktrees" / f"wt-{index:02d}"
            worktree = self.worktree(index)
            snapshot_tree(source, worktree, method="auto")
            # Keep only the profile this fault cell warms.  Dedupe must not be
            # able to plan a destination whose baseline cannot be proven.
            remove_tree(worktree / "target" / "release")
        if selector is not None:
            selected = selector(
                self.run,
                [self.worktree(index) / "target" for index in candidates],
            )
        else:
            selected = list(candidates[:FAULT_FIXTURE_WORKTREES])
        if (
            not isinstance(selected, list)
            or not selected
            or not all(type(index) is int and index in candidates for index in selected)
            or len(set(selected)) != len(selected)
        ):
            raise ExperimentError(f"invalid isolated fixture selection: {selected!r}")
        self.selected = list(selected)
        for index in candidates:
            if index not in self.selected:
                remove_tree(self.worktree(index))
        warm: List[dict] = []

        def warm_worktree(index: int) -> None:
            worktree = self.worktree(index)
            result = fixture_cargo.run(
                step_index,
                "b",
                index,
                "build",
                worktree,
                message_format="json-render-diagnostics",
                timeout_s=7200.0,
                log_label=f"fault-fixture-warm-{index}",
                fingerprint=False,
            )
            messages = result.get("cargo_messages") or {}
            ok = bool(
                result.get("exit_code") == 0
                and (messages.get("finished") or {}).get("success") is True
                and type(messages.get("artifacts")) is int
                and messages.get("artifacts") > 0
            )
            warm.append(
                {
                    "worktree_index": index,
                    "worktree": str(worktree),
                    "argv": result.get("argv"),
                    "exit_code": result.get("exit_code"),
                    "artifacts": messages.get("artifacts"),
                    "fresh_artifacts": messages.get("fresh_artifacts"),
                    "compiled_artifacts": messages.get("compiled_artifacts"),
                    "duration_ms": result.get("duration_ms"),
                    "ok": ok,
                }
            )
            if not ok:
                raise ExperimentError(
                    f"warm build failed for isolated fault fixture {worktree}: "
                    f"{tail_text(result.get('cargo', {}).get('stderr_path', ''), 2000)}"
                )

        for index in self.selected:
            warm_worktree(index)
        if selector is not None:
            # Rewarming at the fixture paths can rewrite an artifact whose
            # bytes were only coincidentally equal.  Replan after the warm
            # build; if the chosen pair no longer has a real clone, expand to
            # every materialized candidate rather than committing an empty
            # fault cell.
            try:
                selector(
                    self.run,
                    [self.worktree(index) / "target" for index in self.selected],
                )
            except ExperimentError:
                extras = [index for index in candidates if index not in self.selected]
                for index in extras:
                    source = self.source_snapshot / "worktrees" / f"wt-{index:02d}"
                    snapshot_tree(source, self.worktree(index), method="auto")
                    remove_tree(self.worktree(index) / "target" / "release")
                for index in extras:
                    warm_worktree(index)
                self.selected = list(candidates)
        manifest = structural_manifest(self.run)
        remove_tree(self.snapshot)
        snapshot_manifest = snapshot_tree(self.run, self.snapshot, method="auto")
        state = {
            "schema": FAULT_FIXTURE_SCHEMA,
            "source_snapshot": str(self.source_snapshot),
            "run": str(self.run),
            "snapshot": str(self.snapshot),
            "selected_worktrees": list(self.selected),
            "device": {
                "fixture": int(os.stat(self.base).st_dev),
                "source_snapshot": int(os.stat(self.source_snapshot).st_dev),
            },
            "warm_entries_sha256": manifest.get("entries_sha256"),
            "warm_entries": len(manifest.get("entries") or []),
            "warm_file_bytes": manifest.get("file_bytes"),
            "snapshot_method": snapshot_manifest.get("method"),
            "snapshot_counts": snapshot_manifest.get("counts"),
            "cargo_home": {
                "path": str(self.cargo_home),
                "isolated_from": (
                    str(self.cargo_home_source)
                    if self.cargo_home_source is not None
                    else None
                ),
                "snapshot": (
                    {
                        "method": cargo_home_manifest.get("method"),
                        "counts": cargo_home_manifest.get("counts"),
                        "probe": cargo_home_manifest.get("probe"),
                    }
                    if cargo_home_manifest is not None
                    else None
                ),
            },
            "warm": warm,
        }
        write_json(self.state_path, state)
        return state

    def restore(self) -> dict:
        state = self._state()
        if state is None or not self.snapshot.is_dir():
            raise ExperimentError("isolated fault fixture has no warm snapshot")
        remove_tree(self.run)
        manifest = snapshot_tree(self.snapshot, self.run, method="auto")
        actual = structural_manifest(self.run)
        equal = actual.get("entries_sha256") == state.get("warm_entries_sha256")
        detail = {
            "method": manifest.get("method"),
            "structural_equal": equal,
            "expected_sha256": state.get("warm_entries_sha256"),
            "actual_sha256": actual.get("entries_sha256"),
            "entries": len(actual.get("entries") or []),
            "selected_worktrees": list(self.selected),
            "snapshot_counts": state.get("snapshot_counts"),
        }
        if not equal:
            raise ExperimentError(
                f"restored fault fixture does not match its warm snapshot: {detail}"
            )
        return detail

    def verify_warm(self) -> dict:
        """Prove the retained warm snapshot is still byte-for-byte the same.

        A fault attempt mutates only ``run``; the reusable snapshot must not
        change.  This is called after the attempt and before reclaim so a
        calibration cannot silently leave a different "warm" fixture.
        """

        state = self._state()
        if state is None or not self.snapshot.is_dir():
            raise ExperimentError("isolated fault fixture has no warm snapshot")
        actual = structural_manifest(self.snapshot)
        equal = actual.get("entries_sha256") == state.get("warm_entries_sha256")
        detail = {
            "ok": equal,
            "expected_sha256": state.get("warm_entries_sha256"),
            "actual_sha256": actual.get("entries_sha256"),
            "entries": len(actual.get("entries") or []),
        }
        if not equal:
            raise ExperimentError(
                f"warm fault fixture changed during the attempt: {detail}"
            )
        return detail

    def reclaim(self) -> dict:
        """Remove only the owned fixture tree and isolated Cargo home."""

        existed = self.base.exists()
        remove_tree(self.base)
        self.cargo = None
        self._prepared = False
        return {
            "path": str(self.base),
            "existed": existed,
            "reclaimed": not self.base.exists(),
        }


def _fault_plan_report(plan: Dict[str, Any]) -> Dict[str, Any]:
    report = plan.get("report") or {}
    if (
        plan.get("exit_code") != 0
        or plan.get("report_fresh") is not True
        or any(
            plan.get(key)
            for key in ("killed", "cancelled", "timed_out", "report_uncertain")
        )
        or report.get("status") != "dry-run"
        or report.get("complete") is not True
    ):
        raise ExperimentError("dedupe fault did not produce a valid live plan")
    return report


def _fixture_worktree_index(run: Path, value: Any) -> Optional[int]:
    if not isinstance(value, str):
        return None
    path = Path(value)
    try:
        relative = Path(os.path.realpath(path)).relative_to(
            os.path.realpath(run / "worktrees")
        )
    except ValueError:
        return None
    parts = relative.parts
    if len(parts) < 2 or not re.fullmatch(r"wt-[0-9]{2}", parts[0]):
        return None
    return int(parts[0].removeprefix("wt-"))


def select_fault_fixture_worktrees(
    run: Path, plan_report: Dict[str, Any]
) -> List[int]:
    """Select the smallest worktree set that still holds a planned deps clone.

    The canonical snapshot has one warm target per pinned worktree.  The
    duplicate destination may be on any pair, so a read-only plan on the
    materialized (still cold) fixture chooses both endpoints of an actual
    planned clone.  Unselected worktrees are removed before warming.
    """
    for item in plan_report.get("items") or []:
        if not isinstance(item, dict):
            continue
        if item.get("status") != "planned" or item.get("action") != "dedupe-clone":
            continue
        destination = item.get("path")
        source = item.get("source")
        if not isinstance(destination, str) or not isinstance(source, str):
            continue
        destination_path = Path(destination)
        if (
            destination_path.parent.name != "deps"
            or destination_path.parent.parent.name != "debug"
        ):
            continue
        destination_index = _fixture_worktree_index(run, destination)
        source_index = _fixture_worktree_index(run, source)
        if destination_index is None or source_index is None:
            continue
        return sorted({destination_index, source_index})
    raise ExperimentError("the isolated fixture plan has no planned debug deps clone")


def _partial_context(
    registry: Optional[ProcessRegistry], invocation: dict, kind: str, roles: set,
) -> Optional[dict]:
    overlaps = registry.overlaps(invocation.get("process_window") or {}, roles) if registry else []
    return {"kind": kind, "verified": True, "overlap": overlaps} if overlaps else None


def dedupe_kill_credit(
    invoked: Dict[str, Any],
    recovery: Dict[str, Any],
    isolation: Dict[str, Any],
) -> Dict[str, Any]:
    """A dedupe kill is credit only after checkpoint, destination, worktree,
    and no-rebuild recovery all pass inside a fully drained window."""
    staged = any(
        isinstance(item, dict) and item.get("kind") == "macos-staged-clone"
        for item in (invoked.get("progress_evidence") or [])
    )
    checkpoint = recovery.get("checkpoint") if isinstance(recovery, dict) else None
    checkpoint_ok = bool(
        isinstance(checkpoint, dict)
        and checkpoint.get("ok") is True
        and checkpoint.get("unchanged") is True
        and (checkpoint.get("after_build") or {}).get("ok") is True
        and (checkpoint.get("after_build") or {}).get("unchanged") is True
    ) if staged else True
    destinations = recovery.get("destinations") if isinstance(recovery, dict) else None
    destinations_ok = bool(
        isinstance(destinations, dict) and destinations.get("ok") is True
    )
    baseline = recovery.get("baseline_build") or {}
    warm = recovery.get("warm_build") or {}
    timestamps = (
        baseline.get("started_unix_ms"), baseline.get("ended_unix_ms"),
        invoked.get("started_unix_ms"), invoked.get("ended_unix_ms"),
        warm.get("started_unix_ms"), warm.get("ended_unix_ms"),
    )
    warm_ok = (
        baseline.get("ok") is True and warm.get("ok") is True
        and all(baseline.get(key) == warm.get(key) for key in (
            "argv", "worktree", "worktree_index", "profile", "artifacts",
        ))
        and all(baseline.get(key) for key in ("argv", "worktree", "profile"))
        and all(type(value) is int for value in timestamps)
        and list(timestamps) == sorted(timestamps)
    )
    drained = bool(
        isolation.get("drained") is True
        and isolation.get("drained_after") is True
        and isolation.get("background_paused") is True
    )
    fault = fault_landed(invoked)
    ok = fault and checkpoint_ok and destinations_ok and warm_ok and drained
    reasons: List[str] = []
    if not fault:
        freeze = invoked.get("freeze") or {}
        if staged and freeze.get("verified") is not True:
            reasons.append(
                "staged checkpoint freeze/verification was not performed or did not verify"
            )
        reasons.append("fault checkpoint/SIGKILL not verified")
    if not checkpoint_ok:
        reasons.append("staged mutant identity/content did not survive recovery")
    if not destinations_ok:
        reasons.append("original affected destination identity/content changed")
    if not warm_ok:
        reasons.append("matching Cargo builds did not prove zero rebuilds before and after the kill")
    if not drained:
        reasons.append("competing work was not drained for the whole fault window")
    return {
        "ok": ok,
        "reasons": reasons,
        "fault": fault,
        "freeze": dict(invoked.get("freeze") or {}),
        "checkpoint": checkpoint,
        "destinations": destinations,
        "baseline_build": baseline,
        "warm_build": warm,
        "isolation": dict(isolation),
    }


def maintenance_costs(
    invocations: Sequence[dict],
    concurrent_invocations: Sequence[dict] = (),
) -> Dict[str, Any]:
    """Split maintenance time by command without any audit/local paths."""
    by_command: Dict[str, dict] = {}
    concurrent_by_command: Dict[str, dict] = {}
    errors = 0
    concurrent_errors = 0

    def add(target: Dict[str, dict], invocation: dict) -> None:
        command = str(invocation.get("command") or "unknown")
        entry = target.setdefault(
            command, {"invocations": 0, "duration_ms": 0.0, "errors": 0}
        )
        entry["invocations"] += 1
        try:
            entry["duration_ms"] += float(invocation.get("duration_ms") or 0.0)
        except (TypeError, ValueError):
            pass
        if invocation.get("error") or invocation.get("cancelled"):
            entry["errors"] += 1

    for invocation in invocations:
        if invocation.get("cancelled"):
            continue
        add(by_command, invocation)
        if invocation.get("error"):
            errors += 1
    for invocation in concurrent_invocations:
        if invocation.get("cancelled"):
            continue
        add(concurrent_by_command, invocation)
        if invocation.get("error"):
            concurrent_errors += 1
    total_ms = sum(float(entry["duration_ms"]) for entry in by_command.values())
    concurrent_total_ms = sum(
        float(entry["duration_ms"]) for entry in concurrent_by_command.values()
    )
    return {
        "by_command": by_command,
        "concurrent_by_command": concurrent_by_command,
        "total_ms": total_ms,
        "concurrent_total_ms": concurrent_total_ms,
        "errors": errors,
        "concurrent_errors": concurrent_errors,
    }


def _zero_rebuild_item_ok(item: dict) -> bool:
    zero = item.get("zero_rebuild")
    if not isinstance(zero, dict) or zero.get("ok") is not True:
        return False
    compiled = zero.get("compiled_artifacts")
    artifacts = zero.get("artifacts")
    return bool(
        item.get("exit_code") == 0
        and type(compiled) is int
        and compiled == 0
        and type(artifacts) is int
        and artifacts > 0
    )


def dedupe_only_verdict(
    baseline: Sequence[dict],
    dedupe: Dict[str, Any],
    after: Sequence[dict],
) -> Dict[str, Any]:
    """Validate dedupe-only zero-rebuild evidence without accepting a no-op."""
    baseline_warm = bool(baseline) and all(_zero_rebuild_item_ok(item) for item in baseline)
    zero_after = bool(after) and all(_zero_rebuild_item_ok(item) for item in after)
    audit = dedupe.get("audit") or {}
    audited_clones = int(audit.get("clones") or 0)
    audit_ok = audit.get("ok") is True
    reasons: List[str] = []
    if not baseline_warm:
        reasons.append("baseline was not a warm zero-rebuild state")
    if not zero_after:
        reasons.append("post-dedupe build reported a compiled artifact or failed")
    if not audit_ok:
        reasons.append("dedupe audit was uncertain or incomplete")
    if audited_clones < 1:
        reasons.append("dedupe performed no attributed clone; zero rebuild is not evidence")
    ok = baseline_warm and zero_after and audit_ok and audited_clones >= 1
    return {
        "ok": ok,
        "baseline_warm": baseline_warm,
        "zero_after": zero_after,
        "audit_ok": audit_ok,
        "audited_clones": audited_clones,
        "reasons": reasons,
    }


class DiskSampler(threading.Thread):
    def __init__(self, path: Path, interval_s: float = 0.2) -> None:
        super().__init__(name="ferun-disk-sampler", daemon=True)
        self.path = path
        self.interval_s = interval_s
        self.samples: List[dict] = []
        self._halt = threading.Event()
        self._condition = threading.Condition()
        self._paused = False
        self._sampling = False
        self.pause_count = 0
        self.error: Optional[str] = None

    def pause(self) -> None:
        """Exclude native fault-fixture allocation from the measured `df` window.

        The caller pauses before creating the temporary fixture and resumes
        only after reclaiming every owned path.  Waiting for an in-flight
        sample prevents a late sample from observing a half-created fixture.
        """
        with self._condition:
            self._paused = True
            while self._sampling:
                self._condition.wait(timeout=0.01)
            self.pause_count += 1

    def resume(self) -> None:
        with self._condition:
            self._paused = False
            self._condition.notify_all()

    def sample_once(self) -> None:
        with self._condition:
            if self._paused:
                return
            self._sampling = True
        try:
            usage = disk_usage(self.path)
            usage["ts_unix_ms"] = now_unix_ms()
            with self._condition:
                self.samples.append(usage)
        except Exception as err:  # pragma: no cover - volume disappeared
            self.error = str(err)
        finally:
            with self._condition:
                self._sampling = False
                self._condition.notify_all()

    def run(self) -> None:
        while not self._halt.is_set():
            self.sample_once()
            self._halt.wait(self.interval_s)

    def stop(self) -> None:
        self._halt.set()
        self.join(timeout=10)

    def summary(self) -> dict:
        with self._condition:
            samples = list(self.samples)
        if not samples:
            return {
                "samples": 0,
                "raw": [],
                "error": self.error,
            }
        used = [s["used_bytes"] for s in samples]
        free = [s["free_bytes"] for s in samples]
        raw = [
            {
                "ts_unix_ms": int(sample["ts_unix_ms"]),
                "total_bytes": int(sample["total_bytes"]),
                "used_bytes": int(sample["used_bytes"]),
                "free_bytes": int(sample["free_bytes"]),
            }
            for sample in samples
        ]
        return {
            "samples": len(samples),
            "raw": raw,
            "initial_used_bytes": samples[0]["used_bytes"],
            "initial_free_bytes": samples[0]["free_bytes"],
            "peak_used_bytes": max(used),
            "minimum_free_bytes": min(free),
            "final_used_bytes": samples[-1]["used_bytes"],
            "final_free_bytes": samples[-1]["free_bytes"],
            "error": self.error,
        }


class BackgroundMaintenance(threading.Thread):
    """Runs gc/dedupe concurrently with the Arm B cargo steps."""

    def __init__(
        self,
        runner: FerunRunner,
        roots: Sequence[Path],
        results_dir: Path,
        config_path: Path,
        *,
        interval_s: float = 5.0,
        barrier: Optional[RootBarrier] = None,
    ) -> None:
        super().__init__(name="ferun-concurrent-maintenance", daemon=True)
        self.runner = runner
        self.roots = list(roots)
        self.results_dir = results_dir
        self.config_path = config_path
        self.interval_s = interval_s
        self.barrier = barrier
        self._halt = threading.Event()
        self._lock = threading.Lock()
        self._invoke_lock = threading.Lock()
        self._paused = threading.Event()
        self.pause_count = 0
        self.counter = 0
        self.results: List[dict] = []
        self.stop_status: Dict[str, Any] = {
            "stopped": False,
            "joined": False,
            "cancelled": 0,
        }

    def _invoke(self, command: str) -> dict:
        with (
            self.barrier.shared(self.roots)
            if self.barrier is not None
            else contextlib.nullcontext()
        ):
            return self._invoke_locked(command)

    def _invoke_locked(self, command: str) -> dict:
        with self._lock:
            self.counter += 1
            counter = self.counter
        audit = self.results_dir / "audit" / f"concurrent-{counter:04d}-{now_unix_ms()}-{command}.jsonl"
        try:
            invoked = self.runner.mutate(
                command,
                self.roots,
                audit,
                step_index=9000 + counter,
                arm="b",
                apply=True,
                label=f"concurrent-{counter}-{command}",
                call_site="maintenance-background",
            )
            records = read_audit_slice(audit, invoked.get("audit_offset_before", 0))
            invoked["audit"] = validate_audit(
                records,
                invoked,
                expected_complete=not invoked.get("cancelled"),
                concurrent_partial=_partial_context(
                    getattr(self.runner, "registry", None), invoked,
                    "background-maintenance", {"cargo", "maintenance-between"},
                ),
            )
            if getattr(self.runner, "evidence", None) is not None:
                self.runner.evidence.attach_audit(
                    invoked, invoked["audit"], audit_records=records
                )
            return invoked
        except Exception as err:
            cancelled = self._halt.is_set() or bool(
                getattr(self.runner, "last_cancelled", False)
            )
            return {
                "command": command,
                "error": str(err),
                "audit_uncertain": not cancelled,
                "cancelled": cancelled,
            }
    def pause(self) -> None:
        """Wait until the current audited invocation and its children finish.

        New invocations do not start while paused.  The caller must not hold a
        barrier permit that this worker needs.
        """
        self._paused.set()
        with self._invoke_lock:
            self.pause_count += 1

    def resume(self) -> None:
        self._paused.clear()

    def run(self) -> None:
        index = 0
        commands = ("gc", "dedupe")
        while not self._halt.is_set():
            if self._paused.is_set():
                self._halt.wait(0.01)
                continue
            with self._invoke_lock:
                if self._paused.is_set() or self._halt.is_set():
                    continue
                invoked = self._invoke(commands[index % 2])
                index += 1
                with self._lock:
                    self.results.append(invoked)
            if invoked.get("cancelled") or self._halt.is_set():
                break
            self._halt.wait(self.interval_s)

    def stop(self) -> Dict[str, Any]:
        """Stop and reap the loop and any in-flight maintenance before returning.

        Cancels the active Ferun process tree, then waits for the loop thread
        to observe the halt and exit.  A later arm restore must never race a
        maintenance invocation that still holds target paths.
        """
        self._halt.set()
        cancelled = 0
        deadline = time.monotonic() + 120.0
        while self.is_alive() and time.monotonic() < deadline:
            cancelled += int(self.runner.cancel_active())
            self.join(timeout=1.0)
        joined = not self.is_alive()
        if joined:
            cancelled += int(self.runner.cancel_active())
        self.stop_status = {
            "stopped": joined,
            "joined": joined,
            "cancelled": cancelled,
        }
        return self.stop_status


def _config_toml(path: Path) -> None:
    path.write_text(
        'idle_days = 0\n'
        'stale_days = 30\n'
        'min_file_size = "16KiB"\n',
        encoding="utf-8",
    )


def _target_roots(run: Path, pins: PinSet) -> List[Path]:
    return [run / "worktrees" / f"wt-{i:02d}" / "target" for i in range(pins.worktrees)]


def _worktree_path(run: Path, index: int) -> Path:
    return run / "worktrees" / f"wt-{index:02d}"


def _git_restore(worktree: Path, path: str) -> dict:
    return git(["restore", "--", path], worktree)


def _git_head(worktree: Path) -> str:
    result = git(["rev-parse", "HEAD"], worktree)
    if result["exit_code"] != 0:
        raise ExperimentError(f"git rev-parse HEAD failed in {worktree}: {result['stderr']}")
    return result["stdout"].strip()


def _switch_commit(worktree: Path, sha: str) -> dict:
    result = git(["checkout", "--detach", sha], worktree)
    if result["exit_code"] != 0:
        raise ExperimentError(f"git checkout {sha} failed in {worktree}: {result['stderr']}")
    head = _git_head(worktree)
    if head != sha:
        raise ExperimentError(f"git checkout {sha} in {worktree} produced HEAD {head}")
    return {"target": sha, "head": head}


def prepare_experiment(
    root: Path,
    pins_path: Path,
    *,
    seed: int,
    iterations: int,
    repeats: int,
    cargo_bin: str = "cargo",
    jobs: int = 4,
    require_updates: bool = True,
    mode: str = "local",
    profile: str = "formal",
    require_cargo_version: Optional[str] = None,
    require_legacy_initial_locks: bool = False,
) -> Dict[str, Any]:
    """Create the canonical initial state and its CoW snapshot.

    The seed is built at the exact path that both arms will use, then copied to
    ``snapshot-initial``.  This is what makes Cargo fingerprints portable
    across the A/B reset: the absolute worktree and CARGO_HOME paths never
    change.

    ``profile="smoke"`` prepares the separate, non-formal 10-step subset used
    by the hosted xcode-27 smoke; it is never part of the formal matrix.
    """
    if profile not in ("formal", "smoke"):
        raise ExperimentError(f"unknown experiment profile {profile!r}")
    root = root.resolve()
    if root.exists() and any(root.iterdir()):
        raise ExperimentError(f"experiment root is not empty: {root}")
    root.mkdir(parents=True, exist_ok=True)
    pins = load_pins(pins_path)
    run = root / "run"
    snapshot = root / "snapshot-initial"
    results = root / "results"
    logs = root / "logs"
    for path in (run, snapshot, results, logs):
        path.mkdir(parents=True, exist_ok=True)

    log(f"capturing runner specification under {run}")
    spec = capture_spec(run)
    write_json(root / "specs" / "prepare-runner-spec.json", spec)
    write_json(root / "pins.json", pins.as_dict())

    log(f"cloning {pins.url} and creating {pins.worktrees} pinned worktrees")
    clone_info = clone_and_worktrees(pins, run, logs / "prepare")
    write_json(results / "prepare" / "clone.json", clone_info)

    cargo_home = run / "cargo-home"
    cargo_home.mkdir(parents=True, exist_ok=True)
    config_path = run / "ferun-config.toml"
    _config_toml(config_path)
    (cargo_home / "config.toml").write_text(
        "[net]\nretry = 2\noffline = false\n", encoding="utf-8"
    )
    worktrees = [_worktree_path(run, i) for i in range(pins.worktrees)]
    for index, worktree in enumerate(worktrees):
        for rel in pins.edit_files:
            if not (worktree / rel).exists():
                raise ExperimentError(f"{pins.commits[index].tag}: edit file {rel} is missing")

    cargo = CargoRunner(
        pins,
        cargo_bin,
        cargo_home,
        logs,
        offline=False,
        jobs=jobs,
    )
    log("fetching locked registry inputs in the isolated CARGO_HOME")
    for index, worktree in enumerate(worktrees):
        fetched = cargo.fetch(worktree, logs / "prepare" / f"fetch-{index:02d}.log")
        if fetched.exit_code != 0:
            raise ExperimentError(
                f"cargo fetch failed for wt-{index:02d}: "
                f"{tail_text(fetched.stderr_path, 2000)}"
            )

    log("initial warm build/test --no-run/clippy on all five worktrees")
    warm_results = cargo.warm(worktrees, results / "prepare" / "warm")
    write_json(results / "prepare" / "warm-summary.json", warm_results)

    update_plans: Dict[int, dict] = {}
    update_failures: List[dict] = []
    if profile == "smoke":
        # The 10-step smoke subset never contains the dependency-update
        # operation, so do not spend hosted-runner time resolving a plan that
        # cannot be replayed.
        write_json(results / "prepare" / "update-plans.json", {})
    else:
        for index, worktree in enumerate(worktrees):
            plan = resolve_update_plan(
                pins,
                worktree,
                cargo_bin,
                cargo.env,
                logs / "prepare" / f"update-{index:02d}",
            )
            plan["worktree_index"] = index
            plan["worktree"] = str(worktree)
            update_plans[index] = plan
            if not plan.get("available"):
                update_failures.append({"worktree": index, "plan": plan})
        write_json(results / "prepare" / "update-plans.json", update_plans)
        if require_updates and update_failures:
            raise ExperimentError(
                "no deterministic cargo update plan for: "
                + ", ".join(str(x["worktree"]) for x in update_failures)
            )
    # Warm the exact updated crate sources without leaving the lock changed.
    for index, worktree in enumerate(worktrees):
        status = git(["status", "--porcelain", "--untracked-files=no"], worktree)
        if status["exit_code"] != 0 or status["stdout"].strip():
            raise ExperimentError(
                f"worktree wt-{index:02d} is dirty after preparation: {status['stdout']}"
            )

    fixture_toolchain: Optional[Dict[str, Any]] = None
    initial_lock_protocol: Optional[Dict[str, Any]] = None
    if require_cargo_version or require_legacy_initial_locks:
        fixture_toolchain = capture_fixture_toolchain(
            cargo_bin,
            cwd=worktrees[0],
            env=cargo.env,
            expected_cargo_version=require_cargo_version,
        )
        write_json(results / "prepare" / "fixture-toolchain.json", fixture_toolchain)
        if require_legacy_initial_locks:
            initial_lock_protocol = verify_legacy_initial_locks(worktrees)
            write_json(
                results / "prepare" / "initial-lock-protocol.json",
                initial_lock_protocol,
            )

    if profile == "smoke":
        if iterations != SMOKE_ITERATIONS:
            raise ExperimentError(
                f"smoke profile requires exactly {SMOKE_ITERATIONS} iterations"
            )
        if repeats != 1:
            raise ExperimentError("smoke profile supports exactly one repeat")
        schedule = generate_smoke_schedule(
            pins, seed=seed, update_plans=update_plans
        )
    else:
        schedule = generate_schedule(
            pins,
            seed=seed,
            iterations=iterations,
            repeats=repeats,
            update_plans=update_plans,
        )
    save_schedule(schedule, root / "schedule.json")

    log("snapshotting the canonical initial state with CoW when available")
    snapshot_manifest = snapshot_tree(run, snapshot, method="auto")
    write_json(results / "prepare" / "snapshot-manifest.json", snapshot_manifest)
    snapshot_structural = structural_manifest(snapshot)
    run_structural = structural_manifest(run)
    snapshot_check = compare_structural(run_structural, snapshot_structural)
    write_json(results / "prepare" / "snapshot-structural-check.json", snapshot_check)
    if not snapshot_check["equal"]:
        raise ExperimentError("initial snapshot does not match its source tree")

    context = {
        "schema": EXPERIMENT_SCHEMA,
        "created_at": utc_now_iso(),
        "mode": mode,
        "profile": profile,
        "root": str(root),
        "run": str(run),
        "snapshot": str(snapshot),
        "results": str(results),
        "logs": str(logs),
        "pins_path": str(pins_path.resolve()),
        "pins": pins.as_dict(),
        "seed": seed,
        "iterations": iterations,
        "repeats": repeats,
        "cargo_bin": cargo_bin,
        "jobs": jobs,
        "config_path": str(config_path),
        "cargo_home": str(cargo_home),
        "schedule_sha256": schedule["schedule_sha256"],
        "schedule_profile": schedule.get("profile") or "formal",
        "smoke_subset": schedule.get("smoke_subset"),
        "faults_certified": bool(schedule.get("faults", {}).get("certified", True)),
        "faults_not_certified": list(
            schedule.get("faults", {}).get("not_certified") or []
        ),
        "snapshot_method": snapshot_manifest.get("method"),
        "snapshot_probe": snapshot_manifest.get("probe"),
        "snapshot_structural_sha256": snapshot_structural.get("entries_sha256"),
        "snapshot_structural_counts": {
            "entries": len(snapshot_structural.get("entries", [])),
            "file_bytes": snapshot_structural.get("file_bytes"),
        },
        "update_plans": update_plans,
        "update_failures": update_failures,
        "warm_results_path": str(results / "prepare" / "warm-summary.json"),
        "warm_worktrees": [str(p) for p in worktrees],
        "prepare_status": "ok",
    }
    if fixture_toolchain is not None:
        context["fixture_toolchain"] = fixture_toolchain
    if initial_lock_protocol is not None:
        context["initial_lock_protocol"] = initial_lock_protocol
    write_json(root / "experiment.json", context)
    write_json(root / "prepare.json", context)
    log(f"prepared {pins.name} at {run} (snapshot {snapshot_manifest.get('method')})")
    return context


def load_context(root: os.PathLike) -> Dict[str, Any]:
    from .util import read_json

    value = read_json(Path(root) / "experiment.json")
    if not value:
        raise ExperimentError(f"no prepared experiment under {root}")
    return value


def reset_run(context: Dict[str, Any]) -> Dict[str, Any]:
    run = Path(context["run"])
    snapshot = Path(context["snapshot"])
    expected = context.get("snapshot_structural_sha256")
    remove_tree(run)
    manifest = snapshot_tree(snapshot, run, method="auto")
    actual = structural_manifest(run)
    equal = actual.get("entries_sha256") == expected
    detail = {"equal": equal, "expected_sha256": expected, "actual_sha256": actual.get("entries_sha256")}
    if not equal:
        expected_manifest = structural_manifest(snapshot)
        detail["diff"] = compare_structural(expected_manifest, actual)
    return {
        "method": manifest.get("method"),
        "probe": manifest.get("probe"),
        "snapshot_manifest": {
            "method": manifest.get("method"),
            "counts": manifest.get("counts"),
            "elapsed_ms": manifest.get("elapsed_ms"),
        },
        "structural_equal": equal,
        "structural": detail,
    }


def _maintenance(
    runner: FerunRunner,
    roots: Sequence[Path],
    results_dir: Path,
    step_index: int,
    audit_counter: List[int],
    *,
    phase: str,
    barrier: Optional[RootBarrier] = None,
) -> List[dict]:
    out: List[dict] = []
    for command in ("gc", "dedupe"):
        audit_counter[0] += 1
        audit = (
            results_dir
            / "audit"
            / f"between-{step_index:03d}-{audit_counter[0]:04d}-{now_unix_ms()}-{command}.jsonl"
        )
        try:
            with (
                barrier.shared(roots)
                if barrier is not None
                else contextlib.nullcontext()
            ):
                invoked = runner.mutate(
                    command,
                    roots,
                    audit,
                    step_index=step_index,
                    arm="b",
                    apply=True,
                    label=f"{phase}-{command}",
                    call_site=f"maintenance-{phase}",
                )
                records = read_audit_slice(audit, invoked.get("audit_offset_before", 0))
                invoked["audit"] = validate_audit(
                    records, invoked, concurrent_partial=_partial_context(
                        getattr(runner, "registry", None), invoked,
                        "step-maintenance-background-overlap", {"maintenance-background"},
                    ),
                )
                if getattr(runner, "evidence", None) is not None:
                    runner.evidence.attach_audit(
                        invoked, invoked["audit"], audit_records=records
                    )
            out.append(invoked)
        except Exception as err:
            out.append(
                {
                    "command": command,
                    "phase": phase,
                    "error": str(err),
                    "audit_uncertain": True,
                }
            )
    return out


def _step_worktree(step: dict, run: Path) -> Path:
    return _worktree_path(run, int(step["worktree"]))


def _step_result(
    step: dict,
    *,
    started_unix_ms: int,
    ended_unix_ms: int,
    result: Any,
    error: Optional[str] = None,
) -> dict:
    value = {
        "index": step["index"],
        "kind": step["kind"],
        "worktree": step.get("worktree"),
        "description": step.get("description"),
        "started_unix_ms": started_unix_ms,
        "ended_unix_ms": ended_unix_ms,
        "duration_ms": max(0, ended_unix_ms - started_unix_ms),
        "result": result,
        "error": error,
    }
    if step.get("kind") == "clean_parallel":
        value["subcommands"] = step["subcommands"]
    return value


def execute_step(
    context: Dict[str, Any],
    step: dict,
    cargo: CargoRunner,
    run: Path,
    results_dir: Path,
    *,
    arm: str,
    kill_build: Optional[dict] = None,
    barrier: Optional[RootBarrier] = None,
) -> dict:
    pins = load_pins(Path(context["pins_path"]))
    kind = step["kind"]
    worktree = _step_worktree(step, run)
    started = now_unix_ms()
    try:
        if kind == "edit":
            rel = step["file"]
            path = worktree / rel
            if not path.exists():
                raise ExperimentError(f"edit target missing: {path}")
            marker = edit_marker(context["seed"], step["index"])
            with path.open("a", encoding="utf-8") as handle:
                handle.write(marker)
            result = {
                "file": str(path),
                "marker_sha256": sha256_file(path),
                "bytes": path.stat().st_size,
            }
        elif kind == "revert":
            rel = step["file"]
            restored = _git_restore(worktree, rel)
            status = git(["status", "--porcelain", "--", rel], worktree)
            if restored["exit_code"] != 0 or status["stdout"].strip():
                raise ExperimentError(
                    f"revert failed for {rel}: {restored['stderr']} {status['stdout']}"
                )
            result = {"file": rel, "restored": True}
        elif kind == "history":
            target = int(step["history_commit"])
            base = pins.commits[int(step["worktree"])].sha
            switched = _switch_commit(worktree, pins.commits[target].sha)
            result = {
                "base": base,
                "history_target_index": target,
                "git": switched,
            }
        elif kind == "revert_history":
            base = pins.commits[int(step["history_commit"])].sha
            switched = _switch_commit(worktree, base)
            result = {"base": base, "git": switched}
        elif kind == "update":
            plan = step.get("update") or {}
            if not plan.get("available"):
                result = {
                    "skipped": True,
                    "reason": plan.get("reason") or "no eligible update",
                    "plan": plan,
                }
            else:
                args = [
                    cargo.cargo_bin,
                    "update",
                    "-p",
                    plan["spec"],
                    "--precise",
                    plan["precise"],
                    "--offline",
                ]
                result = cargo.run_argv(
                    step["index"],
                    arm,
                    int(step["worktree"]),
                    args,
                    worktree,
                    timeout_s=900.0,
                    log_label="update",
                    command_name="update",
                )
                result["plan"] = plan
        elif kind == "revert_update":
            restored = _git_restore(worktree, "Cargo.lock")
            if restored["exit_code"] != 0:
                raise ExperimentError(f"Cargo.lock restore failed: {restored['stderr']}")
            result = {"restored": "Cargo.lock"}
        elif kind == "clean_parallel":
            clean_root = worktree / "target"
            clean_scope = (
                barrier.exclusive([clean_root])
                if barrier is not None
                else contextlib.nullcontext()
            )
            with clean_scope:
                clean = cargo.run_argv(
                    step["index"],
                    arm,
                    int(step["worktree"]),
                    cargo.command("clean_p"),
                    worktree,
                    timeout_s=900.0,
                    log_label="clean-p",
                    command_name="clean_p",
                )
            parallel = cargo.run_parallel(
                step["index"],
                arm,
                [int(w) for w in step["subcommands"][1]["worktrees"]],
                [_worktree_path(run, int(w)) for w in step["subcommands"][1]["worktrees"]],
                "check",
                message_format="json-render-diagnostics",
            )
            result = {"clean": clean, "parallel": parallel}
        elif kind in ("build", "check", "test", "release"):
            kwargs: Dict[str, Any] = {
                "message_format": "json-render-diagnostics",
                "log_label": kind,
            }
            if kind in ("build", "release") and kill_build is not None:
                profile = "release" if kind == "release" else "debug"
                profile_dir = worktree / "target" / profile
                # Kill only after this invocation's rustc writes the crate's
                # dep-info file.  The .d contents embed this worktree's
                # absolute paths, so it is uniquely attributable: neither a
                # concurrent dedupe clone nor another worktree's build can
                # produce it.  Stdout or a live PID is not accepted.  Older
                # Cargo writes deps/*.d; current Cargo stages the same
                # dep-info at build/<package>/<hash>/out/*.d and only uplifts
                # it to the profile root after the unit exits.  Scan the
                # profile tree deep enough for both, because the uplifted
                # copy alone is visible too late to interrupt a live build.
                kwargs.update(
                    {
                        "kill_after_activity_ms": kill_build["delay_ms"],
                        "activity_paths": [profile_dir],
                        "activity_suffixes": (".d",),
                        "activity_max_depth": 4,
                        "kill_activity_timeout_s": kill_build.get(
                            "activity_timeout_s", 30
                        ),
                    }
                )
            result = cargo.run(
                step["index"],
                arm,
                int(step["worktree"]),
                kind,
                worktree,
                **kwargs,
            )
            result["expected_kill"] = kill_build is not None
            result["kill_candidate"] = (
                {
                    "step": kill_build.get("step"),
                    "kind": kind,
                    "delay_ms": kill_build.get("delay_ms"),
                }
                if kill_build is not None
                else None
            )
        else:
            raise ExperimentError(f"unknown schedule operation {kind!r}")
        ended = now_unix_ms()
        return _step_result(step, started_unix_ms=started, ended_unix_ms=ended, result=result)
    except Exception as err:
        ended = now_unix_ms()
        return _step_result(
            step,
            started_unix_ms=started,
            ended_unix_ms=ended,
            result=None,
            error=str(err),
        )


def _fault_summary(
    attempts: Sequence[dict],
    required: int,
    *,
    label: str,
) -> dict:
    landed = [a for a in attempts if a.get("landed")]
    return {
        "label": label,
        "required": required,
        "landed": len(landed),
        "attempts": list(attempts),
        "ok": len(landed) >= required,
        "landed_steps": [a.get("step") for a in landed],
    }


def run_arm(
    context: Dict[str, Any],
    arm: str,
    *,
    repeat_index: int,
    ferun_bin: Optional[str],
    allow_apply: bool,
    order: str = "a-then-b",
) -> Dict[str, Any]:
    if arm not in ("a", "b"):
        raise ExperimentError(f"unknown arm {arm!r}")
    root = Path(context["root"])
    run = Path(context["run"])
    repeat_logs_dir = Path(context["logs"]) / f"repeat-{repeat_index:03d}"
    results_dir = Path(context["results"]) / f"repeat-{repeat_index:03d}" / arm
    logs_dir = repeat_logs_dir / arm
    remove_tree(results_dir)
    remove_tree(logs_dir)
    results_dir.mkdir(parents=True, exist_ok=True)
    (results_dir / "audit").mkdir(parents=True, exist_ok=True)
    mode = str(context.get("mode") or "local")
    capability = apply_capability()
    if arm == "b":
        blocked_reason = None
        if not allow_apply:
            blocked_reason = (
                "Arm B mutation core requires explicit --allow-apply; refusing to "
                "produce a no-op success"
            )
        elif not capability["supported"]:
            blocked_reason = capability["reason"]
        if blocked_reason:
            arm_result = {
                "schema": "ferun.experiment.arm/v1",
                "arm": arm,
                "repeat": repeat_index,
                "order": order,
                "status": "blocked",
                "baseline_status": "not-run",
                "apply_capability": capability,
                "blocked_reason": blocked_reason,
                "blocked_cells": [
                    {"cell": "arm-b", "status": "blocked", "reason": blocked_reason}
                ],
                "steps": [],
                "failures": [],
                "uncertainties": [],
                "dedupe_faults": {
                    "label": "dedupe-kill",
                    "applicable": True,
                    "status": "blocked",
                    "required": 0,
                    "landed": 0,
                    "attempts": [],
                    "landed_steps": [],
                    "ok": False,
                    "blocked_reason": blocked_reason,
                },
                "build_faults": {
                    "label": "build-kill",
                    "applicable": True,
                    "status": "blocked",
                    "required": 0,
                    "landed": 0,
                    "attempts": [],
                    "landed_steps": [],
                    "ok": False,
                    "blocked_reason": blocked_reason,
                },
                "df": {"samples": 0, "raw": []},
            }
            write_json(results_dir / "arm.json", arm_result)
            log(f"arm B repeat {repeat_index} blocked: {blocked_reason}")
            return arm_result
    pins = load_pins(Path(context["pins_path"]))
    schedule = load_schedule(root / "schedule.json")
    log(f"reset repeat {repeat_index} arm {arm.upper()} from the canonical snapshot")
    reset = reset_run(context)
    if not reset.get("structural_equal"):
        raise ExperimentError(
            f"initial state verification failed: {reset.get('structural')}"
        )
    write_json(results_dir / "reset.json", reset)
    for path in (results_dir / "audit", Path(context["logs"]) / f"repeat-{repeat_index:03d}" / arm):
        path.mkdir(parents=True, exist_ok=True)
    registry = ProcessRegistry()
    fingerprint_root, fingerprint_reason = cargo_fingerprint_root(context)
    fingerprint_arm_root = (
        fingerprint_root / f"repeat-{repeat_index:03d}" / arm
        if fingerprint_root is not None
        else None
    )
    cargo = CargoRunner(
        pins,
        context["cargo_bin"],
        Path(context["cargo_home"]),
        repeat_logs_dir,
        offline=True,
        jobs=int(context.get("jobs") or 4),
        registry=registry,
        fingerprint_root=fingerprint_arm_root,
    )
    arm_started_unix_ms = now_unix_ms()
    sampler = DiskSampler(run)
    sampler.start()
    roots = _target_roots(run, pins)
    config_path = Path(context["config_path"])
    ferun: Optional[FerunRunner] = None
    ferun_probe: Optional[dict] = None
    evidence_setup_error: Optional[str] = None
    if arm == "b":
        if not ferun_bin:
            raise ExperimentError("Arm B requires a Ferun binary")
        try:
            evidence = InvocationEvidence.from_context(
                context, scope={"arm": arm, "repeat": repeat_index}
            )
        except Exception as err:
            # Evidence setup failure is reported separately from the
            # experiment verdict; it never silently becomes a pass or a
            # product failure.
            evidence = None
            evidence_setup_error = str(err)
        ferun = FerunRunner(
            ferun_bin,
            config_path,
            logs_dir=repeat_logs_dir,
            allow_apply=allow_apply,
            allowed_target_parent=Path(context["run"]) / "worktrees",
            registry=registry,
            evidence=evidence,
            evidence_setup_error=evidence_setup_error,
        )
        ferun_probe = ferun.probe()
        write_json(results_dir / "ferun-probe.json", ferun_probe)
        if ferun_probe.get("help_exit") != 0:
            raise ExperimentError(
                "Ferun CLI --help failed; formal A/B requires the Task 1 command surface"
            )
        help_text = (ferun_probe.get("help_stdout") or "") + "\n" + (
            ferun_probe.get("help_stderr") or ""
        )
        missing = [
            command
            for command in ("du", "gc", "dedupe")
            if not re.search(rf"\b{re.escape(command)}\b", help_text)
        ]
        if missing:
            raise ExperimentError(
                "Ferun CLI does not expose the provisional command surface; missing: "
                + ", ".join(missing)
            )

    killed_faults_certified = bool(schedule.get("faults", {}).get("certified", True))
    dedupe_candidates = schedule["faults"]["dedupe_kills"]["candidates"]
    build_candidates = schedule["faults"]["build_kills"]["candidates"]
    overlap_control = schedule.get("faults", {}).get("overlap_control")
    if isinstance(overlap_control, dict):
        overlap_control_step = int(overlap_control.get("step"))
    else:
        overlap_control_step = None
    scheduled_overlap: Optional[dict] = None
    build_candidate_steps = {c["step"] for c in build_candidates}
    dedupe_required = (
        schedule["faults"]["dedupe_kills"]["required"]
        if killed_faults_certified
        else 0
    )
    build_required = (
        schedule["faults"]["build_kills"]["required"]
        if killed_faults_certified
        else 0
    )
    # A kill delay that expires after the build has already exited can never
    # land.  Give the arm a bounded retry budget across the ordered candidates
    # and record each attempt against its exact candidate.
    build_kill_budget = int(schedule["faults"]["build_kills"].get("attempts", 3))
    dedupe_attempts: List[dict] = []
    deferred_faults: List[tuple] = []
    build_attempts: List[dict] = []
    build_landed = 0
    dedupe_landed = 0
    ptrace_state: Dict[str, Any] = {}
    maintenance_counter = [0]
    steps_out: List[dict] = []
    between_maintenance: List[dict] = []
    audit_totals = {
        "records": 0,
        "bytes": 0,
        "executed": 0,
        "native_refusals": 0,
        "actions": {},
        "by_status": {},
        "outcomes": {},
    }
    reclaim_totals = {
        "gc": {"logical_bytes": 0, "reclaimable_bytes": 0},
        "dedupe": {"logical_bytes": 0, "reclaimable_bytes": 0},
    }

    def add_audit(audit: dict) -> None:
        if not audit:
            return
        outcome = str(audit.get("outcome") or "unknown")
        audit_totals["outcomes"][outcome] = audit_totals["outcomes"].get(outcome, 0) + 1
        if audit.get("native_refusals"):
            audit_totals["native_refusals"] += int(audit.get("native_refusals") or 0)
        if outcome == "expected_refusal":
            # Native refusals are expected concurrency evidence, never an
            # execution or an audited operation.
            return
        audit_totals["records"] += int(audit.get("records") or 0)
        audit_totals["bytes"] += int(audit.get("bytes") or 0)
        audit_totals["executed"] += int(audit.get("executed") or 0)
        for action, count in (audit.get("actions") or {}).items():
            audit_totals["actions"][action] = audit_totals["actions"].get(action, 0) + int(count)
        for status, count in (audit.get("counts") or {}).items():
            audit_totals["by_status"][status] = audit_totals["by_status"].get(status, 0) + int(count)
        command = str(audit.get("command") or "")
        if command in reclaim_totals:
            reclaim_totals[command]["logical_bytes"] += int(audit.get("bytes") or 0)
            reclaim_totals[command]["reclaimable_bytes"] += int(
                audit.get("reclaimable_bytes") or 0
            )
    kill_capability = dedupe_fault_capability(mode=mode)
    if arm == "b" and killed_faults_certified and dedupe_required > 0:
        kill_capability = _fault_capability_for_filesystem(kill_capability, run)
    barrier = RootBarrier()
    fault_fixture: Optional[FaultFixture] = None
    fault_ferun: Optional[FerunRunner] = None
    snapshot_root = context.get("snapshot")
    if (
        arm == "b"
        and ferun is not None
        and mode != "local"
        and kill_capability["supported"]
        and killed_faults_certified
        and dedupe_required > 0
        and snapshot_root
    ):
        # Native fault cells never touch the measured A/B worktrees.  Their
        # own fixture is materialized from the canonical snapshot, warmed at a
        # stable distinct path, and restored for every attempt.  The fixture
        # uses a private Cargo home seeded from the prepared registry cache,
        # never the measured CARGO_HOME.
        def make_fault_cargo(home: Path, logs: Path) -> CargoRunner:
            # Logs are diagnostic evidence and stay under the arm results
            # directory; only the private Cargo home and fixture tree are
            # reclaimed with the owned calibration path.
            return CargoRunner(
                pins,
                context["cargo_bin"],
                home,
                results_dir / "fault-cargo-logs",
                offline=True,
                jobs=int(context.get("jobs") or 4),
            )

        fault_fixture = FaultFixture(
            root,
            source_snapshot=Path(snapshot_root),
            cargo_home_source=Path(context["cargo_home"]),
            cargo_factory=make_fault_cargo,
        )
        resolved_fixture = (
            fault_fixture.base.resolve()
            if fault_fixture.base.exists()
            else fault_fixture.base.absolute()
        )
        resolved_run = run.resolve()
        if (
            resolved_fixture == resolved_run
            or resolved_fixture.is_relative_to(resolved_run)
            or resolved_run.is_relative_to(resolved_fixture)
        ):
            raise ExperimentError(
                "isolated native fault fixture must not alias the measured run "
                f"({resolved_fixture} vs {resolved_run})"
            )
        fault_ferun = FerunRunner(
            ferun_bin,
            config_path,
            logs_dir=repeat_logs_dir,
            allow_apply=allow_apply,
            allowed_target_parent=fault_fixture.run / "worktrees",
            registry=registry,
            evidence=ferun.evidence,
            evidence_setup_error=ferun.evidence_setup_error,
        )
    concurrent_thread: Optional[BackgroundMaintenance] = None
    concurrent_thread_handle: Optional[threading.Thread] = None
    concurrent_stop: Dict[str, Any] = {}
    if arm == "b" and ferun is not None:
        concurrent_thread = BackgroundMaintenance(
            ferun, roots, results_dir, config_path, interval_s=5.0, barrier=barrier
        )
        concurrent_thread.start()

    try:
        for step in schedule["steps"]:
            index = int(step["index"])
            concurrent: Optional[dict] = None
            concurrent_thread_handle = None
            step_kill = None
            is_overlap_control = bool(
                arm == "b"
                and ferun is not None
                and overlap_control_step is not None
                and index == overlap_control_step
                and step.get("concurrent_dedupe")
            )
            candidate_steps = {c["step"] for c in dedupe_candidates}
            if (
                arm == "b"
                and ferun is not None
                and step.get("concurrent_dedupe")
                and (index in candidate_steps or is_overlap_control)
            ):
                candidate = (
                    next(c for c in dedupe_candidates if c["step"] == index)
                    if index in candidate_steps
                    else {"step": index, "delay_ms": 0, "activity_timeout_s": 30}
                )
                should_kill = bool(
                    index in candidate_steps
                    and killed_faults_certified
                    and kill_capability["supported"]
                    and not ptrace_state.get("blocked")
                    and dedupe_landed < dedupe_required
                )
                audit = results_dir / "audit" / f"kill-dedupe-{index:03d}-{now_unix_ms()}.jsonl"
                local_mode = mode == "local"
                method = kill_capability.get("method") or (
                    "local-test-double" if local_mode else "apfs-staged-clone"
                )
                linux_witness = should_kill and method == "linux-fideduperange-ptrace"
                audit_progress = should_kill and local_mode
                staging_scan = should_kill and not local_mode and not linux_witness
                started_event = threading.Event()
                attempt_sequence = (
                    len(dedupe_attempts) + len(deferred_faults) + 1
                )

                isolation: Dict[str, Any] = {
                    "required": bool(should_kill),
                    "step_deferred_until_recovery": bool(should_kill),
                    "overlap_control": bool(is_overlap_control),
                    "method": method,
                }
                if staging_scan or linux_witness:
                    isolation["fixture"] = {
                        "root": str(fault_fixture.base) if fault_fixture is not None else None,
                        "measured_roots": [str(root) for root in roots],
                    }

                def run_concurrent(
                    should_kill: bool = should_kill,
                    audit: Path = audit,
                    candidate: dict = candidate,
                    index: int = index,
                    isolation: Dict[str, Any] = isolation,
                    attempt_sequence: int = attempt_sequence,
                    staging_scan: bool = staging_scan,
                    linux_witness: bool = linux_witness,
                    audit_progress: bool = audit_progress,
                ) -> None:
                    nonlocal dedupe_landed, concurrent, kill_capability
                    try:
                        plan_report: Dict[str, Any] = {}
                        linux_pairs: List[Dict[str, Any]] = []
                        linux_recovery: Optional[Dict[str, Any]] = None
                        plan_destinations: List[str] = []
                        destination_before: List[dict] = []
                        baselines: Dict[Path, dict] = {}
                        fixture_state: Dict[str, Any] = {}
                        fixture_restore: Dict[str, Any] = {}
                        runner = ferun
                        target_roots: Sequence[Path] = roots
                        with barrier.shared(roots):
                            if not should_kill:
                                started_event.set()
                            if should_kill and (staging_scan or linux_witness):
                                if fault_fixture is None or fault_ferun is None:
                                    raise ExperimentError(
                                        "the isolated native fault fixture is unavailable"
                                    )

                                def select_candidates(
                                    candidate_run: Path,
                                    candidate_roots: Sequence[Path],
                                ) -> List[int]:
                                    select_audit = (
                                        results_dir
                                        / "audit"
                                        / f"select-dedupe-{index:03d}-{now_unix_ms()}.jsonl"
                                    )
                                    plan = fault_ferun.mutate(
                                        "dedupe",
                                        candidate_roots,
                                        select_audit,
                                        step_index=index,
                                        arm="b",
                                        apply=False,
                                        label=f"select-dedupe-{index}",
                                        call_site="dedupe-fault-select",
                                    )
                                    report = _fault_plan_report(plan)
                                    try:
                                        return select_fault_fixture_worktrees(
                                            candidate_run, report
                                        )
                                    except ExperimentError:
                                        # Never pretend the pair exists; keep the
                                        # full materialized set available, and
                                        # let the real attempt plan fail closed
                                        # if no destination remains.
                                        indexes = sorted(
                                            {
                                                candidate_index
                                                for root in candidate_roots
                                                if (
                                                    candidate_index := _fixture_worktree_index(
                                                        candidate_run, str(root)
                                                    )
                                                )
                                                is not None
                                            }
                                        )
                                        if not indexes:
                                            raise
                                        return indexes

                                fixture_state = fault_fixture.ensure(
                                    cargo, index, select_candidates
                                )
                                fixture_cargo = fault_fixture.cargo or cargo
                                fixture_restore = fault_fixture.restore()
                                if isinstance(isolation.get("fixture"), dict):
                                    isolation["fixture"]["selected_worktrees"] = list(
                                        fault_fixture.selected
                                    )
                                runner = fault_ferun
                                target_roots = fault_fixture.roots()
                                fault_staging_dirs = [
                                    worktree / "target" / "debug" / "deps"
                                    for worktree in fault_fixture.worktrees()
                                ]
                                fault_staging_keys = {
                                    _fault_path_key(path) for path in fault_staging_dirs
                                }
                                # A read-only plan names the destinations a
                                # staged mutant would replace.  It runs on the
                                # isolated fixture and never writes product or
                                # measured A/B state.
                                plan_audit = (
                                    results_dir
                                    / "audit"
                                    / f"plan-dedupe-{index:03d}-{now_unix_ms()}.jsonl"
                                )
                                plan = fault_ferun.mutate(
                                    "dedupe",
                                    target_roots,
                                    plan_audit,
                                    step_index=index,
                                    arm="b",
                                    apply=False,
                                    label=f"plan-dedupe-{index}",
                                    call_site="dedupe-fault-plan",
                                )
                                plan_report = _fault_plan_report(plan)
                                if linux_witness:
                                    # The witness consumes every ordered live
                                    # clone pair, not just the debug/deps files
                                    # the staging-marker scan looks at.
                                    linux_pairs = canonical_plan_pairs(
                                        fault_fixture.run,
                                        plan_report,
                                        fixture_root=fault_fixture.run,
                                    )
                                    plan_destinations = [
                                        pair["destination"] for pair in linux_pairs
                                    ]
                                else:
                                    for item in plan_report.get("items") or []:
                                        if not isinstance(item, dict):
                                            continue
                                        if item.get("status") != "planned" or item.get("action") != "dedupe-clone":
                                            continue
                                        item_path = item.get("path")
                                        if not isinstance(item_path, str):
                                            continue
                                        parent = Path(item_path).parent
                                        if _fault_path_key(parent) in fault_staging_keys:
                                            plan_destinations.append(item_path)
                                planned_parents = {Path(path).parent for path in plan_destinations}
                                planned_parent_keys = {
                                    _fault_path_key(path) for path in planned_parents
                                }
                                for fixture_index in fault_fixture.selected:
                                    worktree = fault_fixture.worktree(fixture_index)
                                    parent = worktree / "target" / "debug" / "deps"
                                    if (
                                        not linux_witness
                                        and _fault_path_key(parent) not in planned_parent_keys
                                    ):
                                        continue
                                    baseline = _fault_build(
                                        fixture_cargo,
                                        index,
                                        fixture_index,
                                        parent,
                                        "before",
                                        f"-attempt{attempt_sequence}",
                                    )
                                    if baseline["ok"]:
                                        baselines[parent] = baseline
                                if linux_witness and len(baselines) != len(
                                    fault_fixture.selected
                                ):
                                    raise ExperimentError(
                                        "not every isolated candidate had a zero-rebuild Cargo baseline"
                                    )
                                if not baselines:
                                    raise ExperimentError(
                                        "no isolated planned destination had a zero-rebuild Cargo baseline"
                                    )
                                destination_before = destination_snapshot(
                                    _linux_content_paths(linux_pairs)
                                    if linux_witness
                                    else plan_destinations
                                )
                            # An intent marker alone is written before clonefile.
                            if linux_witness:
                                if fault_fixture is None or fault_ferun is None:
                                    raise ExperimentError(
                                        "the isolated native fault fixture is unavailable"
                                    )
                                invoked, linux_recovery = _run_linux_fault_attempt(
                                    cargo=fixture_cargo,
                                    fault_ferun=fault_ferun,
                                    fault_fixture=fault_fixture,
                                    plan_report=plan_report,
                                    step_index=index,
                                    attempt_sequence=attempt_sequence,
                                    baselines=baselines,
                                    isolation=isolation,
                                    measured_root=root,
                                    registry=registry,
                                )
                            else:
                                invoked = runner.mutate(
                                    "dedupe",
                                    target_roots,
                                    audit,
                                    step_index=index,
                                    arm="b",
                                    apply=True,
                                    label=f"kill-dedupe-{index}",
                                    kill_after_activity_ms=candidate["delay_ms"]
                                    if should_kill
                                    else None,
                                    activity_paths=baselines.keys(),
                                    kill_activity_timeout_s=candidate.get(
                                        "activity_timeout_s", 30
                                    ),
                                    audit_progress=audit_progress,
                                    staged_progress=staging_scan,
                                    call_site="concurrent-dedupe",
                                )
                                records = read_audit_slice(audit, invoked.get("audit_offset_before", 0))
                                invoked["audit"] = validate_audit(
                                    records, invoked, expected_complete=not should_kill,
                                    concurrent_partial=None if should_kill else _partial_context(
                                        registry, invoked, "concurrent-cargo-step", {"cargo"},
                                    ),
                                )
                                if runner is not None and runner.evidence is not None:
                                    runner.evidence.attach_audit(
                                        invoked, invoked["audit"], audit_records=records
                                    )
                        if should_kill:
                            if linux_witness:
                                credit = linux_recovery or {
                                    "ok": False,
                                    "reasons": ["Linux witness recovery did not run"],
                                    "fault": False,
                                }
                            elif not staging_scan:
                                credit = {
                                    "ok": fault_landed(invoked),
                                    "reason": "local test double has no staged macOS checkpoint",
                                    "isolation": dict(isolation),
                                }
                            else:
                                staged_item = next(
                                    (
                                        item
                                        for item in (invoked.get("progress_evidence") or [])
                                        if isinstance(item, dict)
                                        and item.get("kind") == "macos-staged-clone"
                                    ),
                                    None,
                                )
                                checkpoint_parent = (
                                    Path(staged_item["path"]).parent
                                    if isinstance(staged_item, dict)
                                    else None
                                )
                                visited = [
                                    item.get("path")
                                    for item in destination_before
                                    if isinstance(item, dict) and isinstance(item.get("path"), str)
                                ]
                                destination_after = destination_snapshot(visited)
                                committed = [
                                    str(record.get("path"))
                                    for record in records
                                    if isinstance(record, dict)
                                    and record.get("action") == "dedupe-clone"
                                    and record.get("status") == "ok"
                                    and isinstance(record.get("path"), str)
                                ]
                                destinations = destination_recovery(
                                    destination_before,
                                    destination_after,
                                    committed,
                                    checkpoint_parent=checkpoint_parent,
                                    checkpoint_sha256=(staged_item or {}).get("staged_sha256"),
                                )
                                checkpoint = dict(invoked.get("checkpoint_integrity") or {})
                                checkpoint_after: Dict[str, Any] = {}
                                baseline = baselines.get(checkpoint_parent)
                                warm: Dict[str, Any] = {
                                    "ok": False,
                                    "reason": "no verified kill, intact destination and matching Cargo baseline",
                                }
                                if (
                                    baseline and destinations["ok"] and invoked["audit"]["ok"]
                                    and fault_landed(invoked)
                                ):
                                    warm = _fault_build(
                                        fixture_cargo, index, baseline["worktree_index"], checkpoint_parent, "after",
                                        f"-attempt{attempt_sequence}",
                                    )
                                    checkpoint_after = verify_staged_checkpoint(
                                        staged_item, roots=baselines,
                                    )
                                drain_after = registry.drain(timeout=30.0)
                                isolation["drain_after"] = drain_after
                                isolation["drained_after"] = bool(
                                    drain_after.get("idle")
                                    and drain_after.get("cancelled") == 0
                                    and drain_after.get("remaining") == 0
                                )
                                recovery = {
                                    "plan": {
                                        "status": plan_report.get("status"),
                                        "planned_destinations": len(plan_destinations),
                                        "snapshotted": len(destination_before),
                                    },
                                    "fixture": {
                                        "setup": fixture_state,
                                        "restore": fixture_restore,
                                    },
                                    "checkpoint": {**checkpoint, "after_build": checkpoint_after},
                                    "staged_mutant": {
                                        "marker_path": checkpoint.get("marker_path"),
                                        "staged_id": checkpoint.get("staged_id"),
                                        "staged_sha256": checkpoint.get("staged_sha256"),
                                        "ok_before_build": checkpoint.get("ok") is True
                                        and checkpoint.get("unchanged") is True,
                                        "ok_after_build": checkpoint_after.get("ok") is True
                                        and checkpoint_after.get("unchanged") is True,
                                    },
                                    "destinations": destinations,
                                    "affected_worktree": {
                                        "path": (baseline or {}).get("worktree"),
                                        "index": (baseline or {}).get("worktree_index"),
                                        "profile": (baseline or {}).get("profile"),
                                    },
                                    "baseline_build": baseline,
                                    "warm_build": warm,
                                }
                                credit = dedupe_kill_credit(invoked, recovery, isolation)
                            if credit["ok"]:
                                dedupe_landed += 1
                            dedupe_attempts.append(
                                {
                                    "step": index,
                                    "landed": credit["ok"],
                                    "alive_at_kill": invoked.get("alive_at_kill"),
                                    "killed": invoked.get("killed"),
                                    "activity_observed": invoked.get("activity_observed"),
                                    "kill_trigger": invoked.get("kill_trigger"),
                                    "freeze": invoked.get("freeze"),
                                    "progress_evidence": invoked.get("progress_evidence"),
                                    "checkpoint_integrity": invoked.get("checkpoint_integrity"),
                                    "termination": invoked.get("termination"),
                                    "process_id": invoked.get("process_id"),
                                    "argv": invoked.get("argv"),
                                    "candidate": candidate,
                                    "fixture": {
                                        "root": str(fault_fixture.base) if fault_fixture is not None else None,
                                        "setup": fixture_state,
                                        "restore": fixture_restore,
                                    },
                                    "exit_code": invoked.get("exit_code"),
                                    "audit_outcome": invoked["audit"].get("outcome"),
                                    "audit_uncertain": not invoked["audit"].get("ok", False),
                                    "isolation": dict(isolation),
                                    "recovery": credit,
                                    "linux_witness": (
                                        invoked.get("linux_witness")
                                        if linux_witness
                                        else None
                                    ),
                                    "linux_evidence": invoked.get("linux_evidence"),
                                    "ptrace_gate": invoked.get("ptrace_gate"),
                                    "ptrace_blocked": bool(invoked.get("ptrace_gate")),
                                }
                            )
                            gate = invoked.get("ptrace_gate")
                            if isinstance(gate, dict) and gate.get("blocked") is True:
                                # An explicit ptrace permission/availability
                                # gate stops fault attempts.  It is neither an
                                # ordinary failure nor an invitation to retry,
                                # elevate, or accept a partial result.
                                ptrace_state.update(gate)
                                kill_capability = {
                                    **kill_capability,
                                    "status": "blocked",
                                    "supported": False,
                                    "reason": (
                                        "Linux own-child ptrace is unavailable: "
                                        f"{gate.get('code')} errno "
                                        f"{gate.get('errno')} ({gate.get('errno_name')})"
                                    ),
                                    "ptrace": dict(gate),
                                }
                        concurrent = invoked
                    except Exception as err:
                        concurrent = {"error": str(err), "audit_uncertain": True}
                        if should_kill:
                            dedupe_attempts.append(
                                {
                                    "step": index,
                                    "landed": False,
                                    "error": str(err),
                                    "isolation": dict(isolation),
                                }
                            )

                if should_kill:
                    # Native fault calibration runs after every measured step
                    # so its allocation and recovery builds are outside the A/B
                    # `df` window entirely.  The candidate order and isolated
                    # fault-window semantics are preserved when it executes.
                    deferred_faults.append((run_concurrent, isolation, index))
                else:
                    concurrent_thread_handle = threading.Thread(
                        target=run_concurrent, name=f"dedupe-kill-{index}", daemon=True
                    )
                    concurrent_thread_handle.start()
                    if is_overlap_control:
                        started_event.wait(timeout=30.0)
                        isolation["control_started"] = started_event.is_set()
            if (
                killed_faults_certified
                and arm in ("a", "b")
                and step["kind"] in ("build", "release")
                and index in build_candidate_steps
                and build_landed < build_required
                and len(build_attempts) < build_kill_budget
            ):
                candidate = next(c for c in build_candidates if c["step"] == index)
                step_kill = candidate
            result = execute_step(
                context, step, cargo, run, results_dir, arm=arm,
                kill_build=step_kill, barrier=barrier,
            )
            inner = result.get("result") or {}
            if concurrent_thread_handle is not None:
                concurrent_thread_handle.join(timeout=1800)
                if concurrent_thread_handle.is_alive():
                    raise ExperimentError("concurrent dedupe did not stop; refusing another restore")
                if concurrent is None:
                    concurrent = {"error": "concurrent dedupe did not report"}
                if is_overlap_control:
                    overlap = overlapping_window(
                        concurrent.get("process_window") or {},
                        (inner.get("cargo") or {}).get("process_window") or {},
                    )
                    control_audit = concurrent.get("audit") or {}
                    control_ok = bool(
                        overlap.get("overlapped") is True
                        and isolation.get("control_started") is True
                        and inner.get("exit_code") == 0
                        and control_audit.get("ok") is True
                    )
                    scheduled_overlap = {
                        "step": index,
                        "kind": step["kind"],
                        "worktree": step.get("worktree"),
                        "reserved_control": True,
                        "overlap": overlap,
                        "cargo_exit_code": inner.get("exit_code"),
                        "dedupe_outcome": control_audit.get("outcome"),
                        "dedupe_audit_ok": control_audit.get("ok"),
                        "ok": control_ok,
                    }
            if step_kill is not None:
                landed = fault_landed(inner)
                if landed:
                    build_landed += 1
                build_attempts.append(
                    {
                        "step": index,
                        "kind": step["kind"],
                        "landed": landed,
                        "alive_at_kill": inner.get("alive_at_kill"),
                        "killed": inner.get("killed"),
                        "activity_observed": inner.get("activity_observed"),
                        "kill_trigger": inner.get("kill_trigger"),
                        "progress_evidence": inner.get("progress_evidence"),
                        "termination": inner.get("termination"),
                        "argv": inner.get("argv"),
                        "candidate": step_kill,
                        "exit_code": inner.get("exit_code"),
                    }
                )
            if concurrent is not None:
                result["concurrent_dedupe"] = concurrent
                add_audit(concurrent.get("audit") or {})
            if scheduled_overlap is not None and scheduled_overlap.get("step") == index:
                result["scheduled_dedupe_overlap"] = scheduled_overlap
            if arm == "b" and ferun is not None:
                result["maintenance"] = _maintenance(
                    ferun, roots, results_dir, index, maintenance_counter,
                    phase="between", barrier=barrier,
                )
                for maintenance in result["maintenance"]:
                    between_maintenance.append(maintenance)
                    add_audit(maintenance.get("audit") or {})
            steps_out.append(result)
            append_jsonl(results_dir / "steps.jsonl", result)

        # Native fault calibration runs after every measured step.  Its
        # private Cargo home, fixture worktrees, warm snapshot, and recovery
        # builds are owned temporary state, so disk sampling is paused for the
        # whole block and a clean final sample is taken only after reclaim.
        if deferred_faults:
            calibration: Dict[str, Any] = {
                "sampler_paused": True,
                "owned_paths": (
                    [str(fault_fixture.base)]
                    if fault_fixture is not None
                    else []
                ),
                "deferred_steps": [step for _, _, step in deferred_faults],
            }
            attempt_start = len(dedupe_attempts)
            sampler.pause()
            try:
                calibration["df_before"] = disk_usage(run)
                if concurrent_thread is not None:
                    concurrent_thread.pause()
                try:
                    for run_fault, fault_isolation, fault_step in deferred_faults:
                        if ptrace_state.get("blocked") or dedupe_landed >= dedupe_required:
                            break
                        if concurrent_thread is not None:
                            fault_isolation["background_paused"] = True
                        drain = registry.drain(timeout=30.0)
                        fault_isolation["drain"] = drain
                        fault_isolation["drained"] = bool(
                            drain.get("idle")
                            and drain.get("cancelled") == 0
                            and drain.get("remaining") == 0
                        )
                        if fault_isolation["drained"]:
                            run_fault()
                            if concurrent is not None:
                                add_audit(concurrent.get("audit") or {})
                        else:
                            dedupe_attempts.append(
                                {
                                    "step": fault_step,
                                    "landed": False,
                                    "error": (
                                        "competing processes did not drain before "
                                        "the fault target"
                                    ),
                                    "isolation": dict(fault_isolation),
                                }
                            )
                finally:
                    if concurrent_thread is not None:
                        concurrent_thread.resume()
            finally:
                if fault_fixture is not None and fault_fixture.snapshot.is_dir():
                    try:
                        calibration["warm_after"] = fault_fixture.verify_warm()
                    except Exception as err:  # noqa: BLE001
                        calibration["warm_after"] = {
                            "ok": False,
                            "error": str(err),
                        }
                if fault_fixture is not None:
                    calibration["reclaim"] = fault_fixture.reclaim()
                calibration["df_after"] = disk_usage(run)
                sampler.resume()
            for attempt in dedupe_attempts[attempt_start:]:
                attempt["calibration"] = calibration
                attempt.setdefault("isolation", {})["calibration"] = calibration
            warm_after = calibration.get("warm_after") or {}
            if "warm_after" in calibration and warm_after.get("ok") is not True:
                for attempt in dedupe_attempts[attempt_start:]:
                    if attempt.get("landed"):
                        attempt["landed"] = False
                        attempt["error"] = (
                            "the warm fixture changed during the fault attempt: "
                            f"{warm_after.get('error') or warm_after}"
                        )
                dedupe_landed = sum(
                    1 for attempt in dedupe_attempts if attempt.get("landed")
                )
    finally:
        try:
            if concurrent_thread is not None:
                concurrent_stop = concurrent_thread.stop()
            registry.cancel_all()
            if (
                registry.active()
                or (concurrent_thread_handle is not None and concurrent_thread_handle.is_alive())
                or (concurrent_thread is not None and not concurrent_stop.get("stopped"))
            ):
                raise ExperimentError("arm process shutdown unproven; refusing another restore")
        finally:
            try:
                # Reclaim only the owned calibration tree and take the final
                # `df` sample without any fault fixture allocation present,
                # on success and on failure.
                if fault_fixture is not None:
                    fault_fixture.reclaim()
                sampler.sample_once()
            finally:
                sampler.stop()

    background_measurements: List[dict] = []
    if concurrent_thread is not None:
        write_json(results_dir / "concurrent-maintenance.json", concurrent_thread.results)
        for invocation in counted_background_invocations(concurrent_thread.results):
            add_audit(invocation.get("audit") or {})
            audit = invocation.get("audit") or {}
            background_measurements.append(
                {
                    "invocation_id": invocation.get("invocation_id"),
                    "sequence": invocation.get("sequence"),
                    "command": invocation.get("command"),
                    "call_site": invocation.get("call_site"),
                    "exit_code": invocation.get("exit_code"),
                    "error": invocation.get("error"),
                    "cancelled": invocation.get("cancelled"),
                    "cancel_requested": invocation.get("cancel_requested"),
                    "cancel_race": invocation.get("cancel_race"),
                    "audit_outcome": audit.get("outcome"),
                    "audit_ok": audit.get("ok"),
                    "audit_records": audit.get("records"),
                    "audit_attributed": audit.get("attributed"),
                    "audit_executed": audit.get("executed"),
                    "native_refusal": audit.get("native_refusal"),
                    "expected_partial": audit.get("expected_partial"),
                    "audit_uncertain": audit.get("uncertain"),
                }
            )
    maintenance_costs_value = maintenance_costs(
        between_maintenance,
        concurrent_thread.results if concurrent_thread is not None else (),
    )

    # Make the post-arm state explicit; dirty tracked files are a failure, but
    # never use `git clean` because target/ is intentionally untracked.
    final_git: List[dict] = []
    for index, worktree in enumerate([_worktree_path(run, i) for i in range(pins.worktrees)]):
        status = git(["status", "--porcelain", "--untracked-files=no"], worktree)
        head = git(["rev-parse", "HEAD"], worktree)
        final_git.append(
            {
                "worktree": index,
                "head": head["stdout"].strip(),
                "dirty": bool(status["stdout"].strip()),
                "status": status["stdout"],
            }
        )
    failures: List[str] = []
    uncertainties: List[str] = []
    for step in steps_out:
        result = step.get("result") or {}
        if step.get("error"):
            failures.append(f"step {step['index']} {step['kind']}: {step['error']}")
        for command, worktree, invocation in cargo_step_invocations(step):
            problem = cargo_evidence_problem(command, invocation)
            if problem:
                failures.append(f"step {step['index']} {command} worktree {worktree}: {problem}")
        if step.get("kind") == "update" and isinstance(result, dict) and result.get("skipped"):
            if (context.get("mode") or "local") == "formal":
                failures.append(
                    f"step {step['index']} formal update was skipped: {result.get('reason')}"
                )
        tests = result.get("tests") if isinstance(result, dict) else None
        if tests and tests.get("failed"):
            failures.append(f"step {step['index']} test failures: {tests['failed']}")
        for maintenance in step.get("maintenance", []):
            audit = maintenance.get("audit") or {}
            if maintenance.get("error") or not audit.get("ok", True):
                uncertainties.append(
                    f"step {step['index']} maintenance {maintenance.get('command')}: "
                    f"{maintenance.get('error') or audit.get('uncertain')}"
                )
        concurrent = step.get("concurrent_dedupe")
        if concurrent and not concurrent.get("ptrace_gate"):
            audit = concurrent.get("audit") or {}
            if concurrent.get("error") or not audit.get("ok", True):
                uncertainties.append(
                    f"step {step['index']} concurrent dedupe: "
                    f"{concurrent.get('error') or audit.get('uncertain')}"
                )
    if any(item["dirty"] for item in final_git):
        failures.append("tracked files remain dirty after the arm")
    if concurrent_thread is not None:
        for invocation in concurrent_thread.results:
            if invocation.get("cancelled"):
                continue
            audit = invocation.get("audit") or {}
            if invocation.get("error") or not audit.get("ok", True):
                uncertainties.append(
                    f"concurrent maintenance: {invocation.get('command')}: "
                    f"{invocation.get('error') or audit.get('uncertain')}"
                )
    if killed_faults_certified:
        for attempt in dedupe_attempts:
            if attempt.get("audit_uncertain") and not attempt.get("ptrace_blocked"):
                uncertainties.append(
                    f"dedupe kill at step {attempt.get('step')} produced uncertain audit evidence"
                )
    if arm == "b" and overlap_control_step is not None:
        if scheduled_overlap is None:
            uncertainties.append(
                "the reserved ordinary Cargo/dedupe overlap control did not execute"
            )
        elif not scheduled_overlap.get("ok"):
            uncertainties.append(
                "the reserved ordinary Cargo/dedupe overlap control was not a real overlap"
            )
    build_faults: dict
    if not killed_faults_certified:
        dedupe_faults = {
            "label": "dedupe-kill",
            "applicable": False,
            "status": "not-certified",
            "certified": False,
            "capability": kill_capability,
            "required": 0,
            "landed": 0,
            "attempts": [],
            "landed_steps": [],
            "ok": None,
            "reason": schedule["faults"].get("reason"),
            "not_certified": list(schedule["faults"].get("not_certified") or []),
        }
        build_faults = {
            "label": "build-kill",
            "applicable": False,
            "status": "not-certified",
            "certified": False,
            "required": 0,
            "landed": 0,
            "attempts": [],
            "landed_steps": [],
            "ok": None,
            "reason": schedule["faults"].get("reason"),
            "not_certified": list(schedule["faults"].get("not_certified") or []),
        }
        blocked_cells: List[dict] = []
    elif arm == "a":
        dedupe_faults = {
            "label": "dedupe-kill",
            "applicable": False,
            "status": "not-applicable",
            "capability": kill_capability,
            "required": 0,
            "landed": 0,
            "attempts": [],
            "landed_steps": [],
            "ok": True,
        }
        blocked_cells: List[dict] = []
    elif not kill_capability["supported"]:
        landed_attempts = [a for a in dedupe_attempts if a.get("landed")]
        dedupe_faults = {
            "label": "dedupe-kill",
            "applicable": True,
            "status": "blocked",
            "capability": kill_capability,
            "required": dedupe_required,
            "landed": len(landed_attempts),
            "attempts": list(dedupe_attempts),
            "landed_steps": [a.get("step") for a in landed_attempts],
            "ok": False,
            "blocked_reason": kill_capability["reason"],
        }
        blocked_cells = [
            {
                "cell": "dedupe-kill",
                "status": "blocked",
                "reason": kill_capability["reason"],
                "baseline_steps": len(steps_out),
            }
        ]
    else:
        dedupe_faults = _fault_summary(
            dedupe_attempts or [], dedupe_required, label="dedupe-kill"
        )
        dedupe_faults["applicable"] = True
        dedupe_faults["status"] = "ok" if dedupe_faults["ok"] else "unverified"
        dedupe_faults["capability"] = kill_capability
        blocked_cells = []
    if killed_faults_certified:
        build_faults = _fault_summary(
            build_attempts or [], build_required, label="build-kill"
        )
        build_faults["status"] = "ok" if build_faults["ok"] else "failed"
        if arm == "b" and not dedupe_faults["ok"] and dedupe_faults["status"] != "blocked":
            uncertainties.append("fewer than two verified dedupe checkpoint kills landed")
        if not build_faults["ok"]:
            uncertainties.append("no build process was verified checkpointed and killed")
    matched_build = [
        a["step"] for a in build_attempts if a.get("landed")
    ]
    if arm == "a":
        order_detail = order
    else:
        order_detail = order
    status = "ok"
    if failures:
        status = "failed"
    if uncertainties:
        status = "uncertain" if status == "ok" else "failed"
    if status == "ok" and blocked_cells:
        status = "blocked"
    baseline_status = "ok"
    if failures:
        baseline_status = "failed"
    elif uncertainties:
        baseline_status = "uncertain"
    arm_ended_unix_ms = now_unix_ms()
    arm_result = {
        "schema": "ferun.experiment.arm/v1",
        "arm": arm,
        "repeat": repeat_index,
        "order": order_detail,
        "started_at": utc_now_iso(),
        "started_unix_ms": arm_started_unix_ms,
        "ended_unix_ms": arm_ended_unix_ms,
        "wall_ms": arm_ended_unix_ms - arm_started_unix_ms,
        "maintenance_total_ms": (
            maintenance_costs_value["total_ms"]
            + maintenance_costs_value["concurrent_total_ms"]
        ),
        "maintenance_ms_by_command": maintenance_costs_value["by_command"],
        "concurrent_maintenance_ms_by_command": maintenance_costs_value[
            "concurrent_by_command"
        ],
        "concurrent_maintenance_total_ms": maintenance_costs_value[
            "concurrent_total_ms"
        ],
        "maintenance_errors": maintenance_costs_value["errors"],
        "concurrent_maintenance_stop": concurrent_stop,
        "apply_capability": apply_capability(),
        "audit_totals": audit_totals,
        "reclaim_totals": reclaim_totals,
        "cargo_fingerprint": {
            "enabled": fingerprint_arm_root is not None,
            "filter": "cargo::core::compiler::fingerprint=info",
            "root": str(fingerprint_arm_root) if fingerprint_arm_root is not None else None,
            "reason": fingerprint_reason,
            "logs": list(cargo.fingerprint_records),
        },
        "status": status,
        "baseline_status": baseline_status,
        "blocked_cells": blocked_cells,
        "reset": reset,
        "ferun_probe": ferun_probe,
        "steps": steps_out,
        "dedupe_faults": dedupe_faults,
        "build_faults": build_faults,
        "faults_certified": killed_faults_certified,
        "build_landed_steps": matched_build,
        "df": sampler.summary(),
        "final_git": final_git,
        "final_tree": tree_usage(run),
        "failures": failures,
        "uncertainties": uncertainties,
        "maintenance_invocations": maintenance_counter[0],
        "concurrent_maintenance": len(concurrent_thread.results) if concurrent_thread else 0,
        "concurrent_maintenance_results": background_measurements,
        "scheduled_dedupe_overlap": scheduled_overlap,
    }
    if not killed_faults_certified:
        arm_result["faults_not_certified"] = list(
            schedule["faults"].get("not_certified") or []
        )
    if arm == "b":
        if ferun is not None and ferun.evidence is not None:
            arm_result["invocation_evidence"] = ferun.evidence.finish()
        elif evidence_setup_error is not None:
            arm_result["invocation_evidence"] = {
                "enabled": True,
                "complete": False,
                "setup_error": evidence_setup_error,
            }
        else:
            arm_result["invocation_evidence"] = {"enabled": False}
    write_json(results_dir / "arm.json", arm_result)
    log(
        f"arm {arm.upper()} repeat {repeat_index} finished: {status} "
        f"({len(steps_out)} steps, df peak {arm_result['df'].get('peak_used_bytes')})"
    )
    return arm_result


def run_dedupe_only(
    context: Dict[str, Any],
    *,
    ferun_bin: str,
    allow_apply: bool,
) -> Dict[str, Any]:
    """Separate evidence that an apply-only dedupe pass causes zero rebuilds."""
    run = Path(context["run"])
    results_dir = Path(context["results"]) / "dedupe-only"
    logs_dir = Path(context["logs"]) / "dedupe-only"
    remove_tree(results_dir)
    remove_tree(logs_dir)
    results_dir.mkdir(parents=True, exist_ok=True)
    logs_dir.mkdir(parents=True, exist_ok=True)
    capability = apply_capability()
    blocked_reason = None
    if not allow_apply:
        blocked_reason = "dedupe-only requires explicit --allow-apply"
    elif not capability["supported"]:
        blocked_reason = capability["reason"]
    if blocked_reason:
        result = {
            "schema": "ferun.experiment.dedupe-only/v1",
            "status": "blocked",
            "apply_capability": capability,
            "blocked_reason": blocked_reason,
            "baseline": [],
            "dedupe": None,
            "after": [],
            "all_zero_rebuild": False,
            "verdict": {
                "ok": False,
                "reasons": [blocked_reason],
                "audited_clones": 0,
                "baseline_warm": False,
                "zero_after": False,
                "audit_ok": False,
            },
        }
        write_json(results_dir / "result.json", result)
        return result
    pins = load_pins(Path(context["pins_path"]))
    reset = reset_run(context)
    if not reset.get("structural_equal"):
        raise ExperimentError(f"dedupe-only reset failed: {reset.get('structural')}")
    registry = ProcessRegistry()
    cargo = CargoRunner(
        pins,
        context["cargo_bin"],
        Path(context["cargo_home"]),
        logs_dir,
        offline=True,
        jobs=int(context.get("jobs") or 4),
        registry=registry,
    )
    dedupe_evidence_setup_error: Optional[str] = None
    try:
        dedupe_evidence = InvocationEvidence.from_context(
            context, scope={"arm": "dedupe-only", "repeat": None}
        )
    except Exception as err:
        dedupe_evidence = None
        dedupe_evidence_setup_error = str(err)
    ferun = FerunRunner(
        ferun_bin,
        Path(context["config_path"]),
        logs_dir=logs_dir,
        allow_apply=allow_apply,
        allowed_target_parent=Path(context["run"]) / "worktrees",
        registry=registry,
        evidence=dedupe_evidence,
        evidence_setup_error=dedupe_evidence_setup_error,
    )
    roots = _target_roots(run, pins)
    baseline = []
    for index in range(pins.worktrees):
        baseline.append(cargo.build_json(9001, "dedupe-only", index, _worktree_path(run, index)))
    # A baseline that still compiles is not a warm state; the zero-rebuild
    # claim after dedupe would be meaningless.
    audit_parent = results_dir / "audit"
    audit_parent.mkdir(parents=True, exist_ok=True)
    audit = audit_parent / f"audit-{now_unix_ms()}.jsonl"
    barrier = RootBarrier()
    with barrier.shared(roots):
        dedupe = ferun.mutate(
            "dedupe",
            roots,
            audit,
            step_index=9002,
            arm="dedupe-only",
            apply=True,
            label="dedupe-only",
            call_site="dedupe-only",
        )
        dedupe_audit_records = read_audit_slice(audit, 0)
        dedupe["audit"] = validate_audit(
            dedupe_audit_records, dedupe, require_clone=True
        )
        if ferun.evidence is not None:
            ferun.evidence.attach_audit(
                dedupe,
                dedupe["audit"],
                audit_records=dedupe_audit_records,
            )
    after = []
    for index in range(pins.worktrees):
        build = cargo.build_json(9003, "dedupe-only", index, _worktree_path(run, index))
        after.append(
            {
                "worktree": index,
                "zero_rebuild": build.get("zero_rebuild"),
                "exit_code": build.get("exit_code"),
            }
        )
    verdict = dedupe_only_verdict(baseline, dedupe, after)
    registry.cancel_all()
    if registry.active():
        raise ExperimentError("dedupe-only process shutdown unproven; refusing another restore")
    if dedupe_evidence is not None:
        invocation_evidence = dedupe_evidence.finish()
    elif dedupe_evidence_setup_error is not None:
        invocation_evidence = {
            "enabled": True,
            "complete": False,
            "setup_error": dedupe_evidence_setup_error,
        }
    else:
        invocation_evidence = {"enabled": False}
    result = {
        "schema": "ferun.experiment.dedupe-only/v1",
        "status": "ok" if verdict["ok"] else "failed",
        "reset": reset,
        "baseline": baseline,
        "dedupe": dedupe,
        "after": after,
        "all_zero_rebuild": verdict["zero_after"],
        "verdict": verdict,
        "invocation_evidence": invocation_evidence,
    }
    write_json(results_dir / "result.json", result)
    return result


def run_all(
    root: os.PathLike,
    *,
    ferun_bin: Optional[str],
    allow_apply: bool,
    repeats_override: Optional[int] = None,
    iterations_override: Optional[int] = None,
    include_dedupe_only: bool = True,
) -> Dict[str, Any]:
    context = load_context(root)
    repeats = int(repeats_override or context["repeats"])
    if iterations_override and int(iterations_override) != int(context["iterations"]):
        raise ExperimentError(
            "iterations are baked into the prepared schedule and cannot be changed after prepare"
        )
    arm_results: List[dict] = []
    for repeat in range(repeats):
        order = arm_order_for(int(context["seed"]), repeat)
        order_label = "-then-".join(order)
        for arm in order:
            result = run_arm(
                context,
                arm,
                repeat_index=repeat,
                ferun_bin=ferun_bin,
                allow_apply=allow_apply,
                order=order_label,
            )
            arm_results.append(result)
    dedupe_only = None
    if ferun_bin and include_dedupe_only:
        dedupe_only = run_dedupe_only(context, ferun_bin=ferun_bin, allow_apply=allow_apply)
    return {
        "context": context,
        "arms": arm_results,
        "dedupe_only": dedupe_only,
    }
