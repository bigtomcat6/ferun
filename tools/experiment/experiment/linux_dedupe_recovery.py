"""Integration of the Linux ``FIDEDUPERANGE`` witness into fault recovery.

The witness module proves the live kernel/ioctl/audit boundary for one exact
owned Ferun child.  This module builds its inputs from a real isolated fixture,
keeps the child single-owner, proves the surrounding recovery conditions, and
turns the witness report into fault-cell credit.  A witness boolean alone is
never credit: every planned pre/post byte, lock, audit record, later entry,
kill/reap signal, off-volume evidence file, and same-workload zero-rebuild
proof has to agree in the same attempt.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import signal
import stat
import threading
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence

from .linux_dedupe_fault import (
    AUDIT_ACTION,
    AUDIT_SCHEMA,
    WITNESS_SCHEMA,
    FileIdentity,
    LinuxDedupeFaultError,
    PlanDocument,
    PlanPair,
    capture_file_identity,
    load_plan,
    mount_for,
    path_is_within,
    read_mountinfo,
    verify_audit_completion,
)
from .util import sha256_file

LINUX_FAULT_SCHEMA = "ferun.experiment.linux-dedupe-recovery/v1"
# Only a native permission/availability denial is a blocked gate.  A lost
# child, ownership failure, or invalid ABI is a hard fault-evidence failure,
# never a permission result that could be reported as a pass.
PTRACE_BLOCK_CODES = {
    "ptrace_permission_denied",
    "ptrace_syscall_info_unavailable",
}
FIDEDUPERANGE_IOCTL = 0xC0189436
SNAPSHOT_FIELDS = ("exists", "regular", "dev", "ino", "size", "mtime_ns", "sha256")
LOCK_LINE_RE = re.compile(
    r"^\d+:\s+\S+\s+\S+\s+\S+\s+(-?\d+)\s+"
    r"([0-9a-fA-F]+):([0-9a-fA-F]+):(\d+)\s+"
)


class LinuxRecoveryError(RuntimeError):
    """A fail-closed integration error with a stable code and optional errno."""

    def __init__(self, code: str, detail: str, *, errno: Optional[int] = None) -> None:
        self.code = code
        self.detail = detail
        self.errno = errno
        self.errno_name = (
            os.strerror(errno) if errno is not None else None
        )
        suffix = f" (errno {errno})" if errno is not None else ""
        super().__init__(f"{code}: {detail}{suffix}")


def _require(
    condition: bool, code: str, detail: str, *, errno: Optional[int] = None
) -> None:
    if not condition:
        raise LinuxRecoveryError(code, detail, errno=errno)


def _path_key(path: Any) -> str:
    return os.path.normcase(os.path.realpath(str(path)))


def _identity_dict(value: FileIdentity) -> Dict[str, int]:
    return {
        "dev": value.dev,
        "ino": value.ino,
        "mode": value.mode,
        "nlink": value.nlink,
        "size": value.size,
    }


def _identity_matches(value: Any, identity: Mapping[str, Any]) -> bool:
    return bool(
        isinstance(value, Mapping)
        and val_matches(value, identity, ("dev", "ino", "mode", "nlink", "size"))
    )


def val_matches(value: Mapping[str, Any], expected: Mapping[str, Any], fields: Sequence[str]) -> bool:
    for field in fields:
        actual = value.get(field)
        target = expected.get(field)
        if type(actual) is not type(target) or actual != target:
            return False
    return True


def ptrace_gate(error: BaseException) -> Optional[Dict[str, Any]]:
    """Classify an explicit ptrace availability/permission failure.

    This is a first-class blocked gate with the kernel errno.  It is separate
    from a generic fault failure and must never be retried to manufacture a
    pass or resolved by elevation.
    """

    if not isinstance(error, LinuxDedupeFaultError):
        return None
    if error.code not in PTRACE_BLOCK_CODES:
        return None
    return {
        "blocked": True,
        "code": error.code,
        "message": error.detail,
        "errno": error.errno,
        "errno_name": error.errno_name,
        "elevation": False,
        "retry_to_pass": False,
    }


def fixture_volume_root(fixture_root: Path) -> Path:
    """Return the exact XFS mountpoint that contains the isolated fixture."""

    fixture = Path(os.path.realpath(fixture_root))
    mount = mount_for(fixture, read_mountinfo())
    _require(
        mount.fstype == "xfs",
        "fixture_not_xfs",
        f"fixture mount {mount.mountpoint} is {mount.fstype!r}, not xfs",
    )
    return Path(os.path.realpath(mount.mountpoint))


def canonical_plan_pairs(
    run: Path,
    plan_report: Mapping[str, Any],
    *,
    fixture_root: Path,
) -> List[Dict[str, Any]]:
    """Re-read the live dry-run plan into ordered immutable witness pairs."""

    run_resolved = Path(os.path.realpath(run))
    fixture_resolved = Path(os.path.realpath(fixture_root))
    pairs: List[Dict[str, Any]] = []
    destinations: set[str] = set()
    for item in plan_report.get("items") or []:
        if not isinstance(item, Mapping):
            continue
        if item.get("status") != "planned" or item.get("action") != "dedupe-clone":
            continue
        source_value = item.get("source")
        destination_value = item.get("path")
        _require(
            isinstance(source_value, str) and bool(source_value),
            "plan_pair_invalid",
            "planned dedupe-clone item has no source path",
        )
        _require(
            isinstance(destination_value, str) and bool(destination_value),
            "plan_pair_invalid",
            "planned dedupe-clone item has no destination path",
        )
        raw_source = Path(source_value)
        raw_destination = Path(destination_value)
        _require(
            raw_source.is_absolute() and raw_destination.is_absolute(),
            "plan_path_not_absolute",
            f"planned pair is not absolute: {source_value!r} {destination_value!r}",
        )
        _require(
            os.pardir not in raw_source.parts
            and os.pardir not in raw_destination.parts,
            "plan_path_has_parent",
            f"planned pair contains '..': {source_value!r} {destination_value!r}",
        )
        source = Path(os.path.realpath(raw_source))
        destination = Path(os.path.realpath(raw_destination))
        _require(
            source.is_absolute() and destination.is_absolute(),
            "plan_path_not_absolute",
            f"planned pair is not absolute: {source} {destination}",
        )
        _require(
            path_is_within(source, fixture_resolved)
            and path_is_within(destination, fixture_resolved),
            "plan_path_outside_fixture",
            f"planned pair leaves the isolated fixture: {source} {destination}",
        )
        _require(
            path_is_within(destination, run_resolved),
            "plan_path_outside_fixture_run",
            f"planned destination is outside the isolated run: {destination}",
        )
        _require(
            source != destination,
            "plan_pair_same_path",
            f"planned pair uses the same path twice: {source}",
        )
        destination_key = _path_key(destination)
        _require(
            destination_key not in destinations,
            "duplicate_plan_destination",
            f"dry-run plan repeats a destination: {destination}",
        )
        try:
            source_info = source.lstat()
            destination_info = destination.lstat()
        except OSError as err:
            raise LinuxRecoveryError(
                "fixture_file_missing",
                f"cannot stat planned pair before the witness: {err}",
                errno=err.errno,
            ) from err
        _require(
            stat.S_ISREG(source_info.st_mode)
            and stat.S_ISREG(destination_info.st_mode)
            and source_info.st_nlink == 1
            and destination_info.st_nlink == 1,
            "fixture_file_not_regular",
            f"planned pair is not two single-link regular files: {source} {destination}",
        )
        _require(
            source_info.st_size > 0 and source_info.st_size == destination_info.st_size,
            "fixture_file_size_mismatch",
            "planned pair is empty or its endpoints differ in size",
        )
        try:
            source_digest = sha256_file(source)
            destination_digest = sha256_file(destination)
        except OSError as err:
            raise LinuxRecoveryError(
                "fixture_file_unreadable",
                f"cannot hash planned pair before the witness: {err}",
                errno=err.errno,
            ) from err
        _require(
            source_digest == destination_digest,
            "plan_pair_digest_mismatch",
            f"dry-run planned pair is not byte-identical: {source} {destination}",
        )
        source_identity = capture_file_identity(
            source, fixture_resolved, expected_size=source_info.st_size
        )
        destination_identity = capture_file_identity(
            destination, fixture_resolved, expected_size=source_info.st_size
        )
        destinations.add(destination_key)
        pairs.append(
            {
                "index": len(pairs),
                "source": str(source),
                "destination": str(destination),
                "size": int(source_info.st_size),
                "sha256": source_digest,
                "source_identity": _identity_dict(source_identity),
                "destination_identity": _identity_dict(destination_identity),
            }
        )
    _require(
        len(pairs) >= 2,
        "plan_needs_later_pair",
        "the live fixture plan has fewer than two ordered clone pairs",
    )
    return pairs


def write_plan_document(
    path: Path,
    *,
    fixture_root: Path,
    volume_root: Path,
    pairs: Sequence[Mapping[str, Any]],
    locks: Sequence[Path],
) -> PlanDocument:
    """Freeze one exact witness plan; unknown fields never enter the file."""

    document = {
        "schema": "ferun.experiment.linux-dedupe-plan/v1",
        "fixture_root": str(Path(os.path.realpath(fixture_root))),
        "volume_root": str(Path(os.path.realpath(volume_root))),
        "pairs": [
            {
                "source": str(pair["source"]),
                "destination": str(pair["destination"]),
                "size": int(pair["size"]),
                "sha256": str(pair["sha256"]),
            }
            for pair in pairs
        ],
        "locks": [str(Path(os.path.realpath(lock))) for lock in locks],
    }
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + f".tmp-{os.getpid()}")
    temporary.write_text(
        json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    os.replace(temporary, path)
    return load_plan(path)


def expected_fixture_locks(worktrees: Iterable[Path]) -> List[Path]:
    """The real legacy Cargo lock each mutated fixture target root guards."""

    locks: List[Path] = []
    for worktree in worktrees:
        lock = Path(worktree) / "target" / "debug" / ".cargo-lock"
        _require(
            lock.is_absolute(),
            "lock_path_not_absolute",
            f"fixture Cargo lock is not absolute: {lock}",
        )
        try:
            info = lock.lstat()
        except OSError as err:
            raise LinuxRecoveryError(
                "lock_missing",
                f"fixture Cargo lock is missing: {lock}",
                errno=err.errno,
            ) from err
        _require(
            stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
            "lock_not_regular",
            f"fixture Cargo lock is not a single-link regular file: {lock}",
        )
        locks.append(Path(os.path.realpath(lock)))
    _require(bool(locks), "lock_missing", "no fixture Cargo lock was supplied")
    return locks


def parse_lock_owners(text: str) -> Dict[str, List[int]]:
    """Map ``/proc/locks`` device:inode keys to the holding process ids."""

    owners: Dict[str, List[int]] = {}
    for line in text.splitlines():
        if "->" in line:
            # A blocked waiter does not hold the lock.
            continue
        match = LOCK_LINE_RE.match(line)
        if not match:
            continue
        pid = int(match.group(1))
        if pid <= 0:
            continue
        key = f"{int(match.group(2), 16):02x}:{int(match.group(3), 16):02x}:{match.group(4)}"
        owners.setdefault(key, []).append(pid)
    return owners


def _lock_key(path: Path) -> str:
    info = path.lstat()
    return f"{os.major(info.st_dev):02x}:{os.minor(info.st_dev):02x}:{info.st_ino}"


class LinuxLockMonitor(threading.Thread):
    """Observe the exact fixture locks by inode while the owned child runs.

    Reading ``/proc/locks`` is non-perturbing: the monitor never acquires a
    lock, so the traced child keeps sole ownership of its process and locks.
    """

    def __init__(
        self,
        locks: Sequence[Path],
        *,
        proc_locks: Path = Path("/proc/locks"),
        interval_s: float = 0.005,
    ) -> None:
        super().__init__(name="ferun-linux-lock-monitor", daemon=True)
        self.locks = [Path(lock) for lock in locks]
        self.proc_locks = Path(proc_locks)
        self.interval_s = float(interval_s)
        self._halt = threading.Event()
        self.entries: Dict[str, Dict[str, Any]] = {}
        self.error: Optional[str] = None
        try:
            self.keys = {str(lock): _lock_key(lock) for lock in self.locks}
        except OSError as err:
            self.keys = {}
            self.error = f"cannot identify fixture lock: {err}"
        for path, key in self.keys.items():
            self.entries[path] = {
                "path": path,
                "key": key,
                "samples": 0,
                "held_samples": 0,
                "held_by_pids": [],
            }

    def sample_once(self) -> None:
        if not self.keys:
            return
        try:
            text = self.proc_locks.read_text(encoding="utf-8")
        except OSError as err:
            self.error = f"cannot read {self.proc_locks}: {err}"
            return
        owners = parse_lock_owners(text)
        for path, key in self.keys.items():
            entry = self.entries[path]
            entry["samples"] += 1
            pids = owners.get(key) or []
            if pids:
                entry["held_samples"] += 1
                entry["held_by_pids"] = sorted(
                    set(entry["held_by_pids"]) | set(pids)
                )

    def run(self) -> None:
        while not self._halt.is_set():
            self.sample_once()
            self._halt.wait(self.interval_s)

    def stop(self) -> Dict[str, Any]:
        self._halt.set()
        self.join(timeout=10.0)
        self.sample_once()
        return self.evidence()

    def evidence(self) -> Dict[str, Any]:
        locks = [dict(self.entries[path]) for path in sorted(self.entries)]
        observed = all(entry["samples"] > 0 for entry in locks)
        return {
            "schema": LINUX_FAULT_SCHEMA + "/locks",
            "source": str(self.proc_locks),
            "sampling": "read-only-/proc/locks",
            "ok": self.error is None and bool(locks) and observed,
            "observed": observed,
            "error": self.error,
            "locks": locks,
        }


def reacquire_locks(locks: Sequence[Path], *, after_reap: bool) -> Dict[str, Any]:
    """Prove every expected lock is free again after the owned child reaped."""

    try:
        import fcntl
    except ImportError:  # pragma: no cover - Windows stays NOT RUN
        return {
            "schema": LINUX_FAULT_SCHEMA + "/reacquire",
            "ok": False,
            "after_reap": bool(after_reap),
            "error": "fcntl is unavailable on this platform",
            "locks": [],
        }
    results: List[Dict[str, Any]] = []
    for lock in locks:
        record: Dict[str, Any] = {"path": str(lock), "acquired": False, "errno": None}
        fd: Optional[int] = None
        try:
            fd = os.open(lock, os.O_RDONLY | os.O_CLOEXEC)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                record["acquired"] = True
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
        except BlockingIOError as err:
            record["errno"] = err.errno
        except OSError as err:
            record["errno"] = err.errno
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        results.append(record)
    ok = bool(after_reap) and bool(results) and all(
        record["acquired"] is True for record in results
    )
    return {
        "schema": LINUX_FAULT_SCHEMA + "/reacquire",
        "ok": ok,
        "after_reap": bool(after_reap),
        "error": None if ok else "a fixture lock was not reacquirable after reap",
        "locks": results,
    }


def fault_evidence_paths(
    ferun: Any,
    *,
    step_index: int,
    attempt_index: int,
) -> Dict[str, Path]:
    """Create one unique off-measurement evidence/audit/plan directory."""

    evidence = getattr(ferun, "evidence", None)
    _require(
        evidence is not None,
        "evidence_unavailable",
        "the Linux witness requires the configured off-volume invocation evidence root",
    )
    root = Path(evidence.session_root) / "fault-dedupe"
    token = (
        f"step-{int(step_index):03d}-attempt-{int(attempt_index):04d}-"
        f"{os.getpid()}-{os.urandom(5).hex()}"
    )
    base = root / token
    try:
        base.mkdir(parents=True, exist_ok=False, mode=0o700)
        os.chmod(base, 0o700)
    except OSError as err:
        raise LinuxRecoveryError(
            "evidence_dir_unavailable",
            f"cannot create unique fault evidence directory {base}: {err}",
            errno=err.errno,
        ) from err
    return {
        "base": base,
        "plan": base / "plan.json",
        "evidence": base / "witness",
        "audit": base / "audit.jsonl",
    }


def _plan_pairs(pairs: Sequence[Mapping[str, Any]]) -> List[PlanPair]:
    return [
        PlanPair(
            source=Path(str(pair["source"])),
            destination=Path(str(pair["destination"])),
            size=int(pair["size"]),
            sha256=str(pair["sha256"]),
        )
        for pair in pairs
    ]


def linux_witness_landed(witness: Mapping[str, Any]) -> bool:
    """True only for a completed full-file pair, a distinct later entry, and SIGKILL."""

    if witness.get("schema") != WITNESS_SCHEMA:
        return False
    if witness.get("ok") is not True or witness.get("credit") is not True:
        return False
    if witness.get("error") is not None:
        return False
    completed = witness.get("completed_pairs") or []
    stopped = witness.get("stopped_at")
    kill = witness.get("kill")
    child = witness.get("child") or {}
    if not completed or not isinstance(stopped, Mapping) or not isinstance(kill, Mapping):
        return False
    completed_indexes = {
        item.get("index") for item in completed if isinstance(item, Mapping)
    }
    if not completed_indexes or stopped.get("index") in completed_indexes:
        return False
    counts = witness.get("counts") or {}
    status = kill.get("status") or {}
    return bool(
        counts.get("later_pair_entry") == 1
        and counts.get("completed_pairs") == len(completed)
        and stopped.get("phase") == "syscall-entry-before-kernel-execution"
        and kill.get("credit_eligible") is True
        and kill.get("reaped") is True
        and kill.get("signal") == signal.SIGKILL
        and kill.get("natural_exit") is False
        and status.get("signaled") is True
        and status.get("term_signal") == signal.SIGKILL
        and child.get("reaped") is True
        and child.get("pid") == kill.get("pid")
    )


def linux_witness_proof(
    witness: Mapping[str, Any],
    pairs: Sequence[Mapping[str, Any]],
    *,
    fixture_root: Path,
    measured_root: Path,
    expected_locks: Sequence[Path],
) -> Dict[str, Any]:
    """Validate every witness field against the same immutable plan."""

    reasons: List[str] = []

    def fail(reason: str) -> None:
        reasons.append(reason)

    plan_pairs = _plan_pairs(pairs)
    by_index = {int(pair["index"]): pair for pair in pairs}
    if witness.get("schema") != WITNESS_SCHEMA:
        fail("witness schema is not the Linux fault witness")
    if witness.get("ok") is not True or witness.get("credit") is not True:
        fail("witness did not report ok/credit")
    if witness.get("error") is not None:
        fail(f"witness carries an error: {witness.get('error')}")
    if not linux_witness_landed(witness):
        fail("no completed pair, distinct later entry, and reaped SIGKILL were all present")

    report_plan = witness.get("plan") or {}
    reported_pairs = report_plan.get("pairs") or []
    if len(reported_pairs) != len(pairs):
        fail("witness plan pair count differs from the immutable integration plan")
    for reported in reported_pairs:
        if not isinstance(reported, Mapping):
            fail("witness plan pair is malformed")
            continue
        index = reported.get("index")
        pair = by_index.get(index)
        if pair is None:
            fail(f"witness plan reports unknown pair {index!r}")
            continue
        if (
            _path_key(reported.get("source")) != _path_key(pair["source"])
            or _path_key(reported.get("destination")) != _path_key(pair["destination"])
            or reported.get("size") != pair["size"]
            or reported.get("sha256") != pair["sha256"]
            or not _identity_matches(
                reported.get("source_identity"), pair["source_identity"]
            )
            or not _identity_matches(
                reported.get("destination_identity"), pair["destination_identity"]
            )
        ):
            fail(f"witness plan pair {index} does not match the live integration plan")
    reported_locks = {_path_key(lock) for lock in report_plan.get("locks") or []}
    expected_lock_keys = {_path_key(lock) for lock in expected_locks}
    if reported_locks != expected_lock_keys:
        fail("witness plan lock paths differ from the expected fixture locks")

    completed = [
        item for item in (witness.get("completed_pairs") or []) if isinstance(item, Mapping)
    ]
    if not completed:
        fail("witness has no completed full-file pair")
    completed_indexes: List[int] = []
    for item in completed:
        index = item.get("index")
        if type(index) is not int or index not in by_index or index in completed_indexes:
            fail(f"completed pair index {index!r} is not a distinct plan pair")
            continue
        completed_indexes.append(index)
        pair = by_index[index]
        if (
            _path_key(item.get("source")) != _path_key(pair["source"])
            or _path_key(item.get("destination")) != _path_key(pair["destination"])
            or item.get("size") != pair["size"]
            or item.get("plan_sha256") != pair["sha256"]
        ):
            fail(f"completed pair {index} does not match the immutable plan")
        chunks = item.get("chunks") or []
        if not chunks:
            fail(f"completed pair {index} has no FIDEDUPERANGE chunk")
        offset = 0
        for chunk in chunks:
            if not isinstance(chunk, Mapping):
                fail(f"completed pair {index} has a malformed chunk")
                break
            if (
                chunk.get("src_offset") != offset
                or chunk.get("status") != 0
                or chunk.get("rval") != 0
                or chunk.get("is_error") is not False
                or type(chunk.get("bytes_deduped")) is not int
                or chunk.get("bytes_deduped") <= 0
            ):
                fail(f"completed pair {index} has a non-contiguous or failed chunk")
                break
            offset += int(chunk["bytes_deduped"])
        if item.get("covered_bytes") != pair["size"] or offset != pair["size"]:
            fail(f"completed pair {index} did not cover every planned byte")
        full = item.get("full_file") or {}
        if (
            full.get("bytes") != pair["size"]
            or full.get("sha256") != pair["sha256"]
            or full.get("source_sha256") != pair["sha256"]
            or full.get("destination_sha256") != pair["sha256"]
        ):
            fail(f"completed pair {index} full-file digest is not the plan digest")
        record = item.get("audit_record") or {}
        if (
            record.get("schema") != AUDIT_SCHEMA
            or record.get("action") != AUDIT_ACTION
            or record.get("status") != "ok"
            or _path_key(record.get("path")) != _path_key(pair["destination"])
            or _path_key(record.get("source")) != _path_key(pair["source"])
            or record.get("bytes") != pair["size"]
        ):
            fail(f"completed pair {index} witness audit record does not match")

    stopped = witness.get("stopped_at")
    if not isinstance(stopped, Mapping):
        fail("witness has no distinct later FIDEDUPERANGE entry")
        stopped_index = None
    else:
        stopped_index = stopped.get("index")
        if type(stopped_index) is not int or stopped_index not in by_index:
            fail(f"stopped entry pair {stopped_index!r} is not a plan pair")
        elif stopped_index in completed_indexes:
            fail("the stopped entry is not a distinct later pair")
        else:
            pair = by_index[stopped_index]
            if (
                _path_key(stopped.get("source")) != _path_key(pair["source"])
                or _path_key(stopped.get("destination")) != _path_key(pair["destination"])
                or _path_key(stopped.get("source_path")) != _path_key(pair["source"])
                or _path_key(stopped.get("destination_path"))
                != _path_key(pair["destination"])
                or stopped.get("size") != pair["size"]
                or stopped.get("dest_count") != 1
                or type(stopped.get("src_offset")) is not int
                or type(stopped.get("src_length")) is not int
                or stopped.get("src_length") <= 0
                or stopped.get("phase") != "syscall-entry-before-kernel-execution"
            ):
                fail("stopped entry is not the exact planned later FIDEDUPERANGE request")
    counts = witness.get("counts") or {}
    chunk_total = sum(len(item.get("chunks") or []) for item in completed)
    if (
        counts.get("completed_pairs") != len(completed)
        or counts.get("later_pair_entry") != 1
        or type(counts.get("fideduperange_entries")) is not int
        or type(counts.get("fideduperange_exits")) is not int
        or counts.get("fideduperange_exits") != chunk_total
        or counts.get("fideduperange_entries") != chunk_total + 1
    ):
        fail("FIDEDUPERANGE entry/exit/operation counts disagree")

    live_fds = [item for item in (witness.get("live_fds") or []) if isinstance(item, Mapping)]
    for required_index in [*completed_indexes, stopped_index]:
        if required_index is None:
            continue
        pair = by_index.get(required_index)
        if pair is None:
            continue
        matching = [item for item in live_fds if item.get("pair_index") == required_index]
        if not matching:
            fail(f"pair {required_index} has no live fd identity evidence")
            continue
        for item in matching:
            if (
                _path_key(item.get("source_path")) != _path_key(pair["source"])
                or _path_key(item.get("destination_path")) != _path_key(pair["destination"])
                or item.get("source_dev") != pair["source_identity"]["dev"]
                or item.get("source_ino") != pair["source_identity"]["ino"]
                or item.get("destination_dev") != pair["destination_identity"]["dev"]
                or item.get("destination_ino") != pair["destination_identity"]["ino"]
            ):
                fail(f"pair {required_index} live fd identity differs from the plan")

    kill = witness.get("kill") or {}
    child = witness.get("child") or {}
    status = kill.get("status") or {}
    if (
        type(kill.get("pid")) is not int
        or kill.get("signal") != signal.SIGKILL
        or kill.get("signal_name") != "SIGKILL"
        or kill.get("phase") != "later_planned_pair_syscall_entry"
        or kill.get("credit_eligible") is not True
        or kill.get("reaped") is not True
        or kill.get("natural_exit") is not False
        or status.get("signaled") is not True
        or status.get("term_signal") != signal.SIGKILL
    ):
        fail("witness did not report a real reaped SIGKILL at the later entry")
    if type(child.get("pid")) is not int or child.get("pid") != kill.get("pid"):
        fail("witness child identity differs from the killed pid")
    if child.get("reaped") is not True:
        fail("witness child was not reaped")
    cleanup = witness.get("cleanup")
    if isinstance(cleanup, Mapping) and cleanup.get("credit_eligible") is True:
        fail("cleanup kill cannot carry fault credit")

    evidence = witness.get("evidence") or {}
    evidence_dir = evidence.get("dir")
    fixture_device = os.stat(fixture_root).st_dev
    measured_device = os.stat(measured_root).st_dev
    if not isinstance(evidence_dir, str) or not os.path.isabs(evidence_dir):
        fail("witness evidence directory is not absolute")
    else:
        evidence_path = Path(os.path.realpath(evidence_dir))
        if path_is_within(evidence_path, fixture_root):
            fail("witness evidence directory is inside the measured fixture")
        if path_is_within(evidence_path, measured_root):
            fail("witness evidence directory is inside the measured experiment tree")
        if evidence.get("device") == fixture_device:
            fail("witness evidence directory is on the measured fixture device")
        if evidence.get("device") == measured_device and fixture_device == measured_device:
            fail("witness evidence device does not prove measured-volume separation")
    for label, item in (
        ("stdout", evidence.get("stdout") or {}),
        ("stderr", evidence.get("stderr") or {}),
        ("audit", (evidence.get("audit") or {}).get("raw") or {}),
    ):
        if (
            item.get("exists") is not True
            or type(item.get("size")) is not int
            or not isinstance(item.get("sha256"), str)
            or re.fullmatch(r"[0-9a-f]{64}", item["sha256"]) is None
        ):
            fail(f"witness {label} raw evidence was not preserved intact")

    witness_locks = {
        _path_key(item.get("path")): item
        for item in (witness.get("locks") or [])
        if isinstance(item, Mapping)
    }
    if set(witness_locks) != expected_lock_keys:
        fail("witness lock identity evidence does not cover every expected fixture lock")
    for key, item in witness_locks.items():
        before = item.get("before") or {}
        if (
            item.get("identity_unchanged") is not True
            or item.get("dev") != before.get("dev")
            or item.get("ino") != before.get("ino")
            or item.get("nlink") != before.get("nlink")
        ):
            fail(f"fixture lock identity changed during the witness run: {key}")

    return {
        "ok": not reasons,
        "reasons": reasons,
        "landed": linux_witness_landed(witness),
        "completed_indexes": completed_indexes,
        "stopped_index": stopped_index,
        "chunk_total": chunk_total,
        "kill": dict(kill),
        "child": dict(child),
        "evidence": dict(evidence),
    }


def linux_audit_proof(
    audit_bytes: bytes,
    pairs: Sequence[Mapping[str, Any]],
    completed_indexes: Sequence[int],
    *,
    started_unix_ms: int,
    ended_unix_ms: int,
) -> Dict[str, Any]:
    """Exact whole-operation audit bijection, including no unaccounted rows."""

    try:
        records = verify_audit_completion(
            audit_bytes,
            _plan_pairs(pairs),
            completed_indexes,
            started_unix_ms=started_unix_ms,
            ended_unix_ms=ended_unix_ms,
        )
    except LinuxDedupeFaultError as err:
        return {
            "ok": False,
            "code": err.code,
            "message": err.detail,
            "records": [],
            "count": 0,
            "sha256": None,
        }
    return {
        "ok": True,
        "code": None,
        "message": None,
        "records": records,
        "count": len(records),
        "sha256": hashlib.sha256(audit_bytes).hexdigest(),
    }


def _snapshot_map(items: Sequence[Mapping[str, Any]]) -> Dict[str, Mapping[str, Any]]:
    return {
        _path_key(item.get("path")): item
        for item in items
        if isinstance(item, Mapping) and isinstance(item.get("path"), str)
    }


def linux_content_proof(
    pairs: Sequence[Mapping[str, Any]],
    completed_indexes: Sequence[int],
    before: Sequence[Mapping[str, Any]],
    after: Sequence[Mapping[str, Any]],
) -> Dict[str, Any]:
    """Every planned path is byte-exact pre/post; nothing else may drift."""

    before_map = _snapshot_map(before)
    after_map = _snapshot_map(after)
    completed_destinations = {
        _path_key(pairs[index]["destination"]) for index in completed_indexes
    }
    checked: List[Dict[str, Any]] = []
    reasons: List[str] = []
    seen: set[str] = set()
    for pair in pairs:
        for role in ("source", "destination"):
            path = pair[role]
            key = _path_key(path)
            if key in seen:
                continue
            seen.add(key)
            original = before_map.get(key)
            current = after_map.get(key)
            if original is None or current is None:
                reasons.append(f"{role} {path} has no complete pre/post snapshot")
                continue
            if original.get("exists") is not True or original.get("regular") is not True:
                reasons.append(f"{role} {path} was not a regular original file")
                continue
            if current.get("exists") is not True or current.get("regular") is not True:
                reasons.append(f"{role} {path} is not a regular file after the attempt")
                continue
            if key in completed_destinations:
                if (
                    current.get("sha256") != pair["sha256"]
                    or original.get("sha256") != pair["sha256"]
                    or current.get("size") != pair["size"]
                    or current.get("dev") != original.get("dev")
                    or current.get("ino") != original.get("ino")
                ):
                    reasons.append(
                        f"completed destination {path} identity or full-file bytes changed"
                    )
            else:
                mismatch = [
                    field
                    for field in SNAPSHOT_FIELDS
                    if original.get(field) != current.get(field)
                ]
                if mismatch:
                    reasons.append(
                        f"{role} {path} changed during the attempt: {mismatch}"
                    )
            checked.append(
                {
                    "path": path,
                    "role": role,
                    "completed_destination": key in completed_destinations,
                    "sha256": current.get("sha256"),
                    "size": current.get("size"),
                    "dev": current.get("dev"),
                    "ino": current.get("ino"),
                }
            )
    return {
        "ok": not reasons and bool(checked),
        "reasons": reasons,
        "checked": checked,
    }


def linux_lock_proof(
    monitor: Mapping[str, Any],
    reacquire: Mapping[str, Any],
    witness: Mapping[str, Any],
    expected_locks: Sequence[Path],
) -> Dict[str, Any]:
    reasons: List[str] = []
    if monitor.get("ok") is not True:
        reasons.append(f"lock observation failed: {monitor.get('error')}")
    kill = witness.get("kill") or {}
    child_pid = kill.get("pid")
    entries = {
        _path_key(item.get("path")): item
        for item in (monitor.get("locks") or [])
        if isinstance(item, Mapping)
    }
    for lock in expected_locks:
        entry = entries.get(_path_key(lock))
        if entry is None:
            reasons.append(f"no lock observation for {lock}")
            continue
        if type(child_pid) is not int or child_pid not in (entry.get("held_by_pids") or []):
            reasons.append(f"owned child {child_pid!r} was not observed holding {lock}")
        if not entry.get("held_samples"):
            reasons.append(f"owned child was never observed holding {lock}")
    if witness.get("child", {}).get("reaped") is not True:
        reasons.append("lock reacquisition was checked before the owned child reaped")
    if reacquire.get("after_reap") is not True or reacquire.get("ok") is not True:
        reasons.append("fixture locks were not reacquirable after the owned child reaped")
    records = {
        _path_key(item.get("path")): item
        for item in (reacquire.get("locks") or [])
        if isinstance(item, Mapping)
    }
    for lock in expected_locks:
        record = records.get(_path_key(lock))
        if record is None or record.get("acquired") is not True:
            reasons.append(f"fixture lock was not reacquired: {lock}")
    return {
        "ok": not reasons,
        "reasons": reasons,
        "monitor": dict(monitor),
        "reacquire": dict(reacquire),
    }


def linux_warm_build_proof(
    baseline: Mapping[str, Any],
    warm: Mapping[str, Any],
    *,
    witness_started_unix_ms: int,
    witness_ended_unix_ms: int,
) -> Dict[str, Any]:
    reasons: List[str] = []
    timestamps = (
        baseline.get("started_unix_ms"),
        baseline.get("ended_unix_ms"),
        witness_started_unix_ms,
        witness_ended_unix_ms,
        warm.get("started_unix_ms"),
        warm.get("ended_unix_ms"),
    )
    keys = ("argv", "worktree", "worktree_index", "profile", "artifacts")
    if baseline.get("ok") is not True:
        reasons.append("pre-kill Cargo workload was not a zero-rebuild state")
    if warm.get("ok") is not True:
        reasons.append("post-kill Cargo workload was not a zero-rebuild state")
    if any(baseline.get(key) != warm.get(key) for key in keys):
        reasons.append("pre/post Cargo command, worktree, profile, or artifact set differs")
    if not all(baseline.get(key) for key in ("argv", "worktree", "profile")):
        reasons.append("baseline Cargo evidence is incomplete")
    if not all(type(value) is int for value in timestamps):
        reasons.append("pre/post Cargo timestamps are not integers")
    elif list(timestamps) != sorted(timestamps):
        reasons.append("Cargo/witness timestamps are not ordered")
    if warm.get("compiled_artifacts") != 0 or baseline.get("compiled_artifacts") != 0:
        reasons.append("a compiler unit ran before or after the kill")
    return {
        "ok": not reasons,
        "reasons": reasons,
        "baseline": dict(baseline),
        "warm": dict(warm),
        "same_workload": not any(
            baseline.get(key) != warm.get(key) for key in keys
        ),
    }


def linux_dedupe_credit(
    *,
    witness: Mapping[str, Any],
    pairs: Sequence[Mapping[str, Any]],
    audit_bytes: bytes,
    content_before: Sequence[Mapping[str, Any]],
    content_after_kill: Sequence[Mapping[str, Any]],
    content_after_build: Sequence[Mapping[str, Any]],
    lock_monitor: Mapping[str, Any],
    lock_reacquire: Mapping[str, Any],
    expected_locks: Sequence[Path],
    baseline_build: Mapping[str, Any],
    warm_build: Mapping[str, Any],
    isolation: Mapping[str, Any],
    fixture_root: Path,
    measured_root: Path,
) -> Dict[str, Any]:
    """Full Linux fault-cell credit; a witness boolean is never sufficient."""

    witness_proof = linux_witness_proof(
        witness,
        pairs,
        fixture_root=fixture_root,
        measured_root=measured_root,
        expected_locks=expected_locks,
    )
    completed_indexes = witness_proof["completed_indexes"]
    if not completed_indexes:
        audit_proof = {
            "ok": False,
            "code": "audit_missing",
            "message": "no completed operation for audit proof",
            "records": [],
            "count": 0,
            "sha256": None,
        }
    else:
        audit_proof = linux_audit_proof(
            audit_bytes,
            pairs,
            completed_indexes,
            started_unix_ms=int(witness.get("started_unix_ms") or 0),
            ended_unix_ms=int(witness.get("ended_unix_ms") or 0),
        )
    content_kill = linux_content_proof(
        pairs, completed_indexes, content_before, content_after_kill
    )
    content_build = linux_content_proof(
        pairs, completed_indexes, content_before, content_after_build
    )
    lock_proof = linux_lock_proof(
        lock_monitor, lock_reacquire, witness, expected_locks
    )
    build_proof = linux_warm_build_proof(
        baseline_build,
        warm_build,
        witness_started_unix_ms=int(witness.get("started_unix_ms") or 0),
        witness_ended_unix_ms=int(witness.get("ended_unix_ms") or 0),
    )
    drained = bool(
        isolation.get("drained") is True
        and isolation.get("drained_after") is True
        and isolation.get("background_paused") is True
    )
    reasons: List[str] = []
    for label, proof in (
        ("witness", witness_proof),
        ("audit", audit_proof),
        ("content-after-kill", content_kill),
        ("content-after-build", content_build),
        ("locks", lock_proof),
        ("cargo", build_proof),
    ):
        if proof.get("ok") is not True:
            reasons.extend(
                [f"{label}: {reason}" for reason in (proof.get("reasons") or [])]
                or [f"{label}: proof did not pass"]
            )
    if not drained:
        reasons.append("competing work was not drained for the whole fault window")
    ok = (
        witness_proof.get("ok") is True
        and audit_proof.get("ok") is True
        and content_kill.get("ok") is True
        and content_build.get("ok") is True
        and lock_proof.get("ok") is True
        and build_proof.get("ok") is True
        and drained
    )
    return {
        "schema": LINUX_FAULT_SCHEMA,
        "ok": ok,
        "reasons": reasons,
        "fault": witness_proof.get("landed") is True,
        "witness": witness_proof,
        "audit": audit_proof,
        "content": {
            "after_kill": content_kill,
            "after_build": content_build,
        },
        "locks": lock_proof,
        "baseline_build": dict(baseline_build),
        "warm_build": dict(warm_build),
        "isolation": dict(isolation),
        "completed_indexes": list(completed_indexes),
        "stopped_index": witness_proof.get("stopped_index"),
        "kill": dict(witness.get("kill") or {}),
    }


def audit_summary(proof: Mapping[str, Any]) -> Dict[str, Any]:
    """Arm audit totals derived only from the proven whole-operation records."""

    records = proof.get("records") or []
    actions: Dict[str, int] = {}
    counts: Dict[str, int] = {}
    byte_count = 0
    for record in records:
        action = str(record.get("action") or "unknown")
        status = str(record.get("status") or "unknown")
        actions[action] = actions.get(action, 0) + 1
        counts[status] = counts.get(status, 0) + 1
        value = record.get("bytes")
        if type(value) is int:
            byte_count += value
    return {
        "ok": proof.get("ok") is True,
        "outcome": "incomplete",
        "records": len(records),
        "bytes": byte_count,
        "executed": counts.get("ok", 0),
        "actions": actions,
        "counts": counts,
        "clones": actions.get("dedupe-clone", 0),
        "audit_path": None,
        "uncertain": None if proof.get("ok") else proof.get("message"),
    }