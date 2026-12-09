"""Subprocess execution with explicit process-tree kill evidence.

The experiment distinguishes between "a kill was attempted" and "a process
was really running when the kill was sent".  ``ProcessResult.alive_at_kill``
is sampled immediately before the signal; a kill on an already-exited
process is recorded as *not counted* by the arm logic.

A kill is only useful as fault evidence when the specific invocation reached
a verifiable checkpoint (staging entry, audit append, or a newly written
artifact) and then was forced to terminate while still running.  Stdout,
stderr and a live PID are not sufficient on their own.  ``progress_evidence``
holds the filesystem evidence that was observed before the signal, and
``termination`` records whether the process tree actually went away after it.
"""

from __future__ import annotations

import contextlib
import inspect
import os
import select
import signal
import stat
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence

from .util import monotonic_ms, now_unix_ms


def _call_checkpoint_verify(
    verify: Any, sighting: Any, deadline: float
) -> Any:
    """Call a verifier with its remaining budget when it accepts one."""

    if verify is None:
        return None
    try:
        parameters = inspect.signature(verify).parameters
    except (TypeError, ValueError):
        parameters = {}
    if "deadline" in parameters:
        return verify(sighting, deadline=deadline)
    return verify(sighting)


def confirmed_interruption(invocation: dict) -> bool:
    termination = invocation.get("termination") or {}
    process_id = invocation.get("process_id")
    return (
        os.name == "posix"
        and type(process_id) is int
        and process_id > 0
        and termination.get("pid") == process_id
        and invocation.get("alive_at_kill") is True
        and invocation.get("killed") is True
        and not invocation.get("timed_out")
        and invocation.get("exit_code") == -signal.SIGKILL
        and termination.get("returncode") == -signal.SIGKILL
        and termination.get("confirmed") is True
        and termination.get("natural_exit") is False
        and termination.get("signal_sent") is True
        and termination.get("group_extinct") is True
    )


def find_progress(
    paths: Iterable[os.PathLike],
    *,
    since_ns: int,
    name_contains: Sequence[str] = (),
    suffixes: Sequence[str] = (),
    max_depth: int = 0,
    limit: int = 64,
) -> List[dict]:
    """Return entries under ``paths`` that changed since ``since_ns``.

    Only filesystem state is evidence.  ``max_depth=0`` inspects immediate
    entries; deeper scans are intended for small, pre-selected directories,
    never a whole target tree on every poll.
    """
    found: List[dict] = []
    needles = tuple(name_contains)
    exts = tuple(suffixes)

    def matches(name: str) -> bool:
        if needles and not any(needle in name for needle in needles):
            return False
        if exts and not name.endswith(exts):
            return False
        return True

    def record(path: Path, explicit: bool = False) -> None:
        try:
            info = path.lstat()
        except OSError:
            return
        if info.st_mtime_ns < since_ns or (not explicit and not matches(path.name)):
            return
        kind = "symlink" if stat.S_ISLNK(info.st_mode) else "file"
        if stat.S_ISDIR(info.st_mode):
            kind = "directory"
        found.append(
            {
                "path": str(path),
                "kind": kind,
                "mtime_ns": info.st_mtime_ns,
                "size": info.st_size,
            }
        )

    def walk(path: Path, depth: int) -> None:
        if len(found) >= limit:
            return
        try:
            entries = list(os.scandir(path))
        except OSError:
            return
        for entry in entries:
            if len(found) >= limit:
                return
            child = Path(entry.path)
            try:
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError:
                is_dir = False
            if is_dir:
                # Directories are evidence only when an explicit staging
                # name filter was requested; ordinary build progress is
                # carried by the files written into them.
                if needles:
                    record(child)
                if depth > 0:
                    walk(child, depth - 1)
            else:
                record(child)

    for raw in paths:
        path = Path(raw)
        try:
            info = path.lstat()
        except OSError:
            continue
        if stat.S_ISDIR(info.st_mode):
            walk(path, max_depth)
        else:
            # Caller explicitly named this file (for example an audit log),
            # so its mtime/size change is evidence without name filtering.
            record(path, explicit=True)
    return found


def process_stopped_state(pid: int, *, deadline: Optional[float] = None) -> Optional[str]:
    """Return the kernel job-control state for an unreaped exact PID.

    ``/bin/ps`` takes a kernel snapshot and does not reap the child, so it can
    confirm a ``SIGSTOP`` without competing with the terminal wait that owns
    the process.  A missing row (empty return) means the PID is no longer
    observable and is never treated as a confirmed stop.
    """
    if os.name != "posix" or not isinstance(pid, int) or pid <= 0:
        return None
    timeout = 5.0 if deadline is None else min(5.0, deadline - time.monotonic())
    if timeout <= 0:
        return None
    try:
        output = subprocess.check_output(
            ["/bin/ps", "-o", "stat=", "-p", str(pid)],
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    state = output.strip().splitlines()
    return state[0].strip() if state and state[0].strip() else None


def overlapping_window(first: dict, second: dict) -> dict:
    first_start, first_end = first.get("started_unix_ms"), first.get("ended_unix_ms")
    second_start, second_end = second.get("started_unix_ms"), second.get("ended_unix_ms")
    bounds = {"first": [first_start, first_end], "second": [second_start, second_end]}
    if not all(type(value) is int for window in bounds.values() for value in window):
        return {**bounds, "overlapped": False, "reason": "missing integer process windows"}
    start, end = max(first_start, second_start), min(first_end, second_end)
    return {
        **bounds, "overlapped": end > start, "overlap_ms": max(0, end - start),
        "overlap_start_unix_ms": start, "overlap_end_unix_ms": end,
    }


class ProcessRegistry:
    """Thread-safe registry used to stop in-flight maintenance before restore."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._processes: List["RunningProcess"] = []
        self._windows: List[dict] = []

    def add(self, process: "RunningProcess", *, overlap_role: Optional[str] = None) -> None:
        with self._lock:
            process.overlap_role = overlap_role
            self._processes.append(process)

    def remove(self, process: "RunningProcess") -> None:
        with self._lock:
            if process.stopped and process in self._processes:
                if process.overlap_role:
                    self._windows.append(process.process_window())
                self._processes.remove(process)

    def overlaps(self, window: dict, roles: set) -> List[dict]:
        with self._lock:
            peers = [peer for peer in self._windows if peer["role"] in roles]
            for process in self._processes:
                if process.overlap_role in roles:
                    process.exited()  # Extend the interval only if still alive now.
                    peers.append(process.process_window())
        overlaps = []
        for peer in peers:
            overlap = overlapping_window(window, peer)
            if overlap["overlapped"]:
                overlaps.append({**overlap, "peer_pid": peer["pid"], "peer_role": peer["role"]})
        return overlaps

    def active(self) -> List["RunningProcess"]:
        with self._lock:
            return [p for p in self._processes if not p.stopped]

    def cancel_all(self) -> int:
        with self._lock:
            processes = list(self._processes)
        cancelled = 0
        for process in processes:
            if process.kill(cancel=True):
                cancelled += 1
            self.remove(process)
        return cancelled

    def wait_idle(self, timeout: float = 30.0) -> bool:
        """Wait until every registered process has actually finished.

        Read-only: a timeout is reported and left to the caller.  It never
        fabricates a lock state or claims a process was reaped when it was
        not.
        """
        deadline = time.monotonic() + timeout
        while True:
            if not self.active():
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.01)

    def drain(self, timeout: float = 30.0) -> dict:
        """Wait for natural completion, then cancel only what is still live."""
        idle = self.wait_idle(timeout)
        cancelled = 0 if idle else self.cancel_all()
        return {
            "idle": idle,
            "cancelled": cancelled,
            "remaining": len(self.active()),
        }


class RootBarrier:
    """Shared/exclusive harness coordination keyed by canonical target root.

    Audited Ferun mutations hold a shared permit from process launch through
    their live audit validation.  ``cargo clean -p`` takes the exclusive
    permit for only its own target root, so it cannot delete a clone endpoint
    while that endpoint is still being validated.  Ordinary builds and checks
    do not take this barrier and still overlap as the schedule intends.

    A waiting writer blocks new readers on its roots (writer preference), and
    a multi-root request claims every root atomically.  No caller may wait for
    a thread while holding a permit that the thread needs.
    """

    def __init__(self) -> None:
        self._condition = threading.Condition()
        self._readers: Dict[str, int] = {}
        self._writers: set[str] = set()
        self._waiting_writers: Dict[str, int] = {}

    @staticmethod
    def _key(path: os.PathLike) -> str:
        return os.path.normcase(os.path.abspath(str(path)))

    def _keys(self, roots: Iterable[os.PathLike]) -> List[str]:
        return sorted({self._key(root) for root in roots})

    @contextlib.contextmanager
    def shared(self, roots: Iterable[os.PathLike]) -> Iterator[None]:
        keys = self._keys(roots)
        with self._condition:
            while any(
                key in self._writers or self._waiting_writers.get(key, 0)
                for key in keys
            ):
                self._condition.wait()
            for key in keys:
                self._readers[key] = self._readers.get(key, 0) + 1
        try:
            yield
        finally:
            with self._condition:
                for key in keys:
                    remaining = self._readers.get(key, 0) - 1
                    if remaining > 0:
                        self._readers[key] = remaining
                    else:
                        self._readers.pop(key, None)
                self._condition.notify_all()

    @contextlib.contextmanager
    def exclusive(self, roots: Iterable[os.PathLike]) -> Iterator[None]:
        keys = self._keys(roots)
        with self._condition:
            for key in keys:
                self._waiting_writers[key] = self._waiting_writers.get(key, 0) + 1
            try:
                while any(
                    key in self._writers or self._readers.get(key, 0)
                    for key in keys
                ):
                    self._condition.wait()
                for key in keys:
                    self._writers.add(key)
            finally:
                for key in keys:
                    remaining = self._waiting_writers.get(key, 0) - 1
                    if remaining > 0:
                        self._waiting_writers[key] = remaining
                    else:
                        self._waiting_writers.pop(key, None)
                self._condition.notify_all()
        try:
            yield
        finally:
            with self._condition:
                for key in keys:
                    self._writers.discard(key)
                self._condition.notify_all()


@dataclass
class ProcessResult:
    argv: List[str]
    cwd: str
    started_unix_ms: int
    ended_unix_ms: int
    duration_ms: float
    exit_code: Optional[int]
    stdout_path: Optional[str]
    stderr_path: Optional[str]
    timed_out: bool = False
    killed: bool = False
    cancelled: bool = False
    cancel_requested: bool = False
    cancel_race: bool = False
    alive_at_kill: Optional[bool] = None
    activity_observed: Optional[bool] = None
    kill_method: Optional[str] = None
    kill_trigger: Optional[str] = None
    progress_evidence: List[dict] = field(default_factory=list)
    freeze_evidence: Dict[str, object] = field(default_factory=dict)
    termination: Dict[str, object] = field(default_factory=dict)
    stream_errors: Dict[str, Optional[str]] = field(default_factory=dict)
    error: Optional[str] = None
    extra: Dict[str, object] = field(default_factory=dict)
    stdout_bytes: Optional[bytes] = field(default=None, repr=False)
    stream_open_error: Optional[str] = None
    pid: Optional[int] = None
    process_window: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "pid": self.pid,
            "process_window": self.process_window,
            "argv": self.argv,
            "cwd": self.cwd,
            "started_unix_ms": self.started_unix_ms,
            "ended_unix_ms": self.ended_unix_ms,
            "duration_ms": round(self.duration_ms, 3),
            "exit_code": self.exit_code,
            "stdout_path": self.stdout_path,
            "stderr_path": self.stderr_path,
            "timed_out": self.timed_out,
            "killed": self.killed,
            "cancelled": self.cancelled,
            "cancel_requested": self.cancel_requested,
            "cancel_race": self.cancel_race,
            "alive_at_kill": self.alive_at_kill,
            "activity_observed": self.activity_observed,
            "kill_method": self.kill_method,
            "kill_trigger": self.kill_trigger,
            "progress_evidence": self.progress_evidence,
            "freeze": self.freeze_evidence,
            "termination": self.termination,
            "stream_errors": self.stream_errors,
            "error": self.error,
            "extra": self.extra,
        }


def _file_size(path: Optional[Path]) -> int:
    if path is None:
        return 0
    try:
        return path.stat().st_size
    except OSError:
        return 0


def _mtime_ns(path: Path) -> int:
    try:
        return path.stat().st_mtime_ns
    except OSError:
        return 0


class RunningProcess:
    """A spawned process that can be observed and killed while it runs."""

    def __init__(
        self,
        argv: Sequence[str],
        cwd: Path,
        env: Dict[str, str],
        stdout_path: Optional[Path],
        stderr_path: Optional[Path],
        *,
        memory_on_stream_error: bool = False,
    ) -> None:
        if os.name == "posix" and signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
            raise RuntimeError("cannot pin process-group identity with a non-default SIGCHLD handler")
        self.argv = [str(a) for a in argv]
        self.cwd = str(cwd)
        self.stdout_path = stdout_path
        self.stderr_path = stderr_path
        self._stdout = self._stderr = None
        self._stream_open_error: Optional[str] = None
        if stdout_path is not None and stderr_path is not None:
            try:
                stdout_path.parent.mkdir(parents=True, exist_ok=True)
                stderr_path.parent.mkdir(parents=True, exist_ok=True)
                self._stdout = stdout_path.open("wb")
                self._stderr = stderr_path.open("wb")
            except OSError as err:
                if self._stdout is not None:
                    self._stdout.close()
                if not memory_on_stream_error:
                    raise
                self.stdout_path = self.stderr_path = None
                self._stdout = None
                self._stream_open_error = str(err)
        self.started_unix_ms = now_unix_ms()
        self._started_mono = monotonic_ms()
        self._started_ns = time.time_ns()
        kwargs = {
            "cwd": self.cwd,
            "env": env,
            "stdout": self._stdout if self._stdout is not None else subprocess.PIPE,
            "stderr": self._stderr if self._stderr is not None else subprocess.DEVNULL,
        }
        if os.name == "nt":
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP  # type: ignore[attr-defined]
        else:
            kwargs["start_new_session"] = True
        try:
            self.popen = subprocess.Popen(self.argv, **kwargs)
        except BaseException:
            for handle in (self._stdout, self._stderr):
                if handle is not None:
                    handle.close()
            raise
        self.pid = self.popen.pid
        self._kill_lock = threading.Lock()
        self._exit_lock = threading.Lock()
        self._exited = False
        self.overlap_role: Optional[str] = None
        self._first_live_ms: Optional[int] = None
        self._last_live_ms: Optional[int] = None
        self.stopped = False
        self._group_signalled = False
        self._exit_queue = None
        if os.name == "posix" and not hasattr(os, "waitid") and hasattr(select, "kqueue"):
            self._exit_queue = select.kqueue()
            try:
                self._exit_queue.control([select.kevent(
                    self.pid, filter=select.KQ_FILTER_PROC,
                    flags=select.KQ_EV_ADD, fflags=select.KQ_NOTE_EXIT,
                )], 0)
            except ProcessLookupError:  # already a zombie, but not reaped
                self._exited = True
        self.killed = False
        self.cancelled = False
        self.cancel_requested = False
        self.cancel_race = False
        self.alive_at_kill: Optional[bool] = None
        self.activity_observed: Optional[bool] = None
        self.kill_method: Optional[str] = None
        self.kill_trigger: Optional[str] = None
        self.frozen = False
        self.progress_evidence: List[dict] = []
        self.freeze_evidence: Dict[str, object] = {}
        self.termination: Dict[str, object] = {}
        self.stream_errors: Dict[str, Optional[str]] = {
            "stdout": None,
            "stderr": None,
        }
        self.error: Optional[str] = None
        self._stdout_bytes: Optional[bytes] = None
        self._stdout_reader: Optional[threading.Thread] = None
        if self.popen.stdout is not None:
            # Keep the same process supervision and JSON report without writing
            # raw streams to disk when the off-volume spool is unavailable.
            self._stdout_reader = threading.Thread(target=self._read_stdout, daemon=True)
            self._stdout_reader.start()

    def _read_stdout(self) -> None:
        try:
            with self.popen.stdout as handle:
                self._stdout_bytes = handle.read()
        except OSError as err:
            self.stream_errors["stdout"] = f"stdout pipe read failed: {err}"

    def exited(self) -> bool:
        # Do not reap the POSIX session leader yet: its reserved PID pins
        # the PGID assigned by start_new_session, even if it becomes a zombie.
        with self._exit_lock:
            if self._exited:
                return True
            observed_at = now_unix_ms()
            if os.name == "nt":
                self._exited = self.popen.poll() is not None
            elif self._exit_queue is not None:
                self._exited = bool(self._exit_queue.control([], 1, 0))
            else:
                self._exited = os.waitid(os.P_PID, self.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
            if not self._exited:
                if self._first_live_ms is None:
                    self._first_live_ms = observed_at
                self._last_live_ms = observed_at
            return self._exited

    def process_window(self) -> dict:
        """Bound the child lifetime by successful liveness observations, not wrapper time."""
        with self._exit_lock:
            return {"pid": self.pid, "role": self.overlap_role,
                    "started_unix_ms": self._first_live_ms, "ended_unix_ms": self._last_live_ms}

    def _wait_exit(self, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while not self.exited():
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.01)
        return True

    def wait(self, timeout: float = 30.0) -> Optional[int]:
        if self._wait_exit(timeout):
            with self._kill_lock:
                if self._group_stopped():
                    return self._reap()
        return None

    def output_size(self) -> int:
        return _file_size(self.stdout_path) + _file_size(self.stderr_path)

    def progress(
        self,
        paths: Iterable[os.PathLike] = (),
        *,
        since_ns: Optional[int] = None,
        name_contains: Sequence[str] = (),
        suffixes: Sequence[str] = (),
        max_depth: int = 0,
    ) -> List[dict]:
        threshold = self._started_ns if since_ns is None else since_ns
        return find_progress(
            paths,
            since_ns=threshold,
            name_contains=name_contains,
            suffixes=suffixes,
            max_depth=max_depth,
        )

    def activity(
        self,
        paths: Iterable[os.PathLike] = (),
        *,
        since_ns: Optional[int] = None,
        name_contains: Sequence[str] = (),
        suffixes: Sequence[str] = (),
        max_depth: int = 0,
    ) -> bool:
        """Return true if a watched path changed; stdout is not evidence."""
        return bool(
            self.progress(
                paths,
                since_ns=since_ns,
                name_contains=name_contains,
                suffixes=suffixes,
                max_depth=max_depth,
            )
            or self.progress_evidence
        )

    def _capture_progress(self, evidence: List[dict]) -> None:
        if not evidence:
            return
        seen = {
            str(item.get("path"))
            for item in self.progress_evidence
        }
        for item in evidence:
            if str(item.get("path")) not in seen:
                self.progress_evidence.append(item)

    def wait_for_activity(
        self,
        paths: Iterable[os.PathLike] = (),
        *,
        timeout_s: float = 30.0,
        poll_s: float = 0.01,
        since_ns: Optional[int] = None,
        name_contains: Sequence[str] = (),
        suffixes: Sequence[str] = (),
        max_depth: int = 0,
        probe: Optional[Any] = None,
    ) -> bool:
        # Callers may tie a staging-name filter to this exact invocation by
        # using the ``{pid}`` placeholder in the requested needle.
        needles = [needle.replace("{pid}", f"{self.pid:08x}") for needle in name_contains]
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if probe is not None:
                try:
                    custom = probe(self.pid, self._started_ns)
                except Exception:  # probe errors are not evidence
                    custom = None
                if custom:
                    self._capture_progress([custom])
                    self.activity_observed = True
                    return True
            evidence = self.progress(
                paths,
                since_ns=since_ns,
                name_contains=needles,
                suffixes=suffixes,
                max_depth=max_depth,
            )
            if evidence:
                self._capture_progress(evidence)
                self.activity_observed = True
                return True
            if self.exited():
                if probe is not None:
                    try:
                        custom = probe(self.pid, self._started_ns)
                    except Exception:
                        custom = None
                    if custom:
                        self._capture_progress([custom])
                        self.activity_observed = True
                        return True
                evidence = self.progress(
                    paths,
                    since_ns=since_ns,
                    name_contains=needles,
                    suffixes=suffixes,
                    max_depth=max_depth,
                )
                self._capture_progress(evidence)
                self.activity_observed = bool(evidence)
                return bool(evidence)
            time.sleep(poll_s)
        self.activity_observed = False
        return False

    def freeze(self, *, deadline: Optional[float] = None) -> Dict[str, object]:
        """SIGSTOP the exact unreaped child PID and confirm the stop.

        The PID must stay unreaped (the process-group identity is reserved),
        and confirmation uses a kernel job-control snapshot rather than a
        terminal wait.  The exact PID is signalled, so unrelated process-group
        members are not frozen.  A stop that cannot be confirmed is resumed
        before returning: a caller may abandon a failed freeze, never a
        stopped child.

        ``deadline`` is the caller's absolute activity deadline; the stop
        confirmation must finish inside it.  An already-expired budget returns
        without signalling, and a stop that cannot be confirmed in time is
        resumed exactly like any other failed freeze.
        """
        if deadline is None:
            deadline = time.monotonic() + 5.0
        with self._kill_lock:
            if self.stopped:
                return {"stopped": False, "pid": self.pid, "reason": "process already reaped"}
            if self.exited():
                return {"stopped": False, "pid": self.pid, "reason": "process exited before freeze"}
            if os.name != "posix":
                return {"stopped": False, "pid": self.pid, "reason": "SIGSTOP requires POSIX"}
            if time.monotonic() >= deadline:
                return {
                    "stopped": False,
                    "pid": self.pid,
                    "reason": "freeze deadline expired before SIGSTOP",
                }
            try:
                os.kill(self.pid, signal.SIGSTOP)
            except ProcessLookupError:
                return {"stopped": False, "pid": self.pid, "reason": "process exited before SIGSTOP"}
            except OSError as err:
                return {"stopped": False, "pid": self.pid, "reason": f"SIGSTOP failed: {err}"}
            state: Optional[str] = None
            while time.monotonic() < deadline:
                state = process_stopped_state(self.pid, deadline=deadline)
                if time.monotonic() >= deadline:
                    break
                if state is not None and state.startswith("T"):
                    self.frozen = True
                    return {
                        "stopped": True,
                        "pid": self.pid,
                        "state": state,
                        "method": "SIGSTOP-exact-pid",
                    }
                if self.exited():
                    return {
                        "stopped": False,
                        "pid": self.pid,
                        "state": state,
                        "reason": "process exited before the stop was confirmed",
                    }
                time.sleep(min(0.005, max(0.0, deadline - time.monotonic())))
            self._resume_locked()
            return {
                "stopped": False,
                "pid": self.pid,
                "state": state,
                "reason": "SIGSTOP was not confirmed; the exact PID was resumed",
            }

    def _freeze_still_valid_locked(self, deadline: float) -> bool:
        """Recheck the exact owned PID immediately before credit is signalled.

        ``finalize_staged_checkpoint`` hashes while the child is stopped; this
        check proves the same unreaped PID is still stopped (not a zombie or a
        reused/exited process) after that hashing work.  A cleanup or late
        kill can therefore never inherit checkpoint credit.
        """

        if (
            not self.frozen or self.stopped
            or time.monotonic() >= deadline or self.exited()
        ):
            return False
        state = process_stopped_state(self.pid, deadline=deadline)
        return bool(state and state.startswith("T") and time.monotonic() < deadline)

    def resume(self) -> Dict[str, object]:
        with self._kill_lock:
            return self._resume_locked()

    def _resume_locked(self) -> Dict[str, object]:
        if self.stopped:
            self.frozen = False
            return {"resumed": False, "pid": self.pid, "reason": "process already reaped"}
        try:
            os.kill(self.pid, signal.SIGCONT)
        except ProcessLookupError:
            self.frozen = False
            return {"resumed": False, "pid": self.pid, "reason": "process exited before SIGCONT"}
        except OSError as err:
            self.frozen = False
            return {"resumed": False, "pid": self.pid, "reason": f"SIGCONT failed: {err}"}
        self.frozen = False
        return {"resumed": True, "pid": self.pid, "method": "SIGCONT-exact-pid"}

    def wait_for_freeze(
        self,
        probe: Any,
        *,
        deadline: float,
        timeout_s: float,
        poll_s: float,
        max_attempts: int,
        verify: Optional[Any],
    ) -> Dict[str, Any]:
        """Freeze on a cheap sighting, verify while stopped, then allow kill.

        The probe is intentionally a cheap sighting (names/metadata) so the
        stop happens before slow content checks can lose the transaction.
        ``verify`` performs the identity/content recheck against the exact
        frozen checkpoint.  A lost verification resumes the child and re-arms
        for the next marker, bounded by both the attempt budget and the
        caller's activity deadline.  Only a verified freeze returns
        ``verified: True``; cleanup and late kills never do.
        """
        def poll() -> None:
            remaining = max(0.0, deadline - time.monotonic())
            time.sleep(min(max(0.001, float(poll_s)), remaining))

        attempts: List[dict] = []
        losses: List[dict] = []
        sightings: List[dict] = []
        probe_errors = 0
        sighted = False
        verified = False
        reason = "no owned child checkpoint was sighted"
        evidence: Optional[dict] = None
        while True:
            if time.monotonic() >= deadline:
                reason = "the owned child checkpoint was not frozen before the activity timeout"
                break
            if self.exited():
                reason = "the process exited before a checkpoint could be frozen"
                break
            try:
                sighting = probe(self.pid, self._started_ns)
            except Exception:
                probe_errors += 1
                sighting = None
            if sighting:
                sighted = True
                self.activity_observed = True
                if sighting in sightings:
                    poll()
                    continue
                sightings.append(sighting)
                if len(attempts) >= max_attempts:
                    reason = "the freeze attempt budget was exhausted"
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    reason = "the activity deadline expired before the stop"
                    break
                freeze = self.freeze(deadline=deadline)
                attempt: Dict[str, Any] = {
                    "attempt": len(attempts) + 1,
                    "sighting": {
                        "path": sighting.get("path"),
                        "marker_mtime_ns": sighting.get("marker_mtime_ns"),
                        "staged_id": sighting.get("staged_id"),
                    },
                    "freeze": freeze,
                }
                attempts.append(attempt)
                if freeze.get("stopped") is True:
                    try:
                        candidate = _call_checkpoint_verify(
                            verify, sighting, deadline
                        )
                    except Exception as err:
                        candidate = None
                        attempt["verify_error"] = str(err)
                    # The verifier hashes content while the child is stopped.
                    # Recheck the remaining activity budget and the exact
                    # stopped PID immediately before accepting the checkpoint.
                    with self._kill_lock:
                        valid = bool(
                            isinstance(candidate, dict)
                            and candidate
                            and self._freeze_still_valid_locked(deadline)
                        )
                        remaining = deadline - time.monotonic()
                    attempt["deadline_remaining_s"] = max(0.0, remaining)
                    if valid and remaining > 0.0:
                        attempt["verification"] = "performed"
                        attempt["verified"] = True
                        evidence = candidate
                        verified = True
                        reason = "verified frozen checkpoint"
                        break
                    attempt["verification"] = "performed"
                    attempt["verified"] = False
                    if remaining <= 0.0:
                        attempt["reason"] = (
                            "checkpoint verification finished after the activity deadline"
                        )
                        loss_reason = (
                            "the activity deadline expired while verifying the frozen checkpoint"
                        )
                    else:
                        attempt["reason"] = (
                            "the frozen checkpoint was no longer the exact stopped child"
                        )
                        loss_reason = (
                            "the frozen checkpoint identity was lost after hashing"
                        )
                    attempt["resume"] = self.resume()
                    reason = loss_reason
                    losses.append(
                        {
                            "attempt": attempt["attempt"],
                            "path": sighting.get("path"),
                            "reason": loss_reason,
                        }
                    )
                else:
                    attempt["verification"] = "not-performed"
                    attempt["verified"] = False
                    attempt["reason"] = freeze.get("reason")
                    losses.append(
                        {
                            "attempt": attempt["attempt"],
                            "path": sighting.get("path"),
                            "reason": freeze.get("reason") or "freeze was not confirmed",
                        }
                    )
            poll()
        if evidence is not None:
            self._capture_progress([evidence])
        self.freeze_evidence = {
            "required": True,
            "pid": self.pid,
            "sighted": sighted,
            "verified": verified,
            "verification": "performed" if any(
                item.get("verification") == "performed" for item in attempts
            ) else "not-performed",
            "attempts": attempts,
            "losses": losses,
            "probe_errors": probe_errors,
            "max_attempts": max_attempts,
            "timeout_s": timeout_s,
            "reason": reason,
            "method": "SIGSTOP-exact-pid" + ("+SIGKILL" if verified else ""),
        }
        return self.freeze_evidence

    def _group_stopped(self) -> bool:
        if self.stopped:
            return True
        if not self.exited():
            return False
        if os.name == "nt":  # Windows mutation cells are blocked separately.
            return not self.killed
        try:
            if sys.platform == "linux" and not self._group_signalled:
                # Linux ps walks /proc; seal the group before that non-atomic scan.
                # Darwin ps takes a kernel snapshot and killpg on zombies returns EPERM.
                self._signal_group()
            # Zombies cannot write or fork. In particular, an orphaned child
            # may stay a zombie under an init that doesn't reap promptly.
            rows = subprocess.check_output(
                ["/bin/ps", "-axo", "pid=,pgid=,stat="], text=True, timeout=5,
            ).splitlines()
            members = {
                int(pid): state for pid, pgid, state in (row.split() for row in rows)
                if int(pgid) == self.pid
            }
        except (OSError, subprocess.SubprocessError, ValueError):
            return False
        return self.pid in members and all(state.startswith("Z") for state in members.values())

    def _signal_group(self) -> bool:
        try:
            os.killpg(self.pid, signal.SIGKILL)
        except ProcessLookupError:
            self._group_signalled = True
            return False
        self._group_signalled = True
        return True

    def _reap(self) -> int:
        code = self.popen.wait()
        self.stopped = True
        if self._exit_queue is not None:
            self._exit_queue.close()
            self._exit_queue = None
        return code

    def kill(self, *, cancel: bool = False, freeze_deadline: Optional[float] = None) -> bool:
        """Stop the pinned group even if its leader already exited."""
        with self._kill_lock:
            if cancel:
                # A request is only an intent.  ``cancelled`` is reserved for
                # a verified forced terminal outcome below; a natural exit
                # that races the signal remains a normal terminal run.
                self.cancel_requested = True
            if freeze_deadline is not None:
                # Default to cleanup unless the final check at the signal succeeds.
                self.kill_trigger = "activity-freeze-lost"
            if self.stopped:
                return False  # Never signal a PGID after releasing its identity.
            if self._group_stopped():
                self._reap()
                return False
            self.alive_at_kill = not self.exited()
            if cancel or self.kill_trigger is None:
                self.kill_trigger = "cancel" if cancel else "manual"
            try:
                if os.name == "nt":
                    self.popen.kill()
                    self.kill_method = "popen-kill"
                else:
                    if freeze_deadline is not None:
                        if self._freeze_still_valid_locked(freeze_deadline):
                            self.kill_trigger = "activity"
                        else:
                            self.freeze_evidence.update(
                                verified=False,
                                method="SIGSTOP-exact-pid",
                                reason="activity deadline or exact stopped child lost before SIGKILL",
                            )
                            if self.frozen:
                                self.freeze_evidence["resume_before_cleanup"] = self._resume_locked()
                    if self._signal_group():
                        self.kill_method = "SIGKILL-process-group"
            except ProcessLookupError:
                pass  # Exit raced the signal; still verify the group below.
            except OSError as err:
                self.error = f"kill failed: {err}"
            self.killed = self.kill_method is not None
            code: Optional[int] = None
            if self._wait_exit(30):
                deadline = time.monotonic() + 5
                while not self._group_stopped() and time.monotonic() < deadline:
                    time.sleep(0.05)
                if self._group_stopped():
                    code = self._reap()
            forced = bool(
                self.alive_at_kill
                and self.killed
                and self.stopped
                and os.name == "posix"
                and code == -signal.SIGKILL
            )
            frozen_at_kill = bool(self.frozen)
            # Distinguish a verified cancellation kill from a request that
            # lost the race to a natural terminal exit.  Only the former may
            # remove the invocation from audit/accounting.
            signal_sent = self.kill_method is not None
            if os.name != "nt":
                self.killed = forced
            else:
                self.killed = bool(signal_sent and self.stopped)
            self.cancelled = bool(cancel and forced)
            self.cancel_race = bool(cancel and not forced)
            self.frozen = False
            self.termination = {
                "confirmed": forced,
                "natural_exit": False,
                "signal_sent": signal_sent,
                "pid": self.pid,
                "returncode": code,
                "group_extinct": self.stopped,
                "timed_out": code is None,
                "frozen_at_kill": frozen_at_kill,
            }
            if not self.stopped:
                self.error = self.error or "process group shutdown was not confirmed"
            return self.killed

    def finish(self, extra: Optional[Dict[str, object]] = None) -> ProcessResult:
        ended = now_unix_ms()
        duration_ms = monotonic_ms() - self._started_mono
        if self.frozen:
            # A caller that abandons a frozen probe must never leave a stopped
            # child behind; the normal termination path below kills it.
            self.resume()
        code = self.wait(timeout=0)
        if not self.stopped:
            self.kill()
            code = self.popen.returncode
        if self._stdout_reader is not None:
            self._stdout_reader.join(timeout=1)
            if self._stdout_reader.is_alive():
                self.stream_errors["stdout"] = "stdout pipe did not reach EOF after shutdown"
        for key, handle in (("stdout", self._stdout), ("stderr", self._stderr)):
            if handle is None:
                continue
            try:
                handle.flush()
            except OSError as err:
                self.stream_errors[key] = f"{key} flush failed: {err}"
            try:
                handle.close()
            except OSError as err:
                self.stream_errors[key] = (
                    self.stream_errors[key]
                    or f"{key} close failed: {err}"
                )
        if any(self.stream_errors.values()) and self.error is None:
            self.error = "; ".join(
                value for value in self.stream_errors.values() if value
            )
        termination = dict(self.termination)
        if not self.killed:
            # Never retain a stale kill termination on a natural exit.
            self.cancelled = False
            self.cancel_race = bool(self.cancel_requested)
            termination = {
                "confirmed": code is not None,
                "natural_exit": True,
                "signal_sent": bool(self.kill_method is not None),
                "pid": self.pid,
                "returncode": code,
                "group_extinct": None,
                "timed_out": code is None,
                "cancel_requested": self.cancel_requested,
                "cancel_race": self.cancel_race,
            }
        return ProcessResult(
            argv=list(self.argv),
            cwd=self.cwd,
            started_unix_ms=self.started_unix_ms,
            ended_unix_ms=ended,
            duration_ms=duration_ms,
            exit_code=code,
            pid=self.pid,
            process_window=self.process_window(),
            stdout_path=str(self.stdout_path) if self.stdout_path is not None else None,
            stderr_path=str(self.stderr_path) if self.stderr_path is not None else None,
            killed=self.killed,
            cancelled=self.cancelled,
            cancel_requested=self.cancel_requested,
            cancel_race=self.cancel_race,
            alive_at_kill=self.alive_at_kill,
            activity_observed=self.activity_observed,
            kill_method=self.kill_method,
            kill_trigger=self.kill_trigger,
            progress_evidence=list(self.progress_evidence),
            freeze_evidence=dict(self.freeze_evidence),
            termination=termination,
            stream_errors=dict(self.stream_errors),
            error=self.error,
            extra=dict(extra or {}),
            stdout_bytes=self._stdout_bytes,
            stream_open_error=self._stream_open_error,
        )


def run_process(
    argv: Sequence[str],
    cwd: os.PathLike,
    env: Dict[str, str],
    stdout_path: Optional[os.PathLike],
    stderr_path: Optional[os.PathLike],
    *,
    timeout_s: float = 1800.0,
    kill_after_ms: Optional[float] = None,
    kill_after_activity_ms: Optional[float] = None,
    activity_paths: Iterable[os.PathLike] = (),
    activity_name_contains: Sequence[str] = (),
    activity_suffixes: Sequence[str] = (),
    activity_max_depth: int = 0,
    activity_probe: Optional[Any] = None,
    activity_recheck: Any = False,
    freeze_probe: Optional[Any] = None,
    freeze_verify: Optional[Any] = None,
    freeze_max_attempts: int = 8,
    activity_poll_s: float = 0.01,
    kill_activity_timeout_s: float = 30.0,
    registry: Optional[ProcessRegistry] = None,
    extra: Optional[Dict[str, object]] = None,
    memory_on_stream_error: bool = False,
) -> ProcessResult:
    """Run one process, optionally killing it after a verified checkpoint.

    The checkpoint must be visible in the filesystem (or a pre-existing
    path's mtime while the process runs).  Output alone is never enough.  If
    no checkpoint arrives before ``kill_activity_timeout_s`` the process is
    stopped for cleanup but the kill is marked ``activity-timeout`` and must
    not be counted as landed fault evidence by callers.
    """
    proc = RunningProcess(
        argv, Path(cwd), env,
        Path(stdout_path) if stdout_path is not None else None,
        Path(stderr_path) if stderr_path is not None else None,
        memory_on_stream_error=memory_on_stream_error,
    )
    if registry is not None:
        registry.add(proc, overlap_role=(extra or {}).get("overlap_role"))
    killer: Optional[threading.Thread] = None

    def do_kill() -> None:
        observed = False
        if freeze_probe is not None:
            try:
                deadline = time.monotonic() + max(0.0, float(kill_activity_timeout_s))
                outcome = proc.wait_for_freeze(
                    freeze_probe,
                    deadline=deadline,
                    timeout_s=kill_activity_timeout_s,
                    poll_s=activity_poll_s,
                    max_attempts=max(1, int(freeze_max_attempts)),
                    verify=freeze_verify,
                )
                observed = outcome.get("sighted") is True
                if outcome.get("verified") is True:
                    delay = max(0.0, (kill_after_activity_ms or 0) / 1000.0)
                    if delay:
                        time.sleep(min(delay, max(0.0, deadline - time.monotonic())))
                    proc.kill(freeze_deadline=deadline)
                else:
                    # A sighting that could not be frozen/verified, or whose
                    # exact stopped identity was lost after hashing, is not the
                    # same as no kill attempt; preserve that distinction in the
                    # trigger while still guaranteeing cleanup.  A late or
                    # cleanup kill can never be credited.
                    proc.kill_trigger = (
                        "activity-freeze-lost" if observed else "activity-timeout"
                    )
                    if proc.frozen:
                        proc.resume()
                    proc.kill()
            finally:
                # Never leave a stopped exact PID for an unexpected failure.
                if proc.frozen:
                    proc.resume()
            return
        if kill_after_activity_ms is not None:
            observed = proc.wait_for_activity(
                activity_paths,
                timeout_s=kill_activity_timeout_s,
                poll_s=activity_poll_s,
                name_contains=activity_name_contains,
                suffixes=activity_suffixes,
                max_depth=activity_max_depth,
                probe=activity_probe,
            )
            if observed:
                proc.kill_trigger = "activity"
                time.sleep(max(0.0, kill_after_activity_ms / 1000.0))
            else:
                proc.kill_trigger = "activity-timeout"
        elif kill_after_ms is not None:
            time.sleep(max(0.0, kill_after_ms / 1000.0))
            proc.kill_trigger = "timer"

        def same_checkpoint() -> bool:
            if not activity_recheck or not proc.progress_evidence:
                return not activity_recheck
            try:
                if callable(activity_recheck):
                    return bool(activity_recheck(proc.progress_evidence[0]))
                return bool(
                    activity_probe
                    and activity_probe(proc.pid, proc._started_ns)
                    == proc.progress_evidence[0]
                )
            except (OSError, ValueError, KeyError, TypeError):
                return False

        if (activity_recheck is True or callable(activity_recheck)) and observed and not same_checkpoint():
            proc.kill_trigger = "checkpoint-lost"
            return  # Let an invocation that may have committed finish normally.
        proc.kill()
        if (activity_recheck is True or callable(activity_recheck)) and observed and not same_checkpoint():
            proc.kill_trigger = "checkpoint-lost"

    if kill_after_ms is not None or kill_after_activity_ms is not None:
        killer = threading.Thread(target=do_kill, name="ferun-killer", daemon=True)
        killer.start()

    timed_out = False
    try:
        timed_out = not proc._wait_exit(timeout_s)
        if timed_out:
            proc.kill_trigger = proc.kill_trigger or "process-timeout"
            proc.kill()
        if killer is not None:
            killer.join(timeout=35)
            if killer.is_alive():
                # A slow frozen verification must not outlive the invocation;
                # force shutdown and join before the result is finalized.
                proc.kill()
                killer.join(timeout=5)
    finally:
        result = proc.finish(extra)
        if registry is not None:
            registry.remove(proc)
    result.timed_out = timed_out
    return result


def start_process(
    argv: Sequence[str],
    cwd: os.PathLike,
    env: Dict[str, str],
    stdout_path: os.PathLike,
    stderr_path: os.PathLike,
) -> RunningProcess:
    return RunningProcess(argv, Path(cwd), env, Path(stdout_path), Path(stderr_path))
