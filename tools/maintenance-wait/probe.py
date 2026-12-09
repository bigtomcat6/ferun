#!/usr/bin/env python3
"""Passive snapshot probe for Ferun launchd maintenance Cargo-lock windows.

Interface consumed by ``measure.py``::

    probe = Probe(state_directory)
    probe.snapshot(maintenance_pid)
    # -> [(pid, "gc" | "dedupe" | "unknown", (cargo_lock_path, ...)), ...]

``Probe`` compiles the tiny ``probe.c`` dylib with the macOS system ``cc``
into the caller-provided scratch directory and drives it through ``ctypes``.
Every snapshot is passive and shell-free: it reads the direct children of the
real launchd maintenance process, each live child's open vnode paths, and the
child's argv. It never opens, creates, locks, truncates, or signals a Cargo
lock or any Ferun process.

What the snapshot means (and does not mean)
-------------------------------------------

* Open ``.cargo-build-lock`` / ``.cargo-lock`` / ``.cargo-artifact-lock``
  descriptors are a **sampled proxy** for a Cargo-lock window. A window
  shorter than the poll interval can be missed, and an open descriptor alone
  does not prove a successful ``flock``; it only shows that Ferun still has
  the exact lock file open. Report this caveat, successful solo windows, and
  the maintenance report/audit corroboration as sampled evidence rather than
  as proof of a lock-held duration.
* Only those three basenames are ever returned. All other open files are
  discarded in the native helper, so unrelated Cargo reads or build outputs
  cannot leak into the report.
* Phase comes from the child's actual ``argv[1]`` (``gc`` or ``dedupe``).
  It is cached only for the exact live process instance (pid plus start time)
  because argv is immutable while that process lives. The ``KERN_PROCARGS2``
  reply is sized from ``KERN_ARGMAX``. An incomplete argv is an error, not a
  phase. The raw reply is wiped and is never logged.
* A child that exits between the child-list call and the descriptor read is
  dropped normally. A vanished maintenance parent yields ``[]``. Persistent
  permission/system errors are raised instead of being folded into an empty
  snapshot.

Run ``python3 tools/maintenance-wait/probe.py --self-test`` for a local check
that compiles a tiny mock holder and starts real child processes holding
temporary mock lock files, including a long unrelated environment and
exit/churn races. The self-test does not invoke Ferun, launchd, Cargo, install,
seed, maintain, or apply, and its temporary state is removed on exit.
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import hashlib
import json
import os
import select
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Iterable

__all__ = [
    "CAVEATS",
    "CARGO_LOCK_NAMES",
    "Probe",
    "ProbeCompileError",
    "ProbeError",
    "ProbePermissionError",
    "run_self_test",
]

CARGO_LOCK_NAMES = (
    ".cargo-build-lock",
    ".cargo-lock",
    ".cargo-artifact-lock",
)

CAVEATS = (
    "Open Cargo lock descriptors are a sampled proxy, not proof that the lock "
    "was held for the whole interval; opens shorter than the poll interval can "
    "be missed and an open descriptor does not by itself prove flock ownership.",
    "Only .cargo-build-lock, .cargo-lock, and .cargo-artifact-lock paths are "
    "reported; every other open file is discarded in the native helper.",
    "Phase is argv[1]-derived and cached only for the exact live process instance "
    "(pid plus start time).",
    "A successful solo window needs the maintenance report/audit corroboration "
    "and must be reported as sampled evidence.",
)

_PHASE_NAMES = {
    0: "unknown",
    1: "gc",
    2: "dedupe",
}
_ZOMBIE_STATUS = 5  # SZOMB in <sys/proc.h>
_LOCK_PATH_MAX = 1024  # MAXPATHLEN on Darwin
_MAX_LOCKS_PER_CHILD = 32
_MAX_CHILDREN_START = 256
_MAX_CHILDREN = 65536
_CC_TIMEOUT_SECONDS = 120
_SNAPSHOT_POLL_SECONDS = 0.005


class ProbeError(RuntimeError):
    """The probe could not compile, load, or take a trustworthy snapshot."""


class ProbeCompileError(ProbeError):
    """The native helper could not be compiled or loaded."""


class ProbePermissionError(ProbeError):
    """A same-uid libproc snapshot was refused."""


class _Identity(ctypes.Structure):
    _fields_ = [
        ("uid", ctypes.c_uint32),
        ("status", ctypes.c_uint32),
        ("ppid", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
        ("start_sec", ctypes.c_uint64),
        ("start_usec", ctypes.c_uint64),
    ]


def _error_excerpt(data: str | bytes, limit: int = 4000) -> str:
    if isinstance(data, bytes):
        data = data.decode("utf-8", "replace")
    data = data.strip()
    if len(data) <= limit:
        return data
    return data[:limit] + "\n... (truncated)"


def _compile_probe(
    state_directory: Path,
    cc: str,
    *,
    force: bool = False,
) -> Path:
    if sys.platform != "darwin":
        raise ProbeCompileError(
            "the maintenance-wait probe requires Darwin libproc (macOS)"
        )
    source = Path(__file__).resolve().with_name("probe.c")
    if not source.is_file():
        raise ProbeCompileError(f"native probe source is missing: {source}")
    try:
        source_bytes = source.read_bytes()
    except OSError as error:
        raise ProbeCompileError(f"cannot read native probe source {source}: {error}") from error

    digest = hashlib.sha256(source_bytes).hexdigest()[:16]
    target = state_directory / f"ferun-maintenance-probe-{digest}.dylib"
    if target.is_file() and not force:
        return target

    try:
        state_directory.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        raise ProbeCompileError(
            f"cannot create probe scratch directory {state_directory}: {error}"
        ) from error

    temporary = state_directory / (
        f".{target.name}.{os.getpid()}.{time.monotonic_ns()}.tmp"
    )
    command = [
        cc,
        "-O2",
        "-std=gnu11",
        "-Wall",
        "-Wextra",
        "-dynamiclib",
        "-o",
        str(temporary),
        str(source),
    ]
    try:
        try:
            completed = subprocess.run(
                command,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=_CC_TIMEOUT_SECONDS,
                check=False,
            )
        except FileNotFoundError as error:
            raise ProbeCompileError(
                f"macOS system C compiler is not available at {cc}: {error}"
            ) from error
        except subprocess.TimeoutExpired as error:
            raise ProbeCompileError(
                f"compiling {source} with {cc} timed out after "
                f"{_CC_TIMEOUT_SECONDS}s"
            ) from error
        except OSError as error:
            raise ProbeCompileError(
                f"cannot execute macOS system C compiler {cc}: {error}"
            ) from error
        if completed.returncode != 0:
            detail = _error_excerpt(
                completed.stderr or completed.stdout or "(no compiler output)"
            )
            raise ProbeCompileError(
                f"cannot compile {source} with {cc} "
                f"(exit {completed.returncode}): {detail}"
            )
        if not temporary.is_file():
            raise ProbeCompileError(
                f"compiler reported success but did not create {temporary}"
            )
        os.replace(temporary, target)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
    return target


class Probe:
    """Passive same-uid snapshot source for one launchd maintenance process."""

    # src/install/maintenance.rs starts `ferun gc` and `ferun dedupe` through
    # ProcessCommand, so the real launchd maintenance pid is their parent; no
    # wrapper or grandchild indirection is involved.
    caveats = CAVEATS

    def __init__(
        self,
        state_directory: str | os.PathLike[str],
        *,
        cc: str = "/usr/bin/cc",
    ) -> None:
        if sys.platform != "darwin":
            raise ProbeCompileError(
                "the maintenance-wait probe requires Darwin libproc (macOS)"
            )
        try:
            self.state_directory = Path(state_directory).expanduser().resolve()
        except OSError as error:
            raise ProbeCompileError(
                f"cannot resolve probe scratch directory {state_directory!r}: {error}"
            ) from error
        self.cc = cc
        self._phase_cache: dict[tuple[int, int, int], str] = {}
        self.last_snapshot_seconds: float | None = None

        library_path = _compile_probe(self.state_directory, self.cc)
        try:
            library = ctypes.CDLL(str(library_path), use_errno=True)
        except OSError:
            # A truncated/stale artifact from an interrupted process is not a
            # trustworthy probe. Rebuild once instead of failing the run.
            library_path = _compile_probe(self.state_directory, self.cc, force=True)
            try:
                library = ctypes.CDLL(str(library_path), use_errno=True)
            except OSError as error:
                raise ProbeCompileError(
                    f"cannot load compiled probe {library_path}: {error}"
                ) from error
        self._library = library
        self._bind(library)

    @staticmethod
    def _bind(library: ctypes.CDLL) -> None:
        try:
            library.ferun_mw_identity.argtypes = [
                ctypes.c_int32,
                ctypes.POINTER(_Identity),
            ]
            library.ferun_mw_identity.restype = ctypes.c_int
            library.ferun_mw_list_children.argtypes = [
                ctypes.c_int32,
                ctypes.POINTER(ctypes.c_int32),
                ctypes.c_int,
            ]
            library.ferun_mw_list_children.restype = ctypes.c_int
            library.ferun_mw_phase.argtypes = [ctypes.c_int32]
            library.ferun_mw_phase.restype = ctypes.c_int
            library.ferun_mw_open_cargo_locks.argtypes = [
                ctypes.c_int32,
                ctypes.c_char_p,
                ctypes.c_int,
                ctypes.c_int,
            ]
            library.ferun_mw_open_cargo_locks.restype = ctypes.c_int
        except AttributeError as error:
            raise ProbeCompileError(
                f"compiled probe is missing an expected symbol: {error}"
            ) from error

    @staticmethod
    def _errno_name(error: int) -> str:
        return errno.errorcode.get(error, f"errno {error}")

    @staticmethod
    def _same_instance(
        identity: _Identity | None,
        expected: _Identity,
        parent_pid: int,
    ) -> bool:
        return (
            identity is not None
            and identity.status != _ZOMBIE_STATUS
            and identity.ppid == parent_pid
            and identity.start_sec == expected.start_sec
            and identity.start_usec == expected.start_usec
        )

    def _identity(
        self,
        pid: int,
        *,
        role: str,
    ) -> _Identity | None:
        identity = _Identity()
        ctypes.set_errno(0)
        result = self._library.ferun_mw_identity(pid, ctypes.byref(identity))
        if result == 0:
            return identity
        error = ctypes.get_errno()
        if error in (errno.ESRCH, errno.ENOENT):
            return None
        message = (
            f"cannot read {role} identity for pid {pid}: "
            f"{self._errno_name(error)}"
        )
        if error in (errno.EPERM, errno.EACCES):
            raise ProbePermissionError(message)
        raise ProbeError(message)

    def _child_pids(self, maintenance_pid: int) -> list[int] | None:
        capacity = _MAX_CHILDREN_START
        while capacity <= _MAX_CHILDREN:
            buffer = (ctypes.c_int32 * capacity)()
            ctypes.set_errno(0)
            count = self._library.ferun_mw_list_children(
                maintenance_pid, buffer, capacity
            )
            if count < 0:
                error = ctypes.get_errno()
                if error in (errno.ESRCH, errno.ENOENT):
                    return None
                message = (
                    "cannot list maintenance children for pid "
                    f"{maintenance_pid}: {self._errno_name(error)}"
                )
                if error in (errno.EPERM, errno.EACCES):
                    raise ProbePermissionError(message)
                raise ProbeError(message)
            if count < capacity:
                return [
                    int(buffer[index])
                    for index in range(count)
                    if int(buffer[index]) > 0
                ]
            capacity *= 2
        raise ProbeError(
            "cannot list maintenance children for pid "
            f"{maintenance_pid}: child list exceeded {_MAX_CHILDREN}"
        )

    def _phase(
        self,
        pid: int,
        expected: _Identity,
        parent_pid: int,
    ) -> str | None:
        ctypes.set_errno(0)
        result = self._library.ferun_mw_phase(pid)
        error = ctypes.get_errno() if result < 0 else 0

        # KERN_PROCARGS2 returns EINVAL for a child that exited during the
        # call. Recheck the exact process instance for both failed and
        # successful reads; only a verifiably gone/reused child is skipped.
        after = self._identity(pid, role="maintenance child")
        if not self._same_instance(after, expected, parent_pid):
            return None

        if result < 0:
            error = error or errno.EIO
            operation = (
                "incomplete argv" if error == errno.EOVERFLOW else "cannot read argv"
            )
            message = (
                f"{operation} for maintenance child pid {pid}: "
                f"{self._errno_name(error)}"
            )
            if error in (errno.EPERM, errno.EACCES):
                raise ProbePermissionError(message)
            raise ProbeError(message)

        phase = _PHASE_NAMES.get(result)
        if phase is None:
            raise ProbeError(
                f"native probe returned invalid phase {result} for pid {pid}"
            )
        return phase

    def _open_cargo_locks(
        self,
        pid: int,
        expected: _Identity,
        parent_pid: int,
    ) -> tuple[str, ...] | None:
        buffer = ctypes.create_string_buffer(
            _LOCK_PATH_MAX * _MAX_LOCKS_PER_CHILD
        )
        ctypes.set_errno(0)
        count = self._library.ferun_mw_open_cargo_locks(
            pid, buffer, _LOCK_PATH_MAX, _MAX_LOCKS_PER_CHILD
        )
        error = ctypes.get_errno() if count < 0 else 0

        # The same pid may exit/reuse between descriptor inspection and the
        # reply. Verify the instance before attributing any locks to it.
        after = self._identity(pid, role="maintenance child")
        if not self._same_instance(after, expected, parent_pid):
            return None

        if count < 0:
            error = error or errno.EIO
            message = (
                f"cannot read open Cargo locks for maintenance child pid "
                f"{pid}: {self._errno_name(error)}"
            )
            if error in (errno.EPERM, errno.EACCES):
                raise ProbePermissionError(message)
            raise ProbeError(message)

        paths: list[str] = []
        for index in range(min(count, _MAX_LOCKS_PER_CHILD)):
            raw = buffer.raw[
                index * _LOCK_PATH_MAX : (index + 1) * _LOCK_PATH_MAX
            ]
            raw = raw.split(b"\0", 1)[0]
            if not raw:
                continue
            path = os.fsdecode(raw)
            # Defense in depth: the native helper already filters by basename.
            if os.path.basename(path) in CARGO_LOCK_NAMES:
                paths.append(path)
        return tuple(sorted(set(paths)))

    def snapshot(
        self, maintenance_pid: int
    ) -> list[tuple[int, str, tuple[str, ...]]]:
        """Return live direct children of ``maintenance_pid``.

        The result contains only currently running (non-zombie) same-uid direct
        children. Each tuple is ``(pid, phase, cargo_lock_paths)`` where phase
        is ``gc``, ``dedupe``, or ``unknown`` and the paths are the distinct
        absolute open Cargo lock files observed at that sampling instant.

        ``[]`` means either that the maintenance instance is gone (normal
        completion) or that it is alive but currently has no direct child.
        Callers that must distinguish those cases should check the parent pid
        separately rather than inferring completion from an empty list alone.
        """

        started = time.monotonic()
        try:
            pid = int(maintenance_pid)
        except (TypeError, ValueError) as error:
            raise ValueError(
                f"maintenance_pid must be an integer, got {maintenance_pid!r}"
            ) from error
        if pid <= 0:
            raise ValueError(f"maintenance_pid must be positive, got {pid}")

        parent_identity = self._identity(pid, role="maintenance")
        if parent_identity is None or parent_identity.status == _ZOMBIE_STATUS:
            self.last_snapshot_seconds = time.monotonic() - started
            return []

        effective_uid = os.geteuid()
        if parent_identity.uid != effective_uid:
            raise ProbePermissionError(
                f"maintenance pid {pid} runs as uid {parent_identity.uid}, "
                f"but this probe runs as uid {effective_uid}; Darwin libproc "
                "maintenance snapshots require the same uid"
            )

        children = self._child_pids(pid)
        if children is None:
            self.last_snapshot_seconds = time.monotonic() - started
            return []

        result: list[tuple[int, str, tuple[str, ...]]] = []
        live_keys: set[tuple[int, int, int]] = set()
        for child_pid in children:
            identity = self._identity(child_pid, role="maintenance child")
            if identity is None or identity.status == _ZOMBIE_STATUS:
                # Exited or awaiting collection between listing and inspection.
                continue
            if identity.ppid != pid:
                # Reparented after the child-list call; it is no longer a
                # direct child of the maintenance process.
                continue
            if identity.uid != effective_uid:
                raise ProbePermissionError(
                    f"maintenance child pid {child_pid} runs as uid "
                    f"{identity.uid}, but this probe runs as uid "
                    f"{effective_uid}; Darwin libproc snapshots require the "
                    "same uid"
                )

            key = (child_pid, identity.start_sec, identity.start_usec)
            phase = self._phase_cache.get(key)
            if phase is None:
                phase = self._phase(child_pid, identity, pid)
                if phase is None:
                    continue
                self._phase_cache[key] = phase

            locks = self._open_cargo_locks(child_pid, identity, pid)
            if locks is None:
                continue
            live_keys.add(key)
            result.append((child_pid, phase, locks))

        # Keep argv knowledge only for process instances still in this snapshot.
        for key in tuple(self._phase_cache):
            if key not in live_keys:
                del self._phase_cache[key]

        # If the maintenance instance exited or its pid was reused while the
        # children were being inspected, discard the sample rather than
        # attribute another process's children to the maintenance job.
        parent_after = self._identity(pid, role="maintenance")
        if (
            parent_after is None
            or parent_after.status == _ZOMBIE_STATUS
            or (parent_after.start_sec, parent_after.start_usec)
            != (parent_identity.start_sec, parent_identity.start_usec)
        ):
            self._phase_cache.clear()
            self.last_snapshot_seconds = time.monotonic() - started
            return []

        result.sort(key=lambda item: item[0])
        self.last_snapshot_seconds = time.monotonic() - started
        return result


# --- self-test -------------------------------------------------------------


_HOLDER_C_SOURCE = r"""
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    int lock_fd;
    int extra_fd = -1;
    char command;

    if (argc < 3) {
        return 2;
    }
    /* argv[1] is the phase label; keep it exactly "gc"/"dedupe"/other. */
    lock_fd = open(argv[2], O_RDONLY);
    if (lock_fd < 0) {
        perror("open lock");
        return 3;
    }
    if (argc >= 4) {
        extra_fd = open(argv[3], O_RDONLY);
        if (extra_fd < 0) {
            perror("open extra");
            return 4;
        }
    }
    printf("open\n");
    fflush(stdout);
    while (read(STDIN_FILENO, &command, 1) == 1) {
        if (command == 'c') {
            close(lock_fd);
            lock_fd = -1;
            if (extra_fd >= 0) {
                close(extra_fd);
                extra_fd = -1;
            }
            printf("closed\n");
            fflush(stdout);
        } else if (command == 'x') {
            break;
        }
    }
    if (lock_fd >= 0) {
        close(lock_fd);
    }
    if (extra_fd >= 0) {
        close(extra_fd);
    }
    return 0;
}
"""


def _compile_holder(directory: Path, cc: str) -> Path:
    holder = directory / "mock-maintenance-child"
    command = [
        cc,
        "-O2",
        "-std=gnu11",
        "-Wall",
        "-Wextra",
        "-x",
        "c",
        "-o",
        str(holder),
        "-",
    ]
    try:
        completed = subprocess.run(
            command,
            input=_HOLDER_C_SOURCE,
            capture_output=True,
            text=True,
            timeout=_CC_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ProbeError(f"cannot compile self-test holder with {cc}: {error}") from error
    if completed.returncode != 0:
        detail = _error_excerpt(completed.stderr or completed.stdout or "(no compiler output)")
        raise ProbeError(
            f"cannot compile self-test holder with {cc} "
            f"(exit {completed.returncode}): {detail}"
        )
    if not holder.is_file():
        raise ProbeError(f"self-test holder compiler did not create {holder}")
    return holder


def _read_holder_line(
    process: subprocess.Popen[str], timeout: float = 10.0
) -> str:
    if process.stdout is None:
        raise ProbeError(f"self-test holder pid {process.pid} has no stdout")
    ready, _, _ = select.select([process.stdout], [], [], timeout)
    if not ready:
        raise ProbeError(
            f"self-test holder pid {process.pid} did not report within "
            f"{timeout}s"
        )
    line = process.stdout.readline()
    if line == "":
        detail = ""
        if process.poll() is not None and process.stderr is not None:
            detail = _error_excerpt(process.stderr.read())
        raise ProbeError(
            f"self-test holder pid {process.pid} exited before reporting"
            + (f": {detail}" if detail else "")
        )
    return line.strip()


def _start_holder(
    holder: Path,
    path: Path,
    phase_argument: str,
    extra: Path | None = None,
    *,
    env_extra: dict[str, str] | None = None,
    trailing_argument: str | None = None,
    inherit_env: bool = True,
) -> subprocess.Popen[str]:
    if not path.is_file():
        path.write_bytes(b"mock cargo lock for maintenance-wait probe self-test\n")
    if extra is not None and not extra.is_file():
        extra.write_bytes(b"unrelated open file for probe self-test\n")
    arguments = [str(holder), phase_argument, str(path)]
    if extra is not None:
        arguments.append(str(extra))
    if trailing_argument is not None:
        arguments.append(trailing_argument)
    environment = os.environ.copy() if inherit_env else {}
    if env_extra:
        environment.update(env_extra)
    process = subprocess.Popen(
        arguments,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
        env=environment,
    )
    status = _read_holder_line(process)
    if status != "open":
        _stop_holder(process)
        raise ProbeError(
            f"self-test holder pid {process.pid} reported {status!r}, "
            "expected 'open'"
        )
    return process


def _command_holder(
    process: subprocess.Popen[str], command: str, expected: str | None = None
) -> None:
    if process.stdin is None:
        raise ProbeError(f"self-test holder pid {process.pid} has no stdin")
    process.stdin.write(command + "\n")
    process.stdin.flush()
    if expected is not None:
        status = _read_holder_line(process)
        if status != expected:
            raise ProbeError(
                f"self-test holder pid {process.pid} reported {status!r}, "
                f"expected {expected!r}"
            )


def _stop_holder(process: subprocess.Popen[str]) -> None:
    if process.poll() is None:
        try:
            _command_holder(process, "exit")
        except (ProbeError, BrokenPipeError, OSError):
            process.kill()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
    for stream in (process.stdin, process.stdout, process.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def _wait_for_snapshot(
    probe: Probe,
    maintenance_pid: int,
    predicate,
    description: str,
    timeout: float = 10.0,
) -> list[tuple[int, str, tuple[str, ...]]]:
    deadline = time.monotonic() + timeout
    last: list[tuple[int, str, tuple[str, ...]]] | None = None
    while time.monotonic() < deadline:
        last = probe.snapshot(maintenance_pid)
        if predicate(last):
            return last
        time.sleep(_SNAPSHOT_POLL_SECONDS)
    raise ProbeError(
        f"self-test timed out waiting for {description}; last snapshot: {last!r}"
    )


def _entry_for(
    snapshot: Iterable[tuple[int, str, tuple[str, ...]]], pid: int
) -> tuple[int, str, tuple[str, ...]] | None:
    for entry in snapshot:
        if entry[0] == pid:
            return entry
    return None


def _require_entry(
    snapshot: Iterable[tuple[int, str, tuple[str, ...]]], pid: int
) -> tuple[int, str, tuple[str, ...]]:
    entry = _entry_for(snapshot, pid)
    if entry is None:
        raise ProbeError(
            f"self-test snapshot has no entry for pid {pid}: {list(snapshot)!r}"
        )
    return entry


def _ms_statistics(samples: list[float]) -> dict[str, float | int]:
    ordered = sorted(samples)
    if not ordered:
        return {}
    middle = len(ordered) // 2
    median = (
        ordered[middle]
        if len(ordered) % 2
        else (ordered[middle - 1] + ordered[middle]) / 2.0
    )
    return {
        "samples": len(ordered),
        "median_ms": round(median, 3),
        "p95_ms": round(ordered[min(len(ordered) - 1, int(len(ordered) * 0.95))], 3),
        "max_ms": round(ordered[-1], 3),
    }


_SELFTEST_LONG_ENV_BYTES = 24 * 1024
_SELFTEST_CANARY = "ferun-maintenance-probe-env-canary-7d0e2b1a"


def run_self_test() -> dict[str, object]:
    """Run the local mock-file self-test and return a JSON-safe summary."""

    if sys.platform != "darwin":
        raise ProbeError("the maintenance-wait probe self-test requires macOS")

    summary: dict[str, object] = {
        "ok": False,
        "scenarios": [],
        "long_environment_bytes": _SELFTEST_LONG_ENV_BYTES,
    }
    scenarios: list[str] = []
    with tempfile.TemporaryDirectory(
        prefix="ferun-maintenance-probe-"
    ) as root_name:
        root = Path(root_name)
        scratch = root / "scratch"
        scratch.mkdir()
        probe = Probe(root / "state")
        holder = _compile_holder(root, probe.cc)
        env_extra = {
            "FERUN_MW_LONG_ENV": "x" * _SELFTEST_LONG_ENV_BYTES,
            "FERUN_MW_ENV_CANARY": _SELFTEST_CANARY,
        }
        maintenance_pid = os.getpid()
        holders: list[subprocess.Popen[str]] = []
        try:
            # 1. gc child with an open .cargo-lock is visible as a lock window.
            gc_lock = (scratch / ".cargo-lock").resolve()
            gc_extra = (scratch / "unrelated-gc.txt").resolve()
            gc_holder = _start_holder(
                holder,
                gc_lock,
                "gc",
                gc_extra,
                env_extra=env_extra,
            )
            holders.append(gc_holder)
            found = _wait_for_snapshot(
                probe,
                maintenance_pid,
                lambda snapshot: (
                    _entry_for(snapshot, gc_holder.pid) is not None
                    and _entry_for(snapshot, gc_holder.pid)[2] == (str(gc_lock),)
                ),
                f"gc child {gc_holder.pid} holding {gc_lock}",
            )
            entry = _require_entry(found, gc_holder.pid)
            if entry[1] != "gc":
                raise ProbeError(
                    f"expected gc phase with long environment, got {entry[1]!r}"
                )
            if _SELFTEST_CANARY in repr(found):
                raise ProbeError("probe snapshot leaked environment data")
            scenarios.append("gc-open-window-long-env")

            # 2. The same live child with the file closed is still present but
            #    no longer a lock window. This is the sampled-open caveat.
            _command_holder(gc_holder, "close", expected="closed")
            closed = _wait_for_snapshot(
                probe,
                maintenance_pid,
                lambda snapshot: (
                    _entry_for(snapshot, gc_holder.pid) is not None
                    and _entry_for(snapshot, gc_holder.pid)[2] == ()
                ),
                f"gc child {gc_holder.pid} with no open lock",
            )
            entry = _require_entry(closed, gc_holder.pid)
            if entry[1] != "gc":
                raise ProbeError(
                    f"expected cached gc phase after close, got {entry[1]!r}"
                )
            scenarios.append("gc-closed-window-no-open-lock")

            # 3. A dedupe child holding .cargo-build-lock gets its own phase.
            dedupe_lock = (scratch / ".cargo-build-lock").resolve()
            dedupe_extra = (scratch / "unrelated-dedupe.txt").resolve()
            dedupe_holder = _start_holder(
                holder,
                dedupe_lock,
                "dedupe",
                dedupe_extra,
                env_extra=env_extra,
            )
            holders.append(dedupe_holder)
            found = _wait_for_snapshot(
                probe,
                maintenance_pid,
                lambda snapshot: (
                    _entry_for(snapshot, dedupe_holder.pid) is not None
                    and _entry_for(snapshot, dedupe_holder.pid)[2]
                    == (str(dedupe_lock),)
                ),
                f"dedupe child {dedupe_holder.pid} holding {dedupe_lock}",
            )
            entry = _require_entry(found, dedupe_holder.pid)
            if entry[1] != "dedupe":
                raise ProbeError(f"expected dedupe phase, got {entry[1]!r}")
            scenarios.append("dedupe-open-window")

            # 4. An unrecognized argv[1] is reported as unknown even when a
            #    later argument is exactly "gc"; only argv[1] is authoritative.
            unknown_lock = (scratch / ".cargo-artifact-lock").resolve()
            unknown_extra = (scratch / "unrelated-unknown.txt").resolve()
            unknown_holder = _start_holder(
                holder,
                unknown_lock,
                "holder",
                unknown_extra,
                env_extra=env_extra,
                trailing_argument="gc",
            )
            holders.append(unknown_holder)
            found = _wait_for_snapshot(
                probe,
                maintenance_pid,
                lambda snapshot: (
                    _entry_for(snapshot, unknown_holder.pid) is not None
                    and _entry_for(snapshot, unknown_holder.pid)[2]
                    == (str(unknown_lock),)
                ),
                f"unknown-phase child {unknown_holder.pid} holding {unknown_lock}",
            )
            entry = _require_entry(found, unknown_holder.pid)
            if entry[1] != "unknown":
                raise ProbeError(f"expected unknown phase, got {entry[1]!r}")
            scenarios.append("unknown-phase")

            # 5. Multiple simultaneous direct children are all returned, and
            #    the probe reports only their Cargo lock names.
            both = _wait_for_snapshot(
                probe,
                maintenance_pid,
                lambda snapshot: (
                    _entry_for(snapshot, gc_holder.pid) is not None
                    and _entry_for(snapshot, dedupe_holder.pid) is not None
                    and _entry_for(snapshot, unknown_holder.pid) is not None
                ),
                "three simultaneous direct children",
            )
            for candidate in (gc_holder, dedupe_holder, unknown_holder):
                if _entry_for(both, candidate.pid) is None:
                    raise ProbeError(
                        f"missing live child {candidate.pid}: {both!r}"
                    )
            for entry in both:
                for path in entry[2]:
                    if os.path.basename(path) not in CARGO_LOCK_NAMES:
                        raise ProbeError(
                            f"probe returned an unrelated open file: {path!r}"
                        )
            scenarios.append("multiple-children")

            # 6. Passive timing: repeated snapshots with live children and
            #    open lock descriptors. The target is a few milliseconds per
            #    sample; record the observed distribution rather than padding.
            samples: list[float] = []
            for _ in range(200):
                started = time.monotonic()
                probe.snapshot(maintenance_pid)
                samples.append((time.monotonic() - started) * 1000.0)
            summary["snapshot_timing"] = _ms_statistics(samples)
            scenarios.append("passive-timing")

            # 7. A killed child disappears from the next snapshots without an
            #    exception or a stale phase-cache entry.
            victim = _start_holder(
                holder,
                (scratch / ".cargo-lock").resolve(),
                "gc",
                env_extra=env_extra,
            )
            holders.append(victim)
            _wait_for_snapshot(
                probe,
                maintenance_pid,
                lambda snapshot: _entry_for(snapshot, victim.pid) is not None,
                f"victim child {victim.pid} before kill",
            )
            victim_identity = probe._identity(
                victim.pid, role="self-test victim"
            )
            if victim_identity is None:
                raise ProbeError(
                    f"victim child {victim.pid} vanished before identity capture"
                )
            victim.kill()
            victim.wait(timeout=5)
            _wait_for_snapshot(
                probe,
                maintenance_pid,
                lambda snapshot: _entry_for(snapshot, victim.pid) is None,
                f"victim child {victim.pid} after kill",
            )
            # KERN_PROCARGS2 returns EINVAL for a normally exited child. Both a
            # failed and a successful read must recheck the exact instance and
            # skip only a verifiably gone/reused child.
            if probe._phase(victim.pid, victim_identity, maintenance_pid) is not None:
                raise ProbeError(
                    f"phase read for exited child {victim.pid} was not skipped"
                )
            if (
                probe._open_cargo_locks(
                    victim.pid, victim_identity, maintenance_pid
                )
                is not None
            ):
                raise ProbeError(
                    f"lock read for exited child {victim.pid} was not skipped"
                )
            scenarios.append("disappeared-child")

            # 7b. Even a successful argv/lock read is discarded when the
            #     post-read identity does not match the expected instance.
            dedupe_identity = probe._identity(
                dedupe_holder.pid, role="self-test reuse"
            )
            if dedupe_identity is None:
                raise ProbeError(
                    f"dedupe child {dedupe_holder.pid} vanished before reuse check"
                )
            mismatched = _Identity()
            ctypes.memmove(
                ctypes.byref(mismatched),
                ctypes.byref(dedupe_identity),
                ctypes.sizeof(_Identity),
            )
            mismatched.start_sec += 1
            if (
                probe._phase(
                    dedupe_holder.pid, mismatched, maintenance_pid
                )
                is not None
            ):
                raise ProbeError(
                    "successful argv read was used for a mismatched instance"
                )
            if (
                probe._open_cargo_locks(
                    dedupe_holder.pid, mismatched, maintenance_pid
                )
                is not None
            ):
                raise ProbeError(
                    "successful lock read was used for a mismatched instance"
                )
            scenarios.append("reused-identity-skip")

            # 8. A live child with every descriptor closed is still a child;
            #    proc_pidinfo's zero/zero reply is an empty success, not an error.
            nofd_code = (
                "import os, time\n"
                "for fd in range(256):\n"
                "    try:\n"
                "        os.close(fd)\n"
                "    except OSError:\n"
                "        pass\n"
                "time.sleep(30)\n"
            )
            nofd = subprocess.Popen(
                [sys.executable, "-c", nofd_code],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env={**os.environ, **env_extra},
            )
            holders.append(nofd)
            nofd_snapshot = _wait_for_snapshot(
                probe,
                maintenance_pid,
                lambda snapshot: _entry_for(snapshot, nofd.pid) is not None,
                f"no-fd child {nofd.pid}",
            )
            nofd_entry = _require_entry(nofd_snapshot, nofd.pid)
            if nofd_entry != (nofd.pid, "unknown", ()):
                raise ProbeError(
                    f"no-fd child should be unknown with no locks: {nofd_entry!r}"
                )
            scenarios.append("no-fd-child-empty-locks")
            _stop_holder(nofd)

            # 9. Real short-lived children churn while snapshots run; ordinary
            #    exit races must not become ProbeError.
            for _ in range(5):
                churn = _start_holder(
                    holder,
                    (scratch / ".cargo-lock").resolve(),
                    "gc",
                    env_extra=env_extra,
                )
                churn.kill()
                churn.wait(timeout=5)
                probe.snapshot(maintenance_pid)
            scenarios.append("child-churn")

            # 10. proc_pidinfo's zero-plus-errno failure must stay an error:
            #     pid 1 is a stable cross-uid same-host check when not root.
            permission_denied = False
            if os.geteuid() != 0:
                try:
                    probe._identity(1, role="permission self-test")
                except ProbePermissionError:
                    permission_denied = True
            if permission_denied:
                permission_buffer = ctypes.create_string_buffer(
                    _LOCK_PATH_MAX * _MAX_LOCKS_PER_CHILD
                )
                ctypes.set_errno(0)
                permission_count = (
                    probe._library.ferun_mw_open_cargo_locks(
                        1,
                        permission_buffer,
                        _LOCK_PATH_MAX,
                        _MAX_LOCKS_PER_CHILD,
                    )
                )
                permission_error = ctypes.get_errno()
                if permission_count != -1 or permission_error not in (
                    errno.EPERM,
                    errno.EACCES,
                ):
                    raise ProbeError(
                        "pid 1 lock read did not report a permission error: "
                        f"count={permission_count} "
                        f"error={probe._errno_name(permission_error)}"
                    )
                scenarios.append("permission-errors")

            # 11. Exited holders disappear from the snapshot without leaving a
            #     stale phase-cache entry.
            _stop_holder(gc_holder)
            _stop_holder(dedupe_holder)
            _stop_holder(unknown_holder)
            holder_pids = {
                gc_holder.pid,
                dedupe_holder.pid,
                unknown_holder.pid,
            }
            _wait_for_snapshot(
                probe,
                maintenance_pid,
                lambda snapshot: not any(
                    entry[0] in holder_pids for entry in snapshot
                ),
                "all holders absent after exit",
            )
            stale = [
                key for key in probe._phase_cache if key[0] in holder_pids
            ]
            if stale:
                raise ProbeError(
                    f"phase cache retained dead holders: {stale!r}"
                )
            scenarios.append("holders-gone-after-exit")

            # A valid near-limit environment can fill KERN_ARGMAX while
            # losing the start of argv. A full reply must not become unknown.
            padding = os.sysconf("SC_ARG_MAX") - 256 - sum(
                len(os.fsencode(arg)) for arg in (holder, gc_lock)
            )
            near_limit = _start_holder(
                holder,
                gc_lock,
                "gc",
                env_extra={"FERUN_MW_LONG_ENV": "x" * padding},
                inherit_env=False,
            )
            holders.append(near_limit)
            try:
                entry = _require_entry(
                    probe.snapshot(maintenance_pid), near_limit.pid
                )
            except ProbeError as error:
                if not str(error).startswith("incomplete argv for maintenance child"):
                    raise
                if any(key[0] == near_limit.pid for key in probe._phase_cache):
                    raise ProbeError("incomplete argv was cached") from error
            else:
                if entry[1] != "gc":
                    raise ProbeError(
                        f"expected gc or incomplete argv near ARG_MAX, got {entry[1]!r}"
                    )
            scenarios.append("near-limit-argv-not-misclassified")
        finally:
            for holder in holders:
                _stop_holder(holder)

    summary["ok"] = True
    summary["scenarios"] = scenarios
    summary["caveats"] = list(CAVEATS)
    if _SELFTEST_CANARY in json.dumps(summary):
        raise ProbeError("self-test summary leaked environment data")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Passive Ferun maintenance Cargo-lock snapshot probe. "
            "No Ferun/launchd/Cargo command is executed."
        )
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="compile the helper and run the local mock-file self-test",
    )
    parser.add_argument(
        "--state-directory",
        type=Path,
        help="scratch directory for the compiled dylib",
    )
    parser.add_argument(
        "--pid",
        type=int,
        help="maintenance pid to snapshot once (requires --state-directory)",
    )
    args = parser.parse_args(argv)

    try:
        if args.self_test:
            print(json.dumps(run_self_test(), indent=2, sort_keys=True))
            return 0
        if args.state_directory is not None and args.pid is not None:
            probe = Probe(args.state_directory)
            snapshot = [
                {
                    "pid": pid,
                    "phase": phase,
                    "cargo_lock_paths": list(paths),
                }
                for pid, phase, paths in probe.snapshot(args.pid)
            ]
            print(json.dumps(snapshot, indent=2, sort_keys=True))
            return 0
    except ProbeError as error:
        print(f"probe error: {error}", file=sys.stderr)
        return 1

    parser.print_usage(sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
