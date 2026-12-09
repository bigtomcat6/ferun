#!/usr/bin/env python3
"""Measure Cargo lock waiting during a real Ferun hourly maintenance run.

This is the measurement-only trial driver.  It runs on a GitHub-hosted Intel
macOS runner, materialises five detached Leptos worktrees with independent
target directories, warms ``cargo check -p leptos`` and ``cargo build -p
leptos``, records baselines, installs the unchanged Ferun product with the
normal CLI, and then starts real receipt-owned launchd maintenance jobs.  The
install uses the product's explicit ``--no-slim-debuginfo`` surface after the
baselines so the warmed Cargo targets remain the measured state.  Each
maintenance job is sampled passively (open Cargo lock descriptors only) while
one measured Cargo command is started in a chosen worktree.

The tool never claims that an open descriptor proves kernel ``flock``
ownership.  Open lock descriptors are a sampled proxy; the maintenance
JSON/audit outcome and the process lifetimes are the independent corroboration.
Raw samples are retained, including missed and zero-observable cases.

Only the standard library is used.  ``probe.py`` in this directory supplies the
Darwin libproc snapshot helper.  ``python3 measure.py --self-test`` exercises
the pure parsing/calibration/source-state helpers without Ferun, launchd,
Cargo, install, seed, maintain, or apply.

Outputs are written immediately under ``$MEASURE_OUT``:

* ``events.jsonl``: lifecycle and trial records, flushed and fsynced.
* ``raw/...``: install, launchd, audit, Cargo, probe, warmup, baseline logs.
* ``summary.md``: human-readable table written even when the budget stops the
  run early.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import hashlib
import json
import os
import plistlib
import re
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from collections import Counter
from typing import Any, Iterable, Optional

# ---------------------------------------------------------------------------
# Fixed experiment pins
# ---------------------------------------------------------------------------

LEPTOS_URL = "https://github.com/leptos-rs/leptos.git"
LEPTOS_TAG = "v0.8.12"
LEPTOS_COMMIT = "7f4b5eb4d1f89ab8fadfa1adca6b2acb7557e66d"
HOST_TARGET = "x86_64-apple-darwin"

WORKTREE_COUNT = 5
QUIET_TARGETS = (0, 2, 4)
MEASURE_TARGET_ROTATION = (1, 3, 0, 2, 4)
COMMANDS = ("check", "build")
LOCATIONS = ("same", "other")
TIMEPOINTS = ("early", "middle", "late")
VALID_PER_CELL = 3
CARGO_LOCK_NAMES = (
    ".cargo-build-lock",
    ".cargo-lock",
    ".cargo-artifact-lock",
)

INSTALL_SCHEMA = "ferun.install/v1"
RECEIPT_SCHEMA = "ferun.install.receipt/v1"
MAINTENANCE_INPUTS_SCHEMA = "ferun.maintenance.inputs/v1"
MAINTENANCE_SCHEMA = "ferun.maintenance/v1"
REPORT_SCHEMA = "ferun.audit/v1"
EVIDENCE_SCHEMA = "ferun.maintenance.evidence/v1"

# The exact product-managed slim-debuginfo block is intentionally not written
# by this harness; the product install owns it.  We only verify what the
# product reports.
SLIM_BLOCK_SHA256 = "cb4bf3a38bf1eb7bb19d5a72ea171f2a56ed04652653ff4fe82fa372fa2c1d24"

SOURCE_BEGIN = "// >>> ferun-maintenance-wait source state >>>"
SOURCE_END = "// <<< ferun-maintenance-wait source state <<<"
SOURCE_CONST = "FERUN_MAINTENANCE_WAIT_STATE"

DEFAULT_STEP_BUDGET_SECONDS = 2400.0  # 40 min step; soft work deadline below
DEFAULT_JOB_BUDGET_SECONDS = 3300.0
DEFAULT_RUN_TIMEOUT_SECONDS = 600.0
DEFAULT_CARGO_TIMEOUT_SECONDS = 600.0
DEFAULT_WARMUP_TIMEOUT_SECONDS = 1800.0
DEFAULT_FETCH_TIMEOUT_SECONDS = 900.0
DEFAULT_PROBE_INTERVAL_SECONDS = 0.004
DEFAULT_MAX_ATTEMPTS = 90
DEFAULT_RESERVE_SECONDS = 150.0


class MeasureError(RuntimeError):
    """A fail-closed measurement setup or consistency error."""


class StopRequested(MeasureError):
    """A signal requested a clean stop before the step timeout."""


class DeadlineReached(MeasureError):
    """The benchmark working deadline was reached."""


# ---------------------------------------------------------------------------
# Small utilities
# ---------------------------------------------------------------------------


def now_mono() -> float:
    return time.monotonic()


def now_ns() -> int:
    return time.monotonic_ns()


def now_ms() -> int:
    return int(time.time() * 1000)


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def real(path: str) -> str:
    return os.path.realpath(path)


def is_under(path: str, root: str) -> bool:
    """True when ``path`` is the same as or below the canonical ``root``."""

    try:
        return os.path.commonpath((real(path), real(root))) == real(root)
    except (ValueError, OSError):
        return False


def require_absolute(name: str, value: Optional[str]) -> str:
    if not isinstance(value, str) or not value:
        raise MeasureError(f"{name} is missing")
    if not os.path.isabs(value):
        raise MeasureError(f"{name} must be absolute: {value!r}")
    if "\x00" in value:
        raise MeasureError(f"{name} contains a NUL byte")
    if os.path.normpath(value) != value:
        raise MeasureError(f"{name} must be a normalized path: {value!r}")
    return value


def require_executable(name: str, value: str) -> str:
    value = require_absolute(name, value)
    if not os.path.isfile(value) or not os.access(value, os.X_OK):
        raise MeasureError(f"{name} is not an executable regular file: {value}")
    return value


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def file_identity(path: str) -> dict[str, Any]:
    meta = os.lstat(path)
    return {
        "path": path,
        "dev": int(meta.st_dev),
        "ino": int(meta.st_ino),
        "mode": int(meta.st_mode),
        "size": int(meta.st_size),
        "mtime_ns": int(meta.st_mtime_ns),
        "nlink": int(meta.st_nlink),
        "regular": os.path.isfile(path) and not os.path.islink(path),
    }


def read_nofollow(path: str, limit: Optional[int] = None) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        meta = os.fstat(fd)
        if not os.path.isfile(path) or os.path.islink(path):
            raise MeasureError(f"refusing non-regular/non-symlink read: {path}")
        size = int(meta.st_size)
        if limit is not None:
            size = min(size, limit)
        chunks = []
        remaining = size
        while remaining > 0:
            chunk = os.read(fd, min(1024 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def atomic_write(path: str, data: bytes, mode: int = 0o600) -> None:
    parent = os.path.dirname(path)
    os.makedirs(parent, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix="." + os.path.basename(path) + ".", dir=parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def atomic_write_json(path: str, value: Any, mode: int = 0o600) -> None:
    atomic_write(
        path,
        (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        mode,
    )


def json_line(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "utf-8"
    )


def observed_text(text: str, limit: int = 400) -> str:
    """Describe the exact parser input for a fail-closed error message.

    Hosted failures are diagnosed from the run log alone, so a parse error must
    quote the value that was actually parsed (not just the expected contract).
    Long launchd streams are bounded with an explicit marker and the full
    character count; the tail is retained because a truncated envelope usually
    differs at its end.
    """

    if len(text) <= limit:
        return repr(text)
    return (
        f"{text[:limit]!r}... ({len(text)} characters observed; "
        f"tail {text[-120:]!r})"
    )


def parse_one_json(text: str) -> Any:
    decoder = json.JSONDecoder()
    stripped = text.strip()
    if not stripped:
        return None
    try:
        value, end = decoder.raw_decode(stripped)
    except json.JSONDecodeError:
        raise MeasureError(
            "artifact is not one complete JSON value; "
            f"observed {observed_text(stripped)}"
        ) from None
    if stripped[end:].strip():
        raise MeasureError(
            "artifact contains more than one JSON value; "
            f"observed {observed_text(stripped)}"
        )
    return value


def finalize_stdout_snapshot(
    path: str, stdout: bytes
) -> tuple[Optional[Any], Optional[str]]:
    """Persist an owned stdout snapshot, then parse it as one JSON value.

    The raw bytes are written *before* parsing so a malformed, truncated, or
    appended object still leaves the exact observed stream on disk for bounded
    diagnostics. A parsed value is eligible only if the caller verified exit
    before re-reading the owned log.
    """

    atomic_write(path, stdout, 0o600)
    try:
        return parse_one_json(stdout.decode("utf-8", "replace")), None
    except MeasureError as parse_error:
        return None, str(parse_error)


def parse_maybe_complete(text: str) -> Optional[Any]:
    """Parse one JSON object or return None while it is still incomplete."""

    stripped = text.strip()
    if not stripped:
        return None
    decoder = json.JSONDecoder()
    try:
        value, end = decoder.raw_decode(stripped)
    except json.JSONDecodeError:
        # A closing brace after an error means the stream is not merely
        # incomplete; it is malformed.
        if stripped.endswith("}") or stripped.endswith("]"):
            raise MeasureError(
                "maintenance stdout is not one complete JSON object; "
                f"observed {observed_text(stripped)}"
            )
        return None
    if stripped[end:].strip():
        raise MeasureError(
            "maintenance stdout appended more than one JSON object; "
            f"observed {observed_text(stripped)}"
        )
    return value


def parse_lock_name(path: str) -> bool:
    return os.path.basename(path) in CARGO_LOCK_NAMES


def warning_text(line: str) -> bool:
    lowered = line.lower()
    return "blocking waiting for file lock" in lowered or (
        "waiting for file lock" in lowered and "cargo" in lowered
    )


def lock_path_under_target(path: str, target: str) -> bool:
    return parse_lock_name(path) and is_under(path, target)


def merge_intervals(
    intervals: Iterable[tuple[float, float]], gap: float = 0.0
) -> list[tuple[float, float]]:
    ordered = sorted((float(a), float(b)) for a, b in intervals if b >= a)
    merged: list[tuple[float, float]] = []
    for start, end in ordered:
        if not merged or start > merged[-1][1] + gap:
            merged.append((start, end))
        else:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
    return merged


def intersect_seconds(
    left_start: float,
    left_end: float,
    intervals: Iterable[tuple[float, float]],
) -> tuple[float, list[dict[str, float]]]:
    pieces: list[dict[str, float]] = []
    total = 0.0
    for start, end in merge_intervals(intervals, gap=0.0):
        overlap = max(0.0, min(left_end, end) - max(left_start, start))
        if overlap > 0:
            pieces.append({"start": start, "end": end, "overlap": overlap})
            total += overlap
    return total, pieces


def interval_residual(intervals: Iterable[tuple[float, float]]) -> dict[str, Any]:
    durations = [max(0.0, b - a) for a, b in intervals if b >= a]
    if not durations:
        return {
            "count": 0,
            "sum_seconds": 0.0,
            "max_seconds": None,
            "residual_mean_seconds": None,
        }
    total = sum(durations)
    squares = sum(value * value for value in durations)
    return {
        "count": len(durations),
        "sum_seconds": total,
        "max_seconds": max(durations),
        "residual_mean_seconds": (squares / (2.0 * total)) if total > 0 else None,
    }


def median_or_none(values: Iterable[float]) -> Optional[float]:
    data = list(values)
    return statistics.median(data) if data else None


def percentile(values: Iterable[float], fraction: float) -> Optional[float]:
    data = sorted(values)
    if not data:
        return None
    index = min(len(data) - 1, max(0, int(len(data) * fraction)))
    return data[index]


def remaining(deadline: float, cap: float) -> float:
    left = deadline - now_mono()
    if left <= 0:
        raise DeadlineReached("benchmark working deadline reached")
    return min(cap, left)


# ---------------------------------------------------------------------------
# Recorder and output layout
# ---------------------------------------------------------------------------


class Recorder:
    def __init__(self, out: str) -> None:
        self.out = out
        self.events_path = os.path.join(out, "events.jsonl")
        self._stream = open(self.events_path, "a", encoding="utf-8", buffering=1)
        self.sequence = 0

    def close(self) -> None:
        try:
            self._stream.flush()
            os.fsync(self._stream.fileno())
        except OSError:
            pass
        try:
            self._stream.close()
        except OSError:
            pass

    def event(self, kind: str, **fields: Any) -> dict[str, Any]:
        self.sequence += 1
        record = {
            "seq": self.sequence,
            "kind": kind,
            "utc": utc_now(),
            "monotonic_ns": now_ns(),
            "unix_ms": now_ms(),
        }
        record.update(fields)
        self._stream.write(json.dumps(record, sort_keys=True) + "\n")
        self._stream.flush()
        try:
            os.fsync(self._stream.fileno())
        except OSError:
            pass
        return record

    def json(self, relative: str, value: Any, mode: int = 0o600) -> str:
        path = os.path.join(self.out, relative)
        atomic_write_json(path, value, mode)
        return path

    def raw(self, relative: str, data: bytes, mode: int = 0o600) -> str:
        path = os.path.join(self.out, relative)
        atomic_write(path, data, mode)
        return path

    def record(self, relative: str, value: Any) -> str:
        """Append one complete JSON object immediately to a JSONL stream."""

        path = os.path.join(self.out, relative)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8", buffering=1) as stream:
            stream.write(json.dumps(value, sort_keys=True) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        return path


def ensure_empty_directory(path: str, mode: int = 0o700) -> None:
    path = require_absolute("directory", path)
    if os.path.lexists(path):
        if os.path.islink(path) or not os.path.isdir(path):
            raise MeasureError(f"path is not a real directory: {path}")
        entries = os.listdir(path)
        if entries:
            raise MeasureError(
                f"directory is not fresh (contains {len(entries)} entries): {path}"
            )
    else:
        os.makedirs(path, mode=mode, exist_ok=False)
    os.chmod(path, mode)


def ensure_directory(path: str, mode: int = 0o700) -> None:
    path = require_absolute("directory", path)
    os.makedirs(path, mode=mode, exist_ok=True)
    if os.path.islink(path) or not os.path.isdir(path):
        raise MeasureError(f"path is not a real directory: {path}")
    os.chmod(path, mode)


@dataclasses.dataclass
class Paths:
    root: str
    out: str
    home: str
    cargo_home: str
    tmp: str
    git_root: str
    git_dir: str
    maintenance: str
    audits: str
    probe: str
    inputs: str
    raw: str


def prepare_paths(root_value: str, out_value: str) -> Paths:
    root = require_absolute("MEASURE_ROOT", root_value)
    out = require_absolute("MEASURE_OUT", out_value)
    if real(root) != root or real(out) != out:
        raise MeasureError("MEASURE_ROOT and MEASURE_OUT must not traverse symlinks")
    if is_under(out, root) or is_under(root, out):
        raise MeasureError("MEASURE_OUT and MEASURE_ROOT must be disjoint directories")
    ensure_empty_directory(root, 0o700)
    ensure_empty_directory(out, 0o700)

    paths = Paths(
        root=root,
        out=out,
        home=os.path.join(root, "home"),
        cargo_home=os.path.join(root, "home", ".cargo"),
        tmp=os.path.join(root, "home", "tmp"),
        git_root=os.path.join(root, "leptos"),
        git_dir=os.path.join(root, "leptos", "repo.git"),
        maintenance=os.path.join(root, "maintenance"),
        audits=os.path.join(root, "maintenance", "audits"),
        probe=os.path.join(root, "probe"),
        inputs=os.path.join(root, "maintenance", "inputs.json"),
        raw=os.path.join(out, "raw"),
    )
    for directory in (paths.home, paths.cargo_home, paths.tmp, paths.git_root,
                      paths.maintenance, paths.audits, paths.probe):
        ensure_directory(directory, 0o700)
    for directory in (
        "install", "launchd", "maintenance", "audit", "cargo", "probe",
        "warmup", "baseline", "metadata", "git", "scheduler",
    ):
        ensure_directory(os.path.join(paths.raw, directory), 0o700)
    # A private, empty Git config keeps the product's global hook changes out
    # of the runner account.
    gitconfig = os.path.join(paths.home, ".gitconfig")
    if not os.path.exists(gitconfig):
        atomic_write(gitconfig, b"", 0o600)
    return paths


# ---------------------------------------------------------------------------
# Process invocation
# ---------------------------------------------------------------------------


def run_simple(
    argv: list[str],
    *,
    env: Optional[dict[str, str]] = None,
    cwd: Optional[str] = None,
    timeout: float = 60.0,
) -> dict[str, Any]:
    started = now_mono()
    try:
        completed = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cwd,
            env=env,
            text=True,
            timeout=max(0.1, timeout),
            check=False,
        )
        return {
            "argv": argv,
            "rc": int(completed.returncode),
            "stdout": completed.stdout,
            "stderr": completed.stderr,
            "wall_seconds": now_mono() - started,
            "timed_out": False,
        }
    except subprocess.TimeoutExpired as error:
        return {
            "argv": argv,
            "rc": None,
            "stdout": (error.stdout or "") if isinstance(error.stdout, str) else "",
            "stderr": (error.stderr or "") if isinstance(error.stderr, str) else "",
            "wall_seconds": now_mono() - started,
            "timed_out": True,
        }
    except OSError as error:
        return {
            "argv": argv,
            "rc": None,
            "stdout": "",
            "stderr": str(error),
            "wall_seconds": now_mono() - started,
            "timed_out": False,
        }


def run_logged(
    argv: list[str],
    *,
    stdout_path: str,
    stderr_path: str,
    env: dict[str, str],
    cwd: Optional[str] = None,
    timeout: float = 60.0,
) -> dict[str, Any]:
    started = now_mono()
    os.makedirs(os.path.dirname(stdout_path), exist_ok=True)
    os.makedirs(os.path.dirname(stderr_path), exist_ok=True)
    timed_out = False
    rc: Optional[int] = None
    with open(stdout_path, "wb") as stdout_file, open(stderr_path, "wb") as stderr_file:
        try:
            process = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=stdout_file,
                stderr=stderr_file,
                cwd=cwd,
                env=env,
                start_new_session=True,
            )
        except OSError as error:
            stderr_file.write(str(error).encode("utf-8", "replace"))
            return {
                "argv": argv,
                "rc": None,
                "wall_seconds": now_mono() - started,
                "timed_out": False,
                "spawn_error": str(error),
            }
        try:
            rc = process.wait(timeout=max(0.1, timeout))
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                try:
                    process.kill()
                except OSError:
                    pass
            try:
                rc = process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                rc = None
        except BaseException:
            # SIGTERM/cancellation must not leave an install/git child behind.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            try:
                process.wait(timeout=3)
            except (subprocess.TimeoutExpired, OSError):
                pass
            raise
    return {
        "argv": argv,
        "rc": rc,
        "wall_seconds": now_mono() - started,
        "timed_out": timed_out,
    }


def command_error(result: dict[str, Any]) -> str:
    stderr = (result.get("stderr") or "").strip()
    stdout = (result.get("stdout") or "").strip()
    text = stderr or stdout
    if len(text) > 1200:
        text = text[-1200:]
    return (
        f"argv={result.get('argv')} rc={result.get('rc')} "
        f"timed_out={result.get('timed_out')} output={text!r}"
    )


# ---------------------------------------------------------------------------
# Host / APFS / toolchain verification
# ---------------------------------------------------------------------------


def verify_github_host(recorder: Recorder) -> dict[str, Any]:
    required = {
        "GITHUB_ACTIONS": "true",
        "RUNNER_ENVIRONMENT": "github-hosted",
        "RUNNER_OS": "macOS",
    }
    observed = {name: os.environ.get(name) for name in required}
    failures = [
        f"{name}={observed[name]!r} (required {wanted!r})"
        for name, wanted in required.items()
        if observed[name] != wanted
    ]
    arch = os.environ.get("RUNNER_ARCH", "")
    if arch and arch.upper() not in ("X64", "X86_64"):
        failures.append(f"RUNNER_ARCH={arch!r} is not Intel X64")
    machine = os.uname().machine
    uname = run_simple(["/usr/bin/uname", "-m"], timeout=10)
    uname_machine = (uname.get("stdout") or "").strip()
    if machine != "x86_64" or uname_machine != "x86_64":
        failures.append(
            f"uname/platform machine={machine!r}/{uname_machine!r}; Intel x86_64 required"
        )
    arm64 = run_simple(["/usr/sbin/sysctl", "-n", "hw.optional.arm64"], timeout=10)
    arm64_value = (arm64.get("stdout") or "").strip()
    if arm64_value == "1":
        failures.append("hw.optional.arm64=1: Apple Silicon is not the Intel target")
    cpu_brand = run_simple(
        ["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"], timeout=10
    ).get("stdout", "").strip()
    ncpu = run_simple(["/usr/sbin/sysctl", "-n", "hw.ncpu"], timeout=10).get(
        "stdout", ""
    ).strip()
    memsize = run_simple(["/usr/sbin/sysctl", "-n", "hw.memsize"], timeout=10).get(
        "stdout", ""
    ).strip()
    info = {
        "schema": "ferun.maintenance-wait.host/v1",
        "required": required,
        "observed": observed,
        "runner_arch": arch or None,
        "platform_machine": machine,
        "uname_machine": uname_machine,
        "hw_optional_arm64": arm64_value or None,
        "cpu_brand": cpu_brand or None,
        "hw_ncpu": ncpu or None,
        "hw_memsize": memsize or None,
        "uname": (run_simple(["/usr/bin/uname", "-a"], timeout=10).get("stdout") or "").strip(),
        "ok": not failures,
        "failures": failures,
    }
    recorder.event("host_verified", **info)
    if failures:
        raise MeasureError("GitHub-hosted Intel macOS verification failed: " + "; ".join(failures))
    return info


def parse_df_device_output(output: str, path: str) -> tuple[str, str]:
    lines = [line for line in output.splitlines() if line.strip()]
    if len(lines) < 2:
        raise MeasureError(f"df -P returned no data row for {path}")
    fields = lines[-1].split()
    if len(fields) < 6:
        raise MeasureError(f"df -P data row is short for {path}: {lines[-1]!r}")
    device = fields[0]
    mount = " ".join(fields[5:])
    if not device.startswith("/dev/"):
        raise MeasureError(f"df -P device is not a /dev node for {path}: {device!r}")
    return device, mount


def df_device_for_path(path: str) -> tuple[str, str]:
    """Return the POSIX df device and mount point for a normal directory.

    ``diskutil info -plist`` rejects ordinary directories on some macOS
    releases, so resolve the containing volume device with ``df -P`` first.
    """

    result = run_simple(["/bin/df", "-P", path], timeout=30)
    if result.get("rc") != 0:
        raise MeasureError(f"df -P failed for {path}: {command_error(result)}")
    return parse_df_device_output(result.get("stdout") or "", path)


def diskutil_info(path: str, recorder: Recorder, label: str) -> dict[str, Any]:
    device, mount = df_device_for_path(path)
    result = run_simple(
        ["/usr/sbin/diskutil", "info", "-plist", device], timeout=60
    )
    if result.get("rc") != 0:
        raise MeasureError(
            f"diskutil info failed for {label} {path} ({device}): {command_error(result)}"
        )
    try:
        document = plistlib.loads((result.get("stdout") or "").encode("utf-8"))
    except Exception as error:  # plistlib errors vary by version
        raise MeasureError(f"diskutil plist is unreadable for {label}: {error}")
    if not isinstance(document, dict):
        raise MeasureError(f"diskutil plist is not a dictionary for {label}")
    personality = str(document.get("FilesystemPersonality") or "")
    filesystem = str(document.get("FilesystemType") or "")
    name = str(document.get("FilesystemName") or "")
    combined = " ".join((personality, filesystem, name)).lower()
    safe = {
        "label": label,
        "path": path,
        "filesystem_personality": personality or None,
        "filesystem_type": filesystem or None,
        "filesystem_name": name or None,
        "mount_point": document.get("MountPoint"),
        "device_identifier": document.get("DeviceIdentifier"),
        "df_device": device,
        "df_mount": mount,
        "apfs": "apfs" in combined,
    }
    recorder.event("apfs_checked", **safe)
    if "apfs" not in combined:
        raise MeasureError(f"{label} {path} is not APFS: {safe}")
    return safe


@dataclasses.dataclass
class Toolchain:
    cargo: str
    rustc: str
    rustdoc: Optional[str]
    cargo_version: str
    rustc_version: str
    host: str
    ferun: str
    ferun_sha256: str


def verify_toolchain(base_env: dict[str, str], recorder: Recorder) -> Toolchain:
    cargo = require_executable("MEASURE_CARGO", os.environ.get("MEASURE_CARGO", ""))
    rustc = require_executable("MEASURE_RUSTC", os.environ.get("MEASURE_RUSTC", ""))
    ferun = require_executable("MEASURE_FERUN", os.environ.get("MEASURE_FERUN", ""))
    rustdoc_env = os.environ.get("RUSTDOC", "")
    if rustdoc_env:
        rustdoc = require_executable("RUSTDOC", rustdoc_env)
    else:
        candidate = os.path.join(os.path.dirname(rustc), "rustdoc")
        rustdoc = candidate if os.path.isfile(candidate) and os.access(candidate, os.X_OK) else None

    cargo_version = (run_simple([cargo, "--version"], env=base_env, timeout=60).get("stdout") or "").strip()
    rustc_result = run_simple([rustc, "-vV"], env=base_env, timeout=60)
    rustc_version = (rustc_result.get("stdout") or "").strip()
    host_match = re.search(r"^host:\s*(\S+)", rustc_version, re.MULTILINE)
    host = host_match.group(1) if host_match else ""
    failures: list[str] = []
    if not re.match(r"^cargo 1\.100\.1(?:\s|$)", cargo_version):
        failures.append(f"MEASURE_CARGO is not cargo 1.100.1: {cargo_version!r}")
    if "release: 1.100.1" not in rustc_version:
        failures.append(f"MEASURE_RUSTC is not rustc 1.100.1: {rustc_version.splitlines()[:2]!r}")
    if host != HOST_TARGET:
        failures.append(f"rustc host is {host!r}, required {HOST_TARGET!r}")
    for label, path in (("cargo", cargo), ("rustc", rustc), ("ferun", ferun)):
        arch = run_simple(["/usr/bin/lipo", "-archs", path], timeout=30)
        arches = (arch.get("stdout") or "").strip()
        if arch.get("rc") == 0 and "x86_64" not in arches.split():
            failures.append(f"{label} binary does not contain x86_64: {arches!r}")
    ferun_version = run_simple([ferun, "--version"], env=base_env, timeout=60)
    maintain_help = run_simple([ferun, "maintain", "--help"], env=base_env, timeout=60)
    install_help = run_simple([ferun, "install", "--help"], env=base_env, timeout=60)
    if "--inputs" not in (maintain_help.get("stdout") or "") + (maintain_help.get("stderr") or ""):
        failures.append("ferun maintain --help does not advertise --inputs")
    install_surface = (install_help.get("stdout") or "") + (install_help.get("stderr") or "")
    for required in ("--inputs", "--hook-root", "--cargo", "--no-slim-debuginfo"):
        if required not in install_surface:
            failures.append(f"ferun install --help does not advertise {required}")
    safe = {
        "schema": "ferun.maintenance-wait.toolchain/v1",
        "cargo": cargo,
        "cargo_version": cargo_version,
        "rustc": rustc,
        "rustc_version": rustc_version,
        "rustdoc": rustdoc,
        "host": host,
        "ferun": ferun,
        "ferun_version": (ferun_version.get("stdout") or "").strip(),
        "ferun_sha256": sha256_file(ferun),
        "failures": failures,
        "ok": not failures,
    }
    recorder.json("toolchain.json", safe)
    recorder.event("toolchain_verified", ok=safe["ok"], failures=failures,
                   cargo=cargo, cargo_version=cargo_version, rustc=rustc, host=host,
                   ferun=ferun, ferun_sha256=safe["ferun_sha256"])
    if failures:
        raise MeasureError("toolchain verification failed: " + "; ".join(failures))
    return Toolchain(
        cargo=cargo,
        rustc=rustc,
        rustdoc=rustdoc,
        cargo_version=cargo_version,
        rustc_version=rustc_version,
        host=host,
        ferun=ferun,
        ferun_sha256=safe["ferun_sha256"],
    )


# ---------------------------------------------------------------------------
# Measured environment
# ---------------------------------------------------------------------------

_REMOVE_EXACT = {
    "CI",
    "CARGO_INCREMENTAL",
    "RUSTC_BOOTSTRAP",
    "RUSTUP_HOME",
    "RUSTUP_TOOLCHAIN",
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
    "RUSTDOCFLAGS",
    "CARGO_ENCODED_RUSTDOCFLAGS",
    "CARGO_BUILD_RUSTDOCFLAGS",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "RUSTDOC_WRAPPER",
    "CARGO_BUILD_RUSTDOC_WRAPPER",
    "CARGO_BUILD_RUSTC",
    "CARGO_BUILD_RUSTDOC",
    "CARGO_TARGET_DIR",
    "CARGO_BUILD_TARGET",
    "CARGO_BUILD_TARGET_DIR",
    "CARGO_BUILD_BUILD_DIR",
    "CARGO_BUILD_DIR",
    "CARGO_UNSTABLE_BUILD_DIR",
    "CARGO_CACHE_RUSTC_INFO",
    "CARGO_FORK_AUTO_UPDATE",
    "CARGO_NET_OFFLINE",
    "SCCACHE_DIR",
    "SCCACHE_CACHE_SIZE",
    "CC",
    "CXX",
    "AR",
    "CFLAGS",
    "CXXFLAGS",
    "CPPFLAGS",
    "LDFLAGS",
    "FERUN_HOSTED_TRIAL",
    "FERUN_GIT_HOOK_ACTIVE",
    "FERUN_LAUNCHD_DIAGNOSTICS_DIR",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "GIT_CONFIG_COUNT",
}
_REMOVE_PREFIXES = (
    "CARGO_PROFILE_",
    "CARGO_TARGET_",
    "SCCACHE_",
    "GITHUB_",
    "ACTIONS_",
    "RUNNER_",
    "GIT_CONFIG_KEY_",
    "GIT_CONFIG_VALUE_",
)


def should_remove_env(name: str) -> bool:
    if name in _REMOVE_EXACT:
        return True
    if name.startswith(_REMOVE_PREFIXES):
        return True
    # Any profile incremental override, including future spellings.
    if name.startswith("CARGO_PROFILE_") and name.endswith("_INCREMENTAL"):
        return True
    return False


def build_measured_env(
    base: dict[str, str],
    paths: Paths,
    toolchain: Toolchain,
    recorder: Recorder,
) -> dict[str, str]:
    env: dict[str, str] = {}
    removed: list[str] = []
    for name, value in base.items():
        if should_remove_env(name):
            removed.append(name)
        else:
            env[name] = value
    bin_dirs = [
        os.path.dirname(toolchain.cargo),
        os.path.dirname(toolchain.rustc),
        os.path.dirname(toolchain.ferun),
    ]
    for directory in ("/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin"):
        if directory not in bin_dirs:
            bin_dirs.append(directory)
    env.update(
        {
            "HOME": paths.home,
            "CARGO_HOME": paths.cargo_home,
            "TMPDIR": paths.tmp,
            "TMP": paths.tmp,
            "TEMP": paths.tmp,
            "PATH": ":".join(bin_dirs),
            "RUSTC": toolchain.rustc,
            "CARGO_TERM_COLOR": "never",
            "CARGO_TERM_PROGRESS_WHEN": "never",
            "NO_COLOR": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.path.join(paths.home, ".gitconfig"),
        }
    )
    if toolchain.rustdoc:
        env["RUSTDOC"] = toolchain.rustdoc
    else:
        env.pop("RUSTDOC", None)
    summary = {
        "schema": "ferun.maintenance-wait.env/v1",
        "removed_names": sorted(removed),
        "removed_count": len(removed),
        "home": paths.home,
        "cargo_home": paths.cargo_home,
        "tmp": paths.tmp,
        "rustc": toolchain.rustc,
        "rustdoc": toolchain.rustdoc,
        "path_entries": bin_dirs,
        "cargo_incremental_present": "CARGO_INCREMENTAL" in env,
        "cargo_incremental_note": "absent keeps the Cargo dev default",
        "ci_present": "CI" in env,
        "rustc_bootstrap_present": "RUSTC_BOOTSTRAP" in env,
        "profile_incremental_keys_present": sorted(
            name for name in env if name.startswith("CARGO_PROFILE_")
        ),
        "target_dir_override_present": any(
            name in env
            for name in (
                "CARGO_TARGET_DIR",
                "CARGO_BUILD_TARGET_DIR",
                "CARGO_BUILD_BUILD_DIR",
                "CARGO_BUILD_DIR",
            )
        ),
        "rust_flags_present": any(
            name in env
            for name in (
                "RUSTFLAGS",
                "CARGO_ENCODED_RUSTFLAGS",
                "CARGO_BUILD_RUSTFLAGS",
                "RUSTDOCFLAGS",
            )
        ),
        "wrapper_present": any(
            name in env
            for name in ("RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "SCCACHE_DIR")
        ),
        "github_env_present": False,
    }
    recorder.json("environment.json", summary)
    recorder.event(
        "environment_prepared",
        removed_count=len(removed),
        removed_names=sorted(removed),
        cargo_incremental_present=summary["cargo_incremental_present"],
        ci_present=summary["ci_present"],
        rustc_bootstrap_present=summary["rustc_bootstrap_present"],
        profile_incremental_keys_present=summary["profile_incremental_keys_present"],
    )
    return env


# ---------------------------------------------------------------------------
# Source state and worktrees
# ---------------------------------------------------------------------------


def source_state(path: str) -> Optional[int]:
    try:
        text = open(path, "r", encoding="utf-8").read()
    except FileNotFoundError:
        return None
    pattern = re.compile(
        re.escape(SOURCE_BEGIN)
        + r".*?"
        + re.escape(SOURCE_END)
        + r"\n?",
        re.DOTALL,
    )
    match = pattern.search(text)
    if not match:
        return None
    block = match.group(0)
    value_match = re.search(
        r"\b" + re.escape(SOURCE_CONST) + r"\s*:\s*u32\s*=\s*(\d+)\s*;", block
    )
    return int(value_match.group(1)) if value_match else None


def apply_source_state(path: str, value: int) -> dict[str, Any]:
    """Replace only the reversible measurement constant block.

    The first call appends a tiny real Rust constant; later calls toggle its
    value.  The surrounding upstream file bytes are preserved exactly.
    """

    if not 0 <= value <= 9:
        raise MeasureError(f"source state must be a small digit, got {value}")
    try:
        original = open(path, "r", encoding="utf-8").read()
    except FileNotFoundError:
        raise MeasureError(f"source file is missing: {path}")
    pattern = re.compile(
        re.escape(SOURCE_BEGIN)
        + r".*?"
        + re.escape(SOURCE_END)
        + r"\n?",
        re.DOTALL,
    )
    without = pattern.sub("", original)
    if without and not without.endswith("\n"):
        without += "\n"
    block = (
        f"{SOURCE_BEGIN}\n"
        f"#[doc(hidden)]\n"
        f"pub const {SOURCE_CONST}: u32 = {value};\n"
        f"{SOURCE_END}\n"
    )
    updated = without + block
    changed = updated != original
    if changed:
        atomic_write(path, updated.encode("utf-8"), 0o644)
    return {
        "path": path,
        "value": value,
        "changed": changed,
        "bytes_before": len(original.encode("utf-8")),
        "bytes_after": len(updated.encode("utf-8")),
        "sha256_before": sha256_bytes(original.encode("utf-8")),
        "sha256_after": sha256_bytes(updated.encode("utf-8")),
    }


def toggle_source_state(path: str) -> dict[str, Any]:
    current = source_state(path)
    value = 0 if current is None else (0 if current == 1 else 1)
    return apply_source_state(path, value)


@dataclasses.dataclass
class Worktree:
    index: int
    path: str
    target: str
    head: str
    initial_lock_files: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    final_lock_files: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    cargo_lock_initial_sha: Optional[str] = None
    cargo_lock_final_sha: Optional[str] = None
    source_state: Optional[int] = None
    state_version: int = 0
    check_version: Optional[int] = None
    build_version: Optional[int] = None


def git_worktree_add_argv(git_dir: str, path: str, commit: str) -> list[str]:
    return [
        "--git-dir=" + git_dir,
        "worktree",
        "add",
        "--quiet",
        "--detach",
        path,
        commit,
    ]


class WorktreeManager:
    def __init__(
        self,
        paths: Paths,
        env: dict[str, str],
        recorder: Recorder,
        deadline: float,
        cargo: str,
    ) -> None:
        self.paths = paths
        self.env = env
        self.recorder = recorder
        self.deadline = deadline
        self.cargo = cargo
        self.worktrees: list[Worktree] = []
        self.last_maintenance_target: Optional[int] = None

    def _git(self, argv: list[str], what: str, timeout: float = 600.0) -> dict[str, Any]:
        result = run_simple(
            ["/usr/bin/git", *argv],
            env=self.env,
            cwd=self.paths.git_root,
            timeout=remaining(self.deadline, timeout),
        )
        if result.get("rc") != 0:
            raise MeasureError(f"{what} failed: {command_error(result)}")
        return result

    def setup(self) -> None:
        self.recorder.event("git_fetch_start", url=LEPTOS_URL, tag=LEPTOS_TAG, commit=LEPTOS_COMMIT)
        init = run_logged(
            ["/usr/bin/git", "init", "--quiet", "--bare", self.paths.git_dir],
            stdout_path=os.path.join(self.paths.raw, "git", "init.stdout.log"),
            stderr_path=os.path.join(self.paths.raw, "git", "init.stderr.log"),
            env=self.env,
            cwd=self.paths.git_root,
            timeout=remaining(self.deadline, 120),
        )
        if init.get("rc") != 0:
            raise MeasureError(f"git init --bare failed: {init}")
        fetch = run_logged(
            [
                "/usr/bin/git",
                "--git-dir=" + self.paths.git_dir,
                "fetch",
                "--quiet",
                "--depth=1",
                LEPTOS_URL,
                f"refs/tags/{LEPTOS_TAG}:refs/tags/{LEPTOS_TAG}",
            ],
            stdout_path=os.path.join(self.paths.raw, "git", "fetch.stdout.log"),
            stderr_path=os.path.join(self.paths.raw, "git", "fetch.stderr.log"),
            env=self.env,
            cwd=self.paths.git_root,
            timeout=remaining(self.deadline, DEFAULT_FETCH_TIMEOUT_SECONDS),
        )
        if fetch.get("rc") != 0:
            raise MeasureError(f"pinned Leptos fetch failed: {fetch}")
        resolved = run_simple(
            [
                "/usr/bin/git",
                "--git-dir=" + self.paths.git_dir,
                "rev-parse",
                f"refs/tags/{LEPTOS_TAG}^{{commit}}",
            ],
            env=self.env,
            timeout=60,
        )
        actual = (resolved.get("stdout") or "").strip()
        if resolved.get("rc") != 0 or actual != LEPTOS_COMMIT:
            raise MeasureError(
                f"pinned Leptos tag resolved to {actual!r}, expected {LEPTOS_COMMIT!r}"
            )
        self.recorder.event(
            "git_fetch_complete",
            tag=LEPTOS_TAG,
            commit=actual,
            fetch_wall_seconds=fetch.get("wall_seconds"),
        )
        for index in range(WORKTREE_COUNT):
            path = os.path.join(self.paths.git_root, f"wt-{index}")
            target = os.path.join(path, "target")
            add = self._git(
                git_worktree_add_argv(self.paths.git_dir, path, LEPTOS_COMMIT),
                f"git worktree add wt-{index}",
                timeout=300,
            )
            head = run_simple(
                ["/usr/bin/git", "-C", path, "rev-parse", "HEAD"],
                env=self.env,
                timeout=60,
            )
            actual_head = (head.get("stdout") or "").strip()
            if head.get("rc") != 0 or actual_head != LEPTOS_COMMIT:
                raise MeasureError(f"wt-{index} HEAD {actual_head!r} != {LEPTOS_COMMIT!r}")
            status = run_simple(
                ["/usr/bin/git", "-C", path, "status", "--porcelain", "--untracked-files=no"],
                env=self.env,
                timeout=60,
            )
            if (status.get("stdout") or "").strip():
                raise MeasureError(f"wt-{index} worktree is not clean after add")
            worktree = Worktree(index=index, path=path, target=target, head=actual_head)
            worktree.source_state = source_state(os.path.join(path, "leptos", "src", "lib.rs"))
            self.worktrees.append(worktree)
            self.recorder.event(
                "worktree_added",
                index=index,
                path=path,
                target=target,
                head=actual_head,
                wall_seconds=add.get("wall_seconds"),
            )

    def prefetch(self) -> None:
        worktree = self.worktrees[0]
        self.recorder.event("cargo_fetch_start", worktree=worktree.path)
        result = run_logged(
            [
                self.cargo,
                "fetch",
                "--locked",
                "--target",
                HOST_TARGET,
            ],
            stdout_path=os.path.join(self.paths.raw, "git", "cargo-fetch.stdout.log"),
            stderr_path=os.path.join(self.paths.raw, "git", "cargo-fetch.stderr.log"),
            env=self.env,
            cwd=worktree.path,
            timeout=remaining(self.deadline, DEFAULT_FETCH_TIMEOUT_SECONDS),
        )
        if result.get("rc") != 0:
            raise MeasureError(f"cargo fetch --locked failed: {result}")
        self.recorder.event(
            "cargo_fetch_complete",
            worktree=worktree.path,
            wall_seconds=result.get("wall_seconds"),
        )

    def metadata_snapshot(self, tag: str) -> list[dict[str, Any]]:
        snapshots: list[dict[str, Any]] = []
        for worktree in self.worktrees:
            result = run_simple(
                [
                    self.cargo,
                    "metadata",
                    "--no-deps",
                    "--offline",
                    "--locked",
                    "--format-version",
                    "1",
                ],
                env=self.env,
                cwd=worktree.path,
                timeout=remaining(self.deadline, 120),
            )
            document: Optional[dict[str, Any]] = None
            error: Optional[str] = None
            if result.get("rc") == 0:
                try:
                    document = json.loads(result.get("stdout") or "{}")
                except ValueError as parse_error:
                    error = (
                        f"metadata JSON unreadable: {parse_error}; observed "
                        f"{observed_text(result.get('stdout') or '')}"
                    )
            else:
                error = command_error(result)
            target_directory = document.get("target_directory") if document else None
            build_directory = document.get("build_directory") if document else None
            workspace_root = document.get("workspace_root") if document else None
            lock_files = find_lock_files(worktree.target)
            cargo_lock = os.path.join(worktree.path, "Cargo.lock")
            cargo_lock_sha = sha256_file(cargo_lock) if os.path.isfile(cargo_lock) else None
            snapshot = {
                "index": worktree.index,
                "worktree": worktree.path,
                "target": worktree.target,
                "head": worktree.head,
                "source_state": source_state(os.path.join(worktree.path, "leptos", "src", "lib.rs")),
                "cargo_lock": cargo_lock,
                "cargo_lock_sha256": cargo_lock_sha,
                "target_directory": target_directory,
                "build_directory": build_directory,
                "workspace_root": workspace_root,
                "target_directory_matches": bool(
                    target_directory and real(target_directory) == real(worktree.target)
                ),
                "build_directory_under_target": bool(
                    build_directory and is_under(build_directory, worktree.target)
                ),
                "lock_files": lock_files,
                "metadata_rc": result.get("rc"),
                "metadata_wall_seconds": result.get("wall_seconds"),
                "error": error,
            }
            self.recorder.json(
                f"raw/metadata/{tag}-wt-{worktree.index}.json", snapshot
            )
            if error:
                raise MeasureError(f"cargo metadata failed in wt-{worktree.index}: {error}")
            if not snapshot["target_directory_matches"]:
                raise MeasureError(
                    f"wt-{worktree.index} target_directory {target_directory!r} "
                    f"!= {worktree.target!r}"
                )
            if not snapshot["build_directory_under_target"]:
                raise MeasureError(
                    f"wt-{worktree.index} build_directory {build_directory!r} "
                    f"is not under {worktree.target!r}"
                )
            snapshots.append(snapshot)
            if tag == "initial":
                worktree.initial_lock_files = lock_files
                worktree.cargo_lock_initial_sha = cargo_lock_sha
            elif tag == "final":
                worktree.final_lock_files = lock_files
                worktree.cargo_lock_final_sha = cargo_lock_sha
        self.recorder.event("metadata_snapshots", tag=tag, worktrees=snapshots)
        return snapshots

    def set_state(self, worktree: Worktree, value: int, purpose: str) -> dict[str, Any]:
        source = os.path.join(worktree.path, "leptos", "src", "lib.rs")
        result = apply_source_state(source, value)
        if result["changed"]:
            worktree.state_version += 1
            worktree.source_state = value
            worktree.check_version = None
            worktree.build_version = None
        self.recorder.event(
            "source_state_set",
            worktree=worktree.index,
            purpose=purpose,
            **result,
        )
        return result

    def toggle_state(self, worktree: Worktree, purpose: str) -> dict[str, Any]:
        current = source_state(os.path.join(worktree.path, "leptos", "src", "lib.rs"))
        value = 0 if current is None else (0 if current == 1 else 1)
        return self.set_state(worktree, value, purpose)

    def check_warm(self, worktree: Worktree, cargo_runner: "CargoRunner", purpose: str) -> Optional[dict[str, Any]]:
        if worktree.check_version == worktree.state_version:
            return None
        result = cargo_runner.run(
            "check",
            worktree,
            f"{purpose}-prewarm",
            measured=False,
        )
        if not result["ok"]:
            raise MeasureError(f"prewarm check failed in wt-{worktree.index}: {result}")
        worktree.check_version = worktree.state_version
        return result

    def note_check(self, worktree: Worktree) -> None:
        worktree.check_version = worktree.state_version

    def note_build(self, worktree: Worktree) -> None:
        worktree.build_version = worktree.state_version
        worktree.check_version = None


def find_lock_files(target: str) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    if not os.path.isdir(target):
        return found
    for directory, dirnames, filenames in os.walk(target):
        # Target trees can be large; all Cargo 1.100 lock files are in the
        # profile directory near the root.  Do not descend into build output
        # below the first few levels.
        depth = os.path.relpath(directory, target).count(os.sep)
        if depth >= 4:
            dirnames[:] = []
        for name in filenames:
            if name in CARGO_LOCK_NAMES:
                path = os.path.join(directory, name)
                try:
                    found.append(file_identity(path))
                except OSError:
                    pass
    return sorted(found, key=lambda item: item["path"])


# ---------------------------------------------------------------------------
# Cargo runner with timestamped warning capture
# ---------------------------------------------------------------------------


class CargoRunner:
    def __init__(
        self,
        paths: Paths,
        env: dict[str, str],
        recorder: Recorder,
        deadline: float,
        cargo: str,
    ) -> None:
        self.paths = paths
        self.env = env
        self.recorder = recorder
        self.deadline = deadline
        self.cargo = cargo
        self.active = False

    def run(
        self,
        command: str,
        worktree: Worktree,
        purpose: str,
        *,
        measured: bool,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        if command not in COMMANDS:
            raise MeasureError(f"unsupported Cargo command: {command}")
        if self.active:
            raise MeasureError("a Cargo trial is already active")
        self.active = True
        tag = re.sub(r"[^A-Za-z0-9_.-]+", "-", purpose)
        stdout_path = os.path.join(self.paths.raw, "cargo", f"{tag}.stdout.log")
        stderr_path = os.path.join(self.paths.raw, "cargo", f"{tag}.stderr.log")
        events_path = os.path.join(self.paths.raw, "cargo", f"{tag}.events.jsonl")
        argv = [self.cargo, command, "-p", "leptos", "--locked"]
        limit = timeout if timeout is not None else DEFAULT_CARGO_TIMEOUT_SECONDS
        limit = remaining(self.deadline, limit)
        started = now_mono()
        started_ns = now_ns()
        timed_out = False
        spawn_error: Optional[str] = None
        warnings: list[dict[str, Any]] = []
        warning_lock = threading.Lock()
        events_lock = threading.Lock()
        line_counts = {"stdout": 0, "stderr": 0}
        os.makedirs(os.path.dirname(stdout_path), exist_ok=True)
        stdout_file = open(stdout_path, "wb")
        stderr_file = open(stderr_path, "wb")
        events_file = open(events_path, "a", encoding="utf-8", buffering=1)
        process: Optional[subprocess.Popen[Any]] = None
        launch_end_ns = None
        try:
            try:
                launch_begin_ns = now_ns()
                process = subprocess.Popen(
                    argv,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    cwd=worktree.path,
                    env=self.env,
                    start_new_session=True,
                )
                launch_end_ns = now_ns()
            except OSError as error:
                spawn_error = str(error)
                rc = None
            if process is not None:
                events_file.write(
                    json.dumps(
                        {
                            "kind": "cargo_start",
                            "purpose": purpose,
                            "command": command,
                            "worktree": worktree.path,
                            "monotonic_ns": launch_end_ns,
                            "launch_begin_monotonic_ns": launch_begin_ns,
                            "launch_end_monotonic_ns": launch_end_ns,
                            "unix_ms": now_ms(),
                        },
                        sort_keys=True,
                    )
                    + "\n"
                )
                events_file.flush()

            def reader(stream: Any, name: str, output: Any) -> None:
                while True:
                    line = stream.readline()
                    if not line:
                        break
                    observed = now_ns()
                    output.write(line)
                    output.flush()
                    with events_lock:
                        line_counts[name] += 1
                    text = line.decode("utf-8", "replace").rstrip("\r\n")
                    if warning_text(text):
                        with warning_lock:
                            warnings.append(
                                {
                                    "stream": name,
                                    "monotonic_ns": observed,
                                    "unix_ms": now_ms(),
                                    "line": text,
                                }
                            )
                        with events_lock:
                            events_file.write(
                                json.dumps(
                                    {
                                        "kind": "cargo_warning",
                                        "stream": name,
                                        "monotonic_ns": observed,
                                        "unix_ms": now_ms(),
                                        "line": text,
                                    },
                                    sort_keys=True,
                                )
                                + "\n"
                            )
                            events_file.flush()

            threads = [] if process is None else [
                threading.Thread(target=reader, args=(process.stdout, "stdout", stdout_file), daemon=True),
                threading.Thread(target=reader, args=(process.stderr, "stderr", stderr_file), daemon=True),
            ]
            for thread in threads:
                thread.start()
            try:
                rc = process.wait(timeout=max(0.1, limit)) if process is not None else None
            except subprocess.TimeoutExpired:
                timed_out = True
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    try:
                        process.kill()
                    except OSError:
                        pass
                try:
                    rc = process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    rc = None
            except BaseException:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
                try:
                    process.wait(timeout=3)
                except (subprocess.TimeoutExpired, OSError):
                    pass
                raise
            for thread in threads:
                thread.join(timeout=10)
        finally:
            self.active = False
            try:
                stdout_file.close()
                stderr_file.close()
                events_file.flush()
                events_file.close()
            except OSError:
                pass
        finished = now_mono()
        finished_ns = now_ns()
        with warning_lock:
            warning_snapshot = list(warnings)
        result = {
            "ok": (not timed_out and spawn_error is None and rc == 0),
            "command": command,
            "worktree": worktree.path,
            "worktree_index": worktree.index,
            "purpose": purpose,
            "measured": measured,
            "argv": argv,
            "cwd": worktree.path,
            "rc": rc,
            "timed_out": timed_out,
            "spawn_error": spawn_error,
            "wall_seconds": finished - started,
            "started_monotonic_ns": started_ns,
            "launch_begin_monotonic_ns": launch_begin_ns,
            "launch_end_monotonic_ns": launch_end_ns,
            "finished_monotonic_ns": finished_ns,
            "line_counts": dict(line_counts),
            "warning_count": len(warning_snapshot),
            "warnings": warning_snapshot,
            "stdout_path": stdout_path,
            "stderr_path": stderr_path,
            "events_path": events_path,
        }
        self.recorder.event(
            "cargo_complete",
            command=command,
            worktree=worktree.index,
            purpose=purpose,
            ok=result["ok"],
            rc=rc,
            timed_out=timed_out,
            wall_seconds=result["wall_seconds"],
            warning_count=result["warning_count"],
        )
        return result


# ---------------------------------------------------------------------------
# Passive probe sampling and lock interval tracking
# ---------------------------------------------------------------------------


def spawn_evidence(
    samples: Iterable[dict[str, Any]], cargo: dict[str, Any], target: str, max_age: float,
) -> dict[str, Any]:
    evidence: dict[str, Any] = {"category": "uncertain", "reason": "missing Cargo launch bracket"}
    begin_ns = cargo.get("launch_begin_monotonic_ns")
    end_ns = cargo.get("launch_end_monotonic_ns")
    if begin_ns is None or end_ns is None or begin_ns > end_ns:
        return evidence
    begin, end = begin_ns / 1e9, end_ns / 1e9
    before = after = None
    crossing = []
    for sample in samples:
        if sample["end"] <= begin:
            before = sample
        elif sample["start"] >= end:
            after = sample
            break
        else:
            crossing.append(sample)
    evidence.update(before=before, after=after, crossing=crossing)
    if before is None or after is None:
        return dict(evidence, reason="missing neighboring probe sample")
    neighbors = [before, *crossing, after]
    if (
        begin - before["start"] > max_age or after["end"] - end > max_age
        or any(sample["errors"] for sample in neighbors)
    ):
        return dict(evidence, reason="stale or failed neighboring probe sample")
    children = [{pid for pid, _, _ in sample["entries"]} for sample in neighbors]
    descriptors = [
        {(pid, path) for pid, _, locks in sample["entries"] for path in locks
         if lock_path_under_target(path, target)}
        for sample in neighbors
    ]
    common = set.intersection(*descriptors)
    if common:
        pid, path = min(common)
        evidence.update(category="descriptor-positive", path=path)
    elif not any(descriptors) and (continuous := set.intersection(*children)):
        pid = min(continuous)
        evidence.update(category="active-child-only")
    else:
        return dict(evidence, reason="no continuous child/descriptor evidence across Cargo launch")
    phases = {phase for sample in neighbors for child, phase, _ in sample["entries"] if child == pid}
    return dict(evidence, reason=None, pid=pid, phase=next(iter(phases)) if len(phases) == 1 else "unknown")


class ProbeSampler:
    def __init__(
        self,
        probe: Any,
        maintenance_pid: int,
        expected_target: str,
        raw_path: str,
        interval: float,
        recorder: Recorder,
        capture_spawn: bool = False,
    ) -> None:
        self.probe = probe
        self.maintenance_pid = maintenance_pid
        self.expected_target = expected_target
        self.raw_path = raw_path
        self.interval = max(0.001, interval)
        self.recorder = recorder
        self.stop_event = threading.Event()
        self.thread: Optional[threading.Thread] = None
        self.latest: Optional[dict[str, Any]] = None
        self.latest_lock = threading.Lock()
        self.spawn_samples: Optional[list[dict[str, Any]]] = [] if capture_spawn else None
        self.errors: list[str] = []
        self.sampling_starts: list[float] = []
        self.sampling_durations: list[float] = []
        self.snapshot_count = 0
        self.parent_seen = False
        self.parent_gone_monotonic_ns: Optional[int] = None
        self.proof_gaps: list[dict[str, Any]] = []
        self._open_gap_start: Optional[float] = None
        self.child_state: dict[int, dict[str, Any]] = {}
        self.intervals: list[dict[str, Any]] = []
        self.change_events: list[dict[str, Any]] = []
        self._previous_t: Optional[float] = None
        self._stream = open(raw_path, "a", encoding="utf-8", buffering=1)

    def start(self) -> None:
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        if self.thread is not None:
            self.thread.join(timeout=5)

    def _record_change(self, kind: str, t: float, **fields: Any) -> None:
        event = {
            "kind": kind,
            "monotonic_ns": int(t * 1_000_000_000),
            "unix_ms": now_ms(),
        }
        event.update(fields)
        self.change_events.append(event)
        self._stream.write(json.dumps(event, sort_keys=True) + "\n")
        self._stream.flush()

    def _normalise(self, raw: Any) -> tuple[list[tuple[int, str, tuple[str, ...]]], list[str]]:
        entries: list[tuple[int, str, tuple[str, ...]]] = []
        errors: list[str] = []
        if raw is None:
            return entries, errors
        if not isinstance(raw, (list, tuple)):
            return entries, [f"probe snapshot is not a sequence: {type(raw)}"]
        for item in raw:
            try:
                if not isinstance(item, (list, tuple)) or len(item) < 3:
                    raise ValueError("entry is not a (pid, phase, locks) tuple")
                pid = int(item[0])
                phase = str(item[1])
                if phase not in ("gc", "dedupe", "unknown"):
                    raise ValueError(f"unknown phase {phase!r}")
                locks = tuple(
                    str(path)
                    for path in (item[2] or ())
                    if isinstance(path, str) and os.path.isabs(path) and parse_lock_name(path)
                )
                entries.append((pid, phase, locks))
            except (TypeError, ValueError) as error:
                errors.append(str(error))
        entries.sort(key=lambda entry: entry[0])
        return entries, errors

    def _update_intervals(
        self,
        t: float,
        entries: list[tuple[int, str, tuple[str, ...]]],
    ) -> None:
        # Close open lock intervals for vanished children and absent locks.
        for pid, state in list(self.child_state.items()):
            entry = next((item for item in entries if item[0] == pid), None)
            if entry is None:
                for path, interval in list(state["open"].items()):
                    interval["end"] = t
                    interval["end_after"] = t
                    interval["closed_by_end"] = True
                    self.intervals.append(interval)
                state["open"].clear()
                state["last"] = t
                state["alive"] = False
                continue
            _, phase, locks = entry
            if phase != state["phase"]:
                for path, interval in list(state["open"].items()):
                    interval["end"] = t
                    interval["end_after"] = t
                    interval["closed_by_phase_change"] = True
                    self.intervals.append(interval)
                state["open"].clear()
                state["phase"] = phase
                self._record_change("phase", t, pid=pid, phase=phase)
            lock_set = set(locks)
            for path in list(state["open"]):
                if path not in lock_set:
                    interval = state["open"].pop(path)
                    interval["end"] = t
                    interval["end_after"] = t
                    self.intervals.append(interval)
            for path in locks:
                if path not in state["open"]:
                    interval = {
                        "pid": pid,
                        "phase": phase,
                        "path": path,
                        "start": t,
                        "start_before": state.get("previous_sample", t),
                        "end": None,
                        "expected_target": lock_path_under_target(path, self.expected_target),
                    }
                    state["open"][path] = interval
            state["last"] = t
            state["alive"] = True

        # New children.
        for pid, phase, locks in entries:
            if pid in self.child_state:
                continue
            state = {
                "pid": pid,
                "phase": phase,
                "first": t,
                "last": t,
                "previous_sample": self._previous_t if self._previous_t is not None else t,
                "alive": True,
                "open": {},
            }
            self.child_state[pid] = state
            self._record_change("child", t, pid=pid, phase=phase, locks=list(locks))
            for path in locks:
                state["open"][path] = {
                    "pid": pid,
                    "phase": phase,
                    "path": path,
                    "start": t,
                    "start_before": state["previous_sample"],
                    "end": None,
                    "expected_target": lock_path_under_target(path, self.expected_target),
                }
        # Simpler per-sample lock-set change event.
        previous = getattr(self, "_previous_lock_sets", {})
        current = {pid: tuple(sorted(locks)) for pid, _, locks in entries}
        if current != previous:
            self._record_change(
                "locks",
                t,
                entries=[
                    {"pid": pid, "phase": phase, "locks": list(locks)}
                    for pid, phase, locks in entries
                ],
            )
            self._previous_lock_sets = current

    def _run(self) -> None:
        try:
            while not self.stop_event.is_set():
                started = now_mono()
                try:
                    raw = self.probe.snapshot(self.maintenance_pid)
                except Exception as error:  # ProbeError and defensive failures
                    self.errors.append(str(error))
                    if self.spawn_samples is not None:
                        self.spawn_samples.append({"start": started, "end": now_mono(),
                                                   "entries": [], "errors": [str(error)]})
                    self._record_change("probe_error", started, error=str(error))
                    if len(self.errors) > 5:
                        break
                    time.sleep(max(self.interval, 0.01))
                    continue
                finished = now_mono()
                entries, errors = self._normalise(raw)
                if errors:
                    self.errors.extend(errors)
                self.sampling_starts.append(started)
                self.sampling_durations.append(finished - started)
                self.snapshot_count += 1
                parent_alive = process_running(self.maintenance_pid, cache_seconds=1.0)
                if entries:
                    self.parent_seen = True
                    if self._open_gap_start is not None:
                        self.proof_gaps.append(
                            {
                                "start": self._open_gap_start,
                                "end": finished,
                                "seconds": max(0.0, finished - self._open_gap_start),
                            }
                        )
                        self._open_gap_start = None
                elif self.parent_seen and self._open_gap_start is None:
                    # A parent can have no direct child for a while (for
                    # example while it collects the full GC/dedupe proof).
                    # These are proof gaps, not parent exit.
                    self._open_gap_start = finished
                if not parent_alive and self.parent_gone_monotonic_ns is None:
                    self.parent_gone_monotonic_ns = int(finished * 1_000_000_000)
                self._update_intervals(finished, entries)
                self._stream.write(
                    json.dumps(
                        {
                            "t": finished,
                            "start": started,
                            "duration": finished - started,
                            "entries": [
                                [pid, phase, list(locks)]
                                for pid, phase, locks in entries
                            ],
                            "errors": errors,
                        },
                        sort_keys=True,
                    )
                    + "\n"
                )
                self._stream.flush()
                self._previous_t = finished
                with self.latest_lock:
                    self.latest = {
                        "start": started,
                        "end": finished,
                        "entries": entries,
                        "errors": errors,
                    }
                    if self.spawn_samples is not None:
                        self.spawn_samples.append(self.latest)
                # Stop shortly after the parent has definitely gone, but keep
                # sampling through the maintenance envelope write.
                if self.parent_seen and self.parent_gone_monotonic_ns is not None:
                    if finished - (self.parent_gone_monotonic_ns / 1_000_000_000) > 0.25:
                        break
                left = self.interval - (now_mono() - started)
                if left > 0:
                    time.sleep(left)
        finally:
            self._finish_intervals()

    def _finish_intervals(self) -> None:
        end = self._previous_t if self._previous_t is not None else now_mono()
        if self._open_gap_start is not None:
            self.proof_gaps.append(
                {
                    "start": self._open_gap_start,
                    "end": end,
                    "seconds": max(0.0, end - self._open_gap_start),
                }
            )
            self._open_gap_start = None
        for state in self.child_state.values():
            for path, interval in list(state["open"].items()):
                interval["end"] = end
                interval["end_after"] = None
                interval["closed_by_end"] = True
                self.intervals.append(interval)
            state["open"].clear()
        try:
            self._stream.flush()
            os.fsync(self._stream.fileno())
        except OSError:
            pass
        try:
            self._stream.close()
        except OSError:
            pass

    def expected_target_intervals(self, phase: Optional[str] = None) -> list[tuple[float, float]]:
        intervals = [
            (item["start"], item["end"])
            for item in self.intervals
            if item.get("expected_target")
            and item.get("end") is not None
            and (phase is None or item.get("phase") == phase)
        ]
        return merge_intervals(intervals, gap=0.02)

    def any_expected_target_positive(self) -> bool:
        with self.latest_lock:
            snapshot = self.latest
        if not snapshot:
            return False
        for _, _, locks in snapshot["entries"]:
            if any(lock_path_under_target(path, self.expected_target) for path in locks):
                return True
        return False

    def summary(self) -> dict[str, Any]:
        starts = self.sampling_starts
        intervals = []
        if len(starts) > 1:
            intervals = [b - a for a, b in zip(starts, starts[1:])]
        by_phase: dict[str, list[tuple[float, float]]] = {}
        for phase in ("gc", "dedupe", "unknown"):
            by_phase[phase] = self.expected_target_intervals(phase)
        all_expected = self.expected_target_intervals(None)
        child_lifetimes = []
        for pid, state in self.child_state.items():
            child_lifetimes.append(
                {
                    "pid": pid,
                    "phase": state.get("phase"),
                    "first": state.get("first"),
                    "last": state.get("last"),
                    "observed_seconds": max(0.0, state.get("last", 0.0) - state.get("first", 0.0)),
                }
            )
        stage_lifetimes: dict[str, Any] = {}
        for phase in ("gc", "dedupe", "unknown"):
            values = [item for item in child_lifetimes if item["phase"] == phase]
            if values:
                first = min(item["first"] for item in values)
                last = max(item["last"] for item in values)
                stage_lifetimes[phase] = {
                    "pids": [item["pid"] for item in values],
                    "first": first,
                    "last": last,
                    "observed_seconds": max(0.0, last - first),
                }
            else:
                stage_lifetimes[phase] = {
                    "pids": [],
                    "first": None,
                    "last": None,
                    "observed_seconds": None,
                    "zero_observable": None,
                }
        return {
            "snapshot_count": self.snapshot_count,
            "sampling_intervals_seconds": {
                "count": len(intervals),
                "min": min(intervals) if intervals else None,
                "median": median_or_none(intervals),
                "p95": percentile(intervals, 0.95),
                "max": max(intervals) if intervals else None,
            },
            "snapshot_duration_seconds": {
                "count": len(self.sampling_durations),
                "min": min(self.sampling_durations) if self.sampling_durations else None,
                "median": median_or_none(self.sampling_durations),
                "p95": percentile(self.sampling_durations, 0.95),
                "max": max(self.sampling_durations) if self.sampling_durations else None,
            },
            "errors": list(self.errors),
            "parent_seen": self.parent_seen,
            "parent_gone_monotonic_ns": self.parent_gone_monotonic_ns,
            "proof_gaps": list(self.proof_gaps),
            "proof_gap_seconds": sum(item["seconds"] for item in self.proof_gaps),
            "child_lifetimes": child_lifetimes,
            "stage_lifetimes": stage_lifetimes,
            "expected_target_lock_intervals": {
                "all": [
                    {"start": start, "end": end, "seconds": end - start}
                    for start, end in all_expected
                ],
                "by_phase": {
                    phase: [
                        {"start": start, "end": end, "seconds": end - start}
                        for start, end in values
                    ]
                    for phase, values in by_phase.items()
                },
            },
            "raw_expected_target_intervals": [
                {
                    "pid": item.get("pid"),
                    "phase": item.get("phase"),
                    "path": item.get("path"),
                    "start": item.get("start"),
                    "end": item.get("end"),
                    "start_before": item.get("start_before"),
                    "end_after": item.get("end_after"),
                    "seconds": (
                        None
                        if item.get("end") is None
                        else max(0.0, item["end"] - item["start"])
                    ),
                    "uncertainty_seconds": (
                        max(0.0, item.get("start", 0.0) - item.get("start_before", item.get("start", 0.0)))
                        + (
                            max(0.0, item.get("end_after", item["end"]) - item["end"])
                            if item.get("end_after") is not None and item.get("end") is not None
                            else 0.0
                        )
                    ),
                    "closed_by_end": bool(item.get("closed_by_end")),
                    "closed_by_phase_change": bool(item.get("closed_by_phase_change")),
                }
                for item in self.intervals
                if item.get("expected_target")
            ],
            "change_events": list(self.change_events),
        }


# ---------------------------------------------------------------------------
# Maintenance launchd control
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class InstallInfo:
    service_target: str
    label: str
    definition_path: str
    stdout_path: str
    stderr_path: str
    receipt_path: str
    hook_path: str
    profile_path: Optional[str]
    inputs_path: str
    ferun_executable: str
    install_output_path: str
    install_anchor_monotonic_ns: int
    install_elapsed_seconds: float


def write_inputs(path: str, worktree: Worktree, cargo: str, audit: str) -> None:
    document = {
        "schema": MAINTENANCE_INPUTS_SCHEMA,
        "targets": [
            {
                "worktree": worktree.path,
                "target": worktree.target,
                "cargo": cargo,
                "audit": audit,
            }
        ],
    }
    atomic_write_json(path, document)
    os.chmod(path, 0o600)


def find_existing_maintenance_pids(inputs_path: str) -> list[int]:
    result = run_simple(
        ["/bin/ps", "-axo", "pid=,ppid=,stat=,command="], timeout=30
    )
    if result.get("rc") != 0:
        return []
    pids: list[int] = []
    for line in (result.get("stdout") or "").splitlines():
        if "maintain" not in line or inputs_path not in line:
            continue
        parts = line.split(None, 3)
        if len(parts) < 4:
            continue
        if parts[2].startswith("Z"):
            continue
        try:
            pids.append(int(parts[0]))
        except ValueError:
            pass
    return pids


def process_state(pid: int) -> Optional[dict[str, Any]]:
    result = run_simple(["/bin/ps", "-p", str(pid), "-o", "stat=,command="], timeout=15)
    if result.get("rc") != 0:
        return None
    text = (result.get("stdout") or "").strip()
    if not text:
        return None
    parts = text.split(None, 1)
    state = parts[0] if parts else ""
    command = parts[1] if len(parts) > 1 else ""
    if state.startswith("Z"):
        return {"pid": pid, "state": state, "command": command, "running": False}
    return {"pid": pid, "state": state, "command": command, "running": True}


def classify_maintenance_command(
    command: Any, expected_argv: list[str], label: str
) -> str:
    """Classify one ``ps`` command line for the kicked pid.

    launchd reports the transient ``xpcproxy <label>`` process in the window
    between ``kickstart -p`` returning and the job image being executed.  Only
    the exact receipt argv counts as proof; a bare ``maintain`` substring is
    not evidence of receipt ownership.
    """

    rendered = str(command or "").strip()
    if rendered == " ".join(expected_argv):
        return "receipt"
    if rendered == f"xpcproxy {label}":
        return "xpcproxy"
    return "unknown"


def await_maintenance_exec(
    pid: int,
    expected_argv: list[str],
    label: str,
    timeout: float,
    *,
    state_reader: Any = None,
    clock: Any = None,
    sleeper: Any = None,
) -> dict[str, Any]:
    """Bounded wait for the launchd xpcproxy transition to exec the receipt argv.

    Returns the observed command kinds, the first/last ``ps`` states, and a
    status of ``receipt``, ``xpcproxy``, ``unknown``, ``exited``, or
    ``unavailable``.  Only ``receipt`` is proof of the receipt-owned command;
    the caller keeps the other outcomes as uncertainty.
    """

    read = state_reader or process_state
    now = clock or now_mono
    pause = sleeper or time.sleep
    started = now()
    first: Optional[dict[str, Any]] = None
    last: Optional[dict[str, Any]] = None
    kinds: list[str] = []

    while True:
        state = read(pid)
        if state is not None and state.get("running"):
            kind = classify_maintenance_command(state.get("command"), expected_argv, label)
            if first is None:
                first = state
            last = state
            if not kinds or kinds[-1] != kind:
                kinds.append(kind)
            if kind == "receipt":
                return {
                    "status": "receipt",
                    "first": first,
                    "last": last,
                    "kinds": kinds,
                    "waited_seconds": max(0.0, now() - started),
                }
        elif state is not None:
            kinds.append("exited")
            return {
                "status": "exited",
                "first": first,
                "last": last,
                "kinds": kinds,
                "waited_seconds": max(0.0, now() - started),
            }
        elapsed = max(0.0, now() - started)
        if elapsed >= timeout:
            last_kind = kinds[-1] if kinds else None
            status = (
                "xpcproxy" if last_kind == "xpcproxy"
                else "unknown" if last_kind == "unknown"
                else "unavailable"
            )
            return {
                "status": status,
                "first": first,
                "last": last,
                "kinds": kinds,
                "waited_seconds": elapsed,
            }
        pause(min(0.02, max(0.0, timeout - elapsed)))


_PROCESS_RUNNING_CACHE: dict[int, tuple[float, bool]] = {}


def process_running(pid: int, cache_seconds: float = 0.15) -> bool:
    """Cheap liveness check for the 2 ms trigger loop.

    ``os.kill(pid, 0)`` is used between occasional ``ps`` reads so the trigger
    loop does not spawn hundreds of processes per second.  Zombies are treated
    as stopped by the ``ps`` refresh.
    """

    now = now_mono()
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        _PROCESS_RUNNING_CACHE[pid] = (now, False)
        return False
    except PermissionError:
        _PROCESS_RUNNING_CACHE[pid] = (now, True)
        return True
    cached = _PROCESS_RUNNING_CACHE.get(pid)
    if cached is not None and now - cached[0] < cache_seconds:
        return cached[1]
    state = process_state(pid)
    # ``os.kill`` succeeded, so a missing ps result is treated as a transient
    # status failure rather than a parent exit.  Only a real Z state or ESRCH
    # makes the process stopped.
    running = True if state is None else bool(state.get("running"))
    _PROCESS_RUNNING_CACHE[pid] = (now, running)
    return running


def sample_record_fields(
    run_kind: str,
    command_kind: Optional[str],
    maintenance_valid: bool,
    sampler_ok: bool,
) -> dict[str, Any]:
    """Return the persisted identity and validity of one maintenance sample.

    ``run_kind`` is the experiment sample label (``"quiet"`` or ``"trial"``).
    ``command_kind`` is the transient ``ps`` classification observed for the
    kicked pid (``"receipt"``, ``"xpcproxy"``, ``"unknown"``, or ``None``).
    They are deliberately separate fields: launchd's pre-exec ``xpcproxy``
    state must never overwrite the sample label, or completed quiet samples are
    silently dropped from calibration and the probability table (GitHub run
    48277155869 lost all three completed quiet samples this way).

    Acceptance stays strict: only a quiet sample with a valid maintenance
    envelope/audit outcome and an error-free probe sampler is report-eligible.
    Trial samples are never valid for the quiet probability table.
    """

    return {
        "kind": run_kind,
        "command_kind": command_kind,
        "valid": bool(run_kind == "quiet" and maintenance_valid and sampler_ok),
    }


class MaintenanceController:
    def __init__(
        self,
        paths: Paths,
        env: dict[str, str],
        recorder: Recorder,
        probe: Any,
        cargo_runner: CargoRunner,
        toolchain: Toolchain,
        deadline: float,
        install: InstallInfo,
        probe_interval: float,
    ) -> None:
        self.paths = paths
        self.env = env
        self.recorder = recorder
        self.probe = probe
        self.cargo_runner = cargo_runner
        self.toolchain = toolchain
        self.deadline = deadline
        self.install = install
        self.probe_interval = probe_interval
        self.expected_argv = [
            install.ferun_executable, "maintain", "--inputs", install.inputs_path,
        ]
        self.run_counter = 0
        self.last_target: Optional[int] = None
        self.last_pid: Optional[int] = None

    def _kickstart(self) -> tuple[int, dict[str, Any]]:
        result = run_simple(
            ["/bin/launchctl", "kickstart", "-p", self.install.service_target],
            timeout=30,
        )
        output = (result.get("stdout") or "").strip()
        pid: Optional[int] = None
        for match in re.finditer(r"(?m)^\s*(\d+)\s*$", output):
            pid = int(match.group(1))
            break
        if pid is None:
            match = re.search(r"\b(\d+)\b", output)
            if match:
                pid = int(match.group(1))
        safe = {
            "argv": result.get("argv"),
            "rc": result.get("rc"),
            "timed_out": result.get("timed_out"),
            "pid": pid,
            "stdout_is_pid_only": bool(pid is not None and output.strip() == str(pid)),
        }
        safe["stderr_present"] = bool((result.get("stderr") or "").strip())
        if result.get("rc") != 0 or pid is None:
            # Keep only the structured exit/lifecycle facts; never retain the
            # launchctl text payload.
            raise MeasureError(f"launchctl kickstart -p failed: {safe}")
        return pid, safe

    def _ensure_idle(self, inputs_path: str) -> list[int]:
        existing = find_existing_maintenance_pids(inputs_path)
        if not existing:
            return []
        self.recorder.event("maintenance_preexisting", pids=existing)
        end = min(self.deadline, now_mono() + 60)
        while now_mono() < end:
            remaining_pids = []
            for pid in existing:
                state = process_state(pid)
                if state and state.get("running"):
                    remaining_pids.append(pid)
            if not remaining_pids:
                return existing
            time.sleep(0.1)
        raise MeasureError(f"preexisting maintenance process is still running: {existing}")

    def run(
        self,
        run_id: int,
        kind: str,
        target: Worktree,
        trial: Optional[dict[str, Any]],
        calibration: Optional[dict[str, Any]],
        audit_path: str,
    ) -> dict[str, Any]:
        self.run_counter += 1
        sidecar_path = audit_path + ".maintenance.jsonl"
        write_inputs(self.paths.inputs, target, self.toolchain.cargo, audit_path)
        anchor_ns = now_ns()
        installed_elapsed = (anchor_ns - self.install.install_anchor_monotonic_ns) / 1e9
        if installed_elapsed < 0 or installed_elapsed >= 3600:
            raise MeasureError(
                f"exclusive kickstart window is outside [0,3600): {installed_elapsed:.3f}s"
            )
        # No launchctl status query is used.  The only scheduler observation
        # here is the one receipt-owned kickstart below; a non-zero kickstart
        # exit is the authority that the job is not loaded.  Parent liveness is
        # checked independently with os.kill/ps, never inferred from an empty
        # probe snapshot.
        preexisting = self._ensure_idle(self.paths.inputs)
        audit_before = snapshot_audit(audit_path)
        sidecar_before = snapshot_audit(sidecar_path)
        # Re-anchor immediately before the real kickstart; a preexisting-run
        # wait above must not consume the exclusive hourly window silently.
        anchor_ns = now_ns()
        installed_elapsed = (anchor_ns - self.install.install_anchor_monotonic_ns) / 1e9
        if installed_elapsed < 0 or installed_elapsed >= 3600:
            raise MeasureError(
                f"exclusive kickstart window is outside [0,3600) immediately before kickstart: "
                f"{installed_elapsed:.3f}s"
            )
        stdout_identity = file_identity(self.install.stdout_path)
        stderr_identity = file_identity(self.install.stderr_path)
        if not stdout_identity.get("regular") or not stderr_identity.get("regular"):
            raise MeasureError("owned launchd log is not a regular non-symlink file")
        stdout_prefix_size = int(stdout_identity["size"])
        stderr_prefix_size = int(stderr_identity["size"])
        self.recorder.event(
            "maintenance_kickstart",
            run_id=run_id,
            run_kind=kind,
            target_index=target.index,
            target=target.path,
            audit=audit_path,
            exclusive_window_seconds=installed_elapsed,
            preexisting_pids=preexisting,
            stdout_size=stdout_prefix_size,
            stderr_size=stderr_prefix_size,
        )
        pid, kickstart_safe = self._kickstart()
        _PROCESS_RUNNING_CACHE.pop(pid, None)
        launched = now_mono()
        if pid in preexisting:
            raise MeasureError(f"kickstart returned a preexisting pid {pid}")
        if self.last_pid is not None and pid == self.last_pid:
            raise MeasureError(f"kickstart returned the previous pid {pid}; refusing stale attribution")
        self.last_pid = pid
        self.last_target = target.index
        initial_process = process_state(pid)
        command_ok: Optional[bool] = None
        command_evidence: Optional[dict[str, Any]] = None
        initial_command = str((initial_process or {}).get("command") or "").strip()
        # Keep the observed transient status out of ``kind``: this value is
        # launchd's pre-exec classification, not the experiment sample label.
        command_kind = (
            classify_maintenance_command(
                initial_command, self.expected_argv, self.install.label
            )
            if initial_process is not None and initial_command else None
        )
        if command_kind == "receipt":
            command_ok = True
            command_evidence = {
                "status": "receipt",
                "first": initial_process,
                "last": initial_process,
                "kinds": ["receipt"],
                "waited_seconds": 0.0,
            }
        elif command_kind == "unknown":
            # A non-empty command that is neither the exact receipt argv nor
            # launchd's pre-exec xpcproxy is a positive mismatch.
            command_ok = False
            command_evidence = {
                "status": "unknown",
                "first": initial_process,
                "last": initial_process,
                "kinds": ["unknown"],
                "waited_seconds": 0.0,
            }
        else:
            # xpcproxy (or a transiently unavailable ps): wait briefly for the
            # kernel exec.  The kickstart timestamp is not moved; if the exact
            # argv never appears the evidence stays uncertain rather than being
            # trusted, and a still-running pid blocks any further kickstart.
            command_evidence = await_maintenance_exec(
                pid,
                self.expected_argv,
                self.install.label,
                min(3.0, max(0.0, self.deadline - now_mono())),
            )
            if command_evidence["status"] == "receipt":
                command_ok = True
            elif command_evidence["status"] == "unknown":
                command_ok = False
            receipt_process = command_evidence.get("last")
            if isinstance(receipt_process, dict):
                initial_process = initial_process or receipt_process
        self.recorder.event(
            "maintenance_started",
            run_id=run_id,
            pid=pid,
            kickstart=kickstart_safe,
            launched_monotonic_ns=int(launched * 1_000_000_000),
            initial_process=initial_process,
            receipt_process=(command_evidence or {}).get("last"),
            command_evidence=command_evidence,
            command_matches_receipt=command_ok,
        )
        sampler = ProbeSampler(
            self.probe,
            pid,
            target.target,
            os.path.join(self.paths.raw, "probe", f"run-{run_id:03d}.jsonl"),
            self.probe_interval,
            self.recorder,
            capture_spawn=trial is not None,
        )
        sampler.start()
        cargo_result: Optional[dict[str, Any]] = None
        trigger: Optional[dict[str, Any]] = None
        trigger_miss: Optional[dict[str, Any]] = None
        error: Optional[str] = None
        maintenance_timed_out = False
        trigger_timed_out = False
        exit_observed_before_stdout = False
        completion_monotonic_ns: Optional[int] = None
        envelope: Optional[dict[str, Any]] = None
        envelope_monotonic_ns: Optional[int] = None
        stdout_appended = b""
        stderr_appended = b""
        triggered = False
        store_path = os.path.join(self.paths.raw, "launchd", f"run-{run_id:03d}.stdout.log")
        store_stderr = os.path.join(self.paths.raw, "launchd", f"run-{run_id:03d}.stderr.log")
        try:
            if command_ok is False:
                error = "kickstarted pid does not match the receipt maintenance argv"
            if trial is not None and error is None:
                if calibration is None or "bands" not in calibration:
                    error = "no calibrated timing bands are available for this trial"
                else:
                    band = calibration["bands"][trial["timepoint"]]
                    calibrated_total = max(0.001, float(calibration["total_seconds"]))
                    low_elapsed = float(band["low"]) * calibrated_total
                    high_elapsed = float(band["high"]) * calibrated_total
                    calibration_cap = max(
                        DEFAULT_RUN_TIMEOUT_SECONDS,
                        3.0 * calibrated_total,
                    )
                    trigger_loop_end = min(self.deadline, launched + calibration_cap)
                    max_sample_age = max(0.05, 4.0 * self.probe_interval + 0.02)
                    while now_mono() < trigger_loop_end:
                        latest = None
                        with sampler.latest_lock:
                            latest = sampler.latest
                        alive = process_running(pid)
                        elapsed = (
                            latest["end"] - launched
                            if latest is not None
                            else now_mono() - launched
                        )
                        if not alive:
                            if completion_monotonic_ns is None:
                                completion_monotonic_ns = now_ns()
                            break
                        if elapsed < low_elapsed:
                            time.sleep(0.002)
                            continue
                        positive_entries = []
                        active_entries = []
                        sample_age = None
                        if latest is not None:
                            sample_age = max(0.0, now_mono() - latest["end"])
                            active_entries = [
                                (child_pid, phase, locks)
                                for child_pid, phase, locks in latest["entries"]
                            ]
                            positive_entries = [
                                (child_pid, phase, locks)
                                for child_pid, phase, locks in active_entries
                                if any(
                                    lock_path_under_target(path, target.target)
                                    for path in locks
                                )
                            ]
                        fresh = bool(
                            latest is not None
                            and sample_age is not None
                            and not latest["errors"]
                            and sample_age <= max_sample_age
                        )
                        lock_observed = bool(positive_entries)
                        candidate_entries = positive_entries or active_entries
                        if (
                            elapsed <= high_elapsed
                            and candidate_entries
                            and fresh
                            and not triggered
                        ):
                            # This sample chooses when to try, not the evidence at spawn.
                            cargo_worktree = trial["cargo_worktree"]
                            source_edit = None
                            if trial["command"] == "build":
                                source_edit = self.cargo_runner_toggle(
                                    cargo_worktree, f"trial-{run_id:03d}"
                                )
                            triggered = True
                            selected = candidate_entries[0]
                            trigger = {
                                "candidate_phase": selected[1],
                                "candidate_descriptor": lock_observed,
                                "fresh_evidence": fresh,
                                "snapshot_age_seconds": sample_age,
                                "snapshot_monotonic_ns": int(latest["end"] * 1_000_000_000),
                                "elapsed_seconds": elapsed,
                                "band": dict(band),
                                "band_elapsed_seconds": [low_elapsed, high_elapsed],
                                "calibrated_fraction_elapsed": elapsed / calibrated_total,
                                "expected_calibration_fraction": calibration["fractions"][trial["timepoint"]],
                                "calibration_source": calibration["source"],
                                "snapshots": [
                                    {
                                        "pid": child_pid,
                                        "phase": phase,
                                        "locks": list(locks),
                                    }
                                    for child_pid, phase, locks in latest["entries"]
                                ],
                                "source_edit": source_edit,
                            }
                            try:
                                cargo_result = self.cargo_runner.run(
                                    trial["command"],
                                    cargo_worktree,
                                    f"trial-{run_id:03d}-{trial['command']}-{trial['location']}-{trial['timepoint']}",
                                    measured=True,
                                )
                            except Exception as cargo_error:
                                if isinstance(cargo_error, (StopRequested, DeadlineReached)):
                                    raise
                                trigger["cargo_error"] = f"{type(cargo_error).__name__}: {cargo_error}"
                            self.recorder.event(
                                "trial_triggered",
                                run_id=run_id,
                                trial_id=trial.get("trial_id"),
                                **trigger,
                            )
                            break
                        if elapsed > high_elapsed:
                            trigger_miss = {
                                "reason": (
                                    "timing band passed without fresh expected-target "
                                    "lock or active maintenance child"
                                ),
                                "band": dict(band),
                                "elapsed_seconds": elapsed,
                                "lock_observed": lock_observed,
                                "active_phase": (
                                    candidate_entries[0][1] if candidate_entries else None
                                ),
                                "snapshot_age_seconds": sample_age,
                                "fresh_evidence": fresh,
                            }
                            break
                        if now_mono() >= trigger_loop_end:
                            trigger_timed_out = True
                            break
                        time.sleep(0.002)
                    if not triggered and trigger_miss is None and not trigger_timed_out:
                        trigger_miss = {
                            "reason": "maintenance ended before the timing band",
                            "band": dict(band),
                            "elapsed_seconds": now_mono() - launched,
                            "lock_observed": False,
                            "active_phase": None,
                            "snapshot_age_seconds": None,
                            "fresh_evidence": False,
                        }
                    if trigger_miss is not None:
                        self.recorder.event(
                            "trial_timing_miss",
                            run_id=run_id,
                            trial_id=trial.get("trial_id"),
                            **trigger_miss,
                        )
            # Wait for process exit and the complete envelope.  If a trial ran,
            # its sampler stayed active throughout the Cargo command.
            while now_mono() < self.deadline:
                appended, read_error = read_appended_log(
                    self.install.stdout_path,
                    stdout_identity,
                    stdout_prefix_size,
                )
                if read_error is not None:
                    raise MeasureError(read_error)
                if appended is not None:
                    stdout_appended = appended
                try:
                    parsed = parse_maybe_complete(stdout_appended.decode("utf-8", "replace"))
                except MeasureError as parse_error:
                    error = str(parse_error)
                    break
                if parsed is not None:
                    envelope_monotonic_ns = now_ns()
                alive = process_running(pid, cache_seconds=0.0)
                if now_mono() >= self.deadline:
                    maintenance_timed_out = True
                    break
                if not alive:
                    exit_observed_before_stdout = True
                    if envelope_monotonic_ns is not None:
                        completion_monotonic_ns = now_ns()
                        break
                    # Keep a short grace for launchd to flush the final bytes.
                    if completion_monotonic_ns is None:
                        completion_monotonic_ns = now_ns()
                    if now_mono() - (completion_monotonic_ns / 1e9) > 2.0:
                        break
                time.sleep(0.05)
            if not exit_observed_before_stdout and now_mono() >= self.deadline:
                maintenance_timed_out = True
            # A final-looking read without prior receipt-owned exit proof is
            # only a partial artifact, even if a later check sees the pid gone.
            stdout_is_final = (
                exit_observed_before_stdout and command_ok is True and not maintenance_timed_out
            )
            appended, read_error = read_appended_log(
                self.install.stdout_path, stdout_identity, stdout_prefix_size
            )
            if appended is not None:
                stdout_appended = appended
            stderr_appended, stderr_error = read_appended_log(
                self.install.stderr_path, stderr_identity, stderr_prefix_size
            )
            if stderr_appended is None:
                stderr_appended = b""
            # Persist owned raw streams before any terminal validation so a
            # malformed final object still leaves the observed bytes on disk.
            atomic_write(store_stderr, stderr_appended, 0o600)
            if read_error is None:
                envelope, final_error = finalize_stdout_snapshot(
                    store_path, stdout_appended
                )
            else:
                atomic_write(store_path, stdout_appended, 0o600)
                envelope, final_error = None, read_error
            if not stdout_is_final:
                envelope = None
                if final_error is None and error is None:
                    final_error = (
                        "launchd stdout is partial: no verified receipt-owned exit "
                        "before capture within budget"
                    )
            if final_error is not None:
                error = final_error
            if envelope is not None:
                if envelope_monotonic_ns is None:
                    envelope_monotonic_ns = now_ns()
                validate_maintenance_envelope(envelope, target, audit_path)
                self.recorder.json(
                    f"raw/maintenance/run-{run_id:03d}.json",
                    envelope,
                )
            if stderr_error is not None and error is None:
                error = stderr_error
            if error is None and envelope is None:
                error = (
                    "launchd stdout contained no complete ferun.maintenance/v1 "
                    "object; observed "
                    + observed_text(stdout_appended.decode("utf-8", "replace"))
                )
        except Exception as exception:  # retain partial records
            error = f"{type(exception).__name__}: {exception}"
            self.recorder.event(
                "maintenance_error",
                run_id=run_id,
                error=error,
                traceback=traceback.format_exc(limit=8),
            )
            if isinstance(exception, (StopRequested, DeadlineReached)):
                raise
        finally:
            sampler.stop()
            try:
                final_state = process_state(pid)
                if final_state is not None and final_state.get("running"):
                    # Do not kill the real maintenance job; record that it is
                    # still live and let the caller stop the experiment.
                    self.recorder.event("maintenance_still_running", run_id=run_id, pid=pid)
                elif completion_monotonic_ns is None:
                    completion_monotonic_ns = now_ns()
            except Exception:
                pass
            sampler_summary = sampler.summary()
            self.recorder.json(
                f"raw/probe/run-{run_id:03d}.summary.json",
                {
                    "run_id": run_id,
                    "pid": pid,
                    "expected_target": target.target,
                    "sampler": sampler_summary,
                },
            )
            self.recorder.event(
                "maintenance_sampler",
                run_id=run_id,
                snapshot_count=sampler_summary["snapshot_count"],
                sampling_intervals=sampler_summary["sampling_intervals_seconds"],
                snapshot_duration=sampler_summary["snapshot_duration_seconds"],
                parent_seen=sampler_summary["parent_seen"],
                errors=sampler_summary["errors"],
            )
        if completion_monotonic_ns is None:
            state = process_state(pid)
            if state is None or not state.get("running"):
                completion_monotonic_ns = now_ns()
        if completion_monotonic_ns is None:
            completion_monotonic_ns = now_ns()
        completion = completion_monotonic_ns / 1e9
        audit_after = snapshot_audit(audit_path)
        audit_present = bool(audit_after.get("exists"))
        audit_rows, audit_errors, audit_copy = read_audit_rows(audit_path)
        sidecar_rows, sidecar_errors, sidecar_copy = read_audit_rows(sidecar_path)
        if audit_copy is not None:
            atomic_write(
                os.path.join(self.paths.raw, "audit", f"run-{run_id:03d}.jsonl"),
                audit_copy,
                0o600,
            )
        if sidecar_copy is not None:
            atomic_write(
                os.path.join(self.paths.raw, "audit", f"run-{run_id:03d}.maintenance.jsonl"),
                sidecar_copy,
                0o600,
            )
        sampler_summary = sampler.summary()
        cargo = cargo_result or {}
        if trigger is not None:
            trigger["spawn_evidence"] = spawn_evidence(
                sampler.spawn_samples or [], cargo, target.target, max_sample_age,
            )
        lock_intervals_by_phase = sampler_summary["expected_target_lock_intervals"]["by_phase"]
        all_intervals = [
            (item["start"], item["end"])
            for phase in ("gc", "dedupe", "unknown")
            for item in lock_intervals_by_phase.get(phase, [])
        ]
        zero_observable = {
            phase: not lock_intervals_by_phase[phase] if stage["pids"] else None
            for phase, stage in sampler_summary["stage_lifetimes"].items()
        }
        sampler_ok = not sampler_summary["errors"]
        stages = sampler_summary["stage_lifetimes"]
        gc_stage = stages.get("gc") or {}
        dedupe_stage = stages.get("dedupe") or {}
        envelope_valid = envelope is not None and error is None and not maintenance_timed_out
        final_process = process_state(pid)
        # A later observation cannot promote a partial stdout snapshot.
        process_exit_observed = not process_running(pid, cache_seconds=0.0)
        outcomes_doc = maintenance_outcomes(envelope)
        audit_by_command = count_audit_rows(audit_rows)
        sidecar_by_operation = count_evidence_rows(sidecar_rows)
        outcome_evidence_ok, outcome_evidence_reason = outcome_audit_evidence(
            envelope["targets"][0] if envelope_valid else {},
            audit_present,
            audit_rows,
            sidecar_rows,
            sidecar_path,
        )
        if any(before.get("exists") or before.get("error") for before in (audit_before, sidecar_before)):
            outcome_evidence_ok = False
            outcome_evidence_reason = "per-run audit or refusal sidecar was not fresh at kickstart"
        elif audit_errors or sidecar_errors:
            outcome_evidence_ok = False
            outcome_evidence_reason = "audit or sidecar contains malformed rows"
        maintenance_valid = bool(
            envelope_valid and process_exit_observed and outcome_evidence_ok
        )
        if envelope is not None and error is None:
            failure_stage = "none"
        elif dedupe_stage.get("pids"):
            failure_stage = "dedupe"
        elif gc_stage.get("pids"):
            failure_stage = "gc_or_after_gc"
        else:
            failure_stage = "unknown"
        if envelope_valid and not outcome_evidence_ok:
            failure_stage = "audit_evidence"
        record = {
            "schema": "ferun.maintenance-wait.run/v1",
            "run_id": run_id,
            **sample_record_fields(kind, command_kind, maintenance_valid, sampler_ok),
            "target_index": target.index,
            "target": target.path,
            "target_dir": target.target,
            "audit_path": audit_path,
            "audit_before": audit_before,
            "audit_after": audit_after,
            "audit_present": audit_after.get("exists", False),
            "audit_rows": len(audit_rows),
            "audit_rows_by_command": audit_by_command,
            "audit_errors": audit_errors,
            "sidecar_path": sidecar_path,
            "sidecar_before": sidecar_before,
            "sidecar_rows": len(sidecar_rows),
            "sidecar_rows_by_operation": sidecar_by_operation,
            "sidecar_errors": sidecar_errors,
            "outcome_evidence_ok": outcome_evidence_ok,
            "outcome_evidence_reason": outcome_evidence_reason,
            "pid": pid,
            "kickstart": kickstart_safe,
            "preexisting_pids": preexisting,
            "exclusive_window_seconds": installed_elapsed,
            "initial_process": initial_process,
            "receipt_process": (command_evidence or {}).get("last"),
            "command_evidence": command_evidence,
            "command_matches_receipt": command_ok,
            "launched_monotonic_ns": int(launched * 1_000_000_000),
            "completion_monotonic_ns": int(completion * 1_000_000_000),
            "total_seconds": max(0.0, completion - launched),
            "process_gone_monotonic_ns": sampler_summary["parent_gone_monotonic_ns"],
            "envelope_monotonic_ns": envelope_monotonic_ns,
            "envelope_sha256": (
                sha256_bytes(stdout_appended) if stdout_appended else None
            ),
            "envelope": envelope,
            "envelope_valid": envelope_valid,
            "stdout_appended_bytes": len(stdout_appended),
            "stderr_appended_bytes": len(stderr_appended),
            "stdout_path": store_path,
            "stderr_path": store_stderr,
            "error": error,
            "maintenance_timed_out": maintenance_timed_out,
            "trigger_timed_out": trigger_timed_out,
            "maintenance_valid": maintenance_valid,
            "maintenance_failure_stage": failure_stage,
            "maintenance_stages": {
                "gc": {
                    "seen": bool(gc_stage.get("pids")),
                    "lifetime_seconds": gc_stage.get("observed_seconds", 0.0),
                    "pids": gc_stage.get("pids", []),
                    "lock_observable": None if not gc_stage.get("pids") else not zero_observable["gc"],
                    "full_stage": bool(envelope_valid and gc_stage.get("pids")),
                },
                "dedupe": {
                    "seen": bool(dedupe_stage.get("pids")),
                    "lifetime_seconds": dedupe_stage.get("observed_seconds", 0.0),
                    "pids": dedupe_stage.get("pids", []),
                    "lock_observable": None if not dedupe_stage.get("pids") else not zero_observable["dedupe"],
                    "full_stage": bool(envelope_valid and dedupe_stage.get("pids")),
                },
            },
            "actual_completion": {
                "process_exit_observed": process_exit_observed,
                "final_process_state": final_process,
                "envelope_valid": envelope_valid,
                "maintenance_timed_out": maintenance_timed_out,
                "trigger_timed_out": trigger_timed_out,
                "completion_monotonic_ns": int(completion * 1_000_000_000),
            },
            "trial_triggered": triggered,
            "trigger": trigger,
            "trigger_miss": trigger_miss,
            "cargo": cargo_result,
            "cargo_started_monotonic_ns": cargo.get("launch_begin_monotonic_ns"),
            "cargo_finished_monotonic_ns": cargo.get("finished_monotonic_ns"),
            "sampler": sampler_summary,
            "lock_intervals_by_phase": lock_intervals_by_phase,
            "lock_intervals_all": [
                {"start": start, "end": end, "seconds": end - start}
                for start, end in merge_intervals(all_intervals, gap=0.02)
            ],
            "lock_intervals_stats": interval_residual(merge_intervals(all_intervals, gap=0.02)),
            "zero_observable_by_phase": zero_observable,
            "sampler_ok": sampler_ok,
            "outcomes": outcomes_doc,
            "gc_status": maintenance_command_status(envelope, "gc"),
            "dedupe_status": maintenance_command_status(envelope, "dedupe"),
            "trial_start_confirmed": cargo.get("launch_end_monotonic_ns") is not None,
            "calibrated_total_seconds": (
                None if calibration is None else calibration.get("total_seconds")
            ),
            "run_valid_for_probability": maintenance_valid,
        }
        self.recorder.record("runs.jsonl", record)
        self.recorder.event("maintenance_complete", **safe_run_event(record))
        return record

    def cargo_runner_toggle(self, worktree: Worktree, purpose: str) -> dict[str, Any]:
        # CargoRunner has no worktree manager; source state is toggled by the
        # caller via the bound manager hook.
        if self._toggle_hook is None:
            raise MeasureError("source state toggle hook is not bound")
        return self._toggle_hook(worktree, purpose)

    _toggle_hook: Any = None

    def bind_toggle(self, hook: Any) -> None:
        self._toggle_hook = hook


# ---------------------------------------------------------------------------
# Log and audit helpers
# ---------------------------------------------------------------------------


def read_appended_log(
    path: str, identity: dict[str, Any], prefix_size: int
) -> tuple[Optional[bytes], Optional[str]]:
    try:
        current = file_identity(path)
    except OSError as error:
        return None, f"owned launchd log is missing: {path}: {error}"
    if current["dev"] != identity["dev"] or current["ino"] != identity["ino"]:
        return None, "owned launchd log was replaced (device/inode changed)"
    if current["size"] < prefix_size:
        return None, "owned launchd log was truncated"
    try:
        data = read_nofollow(path)
    except (OSError, MeasureError) as error:
        return None, f"cannot read owned launchd log {path}: {error}"
    if len(data) < prefix_size:
        return None, "owned launchd log read shorter than the pre-kickstart prefix"
    return data[prefix_size:], None


def snapshot_audit(path: str) -> dict[str, Any]:
    if not os.path.exists(path):
        return {"exists": False, "path": path}
    try:
        identity = file_identity(path)
        identity["exists"] = True
        identity["sha256"] = sha256_file(path)
        return identity
    except OSError as error:
        return {"exists": False, "path": path, "error": str(error)}


def read_audit_rows(path: str) -> tuple[list[dict[str, Any]], list[str], Optional[bytes]]:
    if not os.path.exists(path):
        return [], [], None
    errors: list[str] = []
    rows: list[dict[str, Any]] = []
    try:
        data = read_nofollow(path)
    except (OSError, MeasureError) as error:
        return [], [str(error)], None
    for line_number, line in enumerate(data.splitlines(), 1):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except ValueError as error:
            errors.append(
                f"line {line_number}: malformed JSON: {error}; "
                f"observed {observed_text(line.decode('utf-8', 'replace'))}"
            )
            continue
        if not isinstance(value, dict):
            errors.append(
                f"line {line_number}: not a JSON object; "
                f"observed {observed_text(line.decode('utf-8', 'replace'))}"
            )
            continue
        rows.append(value)
    return rows, errors, data


def count_audit_rows(rows: list[dict[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for row in rows:
        command = str(row.get("command") or "unknown")
        action = str(row.get("action") or "unknown")
        status = str(row.get("status") or "unknown")
        key = f"{command}:{action}:{status}"
        result[key] = result.get(key, 0) + 1
    return result


def outcome_audit_evidence(
    target_report: dict[str, Any],
    audit_present: bool,
    audit_rows: list[dict[str, Any]],
    sidecar_rows: list[dict[str, Any]],
    sidecar_path: str,
) -> tuple[bool, Optional[str]]:
    """Compare already parsed product evidence from the fresh per-run paths."""
    outcomes = target_report.get("outcomes")
    operations = ("gc", "dedupe")
    if (not isinstance(outcomes, list) or len(outcomes) != 2
        or any(not isinstance(row, dict) for row in outcomes)
        or not all(any(row.get("operation") == op for row in outcomes) for op in operations)):
        return False, "envelope lacks the two operation outcomes"
    if (any(row.get("command") not in operations or row.get("schema") != REPORT_SCHEMA for row in audit_rows)
        or any(row.get("operation") not in operations for row in sidecar_rows)):
        return False, "unexpected operation or audit schema in evidence rows"
    reasons: list[str] = []
    for outcome in outcomes:
        operation = outcome["operation"]
        status = outcome.get("outcome")
        rows = [row for row in audit_rows if row["command"] == operation]
        sidecar = [row for row in sidecar_rows if row["operation"] == operation]
        if status == "refused-no-change":
            refusal, proof = outcome.get("refusal"), outcome.get("zero_change")
            if (rows or len(sidecar) != 1 or not isinstance(refusal, dict)
                or not isinstance(proof, dict) or proof.get("equal") is not True
                or any(sidecar[0].get(key) != value for key, value in {
                    "schema": EVIDENCE_SCHEMA, "schema_version": 1, "kind": status,
                    "worktree": target_report.get("worktree"), "target": target_report.get("target"),
                    "refusal": refusal, "zero_change": proof,
                }.items())):
                reasons.append(f"{operation} refused without matching sidecar evidence")
            evidence_path = outcome.get("evidence_path")
            if (
                not isinstance(evidence_path, str)
                or not os.path.isabs(evidence_path)
                or real(evidence_path) != real(sidecar_path)
            ):
                reasons.append(f"{operation} refused without the matching evidence path")
        elif status == "executed":
            if not audit_present:
                reasons.append(f"{operation} executed without the configured audit")
            elif sidecar or not executed_audit_matches(target_report.get(operation), rows):
                reasons.append(f"{operation} executed without matching operation audit rows")
        else:
            reasons.append(f"{operation} has unknown outcome {status!r}")
    return (not reasons), ("; ".join(reasons) if reasons else None)


def executed_audit_matches(report: Any, rows: list[dict[str, Any]]) -> bool:
    if not isinstance(report, dict) or report.get("complete") is not True or report.get("status") != "applied":
        return False
    expected = []
    reported_counts: Counter[str] = Counter()
    try:
        for item in report.get("items", []):
            status, action = item["status"], item["action"]
            if status not in ("evicted", "failed", "cleaned"):
                continue  # Plans and policy skips aren't evidence of attempted changes.
            reported_counts[status] += action != "cleanup-staging"
            audit_action = {"evict-modern-unit": "evict-unit", "cleanup-staging": "cleanup-quarantine"}.get(action, action)
            expected.append((audit_action, "failed" if status == "failed" else "ok", item["path"], item.get("source")))
        for status in ("evicted", "failed"):
            count = report["totals"][status]["items"]
            if type(count) is not int or count != reported_counts[status]:
                return False
        return Counter(expected) == Counter(
            (row["action"], row["status"], row["path"], row.get("source")) for row in rows
        )
    except (KeyError, TypeError):
        return False


def count_evidence_rows(rows: list[dict[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for row in rows:
        key = str(row.get("operation") or "unknown")
        result[key] = result.get(key, 0) + 1
    return result


def safe_run_event(record: dict[str, Any]) -> dict[str, Any]:
    keys = (
        "run_id", "kind", "command_kind", "target_index", "target", "pid",
        "total_seconds", "error", "timed_out", "trial_triggered",
        "envelope_valid", "valid", "audit_rows", "sidecar_rows",
        "exclusive_window_seconds",
    )
    values = {key: record.get(key) for key in keys}
    # ``kind`` is reserved for the recorder event name; the sample label becomes
    # ``run_kind`` and the observed transient ps status stays ``command_kind``.
    values["run_kind"] = values.pop("kind", None)
    return values


def maintenance_outcomes(envelope: Optional[dict[str, Any]]) -> Any:
    if not isinstance(envelope, dict):
        return None
    try:
        return envelope["targets"][0].get("outcomes")
    except (KeyError, IndexError, TypeError):
        return None


def maintenance_command_status(
    envelope: Optional[dict[str, Any]], command: str
) -> Optional[str]:
    if not isinstance(envelope, dict):
        return None
    try:
        report = envelope["targets"][0][command]
    except (KeyError, IndexError, TypeError):
        return None
    return report.get("status") if isinstance(report, dict) else None


def validate_maintenance_envelope(
    envelope: Any, target: Worktree, audit_path: str
) -> None:
    if not isinstance(envelope, dict) or envelope.get("schema") != MAINTENANCE_SCHEMA:
        raise MeasureError("maintenance stdout schema is not ferun.maintenance/v1")
    targets = envelope.get("targets")
    if not isinstance(targets, list) or len(targets) != 1 or not isinstance(targets[0], dict):
        raise MeasureError("maintenance stdout is not exactly one target")
    row = targets[0]
    worktree = row.get("worktree")
    target_value = row.get("target")
    if not isinstance(worktree, str) or real(worktree) != real(target.path):
        raise MeasureError("maintenance stdout worktree does not match the invoked worktree")
    if not isinstance(target_value, str) or real(target_value) != real(target.target):
        raise MeasureError("maintenance stdout target does not match the invoked target")
    gc = row.get("gc")
    dedupe = row.get("dedupe")
    for report, command in ((gc, "gc"), (dedupe, "dedupe")):
        if not isinstance(report, dict) or report.get("schema") != "ferun.report/v1":
            raise MeasureError(f"maintenance {command} is not a ferun.report/v1 object")
        if report.get("command") != command or report.get("mode") != "apply":
            raise MeasureError(f"maintenance {command} is not the expected apply report")
        audit_value = report.get("audit_path")
        if command == "gc":
            if not isinstance(audit_value, str) or real(audit_value) != real(audit_path):
                raise MeasureError(f"maintenance {command} audit path mismatch")
        elif audit_value is not None:
            if not isinstance(audit_value, str) or real(audit_value) != real(audit_path):
                raise MeasureError("maintenance dedupe audit path mismatch when present")
    outcomes = row.get("outcomes")
    if not isinstance(outcomes, list) or len(outcomes) != 2:
        raise MeasureError("maintenance outcomes are not the two pinned operations")


# ---------------------------------------------------------------------------
# Calibration
# ---------------------------------------------------------------------------


def timing_bands(fractions: dict[str, float]) -> dict[str, dict[str, float]]:
    """Return narrow, non-overlapping early/middle/late qualification bands.

    The half-width is bounded by both a 0.02 absolute cap and 45% of the gap to
    each neighbouring point, so adjacent bands can never overlap.  A point such
    as 0.09 therefore qualifies only its own band, not all three.
    """

    points = [(name, float(fractions[name])) for name in TIMEPOINTS]
    points.sort(key=lambda item: item[1])
    bands: dict[str, dict[str, float]] = {}
    for index, (name, fraction) in enumerate(points):
        gaps = []
        if index > 0:
            gaps.append(fraction - points[index - 1][1])
        if index + 1 < len(points):
            gaps.append(points[index + 1][1] - fraction)
        half = 0.02
        for gap in gaps:
            half = min(half, 0.45 * max(0.0, gap))
        half = max(0.001, half)
        low = max(0.0, fraction - half)
        high = min(1.0, fraction + half)
        bands[name] = {"low": low, "high": high, "center": fraction}
    ordered = sorted(bands, key=lambda name: bands[name]["center"])
    for left, right in zip(ordered, ordered[1:]):
        if bands[left]["high"] > bands[right]["low"]:
            boundary = (bands[left]["center"] + bands[right]["center"]) / 2.0
            bands[left]["high"] = boundary
            bands[right]["low"] = boundary
    return bands


def lock_fractions(
    launched: float,
    completion: float,
    intervals: list[tuple[float, float]],
) -> dict[str, Any]:
    total = max(0.001, completion - launched)
    merged = merge_intervals(intervals, gap=0.02)
    if not merged:
        return {
            "total_seconds": total,
            "first_fraction": None,
            "middle_fraction": None,
            "late_fraction": None,
            "lock_seconds": 0.0,
            "zero_observable": True,
            "intervals": [],
        }
    first = max(0.0, min(start for start, _ in merged) - launched)
    last = max(first, max(end for _, end in merged) - launched)
    first_fraction = min(1.0, max(0.0, first / total))
    last_fraction = min(1.0, max(first_fraction, last / total))
    middle_fraction = first_fraction + 0.5 * (last_fraction - first_fraction)
    margin = max(0.01, 0.15 * (last_fraction - first_fraction))
    late_fraction = max(first_fraction, last_fraction - margin)
    return {
        "total_seconds": total,
        "first_fraction": first_fraction,
        "middle_fraction": middle_fraction,
        "late_fraction": late_fraction,
        "last_fraction": last_fraction,
        "margin_fraction": margin,
        "lock_seconds": sum(end - start for start, end in merged),
        "zero_observable": False,
        "intervals": [
            {"start": start, "end": end, "seconds": end - start}
            for start, end in merged
        ],
    }


def make_calibration(
    target_index: int,
    record: dict[str, Any],
    source: str,
) -> dict[str, Any]:
    launched = record["launched_monotonic_ns"] / 1e9
    completion = (
        record.get("completion_monotonic_ns") or now_ns()
    ) / 1e9
    intervals = record.get("lock_intervals_by_phase", {}).get("gc", [])
    if not intervals:
        intervals = record.get("lock_intervals_all", [])
    points = lock_fractions(
        launched,
        completion,
        [(item["start"], item["end"]) for item in intervals],
    )
    fractions = {
        "early": points["first_fraction"],
        "middle": points["middle_fraction"],
        "late": points["late_fraction"],
    }
    if any(value is None for value in fractions.values()):
        raise MeasureError(f"calibration target {target_index} has no observable lock interval")
    return {
        "target_index": target_index,
        "source": source,
        "total_seconds": points["total_seconds"],
        "fractions": fractions,
        "bands": timing_bands(fractions),
        "first_fraction": points["first_fraction"],
        "last_fraction": points.get("last_fraction"),
        "lock_seconds": points["lock_seconds"],
        "intervals": points["intervals"],
        "zero_observable": False,
    }


def aggregate_calibration(
    samples: list[dict[str, Any]], target_index: Optional[int], source: str
) -> dict[str, Any]:
    if not samples:
        raise MeasureError("no quiet calibration samples are available")
    totals = [float(item["total_seconds"]) for item in samples]
    result = {
        "target_index": target_index,
        "source": source,
        "sample_count": len(samples),
        "total_seconds": statistics.median(totals),
        "fractions": {},
        "lock_seconds": statistics.median(
            [float(item["lock_seconds"]) for item in samples]
        ),
        "intervals": [],
        "zero_observable": False,
    }
    for timepoint in TIMEPOINTS:
        result["fractions"][timepoint] = statistics.median(
            [float(item["fractions"][timepoint]) for item in samples]
        )
    result["bands"] = timing_bands(result["fractions"])
    return result


# ---------------------------------------------------------------------------
# Probe import
# ---------------------------------------------------------------------------


def open_probe(paths: Paths, recorder: Recorder) -> Any:
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
    try:
        from probe import Probe, ProbeError, ProbeCompileError
    except Exception as error:
        raise MeasureError(f"cannot import probe.py from {here}: {error}")
    try:
        probe = Probe(paths.probe)
    except (ProbeCompileError, ProbeError) as error:
        raise MeasureError(f"cannot initialise the maintenance-wait probe: {error}")
    recorder.json(
        "raw/probe/probe.json",
        {
            "schema": "ferun.maintenance-wait.probe/v1",
            "module": os.path.join(here, "probe.py"),
            "state_directory": paths.probe,
            "caveats": list(getattr(Probe, "caveats", ())),
        },
    )
    recorder.event("probe_ready", state_directory=paths.probe)
    return probe


# ---------------------------------------------------------------------------
# Install / uninstall
# ---------------------------------------------------------------------------


def install_product(
    paths: Paths,
    env: dict[str, str],
    recorder: Recorder,
    toolchain: Toolchain,
    worktrees: WorktreeManager,
    deadline: float,
) -> InstallInfo:
    donor = worktrees.worktrees[0]
    audit = os.path.join(paths.audits, "install-donor.jsonl")
    write_inputs(paths.inputs, donor, toolchain.cargo, audit)
    stdout_path = os.path.join(paths.raw, "install", "install.stdout.json")
    stderr_path = os.path.join(paths.raw, "install", "install.stderr.log")
    anchor = now_ns()
    # The production install runs after warmup/baselines so the measured
    # targets carry the pre-install state.  The managed slim-debuginfo profile
    # changes every Cargo fingerprint and would force a full second rebuild of
    # all five targets, so this trial uses the product's explicit
    # --no-slim-debuginfo surface.  It is the same install/launchd contract;
    # only the optional Cargo profile edit is not exercised.
    argv = [
        toolchain.ferun,
        "install",
        "--inputs",
        paths.inputs,
        "--hook-root",
        paths.git_root,
        "--cargo",
        toolchain.cargo,
        "--no-local-reuse",
        "--no-slim-debuginfo",
        "--json",
    ]
    recorder.event("install_start", argv=argv, anchor_monotonic_ns=anchor)
    result = run_logged(
        argv,
        stdout_path=stdout_path,
        stderr_path=stderr_path,
        env=env,
        cwd=paths.root,
        timeout=remaining(deadline, 300),
    )
    if result.get("rc") != 0:
        raise MeasureError(f"ferun install failed: {result}")
    try:
        report = json.loads(open(stdout_path, "r", encoding="utf-8").read())
    except (OSError, ValueError) as error:
        raise MeasureError(f"ferun install stdout is not JSON: {error}")
    if not isinstance(report, dict) or report.get("schema") != INSTALL_SCHEMA:
        raise MeasureError("ferun install did not emit ferun.install/v1")
    if report.get("maintenance_apply_supported") is not True:
        raise MeasureError(
            "ferun install reports maintenance apply is unsupported on this host"
        )
    recorder.event(
        "install_apply_supported",
        maintenance_note=report.get("maintenance_note"),
    )
    scheduler = report.get("scheduler")
    if not isinstance(scheduler, dict) or scheduler.get("registered") is not True:
        raise MeasureError("ferun install did not register the launchd job")
    service_target = scheduler.get("service_target")
    if not isinstance(service_target, str) or not re.fullmatch(
        r"gui/(\d+)/io\.github\.ferun\.maintenance\.[0-9a-f]{32}", service_target
    ):
        raise MeasureError(f"unexpected launchd service target: {service_target!r}")
    if int(re.fullmatch(r"gui/(\d+)/.*", service_target).group(1)) != os.getuid():
        raise MeasureError("installed launchd service target is not this GUI user")
    definition_path = None
    files = scheduler.get("files")
    if isinstance(files, list) and len(files) == 1:
        definition_path = files[0]
    if not isinstance(definition_path, str):
        raise MeasureError("installed scheduler definition path is missing")
    stdout_log = scheduler.get("stdout_path")
    stderr_log = scheduler.get("stderr_path")
    receipt_path = report.get("receipt")
    hook = report.get("hook")
    profile = report.get("profile")
    if not isinstance(hook, dict):
        raise MeasureError("install report has no hook evidence")
    for label, value in (
        ("definition", definition_path),
        ("stdout_path", stdout_log),
        ("stderr_path", stderr_log),
        ("receipt", receipt_path),
        ("hook_path", hook.get("hook_path")),
    ):
        if not isinstance(value, str) or not os.path.isabs(value):
            raise MeasureError(f"install report {label} is not absolute: {value!r}")
        if not is_under(value, paths.root):
            raise MeasureError(f"install report {label} escaped MEASURE_ROOT: {value}")
    if not os.path.isfile(definition_path) or os.path.islink(definition_path):
        raise MeasureError(f"installed definition is missing or a link: {definition_path}")
    if not os.path.isfile(receipt_path) or os.path.islink(receipt_path):
        raise MeasureError(f"install receipt is missing or a link: {receipt_path}")
    if profile is not None:
        raise MeasureError(
            "install unexpectedly edited the Cargo profile despite --no-slim-debuginfo"
        )
    receipt = json.loads(read_nofollow(receipt_path).decode("utf-8"))
    if not isinstance(receipt, dict) or receipt.get("schema") != RECEIPT_SCHEMA:
        raise MeasureError("install receipt schema is not ferun.install.receipt/v1")
    if receipt.get("pending") is not False:
        raise MeasureError("install receipt is still pending")
    expected_argv = [toolchain.ferun, "maintain", "--inputs", paths.inputs]
    if receipt.get("argv") != expected_argv:
        raise MeasureError("install receipt argv is not [ferun, maintain, --inputs, inputs]")
    if receipt.get("inputs") != paths.inputs:
        raise MeasureError("install receipt inputs path differs from the measured inputs")
    if receipt.get("ferun_executable") != toolchain.ferun:
        raise MeasureError("install receipt ferun executable differs")
    if receipt.get("cargo") != toolchain.cargo:
        raise MeasureError("install receipt cargo differs")
    if receipt.get("no_local_reuse") is not True:
        raise MeasureError("install receipt does not record the explicit cold --no-local-reuse mode")
    receipt_hook = receipt.get("hook")
    if not isinstance(receipt_hook, dict) or real(str(receipt_hook.get("hook_path"))) != real(hook["hook_path"]):
        raise MeasureError("install receipt hook path differs from the report")
    # The launchd environment is an allowlisted, product-rendered dictionary.
    # Read it for structural verification only; never upload the plist or any
    # launchctl print output.
    definition = plistlib.loads(read_nofollow(definition_path))
    if not isinstance(definition, dict):
        raise MeasureError("installed definition is not a plist dictionary")
    if definition.get("Label") != service_target.rsplit("/", 1)[-1]:
        raise MeasureError("installed definition Label differs from the service target")
    if definition.get("ProgramArguments") != expected_argv:
        raise MeasureError("installed definition ProgramArguments differ from the receipt")
    if definition.get("StartInterval") != 3600:
        raise MeasureError("installed definition is not the exact hourly StartInterval=3600")
    if definition.get("StandardOutPath") != stdout_log or definition.get(
        "StandardErrorPath"
    ) != stderr_log:
        raise MeasureError("installed definition log paths differ from the install report")
    for forbidden in (
        "RunAtLoad", "KeepAlive", "WatchPaths", "QueueDirectories", "StartOnMount",
        "StartCalendarInterval", "MachServices", "Sockets", "LaunchEvents",
        "LaunchActions",
    ):
        if forbidden in definition:
            raise MeasureError(f"installed definition has an unexpected trigger {forbidden}")
    env_vars = definition.get("EnvironmentVariables")
    if not isinstance(env_vars, dict):
        raise MeasureError("installed definition has no allowlisted EnvironmentVariables")
    allowed = {
        "HOME", "CARGO_HOME", "TMPDIR", "CI", "CARGO_INCREMENTAL", "PATH",
        "CARGO_CACHE_RUSTC_INFO", "CARGO_NET_OFFLINE", "RUSTC", "RUSTDOC",
    }
    unexpected = sorted(set(env_vars) - allowed)
    if unexpected:
        raise MeasureError(f"installed launchd environment has unexpected keys: {unexpected}")
    expected_env = {
        "HOME": paths.home,
        "CARGO_HOME": paths.cargo_home,
        "TMPDIR": paths.tmp,
        "PATH": env.get("PATH"),
        "RUSTC": toolchain.rustc,
        "RUSTDOC": toolchain.rustdoc,
    }
    for name, expected in expected_env.items():
        if expected is None:
            continue
        if name in ("HOME", "CARGO_HOME", "TMPDIR"):
            observed = env_vars.get(name)
            if not isinstance(observed, str) or os.path.normpath(observed) != os.path.normpath(expected):
                raise MeasureError(f"installed launchd {name} is not the measured {name}")
        elif env_vars.get(name) != expected:
            raise MeasureError(f"installed launchd {name} is not the measured {name}")
    for forbidden_prefix in ("GITHUB_", "ACTIONS_", "RUNNER_"):
        if any(name.startswith(forbidden_prefix) for name in env_vars):
            raise MeasureError("installed launchd environment contains GitHub/runner variables")
    scheduler_safe = {
        "schema": "ferun.maintenance-wait.scheduler/v1",
        "service_target": service_target,
        "label": definition.get("Label"),
        "program_arguments": definition.get("ProgramArguments"),
        "start_interval": definition.get("StartInterval"),
        "environment_names": sorted(env_vars),
        "environment_checked_against_measured_paths": True,
        "forbidden_triggers_absent": True,
        "definition_path": definition_path,
        "stdout_path": stdout_log,
        "stderr_path": stderr_log,
        "receipt_path": receipt_path,
    }
    recorder.json("raw/scheduler/definition-check.json", scheduler_safe)
    # No launchctl status/print query is performed.  The first real
    # receipt-owned kickstart is the liveness authority; its exit status is
    # retained without its text output.
    info = InstallInfo(
        service_target=service_target,
        label=definition.get("Label"),
        definition_path=definition_path,
        stdout_path=stdout_log,
        stderr_path=stderr_log,
        receipt_path=receipt_path,
        hook_path=hook["hook_path"],
        profile_path=(profile.get("path") if isinstance(profile, dict) else None),
        inputs_path=paths.inputs,
        ferun_executable=toolchain.ferun,
        install_output_path=stdout_path,
        install_anchor_monotonic_ns=anchor,
        install_elapsed_seconds=result.get("wall_seconds") or 0.0,
    )
    recorder.event(
        "install_complete",
        service_target=service_target,
        receipt_path=receipt_path,
        hook_path=hook["hook_path"],
        profile_path=info.profile_path,
        install_elapsed_seconds=info.install_elapsed_seconds,
        launchctl_status_query=False,
    )
    return info


def uninstall_product(
    paths: Paths,
    env: dict[str, str],
    recorder: Recorder,
    toolchain: Toolchain,
    attempted: bool,
) -> dict[str, Any]:
    if not attempted:
        return {"attempted": False}
    stdout_path = os.path.join(paths.raw, "install", "uninstall.stdout.json")
    stderr_path = os.path.join(paths.raw, "install", "uninstall.stderr.log")
    # The hosted wrapper sends SIGTERM with a 30 s grace before SIGKILL.  Keep
    # cleanup comfortably inside that grace so summary.md is always written.
    result = run_logged(
        [toolchain.ferun, "uninstall", "--json"],
        stdout_path=stdout_path,
        stderr_path=stderr_path,
        env=env,
        cwd=paths.root,
        timeout=20,
    )
    safe = {
        "attempted": True,
        "rc": result.get("rc"),
        "timed_out": result.get("timed_out"),
        "stdout_path": stdout_path,
        "stderr_path": stderr_path,
    }
    recorder.event("uninstall_complete", **safe)
    return safe


# ---------------------------------------------------------------------------
# Baseline and trial execution
# ---------------------------------------------------------------------------


def run_baseline(
    command: str,
    worktree: Worktree,
    manager: WorktreeManager,
    cargo_runner: CargoRunner,
    recorder: Recorder,
    baseline_index: int,
) -> dict[str, Any]:
    prewarm = None
    source_edit = None
    if command == "check":
        prewarm = manager.check_warm(worktree, cargo_runner, f"baseline-{baseline_index}")
    else:
        source_edit = manager.toggle_state(worktree, f"baseline-{baseline_index}")
    result = cargo_runner.run(
        command,
        worktree,
        f"baseline-{baseline_index}-{command}",
        measured=False,
    )
    if command == "check":
        manager.note_check(worktree)
    else:
        manager.note_build(worktree)
    record = {
        "schema": "ferun.maintenance-wait.baseline/v1",
        "baseline_id": baseline_index,
        "command": command,
        "worktree_index": worktree.index,
        "worktree": worktree.path,
        "source_state": source_state(os.path.join(worktree.path, "leptos", "src", "lib.rs")),
        "source_edit": source_edit,
        "prewarm": prewarm,
        "cargo": result,
        "valid": bool(result.get("ok")),
    }
    recorder.event(
        "baseline_complete",
        baseline_id=baseline_index,
        command=command,
        worktree=worktree.index,
        ok=result.get("ok"),
        wall_seconds=result.get("wall_seconds"),
        warning_count=result.get("warning_count"),
    )
    recorder.record("baselines.jsonl", record)
    return record


def baseline_medians(baselines: list[dict[str, Any]]) -> dict[tuple[int, str], dict[str, Any]]:
    grouped: dict[tuple[int, str], list[float]] = {}
    for record in baselines:
        if not record.get("valid"):
            continue
        key = (int(record["worktree_index"]), str(record["command"]))
        grouped.setdefault(key, []).append(float(record["cargo"]["wall_seconds"]))
    result: dict[tuple[int, str], dict[str, Any]] = {}
    for key, values in grouped.items():
        result[key] = {
            "count": len(values),
            "median_seconds": statistics.median(values),
            "min_seconds": min(values),
            "max_seconds": max(values),
            "samples_seconds": sorted(values),
        }
    return result


def execute_trial(
    trial: dict[str, Any],
    manager: WorktreeManager,
    cargo_runner: CargoRunner,
    controller: MaintenanceController,
    recorder: Recorder,
    run_id: int,
    target: Worktree,
    audit_path: str,
    calibration: dict[str, Any],
    baselines: dict[tuple[int, str], dict[str, Any]],
    deadline: float,
) -> tuple[dict[str, Any], dict[str, Any]]:
    cargo_worktree = trial["cargo_worktree"]
    source_path = os.path.join(cargo_worktree.path, "leptos", "src", "lib.rs")
    source_state_before = source_state(source_path)
    prewarm = None
    if trial["command"] == "check":
        # Warm the check path before the maintenance window; the measured
        # command itself must not contain a hidden pre-warm Cargo process.
        prewarm = manager.check_warm(cargo_worktree, cargo_runner, f"trial-{trial['trial_id']}")
    run_record = controller.run(
        run_id,
        "trial",
        target,
        trial,
        calibration,
        audit_path,
    )
    cargo = run_record.get("cargo")
    trigger = run_record.get("trigger") or {}
    maintenance_valid = bool(run_record.get("maintenance_valid"))
    maintenance_error = run_record.get("error")
    expected_fraction = float(calibration["fractions"][trial["timepoint"]])
    calibrated_total = float(calibration["total_seconds"])
    timing_band = calibration["bands"][trial["timepoint"]]
    trigger_calibrated_fraction = None
    trigger_actual_fraction = None
    spawn_calibrated_fraction = None
    fraction_delta_calibrated = None
    fraction_delta_actual = None
    spawn_within_band = None
    launch_begin = (cargo or {}).get("launch_begin_monotonic_ns")
    launch_end = (cargo or {}).get("launch_end_monotonic_ns")
    launched = run_record["launched_monotonic_ns"] / 1e9
    if trigger and calibrated_total > 0:
        trigger_calibrated_fraction = float(trigger["elapsed_seconds"]) / calibrated_total
        fraction_delta_calibrated = trigger_calibrated_fraction - expected_fraction
    spawn_fractions = None
    if launch_begin is not None and launch_end is not None and launch_begin <= launch_end and calibrated_total > 0:
        spawn_fractions = [(stamp / 1e9 - launched) / calibrated_total for stamp in (launch_begin, launch_end)]
        spawn_calibrated_fraction = spawn_fractions[0]  # Lower bound; both endpoints qualify below.
        spawn_within_band = timing_band["low"] <= spawn_fractions[0] <= spawn_fractions[1] <= timing_band["high"]
    total = run_record.get("total_seconds") or 0.0
    if trigger and total > 0:
        trigger_actual_fraction = float(trigger["elapsed_seconds"]) / total
        fraction_delta_actual = trigger_actual_fraction - expected_fraction
    cargo_ok = bool(cargo and cargo.get("ok") and not cargo.get("timed_out"))
    timing_valid = bool(cargo_ok and spawn_within_band)
    evidence = trigger.get("spawn_evidence") or {}
    category = evidence.get("category", "uncertain")
    attribution_miss = evidence.get("reason", "missing launch probe evidence")
    cargo_finish = (cargo or {}).get("finished_monotonic_ns")
    overlap = None
    overlap_pieces: list[dict[str, float]] = []
    intervals = []
    if category == "descriptor-positive" and launch_end is not None and cargo_finish is not None:
        intervals = [
            (item["start"], item["end"])
            for item in run_record.get("sampler", {}).get("raw_expected_target_intervals", [])
            if item.get("pid") == evidence["pid"] and item.get("path") == evidence["path"]
            and item.get("end") is not None
        ]
        seconds, overlap_pieces = intersect_seconds(launch_end / 1e9, cargo_finish / 1e9, intervals)
        if seconds > 0:
            overlap = seconds
        else:
            category, attribution_miss = "uncertain", "no sampled FD overlap after Cargo launch"
    elif category == "descriptor-positive":
        category, attribution_miss = "uncertain", "missing Cargo execution bounds"
    valid = timing_valid and category != "uncertain"
    failure = None
    if not valid:
        if not cargo_ok:
            failure = (
                "Cargo trial timed out"
                if cargo and cargo.get("timed_out")
                else f"Cargo trial failed rc={cargo.get('rc')}" if cargo
                else trigger.get("cargo_error") or "Cargo trial did not start"
            )
        elif spawn_within_band is None:
            failure = "missing Cargo launch bracket"
        elif not spawn_within_band:
            failure = (
                f"Cargo launch bracket outside calibrated band: {spawn_fractions} vs {timing_band}"
            )
        else:
            failure = attribution_miss
    baseline_key = (cargo_worktree.index, trial["command"])
    matched = baselines.get(baseline_key)
    baseline_median = matched["median_seconds"] if matched else None
    wall = float(cargo["wall_seconds"]) if cargo else None
    delta = (wall - baseline_median) if (wall is not None and baseline_median is not None) else None
    warning_events = cargo.get("warnings", []) if cargo else []
    warning_count = len(warning_events)
    post_warning_wait = None
    warning_bounds = None
    if warning_events and cargo_finish and overlap is not None:
        first_warning = min(item["monotonic_ns"] for item in warning_events) / 1e9
        containing = [
            (start, end) for start, end in intervals if start <= first_warning <= end
        ]
        if containing:
            end = max(end for _, end in containing)
            lower = first_warning
            upper = min(cargo_finish / 1e9, end)
            post_warning_wait = max(0.0, upper - lower)
            warning_bounds = {
                "first_warning_monotonic_ns": int(first_warning * 1e9),
                "cargo_finished_monotonic_ns": cargo_finish,
                "observed_lock_end_monotonic_ns": int(end * 1e9),
                "bounded_seconds": post_warning_wait,
            }
    if cargo_ok:
        if trial["command"] == "check":
            manager.note_check(cargo_worktree)
        else:
            manager.note_build(cargo_worktree)
    else:
        cargo_worktree.check_version = None
        cargo_worktree.build_version = None
    trial_record = {
        "schema": "ferun.maintenance-wait.trial/v1",
        "trial_id": trial["trial_id"],
        "run_id": run_id,
        "kind": "trial",
        "command": trial["command"],
        "location": trial["location"],
        "timepoint": trial["timepoint"],
        "repetition": trial["repetition"],
        "cell": trial["cell"],
        "target_index": target.index,
        "target": target.path,
        "cargo_worktree_index": cargo_worktree.index,
        "cargo_worktree": cargo_worktree.path,
        "other_choice": trial.get("other_choice"),
        "source_state_before": source_state_before,
        "source_state_after": source_state(source_path),
        "prewarm": prewarm,
        "cargo": cargo,
        "calibration": calibration,
        "run": run_record,
        "maintenance_valid": maintenance_valid,
        "sampler_ok": run_record.get("sampler_ok"),
        "maintenance_error": maintenance_error,
        "maintenance_failure_stage": run_record.get("maintenance_failure_stage"),
        "maintenance_stages": run_record.get("maintenance_stages"),
        "actual_completion": run_record.get("actual_completion"),
        "trial_start_confirmed": bool(run_record.get("trial_start_confirmed")),
        "trigger_miss": run_record.get("trigger_miss"),
        "trigger_fraction_calibrated": trigger_calibrated_fraction,
        "trigger_fraction_actual": trigger_actual_fraction,
        "spawn_fraction_calibrated": spawn_calibrated_fraction,
        "spawn_fraction_bounds_calibrated": spawn_fractions,
        "timing_band": dict(timing_band),
        "spawn_within_calibrated_band": spawn_within_band,
        "trigger_fraction_expected": expected_fraction,
        "trigger_fraction_delta_calibrated": fraction_delta_calibrated,
        "trigger_fraction_delta_actual": fraction_delta_actual,
        "timing_valid": timing_valid,
        "spawn_attribution": category,
        "attribution_miss": attribution_miss,
        "lock_observed": None if category == "uncertain" else category == "descriptor-positive",
        "proxy": category == "active-child-only",
        "active_phase": evidence.get("phase"),
        "lock_overlap_seconds": overlap,
        "lock_overlap_pieces": overlap_pieces,
        "baseline": matched,
        "baseline_median_seconds": baseline_median,
        "delta_vs_baseline_median_seconds": delta,
        "warning_count": warning_count,
        "warnings": warning_events,
        "estimated_post_warning_wait_seconds": post_warning_wait,
        "estimated_post_warning_wait_bounds": warning_bounds,
        "valid": valid,
        "failure_reason": failure,
    }
    recorder.event(
        "trial_complete",
        trial_id=trial["trial_id"],
        run_id=run_id,
        cell=trial["cell"],
        command=trial["command"],
        location=trial["location"],
        timepoint=trial["timepoint"],
        target=target.index,
        cargo_worktree=cargo_worktree.index,
        valid=valid,
        wall_seconds=wall,
        delta=delta,
        timing_valid=timing_valid,
        spawn_attribution=category,
        attribution_miss=attribution_miss,
        spawn_within_band=spawn_within_band,
        lock_overlap_seconds=overlap,
        warning_count=warning_count,
        failure_reason=failure,
    )
    recorder.record("trials.jsonl", trial_record)
    return trial_record, run_record


# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------


def phase_sampled(record: dict[str, Any], phase: str) -> bool:
    return bool(
        record.get("sampler", {}).get("stage_lifetimes", {}).get(phase, {}).get("pids")
        or record.get("maintenance_stages", {}).get(phase, {}).get("seen")
        or record.get("lock_intervals_by_phase", {}).get(phase)
    )


def summary_measure(value: Any, precision: int = 3) -> str:
    return "—" if value is None else f"{value:.{precision}f}"


def write_summary(
    paths: Paths,
    recorder: Recorder,
    state: dict[str, Any],
) -> str:
    runs = state.get("runs", [])
    baselines = state.get("baselines", [])
    trials = state.get("trials", [])
    quiet = [run for run in runs if run.get("kind") == "quiet"]
    valid_quiet = [run for run in quiet if run.get("valid")]
    valid_trials = [trial for trial in trials if trial.get("valid")]
    medians = baseline_medians(baselines)
    lines: list[str] = []
    lines.append("# Cargo maintenance wait: hosted measurement")
    lines.append("")
    lines.append(
        f"- Status: **{'complete' if state.get('complete') else 'partial'}**; "
        f"started `{state.get('started_utc')}`; elapsed "
        f"`{state.get('elapsed_seconds', 0):.1f}s`; deadline "
        f"`{state.get('deadline_seconds', 0):.0f}s`."
    )
    if state.get("reason"):
        lines.append(f"- Stop reason: {state['reason']}")
    maintenance_failures = sum(
        1 for run in runs if run.get("kind") == "quiet" and not run.get("maintenance_valid")
    )
    if maintenance_failures:
        lines.append(
            f"- Quiet maintenance failures: {maintenance_failures}; these are "
            f"excluded from the quiet probability table and are not treated as "
            f"zero-lock observations."
        )
    lines.append(
        f"- GitHub-hosted Intel macOS: `{state.get('host_ok')}`; APFS root "
        f"`{state.get('apfs_root')}`; APFS output `{state.get('apfs_out')}`; "
        f"Cargo `{state.get('cargo_version')}`; rustc host "
        f"`{state.get('rustc_host')}`; Ferun SHA-256 "
        f"`{state.get('ferun_sha256')}`."
    )
    lines.append(
        f"- Roots: `MEASURE_ROOT={paths.root}`; `MEASURE_OUT={paths.out}`; "
        f"HOME/CARGO_HOME/TMPDIR are isolated under the scratch root; install "
        f"anchor to last kickstart stayed strictly below 3600s."
    )
    lines.append(
        f"- Quiet report-eligible runs: {len(valid_quiet)} / {len(quiet)} "
        f"attempts (`{state.get('quiet_calibration_samples', '?')}` supplied "
        f"timing calibration); measured trials: {len(valid_trials)} valid / {len(trials)} "
        f"attempts; required cells = {len(COMMANDS) * len(LOCATIONS) * len(TIMEPOINTS)} "
        f"× {VALID_PER_CELL}."
    )
    install = state.get("install") or {}
    if install:
        lines.append(
            f"- Product install: service `{install.get('service_target')}`; "
            f"cold `--no-local-reuse`; `--no-slim-debuginfo` preserves the "
            f"pre-install warmed state (the optional profile edit would change "
            f"every Cargo fingerprint); installed profile "
            f"`{install.get('profile') or 'none'}`. Baselines were collected "
            f"before install as required; a post-install no-op warm (recorded in "
            f"`events.jsonl`) verifies the target is still warm."
        )
    lines.append("")
    lines.append("## Worktrees and Cargo lock layout")
    lines.append("")
    lines.append("| wt | commit | target dir | Cargo.lock sha256 initial | Cargo.lock sha256 final | initial lock files | final lock files |")
    lines.append("|---|---|---|---|---|---|---|")
    for worktree in state.get("worktrees", []):
        initial = ", ".join(
            os.path.basename(item["path"]) + ":" + str(item["size"])
            for item in worktree.get("initial_lock_files", [])
        ) or "none"
        final = ", ".join(
            os.path.basename(item["path"]) + ":" + str(item["size"])
            for item in worktree.get("final_lock_files", [])
        ) or "none"
        lines.append(
            f"| {worktree['index']} | `{worktree['head'][:12]}` | "
            f"`{worktree['target']}` | "
            f"`{(worktree.get('cargo_lock_initial_sha') or 'none')[:16]}` | "
            f"`{(worktree.get('cargo_lock_final_sha') or 'none')[:16]}` | "
            f"{initial} | {final} |"
        )
    lines.append("")
    lines.append("## Baselines (pre-install, no maintenance contention)")
    lines.append("")
    lines.append("| wt | command | n | median s | min s | max s |")
    lines.append("|---|---|---:|---:|---:|---:|")
    for worktree_index in range(WORKTREE_COUNT):
        for command in COMMANDS:
            item = medians.get((worktree_index, command))
            if not item:
                lines.append(f"| {worktree_index} | {command} | 0 | - | - | - |")
            else:
                lines.append(
                    f"| {worktree_index} | {command} | {item['count']} | "
                    f"{item['median_seconds']:.3f} | {item['min_seconds']:.3f} | "
                    f"{item['max_seconds']:.3f} |"
                )
    lines.append("")
    lines.append("## Quiet calibration and per-target probability / 3600")
    lines.append("")
    lines.append(
        "Probability averages `observed expected-target "
        "lock seconds / 3600`, i.e. the fraction of a one-hour interval during "
        "which a random instant falls in the sampled lock window. Only valid "
        "quiet runs with a sampled child for the phase enter its average; `—` "
        "means unsampled, not zero. A sampled child with no expected-target "
        "descriptor is observed zero. All-phase coverage includes unknown-phase "
        "children; proof gaps are not sampled child coverage. "
        "Residual mean is `Σd² / (2Σd)` over "
        "observed contiguous intervals, with `max(d)`; intervals still open at "
        "run end are excluded from the residual but included in the observed "
        "lock seconds."
    )
    lines.append("")
    lines.append(
        "| target | runs | total s | gc lifetime s | dedupe lifetime s | gc lock s | gc prob / 3600 | dedupe lock s | dedupe prob / 3600 | all lock s | all prob / 3600 | intervals n | residual mean s | max d s | sampled gc/dedupe/all | audit rows | dedupe audit rows |"
    )
    lines.append("|" + "---|" * 17)
    quiet_by_target: dict[int, list[dict[str, Any]]] = {}
    for record in valid_quiet:
        quiet_by_target.setdefault(int(record["target_index"]), []).append(record)
    for target_index in range(WORKTREE_COUNT):
        records = quiet_by_target.get(target_index, [])
        if not records:
            lines.append(
                f"| {target_index} | 0 |" + " — |" * 15
            )
            continue
        total = statistics.median([record.get("total_seconds") or 0.0 for record in records])
        phases = ("gc", "dedupe", "unknown")
        coverage = {phase: sum(phase_sampled(record, phase) for record in records) for phase in phases}
        all_coverage = sum(any(phase_sampled(record, phase) for phase in phases) for record in records)
        def lifetime(phase: str) -> str:
            return summary_measure(median_or_none(
                stage["observed_seconds"] for record in records
                if (stage := record.get("sampler", {}).get("stage_lifetimes", {}).get(phase, {})).get("pids")
            ))
        per_phase: dict[str, list[tuple[float, float]]] = {
            "gc": [], "dedupe": [], "unknown": []
        }
        for record in records:
            for phase in ("gc", "dedupe", "unknown"):
                for item in record.get("lock_intervals_by_phase", {}).get(phase, []):
                    per_phase[phase].append((item["start"], item["end"]))
        gc_merged = merge_intervals(per_phase["gc"], gap=0.02)
        dedupe_merged = merge_intervals(per_phase["dedupe"], gap=0.02)
        unknown_merged = merge_intervals(per_phase["unknown"], gap=0.02)
        all_merged = merge_intervals(
            gc_merged + dedupe_merged + unknown_merged, gap=0.02
        )
        gc_seconds = sum(end - start for start, end in gc_merged)
        dedupe_seconds = sum(end - start for start, end in dedupe_merged)
        all_seconds = sum(end - start for start, end in all_merged)
        closed_intervals: list[tuple[float, float]] = []
        for record in records:
            for item in record.get("sampler", {}).get("raw_expected_target_intervals", []):
                if (
                    item.get("end") is not None
                    and not item.get("closed_by_end")
                ):
                    closed_intervals.append((float(item["start"]), float(item["end"])))
        stats = interval_residual(merge_intervals(closed_intervals, gap=0.02))
        audit_rows = sum(record.get("audit_rows", 0) for record in records)
        dedupe_rows = sum(
            sum(
                count
                for key, count in record.get("audit_rows_by_command", {}).items()
                if key.startswith("dedupe:")
            )
            for record in records
        )
        def lock_cells(seconds: float, sampled: int) -> str:
            return f"{seconds:.3f} | {seconds / (3600 * sampled):.6f}" if sampled else "— | —"
        lines.append(
            f"| {target_index} | {len(records)} | {total:.3f} | {lifetime('gc')} | {lifetime('dedupe')} | "
            f"{lock_cells(gc_seconds, coverage['gc'])} | {lock_cells(dedupe_seconds, coverage['dedupe'])} | "
            f"{lock_cells(all_seconds, all_coverage)} | {stats['count'] if all_coverage else '—'} | "
            f"{summary_measure(stats['residual_mean_seconds'])} | {summary_measure(stats['max_seconds'])} | "
            f"{coverage['gc']}/{coverage['dedupe']}/{all_coverage} | "
            f"{audit_rows} | {dedupe_rows} |"
        )
    lines.append("")
    lines.append("## Measurement matrix")
    lines.append("")
    lines.append(
        "Wall times, baseline deltas, and warnings include all successful in-band Cargo runs, "
        "even if attribution is uncertain. FD overlap uses descriptor-positive trials only."
    )
    lines.append("")
    lines.append(
        "| command | location | timepoint | valid/attempts | valid FD / active-child proxy | timing valid | timing misses | in-band attribution misses | median wall s | baseline median s | delta s | median FD overlap s | warnings | maintenance failures | failures |"
    )
    lines.append("|" + "---|" * 15)
    grouped_attempts: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for trial in trials:
        key = (trial["command"], trial["location"], trial["timepoint"])
        grouped_attempts.setdefault(key, []).append(trial)
    for command in COMMANDS:
        for location in LOCATIONS:
            for timepoint in TIMEPOINTS:
                key = (command, location, timepoint)
                records = grouped_attempts.get(key, [])
                valid = [record for record in records if record.get("valid")]
                timed = [record for record in records if record.get("timing_valid")]
                positive = [record for record in valid if record.get("spawn_attribution") == "descriptor-positive"]
                walls = [
                    float(record["cargo"]["wall_seconds"])
                    for record in timed
                    if record.get("cargo")
                ]
                deltas = [
                    float(record["delta_vs_baseline_median_seconds"])
                    for record in timed
                    if record.get("delta_vs_baseline_median_seconds") is not None
                ]
                overlaps = [
                    float(record["lock_overlap_seconds"])
                    for record in positive
                    if record.get("lock_overlap_seconds") is not None
                ]
                warnings = sum(int(record.get("warning_count") or 0) for record in timed)
                cell_maintenance_failures = sum(
                    1 for record in records if record.get("maintenance_valid") is False
                )
                timing_misses = sum(
                    1
                    for record in records
                    if "timing_valid" in record and record.get("spawn_within_calibrated_band") is not True
                )
                attribution_misses = sum(record.get("spawn_attribution") == "uncertain" for record in timed)
                failures = [record.get("failure_reason") for record in records if not record.get("valid")]
                failure_text = "; ".join(
                    str(item).replace("\n", " ").replace("|", "/")
                    for item in failures[:3]
                    if item
                )
                if len(failures) > 3:
                    failure_text += f"; +{len(failures) - 3} more"
                baseline_values = [
                    record.get("baseline_median_seconds")
                    for record in timed
                    if record.get("baseline_median_seconds") is not None
                ]
                lines.append(
                    f"| {command} | {location} | {timepoint} | {len(valid)}/{len(records)} | "
                    f"{len(positive)} / {len(valid) - len(positive)} | {len(timed)} | "
                    f"{timing_misses} | {attribution_misses} | "
                    f"{'%.3f' % median_or_none(walls) if walls else '-'} | "
                    f"{'%.3f' % median_or_none(baseline_values) if baseline_values else '-'} | "
                    f"{'%+.3f' % median_or_none(deltas) if deltas else '-'} | "
                    f"{summary_measure(median_or_none(overlaps), 4)} | "
                    f"{warnings} | {cell_maintenance_failures} | {failure_text or '-'} |"
                )
    lines.append("")
    lines.append("## Lock windows by target and phase (all runs)")
    lines.append("")
    lines.append("| target | phase | closed intervals | observable | lock s | uncertain s | residual mean s | max d s | sampled runs / attempts |")
    lines.append("|" + "---|" * 9)
    all_by_target_phase: dict[tuple[int, str], list[tuple[float, float]]] = {}
    closed_by_target_phase: dict[tuple[int, str], list[tuple[float, float]]] = {}
    seen_by_target_phase: Counter[tuple[int, str]] = Counter()
    uncertainty_by_target_phase: dict[tuple[int, str], float] = {}
    run_count_by_target: dict[int, int] = {}
    for record in runs:
        target_key = int(record["target_index"])
        run_count_by_target[target_key] = run_count_by_target.get(target_key, 0) + 1
        for phase in ("gc", "dedupe", "unknown"):
            key = (target_key, phase)
            seen_by_target_phase[key] += phase_sampled(record, phase)
            for item in record.get("lock_intervals_by_phase", {}).get(phase, []):
                all_by_target_phase.setdefault(key, []).append((item["start"], item["end"]))
        for item in record.get("sampler", {}).get("raw_expected_target_intervals", []):
            phase = str(item.get("phase") or "unknown")
            if phase not in ("gc", "dedupe", "unknown"):
                continue
            if item.get("end") is not None and not item.get("closed_by_end"):
                closed_by_target_phase.setdefault((target_key, phase), []).append(
                    (float(item["start"]), float(item["end"]))
                )
            uncertainty_by_target_phase[(target_key, phase)] = (
                uncertainty_by_target_phase.get((target_key, phase), 0.0)
                + float(item.get("uncertainty_seconds") or 0.0)
            )
    for target_index in range(WORKTREE_COUNT):
        for phase in ("gc", "dedupe", "unknown"):
            if target_index not in run_count_by_target:
                lines.append(
                    f"| {target_index} | {phase} | — | no run | — | — | — | — | 0/0 |"
                )
                continue
            merged = merge_intervals(all_by_target_phase.get((target_index, phase), []), gap=0.02)
            stats = interval_residual(
                merge_intervals(
                    closed_by_target_phase.get((target_index, phase), []), gap=0.02
                )
            )
            sampled = seen_by_target_phase[(target_index, phase)]
            observable_label = ("yes" if merged else "zero observable" if sampled else "unsampled")
            lines.append(
                f"| {target_index} | {phase} | {stats['count'] if sampled else '—'} | "
                f"{observable_label} | {summary_measure(sum(end - start for start, end in merged) if sampled else None)} | "
                f"{summary_measure(uncertainty_by_target_phase.get((target_index, phase), 0.0) if sampled else None)} | "
                f"{summary_measure(stats['residual_mean_seconds'])} | {summary_measure(stats['max_seconds'])} | "
                f"{sampled}/{run_count_by_target[target_index]} |"
            )
    lines.append("")
    lines.append("## Maintenance completion, stages, and proof gaps")
    lines.append("")
    lines.append(
        "A maintenance failure does not erase a confirmed Cargo start: valid "
        "Cargo timings are counted independently. The GC and dedupe stage "
        "lifetimes are sampled child-process lifetimes; empty probe snapshots "
        "between children are retained as proof gaps rather than parent exit."
    )
    lines.append("")
    lines.append(
        "| run | kind | target | pid | maintenance valid | process exit | envelope | failure stage | error | gc seen | gc full | gc s | gc locks | dedupe seen | dedupe full | dedupe s | dedupe locks | proof gap s | total s |"
    )
    lines.append("|" + "---|" * 19)
    for record in runs:
        stages = record.get("maintenance_stages") or {}
        gc_stage = stages.get("gc") or {}
        dedupe_stage = stages.get("dedupe") or {}
        actual = record.get("actual_completion") or {}
        error_text = str(record.get("error") or record.get("outcome_evidence_reason") or "").replace("\n", " ").replace("|", "/")
        if len(error_text) > 120:
            error_text = error_text[:117] + "..."
        lines.append(
            f"| {record.get('run_id')} | {record.get('kind')} | "
            f"{record.get('target_index')} | {record.get('pid')} | "
            f"{record.get('maintenance_valid')} | "
            f"{actual.get('process_exit_observed')} | {actual.get('envelope_valid')} | "
            f"{record.get('maintenance_failure_stage')} | "
            f"{error_text or '-'} | "
            f"{'seen' if gc_stage.get('seen') else 'missing'} | "
            f"{gc_stage.get('full_stage') if gc_stage.get('seen') else '—'} | "
            f"{summary_measure(gc_stage.get('lifetime_seconds') if gc_stage.get('seen') else None)} | "
            f"{gc_stage.get('lock_observable') if gc_stage.get('seen') else '—'} | "
            f"{'seen' if dedupe_stage.get('seen') else 'missing'} | "
            f"{dedupe_stage.get('full_stage') if dedupe_stage.get('seen') else '—'} | "
            f"{summary_measure(dedupe_stage.get('lifetime_seconds') if dedupe_stage.get('seen') else None)} | "
            f"{dedupe_stage.get('lock_observable') if dedupe_stage.get('seen') else '—'} | "
            f"{summary_measure(record.get('sampler', {}).get('proof_gap_seconds'))} | "
            f"{summary_measure(record.get('total_seconds'))} |"
        )
    lines.append("")
    lines.append("## Cargo warning and completion evidence")
    lines.append("")
    cargo_trials = [trial for trial in trials if trial.get("cargo")]
    warning_trials = [trial for trial in cargo_trials if trial.get("warning_count")]
    lines.append(
        f"- Cargo attempts with a `Blocking waiting for file lock` line: "
        f"{len(warning_trials)}/{len(cargo_trials)}."
    )
    for trial in warning_trials:
        lines.append(
            f"- trial {trial['trial_id']} ({trial['command']}/{trial['location']}/"
            f"{trial['timepoint']}): {trial['warning_count']} warning line(s); "
            f"wall {trial['cargo']['wall_seconds']:.3f}s; overlap "
            f"{summary_measure(trial['lock_overlap_seconds'], 4)}; estimated post-warning wait "
            f"{summary_measure(trial['estimated_post_warning_wait_seconds'])} s; "
            f"attribution {trial['spawn_attribution']}"
        )
    lines.append(
        "- Open Cargo lock descriptors are a **sampled proxy**, not direct proof "
        "of a held `flock`. A very short failed acquisition can appear as one "
        "descriptor sample; operation outcomes and audit rows are the "
        "corroboration. Zero observable dedupe lock windows are retained "
        "explicitly (Cargo 1.100.1 may open none before refusing dedupe)."
    )
    lines.append("")
    lines.append("## Failures and caveats")
    lines.append("")
    failures = [trial for trial in trials if not trial.get("valid")]
    if failures:
        for trial in failures[:20]:
            lines.append(
                f"- trial {trial['trial_id']} ({trial['command']}/{trial['location']}/"
                f"{trial['timepoint']}): {trial.get('failure_reason')}"
            )
        if len(failures) > 20:
            lines.append(f"- ... {len(failures) - 20} additional failed/missed samples in JSONL.")
    else:
        lines.append("- No failed measured trial records.")
    if state.get("fatal"):
        lines.append(f"- Fatal: {state['fatal']}")
    lines.append(
        "- The measurement never passes GitHub/runner environment variables into "
        "launchd: the product plist was verified to contain only its allowlisted "
        "HOME/CARGO_HOME/TMPDIR/PATH/RUSTC/RUSTDOC values. No launchctl status "
        "query, launchctl text, or full environment was retained."
    )
    lines.append(
        "- Cargo stdout/stderr are kept as separate explicit logs; warning "
        "timestamps are line-arrival monotonic times, not Cargo-internal times."
    )
    lines.append("")
    command_log = state.get("commands", [])
    if command_log:
        lines.append("## Commands")
        lines.append("")
        for command in command_log[-80:]:
            lines.append(
                f"- `{command.get('label')}` rc=`{command.get('rc')}` "
                f"wall=`{command.get('wall_seconds')}`"
            )
    summary_path = os.path.join(paths.out, "summary.md")
    atomic_write(summary_path, ("\n".join(lines) + "\n").encode("utf-8"), 0o644)
    recorder.event("summary_written", path=summary_path, lines=len(lines), complete=state.get("complete"))
    return summary_path


# ---------------------------------------------------------------------------
# Main experiment
# ---------------------------------------------------------------------------


def measurement_cells() -> list[tuple[str, str, str]]:
    return [
        (timepoint, command, location)
        for timepoint in TIMEPOINTS
        for command in COMMANDS
        for location in LOCATIONS
    ]


def rotated_schedule() -> list[tuple[str, str, str]]:
    cells = measurement_cells()
    schedule: list[tuple[str, str, str]] = []
    for repetition in range(VALID_PER_CELL):
        offset = (repetition * 7) % len(cells)
        order = cells[offset:] + cells[:offset]
        schedule.extend(order)
    return schedule


def run_self_test() -> int:
    failures: list[str] = []
    checks = 0

    def check(condition: bool, message: str) -> None:
        nonlocal checks
        checks += 1
        if not condition:
            failures.append(message)

    # JSON completeness.  Malformed or trailing input must fail closed and the
    # error must quote the actual observed bytes so a hosted failure is
    # diagnosable from the run log alone.  Truncated (still growing) output is
    # not an error and must keep returning None.
    check(parse_maybe_complete("") is None, "empty JSON is incomplete")
    check(parse_maybe_complete('{"a":1}') == {"a": 1}, "complete JSON parses")
    check(parse_maybe_complete('{"a":1') is None, "truncated JSON is incomplete")
    try:
        parse_maybe_complete('{"a":1} {"b":2}')
        check(False, "two JSON values must fail")
    except MeasureError as error:
        check(
            '{"a":1} {"b":2}' in str(error),
            f"appended JSON error must quote observed input: {error}",
        )
    try:
        parse_maybe_complete('{"a":}')
        check(False, "malformed complete JSON must fail")
    except MeasureError as error:
        check(
            '{"a":}' in str(error),
            f"malformed JSON error must quote observed input: {error}",
        )
    try:
        parse_one_json('{"a":1} {"b":2}')
        check(False, "parse_one_json trailing value must fail")
    except MeasureError as error:
        check(
            '{"a":1} {"b":2}' in str(error),
            f"parse_one_json error must quote observed input: {error}",
        )
    # A malformed final object must fail closed with the observed bytes, not a
    # raw JSONDecodeError.  Synthetic malformed-only example: no captured raw
    # evidence is implied.
    try:
        parse_one_json('{"a":}')
        check(False, "parse_one_json malformed value must fail")
    except MeasureError as error:
        check(
            '{"a":}' in str(error),
            f"parse_one_json malformed error must quote observed input: {error}",
        )
    # Final-after-append: a cached valid envelope must not survive bytes
    # appended before exit, and the owned final stream must still be persisted
    # before validation rejects it.
    with tempfile.TemporaryDirectory() as raw_dir:
        final_path = os.path.join(raw_dir, "run-000.stdout.log")
        mixed = b'{"schema":"ferun.maintenance/v1"}\n{"late":}'
        final_envelope, final_error = finalize_stdout_snapshot(final_path, mixed)
        check(final_envelope is None, "final stdout with appended garbage is rejected")
        check(
            final_error is not None and '"late":}' in final_error,
            f"final reject must quote the appended tail: {final_error}",
        )
        with open(final_path, "rb") as handle:
            persisted = handle.read()
        check(
            persisted == mixed,
            f"final owned stdout must be persisted before validation: {persisted!r}",
        )
        truncated_envelope, truncated_error = finalize_stdout_snapshot(
            final_path, b'{"schema":"ferun.maintenance/v1"'
        )
        check(
            truncated_envelope is None and truncated_error is not None,
            f"truncated final stdout must fail closed: {truncated_error}",
        )
        valid_envelope, valid_error = finalize_stdout_snapshot(
            final_path, b'{"ok":true}'
        )
        check(
            valid_envelope == {"ok": True} and valid_error is None,
            f"complete final stdout parses: {valid_envelope!r} {valid_error!r}",
        )

    # Review-fix targeted checks.
    df_device, df_mount = parse_df_device_output(
        "Filesystem 512-blocks Used Available Capacity Mounted on\n"
        "/dev/disk3s5 1000 10 990 1% /Users\n",
        "/Users/runner/work",
    )
    check(df_device == "/dev/disk3s5" and df_mount == "/Users", "df -P directory device")
    add_argv = git_worktree_add_argv("/scratch/leptos/repo.git", "/scratch/wt-0", "abc")
    check(add_argv[0] == "--git-dir=/scratch/leptos/repo.git", "worktree add uses --git-dir")
    bands = timing_bands({"early": 0.02, "middle": 0.06, "late": 0.088})
    check(bands["early"]["high"] <= bands["middle"]["low"], "early/middle bands do not overlap")
    check(bands["middle"]["high"] <= bands["late"]["low"], "middle/late bands do not overlap")
    check(
        sum(1 for band in bands.values() if band["low"] <= 0.09 <= band["high"]) == 1,
        "0.09 qualifies only one band",
    )
    zero_points = lock_fractions(10.0, 11.0, [])
    check(zero_points["zero_observable"] is True, "complete no-descriptor sample is zero observable")
    try:
        make_calibration(
            0,
            {
                "launched_monotonic_ns": 10_000_000_000,
                "completion_monotonic_ns": 11_000_000_000,
                "lock_intervals_by_phase": {"gc": []},
                "lock_intervals_all": [],
            },
            "zero",
        )
        check(False, "zero-observable sample is not calibration eligible")
    except MeasureError:
        check(True, "zero-observable sample is not calibration eligible")
    sidecar_path = "/tmp/audit.maintenance.jsonl"
    no_op = {"status": "applied", "complete": True,
             "totals": {"evicted": {"items": 0}, "failed": {"items": 0}}}
    target_report = {"worktree": "/tmp/wt", "target": "/tmp/wt/target", "gc": no_op, "dedupe": no_op,
                     "outcomes": [{"operation": phase, "outcome": "executed"} for phase in ("gc", "dedupe")]}
    check(outcome_audit_evidence(target_report, True, [], [], sidecar_path)[0],
          "proven no-op accepts existing empty audit")
    check(not outcome_audit_evidence(target_report, False, [], [], sidecar_path)[0],
          "executed no-op still requires the audit file")
    target_report["gc"] = {"status": "applied", "complete": True}
    check(not outcome_audit_evidence(target_report, True, [], [], sidecar_path)[0],
          "empty audit without reported no-op evidence is not sufficient")
    item = {"action": "evict-modern-unit", "status": "evicted", "path": "/tmp/wt/target/unit"}
    target_report["gc"] = dict(no_op, totals={"evicted": {"items": 1}, "failed": {"items": 0}}, items=[item])
    audit_row = dict(item, schema=REPORT_SCHEMA, command="gc", action="evict-unit", status="ok")
    for audit_rows, expected in (([audit_row], True), ([], False), ([dict(audit_row, path="wrong")], False)):
        observed, reason = outcome_audit_evidence(target_report, True, audit_rows, [], sidecar_path)
        check(observed == expected, f"executed change for {audit_rows!r}: {observed}, {reason}; expected {expected}")
    refused = dict(operation="dedupe", outcome="refused-no-change", evidence_path=sidecar_path,
                   refusal={"reason": "report-only-modern-layout"}, zero_change={"equal": True})
    target_report["outcomes"][1] = refused
    sidecar_row = dict(schema=EVIDENCE_SCHEMA, schema_version=1, kind=refused["outcome"], operation="dedupe",
                       worktree=target_report["worktree"], target=target_report["target"],
                       refusal=refused["refusal"], zero_change=refused["zero_change"])
    for sidecar_rows, expected in (([sidecar_row], True), ([dict(sidecar_row, target="wrong")], False), ([], False)):
        observed, reason = outcome_audit_evidence(target_report, True, [audit_row], sidecar_rows, sidecar_path)
        check(observed == expected, f"refusal for {sidecar_rows!r}: {observed}, {reason}; expected {expected}")
    refused["evidence_path"] = sidecar_path + ".wrong"
    check(not outcome_audit_evidence(target_report, True, [audit_row], [sidecar_row], sidecar_path)[0],
          "refused outcome rejects wrong sidecar path")

    # Interval merging and residual formula.
    merged = merge_intervals([(1, 3), (5, 8), (9, 10)], gap=0.0)
    check(merged == [(1, 3), (5, 8), (9, 10)], f"merge_intervals: {merged!r}")
    stats = interval_residual(merged)
    check(stats["count"] == 3, "interval count")
    check(abs(stats["max_seconds"] - 3.0) < 1e-9, "max interval")
    check(
        abs(stats["residual_mean_seconds"] - ((4 + 9 + 1) / (2 * 6))) < 1e-9,
        f"residual mean: {stats}",
    )
    merged_gap = merge_intervals([(1, 3), (3.5, 5)], gap=1.0)
    check(merged_gap == [(1, 5)], f"merge gap: {merged_gap!r}")
    overlap, pieces = intersect_seconds(2, 6, [(1, 3), (5, 10)])
    check(abs(overlap - 2.0) < 1e-9, f"overlap: {overlap}")
    check(len(pieces) == 2, "overlap pieces")

    # Calibration fractions.
    launched = 100.0
    completion = 110.0
    points = lock_fractions(launched, completion, [(101, 103), (105, 108)])
    check(abs(points["total_seconds"] - 10.0) < 1e-9, "calibration total")
    check(abs(points["first_fraction"] - 0.1) < 1e-9, "calibration first")
    check(abs(points["last_fraction"] - 0.8) < 1e-9, f"calibration last {points}")
    check(abs(points["middle_fraction"] - 0.45) < 1e-9, "calibration middle")
    check(points["lock_seconds"] == 5.0, "calibration lock seconds")

    # Environment scrubbing.
    base = {
        "CI": "true",
        "CARGO_INCREMENTAL": "1",
        "CARGO_PROFILE_DEV_INCREMENTAL": "false",
        "CARGO_PROFILE_RELEASE_DEBUG": "1",
        "RUSTC_BOOTSTRAP": "1",
        "RUSTFLAGS": "-C opt-level=0",
        "CARGO_TARGET_DIR": "/tmp/target",
        "CARGO_TARGET_X86_64_APPLE_DARWIN_LINKER": "/tmp/linker",
        "RUSTC_WRAPPER": "sccache",
        "GITHUB_TOKEN": "secret",
        "KEEP": "yes",
    }
    toolchain = Toolchain(
        cargo="/bin/cargo",
        rustc="/bin/rustc",
        rustdoc="/bin/rustdoc",
        cargo_version="cargo 1.100.1 (x)",
        rustc_version="rustc 1.100.1 (x)",
        host=HOST_TARGET,
        ferun="/bin/ferun",
        ferun_sha256="0" * 64,
    )
    paths = Paths(
        root="/tmp/root", out="/tmp/out", home="/tmp/root/home",
        cargo_home="/tmp/root/home/.cargo", tmp="/tmp/root/home/tmp",
        git_root="/tmp/root/leptos", git_dir="/tmp/root/leptos/repo.git",
        maintenance="/tmp/root/maintenance", audits="/tmp/root/maintenance/audits",
        probe="/tmp/root/probe", inputs="/tmp/root/maintenance/inputs.json",
        raw="/tmp/out/raw",
    )
    recorder = Recorder(tempfile.mkdtemp(prefix="mw-selftest-"))
    env = build_measured_env(base, paths, toolchain, recorder)
    check("CI" not in env and "CARGO_INCREMENTAL" not in env, "CI/incremental removed")
    check("CARGO_PROFILE_DEV_INCREMENTAL" not in env, "profile incremental removed")
    check("CARGO_PROFILE_RELEASE_DEBUG" not in env, "profile keys removed")
    check("RUSTFLAGS" not in env, "rustflags removed")
    check("CARGO_TARGET_DIR" not in env, "target dir removed")
    check(
        "CARGO_TARGET_X86_64_APPLE_DARWIN_LINKER" not in env,
        "target-specific override removed",
    )
    check("RUSTC_WRAPPER" not in env, "wrapper removed")
    check("GITHUB_TOKEN" not in env, "github token removed")
    check(env.get("KEEP") == "yes", "unrelated environment kept")
    check(env.get("CARGO_TERM_COLOR") == "never", "color disabled")
    recorder.close()

    # Inert controller replay: drive only the clock and writer, not launchd.
    from unittest.mock import Mock, patch

    for scenario, expected_valid, expected_timeout in (
        ("late-append", False, True),
        ("completed", True, False),
        ("completed-with-tail", False, False),
        ("still-live", False, True),
    ):
        with tempfile.TemporaryDirectory(prefix="mw-selftest-stdout-") as root:
            fixture_paths = dataclasses.replace(paths, inputs=root + "/inputs.json", raw=root)
            stdout, stderr, audit = (root + suffix for suffix in ("/stdout", "/stderr", "/audit.jsonl"))
            install = InstallInfo("unused", "unused", "unused", stdout, stderr, "unused",
                                  "unused", None, fixture_paths.inputs, toolchain.ferun,
                                  "unused", 0, 0.0)
            fixture = Worktree(0, root, root + "/target", "unused")
            target_row = {"worktree": root, "target": fixture.target, "outcomes": [
                {"operation": op, "outcome": "executed"} for op in ("gc", "dedupe")
            ]}
            for op in ("gc", "dedupe"):
                target_row[op] = dict(no_op, schema="ferun.report/v1", command=op,
                                      mode="apply", audit_path=audit)
            prefix = json.dumps({"schema": MAINTENANCE_SCHEMA, "targets": [target_row]}).encode() + b"\n"
            tail = b'{"late":}'
            atomic_write(stdout, b"pre-kickstart bytes\n")
            atomic_write(stderr, b"")
            now = 0.0
            running = True
            deadline = 0.025 if expected_timeout else 0.5

            def append(data: bytes) -> None:
                with open(stdout, "ab") as log:
                    log.write(data)

            def kickstart() -> tuple[int, dict[str, Any]]:
                append(prefix)
                atomic_write(audit, b"")
                return 7, {}

            def kill(pid: int, signum: int) -> None:
                assert (pid, signum) == (7, 0)
                if not running:
                    raise ProcessLookupError

            def state(pid: int) -> Optional[dict[str, Any]]:
                assert pid == 7
                argv = f"{toolchain.ferun} maintain --inputs {fixture_paths.inputs}"
                return {"pid": pid, "state": "S", "running": True, "command": argv} if running else None

            def sleep(seconds: float) -> None:
                nonlocal now, running
                now += seconds
                if scenario.startswith("completed") and running:
                    if scenario == "completed-with-tail":
                        append(tail)
                    running = False

            original_read = read_nofollow

            def read(path: str) -> bytes:
                nonlocal running
                snapshot = original_read(path)
                if path == stdout and scenario == "late-append" and now >= deadline and running:
                    append(tail)
                    running = False
                return snapshot

            recorder = Recorder(root)
            controller = MaintenanceController(fixture_paths, {}, recorder, None, None,
                                               toolchain, deadline, install, 0.05)
            sampler = Mock()
            sampler.summary.return_value = dict(
                snapshot_count=0, sampling_intervals_seconds=[], snapshot_duration_seconds=[],
                parent_seen=True, parent_gone_monotonic_ns=None, errors=[],
                expected_target_lock_intervals={"by_phase": {}}, stage_lifetimes={},
            )
            with patch.object(controller, "_ensure_idle", return_value=[]), \
                 patch.object(controller, "_kickstart", kickstart), \
                 patch.object(os, "kill", kill), \
                 patch.multiple(time, monotonic=lambda: now, monotonic_ns=lambda: int(now * 1e9), sleep=sleep), \
                 patch.multiple(sys.modules[__name__], process_state=state, read_nofollow=read,
                                ProbeSampler=Mock(return_value=sampler),
                                run_simple=Mock(side_effect=AssertionError("unexpected real command"))):
                record = controller.run(1, "quiet", fixture, None, None, audit)
            recorder.close()
            check(record["valid"] is expected_valid,
                  f"{scenario}: quiet validity {record['valid']!r}, expected {expected_valid!r}; {record['error']}")
            check(record["maintenance_timed_out"] is expected_timeout,
                  f"{scenario}: timeout {record['maintenance_timed_out']!r}, expected {expected_timeout!r}")
            expected_raw = prefix + (tail if scenario == "completed-with-tail" else b"")
            persisted = read_nofollow(record["stdout_path"])
            check(persisted == expected_raw and record["envelope_sha256"] == sha256_bytes(expected_raw),
                  f"{scenario}: persisted {persisted!r}, expected {expected_raw!r} and matching digest")
            if scenario == "late-append":
                check(
                    record["command_matches_receipt"] is True and read_nofollow(stdout).endswith(tail)
                    and record["actual_completion"]["process_exit_observed"],
                    "race fixture must prove ownership, append after the partial read, and subsequently observe exit",
                )
            elif scenario == "completed-with-tail":
                check('"late":}' in (record["error"] or ""),
                      f"malformed final stdout must quote the observed tail: {record['error']!r}")
            if expected_timeout:
                check(record["envelope"] is None and not record["envelope_valid"],
                      f"{scenario}: a partial read must not supply an envelope")

    # Source state toggling is reversible and idempotent.
    with tempfile.TemporaryDirectory(prefix="mw-selftest-src-") as root:
        source = os.path.join(root, "lib.rs")
        with open(source, "w", encoding="utf-8") as stream:
            stream.write("pub fn upstream() -> u32 { 1 }\n")
        first = apply_source_state(source, 0)
        check(first["changed"], "first source edit changes file")
        second = apply_source_state(source, 0)
        check(not second["changed"], "same source state is idempotent")
        check(source_state(source) == 0, "source state reads 0")
        third = apply_source_state(source, 1)
        check(third["changed"] and source_state(source) == 1, "source state toggles to 1")
        text = open(source, encoding="utf-8").read()
        check(text.startswith("pub fn upstream()"), "upstream bytes preserved")
        check(text.count(SOURCE_BEGIN) == 1, "one source block")

    # Matrix schedule.
    schedule = rotated_schedule()
    check(len(schedule) == len(measurement_cells()) * VALID_PER_CELL, "schedule size")
    counts: dict[tuple[str, str, str], int] = {}
    for cell in schedule:
        counts[cell] = counts.get(cell, 0) + 1
    check(all(value == VALID_PER_CELL for value in counts.values()), "each cell repeated 3 times")
    check(len(counts) == 12, "12 matrix cells")

    # launchd xpcproxy is a bounded pre-exec transition, not a receipt mismatch.
    expected_argv = ["/opt/ferun", "maintain", "--inputs", "/tmp/root/maintenance/inputs.json"]
    label = "io.github.ferun.maintenance." + "0" * 32
    check(
        classify_maintenance_command(" ".join(expected_argv), expected_argv, label) == "receipt",
        "exact receipt argv classifies as receipt",
    )
    check(
        classify_maintenance_command(f"xpcproxy {label}", expected_argv, label) == "xpcproxy",
        "exact launchd xpcproxy label classifies as transitional",
    )
    check(
        classify_maintenance_command("maintain", expected_argv, label) == "unknown",
        "bare maintain substring is not receipt evidence",
    )
    check(
        classify_maintenance_command(f"xpcproxy {label} extra", expected_argv, label) == "unknown",
        "xpcproxy with extra arguments is not the launchd transition",
    )
    observed = [
        {"pid": 7, "state": "S", "command": f"xpcproxy {label}", "running": True},
        {"pid": 7, "state": "U", "command": " ".join(expected_argv), "running": True},
    ]
    evidence = await_maintenance_exec(
        7, expected_argv, label, 1.0,
        state_reader=lambda _pid: observed.pop(0) if observed else None,
        clock=lambda: 0.0, sleeper=lambda _seconds: None,
    )
    check(
        evidence["status"] == "receipt" and evidence["kinds"] == ["xpcproxy", "receipt"],
        f"xpcproxy execs into receipt argv: {evidence}",
    )
    fake_now = [0.0]

    def advance_clock() -> float:
        fake_now[0] += 0.1
        return fake_now[0]

    stuck = await_maintenance_exec(
        7, expected_argv, label, 0.5,
        state_reader=lambda _pid: {"pid": 7, "command": f"xpcproxy {label}", "running": True},
        clock=advance_clock, sleeper=lambda _seconds: None,
    )
    check(
        stuck["status"] == "xpcproxy" and 0.5 <= stuck["waited_seconds"] < 0.7,
        f"bounded xpcproxy wait keeps uncertainty: {stuck}",
    )

    # Lock path matching and warnings.
    check(
        lock_path_under_target("/a/target/debug/.cargo-lock", "/a/target"),
        "lock path under target",
    )
    check(
        not lock_path_under_target("/a/other/debug/.cargo-lock", "/a/target"),
        "foreign lock path rejected",
    )
    check(warning_text("Blocking waiting for file lock on build directory"), "warning text")
    check(not warning_text("Compiling leptos"), "non-warning text")

    # Reproduce the false FD-positive: the trigger sample predates Cargo,
    # with no descriptor interval overlapping the actual launch.
    with tempfile.TemporaryDirectory(prefix="mw-selftest-trial-") as root:
        fixture = Worktree(0, root, os.path.join(root, "target"), "fake")
        fd = os.path.join(fixture.target, "debug", ".cargo-lock")
        cargo = {"ok": True, "wall_seconds": 0.12, "warnings": [], "stderr_path": "cargo.stderr",
                 "launch_begin_monotonic_ns": 11_000_000_000,
                 "launch_end_monotonic_ns": 11_004_000_000,
                 "finished_monotonic_ns": 11_120_000_000}
        run = {
            "launched_monotonic_ns": 10_000_000_000, "total_seconds": 2.0,
            "cargo_started_monotonic_ns": 11_000_000_000,
            "cargo_finished_monotonic_ns": 11_120_000_000,
            "trial_start_confirmed": True, "cargo": cargo,
            "trigger": {"elapsed_seconds": 0.998, "lock_observed": True,
                        "spawn_previous_sample_seconds": 10.997, "spawn_next_sample_seconds": 11.005},
            "lock_intervals_by_phase": {"gc": [{"start": 10.990, "end": 10.999}]},
        }
        previous = {"start": 10.997, "end": 10.999, "entries": [(42, "gc", [fd])], "errors": []}
        following = {"start": 11.005, "end": 11.006, "entries": [], "errors": []}
        samples = [previous, following]

        class SyntheticTrial:
            def run(self, *_args: Any) -> dict[str, Any]:
                run["trigger"]["spawn_evidence"] = spawn_evidence(samples, cargo, fixture.target, 0.05)
                return run

            def check_warm(self, *_args: Any) -> None:
                pass

            def note_check(self, _worktree: Worktree) -> None:
                pass

        trial = {"trial_id": 1, "command": "check", "location": "same", "timepoint": "middle",
                 "cell": "middle/check/same", "repetition": 0, "cargo_worktree": fixture}
        calibration = {"total_seconds": 2.0, "fractions": {"middle": 0.50},
                       "bands": {"middle": {"low": 0.48, "high": 0.52}}}
        synthetic = SyntheticTrial()
        recorder = Recorder(root)

        def measure_trial() -> dict[str, Any]:
            return execute_trial(trial, synthetic, None, synthetic, recorder,
                                 1, fixture, "unused", calibration, {}, 12.0)[0]

        result = measure_trial()
        check(not result["valid"] and result["lock_observed"] is None and result["lock_overlap_seconds"] is None,
              "pre-launch FD evidence and zero overlap do not qualify as FD-positive")
        check(result.get("timing_valid") and result.get("cargo", {}).get("stderr_path") == "cargo.stderr",
              "uncertain attribution retains in-band Cargo timing and its stderr")
        following["entries"] = [(42, "gc", [fd])]
        run["sampler"] = {"raw_expected_target_intervals": [{"pid": 42, "path": fd, "start": 10.998, "end": 11.01}]}
        measured = measure_trial()
        check(measured["valid"] and measured["spawn_attribution"] == "descriptor-positive"
              and abs(measured["lock_overlap_seconds"] - 0.006) < 1e-9, "same PID/path brackets launch with overlap")
        following["entries"] = [(43, "gc", [fd])]
        check(measure_trial()["spawn_attribution"] == "uncertain", "same path on different children does not qualify")
        following["entries"] = [(42, "gc", [os.path.join(fixture.target, ".cargo-build-lock")])]
        check(measure_trial()["spawn_attribution"] == "uncertain", "same child with changed path does not qualify")
        previous["entries"] = following["entries"] = [(42, "unknown", [])]
        measured = measure_trial()
        check(measured["valid"] and measured["proxy"] and measured["lock_overlap_seconds"] is None
              and measured["active_phase"] == "unknown", "active-child-only is a distinct proxy, retaining unknown phase")
        samples.pop()
        check(measure_trial()["spawn_attribution"] == "uncertain", "missing after sample is not a proxy")
        cargo["launch_end_monotonic_ns"] = 11_050_000_000
        check(measure_trial()["spawn_within_calibrated_band"] is False, "both Popen bracket ends must fit the band")
        del cargo["launch_end_monotonic_ns"]
        check(measure_trial()["spawn_within_calibrated_band"] is None, "legacy start stamp is not a Popen bracket")
        quiet = {"run_id": 2, "kind": "quiet", "target_index": 0, "valid": True,
                 "total_seconds": 2.0, "maintenance_stages": {"gc": {"seen": True, "lifetime_seconds": 0.0}},
                 "sampler": {"stage_lifetimes": {"gc": {"pids": [42], "observed_seconds": 0.0}}}}
        missing = dict(quiet, run_id=3, target_index=1, maintenance_stages={}, sampler={"snapshot_count": 4})
        summary_path = write_summary(dataclasses.replace(paths, out=root), recorder,
                                     {"runs": [quiet, missing], "trials": [result]})
        with open(summary_path, encoding="utf-8") as summary:
            text = summary.read()
        check("| 0 | dedupe | — | unsampled | — | — |" in text
              and "| 0 | gc | 0 | zero observable | 0.000 | 0.000 |" in text
              and "| 1 | 1 | 2.000 | — | — | — | — | — | — | — | — | — |" in text,
              "summary distinguishes unsampled phase and aggregate from sampled zero")
        check(
            "Quiet report-eligible runs: 2 / 2 attempts" in text,
            "summary must count quiet runs by the preserved sample label: "
            f"observed header {[line for line in text.splitlines() if 'Quiet report-eligible' in line]!r}",
        )
        check("| check | same | middle | 0/1 | 0 / 0 | 1 | 0 | 1 | 0.120 | - | - | — |" in text,
              "matrix retains wall time but shows no FD-positive or lock-overlap statistic for the miss")
        recorder.close()

    safe = safe_run_event({"kind": "quiet", "run_id": 1, "valid": True})
    check(safe.get("run_kind") == "quiet" and "kind" not in safe, "safe event kind rename")

    # Regression: GitHub run 48277155869 (branch measure/cargo-maintenance-wait,
    # workflow .github/workflows/cargo-maintenance-wait.yml).  Artifact
    # cargo-maintenance-wait-48277155869-1/runs.jsonl has SHA-256
    # 16a107ee0f887a2e7435d49d2dbf75a4942982221cfa8bafb38d69989ae15b09;
    # events.jsonl SHA-256
    # b9f0bec61e58890995a80375f746b609e92117ed9e515098715498972cdb2434.
    # The values below are copied unmodified for run_id 1001-1004 from that
    # file (quiet_start 1001 at 2026-12-09T10:44:57Z through run 1004 at
    # 11:05:33Z).  The transient ps classification ("xpcproxy") had overwritten
    # the sample label, so all four records carried kind="xpcproxy" and the
    # three completed envelopes (1001-1003) were dropped from quiet calibration
    # and reported as "0 / 0 attempts".  The fix keeps the sample label and the
    # observed transient status in separate fields, so the same observed input
    # now yields quiet samples again without weakening acceptance.
    hosted_quiet_runs = (
        # run_id, observed transient kind, maintenance_valid, sampler_ok,
        # expected fixed validity.  Run 1001 stays invalid only because its
        # sampler hit a real EINVAL argv error; 1002/1003 must become valid.
        (1001, "xpcproxy", True, False, False),
        (1002, "xpcproxy", True, True, True),
        (1003, "xpcproxy", True, True, True),
        (1004, "xpcproxy", False, False, False),
    )
    for run_id, transient_kind, maintenance_valid, sampler_ok, expected in hosted_quiet_runs:
        fixed = sample_record_fields("quiet", transient_kind, maintenance_valid, sampler_ok)
        check(
            fixed["kind"] == "quiet",
            f"hosted quiet run {run_id} must keep the sample label: observed {fixed!r}",
        )
        check(
            fixed["command_kind"] == transient_kind,
            f"hosted quiet run {run_id} must retain the observed transient status: "
            f"observed {fixed['command_kind']!r}, expected {transient_kind!r}",
        )
        pre_fix_valid = (
            maintenance_valid and sampler_ok
        ) if transient_kind == "quiet" else False
        check(
            pre_fix_valid is False,
            f"hosted quiet run {run_id} reproduces the pre-fix drop: observed {pre_fix_valid!r}",
        )
        check(
            fixed["valid"] is expected,
            f"hosted quiet run {run_id} fixed validity: observed {fixed['valid']!r}, "
            f"expected {expected!r} (maintenance_valid={maintenance_valid!r}, "
            f"sampler_ok={sampler_ok!r}, transient={transient_kind!r})",
        )
    trial_fields = sample_record_fields("trial", "receipt", True, True)
    check(
        trial_fields == {"kind": "trial", "command_kind": "receipt", "valid": False},
        f"trial samples must never become quiet-valid: observed {trial_fields!r}",
    )
    separated = safe_run_event(
        {"kind": "quiet", "command_kind": "xpcproxy", "run_id": 1003, "valid": True}
    )
    check(
        separated.get("run_kind") == "quiet"
        and separated.get("command_kind") == "xpcproxy"
        and "kind" not in separated,
        f"event must keep sample kind and transient status separate: observed {separated!r}",
    )

    # Audit parsing.
    with tempfile.TemporaryDirectory(prefix="mw-selftest-audit-") as root:
        audit = os.path.join(root, "audit.jsonl")
        with open(audit, "w", encoding="utf-8") as stream:
            stream.write('{"command":"gc","action":"evict-unit","status":"ok"}\n')
            stream.write('{"command":"dedupe","action":"dedupe-clone","status":"ok"}\n')
            stream.write("not json\n")
        rows, errors, data = read_audit_rows(audit)
        check(len(rows) == 2 and len(errors) == 1, f"audit rows/malformed: observed {errors!r}")
        counts = count_audit_rows(rows)
        check(counts.get("gc:evict-unit:ok") == 1, "audit count")
        check(data is not None, "audit raw retained")
        check(
            "not json" in errors[0],
            f"audit parse error must quote the observed line: observed {errors[0]!r}",
        )

    # Maintenance envelope validation.
    class FakeWorktree:
        path = "/tmp/wt"
        target = "/tmp/wt/target"

    valid_envelope = {
        "schema": MAINTENANCE_SCHEMA,
        "targets": [
            {
                "worktree": "/tmp/wt",
                "target": "/tmp/wt/target",
                "gc": {
                    "schema": "ferun.report/v1",
                    "command": "gc",
                    "mode": "apply",
                    "status": "applied",
                    "audit_path": "/tmp/audit.jsonl",
                },
                "dedupe": {
                    "schema": "ferun.report/v1",
                    "command": "dedupe",
                    "mode": "apply",
                    "status": "refused",
                    "audit_path": "/tmp/audit.jsonl",
                },
                "outcomes": [{}, {}],
            }
        ],
    }
    validate_maintenance_envelope(valid_envelope, FakeWorktree(), "/tmp/audit.jsonl")
    check(True, "valid maintenance envelope")
    invalid_envelope = json.loads(json.dumps(valid_envelope))
    invalid_envelope["targets"][0]["target"] = "/tmp/other"
    try:
        validate_maintenance_envelope(invalid_envelope, FakeWorktree(), "/tmp/audit.jsonl")
        check(False, "target mismatch must fail")
    except MeasureError:
        check(True, "target mismatch fails")

    if failures:
        print(json.dumps({"ok": False, "checks": checks, "failures": failures}, indent=2))
        return 1
    print(json.dumps({"ok": True, "checks": checks}, indent=2))
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="run pure local self-tests")
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()

    started = now_mono()
    started_utc = utc_now()
    state: dict[str, Any] = {
        "schema": "ferun.maintenance-wait.summary/v1",
        "started_utc": started_utc,
        "runs": [],
        "baselines": [],
        "trials": [],
        "commands": [],
        "complete": False,
        "fatal": None,
        "reason": None,
    }
    recorder: Optional[Recorder] = None
    paths: Optional[Paths] = None
    probe = None
    env: Optional[dict[str, str]] = None
    toolchain: Optional[Toolchain] = None
    manager: Optional[WorktreeManager] = None
    cargo_runner: Optional[CargoRunner] = None
    controller: Optional[MaintenanceController] = None
    install_attempted = False
    install_info: Optional[InstallInfo] = None

    def handle_signal(signum: int, _frame: Any) -> None:
        raise StopRequested(f"received signal {signum}")

    for signal_name in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        try:
            signal.signal(signal_name, handle_signal)
        except (ValueError, OSError):
            pass

    try:
        root_value = require_absolute("MEASURE_ROOT", os.environ.get("MEASURE_ROOT", ""))
        out_value = require_absolute("MEASURE_OUT", os.environ.get("MEASURE_OUT", ""))
        # Recorder is needed before the first event; create the output layout
        # now, then instantiate it.
        paths = prepare_paths(root_value, out_value)
        recorder = Recorder(paths.out)
        base_env = dict(os.environ)
        state["step_budget_seconds"] = float(
            os.environ.get("MEASURE_STEP_BUDGET_SECONDS", str(DEFAULT_STEP_BUDGET_SECONDS))
        )
        state["job_budget_seconds"] = float(
            os.environ.get("MEASURE_JOB_BUDGET_SECONDS", str(DEFAULT_JOB_BUDGET_SECONDS))
        )
        reserve = float(os.environ.get("MEASURE_RESERVE_SECONDS", str(DEFAULT_RESERVE_SECONDS)))
        job_deadline_epoch = os.environ.get("MEASURE_JOB_DEADLINE_EPOCH")
        if job_deadline_epoch:
            try:
                job_remaining = float(job_deadline_epoch) - time.time()
            except ValueError:
                raise MeasureError(
                    f"MEASURE_JOB_DEADLINE_EPOCH is not numeric: {job_deadline_epoch!r}"
                )
            if job_remaining <= 0:
                raise MeasureError("MEASURE_JOB_DEADLINE_EPOCH is already in the past")
            # The shared work-budget formula below subtracts one reserve; add
            # it here so the actual job-deadline reservation is exact.
            state["job_budget_seconds"] = job_remaining + reserve
        state["deadline_seconds"] = state["step_budget_seconds"]
        work_budget = min(
            max(30.0, state["step_budget_seconds"] - reserve),
            max(30.0, state["job_budget_seconds"] - reserve),
        )
        wrapper_stop_epoch = os.environ.get("MEASURE_WRAPPER_STOP_EPOCH")
        if wrapper_stop_epoch:
            try:
                wrapper_remaining = float(wrapper_stop_epoch) - time.time()
            except ValueError:
                raise MeasureError(
                    f"MEASURE_WRAPPER_STOP_EPOCH is not numeric: {wrapper_stop_epoch!r}"
                )
            # The hosted wrapper sends SIGTERM 30 s before its actual stop.
            # Finish measured work before that TERM, leaving the remaining
            # wrapper grace for summary and scheduler cleanup.
            wrapper_work = max(30.0, wrapper_remaining - 30.0 - 30.0)
            work_budget = min(work_budget, wrapper_work)
        state["working_deadline_seconds"] = work_budget
        deadline = started + work_budget
        state["working_deadline_monotonic_ns"] = int(deadline * 1_000_000_000)
        recorder.event(
            "measure_start",
            root=paths.root,
            out=paths.out,
            step_budget_seconds=state["step_budget_seconds"],
            job_budget_seconds=state["job_budget_seconds"],
            reserve_seconds=reserve,
            working_deadline_seconds=work_budget,
        )
        host_info = verify_github_host(recorder)
        state["host_ok"] = host_info["ok"]
        apfs_root = diskutil_info(paths.root, recorder, "root")
        apfs_out = diskutil_info(paths.out, recorder, "out")
        state["apfs_root"] = apfs_root["apfs"]
        state["apfs_out"] = apfs_out["apfs"]
        toolchain = verify_toolchain(base_env, recorder)
        state["cargo_version"] = toolchain.cargo_version
        state["rustc_host"] = toolchain.host
        state["ferun_sha256"] = toolchain.ferun_sha256
        env = build_measured_env(base_env, paths, toolchain, recorder)
        probe = open_probe(paths, recorder)

        manager = WorktreeManager(paths, env, recorder, deadline, toolchain.cargo)
        manager.setup()
        manager.prefetch()
        cargo_runner = CargoRunner(paths, env, recorder, deadline, toolchain.cargo)

        # Warm both paths in all five worktrees before installing anything.
        for worktree in manager.worktrees:
            recorder.event("warmup_start", index=worktree.index, command="check")
            check_result = cargo_runner.run(
                "check", worktree, f"warmup-{worktree.index}-check", measured=False
            )
            manager.note_check(worktree)
            if not check_result["ok"]:
                raise MeasureError(f"warmup check failed in wt-{worktree.index}: {check_result}")
            edit = manager.toggle_state(worktree, f"warmup-{worktree.index}")
            recorder.event("warmup_edit", index=worktree.index, **edit)
            build_result = cargo_runner.run(
                "build", worktree, f"warmup-{worktree.index}-build", measured=False
            )
            manager.note_build(worktree)
            if not build_result["ok"]:
                raise MeasureError(f"warmup build failed in wt-{worktree.index}: {build_result}")
            recorder.event(
                "warmup_complete",
                index=worktree.index,
                check_wall=check_result["wall_seconds"],
                build_wall=build_result["wall_seconds"],
                state=source_state(os.path.join(worktree.path, "leptos", "src", "lib.rs")),
            )
        manager.metadata_snapshot("initial")

        # Pre-install baselines, balanced check-then-build per worktree.
        baseline_id = 0
        for worktree in manager.worktrees:
            for command in COMMANDS:
                for repetition in range(VALID_PER_CELL):
                    baseline_id += 1
                    record = run_baseline(
                        command, worktree, manager, cargo_runner, recorder, baseline_id
                    )
                    state["baselines"].append(record)
                    if not record["valid"]:
                        raise MeasureError(
                            f"baseline {command} failed in wt-{worktree.index}: {record}"
                        )
        baselines = baseline_medians(state["baselines"])
        state["baseline_medians"] = {
            f"{key[0]}:{key[1]}": value for key, value in baselines.items()
        }
        recorder.event(
            "baselines_complete",
            count=len(state["baselines"]),
            medians=state["baseline_medians"],
        )

        # Product install after warmups and baselines.  The install anchor is
        # captured immediately before the product process starts.
        install_attempted = True
        install_info = install_product(
            paths, env, recorder, toolchain, manager, deadline
        )
        state["install"] = {
            "service_target": install_info.service_target,
            "receipt": install_info.receipt_path,
            "definition": install_info.definition_path,
            "hook": install_info.hook_path,
            "profile": install_info.profile_path,
            "stdout": install_info.stdout_path,
            "stderr": install_info.stderr_path,
            "install_elapsed_seconds": install_info.install_elapsed_seconds,
            "maintenance_apply_supported": True,
            "launchctl_status_query": False,
            "no_local_reuse": True,
            "no_slim_debuginfo": True,
        }

        # A post-install no-op warm confirms that the product install did not
        # invalidate the warmed target state.  The install intentionally uses
        # --no-slim-debuginfo; this check would catch an unexpected profile or
        # target change.  It is outside any maintenance window and is recorded,
        # not counted as a baseline.
        for worktree in manager.worktrees:
            prepare = manager.check_warm(
                worktree, cargo_runner, f"post-install-{worktree.index}"
            )
            noop_build = cargo_runner.run(
                "build",
                worktree,
                f"post-install-{worktree.index}-build",
                measured=False,
            )
            manager.note_build(worktree)
            recorder.event(
                "post_install_warm",
                index=worktree.index,
                prewarm_wall=(prepare or {}).get("wall_seconds"),
                build_wall=noop_build["wall_seconds"],
                build_ok=noop_build["ok"],
            )
            if not noop_build["ok"]:
                raise MeasureError(f"post-install warm failed in wt-{worktree.index}")
        manager.metadata_snapshot("post-install")

        controller = MaintenanceController(
            paths,
            env,
            recorder,
            probe,
            cargo_runner,
            toolchain,
            deadline,
            install_info,
            float(
                os.environ.get(
                    "MEASURE_PROBE_INTERVAL_SECONDS", str(DEFAULT_PROBE_INTERVAL_SECONDS)
                )
            ),
        )
        controller.bind_toggle(manager.toggle_state)

        # Quiet calibration.  One eligible quiet run is enough to time the
        # matrix, so enter the fixed-cap matrix immediately instead of spending
        # three full maintenance windows first.  Extra quiet controls are kept
        # for spare time after the matrix; a same-target sample that was never
        # collected stays missing.
        quiet_samples: dict[int, list[dict[str, Any]]] = {}
        report_quiet: list[dict[str, Any]] = []
        quiet_attempts = 0
        quiet_candidates = list(QUIET_TARGETS) + [1, 3]
        quiet_done: set[int] = set()

        def collected_calibrations() -> list[dict[str, Any]]:
            return [item for values in quiet_samples.values() for item in values]

        def quiet_attempt(candidate: int) -> None:
            nonlocal quiet_attempts
            worktree = manager.worktrees[candidate]
            quiet_attempts += 1
            quiet_done.add(candidate)
            run_id = 1000 + quiet_attempts
            audit_path = os.path.join(paths.audits, f"quiet-{quiet_attempts:03d}.jsonl")
            recorder.event(
                "quiet_start",
                run_id=run_id,
                target_index=candidate,
                target=worktree.path,
            )
            try:
                record = controller.run(
                    run_id, "quiet", worktree, None, None, audit_path
                )
            except Exception as error:  # retain partial and try the next target
                if isinstance(error, (StopRequested, DeadlineReached)):
                    raise
                record = {
                    "run_id": run_id,
                    "kind": "quiet",
                    "target_index": candidate,
                    "error": f"{type(error).__name__}: {error}",
                    "valid": False,
                }
                recorder.event("quiet_error", run_id=run_id, error=record["error"])
                recorder.record("runs.jsonl", record)
            state["runs"].append(record)
            if record.get("valid"):
                report_quiet.append(record)
            if record.get("valid") and record.get("envelope"):
                try:
                    calibration = make_calibration(
                        candidate, record, f"quiet-target-{candidate}"
                    )
                except Exception as calibration_error:
                    # A complete quiet run with no descriptor samples remains
                    # report-eligible (zero observable); it just cannot supply
                    # early/middle/late timing fractions.
                    record["calibration_eligible"] = False
                    record["calibration_error"] = (
                        f"{type(calibration_error).__name__}: {calibration_error}"
                    )
                    recorder.event(
                        "quiet_unobservable",
                        run_id=run_id,
                        target_index=candidate,
                        error=record["calibration_error"],
                    )
                else:
                    record["calibration_eligible"] = True
                    quiet_samples.setdefault(candidate, []).append(calibration)
                    recorder.event(
                        "quiet_calibrated",
                        run_id=run_id,
                        target_index=candidate,
                        calibration=calibration,
                    )
            if controller.last_pid is not None:
                state_probe = process_state(controller.last_pid)
                if state_probe and state_probe.get("running"):
                    raise MeasureError(
                        f"quiet maintenance pid {controller.last_pid} is still running; "
                        "refusing to start a concurrent run"
                    )

        for candidate in quiet_candidates:
            if collected_calibrations() or now_mono() >= deadline:
                break
            quiet_attempt(candidate)
        calibration_samples = collected_calibrations()
        if not calibration_samples:
            raise MeasureError(
                "quiet calibration produced no observable expected-target lock interval"
            )
        all_calibration = aggregate_calibration(
            calibration_samples, None, "quiet-median-all-targets"
        )
        state["quiet_report_eligible"] = len(report_quiet)
        state["quiet_calibration_samples"] = len(calibration_samples)
        state["quiet_calibrations"] = {
            str(key): values for key, values in quiet_samples.items()
        }
        state["calibration"] = all_calibration
        recorder.event("calibration_complete", calibration=all_calibration)

        # Measurement matrix: 2 commands × 2 locations × 3 timepoints × 3.
        queue = rotated_schedule()
        valid_counts: dict[tuple[str, str, str], int] = {
            cell: 0 for cell in measurement_cells()
        }
        attempts: dict[tuple[str, str, str], int] = {
            cell: 0 for cell in measurement_cells()
        }
        cursor = 0
        trial_id = 0
        max_attempts = int(
            os.environ.get("MEASURE_MAX_ATTEMPTS", str(DEFAULT_MAX_ATTEMPTS))
        )
        total_attempts = 0
        while queue and now_mono() < deadline and total_attempts < max_attempts:
            cell = queue.pop(0)
            if valid_counts[cell] >= VALID_PER_CELL:
                continue
            if sum(valid_counts.values()) >= len(measurement_cells()) * VALID_PER_CELL:
                break
            timepoint, command, location = cell
            target_index = MEASURE_TARGET_ROTATION[cursor % len(MEASURE_TARGET_ROTATION)]
            cursor += 1
            target = manager.worktrees[target_index]
            if location == "same":
                cargo_worktree = target
                other_choice = "same-target"
            else:
                previous = manager.last_maintenance_target
                other_index = (
                    previous
                    if previous is not None and previous != target_index
                    else (target_index + 1) % WORKTREE_COUNT
                )
                cargo_worktree = manager.worktrees[other_index]
                other_choice = (
                    "previous-completed-maintenance-target"
                    if previous is not None and other_index == previous
                    else "fallback-distinct-worktree"
                )
            if target_index in quiet_samples:
                calibration = aggregate_calibration(
                    quiet_samples[target_index],
                    target_index,
                    f"quiet-target-{target_index}",
                )
            else:
                calibration = all_calibration
            attempts[cell] += 1
            total_attempts += 1
            trial_id += 1
            trial = {
                "trial_id": trial_id,
                "cell": "{}/{}/{}".format(*cell),
                "timepoint": timepoint,
                "command": command,
                "location": location,
                "repetition": attempts[cell] - 1,
                "target_index": target_index,
                "cargo_worktree": cargo_worktree,
                "other_choice": other_choice,
            }
            recorder.event(
                "trial_schedule",
                trial_id=trial_id,
                run_id=2000 + trial_id,
                cell=trial["cell"],
                command=command,
                location=location,
                timepoint=timepoint,
                target_index=target_index,
                cargo_worktree_index=cargo_worktree.index,
                other_choice=other_choice,
                calibration_source=calibration["source"],
                attempts=attempts[cell],
            )
            if now_mono() >= deadline:
                break
            audit_path = os.path.join(paths.audits, f"trial-{trial_id:03d}.jsonl")
            run_id = 2000 + trial_id
            try:
                trial_record, run_record = execute_trial(
                    trial,
                    manager,
                    cargo_runner,
                    controller,
                    recorder,
                    run_id,
                    target,
                    audit_path,
                    calibration,
                    baselines,
                    deadline,
                )
            except Exception as error:
                if isinstance(error, (StopRequested, DeadlineReached)):
                    raise
                trial_record = {
                    "schema": "ferun.maintenance-wait.trial/v1",
                    "trial_id": trial_id,
                    "run_id": 2000 + trial_id,
                    "kind": "trial",
                    "command": command,
                    "location": location,
                    "timepoint": timepoint,
                    "repetition": attempts[cell] - 1,
                    "cell": trial["cell"],
                    "target_index": target_index,
                    "cargo_worktree_index": cargo_worktree.index,
                    "valid": False,
                    "failure_reason": f"{type(error).__name__}: {error}",
                    "error_traceback": traceback.format_exc(limit=8),
                }
                recorder.event(
                    "trial_error",
                    trial_id=trial_id,
                    error=trial_record["failure_reason"],
                )
                recorder.record("trials.jsonl", trial_record)
                run_record = None
            if run_record is not None:
                state["runs"].append(run_record)
            state["trials"].append(trial_record)
            valid = bool(trial_record.get("valid"))
            if valid:
                valid_counts[cell] += 1
            else:
                queue.append(cell)
            recorder.event(
                "trial_recorded",
                trial_id=trial_id,
                cell=trial["cell"],
                valid=valid,
                valid_count=valid_counts[cell],
                attempts=attempts[cell],
            )
            if controller.last_pid is not None:
                live = process_state(controller.last_pid)
                if live and live.get("running"):
                    raise MeasureError(
                        f"maintenance pid {controller.last_pid} is still running; "
                        "refusing any further kickstart"
                    )
        state["valid_counts"] = {
            "{}/{}/{}".format(*key): value for key, value in valid_counts.items()
        }
        state["attempts"] = {
            "{}/{}/{}".format(*key): value for key, value in attempts.items()
        }
        state["total_attempts"] = total_attempts

        # Spare time only: fill the remaining quiet controls without taking
        # time away from a matrix cell.  Report eligibility needs three
        # complete quiet runs, but the matrix always comes first.
        for candidate in quiet_candidates:
            if len(report_quiet) >= 3 or now_mono() >= deadline:
                break
            if candidate in quiet_done:
                continue
            quiet_attempt(candidate)
        calibration_samples = collected_calibrations()
        state["quiet_report_eligible"] = len(report_quiet)
        state["quiet_calibration_samples"] = len(calibration_samples)
        state["quiet_calibrations"] = {
            str(key): values for key, values in quiet_samples.items()
        }

        if now_mono() < deadline:
            try:
                final_snapshots = manager.metadata_snapshot("final")
            except Exception as final_error:
                if isinstance(final_error, StopRequested):
                    raise
                state["final_metadata"] = (
                    f"unavailable: {type(final_error).__name__}: {final_error}"
                )
            else:
                state["final_metadata"] = final_snapshots
        else:
            state["final_metadata"] = "skipped_working_deadline"
        state["complete"] = bool(
            all(value >= VALID_PER_CELL for value in valid_counts.values())
            and len(report_quiet) >= 3
            and len(calibration_samples) >= 1
            and install_info is not None
        )
        if not state["complete"]:
            state["reason"] = (
                "working deadline reached before all 36 valid trials were collected"
                if now_mono() >= deadline
                else "one or more matrix cells did not reach 3 valid trials"
            )
        state["commands"] = [
            {"label": "git fetch/worktree add", "rc": 0, "wall_seconds": None},
            {"label": "cargo fetch --locked", "rc": 0, "wall_seconds": None},
            {
                "label": "product ferun install --no-local-reuse --no-slim-debuginfo",
                "rc": 0,
                "wall_seconds": install_info.install_elapsed_seconds,
            },
            {
                "label": "launchctl kickstart -p (one per maintenance run; see events.jsonl)",
                "rc": None,
                "wall_seconds": None,
            },
        ]
        return 0 if state["complete"] else 3
    except StopRequested as error:
        state["reason"] = str(error)
        state["fatal"] = None
        return 3
    except DeadlineReached as error:
        state["reason"] = str(error)
        state["fatal"] = None
        return 3
    except Exception as error:
        state["fatal"] = f"{type(error).__name__}: {error}"
        state["reason"] = state["fatal"]
        if recorder is not None:
            recorder.event(
                "fatal",
                error=state["fatal"],
                traceback=traceback.format_exc(limit=12),
            )
        return 2
    finally:
        # From here on only summary/cleanup run.  The hosted wrapper's SIGTERM
        # already started this path; ignore a second TERM so summary.md is not
        # interrupted inside the grace window.
        for signal_name in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            try:
                signal.signal(signal_name, signal.SIG_IGN)
            except (ValueError, OSError):
                pass
        state["elapsed_seconds"] = now_mono() - started
        if recorder is not None and paths is not None:
            try:
                if manager is not None:
                    state["worktrees"] = [
                        {
                            "index": worktree.index,
                            "path": worktree.path,
                            "target": worktree.target,
                            "head": worktree.head,
                            "source_state": source_state(
                                os.path.join(worktree.path, "leptos", "src", "lib.rs")
                            ),
                            "initial_lock_files": worktree.initial_lock_files,
                            "final_lock_files": worktree.final_lock_files,
                            "cargo_lock_initial_sha": worktree.cargo_lock_initial_sha,
                            "cargo_lock_final_sha": worktree.cargo_lock_final_sha,
                        }
                        for worktree in manager.worktrees
                    ]
                if controller is not None and controller.last_pid is not None:
                    last_state = process_state(controller.last_pid)
                    state["last_maintenance_process"] = last_state
                    if last_state and last_state.get("running"):
                        state["reason"] = (
                            (state.get("reason") or "")
                            + " last maintenance process is still running"
                        ).strip()
                # Write the durable summary before scheduler cleanup so a
                # slow/hung uninstall can never lose the partial evidence.
                write_summary(paths, recorder, state)
            except Exception as error:
                state["summary_error"] = f"{type(error).__name__}: {error}"
                try:
                    recorder.event("summary_error", error=state["summary_error"])
                except Exception:
                    pass
            try:
                uninstall = uninstall_product(
                    paths,
                    env or {},
                    recorder,
                    toolchain,
                    install_attempted and toolchain is not None,
                )
                state["uninstall"] = uninstall
                write_summary(paths, recorder, state)
            except Exception as error:
                state["summary_error"] = f"{type(error).__name__}: {error}"
                try:
                    recorder.event("summary_error", error=state["summary_error"])
                except Exception:
                    pass
            try:
                recorder.close()
            except Exception:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
