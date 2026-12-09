"""Linux x86_64 XFS ``FIDEDUPERANGE`` fault witness (harness only).

This module adds one narrow, own-child fault witness for the Linux dedupe
path.  It never attaches to a foreign process, never elevates privileges, and
never changes system configuration.  The caller supplies an absolute Ferun
binary command, an immutable plan file, an audit path, and an evidence
directory outside the measured XFS mount.  The witness forks the exact Ferun
child, makes itself that child's sole tracer, and stops it with ``SIGKILL``
while it is stopped at the syscall **entry** of a later planned
``FIDEDUPERANGE`` ioctl.

Credit requires all of the following in the same invocation:

* at least one planned pair completed every byte of the file across one or
  more successful ``FIDEDUPERANGE`` chunks (a successful chunk alone is not
  completion);
* the completed pair has one matching ``ferun.audit/v1`` ``dedupe-clone``
  ``ok`` record, and both endpoints independently hash to the immutable plan
  digest with unchanged dev/ino/size/nlink identities;
* a distinct later planned pair is stopped at syscall entry before its ioctl
  executes;
* the child is actually killed by ``SIGKILL`` and reaped, not observed after a
  startup/cleanup kill.

Raw child stdout, stderr, and audit bytes are preserved below the caller's
evidence directory, which must be outside the measured volume.  Every
unexpected ABI, fd, path, audit, identity, timeout, or ptrace-permission state
fails closed with a structured error and ``credit: false``.

Public API
----------

``load_plan(path) -> PlanDocument``
    Parse and freeze a plan JSON document.  The schema is
    ``ferun.experiment.linux-dedupe-plan/v1``::

        {
          "schema": "ferun.experiment.linux-dedupe-plan/v1",
          "fixture_root": "/absolute/fixture/root",
          "volume_root": "/absolute/xfs/mountpoint",
          "pairs": [
            {"source": "/abs/source",
             "destination": "/abs/destination",
             "size": 1234,
             "sha256": "<64 lowercase hex>"},
            ...
          ],
          "locks": ["/abs/path/.cargo-lock"]
        }

    ``pairs`` must contain at least two entries so a later distinct entry can
    be observed.  The list should mirror the Ferun apply plan order: every
    observed ``FIDEDUPERANGE`` source/destination pair is matched against it,
    and an unplanned entry fails closed.  ``locks`` is optional and only
    reported (identity before and after); the caller remains responsible for
    lock reacquisition.

``run_linux_dedupe_fault(command=..., plan=..., audit_path=...,
evidence_dir=..., timeout_s=..., env=..., cwd=...) -> dict``
    Run the witness.  ``command`` must be an absolute Ferun argv containing
    ``dedupe``, ``--apply``, and ``--audit <audit_path>``.  Returns a complete
    witness report on success; raises :class:`LinuxDedupeFaultError` with the
    same report shape and ``credit: false`` on any failure.

The caller still proves byte accounting for every planned file, lock
reacquisition after the kill, and the before/after warm run of the same
command.  This module proves only the live kernel/ioctl/audit boundary above.

Typical wiring::

    plan = load_plan("/evidence/plan.json")
    report = run_linux_dedupe_fault(
        command=[ferun, "dedupe", "--apply", "--json",
                 "--audit", "/evidence-run/audit.jsonl", fixture_target],
        plan=plan,
        audit_path="/evidence-run/audit.jsonl",
        evidence_dir="/evidence-run",
        timeout_s=300,
    )
"""

from __future__ import annotations

import ctypes
import errno as errno_module
import hashlib
import json
import os
import platform as host_platform
import re
import signal
import stat
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import (
    Any,
    Callable,
    Dict,
    List,
    Mapping,
    NoReturn,
    Optional,
    Sequence,
    Tuple,
)

from .util import sha256_file

PLAN_SCHEMA = "ferun.experiment.linux-dedupe-plan/v1"
WITNESS_SCHEMA = "ferun.experiment.linux-dedupe-fault/v1"
AUDIT_SCHEMA = "ferun.audit/v1"
AUDIT_ACTION = "dedupe-clone"
MAX_PLAN_BYTES = 1024 * 1024

# Linux x86_64 ABI constants.  FIDEDUPERANGE is _IOWR(0x94, 54,
# struct file_dedupe_range) with the 24-byte flexible header.
AUDIT_ARCH_X86_64 = 0xC000003E
SYS_IOCTL_X86_64 = 16
FIDEDUPERANGE = 0xC0189436
DEDUPE_HEADER_SIZE = 24
DEDUPE_INFO_SIZE = 32
DEDUPE_REQUEST_SIZE = 56
DEDUPE_HEADER = struct.Struct("<QQHHI")
DEDUPE_INFO = struct.Struct("<qQQiI")

# ptrace constants are spelled out instead of importing a non-stdlib binding.
PTRACE_TRACEME = 0
PTRACE_CONT = 7
PTRACE_SYSCALL = 24
PTRACE_SETOPTIONS = 0x4200
PTRACE_GET_SYSCALL_INFO = 0x420E
PTRACE_O_TRACESYSGOOD = 0x00000001
PTRACE_O_EXITKILL = 0x00100000
SYSCALL_INFO_SIZE = 88
# Linux reports the actual populated record size (offsetofend of the active
# union member), not the 88-byte user buffer: 80 bytes for entry and 33 for
# exit.  The 88-byte buffer is a maximum, not a required minimum.
SYSCALL_INFO_ENTRY_SIZE = 80
SYSCALL_INFO_EXIT_SIZE = 33
SYSCALL_INFO_NONE = 0
SYSCALL_INFO_ENTRY = 1
SYSCALL_INFO_EXIT = 2
SYSCALL_INFO_SECCOMP = 3
# ``signal`` exposes SIGTRAP on Linux and macOS but not on Windows.  The
# witness is Linux-only at runtime, yet every hosted job imports its module
# through ``run.py spec`` and the exact Windows refusal path, so keep the
# import safe instead of fabricating a signal value the host cannot deliver.
_SIGTRAP = getattr(signal, "SIGTRAP", None)
SYSCALL_STOP = _SIGTRAP | 0x80 if _SIGTRAP is not None else None

XFS_SUPER_MAGIC = 0x58465342
AUDIT_WINDOW_SLACK_MS = 5000
CHILD_START_TIMEOUT_S = 15.0
KILL_REAP_TIMEOUT_S = 10.0
MARKER_LOCK = "ferun.experiment.linux-dedupe-fault/v1"


class LinuxDedupeFaultError(RuntimeError):
    """A fail-closed witness error with a stable code and optional errno."""

    def __init__(
        self,
        code: str,
        detail: str,
        *,
        errno: Optional[int] = None,
        report: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.code = code
        self.detail = detail
        self.errno = errno
        self.errno_name = (
            errno_module.errorcode.get(errno, f"E{errno}") if errno is not None else None
        )
        self.report = report or {}
        suffix = f" (errno {errno} {self.errno_name})" if errno is not None else ""
        super().__init__(f"{code}: {detail}{suffix}")


@dataclass(frozen=True)
class PlanPair:
    source: Path
    destination: Path
    size: int
    sha256: str


@dataclass(frozen=True)
class PlanDocument:
    plan_path: Path
    plan_sha256: str
    fixture_root: Path
    volume_root: Path
    pairs: Tuple[PlanPair, ...]
    locks: Tuple[Path, ...] = ()


@dataclass(frozen=True)
class FileIdentity:
    dev: int
    ino: int
    mode: int
    nlink: int
    size: int


@dataclass(frozen=True)
class MountInfo:
    mountpoint: Path
    fstype: str
    source: str
    major: int
    minor: int


@dataclass(frozen=True)
class PreparedPair:
    index: int
    pair: PlanPair
    source_identity: FileIdentity
    destination_identity: FileIdentity


@dataclass(frozen=True)
class PreparedPlan:
    document: PlanDocument
    fixture_root: Path
    volume_root: Path
    mount: MountInfo
    pairs: Tuple[PreparedPair, ...]


@dataclass(frozen=True)
class SyscallInfo:
    op: int
    arch: int
    instruction_pointer: int
    stack_pointer: int
    nr: Optional[int] = None
    args: Tuple[int, ...] = ()
    rval: Optional[int] = None
    is_error: Optional[bool] = None


@dataclass(frozen=True)
class DedupeRequest:
    src_offset: int
    src_length: int
    dest_count: int
    dest_fd: int
    dest_offset: int
    bytes_deduped: int
    status: int


def _error(code: str, detail: str, *, errno: Optional[int] = None) -> NoReturn:
    raise LinuxDedupeFaultError(code, detail, errno=errno)


def _require(
    condition: bool, code: str, detail: str, *, errno: Optional[int] = None
) -> None:
    if not condition:
        _error(code, detail, errno=errno)


def _is_sha256(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _absolute_path(value: Any, field: str) -> Path:
    _require(
        isinstance(value, str) and bool(value) and "\x00" not in value,
        "plan_path_invalid",
        f"{field} must be a non-empty string",
    )
    path = Path(value)
    _require(
        path.is_absolute(),
        "plan_path_not_absolute",
        f"{field} must be an absolute path: {value!r}",
    )
    _require(
        os.pardir not in path.parts,
        "plan_path_has_parent",
        f"{field} must not contain '..': {value!r}",
    )
    return path


def _reject_unknown_fields(value: Mapping[str, Any], allowed: set[str], where: str) -> None:
    unknown = sorted(set(value) - allowed)
    _require(
        not unknown,
        "unknown_plan_field",
        f"{where} contains unknown fields: {', '.join(unknown)}",
    )


def load_plan(path: os.PathLike) -> PlanDocument:
    """Read, validate, and freeze one immutable plan document."""

    plan_path = Path(path)
    try:
        raw = plan_path.read_bytes()
    except OSError as err:
        raise LinuxDedupeFaultError(
            "plan_unreadable", f"cannot read plan {plan_path}: {err}", errno=err.errno
        ) from err
    _require(
        len(raw) <= MAX_PLAN_BYTES,
        "plan_too_large",
        f"plan is larger than {MAX_PLAN_BYTES} bytes",
    )
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as err:
        raise LinuxDedupeFaultError("plan_malformed", f"plan is not valid JSON: {err}") from err
    _require(isinstance(document, dict), "plan_malformed", "plan must be a JSON object")
    _reject_unknown_fields(
        document, {"schema", "fixture_root", "volume_root", "pairs", "locks"}, "plan"
    )
    _require(
        document.get("schema") == PLAN_SCHEMA,
        "unknown_plan_schema",
        f"plan schema must be exactly {PLAN_SCHEMA!r}",
    )
    fixture_root = _absolute_path(document.get("fixture_root"), "fixture_root")
    volume_root = _absolute_path(document.get("volume_root"), "volume_root")
    raw_pairs = document.get("pairs")
    _require(
        isinstance(raw_pairs, list) and len(raw_pairs) >= 2,
        "plan_needs_later_pair",
        "plan must contain at least two pairs so a distinct later entry exists",
    )

    pairs: List[PlanPair] = []
    destinations: set[str] = set()
    for index, item in enumerate(raw_pairs):
        _require(
            isinstance(item, dict),
            "plan_pair_invalid",
            f"pairs[{index}] must be an object",
        )
        _reject_unknown_fields(
            item, {"source", "destination", "size", "sha256"}, f"pairs[{index}]"
        )
        source = _absolute_path(item.get("source"), f"pairs[{index}].source")
        destination = _absolute_path(
            item.get("destination"), f"pairs[{index}].destination"
        )
        size = item.get("size")
        _require(
            type(size) is int and size > 0,
            "plan_pair_size_invalid",
            f"pairs[{index}].size must be a positive integer",
        )
        sha256 = item.get("sha256")
        _require(
            _is_sha256(sha256),
            "plan_pair_digest_invalid",
            f"pairs[{index}].sha256 must be 64 lowercase hex characters",
        )
        _require(
            source != destination,
            "plan_pair_same_path",
            f"pairs[{index}] source and destination are the same path",
        )
        destination_key = os.path.normcase(str(destination))
        _require(
            destination_key not in destinations,
            "duplicate_plan_destination",
            f"pairs[{index}] repeats a destination: {destination}",
        )
        destinations.add(destination_key)
        pairs.append(PlanPair(source, destination, size, sha256))

    raw_locks = document.get("locks", [])
    _require(
        isinstance(raw_locks, list),
        "plan_locks_invalid",
        "locks must be a list of absolute paths",
    )
    locks = tuple(
        _absolute_path(item, f"locks[{index}]") for index, item in enumerate(raw_locks)
    )
    return PlanDocument(
        plan_path=Path(os.path.abspath(plan_path)),
        plan_sha256=hashlib.sha256(raw).hexdigest(),
        fixture_root=fixture_root,
        volume_root=volume_root,
        pairs=tuple(pairs),
        locks=locks,
    )


def _validate_syscall_info_envelope(data: bytes) -> int:
    """Validate a kernel-written ``ptrace_syscall_info`` length and return its op.

    ``PTRACE_GET_SYSCALL_INFO`` returns the actual populated size of the
    active union member, not the 88-byte user buffer: entry records are 80
    bytes and exit records are 33 bytes.  Longer data is accepted up to the
    buffer maximum so a caller may always pass the kernel-returned length.
    """

    length = len(data)
    _require(
        1 <= length <= SYSCALL_INFO_SIZE,
        "unexpected_syscall_info_size",
        f"PTRACE_GET_SYSCALL_INFO returned {length} bytes; "
        f"the buffer is at most {SYSCALL_INFO_SIZE} bytes",
    )
    op = data[0]
    minimum = {
        SYSCALL_INFO_ENTRY: SYSCALL_INFO_ENTRY_SIZE,
        SYSCALL_INFO_EXIT: SYSCALL_INFO_EXIT_SIZE,
    }.get(op)
    _require(
        minimum is not None,
        "unexpected_syscall_stop",
        f"ptrace syscall op {op} is not an x86_64 entry/exit record",
    )
    _require(
        length >= minimum,
        "unexpected_syscall_info_size",
        f"PTRACE_GET_SYSCALL_INFO returned {length} bytes for op {op}; "
        f"expected at least {minimum}",
    )
    return op


def parse_syscall_info(data: bytes) -> SyscallInfo:
    """Parse one complete ``struct ptrace_syscall_info``.

    Only x86_64 entry and exit records are accepted.  The kernel-returned
    actual lengths (80 for entry, 33 for exit) are valid; seccomp
    notifications, unknown arches, short reads, and unknown operations fail
    closed.
    """

    op = _validate_syscall_info_envelope(data)
    arch = int.from_bytes(data[4:8], "little")
    _require(
        arch == AUDIT_ARCH_X86_64,
        "unexpected_syscall_abi",
        f"syscall arch 0x{arch:08x} is not AUDIT_ARCH_X86_64",
    )
    instruction_pointer = int.from_bytes(data[8:16], "little")
    stack_pointer = int.from_bytes(data[16:24], "little")
    if op == SYSCALL_INFO_ENTRY:
        nr = int.from_bytes(data[24:32], "little")
        args = tuple(
            int.from_bytes(data[32 + index * 8 : 40 + index * 8], "little")
            for index in range(6)
        )
        return SyscallInfo(
            op=op,
            arch=arch,
            instruction_pointer=instruction_pointer,
            stack_pointer=stack_pointer,
            nr=nr,
            args=args,
        )
    rval = int.from_bytes(data[24:32], "little", signed=True)
    is_error = data[32]
    _require(
        is_error in (0, 1),
        "unexpected_syscall_abi",
        f"syscall exit is_error byte is {is_error}, not 0/1",
    )
    return SyscallInfo(
        op=op,
        arch=arch,
        instruction_pointer=instruction_pointer,
        stack_pointer=stack_pointer,
        rval=rval,
        is_error=bool(is_error),
    )


def parse_dedupe_request(data: bytes) -> DedupeRequest:
    """Parse a 24-byte ``file_dedupe_range`` plus exactly one 32-byte info."""

    _require(
        len(data) == DEDUPE_REQUEST_SIZE,
        "unexpected_dedupe_abi",
        f"FIDEDUPERANGE request is {len(data)} bytes; expected {DEDUPE_REQUEST_SIZE}",
    )
    (
        src_offset,
        src_length,
        dest_count,
        reserved1,
        reserved2,
        dest_fd,
        dest_offset,
        bytes_deduped,
        status,
        info_reserved,
    ) = DEDUPE_HEADER.unpack_from(data, 0) + DEDUPE_INFO.unpack_from(
        data, DEDUPE_HEADER_SIZE
    )
    _require(
        dest_count == 1,
        "multiple_destinations",
        f"FIDEDUPERANGE dest_count is {dest_count}; the Ferun witness requires exactly one",
    )
    _require(
        reserved1 == 0 and reserved2 == 0 and info_reserved == 0,
        "unexpected_dedupe_abi",
        "FIDEDUPERANGE reserved fields must be zero",
    )
    _require(
        0 <= dest_fd <= 0x7FFFFFFF,
        "invalid_destination_fd",
        f"FIDEDUPERANGE destination fd {dest_fd} is not a live descriptor number",
    )
    _require(
        dest_offset == src_offset,
        "destination_offset_mismatch",
        f"destination offset {dest_offset} does not match source offset {src_offset}",
    )
    _require(
        src_length > 0,
        "empty_dedupe_range",
        "FIDEDUPERANGE source length must be positive",
    )
    _require(
        src_offset + src_length <= 0xFFFFFFFFFFFFFFFF,
        "unexpected_dedupe_abi",
        "FIDEDUPERANGE range overflows u64",
    )
    return DedupeRequest(
        src_offset=src_offset,
        src_length=src_length,
        dest_count=dest_count,
        dest_fd=dest_fd,
        dest_offset=dest_offset,
        bytes_deduped=bytes_deduped,
        status=status,
    )


def ptrace_error_code(errno_value: Optional[int]) -> str:
    """Map a ptrace errno to the witness's stable fail-closed code."""

    if errno_value in (errno_module.EPERM, errno_module.EACCES):
        return "ptrace_permission_denied"
    if errno_value == errno_module.ENOSYS:
        return "ptrace_syscall_info_unavailable"
    if errno_value in (errno_module.ECHILD, errno_module.ESRCH):
        return "ptrace_child_lost"
    if errno_value == errno_module.EINVAL:
        return "ptrace_syscall_info_invalid"
    return "ptrace_failed"


def _unescape_mountinfo(value: str) -> str:
    def replace(match: re.Match[str]) -> str:
        return chr(int(match.group(1), 8))

    return re.sub(r"\\([0-7]{3})", replace, value)


def parse_mountinfo(text: str) -> Tuple[MountInfo, ...]:
    """Parse the mountpoint/fstype/major:minor columns used by the witness."""

    mounts: List[MountInfo] = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 8:
            continue
        try:
            separator = fields.index("-", 6)
        except ValueError:
            continue
        if separator + 2 >= len(fields):
            continue
        major_text, _, minor_text = fields[2].partition(":")
        try:
            major, minor = int(major_text), int(minor_text)
        except ValueError:
            continue
        mounts.append(
            MountInfo(
                mountpoint=Path(_unescape_mountinfo(fields[4])),
                fstype=fields[separator + 1],
                source=_unescape_mountinfo(fields[separator + 2]),
                major=major,
                minor=minor,
            )
        )
    return tuple(mounts)


def path_is_within(path: Path, root: Path) -> bool:
    """Lexical-with-resolved-paths containment that respects ``/``."""

    candidate = os.path.realpath(path)
    base = os.path.realpath(root)
    if candidate == base:
        return True
    if base == os.sep:
        return candidate.startswith(os.sep)
    return candidate.startswith(base + os.sep)


def mount_for(path: Path, mounts: Sequence[MountInfo]) -> MountInfo:
    """Return the longest mountpoint containing ``path``."""

    resolved = Path(os.path.realpath(path))
    matches = [
        mount for mount in mounts if path_is_within(resolved, mount.mountpoint)
    ]
    _require(
        bool(matches),
        "proc_mountinfo_incomplete",
        f"no /proc/self/mountinfo entry contains {resolved}",
    )
    return max(matches, key=lambda mount: len(str(mount.mountpoint)))


def require_supported_host(
    *,
    system: Optional[str] = None,
    machine: Optional[str] = None,
    euid: Optional[int] = None,
) -> Dict[str, Any]:
    """Require the unprivileged Linux x86_64 host the witness was built for."""

    system = host_platform.system() if system is None else system
    machine = host_platform.machine() if machine is None else machine
    euid = (
        getattr(os, "geteuid", lambda: None)() if euid is None else euid
    )
    _require(
        system == "Linux",
        "unsupported_platform",
        f"FIDEDUPERANGE witness requires Linux, not {system!r}",
    )
    _require(
        machine.lower() in ("x86_64", "amd64"),
        "unsupported_platform",
        f"FIDEDUPERANGE witness requires x86_64, not {machine!r}",
    )
    _require(
        struct.calcsize("P") == 8,
        "unsupported_platform",
        "the Python interpreter is not 64-bit",
    )
    _require(
        euid != 0,
        "privileged_tracer_refused",
        "the witness must run unprivileged; root tracing would not prove the user boundary",
    )
    return {"system": system, "machine": machine, "euid": euid}


def _read_mountinfo() -> Tuple[MountInfo, ...]:
    try:
        text = Path("/proc/self/mountinfo").read_text(encoding="utf-8")
    except OSError as err:
        raise LinuxDedupeFaultError(
            "proc_unavailable",
            f"cannot read /proc/self/mountinfo: {err}",
            errno=err.errno,
        ) from err
    return parse_mountinfo(text)


def read_mountinfo() -> Tuple[MountInfo, ...]:
    """Public read-only mount table for the caller's fixture/volume validation."""

    return _read_mountinfo()


def capture_file_identity(
    path: Path, fixture_root: Path, *, expected_size: int
) -> FileIdentity:
    """Capture a no-symlink regular single-link identity inside the fixture."""

    try:
        info = path.lstat()
    except OSError as err:
        raise LinuxDedupeFaultError(
            "fixture_file_missing", f"cannot stat {path}: {err}", errno=err.errno
        ) from err
    _require(
        stat.S_ISREG(info.st_mode),
        "fixture_file_not_regular",
        f"{path} is not a regular file",
    )
    _require(
        info.st_nlink == 1,
        "fixture_file_hardlinked",
        f"{path} has {info.st_nlink} hard links",
    )
    _require(
        path_is_within(path, fixture_root),
        "plan_path_outside_fixture",
        f"{path} is not inside the validated fixture {fixture_root}",
    )
    _require(
        info.st_size == expected_size,
        "fixture_file_size_mismatch",
        f"{path} is {info.st_size} bytes; plan says {expected_size}",
    )
    return FileIdentity(
        dev=info.st_dev,
        ino=info.st_ino,
        mode=info.st_mode,
        nlink=info.st_nlink,
        size=info.st_size,
    )


def _preflight_plan(document: PlanDocument) -> PreparedPlan:
    _require(
        len(document.pairs) >= 2,
        "plan_needs_later_pair",
        "the witness requires at least two planned pairs",
    )
    fixture_root = Path(os.path.realpath(document.fixture_root))
    volume_root = Path(os.path.realpath(document.volume_root))
    _require(
        fixture_root.is_dir(),
        "fixture_root_missing",
        f"fixture root is not a directory: {fixture_root}",
    )
    mounts = _read_mountinfo()
    fixture_mount = mount_for(fixture_root, mounts)
    _require(
        fixture_mount.fstype == "xfs",
        "fixture_not_xfs",
        f"fixture mount {fixture_mount.mountpoint} is {fixture_mount.fstype!r}, not xfs",
    )
    _require(
        fixture_mount.mountpoint == volume_root,
        "volume_root_not_mountpoint",
        f"volume_root {volume_root} must equal the XFS mountpoint {fixture_mount.mountpoint}",
    )
    _require(
        path_is_within(fixture_root, volume_root),
        "fixture_outside_volume",
        f"fixture root {fixture_root} is outside measured volume {volume_root}",
    )
    try:
        fixture_info = fixture_root.lstat()
        volume_info = volume_root.lstat()
    except OSError as err:
        raise LinuxDedupeFaultError(
            "fixture_root_missing",
            f"cannot stat the validated fixture: {err}",
            errno=err.errno,
        ) from err
    _require(
        (os.major(fixture_info.st_dev), os.minor(fixture_info.st_dev))
        == (fixture_mount.major, fixture_mount.minor),
        "fixture_device_mismatch",
        "fixture root device does not match the mountinfo device",
    )
    _require(
        fixture_info.st_dev == volume_info.st_dev,
        "fixture_device_mismatch",
        "volume_root and fixture root are on different devices",
    )

    prepared_pairs: List[PreparedPair] = []
    for index, pair in enumerate(document.pairs):
        source = Path(os.path.realpath(pair.source))
        destination = Path(os.path.realpath(pair.destination))
        _require(
            source == pair.source and destination == pair.destination,
            "plan_path_not_canonical",
            f"pair {index} paths must already be canonical absolute paths without symlinks",
        )
        _require(
            path_is_within(source, fixture_root),
            "plan_path_outside_fixture",
            f"pair {index} source is outside the fixture: {source}",
        )
        _require(
            path_is_within(destination, fixture_root),
            "plan_path_outside_fixture",
            f"pair {index} destination is outside the fixture: {destination}",
        )
        source_identity = capture_file_identity(
            source, fixture_root, expected_size=pair.size
        )
        destination_identity = capture_file_identity(
            destination, fixture_root, expected_size=pair.size
        )
        _require(
            source_identity.dev == destination_identity.dev,
            "plan_pair_cross_device",
            f"pair {index} endpoints are on different devices",
        )
        _require(
            source_identity.dev == fixture_info.st_dev,
            "fixture_device_mismatch",
            f"pair {index} is not on the validated fixture device",
        )
        _require(
            (source_identity.dev, source_identity.ino)
            != (destination_identity.dev, destination_identity.ino),
            "plan_pair_same_inode",
            f"pair {index} endpoints refer to the same inode",
        )
        prepared_pairs.append(
            PreparedPair(
                index=index,
                pair=pair,
                source_identity=source_identity,
                destination_identity=destination_identity,
            )
        )

    for lock in document.locks:
        _require(
            lock.is_absolute(),
            "lock_path_not_absolute",
            f"lock path must be absolute: {lock}",
        )
        try:
            info = lock.lstat()
        except OSError as err:
            raise LinuxDedupeFaultError(
                "lock_missing", f"cannot stat lock {lock}: {err}", errno=err.errno
            ) from err
        _require(
            stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
            "lock_not_regular",
            f"lock {lock} must be a single-link regular file",
        )

    return PreparedPlan(
        document=document,
        fixture_root=fixture_root,
        volume_root=volume_root,
        mount=fixture_mount,
        pairs=tuple(prepared_pairs),
    )


def _revalidate_prepared(prepared: PreparedPlan) -> None:
    """Recheck identities immediately before the child is forked."""

    for prepared_pair in prepared.pairs:
        pair = prepared_pair.pair
        for path, expected, label in (
            (pair.source, prepared_pair.source_identity, "source"),
            (pair.destination, prepared_pair.destination_identity, "destination"),
        ):
            try:
                info = path.lstat()
            except OSError as err:
                raise LinuxDedupeFaultError(
                    "plan_changed_before_spawn",
                    f"cannot stat {label} {path} before spawn: {err}",
                    errno=err.errno,
                ) from err
            actual = FileIdentity(
                info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size
            )
            _require(
                actual == expected,
                "plan_changed_before_spawn",
                f"{label} identity changed before spawn: {path}",
            )
    for lock in prepared.document.locks:
        try:
            info = lock.lstat()
        except OSError as err:
            raise LinuxDedupeFaultError(
                "lock_identity_changed",
                f"lock disappeared before spawn: {lock}: {err}",
                errno=err.errno,
            ) from err
        _require(
            stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
            "lock_identity_changed",
            f"lock is no longer a single-link regular file: {lock}",
        )


def _validate_private_dir(path: Path) -> None:
    try:
        info = path.lstat()
    except OSError as err:
        raise LinuxDedupeFaultError(
            "evidence_dir_unavailable", f"cannot stat {path}: {err}", errno=err.errno
        ) from err
    _require(
        stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode),
        "evidence_dir_unsafe",
        f"{path} is not a real directory",
    )
    _require(
        info.st_uid == os.geteuid(),
        "evidence_dir_unsafe",
        f"{path} is not owned by the invoking user",
    )
    _require(
        info.st_mode & 0o022 == 0,
        "evidence_dir_unsafe",
        f"{path} is writable by group or other",
    )


def _nearest_existing_stat(path: Path) -> os.stat_result:
    current = Path(os.path.abspath(path))
    while True:
        try:
            return current.stat()
        except FileNotFoundError:
            parent = current.parent
            if parent == current:
                raise
            current = parent


def _prepare_evidence(
    evidence_dir: Path, audit_path: Path, prepared: PreparedPlan
) -> Dict[str, Any]:
    evidence_dir = Path(os.path.abspath(evidence_dir))
    _require(
        evidence_dir.is_absolute(),
        "evidence_dir_not_absolute",
        "evidence_dir must be absolute",
    )
    fixture_device = prepared.fixture_root.stat().st_dev
    try:
        evidence_ancestor = _nearest_existing_stat(evidence_dir)
    except OSError as err:
        raise LinuxDedupeFaultError(
            "evidence_dir_unavailable",
            f"cannot resolve evidence_dir ancestor: {err}",
            errno=err.errno,
        ) from err
    _require(
        evidence_ancestor.st_dev != fixture_device,
        "evidence_on_measured_device",
        f"evidence_dir {evidence_dir} is on the measured XFS device",
    )
    _require(
        Path(os.path.realpath(evidence_dir)) == evidence_dir,
        "evidence_dir_symlink",
        f"evidence_dir must not traverse symlinks: {evidence_dir}",
    )
    try:
        evidence_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError as err:
        raise LinuxDedupeFaultError(
            "evidence_dir_unavailable",
            f"cannot create evidence_dir {evidence_dir}: {err}",
            errno=err.errno,
        ) from err
    _validate_private_dir(evidence_dir)
    _require(
        evidence_dir.stat().st_dev != fixture_device,
        "evidence_on_measured_device",
        f"evidence_dir {evidence_dir} landed on the measured XFS device",
    )

    audit_path = Path(os.path.abspath(audit_path))
    _require(
        audit_path.is_absolute(),
        "audit_path_not_absolute",
        "audit_path must be absolute",
    )
    _validate_private_dir(audit_path.parent)
    _require(
        audit_path.parent.stat().st_dev != fixture_device,
        "audit_on_measured_device",
        f"audit_path {audit_path} is on the measured XFS device",
    )
    _require(
        Path(os.path.realpath(audit_path)) == audit_path,
        "audit_path_symlink",
        f"audit_path must not traverse symlinks: {audit_path}",
    )
    _require(
        not audit_path.exists(),
        "audit_path_exists",
        f"audit_path must not exist before the witness run: {audit_path}",
    )

    stdout_path = evidence_dir / "stdout.raw"
    stderr_path = evidence_dir / "stderr.raw"
    audit_raw_path = evidence_dir / "audit.raw.jsonl"
    report_path = evidence_dir / "witness.json"
    for path in (stdout_path, stderr_path, audit_raw_path, report_path):
        _require(
            audit_path != path,
            "audit_path_conflict",
            f"audit_path must be distinct from raw evidence path: {path}",
        )
        _require(
            not path.exists(),
            "evidence_path_exists",
            f"evidence path already exists: {path}",
        )

    audit_fd: Optional[int] = None
    stdout_fd: Optional[int] = None
    stderr_fd: Optional[int] = None
    try:
        audit_fd = os.open(
            audit_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600
        )
        stdout_fd = os.open(
            stdout_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600
        )
        stderr_fd = os.open(
            stderr_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600
        )
    except OSError as err:
        for fd in (audit_fd, stdout_fd, stderr_fd):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        raise LinuxDedupeFaultError(
            "evidence_path_unavailable",
            f"cannot create raw evidence paths: {err}",
            errno=err.errno,
        ) from err
    os.close(audit_fd)
    audit_fd = None
    return {
        "dir": str(evidence_dir),
        "stdout": {"path": str(stdout_path), "fd": stdout_fd},
        "stderr": {"path": str(stderr_path), "fd": stderr_fd},
        "audit": {"path": str(audit_path), "raw_path": str(audit_raw_path)},
        "report_path": str(report_path),
    }


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _file_evidence(path: Path) -> Dict[str, Any]:
    """Describe one raw evidence file without failing the primary verdict."""

    try:
        data = path.read_bytes()
    except OSError as err:
        return {"path": str(path), "exists": False, "error": str(err)}
    return {
        "path": str(path),
        "exists": True,
        "size": len(data),
        "sha256": _sha256_bytes(data),
    }


def _preserve_audit(evidence: Mapping[str, Any]) -> None:
    audit = evidence.get("audit") or {}
    source = Path(str(audit.get("path")))
    target = Path(str(audit.get("raw_path")))
    if not source.exists():
        return
    try:
        data = source.read_bytes()
        temporary = target.with_name(target.name + f".tmp-{os.getpid()}")
        temporary.write_bytes(data)
        os.replace(temporary, target)
    except OSError:
        # The original audit path is still caller evidence; a copy failure is
        # reported through the raw-audit evidence object, not silently hidden.
        return


def _write_report(evidence: Mapping[str, Any], report: Dict[str, Any]) -> None:
    target = Path(str(evidence.get("report_path") or ""))
    if not target.name:
        return
    temporary = target.with_name(target.name + f".tmp-{os.getpid()}")
    try:
        temporary.write_text(
            json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        os.replace(temporary, target)
    except OSError as err:
        raise LinuxDedupeFaultError(
            "evidence_report_write_failed",
            f"cannot write witness report {target}: {err}",
            errno=err.errno,
            report=report,
        ) from err


def _verify_locks(prepared: PreparedPlan, before: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    after: List[Dict[str, Any]] = []
    for index, lock in enumerate(prepared.document.locks):
        try:
            info = lock.lstat()
        except OSError as err:
            raise LinuxDedupeFaultError(
                "lock_identity_changed",
                f"lock disappeared during the witness run: {lock}: {err}",
                errno=err.errno,
            ) from err
        current = {
            "path": str(lock),
            "dev": info.st_dev,
            "ino": info.st_ino,
            "size": info.st_size,
            "mode": stat.S_IMODE(info.st_mode),
            "nlink": info.st_nlink,
            "mtime_ns": info.st_mtime_ns,
        }
        previous = before[index] if index < len(before) else {}
        _require(
            current["dev"] == previous.get("dev")
            and current["ino"] == previous.get("ino")
            and stat.S_ISREG(info.st_mode)
            and info.st_nlink == 1,
            "lock_identity_changed",
            f"lock identity changed during the witness run: {lock}",
        )
        after.append(
            {
                **current,
                "before": {
                    "dev": previous.get("dev"),
                    "ino": previous.get("ino"),
                    "size": previous.get("size"),
                    "mode": previous.get("mode"),
                    "nlink": previous.get("nlink"),
                    "mtime_ns": previous.get("mtime_ns"),
                },
                "identity_unchanged": True,
            }
        )
    return after


def _capture_locks(prepared: PreparedPlan) -> List[Dict[str, Any]]:
    captured: List[Dict[str, Any]] = []
    for lock in prepared.document.locks:
        try:
            info = lock.lstat()
        except OSError as err:
            raise LinuxDedupeFaultError(
                "lock_missing", f"cannot stat lock {lock}: {err}", errno=err.errno
            ) from err
        captured.append(
            {
                "path": str(lock),
                "dev": info.st_dev,
                "ino": info.st_ino,
                "size": info.st_size,
                "mode": stat.S_IMODE(info.st_mode),
                "nlink": info.st_nlink,
                "mtime_ns": info.st_mtime_ns,
            }
        )
    return captured


def _parse_audit_lines(data: bytes) -> List[Dict[str, Any]]:
    _require(
        data.endswith(b"\n"),
        "audit_incomplete",
        "audit log has no complete trailing newline",
    )
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as err:
        raise LinuxDedupeFaultError("audit_malformed", f"audit log is not UTF-8: {err}") from err
    records: List[Dict[str, Any]] = []
    for index, line in enumerate(text.splitlines()):
        if not line:
            _error("audit_malformed", f"audit line {index + 1} is empty")
        try:
            record = json.loads(line)
        except json.JSONDecodeError as err:
            raise LinuxDedupeFaultError(
                "audit_malformed", f"audit line {index + 1} is not JSON: {err}"
            ) from err
        _require(
            isinstance(record, dict),
            "audit_malformed",
            f"audit line {index + 1} is not an object",
        )
        records.append(record)
    return records


def verify_audit_pair(
    data: bytes,
    pair: PlanPair,
    *,
    started_unix_ms: int,
    ended_unix_ms: int,
) -> Dict[str, Any]:
    """Select exactly one matching successful ``dedupe-clone`` record."""

    records = _parse_audit_lines(data)
    matching: List[Dict[str, Any]] = []
    destination = os.path.realpath(pair.destination)
    source = os.path.realpath(pair.source)
    for record in records:
        path_value = record.get("path")
        source_value = record.get("source")
        if isinstance(path_value, str) and not os.path.isabs(path_value):
            _error("audit_mismatch", "audit record path is not absolute")
        if isinstance(source_value, str) and not os.path.isabs(source_value):
            _error("audit_mismatch", "audit record source is not absolute")
        path_matches = isinstance(path_value, str) and (
            os.path.realpath(path_value) == destination
        )
        same_pair = (
            path_matches
            and isinstance(source_value, str)
            and os.path.realpath(source_value) == source
        )
        if record.get("action") != AUDIT_ACTION:
            if path_matches:
                _error("audit_mismatch", "pair audit record is not dedupe-clone")
            continue
        if not isinstance(path_value, str) or not isinstance(source_value, str):
            _error(
                "audit_mismatch",
                "dedupe-clone record must carry string path and source",
            )
        if record.get("schema") != AUDIT_SCHEMA:
            _error("audit_mismatch", "audit record has an unknown schema")
        if record.get("command") != "dedupe":
            _error("audit_mismatch", "audit record command is not dedupe")
        if path_matches and record.get("status") != "ok":
            _error(
                "audit_mismatch",
                f"a {record.get('status')!r} record exists for the completed pair",
            )
        if not same_pair:
            continue
        if record.get("status") != "ok":
            _error("audit_mismatch", "completed pair audit status is not ok")
        if type(record.get("bytes")) is not int or record.get("bytes") != pair.size:
            _error(
                "audit_mismatch",
                f"audit bytes {record.get('bytes')!r} do not match plan size {pair.size}",
            )
        if record.get("error") is not None:
            _error("audit_mismatch", "successful audit record carries an error")
        timestamp = record.get("ts_unix_ms")
        if type(timestamp) is not int:
            _error("audit_mismatch", "audit record has no integer timestamp")
        if timestamp < started_unix_ms - AUDIT_WINDOW_SLACK_MS:
            _error("audit_out_of_window", "audit record predates the invocation window")
        if timestamp > ended_unix_ms + AUDIT_WINDOW_SLACK_MS:
            _error("audit_out_of_window", "audit record postdates the invocation window")
        matching.append(record)
    _require(
        len(matching) == 1,
        "audit_duplicate" if len(matching) > 1 else "audit_missing",
        f"expected exactly one successful audit record for {pair.destination}, found {len(matching)}",
    )
    return matching[0]


def verify_audit_completion(
    data: bytes,
    pairs: Sequence[PlanPair],
    completed_indexes: Sequence[int],
    *,
    started_unix_ms: int,
    ended_unix_ms: int,
) -> List[Dict[str, Any]]:
    """Prove the audit log is an exact bijection to completed full-file pairs.

    ``completed_indexes`` are whole-file plan operands, never individual
    ``FIDEDUPERANGE`` chunks.  Exactly one ``dedupe-clone`` ``ok`` record must
    exist for each completed pair, and no record may describe an uncompleted,
    unknown, duplicate, failed, or non-clone operation.
    """

    completed = sorted(set(int(index) for index in completed_indexes))
    _require(
        bool(completed),
        "audit_missing",
        "no completed pair was selected for the audit proof",
    )
    _require(
        len(completed) == len(list(completed_indexes))
        and all(0 <= index < len(pairs) for index in completed),
        "audit_unaccounted",
        f"completed indexes {completed_indexes!r} are not distinct plan pairs",
    )
    records = _parse_audit_lines(data)
    by_pair: Dict[int, Dict[str, Any]] = {}
    for record in records:
        if record.get("action") != AUDIT_ACTION:
            _error(
                "audit_unaccounted",
                f"audit contains non-{AUDIT_ACTION} record action "
                f"{record.get('action')!r}",
            )
        if record.get("schema") != AUDIT_SCHEMA:
            _error("audit_mismatch", "audit record has an unknown schema")
        if record.get("command") != "dedupe":
            _error("audit_mismatch", "audit record command is not dedupe")
        path_value = record.get("path")
        source_value = record.get("source")
        _require(
            isinstance(path_value, str) and os.path.isabs(path_value),
            "audit_mismatch",
            "dedupe-clone record path is not absolute",
        )
        _require(
            isinstance(source_value, str) and os.path.isabs(source_value),
            "audit_mismatch",
            "dedupe-clone record source is not absolute",
        )
        destination = os.path.realpath(path_value)
        source = os.path.realpath(source_value)
        index = next(
            (
                candidate
                for candidate, pair in enumerate(pairs)
                if os.path.realpath(pair.destination) == destination
                and os.path.realpath(pair.source) == source
            ),
            None,
        )
        _require(
            index is not None,
            "audit_unaccounted",
            f"audit record for {destination} {source} matches no planned pair",
        )
        assert index is not None
        _require(
            index in completed,
            "audit_unaccounted",
            f"audit record for pair {index} has no completed full-file operation",
        )
        _require(
            index not in by_pair,
            "audit_duplicate",
            f"pair {index} has more than one audit record",
        )
        _require(
            record.get("status") == "ok",
            "audit_mismatch",
            f"completed pair {index} audit status is not ok",
        )
        _require(
            type(record.get("bytes")) is int
            and record.get("bytes") == pairs[index].size,
            "audit_mismatch",
            f"audit bytes {record.get('bytes')!r} do not match plan size "
            f"{pairs[index].size}",
        )
        _require(
            record.get("error") is None,
            "audit_mismatch",
            "successful audit record carries an error",
        )
        timestamp = record.get("ts_unix_ms")
        _require(
            type(timestamp) is int,
            "audit_mismatch",
            "audit record has no integer timestamp",
        )
        _require(
            timestamp >= started_unix_ms - AUDIT_WINDOW_SLACK_MS,
            "audit_out_of_window",
            "audit record predates the invocation window",
        )
        _require(
            timestamp <= ended_unix_ms + AUDIT_WINDOW_SLACK_MS,
            "audit_out_of_window",
            "audit record postdates the invocation window",
        )
        by_pair[index] = record
    missing = sorted(set(completed) - set(by_pair))
    _require(
        not missing,
        "audit_missing",
        f"completed pairs {missing} have no audit record",
    )
    _require(
        len(records) == len(completed),
        "audit_unaccounted",
        f"audit has {len(records)} records for {len(completed)} completed operations",
    )
    return [by_pair[index] for index in completed]


def _identity_matches(info: os.stat_result, identity: FileIdentity) -> bool:
    return (
        info.st_dev == identity.dev
        and info.st_ino == identity.ino
        and info.st_mode == identity.mode
        and info.st_nlink == identity.nlink
        and info.st_size == identity.size
    )


def validate_live_target(
    *,
    fd_path: str,
    fd_stat: os.stat_result,
    pair: PlanPair,
    fixture_root: Path,
    identity: FileIdentity,
    expected_path: Path,
) -> Path:
    """Validate one live ``/proc/<pid>/fd`` target against the immutable plan."""

    _require(
        expected_path in (pair.source, pair.destination),
        "fd_path_mismatch",
        f"expected path {expected_path} is not an endpoint of the planned pair",
    )
    _require(
        not fd_path.endswith(" (deleted)"),
        "fd_unresolved",
        f"live descriptor names a deleted file: {fd_path}",
    )
    _require(
        os.path.isabs(fd_path),
        "fd_unresolved",
        f"live descriptor path is not absolute: {fd_path}",
    )
    resolved = Path(os.path.realpath(fd_path))
    _require(
        path_is_within(resolved, fixture_root),
        "fd_outside_fixture",
        f"live descriptor {resolved} is outside the fixture {fixture_root}",
    )
    _require(
        stat.S_ISREG(fd_stat.st_mode) and fd_stat.st_nlink == 1,
        "fd_not_regular",
        f"live descriptor {resolved} is not a single-link regular file",
    )
    _require(
        _identity_matches(fd_stat, identity),
        "fd_identity_mismatch",
        f"live descriptor identity for {resolved} does not match the preflight plan",
    )
    _require(
        resolved == Path(os.path.realpath(expected_path)),
        "fd_path_mismatch",
        f"live descriptor {resolved} is not the planned path {expected_path}",
    )
    return resolved


def verify_full_file_pair(
    pair: PlanPair,
    source_identity: FileIdentity,
    destination_identity: FileIdentity,
    fixture_root: Path,
) -> Dict[str, Any]:
    """Independently hash both completed endpoints while the child is stopped."""

    hashes: Dict[str, str] = {}
    for path, identity, label in (
        (pair.source, source_identity, "source"),
        (pair.destination, destination_identity, "destination"),
    ):
        try:
            before = path.lstat()
        except OSError as err:
            raise LinuxDedupeFaultError(
                "full_file_identity_changed",
                f"cannot stat {label} {path}: {err}",
                errno=err.errno,
            ) from err
        _require(
            _identity_matches(before, identity)
            and stat.S_ISREG(before.st_mode)
            and before.st_nlink == 1
            and path_is_within(path, fixture_root),
            "full_file_identity_changed",
            f"{label} identity changed before the full-file proof: {path}",
        )
        before_stamp = (before.st_mtime_ns, before.st_ctime_ns)
        try:
            digest = sha256_file(path)
        except OSError as err:
            raise LinuxDedupeFaultError(
                "full_file_unreadable",
                f"cannot hash {label} {path}: {err}",
                errno=err.errno,
            ) from err
        after = path.lstat()
        _require(
            _identity_matches(after, identity)
            and (after.st_mtime_ns, after.st_ctime_ns) == before_stamp,
            "full_file_identity_changed",
            f"{label} identity changed during the full-file proof: {path}",
        )
        hashes[label] = digest
    _require(
        hashes["source"] == hashes["destination"],
        "full_file_digest_mismatch",
        "completed source and destination bytes differ",
    )
    _require(
        hashes["source"] == pair.sha256,
        "full_file_digest_mismatch",
        "completed pair does not match the immutable plan digest",
    )
    return {
        "bytes": pair.size,
        "sha256": hashes["source"],
        "source_sha256": hashes["source"],
        "destination_sha256": hashes["destination"],
    }


class _PairProgress:
    def __init__(self, index: int, pair: PlanPair) -> None:
        self.index = index
        self.pair = pair
        self.covered = 0
        self.chunks: List[Dict[str, Any]] = []
        self._active_request: Optional[DedupeRequest] = None

    @property
    def done(self) -> bool:
        return self.covered == self.pair.size

    def check_entry(self, request: DedupeRequest) -> None:
        _require(
            not self.done,
            "repeated_completed_pair",
            f"pair {self.index} is already complete but received another ioctl",
        )
        _require(
            request.src_offset == self.covered,
            "dedupe_range_gap",
            f"pair {self.index} expects offset {self.covered}, got {request.src_offset}",
        )
        _require(
            request.src_length <= self.pair.size - self.covered,
            "dedupe_range_beyond_file",
            f"pair {self.index} request {request.src_length} bytes beyond {self.pair.size}",
        )
        _require(
            request.bytes_deduped == 0 and request.status == 0,
            "unexpected_dedupe_entry",
            "FIDEDUPERANGE entry info must start at zero bytes and status zero",
        )
        self._active_request = request

    def record_exit(
        self, request: DedupeRequest, exit_info: SyscallInfo
    ) -> None:
        _require(
            self._active_request is not None,
            "unsolicited_ioctl_exit",
            "ioctl exit has no matching entry",
        )
        entry = self._active_request
        _require(
            (
                request.src_offset,
                request.src_length,
                request.dest_count,
                request.dest_fd,
                request.dest_offset,
            )
            == (
                entry.src_offset,
                entry.src_length,
                entry.dest_count,
                entry.dest_fd,
                entry.dest_offset,
            ),
            "dedupe_request_changed",
            "FIDEDUPERANGE request changed between entry and exit",
        )
        _require(
            exit_info.rval == 0 and not exit_info.is_error,
            "fideduperange_ioctl_failed",
            f"FIDEDUPERANGE returned {exit_info.rval} (is_error={exit_info.is_error})",
            errno=(-exit_info.rval) if exit_info.rval is not None and exit_info.rval < 0 else None,
        )
        _require(
            request.status == 0,
            "dedupe_status_differs",
            f"FIDEDUPERANGE status is {request.status}, not FILE_DEDUPE_RANGE_SAME",
        )
        _require(
            request.bytes_deduped > 0,
            "zero_byte_dedupe",
            "FIDEDUPERANGE succeeded but deduplicated zero bytes",
        )
        _require(
            request.bytes_deduped <= request.src_length,
            "dedupe_range_beyond_file",
            "FIDEDUPERANGE reported more bytes than requested",
        )
        new_covered = self.covered + request.bytes_deduped
        _require(
            new_covered <= self.pair.size,
            "dedupe_range_beyond_file",
            "FIDEDUPERANGE covered more bytes than the plan size",
        )
        self.chunks.append(
            {
                "src_offset": request.src_offset,
                "src_length": request.src_length,
                "dest_fd": request.dest_fd,
                "dest_offset": request.dest_offset,
                "bytes_deduped": request.bytes_deduped,
                "status": request.status,
                "rval": 0,
                "is_error": False,
            }
        )
        self.covered = new_covered
        self._active_request = None


class DedupeTracePolicy:
    """Pure stop/full-file state machine, testable without ptrace."""

    def __init__(self, pairs: Sequence[PlanPair]) -> None:
        self._pairs = tuple(pairs)
        self.progress = [_PairProgress(index, pair) for index, pair in enumerate(pairs)]
        self.completed: List[int] = []
        self.active: Optional[int] = None

    def ioctl_entry(self, pair_index: int, request: DedupeRequest) -> str:
        _require(
            self.active is None,
            "missing_syscall_exit",
            "a new ioctl entry arrived before the previous ioctl exit",
        )
        _require(
            0 <= pair_index < len(self.progress),
            "unknown_plan_pair",
            f"pair index {pair_index} is outside the plan",
        )
        _require(
            pair_index not in self.completed,
            "repeated_completed_pair",
            f"pair {pair_index} already completed and must not receive another ioctl",
        )
        progress = self.progress[pair_index]
        progress.check_entry(request)
        for other in self.progress:
            if other.index != pair_index and other.covered > 0 and not other.done:
                _error(
                    "interleaved_pairs",
                    f"pair {pair_index} started while pair {other.index} is incomplete",
                )
        if self.completed:
            return "stop"
        self.active = pair_index
        return "continue"

    def ioctl_exit(self, request: DedupeRequest, exit_info: SyscallInfo) -> bool:
        _require(
            self.active is not None,
            "unsolicited_ioctl_exit",
            "ioctl exit arrived without a matching entry",
        )
        pair_index = self.active
        self.active = None
        progress = self.progress[pair_index]
        progress.record_exit(request, exit_info)
        if progress.done:
            self.completed.append(pair_index)
        return progress.done


@dataclass
class _ActiveIoctl:
    pair_index: int
    address: int
    entry: DedupeRequest


_PTRACE_FUNCTION: Optional[Any] = None


def _libc_ptrace() -> Any:
    global _PTRACE_FUNCTION
    if _PTRACE_FUNCTION is not None:
        return _PTRACE_FUNCTION
    libc = ctypes.CDLL(None, use_errno=True)
    function = getattr(libc, "ptrace", None)
    if function is None:
        _error(
            "ptrace_syscall_info_unavailable",
            "libc does not expose ptrace on this host",
        )
    function.restype = ctypes.c_long
    function.argtypes = [
        ctypes.c_uint,
        ctypes.c_uint,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    _PTRACE_FUNCTION = function
    return function


def _ptrace(request: int, pid: int, address: int = 0, data: int = 0) -> int:
    function = _libc_ptrace()
    ctypes.set_errno(0)
    result = function(
        request,
        pid,
        ctypes.c_void_p(address),
        ctypes.c_void_p(data),
    )
    if result == -1:
        errno_value = ctypes.get_errno()
        raise LinuxDedupeFaultError(
            ptrace_error_code(errno_value),
            f"ptrace request 0x{request:x} failed for pid {pid}",
            errno=errno_value,
        )
    return int(result)


def _child_traceme() -> None:
    """Make the forked child traced.  ``PTRACE_TRACEME`` always uses pid 0."""

    _ptrace(PTRACE_TRACEME, 0)


def _wait_status(
    pid: int,
    deadline: float,
    phase: str,
    *,
    on_lost: Optional[Callable[[], None]] = None,
) -> int:
    while True:
        try:
            waited, status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError as err:
            if on_lost is not None:
                on_lost()
            raise LinuxDedupeFaultError(
                "ptrace_child_lost", f"waitpid lost child {pid}", errno=err.errno
            ) from err
        if waited == pid:
            return status
        if time.monotonic() > deadline:
            raise LinuxDedupeFaultError(
                "timeout", f"timed out waiting for the child during {phase}"
            )
        time.sleep(0.001)


def _status_description(status: int) -> Dict[str, Any]:
    return {
        "raw": status,
        "exited": os.WIFEXITED(status),
        "signaled": os.WIFSIGNALED(status),
        "stopped": os.WIFSTOPPED(status),
        "exit_code": os.WEXITSTATUS(status) if os.WIFEXITED(status) else None,
        "term_signal": os.WTERMSIG(status) if os.WIFSIGNALED(status) else None,
        "stop_signal": os.WSTOPSIG(status) if os.WIFSTOPPED(status) else None,
    }


class _Witness:
    def __init__(
        self,
        *,
        command: Sequence[str],
        document: PlanDocument,
        audit_path: Path,
        evidence_dir: Path,
        timeout_s: float,
        env: Optional[Mapping[str, str]],
        cwd: Optional[Path],
    ) -> None:
        self.command = [str(part) for part in command]
        self.document = document
        self.audit_path = Path(os.path.abspath(audit_path))
        self.evidence_dir = Path(os.path.abspath(evidence_dir))
        self.timeout_s = float(timeout_s)
        self.env = dict(os.environ if env is None else env)
        self.cwd = Path(cwd) if cwd is not None else Path(os.getcwd())
        if not self.cwd.is_absolute():
            self.cwd = Path(os.path.abspath(self.cwd))
        self.state: Dict[str, Any] = {
            "schema": WITNESS_SCHEMA,
            "marker": MARKER_LOCK,
            "ok": False,
            "credit": False,
            "started_unix_ms": int(time.time() * 1000),
            "ended_unix_ms": None,
            "host": {},
            "scope": {
                "platform": "linux-x86_64",
                "filesystem": "xfs",
                "trace": "own-child-ptrace-get-syscall-info",
                "privilege": "unprivileged",
                "arbitrary_attach": False,
                "measured_volume_boundary": None,
            },
            "plan": {},
            "command": self.command,
            "child": None,
            "counts": {
                "fideduperange_entries": 0,
                "fideduperange_exits": 0,
                "other_ioctls": 0,
                "other_syscalls": 0,
                "completed_pairs": 0,
                "later_pair_entry": 0,
            },
            "completed_pairs": [],
            "live_fds": [],
            "stopped_at": None,
            "kill": None,
            "cleanup": None,
            "locks": [],
            "evidence": {},
            "error": None,
        }
        self.prepared: Optional[PreparedPlan] = None
        self.evidence: Dict[str, Any] = {}
        self.policy: Optional[DedupeTracePolicy] = None
        self.active: Optional[_ActiveIoctl] = None
        self.pid: Optional[int] = None
        self.reaped = False
        self.mem_fd: Optional[int] = None
        self.raw_fds: List[int] = []
        self._stage = "preflight"
        self._child_started = False

    # -- setup ---------------------------------------------------------

    def _check_command(self, executable: Path) -> Dict[str, Any]:
        _require(
            bool(self.command) and self.command[0] and "\x00" not in self.command[0],
            "command_invalid",
            "command must be a non-empty argv",
        )
        _require(
            Path(self.command[0]).is_absolute(),
            "command_must_be_absolute",
            f"Ferun executable must be absolute: {self.command[0]!r}",
        )
        resolved = Path(os.path.realpath(self.command[0]))
        _require(
            resolved == executable,
            "command_executable_mismatch",
            "argv[0] resolved to a different executable than preflight",
        )
        _require(
            "dedupe" in self.command[1:],
            "command_not_dedupe",
            "command must invoke the Ferun dedupe subcommand",
        )
        _require(
            "--apply" in self.command[1:],
            "command_not_apply",
            "command must contain --apply; a dry run cannot produce FIDEDUPERANGE",
        )
        audit_argument = os.path.abspath(str(self.audit_path))
        found = False
        for index, argument in enumerate(self.command[1:], start=1):
            if argument == "--audit":
                _require(
                    index + 1 < len(self.command),
                    "command_audit_argument_missing",
                    "--audit has no following path",
                )
                found = os.path.abspath(self.command[index + 1]) == audit_argument
            elif argument.startswith("--audit="):
                found = os.path.abspath(argument.split("=", 1)[1]) == audit_argument
        _require(
            found,
            "command_audit_argument_mismatch",
            f"command must pass --audit {audit_argument}",
        )
        try:
            info = resolved.lstat()
        except OSError as err:
            raise LinuxDedupeFaultError(
                "command_executable_missing",
                f"cannot stat Ferun executable {resolved}: {err}",
                errno=err.errno,
            ) from err
        _require(
            stat.S_ISREG(info.st_mode) and os.access(resolved, os.X_OK),
            "command_executable_invalid",
            f"{resolved} is not an executable regular file",
        )
        try:
            with resolved.open("rb") as stream:
                header = stream.read(20)
        except OSError as err:
            raise LinuxDedupeFaultError(
                "command_executable_missing",
                f"cannot read Ferun executable {resolved}: {err}",
                errno=err.errno,
            ) from err
        _require(
            len(header) == 20
            and header[:4] == b"\x7fELF"
            and header[4] == 2
            and header[5] == 1
            and int.from_bytes(header[18:20], "little") == 62,
            "command_not_linux_x86_64_elf",
            f"{resolved} is not a little-endian ELF64 x86_64 executable",
        )
        try:
            digest = sha256_file(resolved)
        except OSError as err:
            raise LinuxDedupeFaultError(
                "command_executable_missing",
                f"cannot hash Ferun executable {resolved}: {err}",
                errno=err.errno,
            ) from err
        return {
            "path": str(resolved),
            "dev": info.st_dev,
            "ino": info.st_ino,
            "size": info.st_size,
            "sha256": digest,
        }

    def _enter(self) -> None:
        self._stage = "host"
        host = require_supported_host()
        self.state["host"] = host
        self._stage = "plan"
        prepared = _preflight_plan(self.document)
        self.prepared = prepared
        self.state["scope"]["measured_volume_boundary"] = str(
            prepared.mount.mountpoint
        )
        self.state["plan"] = {
            "path": str(self.document.plan_path),
            "sha256": self.document.plan_sha256,
            "fixture_root": str(prepared.fixture_root),
            "volume_root": str(prepared.volume_root),
            "mount": {
                "mountpoint": str(prepared.mount.mountpoint),
                "fstype": prepared.mount.fstype,
                "source": prepared.mount.source,
                "major": prepared.mount.major,
                "minor": prepared.mount.minor,
            },
            "pairs": [
                {
                    "index": item.index,
                    "source": str(item.pair.source),
                    "destination": str(item.pair.destination),
                    "size": item.pair.size,
                    "sha256": item.pair.sha256,
                    "source_identity": dataclass_dict(item.source_identity),
                    "destination_identity": dataclass_dict(item.destination_identity),
                }
                for item in prepared.pairs
            ],
            "locks": [str(lock) for lock in self.document.locks],
        }
        self.state["locks"] = _capture_locks(prepared)
        self._stage = "command"
        _require(
            bool(self.command),
            "command_invalid",
            "command must be a non-empty argv",
        )
        executable = self._check_command(Path(os.path.realpath(self.command[0])))
        self.state["command"] = {
            "argv": self.command,
            "executable": executable,
            "cwd": str(self.cwd),
            "env_keys": sorted(self.env),
        }
        _require(
            self.cwd.is_dir(),
            "command_cwd_missing",
            f"working directory is not a directory: {self.cwd}",
        )
        self._stage = "evidence"
        self.evidence = _prepare_evidence(
            self.evidence_dir, self.audit_path, prepared
        )
        self.state["evidence"] = self.evidence
        self._revalidate_before_spawn()

    def _revalidate_before_spawn(self) -> None:
        assert self.prepared is not None
        self._stage = "revalidate"
        _revalidate_prepared(self.prepared)
        # The audit file was created by the witness immediately before spawn.
        info = self.audit_path.lstat()
        latest = self.state["plan"]["pairs"]
        for index, pair in enumerate(latest):
            for key in ("source", "destination"):
                _require(
                    Path(pair[key]).exists(),
                    "plan_changed_before_spawn",
                    f"pair {index} {key} disappeared before spawn",
                )
        _require(
            stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
            "audit_path_invalid",
            "the freshly created audit path is not a single-link regular file",
        )

    # -- child ---------------------------------------------------------

    def _fork(self) -> int:
        assert self.prepared is not None
        stdout_fd = int(self.evidence["stdout"]["fd"])
        stderr_fd = int(self.evidence["stderr"]["fd"])
        error_read, error_write = os.pipe()
        pid = os.fork()
        if pid == 0:  # pragma: no cover - exercised only on a Linux child
            stage = 0
            try:
                os.close(error_read)
                stage = 1
                _child_traceme()
                stage = 2
                devnull = os.open(os.devnull, os.O_RDONLY)
                os.dup2(devnull, 0)
                os.dup2(stdout_fd, 1)
                os.dup2(stderr_fd, 2)
                os.close(devnull)
                for fd in {stdout_fd, stderr_fd}:
                    if fd > 2:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
                os.chdir(self.cwd)
                stage = 3
                os.execve(self.command[0], self.command, self.env)
            except BaseException as err:  # noqa: BLE001 - child must never run Python
                code = getattr(err, "errno", None) or errno_module.EIO
                try:
                    os.write(error_write, struct.pack("<ii", stage, int(code)))
                except OSError:
                    pass
                os._exit(127)
        os.close(error_write)
        self.raw_fds = [error_read]
        return pid

    def _read_child_error(self) -> Tuple[int, Optional[int]]:
        if not self.raw_fds:
            return 0, None
        fd = self.raw_fds[0]
        try:
            data = os.read(fd, 8)
        except OSError:
            return 0, None
        if len(data) != 8:
            return 0, None
        stage, errno_value = struct.unpack("<ii", data)
        return stage, errno_value

    def _child_error(self, status: int) -> None:
        description = _status_description(status)
        stage, child_errno = self._read_child_error()
        if description["exited"]:
            code = "child_exec_failed"
            detail = f"Ferun child exited {description['exit_code']} before any trace stop"
        else:
            code = "child_start_failed"
            detail = f"Ferun child terminated before any trace stop: {description}"
        if stage == 1 and child_errno in (
            errno_module.EPERM,
            errno_module.EACCES,
        ):
            code = "ptrace_permission_denied"
            detail = "the child could not PTRACE_TRACEME; ptrace is not permitted"
        elif stage == 1 and child_errno == errno_module.ENOSYS:
            code = "ptrace_syscall_info_unavailable"
            detail = "ptrace is unavailable on this kernel"
        elif stage >= 2 and child_errno:
            detail = (
                f"Ferun child failed before exec (stage {stage}, errno {child_errno}); "
                f"status {description}"
            )
        raise LinuxDedupeFaultError(code, detail, errno=child_errno)

    def _mark_child_lost(self) -> None:
        """Remember an ECHILD child so cleanup never signals a stale pid."""

        self.reaped = True
        child = self.state.get("child")
        if not isinstance(child, dict):
            child = {"pid": self.pid, "parent_pid": os.getpid()}
            self.state["child"] = child
        child["reaped"] = True
        child["lost"] = True

    def _record_terminal_status(self, status: int, phase: str) -> Dict[str, Any]:
        """Record a waitpid terminal status before raising an error."""

        description = _status_description(status)
        self.reaped = True
        child = self.state.get("child")
        if not isinstance(child, dict):
            child = {"pid": self.pid, "parent_pid": os.getpid()}
            self.state["child"] = child
        child["reaped"] = True
        child["terminal"] = description
        child["terminal_phase"] = phase
        return description

    def _spawn(self) -> None:
        self._stage = "spawn"
        # Resolve libc.ptrace in the parent before fork so the child performs
        # only the minimal TRACEME/exec sequence.
        _libc_ptrace()
        try:
            pid = self._fork()
        except OSError as err:
            raise LinuxDedupeFaultError(
                "fork_failed", f"cannot fork Ferun child: {err}", errno=err.errno
            ) from err
        self.pid = pid
        self._child_started = True
        status = _wait_status(
            pid,
            time.monotonic() + CHILD_START_TIMEOUT_S,
            "child start",
            on_lost=self._mark_child_lost,
        )
        if not os.WIFSTOPPED(status):
            self._record_terminal_status(status, "child-start")
            self._child_error(status)
        first_stop = _status_description(status)
        self.state["child"] = {
            "pid": pid,
            "parent_pid": os.getpid(),
            "first_stop": first_stop,
            "reaped": False,
        }
        _require(
            first_stop["stop_signal"] == signal.SIGTRAP,
            "unexpected_child_start_stop",
            f"child first stopped with signal {first_stop['stop_signal']}, not SIGTRAP",
        )
        self._verify_own_child()
        self._stage = "ptrace-options"
        _ptrace(
            PTRACE_SETOPTIONS,
            pid,
            0,
            PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL,
        )
        self._verify_own_child()
        self._stage = "child-executable"
        self._verify_child_executable()
        try:
            self.mem_fd = os.open(f"/proc/{pid}/mem", os.O_RDONLY | os.O_CLOEXEC)
        except OSError as err:
            raise LinuxDedupeFaultError(
                "child_memory_unavailable",
                f"cannot open /proc/{pid}/mem while stopped: {err}",
                errno=err.errno,
            ) from err
        self.policy = DedupeTracePolicy([item.pair for item in self.prepared.pairs])
        self.state["counts"]["fideduperange_entries"] = 0
        self.state["counts"]["fideduperange_exits"] = 0

    def _verify_own_child(self) -> None:
        assert self.pid is not None
        try:
            status_text = Path(f"/proc/{self.pid}/status").read_text(encoding="utf-8")
        except OSError as err:
            raise LinuxDedupeFaultError(
                "proc_unavailable",
                f"cannot read child status: {err}",
                errno=err.errno,
            ) from err
        values: Dict[str, str] = {}
        for line in status_text.splitlines():
            key, separator, value = line.partition(":")
            if separator:
                values[key] = value.strip()
        _require(
            values.get("PPid") == str(os.getpid()),
            "not_direct_child",
            f"traced process {self.pid} is not this process's direct child",
        )
        _require(
            values.get("TracerPid") == str(os.getpid()),
            "not_sole_tracer",
            f"traced process {self.pid} has TracerPid {values.get('TracerPid')!r}",
        )
        uid_values = values.get("Uid", "").split()
        expected_euid = os.geteuid()
        _require(
            len(uid_values) == 4
            and all(int(value) == expected_euid for value in uid_values),
            "child_privilege_changed",
            f"traced process {self.pid} Uid {values.get('Uid')!r} is not the unprivileged euid {expected_euid}",
        )
        self.state["child"]["tracer_pid"] = int(values["TracerPid"])
        self.state["child"]["ppid"] = int(values["PPid"])
        self.state["child"]["uid"] = [int(value) for value in uid_values]

    def _verify_child_executable(self) -> None:
        assert self.pid is not None
        assert self.prepared is not None
        try:
            link = os.readlink(f"/proc/{self.pid}/exe")
        except OSError as err:
            raise LinuxDedupeFaultError(
                "child_executable_unresolved",
                f"cannot resolve child executable: {err}",
                errno=err.errno,
            ) from err
        _require(
            not link.endswith(" (deleted)"),
            "child_executable_unresolved",
            "child executable was unlinked before the witness could verify it",
        )
        resolved = Path(os.path.realpath(link))
        expected = Path(self.state["command"]["executable"]["path"])
        _require(
            resolved == expected,
            "child_executable_mismatch",
            f"traced child runs {resolved}, expected {expected}",
        )
        info = resolved.stat()
        expected_info = self.state["command"]["executable"]
        _require(
            (info.st_dev, info.st_ino, info.st_size)
            == (expected_info["dev"], expected_info["ino"], expected_info["size"]),
            "child_executable_mismatch",
            "child executable identity changed after preflight",
        )
        child_sha256 = sha256_file(resolved)
        _require(
            child_sha256 == expected_info["sha256"],
            "child_executable_mismatch",
            "child executable bytes changed after preflight",
        )
        self.state["child"]["executable"] = str(resolved)
        self.state["child"]["executable_sha256"] = child_sha256

    # -- trace ---------------------------------------------------------

    def _read_memory(self, address: int) -> bytes:
        _require(
            self.mem_fd is not None,
            "child_memory_unavailable",
            "child memory descriptor is not open",
        )
        try:
            data = os.pread(int(self.mem_fd), DEDUPE_REQUEST_SIZE, int(address))
        except OSError as err:
            raise LinuxDedupeFaultError(
                "child_memory_unavailable",
                f"cannot read FIDEDUPERANGE at 0x{address:x}: {err}",
                errno=err.errno,
            ) from err
        _require(
            len(data) == DEDUPE_REQUEST_SIZE,
            "child_memory_unavailable",
            f"short read of FIDEDUPERANGE at 0x{address:x}",
        )
        return data

    def _fd_target(self, fd: int) -> Tuple[str, os.stat_result]:
        assert self.pid is not None
        link = f"/proc/{self.pid}/fd/{fd}"
        try:
            target = os.readlink(link)
        except OSError as err:
            raise LinuxDedupeFaultError(
                "fd_unresolved",
                f"cannot resolve child fd {fd}: {err}",
                errno=err.errno,
            ) from err
        try:
            info = os.stat(link)
        except OSError as err:
            raise LinuxDedupeFaultError(
                "fd_unresolved",
                f"cannot stat child fd {fd}: {err}",
                errno=err.errno,
            ) from err
        return target, info

    def _resolve_live_pair(
        self,
        *,
        source_fd: int,
        request: DedupeRequest,
    ) -> Tuple[PreparedPair, str, str]:
        assert self.prepared is not None
        _require(
            source_fd != request.dest_fd,
            "ambiguous_fd",
            f"source and destination descriptors are the same fd {source_fd}",
        )
        source_path, source_stat = self._fd_target(source_fd)
        destination_path, destination_stat = self._fd_target(request.dest_fd)
        matches: List[PreparedPair] = []
        for prepared_pair in self.prepared.pairs:
            pair = prepared_pair.pair
            if (
                os.path.realpath(source_path) == os.path.realpath(pair.source)
                and os.path.realpath(destination_path)
                == os.path.realpath(pair.destination)
            ):
                matches.append(prepared_pair)
        _require(
            len(matches) == 1,
            "unplanned_pair" if not matches else "ambiguous_plan_pair",
            f"live fds {source_path} -> {destination_path} do not name exactly one planned pair",
        )
        prepared_pair = matches[0]
        resolved_source = validate_live_target(
            fd_path=source_path,
            fd_stat=source_stat,
            pair=prepared_pair.pair,
            fixture_root=self.prepared.fixture_root,
            identity=prepared_pair.source_identity,
            expected_path=prepared_pair.pair.source,
        )
        resolved_destination = validate_live_target(
            fd_path=destination_path,
            fd_stat=destination_stat,
            pair=prepared_pair.pair,
            fixture_root=self.prepared.fixture_root,
            identity=prepared_pair.destination_identity,
            expected_path=prepared_pair.pair.destination,
        )
        return prepared_pair, str(resolved_source), str(resolved_destination)

    def _verify_completed(self) -> List[Dict[str, Any]]:
        assert self.policy is not None
        assert self.prepared is not None
        _require(
            bool(self.policy.completed),
            "no_completed_pair",
            "no pair completed before the later planned entry",
        )
        try:
            audit_bytes = self.audit_path.read_bytes()
        except OSError as err:
            raise LinuxDedupeFaultError(
                "audit_missing",
                f"cannot read audit log {self.audit_path}: {err}",
                errno=err.errno,
            ) from err
        ended_ms = int(time.time() * 1000)
        proof: List[Dict[str, Any]] = []
        for pair_index in self.policy.completed:
            prepared_pair = self.prepared.pairs[pair_index]
            record = verify_audit_pair(
                audit_bytes,
                prepared_pair.pair,
                started_unix_ms=self.state["started_unix_ms"],
                ended_unix_ms=ended_ms,
            )
            full = verify_full_file_pair(
                prepared_pair.pair,
                prepared_pair.source_identity,
                prepared_pair.destination_identity,
                self.prepared.fixture_root,
            )
            proof.append(
                {
                    "index": pair_index,
                    "source": str(prepared_pair.pair.source),
                    "destination": str(prepared_pair.pair.destination),
                    "size": prepared_pair.pair.size,
                    "plan_sha256": prepared_pair.pair.sha256,
                    "chunks": list(self.policy.progress[pair_index].chunks),
                    "covered_bytes": self.policy.progress[pair_index].covered,
                    "full_file": full,
                    "audit_record": record,
                }
            )
        return proof

    def _handle_ioctl_entry(self, info: SyscallInfo) -> bool:
        assert self.policy is not None
        _require(
            info.args[1] == FIDEDUPERANGE,
            "unexpected_dedupe_abi",
            f"ioctl request 0x{info.args[1]:x} is not FIDEDUPERANGE",
        )
        address = info.args[2]
        raw = self._read_memory(address)
        request = parse_dedupe_request(raw)
        source_fd = info.args[0]
        _require(
            source_fd <= 0x7FFFFFFF,
            "invalid_source_fd",
            f"source fd {source_fd} is not a live descriptor number",
        )
        prepared_pair, live_source, live_destination = self._resolve_live_pair(
            source_fd=int(source_fd), request=request
        )
        self.state["live_fds"].append(
            {
                "pair_index": prepared_pair.index,
                "source_fd": int(source_fd),
                "dest_fd": request.dest_fd,
                "source_path": live_source,
                "destination_path": live_destination,
                "source_dev": prepared_pair.source_identity.dev,
                "source_ino": prepared_pair.source_identity.ino,
                "destination_dev": prepared_pair.destination_identity.dev,
                "destination_ino": prepared_pair.destination_identity.ino,
                "src_offset": request.src_offset,
                "src_length": request.src_length,
                "phase": "validated-at-syscall-entry",
            }
        )
        action = self.policy.ioctl_entry(prepared_pair.index, request)
        if action == "stop":
            self._stage = "later-entry-proof"
            self.state["counts"]["later_pair_entry"] = 1
            self.state["stopped_at"] = {
                "index": prepared_pair.index,
                "source": str(prepared_pair.pair.source),
                "destination": str(prepared_pair.pair.destination),
                "size": prepared_pair.pair.size,
                "source_fd": int(source_fd),
                "dest_fd": request.dest_fd,
                "source_path": live_source,
                "destination_path": live_destination,
                "src_offset": request.src_offset,
                "src_length": request.src_length,
                "dest_offset": request.dest_offset,
                "dest_count": request.dest_count,
                "phase": "syscall-entry-before-kernel-execution",
            }
            self.state["completed_pairs"] = self._verify_completed()
            self.state["counts"]["completed_pairs"] = len(self.state["completed_pairs"])
            self._stage = "kill"
            self._kill_at_later_entry()
            return True
        self.active = _ActiveIoctl(
            pair_index=prepared_pair.index,
            address=int(address),
            entry=request,
        )
        return False

    def _handle_ioctl_exit(self, info: SyscallInfo) -> None:
        assert self.policy is not None
        assert self.active is not None
        active = self.active
        self.active = None
        raw = self._read_memory(active.address)
        request = parse_dedupe_request(raw)
        self.state["counts"]["fideduperange_exits"] += 1
        self.policy.ioctl_exit(request, info)

    def _trace(self) -> None:
        assert self.policy is not None
        assert self.pid is not None
        deadline = time.monotonic() + self.timeout_s
        pending_signal = 0
        while True:
            self._stage = "trace"
            _ptrace(PTRACE_SYSCALL, self.pid, 0, pending_signal)
            pending_signal = 0
            status = _wait_status(
                self.pid, deadline, "syscall trace", on_lost=self._mark_child_lost
            )
            if not os.WIFSTOPPED(status):
                description = self._record_terminal_status(status, "syscall-trace")
                self.state["child"]["exit"] = description
                if os.WIFSIGNALED(status) and not self._child_started:
                    raise LinuxDedupeFaultError(
                        "child_start_failed",
                        f"child died before tracing: {description}",
                    )
                raise LinuxDedupeFaultError(
                    "incomplete_child_exit",
                    "Ferun child exited or was signalled before a qualifying later entry",
                )
            stop_signal = os.WSTOPSIG(status)
            if stop_signal != SYSCALL_STOP:
                if stop_signal == signal.SIGTRAP:
                    raise LinuxDedupeFaultError(
                        "unexpected_ptrace_stop",
                        f"unexpected SIGTRAP stop while tracing child {self.pid}",
                    )
                # Deliver ordinary signals unchanged and keep tracing.  The
                # signal is passed on the next PTRACE_SYSCALL resume.
                pending_signal = stop_signal
                continue
            raw = _syscall_info_bytes(self.pid)
            info = parse_syscall_info(raw)
            if info.op == SYSCALL_INFO_ENTRY:
                _require(
                    self.active is None,
                    "missing_syscall_exit",
                    "a syscall entry arrived before the active ioctl exit",
                )
                if info.nr == SYS_IOCTL_X86_64:
                    if info.args[1] == FIDEDUPERANGE:
                        self.state["counts"]["fideduperange_entries"] += 1
                        if self._handle_ioctl_entry(info):
                            return
                    else:
                        self.state["counts"]["other_ioctls"] += 1
                else:
                    self.state["counts"]["other_syscalls"] += 1
            else:
                if self.active is not None:
                    self._handle_ioctl_exit(info)
                else:
                    self.state["counts"]["other_syscalls"] += 1

    def _kill_at_later_entry(self) -> None:
        assert self.pid is not None
        pid = self.pid
        _require(
            self.state["stopped_at"] is not None,
            "no_completed_pair",
            "refusing to kill without a later planned entry",
        )
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError as err:
            if err.errno == errno_module.ESRCH:
                self._mark_child_lost()
            raise LinuxDedupeFaultError(
                "kill_failed", f"cannot SIGKILL child {pid}: {err}", errno=err.errno
            ) from err
        deadline = time.monotonic() + KILL_REAP_TIMEOUT_S
        while True:
            try:
                waited, status = os.waitpid(pid, os.WNOHANG)
            except ChildProcessError as err:
                self._mark_child_lost()
                raise LinuxDedupeFaultError(
                    "ptrace_child_lost", f"waitpid lost child {pid}", errno=err.errno
                ) from err
            if waited == pid:
                if os.WIFSTOPPED(status):
                    # Defensive: a pending SIGKILL should terminate directly,
                    # but resume once if the kernel reports another ptrace stop.
                    _ptrace(PTRACE_CONT, pid)
                    continue
                self._record_terminal_status(status, "kill-reap")
                break
            if time.monotonic() > deadline:
                raise LinuxDedupeFaultError(
                    "kill_reap_timeout", f"child {pid} did not exit after SIGKILL"
                )
            time.sleep(0.001)
        description = _status_description(status)
        _require(
            description["signaled"] and description["term_signal"] == signal.SIGKILL,
            "kill_not_observed",
            f"child {pid} did not die from SIGKILL: {description}",
        )
        self.state["kill"] = {
            "pid": pid,
            "signal": signal.SIGKILL,
            "signal_name": "SIGKILL",
            "phase": "later_planned_pair_syscall_entry",
            "credit_eligible": True,
            "reaped": True,
            "natural_exit": False,
            "status": description,
        }
        proc_deadline = time.monotonic() + 1.0
        while os.path.exists(f"/proc/{pid}") and time.monotonic() < proc_deadline:
            time.sleep(0.001)
        _require(
            not os.path.exists(f"/proc/{pid}"),
            "kill_not_reaped",
            f"child {pid} still has a /proc entry after reaping",
        )

    # -- finish --------------------------------------------------------

    def _cleanup(self) -> None:
        if self.pid is None or self.reaped:
            return
        pid = self.pid
        kill_sent = False
        try:
            os.kill(pid, signal.SIGKILL)
            kill_sent = True
        except OSError:
            pass
        status: Optional[int] = None
        deadline = time.monotonic() + KILL_REAP_TIMEOUT_S
        while time.monotonic() <= deadline:
            try:
                waited, status = os.waitpid(pid, os.WNOHANG)
            except ChildProcessError:
                self._mark_child_lost()
                break
            if waited == pid:
                if os.WIFSTOPPED(status):
                    _ptrace(PTRACE_CONT, pid)
                    continue
                self._record_terminal_status(status, "cleanup")
                break
            time.sleep(0.001)
        self.state["cleanup"] = {
            "pid": pid,
            "kill_sent": kill_sent,
            "signal": signal.SIGKILL if kill_sent else None,
            "reaped": self.reaped,
            "credit_eligible": False,
            "note": "startup/cleanup kills never earn fault credit",
            "status": _status_description(status) if status is not None else None,
        }

    def _close_fds(self) -> None:
        for fd in (self.mem_fd, *self.raw_fds):
            if fd is None:
                continue
            try:
                os.close(fd)
            except OSError:
                pass
        self.mem_fd = None
        self.raw_fds = []
        for key in ("stdout", "stderr"):
            fd = self.evidence.get(key, {}).get("fd")
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
                self.evidence[key]["fd"] = None

    def _evidence_report(self) -> Dict[str, Any]:
        if not self.evidence:
            return {}
        _preserve_audit(self.evidence)
        audit = self.evidence.get("audit") or {}
        evidence_dir = Path(str(self.evidence.get("dir")))
        try:
            device = evidence_dir.stat().st_dev
        except OSError:
            device = None
        return {
            "dir": self.evidence.get("dir"),
            "device": device,
            "stdout": _file_evidence(Path(str(self.evidence["stdout"]["path"]))),
            "stderr": _file_evidence(Path(str(self.evidence["stderr"]["path"]))),
            "audit": {
                "original_path": audit.get("path"),
                "raw": _file_evidence(Path(str(audit.get("raw_path")))),
            },
            "report_path": self.evidence.get("report_path"),
        }

    def _finish(self) -> Dict[str, Any]:
        assert self.prepared is not None
        _require(
            self.state["stopped_at"] is not None
            and self.state["kill"] is not None
            and bool(self.state["completed_pairs"]),
            "incomplete_witness_state",
            "success path is missing a completed pair, later entry, or kill evidence",
        )
        self._close_fds()
        self._stage = "final-audit"
        self.state["locks"] = _verify_locks(
            self.prepared, self.state.get("locks") or []
        )
        self.state["evidence"] = self._evidence_report()
        for label, item in (
            ("stdout", self.state["evidence"].get("stdout") or {}),
            ("stderr", self.state["evidence"].get("stderr") or {}),
            ("audit", (self.state["evidence"].get("audit") or {}).get("raw") or {}),
        ):
            _require(
                item.get("exists") is True,
                "evidence_preservation_failed",
                f"raw {label} evidence was not preserved outside the measured volume",
            )
        self.state["ended_unix_ms"] = int(time.time() * 1000)
        self.state["ok"] = True
        self.state["credit"] = True
        self.state["error"] = None
        _write_report(self.evidence, self.state)
        return self.state

    def _fail(self, error: LinuxDedupeFaultError) -> NoReturn:
        self.state["ok"] = False
        self.state["credit"] = False
        phase = self._stage
        self.state["error"] = {
            "code": error.code,
            "message": error.detail,
            "errno": error.errno,
            "errno_name": error.errno_name,
            "phase": phase,
        }
        if error.code == "fideduperange_ioctl_failed" and error.errno is not None:
            self.state["error"]["kernel_errno_name"] = errno_module.errorcode.get(
                error.errno
            )
        try:
            self._cleanup()
        except LinuxDedupeFaultError as cleanup_error:
            self.state["cleanup_error"] = {
                "code": cleanup_error.code,
                "message": cleanup_error.detail,
                "errno": cleanup_error.errno,
            }
        finally:
            self._close_fds()
        self.state["ended_unix_ms"] = int(time.time() * 1000)
        if self.prepared is not None:
            captured_locks = self.state.get("locks") or []
            if self.prepared.document.locks and not captured_locks:
                self.state["locks_error"] = {
                    "code": "lock_evidence_not_captured",
                    "message": "failure occurred before lock identities were captured",
                }
            else:
                try:
                    self.state["locks"] = _verify_locks(
                        self.prepared, captured_locks
                    )
                except LinuxDedupeFaultError as lock_error:
                    self.state["locks_error"] = {
                        "code": lock_error.code,
                        "message": lock_error.detail,
                    }
        self.state["evidence"] = self._evidence_report()
        if self.evidence:
            try:
                _write_report(self.evidence, self.state)
            except LinuxDedupeFaultError:
                pass
        raise LinuxDedupeFaultError(
            error.code,
            error.detail,
            errno=error.errno,
            report=self.state,
        ) from error

    def run(self) -> Dict[str, Any]:
        try:
            self._enter()
            self._spawn()
            self._trace()
            return self._finish()
        except LinuxDedupeFaultError as error:
            return self._fail(error)
        except Exception as error:  # noqa: BLE001 - convert unexpected failure to evidence
            return self._fail(
                LinuxDedupeFaultError(
                    "internal_error",
                    f"unexpected witness failure: {type(error).__name__}: {error}",
                )
            )
        except BaseException:
            try:
                self._cleanup()
            finally:
                self._close_fds()
            raise
        finally:
            self._close_fds()


def _syscall_info_bytes(pid: int) -> bytes:
    buffer = ctypes.create_string_buffer(SYSCALL_INFO_SIZE)
    ctypes.set_errno(0)
    function = _libc_ptrace()
    result = function(
        PTRACE_GET_SYSCALL_INFO,
        pid,
        ctypes.c_void_p(SYSCALL_INFO_SIZE),
        ctypes.cast(buffer, ctypes.c_void_p),
    )
    if result == -1:
        errno_value = ctypes.get_errno()
        raise LinuxDedupeFaultError(
            ptrace_error_code(errno_value),
            f"PTRACE_GET_SYSCALL_INFO failed for pid {pid}",
            errno=errno_value,
        )
    _require(
        0 < result <= SYSCALL_INFO_SIZE,
        "unexpected_syscall_info_size",
        f"PTRACE_GET_SYSCALL_INFO returned {result} bytes; "
        f"expected 1..{SYSCALL_INFO_SIZE}",
    )
    data = buffer.raw[:result]
    _validate_syscall_info_envelope(data)
    return data


def dataclass_dict(value: FileIdentity) -> Dict[str, Any]:
    return {
        "dev": value.dev,
        "ino": value.ino,
        "mode": value.mode,
        "nlink": value.nlink,
        "size": value.size,
    }


def _public_error_report(error: LinuxDedupeFaultError) -> Dict[str, Any]:
    return {
        "schema": WITNESS_SCHEMA,
        "marker": MARKER_LOCK,
        "ok": False,
        "credit": False,
        "error": {
            "code": error.code,
            "message": error.detail,
            "errno": error.errno,
            "errno_name": error.errno_name,
            "phase": "input",
        },
        "completed_pairs": [],
        "stopped_at": None,
        "kill": None,
        "cleanup": None,
        "evidence": {},
    }


def run_linux_dedupe_fault(
    *,
    command: Sequence[str],
    plan: PlanDocument | os.PathLike,
    audit_path: os.PathLike,
    evidence_dir: os.PathLike,
    timeout_s: float = 120.0,
    env: Optional[Mapping[str, str]] = None,
    cwd: Optional[os.PathLike] = None,
) -> Dict[str, Any]:
    """Run the own-child Linux x86_64 XFS dedupe fault witness.

    ``command`` must be the absolute Ferun argv including ``dedupe``,
    ``--apply`` and ``--audit`` pointing at ``audit_path``.  The audit file must
    not exist; the witness creates it exclusively at mode 0600 and then lets
    Ferun append to it.  ``evidence_dir`` and ``audit_path`` must be private to
    the invoking user and on a different device from the measured XFS fixture,
    so their writes cannot inflate the measured volume.

    On success the returned report has ``ok: true`` and ``credit: true`` and
    includes completed full-file chunks, audit and hash proof, the distinct
    later entry, and the actual SIGKILL/reap status.  Any failure raises
    :class:`LinuxDedupeFaultError` whose ``report`` is the same shape with
    ``ok: false`` and ``credit: false``.
    """

    try:
        _require(
            isinstance(timeout_s, (int, float)) and timeout_s > 0,
            "timeout_invalid",
            "timeout_s must be a positive number",
        )
        document = plan if isinstance(plan, PlanDocument) else load_plan(plan)
    except LinuxDedupeFaultError as error:
        if error.report:
            raise
        raise LinuxDedupeFaultError(
            error.code,
            error.detail,
            errno=error.errno,
            report=_public_error_report(error),
        ) from error
    witness = _Witness(
        command=command,
        document=document,
        audit_path=Path(audit_path),
        evidence_dir=Path(evidence_dir),
        timeout_s=float(timeout_s),
        env=env,
        cwd=Path(cwd) if cwd is not None else None,
    )
    return witness.run()


__all__ = [
    "AUDIT_ARCH_X86_64",
    "DEDUPE_HEADER_SIZE",
    "DEDUPE_INFO_SIZE",
    "DEDUPE_REQUEST_SIZE",
    "FIDEDUPERANGE",
    "PLAN_SCHEMA",
    "WITNESS_SCHEMA",
    "DedupeRequest",
    "DedupeTracePolicy",
    "LinuxDedupeFaultError",
    "MountInfo",
    "PlanDocument",
    "PlanPair",
    "SyscallInfo",
    "capture_file_identity",
    "load_plan",
    "mount_for",
    "parse_dedupe_request",
    "parse_mountinfo",
    "parse_syscall_info",
    "path_is_within",
    "ptrace_error_code",
    "read_mountinfo",
    "require_supported_host",
    "run_linux_dedupe_fault",
    "validate_live_target",
    "verify_audit_completion",
    "verify_audit_pair",
    "verify_full_file_pair",
]
