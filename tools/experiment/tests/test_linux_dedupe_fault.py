"""Inert tests for the Linux x86_64 FIDEDUPERANGE fault witness.

The production witness can only run on a validated Linux x86_64 XFS fixture.
These tests never trace, mount, or mutate anything: they exercise the plan
parser, the Linux ABI parsers, the full-file/chunk policy, audit matching, and
the fail-closed host/identity checks on any host.
"""

from __future__ import annotations

import dataclasses
import errno
import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from experiment import linux_dedupe_fault as fault
from experiment.linux_dedupe_fault import (
    AUDIT_ARCH_X86_64,
    FIDEDUPERANGE,
    PLAN_SCHEMA,
    DedupeRequest,
    DedupeTracePolicy,
    LinuxDedupeFaultError,
    PlanPair,
    SyscallInfo,
    load_plan,
    parse_dedupe_request,
    parse_mountinfo,
    parse_syscall_info,
    require_supported_host,
    validate_live_target,
    verify_audit_pair,
    verify_full_file_pair,
)

SHA_A = "a" * 64
SHA_B = "b" * 64


def _pair(root: Path, name: str, size: int = 4096, sha256: str = SHA_A) -> PlanPair:
    return PlanPair(
        source=root / f"{name}-source",
        destination=root / f"{name}-destination",
        size=size,
        sha256=sha256,
    )


def _plan_document(
    root: Path,
    pairs: list[PlanPair] | None = None,
    *,
    schema: str = PLAN_SCHEMA,
    fixture_root: str | None = None,
    volume_root: str | None = None,
    locks: list[str] | None = None,
    extra: dict | None = None,
) -> dict:
    selected = pairs or [_pair(root, "one"), _pair(root, "two")]
    document = {
        "schema": schema,
        "fixture_root": fixture_root or str(root / "fixture"),
        "volume_root": volume_root or str(root),
        "pairs": [
            {
                "source": str(pair.source),
                "destination": str(pair.destination),
                "size": pair.size,
                "sha256": pair.sha256,
            }
            for pair in selected
        ],
    }
    if locks is not None:
        document["locks"] = locks
    if extra:
        document.update(extra)
    return document


def _write_plan(root: Path, document: dict) -> Path:
    path = root / "plan.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _syscall_info(
    op: int,
    *,
    arch: int = AUDIT_ARCH_X86_64,
    nr: int = 16,
    args: tuple[int, ...] = (3, FIDEDUPERANGE, 0x1000),
    rval: int = 0,
    is_error: int = 0,
) -> bytes:
    data = bytearray(fault.SYSCALL_INFO_SIZE)
    data[0] = op
    data[4:8] = int(arch).to_bytes(4, "little")
    data[8:16] = (0x7000).to_bytes(8, "little")
    data[16:24] = (0x8000).to_bytes(8, "little")
    if op == fault.SYSCALL_INFO_ENTRY:
        data[24:32] = int(nr).to_bytes(8, "little")
        for index, value in enumerate(args):
            start = 32 + index * 8
            data[start:start + 8] = int(value).to_bytes(8, "little")
    elif op == fault.SYSCALL_INFO_EXIT:
        data[24:32] = int(rval).to_bytes(8, "little", signed=True)
        data[32] = int(is_error)
    return bytes(data)


def _dedupe_request(
    *,
    src_offset: int = 0,
    src_length: int = 4096,
    dest_count: int = 1,
    dest_fd: int = 7,
    dest_offset: int = 0,
    bytes_deduped: int = 0,
    status: int = 0,
    reserved: int = 0,
) -> bytes:
    return (
        int(src_offset).to_bytes(8, "little")
        + int(src_length).to_bytes(8, "little")
        + int(dest_count).to_bytes(2, "little")
        + reserved.to_bytes(2, "little")
        + reserved.to_bytes(4, "little")
        + int(dest_fd).to_bytes(8, "little", signed=True)
        + int(dest_offset).to_bytes(8, "little")
        + int(bytes_deduped).to_bytes(8, "little")
        + int(status).to_bytes(4, "little", signed=True)
        + reserved.to_bytes(4, "little")
    )


def _exit_info(rval: int = 0, is_error: int = 0) -> SyscallInfo:
    return SyscallInfo(
        op=fault.SYSCALL_INFO_EXIT,
        arch=AUDIT_ARCH_X86_64,
        instruction_pointer=0x7000,
        stack_pointer=0x8000,
        rval=rval,
        is_error=bool(is_error),
    )


def _witness(root: Path) -> fault._Witness:
    document = fault.PlanDocument(
        plan_path=root / "plan.json",
        plan_sha256=SHA_A,
        fixture_root=root / "fixture",
        volume_root=root,
        pairs=(),
    )
    return fault._Witness(
        command=["/bin/false"],
        document=document,
        audit_path=root / "audit.jsonl",
        evidence_dir=root / "evidence",
        timeout_s=1.0,
        env={},
        cwd=root,
    )


HOSTED_RAW = Path(__file__).resolve().parent / "fixtures" / "hosted-raw"
LINUX_AUDIT_FIXTURE = HOSTED_RAW / "linux-dedupe-audit-48229821374"


class PlanTests(unittest.TestCase):
    def test_plan_is_loaded_once_and_frozen(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            document = _plan_document(root, locks=[str(root / ".cargo-lock")])
            path = _write_plan(root, document)
            plan = load_plan(path)
            self.assertEqual(plan.plan_path, path)
            self.assertEqual(plan.plan_sha256, hashlib.sha256(path.read_bytes()).hexdigest())
            self.assertEqual(plan.fixture_root, Path(document["fixture_root"]))
            self.assertEqual(plan.volume_root, Path(document["volume_root"]))
            self.assertEqual(len(plan.pairs), 2)
            self.assertEqual(plan.locks, (root / ".cargo-lock",))
            with self.assertRaises(dataclasses.FrozenInstanceError):
                plan.pairs = ()
            self.assertEqual(plan.pairs[0].source, root / "one-source")

    def test_plan_requires_a_later_pair(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = _write_plan(root, _plan_document(root, pairs=[_pair(root, "one")]))
            with self.assertRaises(LinuxDedupeFaultError) as caught:
                load_plan(path)
            self.assertEqual(caught.exception.code, "plan_needs_later_pair")

    def test_plan_rejects_duplicate_destination_and_relative_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            duplicate = _pair(root, "two")
            duplicate = PlanPair(duplicate.source, _pair(root, "one").destination, 4096, SHA_A)
            path = _write_plan(root, _plan_document(root, pairs=[_pair(root, "one"), duplicate]))
            with self.assertRaises(LinuxDedupeFaultError) as caught:
                load_plan(path)
            self.assertEqual(caught.exception.code, "duplicate_plan_destination")

            relative = _plan_document(root, pairs=[_pair(root, "one"), _pair(root, "two")])
            relative["pairs"][0]["source"] = "relative/source"
            path = _write_plan(root, relative)
            with self.assertRaises(LinuxDedupeFaultError) as caught:
                load_plan(path)
            self.assertEqual(caught.exception.code, "plan_path_not_absolute")

    def test_plan_rejects_unknown_schema_and_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = _write_plan(root, _plan_document(root, schema="wrong"))
            with self.assertRaises(LinuxDedupeFaultError) as caught:
                load_plan(path)
            self.assertEqual(caught.exception.code, "unknown_plan_schema")

            path = _write_plan(root, _plan_document(root, extra={"surprise": True}))
            with self.assertRaises(LinuxDedupeFaultError) as caught:
                load_plan(path)
            self.assertEqual(caught.exception.code, "unknown_plan_field")

    def test_public_plan_error_has_a_fail_closed_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "broken-plan.json"
            path.write_text("{", encoding="utf-8")
            with self.assertRaises(LinuxDedupeFaultError) as caught:
                fault.run_linux_dedupe_fault(
                    command=["/bin/true"],
                    plan=path,
                    audit_path=root / "audit.jsonl",
                    evidence_dir=root / "evidence",
                )
            report = caught.exception.report
            self.assertFalse(report["ok"])
            self.assertFalse(report["credit"])
            self.assertEqual(report["error"]["code"], "plan_malformed")
            self.assertEqual(report["completed_pairs"], [])
            self.assertIsNone(report["kill"])


class AbiParserTests(unittest.TestCase):
    def test_syscall_entry_and_exit_payloads(self) -> None:
        entry = parse_syscall_info(_syscall_info(fault.SYSCALL_INFO_ENTRY))
        self.assertEqual(entry.op, fault.SYSCALL_INFO_ENTRY)
        self.assertEqual(entry.arch, AUDIT_ARCH_X86_64)
        self.assertEqual(entry.nr, 16)
        self.assertEqual(entry.args[:3], (3, FIDEDUPERANGE, 0x1000))

        exit_info = parse_syscall_info(
            _syscall_info(fault.SYSCALL_INFO_EXIT, rval=-errno.EPERM, is_error=1)
        )
        self.assertEqual(exit_info.rval, -errno.EPERM)
        self.assertTrue(exit_info.is_error)

    def test_syscall_parser_fails_closed_on_abi_and_op(self) -> None:
        with self.assertRaises(LinuxDedupeFaultError) as caught:
            parse_syscall_info(_syscall_info(fault.SYSCALL_INFO_ENTRY, arch=0xC00000B7))
        self.assertEqual(caught.exception.code, "unexpected_syscall_abi")

        with self.assertRaises(LinuxDedupeFaultError) as caught:
            parse_syscall_info(_syscall_info(fault.SYSCALL_INFO_SECCOMP))
        self.assertEqual(caught.exception.code, "unexpected_syscall_stop")

        with self.assertRaises(LinuxDedupeFaultError) as caught:
            parse_syscall_info(b"\x01" * 12)
        self.assertEqual(caught.exception.code, "unexpected_syscall_info_size")

    def test_kernel_actual_syscall_info_lengths_decode(self) -> None:
        entry_payload = _syscall_info(fault.SYSCALL_INFO_ENTRY)
        exit_payload = _syscall_info(
            fault.SYSCALL_INFO_EXIT, rval=-errno.EPERM, is_error=1
        )
        self.assertEqual(fault.SYSCALL_INFO_ENTRY_SIZE, 80)
        self.assertEqual(fault.SYSCALL_INFO_EXIT_SIZE, 33)

        entry = parse_syscall_info(entry_payload[: fault.SYSCALL_INFO_ENTRY_SIZE])
        self.assertEqual(entry.nr, 16)
        self.assertEqual(entry.args[:3], (3, FIDEDUPERANGE, 0x1000))
        exit_info = parse_syscall_info(exit_payload[: fault.SYSCALL_INFO_EXIT_SIZE])
        self.assertEqual(exit_info.rval, -errno.EPERM)
        self.assertTrue(exit_info.is_error)

        # The full 88-byte buffer remains valid.
        parse_syscall_info(entry_payload)
        parse_syscall_info(exit_payload)

        for payload, minimum in (
            (entry_payload, fault.SYSCALL_INFO_ENTRY_SIZE),
            (exit_payload, fault.SYSCALL_INFO_EXIT_SIZE),
        ):
            with self.assertRaises(LinuxDedupeFaultError) as caught:
                parse_syscall_info(payload[: minimum - 1])
            self.assertEqual(caught.exception.code, "unexpected_syscall_info_size")

        with self.assertRaises(LinuxDedupeFaultError) as caught:
            parse_syscall_info(b"\x01" * (fault.SYSCALL_INFO_SIZE + 1))
        self.assertEqual(caught.exception.code, "unexpected_syscall_info_size")

    def test_get_syscall_info_wrapper_uses_kernel_returned_length(self) -> None:
        entry_payload = _syscall_info(fault.SYSCALL_INFO_ENTRY)
        exit_payload = _syscall_info(fault.SYSCALL_INFO_EXIT)

        class FakePtrace:
            def __init__(self, payload: bytes, result: int) -> None:
                self.payload = payload
                self.result = result

            def __call__(self, request, pid, address, data):
                import ctypes

                copied = self.payload[: min(self.result, fault.SYSCALL_INFO_SIZE)]
                ctypes.memmove(data, copied, len(copied))
                return self.result

        previous = fault._PTRACE_FUNCTION
        try:
            fault._PTRACE_FUNCTION = FakePtrace(
                entry_payload, fault.SYSCALL_INFO_ENTRY_SIZE
            )
            entry_bytes = fault._syscall_info_bytes(123)
            self.assertEqual(len(entry_bytes), fault.SYSCALL_INFO_ENTRY_SIZE)
            self.assertEqual(
                parse_syscall_info(entry_bytes).op, fault.SYSCALL_INFO_ENTRY
            )

            fault._PTRACE_FUNCTION = FakePtrace(
                exit_payload, fault.SYSCALL_INFO_EXIT_SIZE
            )
            exit_bytes = fault._syscall_info_bytes(123)
            self.assertEqual(len(exit_bytes), fault.SYSCALL_INFO_EXIT_SIZE)
            self.assertEqual(
                parse_syscall_info(exit_bytes).op, fault.SYSCALL_INFO_EXIT
            )

            for payload, result in (
                (entry_payload, fault.SYSCALL_INFO_ENTRY_SIZE - 1),
                (exit_payload, fault.SYSCALL_INFO_EXIT_SIZE - 1),
                (entry_payload, fault.SYSCALL_INFO_SIZE + 1),
            ):
                fault._PTRACE_FUNCTION = FakePtrace(payload, result)
                with self.assertRaises(LinuxDedupeFaultError) as caught:
                    fault._syscall_info_bytes(123)
                self.assertEqual(
                    caught.exception.code, "unexpected_syscall_info_size"
                )
        finally:
            fault._PTRACE_FUNCTION = previous

    def test_dedupe_request_is_24_plus_32_bytes_and_one_destination(self) -> None:
        request = parse_dedupe_request(_dedupe_request())
        self.assertIsInstance(request, DedupeRequest)
        self.assertEqual(
            (fault.DEDUPE_HEADER_SIZE, fault.DEDUPE_INFO_SIZE, fault.DEDUPE_REQUEST_SIZE),
            (24, 32, 56),
        )
        self.assertEqual(request.src_offset, 0)
        self.assertEqual(request.src_length, 4096)
        self.assertEqual(request.dest_count, 1)
        self.assertEqual(request.dest_fd, 7)

    def test_dedupe_request_rejects_multiple_or_unresolved_destinations(self) -> None:
        with self.assertRaises(LinuxDedupeFaultError) as caught:
            parse_dedupe_request(_dedupe_request(dest_count=2))
        self.assertEqual(caught.exception.code, "multiple_destinations")

        with self.assertRaises(LinuxDedupeFaultError) as caught:
            parse_dedupe_request(_dedupe_request(dest_fd=-1))
        self.assertEqual(caught.exception.code, "invalid_destination_fd")

        with self.assertRaises(LinuxDedupeFaultError) as caught:
            parse_dedupe_request(_dedupe_request(dest_offset=512))
        self.assertEqual(caught.exception.code, "destination_offset_mismatch")

    def test_ptrace_errno_is_structured(self) -> None:
        self.assertEqual(
            fault.ptrace_error_code(errno.EPERM), "ptrace_permission_denied"
        )
        self.assertEqual(
            fault.ptrace_error_code(errno.ENOSYS), "ptrace_syscall_info_unavailable"
        )
        self.assertEqual(fault.ptrace_error_code(errno.ECHILD), "ptrace_child_lost")

    def test_ptrace_call_failure_keeps_the_errno(self) -> None:
        class FakePtrace:
            def __call__(self, *args):
                import ctypes

                ctypes.set_errno(errno.EPERM)
                return -1

        previous = fault._PTRACE_FUNCTION
        fault._PTRACE_FUNCTION = FakePtrace()
        try:
            with self.assertRaises(LinuxDedupeFaultError) as caught:
                fault._ptrace(fault.PTRACE_SYSCALL, 1234)
        finally:
            fault._PTRACE_FUNCTION = previous
        self.assertEqual(caught.exception.code, "ptrace_permission_denied")
        self.assertEqual(caught.exception.errno, errno.EPERM)
        self.assertEqual(caught.exception.errno_name, "EPERM")

    def test_child_traceme_uses_the_real_zero_pid_signature(self) -> None:
        calls = []

        class FakePtrace:
            def __call__(self, request, pid, address, data):
                calls.append((request, pid, address, data))
                return 0

        previous = fault._PTRACE_FUNCTION
        fault._PTRACE_FUNCTION = FakePtrace()
        try:
            fault._child_traceme()
        finally:
            fault._PTRACE_FUNCTION = previous
        self.assertEqual(len(calls), 1, calls)
        request, pid, address, data = calls[0]
        self.assertEqual(request, fault.PTRACE_TRACEME)
        self.assertEqual(pid, 0)
        self.assertIsNone(address.value)
        self.assertIsNone(data.value)


class SpawnCleanupTests(unittest.TestCase):
    def _witness(self) -> fault._Witness:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        return _witness(Path(temporary.name))

    def test_terminal_startup_status_is_recorded_without_a_cleanup_signal(self) -> None:
        witness = self._witness()
        terminal = 3 << 8  # exited with status 3
        with mock.patch.object(fault, "_libc_ptrace", return_value=mock.Mock()), \
             mock.patch.object(fault._Witness, "_fork", return_value=4242), \
             mock.patch.object(
                 fault._Witness, "_read_child_error", return_value=(3, errno.EACCES)
             ), \
             mock.patch.object(fault, "_wait_status", return_value=terminal), \
             mock.patch.object(fault.os, "kill") as kill:
            with self.assertRaises(LinuxDedupeFaultError) as caught:
                witness._spawn()
            witness._cleanup()

        self.assertEqual(caught.exception.code, "child_exec_failed")
        self.assertTrue(witness.reaped)
        child = witness.state["child"]
        self.assertTrue(child["reaped"])
        self.assertEqual(child["terminal"]["exit_code"], 3)
        self.assertEqual(child["terminal_phase"], "child-start")
        self.assertFalse(kill.called)
        self.assertIsNone(witness.state["cleanup"])

    def test_denied_traceme_is_recorded_without_a_cleanup_signal(self) -> None:
        witness = self._witness()
        terminal = 127 << 8
        with mock.patch.object(fault, "_libc_ptrace", return_value=mock.Mock()), \
             mock.patch.object(fault._Witness, "_fork", return_value=4242), \
             mock.patch.object(
                 fault._Witness,
                 "_read_child_error",
                 return_value=(1, errno.EPERM),
             ), \
             mock.patch.object(fault, "_wait_status", return_value=terminal), \
             mock.patch.object(fault.os, "kill") as kill:
            with self.assertRaises(LinuxDedupeFaultError) as caught:
                witness._spawn()
            witness._cleanup()

        self.assertEqual(caught.exception.code, "ptrace_permission_denied")
        self.assertTrue(witness.reaped)
        self.assertTrue(witness.state["child"]["reaped"])
        self.assertFalse(kill.called)

    def test_waitpid_echild_is_recorded_without_a_cleanup_signal(self) -> None:
        witness = self._witness()
        with mock.patch.object(fault, "_libc_ptrace", return_value=mock.Mock()), \
             mock.patch.object(fault._Witness, "_fork", return_value=4242), \
             mock.patch.object(
                 fault.os,
                 "waitpid",
                 side_effect=ChildProcessError(errno.ECHILD),
             ), \
             mock.patch.object(fault.os, "kill") as kill:
            with self.assertRaises(LinuxDedupeFaultError) as caught:
                witness._spawn()
            witness._cleanup()

        self.assertEqual(caught.exception.code, "ptrace_child_lost")
        self.assertTrue(witness.reaped)
        self.assertTrue(witness.state["child"]["reaped"])
        self.assertTrue(witness.state["child"]["lost"])
        self.assertFalse(kill.called)

    def test_trace_terminal_exit_is_recorded_without_a_cleanup_signal(self) -> None:
        witness = self._witness()
        witness.pid = 4242
        witness.policy = DedupeTracePolicy([])
        witness.state["child"] = {"pid": 4242, "parent_pid": os.getpid()}
        with mock.patch.object(fault, "_ptrace"), \
             mock.patch.object(fault, "_wait_status", return_value=0), \
             mock.patch.object(fault.os, "kill") as kill:
            with self.assertRaises(LinuxDedupeFaultError) as caught:
                witness._trace()
            witness._cleanup()

        self.assertEqual(caught.exception.code, "incomplete_child_exit")
        self.assertTrue(witness.reaped)
        self.assertEqual(witness.state["child"]["terminal"]["exit_code"], 0)
        self.assertFalse(kill.called)

    def test_cleanup_still_signals_an_unreaped_owned_child(self) -> None:
        witness = self._witness()
        witness.pid = 4242
        witness.reaped = False
        with mock.patch.object(fault.os, "kill") as kill, \
             mock.patch.object(
                 fault.os, "waitpid", return_value=(4242, signal.SIGKILL)
             ):
            witness._cleanup()

        kill.assert_called_once_with(4242, signal.SIGKILL)
        self.assertTrue(witness.reaped)
        cleanup = witness.state["cleanup"]
        self.assertTrue(cleanup["kill_sent"])
        self.assertTrue(cleanup["reaped"])
        self.assertEqual(cleanup["status"]["term_signal"], signal.SIGKILL)


class TracePolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path("/fixture")
        self.pairs = (_pair(self.root, "one", 8192), _pair(self.root, "two", 4096))
        self.policy = DedupeTracePolicy(self.pairs)

    def _entry(self, pair_index: int, offset: int, length: int, dest_fd: int = 7) -> str:
        request = parse_dedupe_request(
            _dedupe_request(
                src_offset=offset,
                src_length=length,
                dest_offset=offset,
                dest_fd=dest_fd,
            )
        )
        return self.policy.ioctl_entry(pair_index, request)

    def _exit(self, offset: int, length: int, deduped: int, dest_fd: int = 7):
        request = parse_dedupe_request(
            _dedupe_request(
                src_offset=offset,
                src_length=length,
                dest_offset=offset,
                dest_fd=dest_fd,
                bytes_deduped=deduped,
            )
        )
        return self.policy.ioctl_exit(request, _exit_info())

    def test_successful_chunk_is_not_full_file_completion(self) -> None:
        self.assertEqual(self._entry(0, 0, 4096), "continue")
        self.assertFalse(self._exit(0, 4096, 4096))
        self.assertFalse(self.policy.progress[0].done)
        self.assertEqual(self.policy.completed, [])

    def test_full_file_then_distinct_later_entry_is_the_only_stop(self) -> None:
        self.assertEqual(self._entry(0, 0, 4096), "continue")
        self.assertFalse(self._exit(0, 4096, 4096))
        self.assertEqual(self._entry(0, 4096, 4096), "continue")
        self.assertTrue(self._exit(4096, 4096, 4096))
        self.assertTrue(self.policy.progress[0].done)
        self.assertEqual(self.policy.completed, [0])
        self.assertEqual(self.policy.progress[0].chunks[-1]["bytes_deduped"], 4096)
        self.assertEqual(self._entry(1, 0, 4096), "stop")
        self.assertEqual(self.policy.completed, [0])

    def test_later_entry_before_any_full_file_fails_closed(self) -> None:
        self.assertEqual(self._entry(0, 0, 4096), "continue")
        self.assertFalse(self._exit(0, 4096, 4096))
        with self.assertRaises(LinuxDedupeFaultError) as caught:
            self._entry(1, 0, 4096)
        self.assertEqual(caught.exception.code, "interleaved_pairs")

    def test_repeated_or_gapped_or_zero_byte_chunks_fail(self) -> None:
        self.assertEqual(self._entry(0, 0, 4096), "continue")
        self.assertFalse(self._exit(0, 4096, 4096))
        with self.assertRaises(LinuxDedupeFaultError) as caught:
            self._entry(0, 8192, 4096)
        self.assertEqual(caught.exception.code, "dedupe_range_gap")

        self.assertEqual(self._entry(0, 4096, 4096), "continue")
        with self.assertRaises(LinuxDedupeFaultError) as caught:
            self._exit(4096, 4096, 0)
        self.assertEqual(caught.exception.code, "zero_byte_dedupe")

        with self.assertRaises(LinuxDedupeFaultError) as caught:
            self._exit(4096, 4096, 4096)
        self.assertEqual(caught.exception.code, "unsolicited_ioctl_exit")

    def test_kernel_and_status_failures_are_structured(self) -> None:
        self.assertEqual(self._entry(0, 0, 4096), "continue")
        request = parse_dedupe_request(_dedupe_request(src_length=4096))
        with self.assertRaises(LinuxDedupeFaultError) as caught:
            self.policy.ioctl_exit(request, _exit_info(rval=-errno.EPERM, is_error=1))
        self.assertEqual(caught.exception.code, "fideduperange_ioctl_failed")
        self.assertEqual(caught.exception.errno, errno.EPERM)

        self.assertEqual(self._entry(0, 0, 4096), "continue")
        differs = parse_dedupe_request(_dedupe_request(src_length=4096, status=1))
        with self.assertRaises(LinuxDedupeFaultError) as caught:
            self.policy.ioctl_exit(differs, _exit_info())
        self.assertEqual(caught.exception.code, "dedupe_status_differs")


class AuditAndFileTests(unittest.TestCase):
    def test_audit_requires_exactly_one_matching_ok_record(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pair = _pair(root, "one", 4)
            record = {
                "schema": "ferun.audit/v1",
                "ts_unix_ms": 1500,
                "command": "dedupe",
                "action": "dedupe-clone",
                "status": "ok",
                "path": str(pair.destination),
                "source": str(pair.source),
                "bytes": pair.size,
                "error": None,
            }
            data = (json.dumps(record) + "\n").encode()
            selected = verify_audit_pair(
                data, pair, started_unix_ms=1000, ended_unix_ms=2000
            )
            self.assertEqual(selected["path"], str(pair.destination))

            cleanup = {
                "schema": "ferun.audit/v1",
                "ts_unix_ms": 1400,
                "command": "dedupe",
                "action": "cleanup-quarantine",
                "status": "ok",
                "path": str(root / "staging"),
                "bytes": 0,
                "error": None,
            }
            selected = verify_audit_pair(
                (json.dumps(cleanup) + "\n" + json.dumps(record) + "\n").encode(),
                pair,
                started_unix_ms=1000,
                ended_unix_ms=2000,
            )
            self.assertEqual(selected["path"], str(pair.destination))

            wrong = dict(record, path=str(root / "other"))
            with self.assertRaises(LinuxDedupeFaultError) as caught:
                verify_audit_pair(
                    (json.dumps(wrong) + "\n").encode(),
                    pair,
                    started_unix_ms=1000,
                    ended_unix_ms=2000,
                )
            self.assertEqual(caught.exception.code, "audit_missing")

            failed = dict(record, status="failed", error="boom")
            with self.assertRaises(LinuxDedupeFaultError) as caught:
                verify_audit_pair(
                    (json.dumps(failed) + "\n").encode(),
                    pair,
                    started_unix_ms=1000,
                    ended_unix_ms=2000,
                )
            self.assertEqual(caught.exception.code, "audit_mismatch")

            duplicate = (json.dumps(record) + "\n" + json.dumps(record) + "\n").encode()
            with self.assertRaises(LinuxDedupeFaultError) as caught:
                verify_audit_pair(
                    duplicate, pair, started_unix_ms=1000, ended_unix_ms=2000
                )
            self.assertEqual(caught.exception.code, "audit_duplicate")

            with self.assertRaises(LinuxDedupeFaultError) as caught:
                verify_audit_pair(
                    json.dumps(record).encode(),
                    pair,
                    started_unix_ms=1000,
                    ended_unix_ms=2000,
                )
            self.assertEqual(caught.exception.code, "audit_incomplete")

            late = dict(record, ts_unix_ms=9000)
            with self.assertRaises(LinuxDedupeFaultError) as caught:
                verify_audit_pair(
                    (json.dumps(late) + "\n").encode(),
                    pair,
                    started_unix_ms=1000,
                    ended_unix_ms=2000,
                )
            self.assertEqual(caught.exception.code, "audit_out_of_window")

    def test_live_fd_identity_must_match_plan_and_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = root / "fixture"
            fixture.mkdir()
            source = fixture / "source"
            destination = fixture / "destination"
            outside = root / "outside"
            source.write_bytes(b"same")
            destination.write_bytes(b"same")
            outside.write_bytes(b"same")
            pair = PlanPair(source, destination, 4, SHA_A)
            source_identity = fault.capture_file_identity(
                source, fixture, expected_size=4
            )
            destination_identity = fault.capture_file_identity(
                destination, fixture, expected_size=4
            )

            validate_live_target(
                fd_path=str(source),
                fd_stat=os.stat(source),
                pair=pair,
                fixture_root=fixture,
                identity=source_identity,
                expected_path=source,
            )

            with self.assertRaises(LinuxDedupeFaultError) as caught:
                validate_live_target(
                    fd_path=str(outside),
                    fd_stat=os.stat(outside),
                    pair=pair,
                    fixture_root=fixture,
                    identity=source_identity,
                    expected_path=source,
                )
            self.assertEqual(caught.exception.code, "fd_outside_fixture")

            with self.assertRaises(LinuxDedupeFaultError) as caught:
                validate_live_target(
                    fd_path=str(source),
                    fd_stat=os.stat(outside),
                    pair=pair,
                    fixture_root=fixture,
                    identity=destination_identity,
                    expected_path=source,
                )
            self.assertEqual(caught.exception.code, "fd_identity_mismatch")

            with self.assertRaises(LinuxDedupeFaultError) as caught:
                validate_live_target(
                    fd_path=str(source),
                    fd_stat=os.stat(source),
                    pair=pair,
                    fixture_root=fixture,
                    identity=source_identity,
                    expected_path=destination,
                )
            self.assertEqual(caught.exception.code, "fd_path_mismatch")

    def test_full_file_proof_hashes_both_ends_and_rejects_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = root / "fixture"
            fixture.mkdir()
            payload = b"full file payload" * 16
            digest = hashlib.sha256(payload).hexdigest()
            source = fixture / "source"
            destination = fixture / "destination"
            source.write_bytes(payload)
            destination.write_bytes(payload)
            pair = PlanPair(source, destination, len(payload), digest)
            source_identity = fault.capture_file_identity(
                source, fixture, expected_size=len(payload)
            )
            destination_identity = fault.capture_file_identity(
                destination, fixture, expected_size=len(payload)
            )
            proof = verify_full_file_pair(
                pair, source_identity, destination_identity, fixture
            )
            self.assertEqual(proof["sha256"], digest)
            self.assertEqual(proof["bytes"], len(payload))

            destination.write_bytes(b"x" * len(payload))
            with self.assertRaises(LinuxDedupeFaultError) as caught:
                verify_full_file_pair(
                    pair, source_identity, destination_identity, fixture
                )
            self.assertEqual(caught.exception.code, "full_file_digest_mismatch")


class GenuineLinuxAuditSampleTests(unittest.TestCase):
    def test_genuine_linux_dedupe_row_is_selected_exactly_once(self) -> None:
        provenance = json.loads(
            (LINUX_AUDIT_FIXTURE / "provenance.json").read_text(encoding="utf-8")
        )
        sample = provenance["sample"]
        raw = (LINUX_AUDIT_FIXTURE / sample["path"]).read_bytes()
        self.assertEqual(len(raw), sample["bytes"])
        self.assertEqual(hashlib.sha256(raw).hexdigest(), sample["sha256"])
        self.assertEqual(raw.count(b"\n"), sample["records"])
        self.assertEqual(raw[-1:], b"\n")

        first_line = raw.splitlines(keepends=True)[0]
        record = json.loads(first_line)
        self.assertEqual(record["schema"], "ferun.audit/v1")
        self.assertEqual(record["command"], "dedupe")
        self.assertEqual(record["action"], "dedupe-clone")
        self.assertEqual(record["status"], "ok")
        self.assertIsNone(record.get("error"))
        self.assertIsInstance(record["bytes"], int)

        # The hosted paths do not exist here.  Apply only the declared
        # disposable-root substitution in memory so realpath stays local;
        # the fixture bytes and their hash above are untouched.
        with tempfile.TemporaryDirectory() as tmp:
            replay = raw.replace(
                b"/home/runner/work/_temp/ferun-experiment",
                os.fsencode(tmp),
            )
            replay_record = json.loads(replay.splitlines(keepends=True)[0])
            pair = PlanPair(
                source=Path(replay_record["source"]),
                destination=Path(replay_record["path"]),
                size=replay_record["bytes"],
                sha256=SHA_A,
            )
            selected = verify_audit_pair(
                replay,
                pair,
                started_unix_ms=replay_record["ts_unix_ms"] - 1,
                ended_unix_ms=replay_record["ts_unix_ms"] + 1,
            )
        self.assertEqual(selected["path"], replay_record["path"])
        self.assertEqual(selected["source"], replay_record["source"])
        self.assertEqual(selected["bytes"], replay_record["bytes"])


class ImportSafetyTests(unittest.TestCase):
    """The Linux-only witness must stay importable where SIGTRAP is absent."""

    def test_syscall_stop_preserves_sigtrap_when_present(self) -> None:
        if not hasattr(signal, "SIGTRAP"):
            self.skipTest("host signal module has no SIGTRAP")
        self.assertEqual(fault.SYSCALL_STOP, signal.SIGTRAP | 0x80)

    def test_import_chain_is_safe_when_signal_has_no_sigtrap(self) -> None:
        # Windows' signal module has no SIGTRAP.  ``run.py spec`` still
        # imports the witness through ``experiment.cli``; the exact Windows
        # refusal relies on the same chain.  Delete the attribute in a child
        # interpreter so this stays inert and never touches the host module.
        script = "\n".join(
            [
                "import signal, sys",
                "from pathlib import Path",
                "sys.path.insert(0, str(Path(sys.argv[1])))",
                "if hasattr(signal, 'SIGTRAP'):",
                "    del signal.SIGTRAP",
                "from experiment import linux_dedupe_fault as fault",
                "import experiment.cli  # noqa: F401",
                "assert fault.SYSCALL_STOP is None",
                "print('ok')",
            ]
        )
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                script,
                str(Path(__file__).resolve().parents[1]),
            ],
            capture_output=True,
            text=True,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "ok")


class HostAndMountTests(unittest.TestCase):
    def test_host_requirements_are_explicit_and_unprivileged(self) -> None:
        facts = require_supported_host(system="Linux", machine="x86_64", euid=1000)
        self.assertEqual(facts["machine"], "x86_64")
        self.assertEqual(facts["euid"], 1000)

        with self.assertRaises(LinuxDedupeFaultError) as caught:
            require_supported_host(system="Darwin", machine="arm64", euid=1000)
        self.assertEqual(caught.exception.code, "unsupported_platform")

        with self.assertRaises(LinuxDedupeFaultError) as caught:
            require_supported_host(system="Linux", machine="x86_64", euid=0)
        self.assertEqual(caught.exception.code, "privileged_tracer_refused")

    def test_run_fails_closed_before_spawn_on_an_unsupported_host(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            document = fault.PlanDocument(
                plan_path=root / "plan.json",
                plan_sha256=SHA_A,
                fixture_root=root / "fixture",
                volume_root=root,
                pairs=(),
            )
            with mock.patch.object(
                fault,
                "require_supported_host",
                side_effect=LinuxDedupeFaultError(
                    "unsupported_platform", "not Linux x86_64"
                ),
            ):
                with self.assertRaises(LinuxDedupeFaultError) as caught:
                    fault.run_linux_dedupe_fault(
                        command=["/bin/true"],
                        plan=document,
                        audit_path=root / "audit.jsonl",
                        evidence_dir=root / "evidence",
                    )
            report = caught.exception.report
            self.assertFalse(report["ok"])
            self.assertFalse(report["credit"])
            self.assertEqual(report["error"]["code"], "unsupported_platform")
            self.assertIsNone(report["child"])
            self.assertFalse((root / "evidence").exists())

    def test_mountinfo_parsing_and_longest_xfs_mount(self) -> None:
        text = (
            "21 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
            "36 21 0:42 / /mnt/ferun\\040xfs rw - xfs /dev/loop7 rw\n"
        )
        mounts = parse_mountinfo(text)
        self.assertEqual(len(mounts), 2)
        self.assertEqual(mounts[1].mountpoint, Path("/mnt/ferun xfs"))
        self.assertEqual(mounts[1].fstype, "xfs")
        selected = fault.mount_for(Path("/mnt/ferun xfs/run/a"), mounts)
        self.assertEqual(selected.mountpoint, Path("/mnt/ferun xfs"))
        self.assertTrue(fault.path_is_within(Path("/mnt/ferun xfs/run"), Path("/mnt/ferun xfs")))
        self.assertFalse(fault.path_is_within(Path("/mnt/ferun xfs2"), Path("/mnt/ferun xfs")))


if __name__ == "__main__":
    unittest.main()
