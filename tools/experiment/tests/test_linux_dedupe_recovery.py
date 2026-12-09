"""Inert round-5 coverage for the Linux fault-witness recovery integration.

Nothing here traces, mounts, or runs Ferun.  The tests build real temporary
files for plan/content checks and synthetic witness/audit evidence otherwise,
so missing locks, audit rows, later entries, kill signals, or recovery builds
are rejected without pretending a Linux host is present.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import signal
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from experiment.arms import destination_snapshot
from experiment.linux_dedupe_fault import (
    AUDIT_SCHEMA,
    WITNESS_SCHEMA,
    LinuxDedupeFaultError,
    load_plan,
)
from experiment.linux_dedupe_recovery import (
    LinuxLockMonitor,
    LinuxRecoveryError,
    canonical_plan_pairs,
    expected_fixture_locks,
    linux_audit_proof,
    linux_dedupe_credit,
    linux_witness_landed,
    parse_lock_owners,
    ptrace_gate,
    write_plan_document,
)


def _fixture(root: Path) -> tuple[Path, Path]:
    measured = root / "measured"
    run = measured / "fault-fixture" / "run"
    payload = b"identical artifact bytes"
    for index in range(2):
        worktree = run / "worktrees" / f"wt-{index:02d}"
        deps = worktree / "target" / "debug" / "deps"
        deps.mkdir(parents=True)
        (deps / f"lib-{index}.rlib").write_bytes(payload)
        (worktree / "target" / "debug" / ".cargo-lock").write_bytes(b"")
    (run / "worktrees" / "wt-00" / "target" / "debug" / "deps" / "src.rlib").write_bytes(
        payload
    )
    return measured, run


def _plan_report(run: Path) -> dict:
    source = str(run / "worktrees" / "wt-00" / "target" / "debug" / "deps" / "src.rlib")
    items = [
        {
            "status": "planned",
            "action": "dedupe-clone",
            "path": str(
                run
                / "worktrees"
                / f"wt-{index:02d}"
                / "target"
                / "debug"
                / "deps"
                / f"lib-{index}.rlib"
            ),
            "source": source,
        }
        for index in range(2)
    ]
    return {"status": "dry-run", "complete": True, "items": items}


def _pairs(run: Path) -> list[dict]:
    return canonical_plan_pairs(run, _plan_report(run), fixture_root=run)


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _witness(
    root: Path,
    run: Path,
    pairs: list[dict],
    locks: list[Path],
    *,
    started: int = 1000,
    ended: int = 2000,
) -> dict:
    fixture_device = os.stat(run).st_dev
    evidence_dir = root / "evidence"
    evidence_dir.mkdir(exist_ok=True)
    completed = pairs[0]
    stopped = pairs[1]
    lock_items = []
    for lock in locks:
        info = lock.lstat()
        lock_items.append(
            {
                "path": str(lock),
                "dev": info.st_dev,
                "ino": info.st_ino,
                "size": info.st_size,
                "mode": info.st_mode & 0o777,
                "nlink": info.st_nlink,
                "mtime_ns": info.st_mtime_ns,
                "before": {
                    "dev": info.st_dev,
                    "ino": info.st_ino,
                    "size": info.st_size,
                    "mode": info.st_mode & 0o777,
                    "nlink": info.st_nlink,
                    "mtime_ns": info.st_mtime_ns,
                },
                "identity_unchanged": True,
            }
        )
    audit_record = {
        "schema": AUDIT_SCHEMA,
        "ts_unix_ms": 1500,
        "command": "dedupe",
        "action": "dedupe-clone",
        "status": "ok",
        "path": completed["destination"],
        "source": completed["source"],
        "bytes": completed["size"],
        "error": None,
    }
    return {
        "schema": WITNESS_SCHEMA,
        "ok": True,
        "credit": True,
        "error": None,
        "started_unix_ms": started,
        "ended_unix_ms": ended,
        "plan": {
            "pairs": [
                {
                    "index": pair["index"],
                    "source": pair["source"],
                    "destination": pair["destination"],
                    "size": pair["size"],
                    "sha256": pair["sha256"],
                    "source_identity": pair["source_identity"],
                    "destination_identity": pair["destination_identity"],
                }
                for pair in pairs
            ],
            "locks": [str(lock) for lock in locks],
        },
        "completed_pairs": [
            {
                "index": completed["index"],
                "source": completed["source"],
                "destination": completed["destination"],
                "size": completed["size"],
                "plan_sha256": completed["sha256"],
                "chunks": [
                    {
                        "src_offset": 0,
                        "src_length": completed["size"],
                        "dest_fd": 7,
                        "dest_offset": 0,
                        "bytes_deduped": completed["size"],
                        "status": 0,
                        "rval": 0,
                        "is_error": False,
                    }
                ],
                "covered_bytes": completed["size"],
                "full_file": {
                    "bytes": completed["size"],
                    "sha256": completed["sha256"],
                    "source_sha256": completed["sha256"],
                    "destination_sha256": completed["sha256"],
                },
                "audit_record": audit_record,
            }
        ],
        "stopped_at": {
            "index": stopped["index"],
            "source": stopped["source"],
            "destination": stopped["destination"],
            "size": stopped["size"],
            "source_fd": 5,
            "dest_fd": 7,
            "source_path": stopped["source"],
            "destination_path": stopped["destination"],
            "src_offset": 0,
            "src_length": stopped["size"],
            "dest_offset": 0,
            "dest_count": 1,
            "phase": "syscall-entry-before-kernel-execution",
        },
        "counts": {
            "fideduperange_entries": 2,
            "fideduperange_exits": 1,
            "other_ioctls": 0,
            "other_syscalls": 0,
            "completed_pairs": 1,
            "later_pair_entry": 1,
        },
        "live_fds": [
            {
                "pair_index": pair["index"],
                "source_fd": 5,
                "dest_fd": 7,
                "source_path": pair["source"],
                "destination_path": pair["destination"],
                "source_dev": pair["source_identity"]["dev"],
                "source_ino": pair["source_identity"]["ino"],
                "destination_dev": pair["destination_identity"]["dev"],
                "destination_ino": pair["destination_identity"]["ino"],
                "src_offset": 0,
                "src_length": pair["size"],
                "phase": "validated-at-syscall-entry",
            }
            for pair in pairs
        ],
        "child": {"pid": 4242, "parent_pid": os.getpid(), "reaped": True},
        "kill": {
            "pid": 4242,
            "signal": signal.SIGKILL,
            "signal_name": "SIGKILL",
            "phase": "later_planned_pair_syscall_entry",
            "credit_eligible": True,
            "reaped": True,
            "natural_exit": False,
            "status": {
                "signaled": True,
                "stopped": False,
                "exit_code": None,
                "term_signal": signal.SIGKILL,
                "stop_signal": None,
            },
        },
        "cleanup": None,
        "locks": lock_items,
        "evidence": {
            "dir": str(evidence_dir),
            "device": fixture_device + 1,
            "stdout": {
                "path": str(evidence_dir / "stdout.raw"),
                "exists": True,
                "size": 1,
                "sha256": "a" * 64,
            },
            "stderr": {
                "path": str(evidence_dir / "stderr.raw"),
                "exists": True,
                "size": 1,
                "sha256": "b" * 64,
            },
            "audit": {
                "original_path": str(root / "audit.jsonl"),
                "raw": {
                    "path": str(evidence_dir / "audit.raw.jsonl"),
                    "exists": True,
                    "size": 1,
                    "sha256": "c" * 64,
                },
            },
            "report_path": str(evidence_dir / "witness.json"),
        },
    }


def _audit_bytes(pair: dict) -> bytes:
    record = {
        "schema": AUDIT_SCHEMA,
        "ts_unix_ms": 1500,
        "command": "dedupe",
        "action": "dedupe-clone",
        "status": "ok",
        "path": pair["destination"],
        "source": pair["source"],
        "bytes": pair["size"],
        "error": None,
    }
    return (json.dumps(record) + "\n").encode()


def _lock_evidence(locks: list[Path], pid: int = 4242) -> dict:
    return {
        "ok": True,
        "error": None,
        "locks": [
            {
                "path": str(lock),
                "held_by_pids": [pid],
                "held_samples": 2,
                "samples": 4,
            }
            for lock in locks
        ],
    }


def _reacquire(locks: list[Path]) -> dict:
    return {
        "ok": True,
        "after_reap": True,
        "locks": [{"path": str(lock), "acquired": True} for lock in locks],
    }


def _build(profile: str, worktree: Path, index: int, start: int) -> dict:
    return {
        "ok": True,
        "compiled_artifacts": 0,
        "fresh_artifacts": 5,
        "artifacts": 5,
        "argv": ["cargo", "build"],
        "worktree": str(worktree),
        "worktree_index": index,
        "profile": profile,
        "started_unix_ms": start,
        "ended_unix_ms": start + 10,
    }


class PlanIntegrationTests(unittest.TestCase):
    def test_live_pairs_are_ordered_canonical_and_frozen(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _, run = _fixture(root)
            pairs = _pairs(run)
            self.assertEqual([pair["index"] for pair in pairs], [0, 1])
            self.assertEqual(
                [Path(pair["destination"]).parent.name for pair in pairs],
                ["deps", "deps"],
            )
            locks = expected_fixture_locks(
                [run / "worktrees" / f"wt-{index:02d}" for index in range(2)]
            )
            path = root / "plan.json"
            document = write_plan_document(
                path,
                fixture_root=run,
                volume_root=run,
                pairs=pairs,
                locks=locks,
            )
            reloaded = load_plan(path)
            self.assertEqual(reloaded.plan_sha256, document.plan_sha256)
            self.assertEqual(
                [pair.destination for pair in reloaded.pairs],
                [Path(pair["destination"]) for pair in pairs],
            )
            self.assertEqual(reloaded.locks, tuple(locks))

    def test_builder_rejects_outside_paths_and_missing_later_pair(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _, run = _fixture(root)
            report = _plan_report(run)
            report["items"][0]["path"] = str(root / "outside")
            with self.assertRaises(LinuxRecoveryError) as caught:
                canonical_plan_pairs(run, report, fixture_root=run)
            self.assertEqual(caught.exception.code, "plan_path_outside_fixture")

            report = _plan_report(run)
            report["items"][0]["path"] = "relative/lib.rlib"
            with self.assertRaises(LinuxRecoveryError) as caught:
                canonical_plan_pairs(run, report, fixture_root=run)
            self.assertEqual(caught.exception.code, "plan_path_not_absolute")

            report = _plan_report(run)
            report["items"] = report["items"][:1]
            with self.assertRaises(LinuxRecoveryError) as caught:
                canonical_plan_pairs(run, report, fixture_root=run)
            self.assertEqual(caught.exception.code, "plan_needs_later_pair")

    def test_missing_fixture_lock_is_a_plan_blocker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _, run = _fixture(root)
            (run / "worktrees" / "wt-01" / "target" / "debug" / ".cargo-lock").unlink()
            with self.assertRaises(LinuxRecoveryError) as caught:
                expected_fixture_locks(
                    [run / "worktrees" / f"wt-{index:02d}" for index in range(2)]
                )
            self.assertEqual(caught.exception.code, "lock_missing")


class LockObservationTests(unittest.TestCase):
    def test_proc_locks_parser_uses_device_inode_and_pid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lock = root / ".cargo-lock"
            lock.write_bytes(b"")
            info = lock.lstat()
            key = f"{os.major(info.st_dev):02x}:{os.minor(info.st_dev):02x}:{info.st_ino}"
            owners = parse_lock_owners(
                f"7: FLOCK  ADVISORY  WRITE 4242 {key} 0 EOF\n"
                f"8: FLOCK  ADVISORY  WRITE 9999 {key} 0 EOF\n"
                f"9: -> FLOCK ADVISORY WRITE 5555 {key} 0 EOF\n"
            )
            self.assertEqual(owners[key], [4242, 9999])

    def test_monitor_observes_without_acquiring_the_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lock = root / ".cargo-lock"
            lock.write_bytes(b"")
            info = lock.lstat()
            key = f"{os.major(info.st_dev):02x}:{os.minor(info.st_dev):02x}:{info.st_ino}"
            proc = root / "locks"
            proc.write_text(f"1: FLOCK ADVISORY WRITE 4242 {key} 0 EOF\n")
            monitor = LinuxLockMonitor([lock], proc_locks=proc, interval_s=0.001)
            monitor.start()
            monitor.stop()
            evidence = monitor.evidence()
            self.assertTrue(evidence["ok"], evidence)
            self.assertEqual(evidence["locks"][0]["held_by_pids"], [4242])
            # The monitor is read-only; the test itself can still take the lock.
            import fcntl

            fd = os.open(lock, os.O_RDONLY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(fd)


class CreditTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.measured, self.run = _fixture(self.root)
        self.pairs = _pairs(self.run)
        self.locks = expected_fixture_locks(
            [self.run / "worktrees" / f"wt-{index:02d}" for index in range(2)]
        )
        self.witness = _witness(self.root, self.run, self.pairs, self.locks)
        self.before = destination_snapshot(
            [str(value) for pair in self.pairs for value in (pair["source"], pair["destination"])]
        )
        self.worktree = self.run / "worktrees" / "wt-00"
        self.baseline = _build("debug", self.worktree, 0, 10)
        self.warm = _build("debug", self.worktree, 0, 2100)
        self.isolation = {
            "drained": True,
            "drained_after": True,
            "background_paused": True,
        }

    def _credit(self, **overrides) -> dict:
        values = {
            "witness": self.witness,
            "pairs": self.pairs,
            "audit_bytes": _audit_bytes(self.pairs[0]),
            "content_before": self.before,
            "content_after_kill": self.before,
            "content_after_build": self.before,
            "lock_monitor": _lock_evidence(self.locks),
            "lock_reacquire": _reacquire(self.locks),
            "expected_locks": self.locks,
            "baseline_build": self.baseline,
            "warm_build": self.warm,
            "isolation": self.isolation,
            "fixture_root": self.run,
            "measured_root": self.measured,
        }
        values.update(overrides)
        return linux_dedupe_credit(**values)

    def test_complete_same_attempt_evidence_is_credit(self) -> None:
        credit = self._credit()
        self.assertTrue(credit["ok"], credit["reasons"])
        self.assertTrue(credit["fault"])
        self.assertEqual(credit["completed_indexes"], [0])
        self.assertEqual(credit["stopped_index"], 1)
        self.assertTrue(credit["audit"]["ok"])
        self.assertEqual(credit["audit"]["count"], 1)
        self.assertTrue(self.witness["completed_pairs"][0]["chunks"])
        self.assertNotEqual(
            credit["audit"]["count"],
            len(self.witness["completed_pairs"][0]["chunks"]) + 1,
        )

    def test_missing_lock_hold_or_reacquisition_is_not_credit(self) -> None:
        credit = self._credit(
            lock_monitor={
                "ok": True,
                "error": None,
                "locks": [
                    {"path": str(lock), "held_by_pids": [], "held_samples": 0, "samples": 2}
                    for lock in self.locks
                ],
            }
        )
        self.assertFalse(credit["ok"])
        self.assertTrue(any("not observed holding" in reason for reason in credit["reasons"]))

        credit = self._credit(
            lock_reacquire={
                "ok": False,
                "after_reap": True,
                "locks": [
                    {"path": str(lock), "acquired": False} for lock in self.locks
                ],
            }
        )
        self.assertFalse(credit["ok"])
        self.assertTrue(any("reacquired" in reason for reason in credit["reasons"]))

    def test_missing_extra_or_mis_counted_audit_is_not_credit(self) -> None:
        credit = self._credit(audit_bytes=b"")
        self.assertFalse(credit["ok"])
        self.assertFalse(credit["audit"]["ok"])

        extra = _audit_bytes(self.pairs[1])
        credit = self._credit(audit_bytes=_audit_bytes(self.pairs[0]) + extra)
        self.assertFalse(credit["ok"])
        self.assertEqual(credit["audit"]["code"], "audit_unaccounted")

        witness = json.loads(json.dumps(self.witness))
        witness["counts"]["fideduperange_exits"] = 99
        credit = self._credit(witness=witness)
        self.assertFalse(credit["ok"])
        self.assertTrue(any("counts disagree" in reason for reason in credit["reasons"]))

    def test_missing_later_entry_or_false_kill_signal_is_not_credit(self) -> None:
        witness = json.loads(json.dumps(self.witness))
        witness["stopped_at"] = None
        self.assertFalse(linux_witness_landed(witness))
        credit = self._credit(witness=witness)
        self.assertFalse(credit["ok"])

        witness = json.loads(json.dumps(self.witness))
        witness["kill"]["status"]["term_signal"] = signal.SIGTERM
        self.assertFalse(linux_witness_landed(witness))
        credit = self._credit(witness=witness)
        self.assertFalse(credit["ok"])

    def test_content_or_after_build_drift_is_not_credit(self) -> None:
        after = destination_snapshot(
            [str(value) for pair in self.pairs for value in (pair["source"], pair["destination"])]
        )
        target = str(self.pairs[0]["destination"])
        for item in after:
            if item.get("path") == target:
                item["sha256"] = "f" * 64
        credit = self._credit(content_after_kill=after)
        self.assertFalse(credit["ok"])
        self.assertTrue(any("completed destination" in reason for reason in credit["reasons"]))

        warm = dict(self.warm, ok=False, compiled_artifacts=1)
        credit = self._credit(warm_build=warm)
        self.assertFalse(credit["ok"])
        self.assertTrue(any("post-kill Cargo" in reason for reason in credit["reasons"]))

    def test_evidence_on_the_measured_device_is_not_credit(self) -> None:
        witness = json.loads(json.dumps(self.witness))
        witness["evidence"]["device"] = os.stat(self.run).st_dev
        credit = self._credit(witness=witness)
        self.assertFalse(credit["ok"])
        self.assertTrue(any("measured fixture device" in reason for reason in credit["reasons"]))

    def test_ptrace_failure_is_a_separate_explicit_errno_gate(self) -> None:
        gate = ptrace_gate(
            LinuxDedupeFaultError(
                "ptrace_permission_denied", "no trace", errno=errno.EPERM
            )
        )
        self.assertIsNotNone(gate)
        assert gate is not None
        self.assertTrue(gate["blocked"])
        self.assertEqual(gate["errno"], errno.EPERM)
        self.assertEqual(gate["errno_name"], "EPERM")
        self.assertFalse(gate["elevation"])
        self.assertFalse(gate["retry_to_pass"])
        self.assertIsNone(
            ptrace_gate(LinuxDedupeFaultError("audit_missing", "no record"))
        )
        # A lost child or ABI failure is a hard evidence failure, not a
        # permission/availability gate that could be reported as blocked-success.
        self.assertIsNone(
            ptrace_gate(
                LinuxDedupeFaultError(
                    "ptrace_child_lost", "waitpid lost child", errno=errno.ECHILD
                )
            )
        )
        self.assertIsNone(
            ptrace_gate(
                LinuxDedupeFaultError(
                    "ptrace_syscall_info_invalid", "bad info", errno=errno.EINVAL
                )
            )
        )

    def test_wiring_uses_one_exact_absolute_apply_argv_and_same_fixture(self) -> None:
        import experiment.arms as arms
        from types import SimpleNamespace
        from unittest.mock import patch

        pairs = self.pairs
        locks = self.locks
        witness = _witness(self.root, self.run, pairs, locks)
        raw_audit = Path(witness["evidence"]["audit"]["raw"]["path"])
        raw_audit.parent.mkdir(parents=True, exist_ok=True)
        raw_audit.write_bytes(_audit_bytes(pairs[0]))

        class FakeFixture:
            run = self.run

            def worktrees(self):
                return [self.run / "worktrees" / f"wt-{i:02d}" for i in range(2)]

            def worktree(self, index):
                return self.worktrees()[index]

            def roots(self):
                return [worktree / "target" for worktree in self.worktrees()]

        calls = []

        def fake_witness(**kwargs):
            calls.append(kwargs)
            Path(kwargs["audit_path"]).write_bytes(_audit_bytes(pairs[0]))
            return witness

        class FakeMonitor:
            def __init__(self, *args, **kwargs):
                pass

            def start(self):
                pass

            def stop(self):
                return _lock_evidence(locks)

        class FakeFerun:
            evidence = SimpleNamespace(session_root=self.root / "session")

            def mutation_argv(self, command, roots, audit_path, *, apply):
                return {
                    "argv": [
                        "/abs/ferun",
                        command,
                        "--json",
                        "--config",
                        "/abs/config",
                        "--apply",
                        "--audit",
                        str(audit_path),
                        *[str(root) for root in roots],
                    ],
                    "audit": Path(audit_path),
                    "env": {},
                }

        class FakeRegistry:
            def drain(self, timeout=30.0):
                return {"idle": True, "cancelled": 0, "remaining": 0}

        baselines = {
            self.run / "worktrees" / f"wt-{i:02d}" / "target" / "debug" / "deps": _build(
                "debug", self.run / "worktrees" / f"wt-{i:02d}", i, 10
            )
            for i in range(2)
        }
        isolation = {"drained": True, "background_paused": True}
        with patch.object(arms, "fixture_volume_root", return_value=self.run), \
             patch.object(arms, "run_linux_dedupe_fault", side_effect=fake_witness), \
             patch.object(arms, "LinuxLockMonitor", FakeMonitor), \
             patch.object(arms, "reacquire_locks", return_value=_reacquire(locks)), \
             patch.object(
                 arms,
                 "_fault_build",
                 side_effect=lambda cargo, index, root_index, parent, phase, suffix="": _build(
                     "debug", parent.parents[2], root_index, 2100
                 ),
             ):
            invoked, recovery = arms._run_linux_fault_attempt(
                cargo=object(),
                fault_ferun=FakeFerun(),
                fault_fixture=FakeFixture(),
                plan_report=_plan_report(self.run),
                step_index=4,
                attempt_sequence=1,
                baselines=baselines,
                isolation=isolation,
                measured_root=self.measured,
                registry=FakeRegistry(),
            )
        self.assertTrue(recovery["ok"], recovery["reasons"])
        self.assertEqual(len(calls), 1)
        argv = calls[0]["command"]
        self.assertTrue(Path(argv[0]).is_absolute())
        self.assertIn("--apply", argv)
        self.assertEqual(argv[argv.index("--audit") + 1], str(calls[0]["audit_path"]))
        self.assertEqual(invoked["argv"], argv)
        self.assertTrue(invoked["linux_evidence"]["plan"].endswith("plan.json"))
        self.assertTrue(
            all(
                str(self.run) in root
                for root in argv[argv.index(str(FakeFixture().roots()[0])) :]
            )
        )


class AuditBijectionTests(unittest.TestCase):
    def test_operation_bijection_does_not_confuse_chunks_with_operations(self) -> None:
        from experiment.linux_dedupe_fault import PlanPair

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            destination = root / "destination"
            source.write_bytes(b"same")
            destination.write_bytes(b"same")
            pair = PlanPair(source, destination, 4, hashlib.sha256(b"same").hexdigest())
            record = {
                "schema": AUDIT_SCHEMA,
                "ts_unix_ms": 1500,
                "command": "dedupe",
                "action": "dedupe-clone",
                "status": "ok",
                "path": str(destination),
                "source": str(source),
                "bytes": 4,
                "error": None,
            }
            proof = linux_audit_proof(
                (json.dumps(record) + "\n").encode(),
                [pair.__dict__],
                [0],
                started_unix_ms=1000,
                ended_unix_ms=2000,
            )
            self.assertTrue(proof["ok"], proof)
            self.assertEqual(proof["count"], 1)


if __name__ == "__main__":
    unittest.main()