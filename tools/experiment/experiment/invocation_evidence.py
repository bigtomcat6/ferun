"""Per-invocation evidence for real Ferun ``gc``/``dedupe`` processes.

Every invocation gets one immutable-in-practice JSON record plus byte-exact
stdout/stderr copies.  Records are written under an explicit evidence root
that must be outside the measured fixture tree and on a different device, so
the writer cannot inflate the measured volume.  Each invocation owns a unique
record path (no shared append file), which keeps concurrent maintenance,
kill-candidate, and dedupe-only writers from racing one another.

The record is evidence only.  It never feeds back into the experiment's pass
conditions, audit validation, or product semantics.  Ferun's own structured
refusal object is copied verbatim when the report contains one; a missing
refusal stays ``None`` and is never inferred from an exit code or stderr.
"""

from __future__ import annotations

import json
import os
import platform as host_platform
import shutil
import stat
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from .util import sha256_bytes, sha256_file

INVOCATION_EVIDENCE_ENV = "FERUN_INVOCATION_EVIDENCE_ROOT"
INVOCATION_PLATFORM_ENV = "FERUN_EXPERIMENT_PLATFORM"
INVOCATION_EVIDENCE_SCHEMA = "ferun.experiment.invocation/v1"
INVOCATION_SESSION_SCHEMA = "ferun.experiment.invocation-session/v1"
# Keep this reserve untouched by raw-stream copies.  Metadata records are tiny
# and are written even after the stream guard starts skipping large files, so a
# filled evidence volume can lose a stream copy but not the record trail.
DEFAULT_MIN_FREE_BYTES = 64 * 1024 * 1024


class InvocationEvidenceError(RuntimeError):
    """The explicit invocation-evidence root is unsafe or unusable."""


def _default_device(path: Path) -> int:
    return path.stat().st_dev


def _default_free(path: Path) -> int:
    return shutil.disk_usage(path).free


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _state(path: Path) -> Dict[str, Any]:
    """Observed audit-file identity and size without following symlinks."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return {"exists": False, "size": None, "dev": None, "ino": None}
    except OSError as err:
        return {
            "exists": None,
            "size": None,
            "dev": None,
            "ino": None,
            "error": str(err),
        }
    return {
        "exists": True,
        "size": info.st_size,
        "dev": info.st_dev,
        "ino": info.st_ino,
    }


def audit_file_state(path: os.PathLike) -> Dict[str, Any]:
    """Public snapshot used before and after one Ferun process."""
    return _state(Path(path))


def _same_file(before: Mapping[str, Any], after: Mapping[str, Any]) -> bool:
    return (
        before.get("exists") is True
        and after.get("exists") is True
        and before.get("dev") is not None
        and before.get("dev") == after.get("dev")
        and before.get("ino") is not None
        and before.get("ino") == after.get("ino")
        and isinstance(before.get("size"), int)
        and isinstance(after.get("size"), int)
        and after["size"] >= before["size"]
    )


def _read_slice(path: Path, offset: int, length: int) -> Tuple[Optional[bytes], Optional[str]]:
    try:
        with path.open("rb") as handle:
            handle.seek(offset)
            data = handle.read(length)
    except OSError as err:
        return None, str(err)
    if len(data) != length:
        return None, f"short audit slice read: {len(data)} of {length} bytes"
    return data, None


def _slice_bounds(
    before: Mapping[str, Any], after: Mapping[str, Any]
) -> Tuple[Optional[int], Optional[int], Optional[str]]:
    """Return (offset, length, error) for one invocation's audit growth.

    A file first created by this invocation is a valid [0, size) slice.  A
    disappearing, truncated, or replaced file is not.
    """
    if before.get("exists") is False and after.get("exists") is False:
        return 0, 0, None
    if before.get("exists") is False and after.get("exists") is True:
        if isinstance(after.get("size"), int):
            return 0, int(after["size"]), None
        return None, None, "audit file has no integer size after creation"
    if _same_file(before, after):
        offset = int(before["size"])
        return offset, int(after["size"]) - offset, None
    return None, None, "audit file identity or size changed during the invocation"


def _slice_metadata(
    path: Optional[str],
    before: Optional[Mapping[str, Any]],
    after: Optional[Mapping[str, Any]],
) -> Dict[str, Any]:
    before = before if isinstance(before, Mapping) else {}
    after = after if isinstance(after, Mapping) else {}
    result: Dict[str, Any] = {
        "bounds_valid": False,
        "file_present": after.get("exists") is True,
        "offset": None,
        "length": None,
        "sha256": None,
        "records": 0,
        "json_errors": 0,
        "error": None,
    }
    if not path:
        result["error"] = "invocation has no audit path"
        return result
    offset, length, error = _slice_bounds(before, after)
    if error is not None or offset is None or length is None:
        result["error"] = error
        return result
    data, read_error = _read_slice(Path(path), offset, length)
    result.update(
        {
            "bounds_valid": True,
            "offset": offset,
            "length": length,
            "error": read_error,
        }
    )
    if data is None:
        return result
    result["sha256"] = sha256_bytes(data)
    for line in data.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            json.loads(line)
        except json.JSONDecodeError:
            result["json_errors"] += 1
            continue
        result["records"] += 1
    return result


def _structured_refusal(report: Any) -> Optional[dict]:
    if isinstance(report, dict) and isinstance(report.get("refusal"), dict):
        return report["refusal"]
    return None


class InvocationEvidence:
    """One session of per-invocation evidence files."""

    def __init__(
        self,
        root: os.PathLike,
        *,
        context: Mapping[str, Any],
        scope: Mapping[str, Any],
        device_probe: Optional[Callable[[Path], int]] = None,
        free_probe: Optional[Callable[[Path], int]] = None,
        platform: Optional[str] = None,
        min_free_bytes: int = DEFAULT_MIN_FREE_BYTES,
    ) -> None:
        self._device = device_probe or _default_device
        self._free = free_probe or _default_free
        self._lock = threading.Lock()
        self._seq = 0
        self._records: Dict[str, dict] = {}
        self._record_paths: Dict[str, Path] = {}
        self._audit_intervals: Dict[str, List[Tuple[int, int, str]]] = {}
        self._pending: Dict[str, Path] = {}
        self.errors: List[str] = []
        self.min_free_bytes = max(0, int(min_free_bytes))
        self.scope = dict(scope)
        self.seed = context.get("seed")
        self.platform = (
            platform
            or os.environ.get(INVOCATION_PLATFORM_ENV)
            or host_platform.system().lower()
        )
        self.schedule_sha256 = context.get("schedule_sha256")
        self.mode = context.get("mode")
        measured = context.get("root")
        if not measured:
            raise InvocationEvidenceError(
                "invocation evidence needs the experiment root to prove separation"
            )
        self.measured_root = Path(measured).resolve(strict=True)
        raw_root = Path(root)
        try:
            raw_root.mkdir(parents=True, exist_ok=True)
            self.evidence_root = raw_root.resolve(strict=True)
        except OSError as err:
            raise InvocationEvidenceError(
                f"cannot create the invocation evidence root {raw_root}: {err}"
            ) from err
        self.containment = {
            "evidence_inside_measured": self.evidence_root.is_relative_to(
                self.measured_root
            ),
            "measured_inside_evidence": self.measured_root.is_relative_to(
                self.evidence_root
            ),
        }
        if any(self.containment.values()):
            raise InvocationEvidenceError(
                "invocation evidence root must be outside the measured experiment "
                f"tree ({self.evidence_root} vs {self.measured_root})"
            )
        try:
            measured_device = int(self._device(self.measured_root))
            evidence_device = int(self._device(self.evidence_root))
            free_bytes = int(self._free(self.evidence_root))
        except OSError as err:
            raise InvocationEvidenceError(
                f"cannot inspect the invocation evidence volume: {err}"
            ) from err
        if measured_device == evidence_device:
            raise InvocationEvidenceError(
                "invocation evidence root is on the measured device; refusing to "
                "inflate the measured volume"
            )
        if free_bytes < self.min_free_bytes:
            raise InvocationEvidenceError(
                "invocation evidence root has fewer than "
                f"{self.min_free_bytes} free bytes ({free_bytes})"
            )
        self.device = {"measured": measured_device, "evidence": evidence_device}
        session_id = f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{os.getpid()}-{uuid.uuid4().hex[:8]}"
        self.session_id = session_id
        self.session_root = self.evidence_root / f"session-{session_id}"
        (self.session_root / "invocations").mkdir(parents=True, exist_ok=True)
        self.meta = {
            "schema": INVOCATION_SESSION_SCHEMA,
            "session_id": session_id,
            "started_at": _utc_iso(),
            "seed": self.seed,
            "platform": self.platform,
            "mode": self.mode,
            "schedule_sha256": self.schedule_sha256,
            "scope": self.scope,
            "measured_root": str(self.measured_root),
            "evidence_root": str(self.evidence_root),
            "containment": {**self.containment, "independent": True},
            "device": self.device,
            "volume": {
                "free_bytes_at_start": free_bytes,
                "minimum_free_bytes": self.min_free_bytes,
            },
            "pins": {
                "name": (context.get("pins") or {}).get("name")
                if isinstance(context.get("pins"), Mapping)
                else None
            },
        }
        self._write_json(self.session_root / "meta.json", self.meta)

    @classmethod
    def from_context(
        cls,
        context: Mapping[str, Any],
        *,
        scope: Mapping[str, Any],
    ) -> Optional["InvocationEvidence"]:
        """Create a writer only when the explicit evidence root is configured."""
        raw = os.environ.get(INVOCATION_EVIDENCE_ENV)
        if not raw:
            return None
        return cls(raw, context=context, scope=scope)

    def _write_json(self, path: Path, value: Any) -> None:
        tmp = path.with_name(
            f"{path.name}.tmp-{os.getpid()}-{threading.get_ident()}-{uuid.uuid4().hex[:8]}"
        )
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with tmp.open("w", encoding="utf-8") as handle:
                json.dump(value, handle, indent=2, sort_keys=True, ensure_ascii=False)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, path)
        except OSError as err:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise InvocationEvidenceError(
                f"cannot write invocation evidence {path}: {err}"
            ) from err

    def _save_record(self, invocation_id: str, record: dict) -> None:
        path = self._record_paths[invocation_id]
        try:
            self._write_json(path, record)
        except InvocationEvidenceError as err:
            with self._lock:
                self._pending[invocation_id] = path
            self.errors.append(str(err))

    def _copy_stream(self, source: Optional[str], destination: Path) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "status": "absent",
            "source_path": source,
            "path": None,
            "bytes": None,
            "sha256": None,
            "error": None,
        }
        if not source:
            return result
        src = Path(source)
        try:
            info = src.stat()
        except OSError as err:
            result.update({"status": "missing", "error": str(err)})
            return result
        if not stat.S_ISREG(info.st_mode):
            result.update({"status": "not-a-file", "bytes": info.st_size})
            return result
        try:
            digest = sha256_file(src)
        except OSError as err:
            result.update({"status": "read-failed", "bytes": info.st_size, "error": str(err)})
            return result
        result.update({"bytes": info.st_size, "sha256": digest})
        try:
            free = int(self._free(self.evidence_root))
        except OSError as err:
            result.update({"status": "guarded", "error": str(err)})
            return result
        if free < info.st_size + self.min_free_bytes:
            result.update(
                {
                    "status": "skipped-low-space",
                    "error": (
                        f"evidence volume free {free} < stream {info.st_size} + "
                        f"reserve {self.min_free_bytes}"
                    ),
                }
            )
            return result
        tmp = destination.with_name(
            f"{destination.name}.tmp-{os.getpid()}-{threading.get_ident()}-{uuid.uuid4().hex[:8]}"
        )
        try:
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, tmp)
            copied = tmp.stat()
            if copied.st_size != info.st_size or sha256_file(tmp) != digest:
                raise OSError("copied stream does not match its source bytes")
            os.replace(tmp, destination)
        except OSError as err:
            try:
                tmp.unlink()
            except OSError:
                pass
            result.update({"status": "copy-failed", "error": str(err)})
            return result
        try:
            relative = str(destination.relative_to(self.evidence_root))
        except ValueError:
            relative = str(destination)
        result.update({"status": "copied", "path": relative})
        return result

    def _audit_metadata(
        self,
        invocation: Mapping[str, Any],
        invocation_id: str,
    ) -> Dict[str, Any]:
        path = invocation.get("audit_path")
        before = invocation.get("audit_file_before")
        after = invocation.get("audit_file_after")
        slice_meta = _slice_metadata(str(path) if path else None, before, after)
        path_key = str(path) if path else ""
        ownership: Dict[str, Any] = {
            "state": "unknown",
            "preexisting_prefix_bytes": 0,
            "overlap_with": [],
            "slice_empty": slice_meta["length"] == 0
            if isinstance(slice_meta.get("length"), int)
            else None,
            "no_op_observed": slice_meta["length"] == 0
            if isinstance(slice_meta.get("length"), int)
            else None,
        }
        if path_key and isinstance(before, Mapping):
            size = before.get("size")
            if isinstance(size, int) and size > 0:
                ownership["preexisting_prefix_bytes"] = size
        if path_key and slice_meta["bounds_valid"]:
            start = int(slice_meta["offset"])
            end = start + int(slice_meta["length"])
            with self._lock:
                prior = self._audit_intervals.setdefault(path_key, [])
                ownership["state"] = "exclusive-path" if not prior else "shared-path"
                ownership["overlap_with"] = [
                    other_id
                    for other_start, other_end, other_id in prior
                    if start < other_end and other_start < end
                ]
                prior.append((start, end, invocation_id))
        return {
            "path": str(path) if path else None,
            "before": before,
            "after": after,
            "slice": slice_meta,
            "ownership": ownership,
        }

    def capture(
        self,
        invocation: Mapping[str, Any],
        *,
        step_index: Optional[int],
        arm: str,
        label: str,
        call_site: str,
    ) -> Optional[dict]:
        """Persist one invocation without raising into the experiment path."""
        with self._lock:
            self._seq += 1
            sequence = self._seq
            invocation_id = f"{sequence:05d}-{uuid.uuid4().hex[:12]}"
            record_path = (
                self.session_root
                / "invocations"
                / f"{sequence:05d}-{invocation_id.split('-', 1)[1]}.json"
            )
            self._record_paths[invocation_id] = record_path
        invocation["invocation_id"] = invocation_id  # type: ignore[index]
        try:
            record = {
                "schema": INVOCATION_EVIDENCE_SCHEMA,
                "invocation_id": invocation_id,
                "sequence": sequence,
                "observed_at": _utc_iso(),
                "seed": self.seed,
                "platform": self.platform,
                "arm": arm,
                "repeat": self.scope.get("repeat"),
                "step": step_index,
                "call_site": call_site,
                "label": label,
                "command": invocation.get("command"),
                "apply": invocation.get("apply"),
                "argv": invocation.get("argv"),
                "cwd": invocation.get("cwd"),
                "started_unix_ms": invocation.get("started_unix_ms"),
                "ended_unix_ms": invocation.get("ended_unix_ms"),
                "duration_ms": invocation.get("duration_ms"),
                "exit_code": invocation.get("exit_code"),
                "killed": invocation.get("killed"),
                "cancelled": invocation.get("cancelled"),
                "alive_at_kill": invocation.get("alive_at_kill"),
                "timed_out": invocation.get("timed_out"),
                "activity_observed": invocation.get("activity_observed"),
                "kill_trigger": invocation.get("kill_trigger"),
                "termination": invocation.get("termination"),
                "progress_evidence": invocation.get("progress_evidence"),
                "report": invocation.get("report"),
                "report_parse": invocation.get("report_parse"),
                "report_refusal": _structured_refusal(invocation.get("report")),
                "report_fresh": invocation.get("report_fresh"),
                "report_uncertain": invocation.get("report_uncertain"),
                "stdout": {},
                "stderr": {},
                "audit": {},
                "audit_validation": None,
            }
            raw_dir = self.session_root / "raw"
            record["stdout"] = self._copy_stream(
                invocation.get("stdout_path"), raw_dir / f"{invocation_id}.stdout"
            )
            record["stderr"] = self._copy_stream(
                invocation.get("stderr_path"), raw_dir / f"{invocation_id}.stderr"
            )
            record["audit"] = self._audit_metadata(invocation, invocation_id)
            with self._lock:
                self._records[invocation_id] = record
            self._save_record(invocation_id, record)
            invocation["evidence_record"] = str(record_path)  # type: ignore[index]
            return record
        except Exception as err:  # evidence must never change experiment semantics
            self.errors.append(f"capture {invocation_id}: {err}")
            return None

    def attach_audit(self, invocation: Mapping[str, Any], validation: Mapping[str, Any]) -> None:
        invocation_id = str(invocation.get("invocation_id") or "")
        if not invocation_id:
            return
        with self._lock:
            record = self._records.get(invocation_id)
        if record is None:
            return
        record["audit_validation"] = dict(validation)
        self._save_record(invocation_id, record)

    def finish(self) -> dict:
        for invocation_id, path in list(self._pending.items()):
            with self._lock:
                record = self._records.get(invocation_id)
            if record is None:
                continue
            try:
                self._write_json(path, record)
                with self._lock:
                    self._pending.pop(invocation_id, None)
            except InvocationEvidenceError as err:
                self.errors.append(str(err))
        try:
            free_at_finish = int(self._free(self.evidence_root))
        except OSError:
            free_at_finish = None
        summary = {
            "schema": "ferun.experiment.invocation-session-summary/v1",
            "session_id": self.session_id,
            "finished_at": _utc_iso(),
            "records": len(self._records),
            "pending_records": len(self._pending),
            "errors": list(self.errors),
            "volume": {
                "free_bytes_at_finish": free_at_finish,
                "minimum_free_bytes": self.min_free_bytes,
            },
            "measured_root": str(self.measured_root),
            "evidence_root": str(self.evidence_root),
        }
        try:
            self._write_json(self.session_root / "summary.json", summary)
        except InvocationEvidenceError as err:
            self.errors.append(str(err))
        return summary
