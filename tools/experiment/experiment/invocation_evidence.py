"""Per-invocation evidence for real Ferun ``gc``/``dedupe`` processes.

Every invocation gets one immutable-in-practice JSON record plus byte-exact
stdout/stderr files.  The process stderr/stdout are spooled directly into
unique files below an explicit evidence root that must be outside the measured
fixture tree and on a different device, so the writer cannot inflate the
measured volume.  Each invocation owns a unique record path (no shared append
file), which keeps concurrent maintenance, kill-candidate, and dedupe-only
writers from racing one another.

The record is evidence only.  It never feeds back into the experiment's pass
conditions, audit validation, or product semantics.  Ferun's own structured
refusal object is copied verbatim when the report contains one; a missing
refusal stays ``None`` and is never inferred from an exit code or stderr.
Evidence completeness is reported separately from the experiment verdict.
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
# Keep this reserve untouched by raw streams and retained audit slices.  It is
# checked before a process is allowed to write into the evidence root and again
# when the stream is adopted, so a full evidence volume cannot silently claim a
# complete capture.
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


def _structured_refusal(report: Any) -> Optional[dict]:
    if isinstance(report, dict) and isinstance(report.get("refusal"), dict):
        return report["refusal"]
    return None


def _open_ancestor(path: Path) -> Tuple[Path, os.stat_result]:
    """Return the nearest existing ancestor without creating anything."""
    current = path
    while True:
        try:
            return current, current.lstat()
        except FileNotFoundError:
            parent = current.parent
            if parent == current:
                raise
            current = parent
        except OSError:
            raise


def _resolved_intended(
    raw: Path, ancestor: Path, resolved_ancestor: Path
) -> Path:
    if raw == ancestor:
        return resolved_ancestor
    return resolved_ancestor / raw.relative_to(ancestor)


def _expected_identities(
    before: Mapping[str, Any], after: Mapping[str, Any]
) -> List[Dict[str, Any]]:
    expected: List[Dict[str, Any]] = []
    for label, state in (("before", before), ("after", after)):
        if state.get("exists") is True and state.get("dev") is not None:
            expected.append(
                {
                    "state": label,
                    "dev": state.get("dev"),
                    "ino": state.get("ino"),
                }
            )
    return expected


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
        try:
            self.measured_root = Path(measured).resolve(strict=True)
        except OSError as err:
            raise InvocationEvidenceError(
                f"cannot resolve the measured experiment root {measured}: {err}"
            ) from err
        try:
            measured_device = int(self._device(self.measured_root))
        except OSError as err:
            raise InvocationEvidenceError(
                f"cannot inspect the measured filesystem: {err}"
            ) from err

        raw_root = Path(root).absolute()
        if any(part == ".." for part in raw_root.parts):
            raise InvocationEvidenceError(
                f"invocation evidence root contains a '..' component: {raw_root}"
            )
        try:
            ancestor, _ = _open_ancestor(raw_root)
            resolved_ancestor = ancestor.resolve(strict=True)
        except OSError as err:
            raise InvocationEvidenceError(
                f"cannot resolve the invocation evidence destination {raw_root}: {err}"
            ) from err
        if not resolved_ancestor.is_dir():
            raise InvocationEvidenceError(
                f"invocation evidence ancestor is not a directory: {resolved_ancestor}"
            )
        intended = _resolved_intended(raw_root, ancestor, resolved_ancestor)
        # Validate the intended destination before creating any directory.  A
        # symlinked ancestor is resolved above, so containment is judged on the
        # path the writer would actually use.
        if intended == self.measured_root or intended.is_relative_to(
            self.measured_root
        ):
            raise InvocationEvidenceError(
                "invocation evidence root must be outside the measured experiment "
                f"tree ({intended} vs {self.measured_root})"
            )
        if self.measured_root.is_relative_to(intended):
            raise InvocationEvidenceError(
                "invocation evidence root must not contain the measured experiment "
                f"tree ({intended} vs {self.measured_root})"
            )
        try:
            ancestor_device = int(self._device(resolved_ancestor))
            free_bytes = int(self._free(resolved_ancestor))
        except OSError as err:
            raise InvocationEvidenceError(
                f"cannot inspect the invocation evidence volume: {err}"
            ) from err
        if ancestor_device == measured_device:
            raise InvocationEvidenceError(
                "invocation evidence root is on the measured device; refusing to "
                "inflate the measured volume"
            )
        if free_bytes < self.min_free_bytes:
            raise InvocationEvidenceError(
                "invocation evidence root has fewer than "
                f"{self.min_free_bytes} free bytes ({free_bytes})"
            )
        try:
            raw_root.mkdir(parents=True, exist_ok=True)
            self.evidence_root = raw_root.resolve(strict=True)
        except OSError as err:
            raise InvocationEvidenceError(
                f"cannot create the invocation evidence root {raw_root}: {err}"
            ) from err
        # Re-check after creation; this catches a changed mount or a symlink
        # introduced between the preflight and mkdir without guessing.
        if not self.evidence_root.is_dir() or self.evidence_root != intended:
            raise InvocationEvidenceError(
                "invocation evidence destination changed while it was created: "
                f"{intended} -> {self.evidence_root}"
            )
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

    def _write_bytes(self, path: Path, data: bytes) -> None:
        tmp = path.with_name(
            f"{path.name}.tmp-{os.getpid()}-{threading.get_ident()}-{uuid.uuid4().hex[:8]}"
        )
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with tmp.open("wb") as handle:
                handle.write(data)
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

    def _save_record(self, invocation_id: str, record: dict) -> bool:
        path = self._record_paths[invocation_id]
        try:
            self._write_json(path, record)
        except InvocationEvidenceError as err:
            with self._lock:
                self._pending[invocation_id] = path
            self.errors.append(str(err))
            return False
        with self._lock:
            self._pending.pop(invocation_id, None)
        return True

    def reserve(self) -> Dict[str, Any]:
        """Reserve one unique direct-spool destination before a process starts.

        The evidence root was verified outside the measured tree and on an
        independent device when the session was created.  Re-check free space
        here so the caller can run without a disk spool if unavailable.
        """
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
        reservation: Dict[str, Any] = {
            "invocation_id": invocation_id,
            "sequence": sequence,
            "record_path": str(record_path),
            "stdout_path": None,
            "stderr_path": None,
            "status": "reserved",
            "reason": None,
            "free_bytes": None,
        }
        raw_dir = self.session_root / "raw"
        try:
            free_bytes = int(self._free(self.evidence_root))
            if free_bytes >= self.min_free_bytes:
                raw_dir.mkdir(parents=True, exist_ok=True)
                if raw_dir.resolve(strict=True) != raw_dir or self._device(raw_dir) != self.device["evidence"]:
                    raise OSError(f"stream destination is no longer on the verified evidence device: {raw_dir}")
        except Exception as err:
            reason = f"cannot prepare the evidence stream destination: {err}"
            with self._lock:
                self.errors.append(reason)
            reservation.update(status="spool-open-failed", reason=reason)
            return reservation
        reservation["free_bytes"] = free_bytes
        if free_bytes < self.min_free_bytes:
            reason = (
                f"evidence volume free {free_bytes} < reserve {self.min_free_bytes}; "
                "raw stream spooling skipped"
            )
            with self._lock:
                self.errors.append(reason)
            reservation.update(status="skipped-low-space", reason=reason)
            return reservation
        reservation["stdout_path"] = str(raw_dir / f"{invocation_id}.stdout")
        reservation["stderr_path"] = str(raw_dir / f"{invocation_id}.stderr")
        return reservation

    def _adopt_stream(self, reservation: Mapping[str, Any], key: str, source: Optional[str]) -> Dict[str, Any]:
        """Adopt a stream written directly by the process into the evidence root."""
        result: Dict[str, Any] = {
            "status": "absent",
            "source_path": source,
            "path": None,
            "bytes": None,
            "sha256": None,
            "error": None,
            "direct": True,
            "free_bytes": None,
        }
        raw = reservation.get(f"{key}_path")
        if not raw:
            result.update(
                status="skipped-low-space",
                error=reservation.get("reason") or "no stream destination",
            )
            return result
        path = Path(str(raw))
        try:
            info = path.lstat()
        except FileNotFoundError:
            result.update(status="missing", error="spooled stream file is missing")
            return result
        except OSError as err:
            result.update(status="read-failed", error=str(err))
            return result
        if not stat.S_ISREG(info.st_mode):
            result.update(status="not-a-file", bytes=info.st_size)
            return result
        try:
            digest = sha256_file(path)
        except OSError as err:
            result.update(status="read-failed", bytes=info.st_size, error=str(err))
            return result
        try:
            relative = str(path.relative_to(self.evidence_root))
        except ValueError:
            relative = str(path)
        result.update(
            {
                "status": "spooled",
                "path": relative,
                "bytes": info.st_size,
                "sha256": digest,
            }
        )
        try:
            free_bytes = int(self._free(self.evidence_root))
            result["free_bytes"] = free_bytes
            if free_bytes < self.min_free_bytes:
                result.update(
                    status="spool-low-space",
                    error=(
                        f"evidence volume free {free_bytes} fell below reserve "
                        f"{self.min_free_bytes} while spooling"
                    ),
                )
        except OSError as err:
            result.update(status="spool-error", error=str(err))
        return result

    def _copy_stream(self, source: Optional[str], destination: Path) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "status": "absent",
            "source_path": source,
            "path": None,
            "bytes": None,
            "sha256": None,
            "error": None,
            "direct": False,
            "free_bytes": None,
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
            result["free_bytes"] = free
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

    def _read_audit_slice(
        self,
        path: Path,
        offset: int,
        length: int,
        before: Mapping[str, Any],
        after: Mapping[str, Any],
    ) -> Tuple[Optional[bytes], Dict[str, Any], Optional[str]]:
        """Read a slice only when its open fd matches the recorded identity."""
        expected = _expected_identities(before, after)
        identity: Dict[str, Any] = {
            "method": "open-fstat",
            "fd_dev": None,
            "fd_ino": None,
            "fd_size": None,
            "expected": expected,
            "matched": False,
        }
        try:
            with path.open("rb") as handle:
                info = os.fstat(handle.fileno())
                identity.update(
                    {
                        "fd_dev": info.st_dev,
                        "fd_ino": info.st_ino,
                        "fd_size": info.st_size,
                        "matched": bool(expected)
                        and all(
                            info.st_dev == item["dev"] and info.st_ino == item["ino"]
                            for item in expected
                        ),
                    }
                )
                if not identity["matched"]:
                    return (
                        None,
                        identity,
                        "open fd identity does not match the recorded audit identity",
                    )
                if info.st_size < offset + length:
                    return (
                        None,
                        identity,
                        f"audit file shrank before its slice could be read: "
                        f"{info.st_size} < {offset + length}",
                    )
                handle.seek(offset)
                data = handle.read(length)
                after_read = os.fstat(handle.fileno())
        except OSError as err:
            return None, identity, str(err)
        if (after_read.st_dev, after_read.st_ino) != (info.st_dev, info.st_ino):
            return None, identity, "audit file identity changed while its slice was read"
        if len(data) != length:
            return (
                None,
                identity,
                f"short audit slice read: {len(data)} of {length} bytes",
            )
        return data, identity, None

    def _write_audit_bytes(self, destination: Path, data: bytes) -> str:
        free = int(self._free(self.evidence_root))
        if free < len(data) + self.min_free_bytes:
            raise InvocationEvidenceError("insufficient evidence volume space to retain audit bytes")
        self._write_bytes(destination, data)
        return str(destination.relative_to(self.evidence_root))

    def _audit_metadata(
        self,
        invocation: Mapping[str, Any],
        invocation_id: str,
    ) -> Dict[str, Any]:
        path = invocation.get("audit_path")
        before = invocation.get("audit_file_before")
        after = invocation.get("audit_file_after")
        before = before if isinstance(before, Mapping) else {}
        after = after if isinstance(after, Mapping) else {}
        slice_meta: Dict[str, Any] = {
            "bounds_valid": False,
            "file_present": after.get("exists") is True,
            "offset": None,
            "length": None,
            "sha256": None,
            "records": 0,
            "json_errors": 0,
            "error": None,
            "evidence_path": None,
            "attributable": False,
            "uncertain": None,
            "fd_identity": None,
            "validation_sha256": None,
        }
        ownership: Dict[str, Any] = {
            "state": "unknown",
            "preexisting_prefix_bytes": 0,
            "overlap_with": [],
            "overlap_uncertain": False,
            "slice_empty": None,
            "no_op_observed": None,
        }
        path_key = str(path) if path else ""
        if not path_key:
            slice_meta["error"] = "invocation has no audit path"
            return {
                "path": None,
                "before": before or None,
                "after": after or None,
                "slice": slice_meta,
                "ownership": ownership,
            }
        offset, length, bounds_error = _slice_bounds(before, after)
        if bounds_error is not None or offset is None or length is None:
            slice_meta["error"] = bounds_error
            ownership["state"] = "uncertain"
            return {
                "path": path_key,
                "before": before or None,
                "after": after or None,
                "slice": slice_meta,
                "ownership": ownership,
            }
        slice_meta.update(
            {
                "bounds_valid": True,
                "offset": offset,
                "length": length,
            }
        )
        size = before.get("size")
        if isinstance(size, int) and size > 0:
            ownership["preexisting_prefix_bytes"] = size
        ownership["slice_empty"] = length == 0
        ownership["no_op_observed"] = length == 0
        data: Optional[bytes] = None
        identity_error: Optional[str] = None
        if before.get("exists") is False and after.get("exists") is False:
            slice_meta["attributable"] = True
        else:
            data, identity, identity_error = self._read_audit_slice(
                Path(path_key), offset, length, before, after
            )
            slice_meta["fd_identity"] = identity
            if identity_error is not None:
                slice_meta["error"] = identity_error
                slice_meta["uncertain"] = identity_error
                ownership["state"] = "uncertain"
                return {
                    "path": path_key,
                    "before": before or None,
                    "after": after or None,
                    "slice": slice_meta,
                    "ownership": ownership,
                }
            slice_meta["attributable"] = True
        if data is not None:
            slice_meta["sha256"] = sha256_bytes(data)
            for line in data.decode("utf-8", "replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    json.loads(line)
                except json.JSONDecodeError:
                    slice_meta["json_errors"] += 1
                    continue
                slice_meta["records"] += 1
            if length:
                destination = self.session_root / "audit" / f"{invocation_id}.jsonl"
                try:
                    slice_meta["evidence_path"] = self._write_audit_bytes(destination, data)
                except (InvocationEvidenceError, OSError) as err:
                    slice_meta["error"] = str(err)
                    slice_meta["uncertain"] = str(err)
                    with self._lock:
                        self.errors.append(str(err))
        if slice_meta["attributable"] and not slice_meta["uncertain"]:
            start = offset
            end = offset + length
            with self._lock:
                prior = self._audit_intervals.setdefault(path_key, [])
                overlaps = [
                    other_id
                    for other_start, other_end, other_id in prior
                    if start < other_end and other_start < end
                ]
                ownership["state"] = "exclusive-path" if not prior else "shared-path"
                ownership["overlap_with"] = overlaps
                ownership["overlap_uncertain"] = bool(overlaps)
                if overlaps:
                    slice_meta["uncertain"] = (
                        "audit slice overlaps another invocation's recorded slice: "
                        + ", ".join(overlaps)
                    )
                prior.append((start, end, invocation_id))
        return {
            "path": path_key,
            "before": before or None,
            "after": after or None,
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
        reservation: Optional[Mapping[str, Any]] = None,
    ) -> Optional[dict]:
        """Persist one invocation without raising into the experiment path."""
        with self._lock:
            if reservation and reservation.get("invocation_id"):
                invocation_id = str(reservation["invocation_id"])
                sequence = int(reservation.get("sequence") or 0)
                record_path = Path(
                    str(reservation.get("record_path"))
                    if reservation.get("record_path")
                    else self._record_paths[invocation_id]
                )
                self._record_paths[invocation_id] = record_path
            else:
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
                "freeze": invocation.get("freeze"),
                "stream_errors": invocation.get("stream_errors"),
                "report": invocation.get("report"),
                "report_parse": invocation.get("report_parse"),
                "report_refusal": _structured_refusal(invocation.get("report")),
                "report_fresh": invocation.get("report_fresh"),
                "report_uncertain": invocation.get("report_uncertain"),
                "stdout": {},
                "stderr": {},
                "audit": {},
                "audit_validation": None,
                "evidence_complete": False,
            }
            if reservation is not None and reservation.get("status") == "reserved":
                record["stdout"] = self._adopt_stream(
                    reservation, "stdout", invocation.get("stdout_path")
                )
                record["stderr"] = self._adopt_stream(
                    reservation, "stderr", invocation.get("stderr_path")
                )
            elif reservation is not None:
                reason = reservation.get("reason") or "evidence stream reservation unavailable"
                record["stdout"] = {
                    "status": reservation["status"],
                    "source_path": invocation.get("stdout_path"),
                    "path": None,
                    "bytes": None,
                    "sha256": None,
                    "error": reason,
                    "direct": False,
                    "free_bytes": reservation.get("free_bytes"),
                }
                record["stderr"] = dict(record["stdout"])
                record["stderr"]["source_path"] = invocation.get("stderr_path")
            else:
                raw_dir = self.session_root / "raw"
                record["stdout"] = self._copy_stream(
                    invocation.get("stdout_path"), raw_dir / f"{invocation_id}.stdout"
                )
                record["stderr"] = self._copy_stream(
                    invocation.get("stderr_path"), raw_dir / f"{invocation_id}.stderr"
                )
            stream_errors = invocation.get("stream_errors")
            if isinstance(stream_errors, Mapping):
                for key in ("stdout", "stderr"):
                    error = stream_errors.get(key)
                    if error and isinstance(record[key], dict):
                        record[key]["status"] = "spool-error"
                        record[key]["error"] = str(error)
            if reservation is None:
                record["audit"] = self._audit_metadata(invocation, invocation_id)
            with self._lock:
                self._records[invocation_id] = record
                if reservation is not None:
                    # Don't write/sync the audit evidence until the live
                    # validator has read its input and returned a verdict.
                    self._pending[invocation_id] = record_path
            if reservation is None and not self._save_record(invocation_id, record):
                record["record_write_error"] = (
                    "the invocation record could not be persisted"
                )
            invocation["evidence_record"] = str(record_path)  # type: ignore[index]
            return record
        except Exception as err:  # evidence must never change experiment semantics
            self.errors.append(f"capture {invocation_id}: {err}")
            return None

    def attach_audit(
        self,
        invocation: Mapping[str, Any],
        validation: Mapping[str, Any],
        *,
        audit_records: Optional[Sequence[Any]] = None,
    ) -> None:
        invocation_id = str(invocation.get("invocation_id") or "")
        if not invocation_id:
            return
        with self._lock:
            record = self._records.get(invocation_id)
        if record is None:
            return
        try:
            record["audit_validation"] = dict(validation)
            if not record["audit"]:
                record["audit"] = self._audit_metadata(invocation, invocation_id)
            audit = record["audit"]
            observed = audit["slice"]
            raw = getattr(audit_records, "raw_bytes", None)
            start = getattr(audit_records, "offset", None)
            source = getattr(audit_records, "path", None)
            fd_before = getattr(audit_records, "fd_before", None)
            fd_after = getattr(audit_records, "fd_after", None)
            end = start + len(raw) if isinstance(start, int) and isinstance(raw, bytes) else None
            digest = sha256_bytes(raw) if isinstance(raw, bytes) else None
            observed["validation_sha256"] = digest
            identity = observed.get("fd_identity") or {}
            missing = getattr(audit_records, "missing", False)
            same_source = (
                missing and not observed["file_present"] and observed["attributable"]
                and source is not None and os.path.realpath(source) == os.path.realpath(audit["path"])
                or fd_before is not None and fd_after is not None
                and fd_before == fd_after
                and (fd_before["dev"], fd_before["ino"]) == (identity.get("fd_dev"), identity.get("fd_ino"))
                and end == fd_after["size"]
            )
            agrees = (
                digest is not None and same_source
                and start == observed["offset"] and len(raw) == observed["length"]
                and (digest == observed["sha256"] or missing and not raw)
            )
            retained = {
                "path": source, "start": start, "end": end, "sha256": digest,
                "fd_before": fd_before, "fd_after": fd_after, "missing": missing,
                "evidence_path": None,
                "uncertain": None if agrees else "live audit input differs from the observed slice or lacks matching fd evidence",
            }
            audit["validation_input"] = retained
            if agrees and observed["evidence_path"]:
                retained["evidence_path"] = observed["evidence_path"]
            elif isinstance(raw, bytes) and raw:
                destination = self.session_root / "audit" / f"{invocation_id}.validation.jsonl"
                retained["evidence_path"] = self._write_audit_bytes(destination, raw)
            record["evidence_complete"] = bool(
                agrees and observed["attributable"] and not observed["uncertain"] and not observed["error"]
                and all(record[key].get("status") in ("spooled", "copied") for key in ("stdout", "stderr"))
            )
        except Exception as err:  # diagnostics may not change the live verdict
            record["evidence_complete"] = False
            record["audit_capture_error"] = str(err)
            self.errors.append(f"audit capture {invocation_id}: {err}")
        if not self._save_record(invocation_id, record):
            record["evidence_complete"] = False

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
        with self._lock:
            records = list(self._records.values())
            missing_outcomes = sorted(self._record_paths.keys() - self._records.keys())
            pending = len(self._pending)
            errors = list(self.errors)
        incomplete = [
            str(record.get("invocation_id"))
            for record in records
            if record.get("evidence_complete") is not True
        ] + missing_outcomes
        streams: Dict[str, int] = {}
        audit_valid = 0
        audit_uncertain = 0
        for record in records:
            for key in ("stdout", "stderr"):
                status = str((record.get(key) or {}).get("status"))
                streams[status] = streams.get(status, 0) + 1
            slice_meta = (record.get("audit") or {}).get("slice") or {}
            validation_input = (record.get("audit") or {}).get("validation_input")
            if (slice_meta.get("attributable") is True and not slice_meta.get("uncertain")
                and validation_input is not None and not validation_input.get("uncertain")
                and not record.get("audit_capture_error")):
                audit_valid += 1
            else:
                audit_uncertain += 1
        summary = {
            "schema": "ferun.experiment.invocation-session-summary/v1",
            "session_id": self.session_id,
            "finished_at": _utc_iso(),
            "complete": not errors and pending == 0 and not incomplete,
            "records": len(records),
            "incomplete_records": incomplete,
            "missing_outcomes": missing_outcomes,
            "pending_records": pending,
            "errors": errors,
            "streams": streams,
            "audit": {"valid": audit_valid, "uncertain": audit_uncertain},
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
            summary["errors"] = list(self.errors)
            summary["complete"] = False
        return summary
