"""Provisional Ferun CLI wrapper, apply scope, and report freshness checks.

CLI contract (pinned for this experiment revision):

    ferun du     [PATH ...] [--json] [--config FILE]
    ferun gc     [PATH ...] [--json] [--config FILE] [--apply --audit FILE]
    ferun dedupe [PATH ...] [--json] [--config FILE] [--apply --audit FILE]

Mutating invocations use explicit, canonical, already-tagged Cargo target
roots.  The harness never passes a project directory, never lets a config file
or inherited directory override widen the plan, and requires an existing
secure audit parent outside every target root.  The audit file itself is
never created, opened, truncated, or inspected here.

The report schema is still provisional, so this wrapper only insists on the
fields the experiment needs: a recognizable ``ferun.report/v1`` object, the
expected command, a complete status, the matching audit path, and a timestamp
inside the invocation window.  The audit log is parsed more strictly by
:mod:`experiment.audit`.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import stat
import subprocess
import time
import tomllib
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from . import REPORT_SCHEMA
from .invocation_evidence import InvocationEvidence, audit_file_state
from .process import ProcessRegistry, run_process
from .util import tail_text


def _identity_of(stat_result: os.stat_result) -> List[int]:
    return [stat_result.st_dev, stat_result.st_ino, stat_result.st_size]


def _hash_regular_nofollow(
    path: Path,
    expected: Sequence[int],
    *,
    deadline: Optional[float] = None,
) -> Optional[str]:
    """Hash exactly the captured regular-file identity, never a replacement.

    When the caller supplies its remaining activity deadline, hashing stops
    as soon as that budget expires rather than crediting a checkpoint that
    verified too late.
    """
    if deadline is not None and time.monotonic() >= deadline:
        return None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if _identity_of(info) != list(expected) or info.st_nlink != 1:
                return None
            digest = hashlib.sha256()
            while True:
                if deadline is not None and time.monotonic() >= deadline:
                    return None
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
            if deadline is not None and time.monotonic() >= deadline:
                return None
            after = os.fstat(handle.fileno())
            if _identity_of(after) != list(expected):
                return None
            return digest.hexdigest()
    except OSError:
        return None


def _parse_staging_owner(record: bytes) -> Optional[Dict[str, Any]]:
    """Parse the exact macOS staging owner record (cheaply, without hashing)."""
    try:
        text = record.decode("ascii")
    except UnicodeDecodeError:
        return None
    lines = text.splitlines()
    if len(lines) < 8 or lines[0] != "ferun-clone-stage-v1" or lines[1] != "version 1":
        return None
    if not lines[2].startswith("state "):
        return None
    state = lines[2].removeprefix("state ")
    if state not in ("intent", "pending", "staged"):
        return None
    try:
        parent_dev, parent_ino = (int(value) for value in lines[3].removeprefix("parent ").split(" "))
        transaction = lines[4].removeprefix("transaction ")
        transaction_dev, transaction_ino = (
            int(value) for value in lines[5].removeprefix("transaction-id ").split(" ")
        )
        staged_name = lines[6].removeprefix("staged ")
    except (ValueError, AttributeError):
        return None
    if lines[7].startswith("staged-id "):
        try:
            staged_id = [int(value) for value in lines[7].removeprefix("staged-id ").split(" ")]
        except ValueError:
            return None
        if len(staged_id) != 3:
            return None
        tail = lines[8:]
        if tail != ["end"]:
            return None
    elif state == "staged":
        return None
    else:
        staged_id = None
        if lines[7:] != ["end"]:
            return None
    return {
        "state": state,
        "parent_dev": parent_dev,
        "parent_ino": parent_ino,
        "transaction": transaction,
        "transaction_dev": transaction_dev,
        "transaction_ino": transaction_ino,
        "staged_name": staged_name,
        "staged_id": staged_id,
    }


def staged_clone_sighting(
    paths: Iterable[Path], pid: int, since_ns: int
) -> Optional[dict]:
    """Cheap first sighting of this exact PID's already-staged clone.

    Only names and metadata are inspected: the owner record is read (bounded
    to 4 KiB) and its state must already be ``staged``.  Nothing is hashed.
    That makes the sighting fast enough to be followed immediately by an exact
    ``SIGSTOP`` before slow content checks can lose the transaction.
    """
    name_pattern = re.compile(
        rf"\.ferun-clone-v1\.{pid:08x}\.[0-9a-f]{{16}}\.[0-9a-f]{{8}}\.owner"
    )
    for parent in paths:
        try:
            markers = list(parent.iterdir())
        except OSError:
            continue
        for marker in markers:
            if not name_pattern.fullmatch(marker.name):
                continue
            name = marker.name.removesuffix(".owner")
            transaction = parent / name
            try:
                parent_stat = parent.lstat()
                marker_before = marker.lstat()
                if (
                    not stat.S_ISDIR(parent_stat.st_mode)
                    or not stat.S_ISREG(marker_before.st_mode)
                    or marker_before.st_nlink != 1
                    or marker_before.st_size > 4096
                ):
                    continue
                with os.fdopen(
                    os.open(marker, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
                ) as owner:
                    owner_stat = os.fstat(owner.fileno())
                    born_ns = getattr(owner_stat, "st_birthtime_ns", None)
                    if born_ns is None:
                        born_ns = (
                            int(owner_stat.st_birthtime * 1e9)
                            if hasattr(owner_stat, "st_birthtime")
                            else owner_stat.st_ctime_ns
                        )
                    if (
                        not stat.S_ISREG(owner_stat.st_mode)
                        or owner_stat.st_nlink != 1
                        or born_ns < since_ns
                        or owner_stat.st_size > 4096
                    ):
                        continue
                    record = owner.read(4097)
                marker_after = marker.lstat()
                if (
                    marker_before.st_dev,
                    marker_before.st_ino,
                    marker_before.st_mtime_ns,
                    marker_before.st_size,
                ) != (
                    marker_after.st_dev,
                    marker_after.st_ino,
                    marker_after.st_mtime_ns,
                    marker_after.st_size,
                ):
                    continue
                parsed = _parse_staging_owner(record)
                if parsed is None or parsed["state"] != "staged":
                    continue
                if parsed["transaction"] != name or parsed["staged_name"] != "staged.lock":
                    continue
                if parsed["parent_dev"] != parent_stat.st_dev or parsed["parent_ino"] != parent_stat.st_ino:
                    continue
                transaction_stat = transaction.lstat()
                if (
                    not stat.S_ISDIR(transaction_stat.st_mode)
                    or transaction_stat.st_dev != parsed["transaction_dev"]
                    or transaction_stat.st_ino != parsed["transaction_ino"]
                ):
                    continue
                staged_path = transaction / parsed["staged_name"]
                staged = staged_path.lstat()
                if (
                    not stat.S_ISREG(staged.st_mode)
                    or staged.st_nlink != 1
                    or staged.st_dev != parent_stat.st_dev
                    or [staged.st_dev, staged.st_ino, staged.st_size] != parsed["staged_id"]
                ):
                    continue
                return {
                    "kind": "macos-staged-clone-sighting",
                    "path": str(marker),
                    "size": int(staged.st_size),
                    "staged_name": parsed["staged_name"],
                    "staged_id": parsed["staged_id"],
                    "marker_id": [marker_before.st_dev, marker_before.st_ino],
                    "marker_mtime_ns": marker_before.st_mtime_ns,
                    "owner_sha256": hashlib.sha256(record).hexdigest(),
                    "transaction_id": [transaction_stat.st_dev, transaction_stat.st_ino],
                }
            except OSError:
                continue
    return None


def finalize_staged_checkpoint(
    evidence: Any,
    *,
    roots: Iterable[Path] = (),
    deadline: Optional[float] = None,
) -> Optional[dict]:
    """Revalidate a sighting and hash its staged bytes while the child is stopped.

    No rescan is allowed: the exact marker, transaction, staged inode, owner
    record bytes, and staged content must be unchanged from the sighting that
    triggered the freeze.  A mismatch is a lost checkpoint, never a kill.
    ``deadline`` is the caller's remaining activity budget; an expired budget
    yields no checkpoint instead of a late credit.
    """
    if (
        not isinstance(evidence, dict)
        or evidence.get("kind") != "macos-staged-clone-sighting"
    ):
        return None
    marker_value = evidence.get("path")
    marker_id = evidence.get("marker_id")
    transaction_id = evidence.get("transaction_id")
    staged_id = evidence.get("staged_id")
    owner_sha256 = evidence.get("owner_sha256")
    marker_mtime_ns = evidence.get("marker_mtime_ns")
    if (
        not isinstance(marker_value, str)
        or not os.path.isabs(marker_value)
        or not isinstance(marker_id, list)
        or len(marker_id) != 2
        or not isinstance(transaction_id, list)
        or len(transaction_id) != 2
        or not isinstance(staged_id, list)
        or len(staged_id) != 3
        or not isinstance(owner_sha256, str)
        or len(owner_sha256) != 64
        or type(marker_mtime_ns) is not int
    ):
        return None
    marker = Path(marker_value)
    root_values = [Path(root) for root in roots]
    if root_values and marker.parent not in root_values:
        return None
    transaction = marker.parent / marker.name.removesuffix(".owner")
    try:
        marker_before = marker.lstat()
        if (
            not stat.S_ISREG(marker_before.st_mode)
            or marker_before.st_nlink != 1
            or [marker_before.st_dev, marker_before.st_ino] != marker_id
            or marker_before.st_mtime_ns != marker_mtime_ns
            or marker_before.st_size > 4096
        ):
            return None
        transaction_after = transaction.lstat()
        if (
            not stat.S_ISDIR(transaction_after.st_mode)
            or [transaction_after.st_dev, transaction_after.st_ino] != transaction_id
        ):
            return None
        staged_path = transaction / str(evidence.get("staged_name") or "staged.lock")
        staged_after = staged_path.lstat()
        if (
            not stat.S_ISREG(staged_after.st_mode)
            or staged_after.st_nlink != 1
            or _identity_of(staged_after) != staged_id
        ):
            return None
        staged_hash = _hash_regular_nofollow(
            staged_path, staged_id, deadline=deadline
        )
        if staged_hash is None:
            return None
        if deadline is not None and time.monotonic() >= deadline:
            return None
        with os.fdopen(
            os.open(marker, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
        ) as owner:
            owner_now = os.fstat(owner.fileno())
            record = owner.read(4097)
        if (
            [owner_now.st_dev, owner_now.st_ino] != marker_id
            or owner_now.st_mtime_ns != marker_mtime_ns
            or hashlib.sha256(record).hexdigest() != owner_sha256
        ):
            return None
        if deadline is not None and time.monotonic() >= deadline:
            return None
    except OSError:
        return None
    return {
        "kind": "macos-staged-clone",
        "path": str(marker),
        "size": int(staged_after.st_size),
        "staged_name": str(evidence.get("staged_name") or "staged.lock"),
        "staged_id": staged_id,
        "staged_sha256": staged_hash,
        "marker_id": marker_id,
        "marker_mtime_ns": marker_mtime_ns,
        "owner_sha256": owner_sha256,
        "transaction_id": transaction_id,
    }


def staged_clone_checkpoint(paths: Iterable[Path], pid: int, since_ns: int) -> Optional[dict]:
    """Match the backend's post-clone owner record and its still-staged inode.

    The returned identities and digests are the checkpoint.  They are
    revalidated by :func:`verify_staged_checkpoint` after termination instead
    of rescanning for a different transaction.
    """
    sighting = staged_clone_sighting(paths, pid, since_ns)
    if sighting is None:
        return None
    return finalize_staged_checkpoint(sighting, roots=paths)


def verify_staged_checkpoint(
    evidence: Any,
    *,
    roots: Iterable[Path] = (),
    check_content: bool = True,
) -> Dict[str, Any]:
    """Revalidate the exact captured staging identity and content.

    No rescan is allowed: the marker, transaction, staged inode and content
    digest must all be unchanged.  Missing/ambiguous evidence is reported as
    false, never silently converted into a landed kill.
    """
    if not isinstance(evidence, dict) or evidence.get("kind") != "macos-staged-clone":
        return {"ok": False, "reason": "no captured staged-clone checkpoint"}
    marker_value = evidence.get("path")
    marker_id = evidence.get("marker_id")
    transaction_id = evidence.get("transaction_id")
    staged_id = evidence.get("staged_id")
    owner_sha256 = evidence.get("owner_sha256")
    staged_sha256 = evidence.get("staged_sha256")
    marker_mtime_ns = evidence.get("marker_mtime_ns")
    if (
        not isinstance(marker_value, str)
        or not os.path.isabs(marker_value)
        or not isinstance(marker_id, list)
        or len(marker_id) != 2
        or not isinstance(transaction_id, list)
        or len(transaction_id) != 2
        or not isinstance(staged_id, list)
        or len(staged_id) != 3
        or not isinstance(owner_sha256, str)
        or len(owner_sha256) != 64
        or not isinstance(staged_sha256, str)
        or len(staged_sha256) != 64
        or type(marker_mtime_ns) is not int
    ):
        return {"ok": False, "reason": "captured checkpoint metadata is incomplete"}
    marker = Path(marker_value)
    root_values = [Path(root) for root in roots]
    if root_values and marker.parent not in root_values:
        return {"ok": False, "reason": "captured checkpoint is outside the requested staging roots"}
    transaction = marker.parent / marker.name.removesuffix(".owner")
    try:
        marker_before = marker.lstat()
        if (
            not stat.S_ISREG(marker_before.st_mode)
            or marker_before.st_nlink != 1
            or [marker_before.st_dev, marker_before.st_ino] != marker_id
            or marker_before.st_mtime_ns != marker_mtime_ns
            or marker_before.st_size > 4096
        ):
            return {"ok": False, "reason": "staging owner record identity changed"}
        transaction_after = transaction.lstat()
        if (
            not stat.S_ISDIR(transaction_after.st_mode)
            or [transaction_after.st_dev, transaction_after.st_ino] != transaction_id
        ):
            return {"ok": False, "reason": "staging transaction identity changed"}
        staged_path = transaction / str(evidence.get("staged_name") or "staged.lock")
        staged_after = staged_path.lstat()
        if (
            not stat.S_ISREG(staged_after.st_mode)
            or staged_after.st_nlink != 1
            or _identity_of(staged_after) != staged_id
        ):
            return {"ok": False, "reason": "staged clone identity changed"}
        if check_content and _hash_regular_nofollow(staged_path, staged_id) != staged_sha256:
            return {"ok": False, "reason": "staged clone content changed"}
        with os.fdopen(os.open(marker, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as owner:
            owner_now = os.fstat(owner.fileno())
            record = owner.read(4097)
        if (
            [owner_now.st_dev, owner_now.st_ino] != marker_id
            or owner_now.st_mtime_ns != marker_mtime_ns
            or hashlib.sha256(record).hexdigest() != owner_sha256
        ):
            return {"ok": False, "reason": "staging owner record content changed"}
    except OSError as err:
        return {"ok": False, "reason": f"captured checkpoint disappeared: {err}"}
    return {
        "ok": True,
        "unchanged": True,
        "marker_path": str(marker),
        "marker_id": marker_id,
        "transaction_id": transaction_id,
        "staged_id": staged_id,
        "staged_sha256": staged_sha256,
    }

ALLOWED_COMMANDS = ("du", "gc", "dedupe")
CACHEDIR_TAG = "CACHEDIR.TAG"
CACHEDIR_SIGNATURE = b"Signature: 8a477f597d28d172789f06886806bc55"
# Ambient directory overrides must never widen the experiment's filesystem
# scope.  Mutation roots are positional and canonical anyway; removing these
# keeps read-only discovery consistent with that scope too.
SCRUB_ENV = (
    "CARGO_TARGET_DIR",
    "CARGO_BUILD_BUILD_DIR",
    "CARGO_BUILD_TARGET_DIR",
)


class FerunError(RuntimeError):
    pass


def apply_capability(system: Optional[str] = None) -> Dict[str, Any]:
    """Explicit CLI apply capability for this platform.

    Task 1 refuses ``--apply`` on Windows until audited-handle privacy exists.
    A blocked capability is a first-class result, never a no-op success.
    """
    name = system or platform.system()
    if name == "Windows":
        return {
            "status": "blocked",
            "supported": False,
            "system": name,
            "reason": (
                "Ferun CLI --apply is withheld on Windows in v0.1: audited-handle "
                "privacy is not implemented, so no Windows mutation cell may be "
                "reported as success"
            ),
        }
    return {
        "status": "supported",
        "supported": True,
        "system": name,
        "reason": "CLI mutation is available on this platform",
    }


def extract_json(text: str) -> Any:
    """Extract the last complete JSON value from a process stdout stream."""
    stripped = text.strip()
    if not stripped:
        raise FerunError("empty stdout where JSON was expected")
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        pass
    # Some tools prefix diagnostics; locate the last balanced object.
    start = stripped.rfind("{")
    end = stripped.rfind("}")
    if start >= 0 and end > start:
        try:
            return json.loads(stripped[start : end + 1])
        except json.JSONDecodeError as err:
            raise FerunError(f"stdout is not valid JSON: {err}") from err
    raise FerunError("stdout is not JSON")


def _reject_relative_parent(path: Path) -> None:
    if any(part == ".." for part in path.parts):
        raise FerunError(f"refusing a path with a '..' component: {path}")


def _cachedir_tag_ok(root: Path) -> bool:
    tag = root / CACHEDIR_TAG
    try:
        if tag.is_symlink() or not tag.is_file():
            return False
        with tag.open("rb") as handle:
            return handle.read(len(CACHEDIR_SIGNATURE)) == CACHEDIR_SIGNATURE
    except OSError:
        return False


def validate_apply_target_roots(
    roots: Sequence[os.PathLike],
    *,
    allowed_parent: Optional[os.PathLike] = None,
) -> List[str]:
    """Validate explicit canonical direct target roots for an apply.

    Every root must already be a direct Cargo target directory with the exact
    ``CACHEDIR.TAG`` signature.  Project/profile paths are rejected, symlinked
    roots are rejected, and (when ``allowed_parent`` is given) the root must be
    one of the fixture's ``wt-N/target`` directories.  No path is created or
    modified here.
    """
    if not roots:
        raise FerunError("apply requires explicit canonical Cargo target roots")
    parent = Path(allowed_parent).resolve() if allowed_parent is not None else None
    resolved_roots: List[str] = []
    for raw in roots:
        path = Path(raw)
        _reject_relative_parent(path)
        if path.is_symlink():
            raise FerunError(f"apply root is a symlink: {path}")
        try:
            resolved = path.resolve(strict=True)
        except OSError as err:
            raise FerunError(f"apply root does not resolve: {path}: {err}") from err
        if not resolved.is_dir():
            raise FerunError(f"apply root is not a directory: {resolved}")
        if not _cachedir_tag_ok(resolved):
            raise FerunError(
                f"apply root is not an already-tagged direct Cargo target: {resolved}"
            )
        if parent is not None:
            holder = resolved.parent
            if not holder.is_relative_to(parent) or not holder.name.startswith("wt-"):
                raise FerunError(
                    f"apply root is not a canonical fixture worktree target: {resolved}"
                )
        text = str(resolved)
        if text not in resolved_roots:
            resolved_roots.append(text)
    return resolved_roots


def validate_audit_parent(
    audit_path: os.PathLike,
    target_roots: Sequence[os.PathLike],
) -> str:
    """Validate an existing, secure audit parent outside every target root.

    The parent must already exist and be a real directory.  The audit file
    itself may be absent; it must not be a symlink or a non-regular file if it
    exists.  Nothing is created or opened.
    """
    audit = Path(audit_path)
    _reject_relative_parent(audit)
    if not audit.name:
        raise FerunError("audit destination must be a file path")
    parent = audit.parent
    try:
        resolved_parent = parent.resolve(strict=True)
    except OSError as err:
        raise FerunError(
            f"audit parent must already exist: {parent}: {err}"
        ) from err
    if parent.is_symlink():
        raise FerunError(f"audit parent is a symlink: {parent}")
    if not resolved_parent.is_dir():
        raise FerunError(f"audit parent is not a directory: {resolved_parent}")
    resolved_targets = []
    for target in target_roots:
        try:
            resolved_targets.append(Path(target).resolve(strict=True))
        except OSError:
            resolved_targets.append(Path(target).absolute())
    for target in resolved_targets:
        if resolved_parent == target or resolved_parent.is_relative_to(target):
            raise FerunError(
                f"audit parent resolves inside target {target}: {resolved_parent}"
            )
    if audit.exists() or audit.is_symlink():
        info = audit.lstat()
        if audit.is_symlink() or not audit.is_file():
            raise FerunError(f"audit destination is not a regular file: {audit}")
        if info.st_nlink != 1:
            raise FerunError(f"audit destination is hard-linked: {audit}")
    return str(resolved_parent / audit.name)


def _canonical_roots(roots: Sequence[os.PathLike]) -> List[str]:
    return [str(Path(p).resolve(strict=True)) for p in roots]


def validate_ferun_config(config_path: os.PathLike) -> Dict[str, Any]:
    """Reject configuration overrides that could reshape the experiment.

    The generated config supplies ages and the dedupe floor only.  Roots,
    excludes, or a default audit destination are not allowed here because the
    harness passes explicit canonical roots and an explicit audit path.
    """
    path = Path(config_path)
    _reject_relative_parent(path)
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except OSError as err:
        raise FerunError(f"cannot read ferun config {path}: {err}") from err
    except tomllib.TOMLDecodeError as err:
        raise FerunError(f"invalid ferun config {path}: {err}") from err
    forbidden = sorted(set(data) & {"roots", "excludes", "audit"})
    if forbidden:
        raise FerunError(
            "ferun config must not override explicit experiment scope: "
            + ", ".join(forbidden)
        )
    allowed = {"idle_days", "stale_days", "min_file_size"}
    extra = sorted(set(data) - allowed)
    if extra:
        raise FerunError(
            "unexpected ferun config keys would alter the experiment: "
            + ", ".join(extra)
        )
    return data


class FerunRunner:
    def __init__(
        self,
        binary: os.PathLike,
        config_path: os.PathLike,
        *,
        logs_dir: os.PathLike,
        allow_apply: bool,
        allowed_target_parent: Optional[os.PathLike] = None,
        registry: Optional[ProcessRegistry] = None,
        evidence: Optional[InvocationEvidence] = None,
        evidence_setup_error: Optional[str] = None,
    ) -> None:
        self.binary = str(Path(binary).resolve())
        self.config_path = str(Path(config_path).resolve())
        self.config = validate_ferun_config(self.config_path)
        self.logs_dir = Path(logs_dir)
        self.allow_apply = allow_apply
        self.allowed_target_parent = (
            Path(allowed_target_parent).resolve()
            if allowed_target_parent is not None
            else None
        )
        self.registry = registry
        self.evidence = evidence
        self.evidence_setup_error = evidence_setup_error

    def probe(self) -> Dict[str, Any]:
        if not Path(self.binary).exists():
            raise FerunError(f"Ferun binary does not exist: {self.binary}")
        version = subprocess.run(
            [self.binary, "--version"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        help_output = subprocess.run(
            [self.binary, "--help"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        return {
            "binary": self.binary,
            "version_exit": version.returncode,
            "version_stdout": version.stdout.strip(),
            "version_stderr": version.stderr.strip(),
            "help_exit": help_output.returncode,
            "help_stdout": help_output.stdout.strip()[:8000],
            "help_stderr": help_output.stderr.strip()[:4000],
            "apply_capability": apply_capability(),
        }

    def cancel_active(self) -> int:
        if self.registry is None:
            return 0
        return self.registry.cancel_all()

    def scrubbed_env(self) -> Dict[str, str]:
        """The exact environment used for every Ferun child, without scope leaks."""

        env = os.environ.copy()
        for key in SCRUB_ENV:
            env.pop(key, None)
        return env

    def mutation_argv(
        self,
        command: str,
        roots: Sequence[os.PathLike],
        audit_path: os.PathLike,
        *,
        apply: bool,
    ) -> Dict[str, Any]:
        """Build and validate the exact mutation argv without running it.

        Callers that must own the child directly (the Linux ptrace witness)
        use this so the executed argv is byte-for-byte the same surface the
        ordinary ``mutate`` path would run, with the same apply/scope/audit
        validation.
        """

        if command not in ("gc", "dedupe"):
            raise FerunError(f"unsupported mutation command {command!r}")
        if apply and not self.allow_apply:
            raise FerunError("--apply is disabled; explicit allow_apply is required")
        canonical_roots = self._roots(roots)
        if apply:
            # Explicit canonical direct target roots only: no --config, no
            # project paths, and no inherited directory override can widen
            # or reshape the mutation scope.
            canonical_roots = validate_apply_target_roots(
                canonical_roots, allowed_parent=self.allowed_target_parent
            )
            audit = Path(validate_audit_parent(audit_path, canonical_roots))
        else:
            audit = Path(audit_path)
        # The config supplies ages/excludes only.  Explicit positional roots
        # take precedence over any config roots, and the apply resolver
        # ignores inherited directory overrides, so scope cannot widen.
        argv = [self.binary, command, "--json", "--config", self.config_path]
        if apply:
            argv.extend(["--apply", "--audit", str(audit)])
        argv.extend(canonical_roots)
        return {
            "argv": argv,
            "audit": audit,
            "roots": canonical_roots,
            "apply": bool(apply),
            "env": self.scrubbed_env(),
        }

    def _run(
        self,
        argv: Sequence[str],
        step_index: int,
        arm: str,
        label: str,
        timeout_s: float = 1800.0,
        reservation: Optional[Dict[str, Any]] = None,
        off_volume_streams: bool = False,
        kill_after_ms: Optional[float] = None,
        kill_after_activity_ms: Optional[float] = None,
        activity_paths: Iterable[Path] = (),
        activity_name_contains: Sequence[str] = (),
        activity_max_depth: int = 0,
        kill_activity_timeout_s: float = 30.0,
        activity_probe: Optional[Any] = None,
        activity_recheck: bool = False,
        freeze_probe: Optional[Any] = None,
        freeze_verify: Optional[Any] = None,
        activity_poll_s: float = 0.01,
        overlap_role: Optional[str] = None,
    ) -> Dict[str, Any]:
        if reservation is not None and reservation.get("status") == "reserved":
            # The evidence session already proved this destination is outside
            # the measured tree and on an independent device.  Spool the
            # original bytes there directly instead of writing them on the
            # measured APFS and copying them afterwards.
            stdout_path = Path(str(reservation["stdout_path"]))
            stderr_path = Path(str(reservation["stderr_path"]))
        elif off_volume_streams:
            stdout_path = stderr_path = None
        else:
            prefix = self.logs_dir / arm / f"step-{step_index:03d}-ferun-{label}"
            prefix.parent.mkdir(parents=True, exist_ok=True)
            stdout_path = prefix.with_suffix(".stdout")
            stderr_path = prefix.with_suffix(".stderr")
        env = self.scrubbed_env()
        result = run_process(
            argv,
            Path.cwd(),
            env,
            stdout_path,
            stderr_path,
            timeout_s=timeout_s,
            kill_after_ms=kill_after_ms,
            kill_after_activity_ms=kill_after_activity_ms,
            activity_paths=activity_paths,
            activity_name_contains=activity_name_contains,
            activity_max_depth=activity_max_depth,
            activity_probe=activity_probe,
            activity_recheck=activity_recheck,
            freeze_probe=freeze_probe,
            freeze_verify=freeze_verify,
            activity_poll_s=activity_poll_s,
            kill_activity_timeout_s=kill_activity_timeout_s,
            registry=self.registry,
            extra={"ferun_label": label, "overlap_role": overlap_role},
            memory_on_stream_error=off_volume_streams,
        )
        if result.stream_open_error and reservation is not None:
            reservation.update(status="spool-open-failed", reason=result.stream_open_error)
        if result.stdout_path is None:
            raw_stdout = result.stdout_bytes or b""
            stdout = raw_stdout.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")
            stdout_tail = raw_stdout[-2000:].decode("utf-8", "replace")
            stderr_tail = ""
        else:
            stdout = Path(result.stdout_path).read_text("utf-8", "replace")
            stdout_tail = tail_text(result.stdout_path, 2000)
            stderr_tail = tail_text(result.stderr_path, 2000)
        parsed: Dict[str, Any] = {
            "argv": list(argv),
            "cwd": result.cwd,
            "started_unix_ms": result.started_unix_ms,
            "ended_unix_ms": result.ended_unix_ms,
            "duration_ms": result.duration_ms,
            "exit_code": result.exit_code,
            "process_id": result.pid,
            "process_window": result.process_window,
            "killed": result.killed,
            "cancelled": result.cancelled,
            "cancel_requested": result.cancel_requested,
            "cancel_race": result.cancel_race,
            "alive_at_kill": result.alive_at_kill,
            "activity_observed": result.activity_observed,
            "kill_trigger": result.kill_trigger,
            "progress_evidence": result.progress_evidence,
            "freeze": result.freeze_evidence,
            "termination": result.termination,
            "timed_out": result.timed_out,
            "stdout_path": result.stdout_path,
            "stderr_path": result.stderr_path,
            "stdout_tail": stdout_tail,
            "stderr_tail": stderr_tail,
            "stream_errors": dict(result.stream_errors),
            "stream_capture": (
                "direct-evidence"
                if reservation is not None and reservation.get("status") == "reserved"
                else (
                    "stdout-memory-only"
                    if off_volume_streams
                    else "logs"
                )
            ),
            "report_error": None,
            "report_fresh": None,
        }
        try:
            parsed["report"] = extract_json(stdout)
            parsed["report_parse"] = "ok"
        except FerunError as err:
            parsed["report"] = None
            parsed["report_parse"] = str(err)
            parsed["report_error"] = str(err)
        return parsed

    def du(self, roots: Sequence[os.PathLike], step_index: int, arm: str) -> Dict[str, Any]:
        argv = [self.binary, "du", "--json", "--config", self.config_path, *self._roots(roots)]
        result = self._run(argv, step_index, arm, "du")
        result["command"] = "du"
        self._validate_report(
            result,
            "du",
            apply=False,
            step_start=result.get("started_unix_ms"),
            step_end=result.get("ended_unix_ms"),
        )
        return result

    def _roots(self, roots: Sequence[os.PathLike]) -> List[str]:
        return _canonical_roots(roots)

    def mutate(
        self,
        command: str,
        roots: Sequence[os.PathLike],
        audit_path: os.PathLike,
        step_index: int,
        arm: str,
        *,
        apply: bool,
        label: str = "mutation",
        timeout_s: float = 1800.0,
        kill_after_ms: Optional[float] = None,
        kill_after_activity_ms: Optional[float] = None,
        activity_paths: Optional[Iterable[Path]] = None,
        activity_name_contains: Sequence[str] = (),
        activity_max_depth: int = 0,
        activity_poll_s: float = 0.01,
        kill_activity_timeout_s: float = 30.0,
        audit_progress: bool = False,
        staged_progress: bool = False,
        call_site: str = "unspecified",
    ) -> Dict[str, Any]:
        if command not in ("gc", "dedupe"):
            raise FerunError(f"unsupported mutation command {command!r}")
        resolved = self.mutation_argv(command, roots, audit_path, apply=apply)
        argv = resolved["argv"]
        audit = resolved["audit"]
        canonical_roots = resolved["roots"]
        before_state = audit_file_state(audit)
        before = int(before_state["size"]) if before_state.get("exists") is True else 0
        default_activity = [audit, *[Path(path) for path in canonical_roots]]
        # An explicit empty sequence means "no filesystem scan"; only an
        # omitted argument falls back to the invocation's own audit file.
        scan_paths = default_activity if activity_paths is None else activity_paths

        def _audit_probe(_pid: int, _started: int) -> Optional[dict]:
            """Evidence from this invocation's unique audit file only."""
            try:
                size = audit.stat().st_size
            except OSError:
                return None
            if size <= before:
                return None
            new_records = read_audit_slice(audit, before)
            for record in new_records:
                if record.get("action") == "dedupe-clone" and record.get("status") == "ok":
                    return {
                        "kind": "audit-append",
                        "path": str(audit),
                        "size": size,
                        "record_action": "dedupe-clone",
                        "record_status": "ok",
                    }
            return None

        staging_dirs: tuple = ()
        probe: Optional[Any] = None
        freeze_probe: Optional[Any] = None
        freeze_verify: Optional[Any] = None
        if staged_progress:
            staging_dirs = tuple(scan_paths)
            freeze_probe = lambda pid, started: staged_clone_sighting(
                staging_dirs, pid, started
            )
            freeze_verify = lambda evidence, deadline=None: finalize_staged_checkpoint(
                evidence, roots=staging_dirs, deadline=deadline
            )
            activity_recheck: Any = False
        else:
            probe = _audit_probe if audit_progress else None
            activity_recheck = False

        reservation = (
            self.evidence.reserve() if self.evidence is not None else None
        )
        result = self._run(
            argv,
            step_index,
            arm,
            label,
            timeout_s=timeout_s,
            reservation=reservation,
            off_volume_streams=self.evidence is not None or self.evidence_setup_error is not None,
            kill_after_ms=kill_after_ms,
            kill_after_activity_ms=kill_after_activity_ms,
            activity_paths=() if staged_progress else scan_paths,
            activity_name_contains=activity_name_contains,
            activity_max_depth=activity_max_depth,
            activity_poll_s=activity_poll_s,
            kill_activity_timeout_s=kill_activity_timeout_s,
            activity_probe=probe,
            activity_recheck=activity_recheck,
            freeze_probe=freeze_probe,
            freeze_verify=freeze_verify,
            overlap_role=call_site if apply and call_site in (
                "maintenance-background", "maintenance-between"
            ) else None,
        )
        after_state = audit_file_state(audit)
        after = int(after_state["size"]) if after_state.get("exists") is True else before
        result.update(
            {
                "command": command,
                "apply": bool(apply),
                "audit_path": str(audit),
                "audit_offset_before": before,
                "audit_offset_after": after,
                "audit_growth_bytes": max(0, after - before),
                "audit_file_before": before_state,
                "audit_file_after": after_state,
            }
        )
        if staged_progress and result.get("progress_evidence"):
            result["checkpoint_integrity"] = verify_staged_checkpoint(
                result["progress_evidence"][0], roots=staging_dirs
            )
        self._validate_report(
            result,
            command,
            apply=apply,
            step_start=result.get("started_unix_ms"),
            step_end=result.get("ended_unix_ms"),
        )
        if self.evidence is not None:
            self.evidence.capture(
                result,
                step_index=step_index,
                arm=arm,
                label=label,
                call_site=call_site,
                reservation=reservation,
            )
        return result

    def _validate_report(
        self,
        result: Dict[str, Any],
        command: str,
        *,
        apply: bool,
        step_start: Optional[int],
        step_end: Optional[int],
    ) -> None:
        report = result.get("report")
        if not isinstance(report, dict):
            result["report_uncertain"] = "missing/invalid JSON report"
            return
        schema = report.get("schema")
        if schema != REPORT_SCHEMA:
            result["report_uncertain"] = f"unexpected report schema {schema!r}"
            return
        if report.get("command") != command:
            result["report_uncertain"] = (
                f"report command {report.get('command')!r} != {command!r}"
            )
            return
        generated = report.get("generated_at_unix_ms")
        fresh = None
        if isinstance(generated, int) and step_start is not None and step_end is not None:
            fresh = (step_start - 5000) <= generated <= (step_end + 5000)
        result["report_fresh"] = fresh
        status = report.get("status")
        accepted = {"applied"} if apply else {"dry-run", "ok"}
        if status not in accepted:
            result["report_uncertain"] = f"non-complete report status {status!r}"
        if report.get("complete") is not True:
            result["report_uncertain"] = "report is not complete"
        if command == "du" and apply:
            result["report_uncertain"] = "du must never mutate"
        if result.get("exit_code") != 0 and not result.get("report_uncertain"):
            result["report_uncertain"] = f"ferun exited {result.get('exit_code')}"


class AuditRecords(list):
    """Parsed records and the source of the exact bytes read to EOF."""

    def __init__(
        self,
        records: Iterable[dict],
        *,
        raw_bytes: bytes,
        path: str,
        offset: int,
        fd_before: Optional[dict] = None,
        fd_after: Optional[dict] = None,
        missing: bool = False,
    ) -> None:
        super().__init__(records)
        self.raw_bytes = raw_bytes
        self.path = path
        self.offset = offset
        self.fd_before = fd_before
        self.fd_after = fd_after
        self.missing = missing


def _audit_fd_state(handle) -> Optional[dict]:
    try:
        info = os.fstat(handle.fileno())
    except OSError:
        return None  # Missing diagnostics must not affect live validation.
    return {"dev": info.st_dev, "ino": info.st_ino, "size": info.st_size}


def read_audit_slice(audit_path: os.PathLike, offset: int) -> AuditRecords:
    p = Path(audit_path)
    try:
        p.lstat()
    except FileNotFoundError:
        return AuditRecords([], raw_bytes=b"", path=str(p), offset=offset, missing=True)
    with p.open("rb") as handle:
        handle.seek(offset)
        fd_before = _audit_fd_state(handle)
        raw = handle.read()
        fd_after = _audit_fd_state(handle)
    records: List[dict] = []
    for line in raw.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            records.append({"_json_error": line[:1000]})
            continue
        records.append(value)
    return AuditRecords(records, raw_bytes=raw, path=str(p), offset=offset,
                        fd_before=fd_before, fd_after=fd_after)


def audit_summary(records: Sequence[dict]) -> Dict[str, Any]:
    by_action: Dict[str, int] = {}
    by_status: Dict[str, int] = {}
    bytes_total = 0
    for record in records:
        by_action[str(record.get("action"))] = by_action.get(str(record.get("action")), 0) + 1
        by_status[str(record.get("status"))] = by_status.get(str(record.get("status")), 0) + 1
        try:
            bytes_total += int(record.get("bytes") or 0)
        except (TypeError, ValueError):
            pass
    return {
        "records": len(records),
        "by_action": by_action,
        "by_status": by_status,
        "bytes": bytes_total,
    }
