"""Short-regression fixture toolchain and initial Cargo lock evidence.

The short regression runs real Ferun ``gc``/``dedupe`` between Cargo steps.
Those mutations are admitted only by the legacy-only ``.cargo-lock`` protocol;
a complete modern three-lock set is intentionally report-only in v0.1.  The
hosted short cells therefore pin the *fixture* Cargo to the same positive
legacy era as the repository's native fixture tests, while the product binary
is still built by the runner's ambient Cargo before this pin is installed.

The helpers here are inert: they run version commands and inspect existing
lock files.  They never create, truncate, or follow a Cargo lock, and they do
not change any product or filesystem/APFS gate.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from .util import sha256_file, utc_now_iso

TOOLCHAIN_SCHEMA = "ferun.experiment.fixture-toolchain/v1"
LOCK_PROTOCOL_SCHEMA = "ferun.experiment.initial-lock-protocol/v1"

LEGACY_LOCK = ".cargo-lock"
COMPANION_LOCKS = (
    ".cargo-build-lock",
    ".cargo-target-lock",
    ".cargo-artifact-lock",
)
LOCK_NAMES = (LEGACY_LOCK, *COMPANION_LOCKS)

_VERSION_RE = re.compile(r"^(?P<tool>cargo|rustc|clippy) (?P<version>\S+)")


class FixtureProtocolError(RuntimeError):
    """The fixture toolchain or its initial Cargo locks are not as required."""


def _resolve_executable(command: str, env: Dict[str, str]) -> str:
    if os.path.isabs(command):
        return command
    found = shutil.which(command, path=env.get("PATH"))
    return found or command


def _run_version(
    argv: Sequence[str],
    *,
    cwd: Path,
    env: Dict[str, str],
) -> Dict[str, Any]:
    try:
        completed = subprocess.run(
            [str(part) for part in argv],
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        return {
            "argv": [str(part) for part in argv],
            "exit_code": completed.returncode,
            "stdout": completed.stdout.strip(),
            "stderr": completed.stderr.strip(),
        }
    except FileNotFoundError:
        return {
            "argv": [str(part) for part in argv],
            "error": "not found",
        }
    except subprocess.TimeoutExpired:
        return {
            "argv": [str(part) for part in argv],
            "error": "timeout",
        }
    except Exception as err:  # pragma: no cover - defensive
        return {
            "argv": [str(part) for part in argv],
            "error": str(err),
        }


def _reported_version(result: Dict[str, Any]) -> Optional[str]:
    if result.get("exit_code") != 0:
        return None
    lines = str(result.get("stdout") or "").splitlines()
    if not lines:
        return None
    match = _VERSION_RE.match(lines[0].strip())
    return match.group("version") if match else None


def _expected_clippy_version(expected_cargo_version: str) -> Optional[str]:
    parts = expected_cargo_version.split(".")
    if len(parts) < 2 or not parts[1].isdigit():
        return None
    return f"0.1.{int(parts[1])}"


def fixture_toolchain_problem(
    evidence: Dict[str, Any], expected_cargo_version: Optional[str]
) -> Optional[str]:
    """Return why the evidence is not the exact requested toolchain, or None."""
    if not expected_cargo_version:
        return None
    cargo_bin = str(evidence.get("cargo_bin") or "")
    if not cargo_bin or not Path(cargo_bin).is_absolute():
        return "fixture Cargo binary must be an explicit absolute path"
    toolchain_dir = Path(cargo_bin).parent.resolve()
    rustc_bin = str(evidence.get("rustc_bin") or "")
    if evidence.get("rustc_bin_source") != "RUSTC":
        return "fixture rustc must come from an explicit RUSTC binding"
    if not rustc_bin or not Path(rustc_bin).is_absolute():
        return "fixture rustc binary must be an explicit absolute path"
    if Path(rustc_bin).parent.resolve() != toolchain_dir:
        return "fixture rustc is not from the pinned Cargo toolchain directory"
    clippy_bin = str(evidence.get("clippy_bin") or "")
    if not clippy_bin or not Path(clippy_bin).is_absolute():
        return "fixture cargo-clippy must resolve to an absolute toolchain path"
    if Path(clippy_bin).parent.resolve() != toolchain_dir:
        return "fixture cargo-clippy is not from the pinned Cargo toolchain directory"

    for key, label in (("cargo", "Cargo"), ("rustc", "rustc")):
        result = evidence.get(key) or {}
        reported = _reported_version(result)
        if reported != expected_cargo_version:
            return (
                f"fixture {label} reported {reported or 'no version'}; "
                f"expected exactly {expected_cargo_version}"
            )
    expected_clippy = _expected_clippy_version(expected_cargo_version)
    reported_clippy = _reported_version(evidence.get("clippy") or {})
    if not expected_clippy or reported_clippy != expected_clippy:
        return (
            f"fixture clippy reported {reported_clippy or 'no version'}; "
            f"expected exactly {expected_clippy or 'a derivable version'}"
        )
    return None


def capture_fixture_toolchain(
    cargo_bin: str,
    *,
    cwd: Path,
    env: Dict[str, str],
    expected_cargo_version: Optional[str] = None,
) -> Dict[str, Any]:
    """Run and record the effective fixture Cargo, rustc, and clippy versions."""
    resolved_cargo = _resolve_executable(cargo_bin, env)
    rustc_from_env = env.get("RUSTC")
    rustc_bin = rustc_from_env or _resolve_executable("rustc", env)
    clippy_bin = shutil.which("cargo-clippy", path=env.get("PATH")) or ""
    cargo_path = Path(resolved_cargo)
    evidence: Dict[str, Any] = {
        "schema": TOOLCHAIN_SCHEMA,
        "captured_at": utc_now_iso(),
        "expected_cargo_version": expected_cargo_version,
        "cargo_bin": str(cargo_path),
        "cargo_bin_sha256": sha256_file(cargo_path) if cargo_path.is_file() else None,
        "rustc_bin": str(rustc_bin),
        "rustc_bin_source": "RUSTC" if rustc_from_env else "PATH",
        "clippy_bin": str(clippy_bin),
        "cargo": _run_version([resolved_cargo, "--version"], cwd=cwd, env=env),
        "rustc": _run_version([rustc_bin, "--version", "--verbose"], cwd=cwd, env=env),
        "clippy": _run_version([resolved_cargo, "clippy", "--version"], cwd=cwd, env=env),
    }
    problem = fixture_toolchain_problem(evidence, expected_cargo_version)
    if problem:
        raise FixtureProtocolError(problem)
    return evidence


def _profile_paths(target: Path) -> Dict[Path, List[str]]:
    profiles: Dict[Path, List[str]] = {}

    def walk_error(error: OSError) -> None:
        raise FixtureProtocolError(f"cannot scan initial fixture target: {error}")

    for dirpath, dirnames, filenames in os.walk(
        target, followlinks=False, onerror=walk_error
    ):
        directory = Path(dirpath)
        for name in dirnames:
            if name in LOCK_NAMES:
                raise FixtureProtocolError(
                    f"Cargo lock path is not a regular file: {directory / name}"
                )
        for name in filenames:
            if name not in LOCK_NAMES:
                continue
            path = directory / name
            try:
                metadata = path.lstat()
            except OSError as err:
                raise FixtureProtocolError(f"cannot inspect Cargo lock {path}: {err}") from err
            if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
                raise FixtureProtocolError(
                    f"Cargo lock path is not a regular file: {path}"
                )
            profiles.setdefault(directory, []).append(name)
    return profiles


def verify_legacy_initial_locks(worktrees: Sequence[Path]) -> Dict[str, Any]:
    """Prove each initial target profile carries only the legacy ``.cargo-lock``.

    The initial warm state is the snapshot every arm restores.  If a
    transitional companion lock is present here, real ``gc``/``dedupe`` would
    correctly refuse the unsupported three-lock mutation, so the short
    regression must fail before running an unsupported experiment.
    """
    entries: List[Dict[str, Any]] = []
    total_profiles = 0
    for index, worktree_value in enumerate(worktrees):
        worktree = Path(worktree_value)
        target = worktree / "target"
        if target.is_symlink() or not target.is_dir():
            raise FixtureProtocolError(
                f"initial fixture target is missing or not a directory: {target}"
            )
        profiles = _profile_paths(target)
        if not profiles:
            raise FixtureProtocolError(
                f"initial fixture target has no legacy Cargo profile: {target}"
            )
        debug = target / "debug"
        if debug not in profiles:
            raise FixtureProtocolError(
                f"initial fixture debug profile has no .cargo-lock: {debug}"
            )
        recorded: List[Dict[str, Any]] = []
        for profile in sorted(profiles):
            names = sorted(profiles[profile])
            companions = [name for name in names if name != LEGACY_LOCK]
            if LEGACY_LOCK not in names:
                raise FixtureProtocolError(
                    f"initial fixture profile has no .cargo-lock: {profile}"
                )
            if companions:
                raise FixtureProtocolError(
                    f"initial fixture profile has transitional companion locks "
                    f"{companions}: {profile}"
                )
            recorded.append(
                {
                    "path": str(profile.relative_to(worktree)),
                    "locks": names,
                }
            )
        total_profiles += len(recorded)
        entries.append(
            {
                "worktree": index,
                "target": str(target),
                "profiles": recorded,
            }
        )
    return {
        "schema": LOCK_PROTOCOL_SCHEMA,
        "verified_at": utc_now_iso(),
        "kind": "legacy-only",
        "profile_count": total_profiles,
        "worktrees": entries,
    }
