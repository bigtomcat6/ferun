"""Hosted Windows expected-refusal contract for the v0.1 trial CLI.

Windows Task 1 deliberately refuses ``gc --apply`` and ``dedupe --apply``
before config load, audit creation, locking, or any filesystem mutation.  The
short regression still has to prove that native boundary on a real, inert
ReFS fixture instead of turning the job into an unconditional failure.

This module is deliberately standard-library only.  The hosted workflow runs
it on Windows; unit tests run it with a fake executable and an injected
filesystem probe.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

CACHEDIR_SIGNATURE = b"Signature: 8a477f597d28d172789f06886806bc55"
WINDOWS_REFUSAL_SCHEMA = "ferun.experiment.windows-refusal/v1"
WINDOWS_REFUSAL_STATUS = "expected_refusal"
WINDOWS_REFUSAL_COMMANDS = ("gc", "dedupe")
WINDOWS_REFUSAL_EXIT_CODE = 2
SHARD_SCHEMA = "ferun.experiment.shard/v1"
WINDOWS_BLOCKED_REASON = (
    "Windows paired A/B space experiment is NOT RUN: the Task 1 v0.1 trial CLI "
    "deliberately refuses gc/dedupe --apply on Windows until audited-handle "
    "privacy exists. Native hosted refusal was observed for gc and dedupe with "
    "exit 2, the exact native reason, and no filesystem side effects. No "
    "Windows metric or pass is claimed."
)
WINDOWS_PAIRED_SPACE_EXPERIMENT = {
    "status": "not_run",
    "supported": False,
    "reason": (
        "Windows gc/dedupe --apply is unsupported in Task 1 v0.1; the paired "
        "space experiment is NOT RUN and no metric is fabricated."
    ),
    "metrics": [],
}


class WindowsRefusalError(RuntimeError):
    """The hosted Windows refusal did not match the exact native contract."""


def expected_apply_refusal(command: str) -> str:
    """Return the exact stderr text emitted by the Windows CLI refusal."""

    return (
        f"ferun {command}: --apply is unavailable on Windows in this v0.1 trial: "
        "audited-handle privacy is not implemented, so no filesystem change was "
        "attempted. Read-only preview remains available; native backend tests "
        "remain available."
    )


def prepare_inert_fixture(root: os.PathLike) -> Path:
    """Create a valid but inert tagged Cargo target below ``root``.

    The target is deliberately not a real Cargo project.  It is only a valid
    direct target root (exact ``CACHEDIR.TAG`` signature, live profile lock,
    and one artifact) so the refusal is exercised on a realistic fixture
    without invoking Cargo or any mutation surface.
    """

    fixture = Path(root)
    fixture.mkdir(parents=True, exist_ok=False)
    target = fixture / "target"
    profile = target / "debug"
    deps = profile / "deps"
    deps.mkdir(parents=True)
    (target / "CACHEDIR.TAG").write_bytes(CACHEDIR_SIGNATURE + b"\n")
    (profile / ".cargo-lock").write_bytes(b"")
    (deps / "artifact.rlib").write_bytes(b"inert fixture artifact\n")
    return fixture


def _entry_digest(entry: Dict[str, Any]) -> str:
    encoded = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def snapshot_fixture(root: os.PathLike) -> Dict[str, Any]:
    """Hash every path and regular-file byte below ``root``.

    Timestamps are intentionally excluded: access-time updates are not a
    mutation of the fixture.  Names, kinds, symlink targets, sizes, and bytes
    are all included, so any created/deleted/changed entry changes the digest.
    """

    fixture = Path(root)
    entries: List[Dict[str, Any]] = []
    for path in sorted(fixture.rglob("*"), key=lambda item: item.as_posix()):
        relative = path.relative_to(fixture).as_posix()
        metadata = path.lstat()
        if stat.S_ISLNK(metadata.st_mode):
            entries.append(
                {
                    "path": relative,
                    "kind": "symlink",
                    "target": os.readlink(path),
                }
            )
        elif stat.S_ISDIR(metadata.st_mode):
            entries.append({"path": relative, "kind": "directory"})
        elif stat.S_ISREG(metadata.st_mode):
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            entries.append(
                {
                    "path": relative,
                    "kind": "file",
                    "size": metadata.st_size,
                    "sha256": digest,
                }
            )
        else:
            entries.append({"path": relative, "kind": "other"})
    payload = json.dumps(entries, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {
        "schema": "ferun.experiment.fixture-snapshot/v1",
        "root": str(fixture),
        "entries": entries,
        "entries_sha256": hashlib.sha256(payload).hexdigest(),
    }


def volume_filesystem(
    path: os.PathLike,
    *,
    probe: Optional[Callable[[Path], str]] = None,
) -> str:
    """Return the filesystem name for ``path``.

    Tests inject ``probe`` because they cannot mount ReFS.  On a real Windows
    host the default path asks ``Get-Volume`` for the drive filesystem and
    fail-closes when the call does not produce a filesystem name.
    """

    fixture = Path(path)
    if probe is not None:
        return str(probe(fixture))
    if os.name != "nt":
        raise WindowsRefusalError("ReFS verification requires a Windows host")
    drive = os.path.splitdrive(str(fixture.resolve()))[0]
    letter = drive.rstrip(":")
    if not letter:
        raise WindowsRefusalError(f"cannot determine the volume for {fixture}")
    completed = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            f"(Get-Volume -DriveLetter '{letter}').FileSystem",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )
    filesystem = completed.stdout.strip()
    if completed.returncode != 0 or not filesystem:
        raise WindowsRefusalError(
            f"cannot verify the volume filesystem for {fixture}: "
            f"exit {completed.returncode} {completed.stderr.strip()!r}"
        )
    return filesystem


def _normalize_stderr(value: str) -> str:
    return value.replace("\r\n", "\n").replace("\r", "\n")


def verify_expected_refusal(
    binary: os.PathLike,
    fixture_root: os.PathLike,
    *,
    commands: Sequence[str] = WINDOWS_REFUSAL_COMMANDS,
    filesystem_probe: Optional[Callable[[Path], str]] = None,
    environment: Optional[Mapping[str, str]] = None,
    timeout_s: float = 60.0,
) -> Dict[str, Any]:
    """Run the real CLI on an inert ReFS fixture and require exact refusal.

    The fixture must already exist via :func:`prepare_inert_fixture`.  Each
    command runs against the same fixture; the tree must be byte-for-byte
    unchanged after every invocation and no audit/state path may appear.
    """

    fixture = Path(fixture_root)
    if not (fixture / "target" / "CACHEDIR.TAG").is_file():
        raise WindowsRefusalError(f"inert tagged target is missing below {fixture}")
    filesystem = volume_filesystem(fixture, probe=filesystem_probe)
    if filesystem.lower() != "refs":
        raise WindowsRefusalError(
            f"refusing to claim a ReFS fixture on filesystem {filesystem!r}"
        )
    filesystem = filesystem.lower()

    before = snapshot_fixture(fixture)
    env = os.environ.copy()
    env["FERUN_STATE_DIR"] = str(fixture / "ferun-state")
    env["XDG_STATE_HOME"] = str(fixture / "xdg-state")
    if environment:
        env.update({str(key): str(value) for key, value in environment.items()})

    command_evidence: List[Dict[str, Any]] = []
    problems: List[str] = []
    target = fixture / "target"
    for command in commands:
        if command not in WINDOWS_REFUSAL_COMMANDS:
            problems.append(f"unsupported refusal command {command!r}")
            continue
        audit = fixture / f"audit-{command}.jsonl"
        argv = [
            str(binary),
            command,
            "--json",
            "--apply",
            "--audit",
            str(audit),
            str(target),
        ]
        try:
            completed = subprocess.run(
                argv,
                cwd=str(fixture),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as err:
            raise WindowsRefusalError(f"{command} invocation failed: {err}") from err

        stderr = _normalize_stderr(completed.stderr)
        expected = expected_apply_refusal(command) + "\n"
        after = snapshot_fixture(fixture)
        unchanged = after["entries_sha256"] == before["entries_sha256"]
        audit_created = audit.exists() or audit.is_symlink()
        command_evidence.append(
            {
                "command": command,
                "argv": argv,
                "exit_code": completed.returncode,
                "stdout": completed.stdout,
                "stderr": stderr,
                "stderr_sha256": hashlib.sha256(stderr.encode("utf-8")).hexdigest(),
                "expected_exit_code": WINDOWS_REFUSAL_EXIT_CODE,
                "expected_stderr": expected,
                "audit_path": str(audit),
                "audit_created": audit_created,
                "fixture_sha256_before": before["entries_sha256"],
                "fixture_sha256_after": after["entries_sha256"],
                "fixture_unchanged": unchanged,
                "no_side_effects": unchanged and not audit_created,
            }
        )
        if completed.returncode != WINDOWS_REFUSAL_EXIT_CODE:
            problems.append(
                f"{command}: exit {completed.returncode} != {WINDOWS_REFUSAL_EXIT_CODE}"
            )
        if completed.stdout != "":
            problems.append(f"{command}: unexpected stdout {completed.stdout!r}")
        if stderr != expected:
            problems.append(
                f"{command}: stderr mismatch\nexpected: {expected!r}\nobserved: {stderr!r}"
            )
        if audit_created:
            problems.append(f"{command}: audit path was created: {audit}")
        if not unchanged:
            problems.append(f"{command}: fixture changed during the refusal")

    seen = {item["command"] for item in command_evidence}
    if seen != set(WINDOWS_REFUSAL_COMMANDS):
        problems.append(
            f"expected commands {sorted(WINDOWS_REFUSAL_COMMANDS)}, observed {sorted(seen)}"
        )

    evidence = {
        "schema": WINDOWS_REFUSAL_SCHEMA,
        "status": WINDOWS_REFUSAL_STATUS,
        "platform": "windows",
        "fixture_filesystem": filesystem,
        "fixture_root": str(fixture),
        "fixture_sha256": before["entries_sha256"],
        "commands": command_evidence,
        "no_side_effects": all(item["no_side_effects"] for item in command_evidence)
        and not problems,
    }
    if problems:
        raise WindowsRefusalError("; ".join(problems))
    return evidence


def validate_native_refusal_evidence(
    evidence: Any,
    paired_space_experiment: Any,
) -> List[str]:
    """Validate the blocker's native expected-refusal evidence for aggregation."""

    issues: List[str] = []
    if not isinstance(evidence, dict):
        return ["windows-refs: native_refusal is not an object"]
    checks = {
        "schema": WINDOWS_REFUSAL_SCHEMA,
        "status": WINDOWS_REFUSAL_STATUS,
        "platform": "windows",
        "fixture_filesystem": "refs",
        "no_side_effects": True,
    }
    for field, expected in checks.items():
        if evidence.get(field) != expected:
            issues.append(
                f"windows-refs: native_refusal {field} {evidence.get(field)!r} "
                f"!= expected {expected!r}"
            )
    commands = evidence.get("commands")
    if not isinstance(commands, list):
        issues.append("windows-refs: native_refusal commands is not a list")
        commands = []
    observed: Dict[str, dict] = {}
    for item in commands:
        if not isinstance(item, dict):
            issues.append("windows-refs: native_refusal command entry is not an object")
            continue
        command = item.get("command")
        if command not in WINDOWS_REFUSAL_COMMANDS:
            issues.append(f"windows-refs: unexpected refusal command {command!r}")
            continue
        if command in observed:
            issues.append(f"windows-refs: duplicate refusal command {command!r}")
            continue
        observed[command] = item
        expected_stderr = expected_apply_refusal(command) + "\n"
        if item.get("expected_exit_code") != WINDOWS_REFUSAL_EXIT_CODE:
            issues.append(
                f"windows-refs: {command} expected_exit_code "
                f"{item.get('expected_exit_code')!r} is not {WINDOWS_REFUSAL_EXIT_CODE}"
            )
        if item.get("exit_code") != WINDOWS_REFUSAL_EXIT_CODE:
            issues.append(
                f"windows-refs: {command} exit_code {item.get('exit_code')!r} "
                f"is not {WINDOWS_REFUSAL_EXIT_CODE}"
            )
        if item.get("stdout") != "":
            issues.append(f"windows-refs: {command} stdout is not empty")
        if item.get("stderr") != expected_stderr:
            issues.append(f"windows-refs: {command} stderr is not the exact native reason")
        digest = hashlib.sha256(expected_stderr.encode("utf-8")).hexdigest()
        if item.get("stderr_sha256") != digest:
            issues.append(f"windows-refs: {command} stderr_sha256 does not match")
        for field in (
            "audit_created",
            "fixture_unchanged",
            "no_side_effects",
        ):
            expected = field != "audit_created"
            if item.get(field) is not expected:
                issues.append(
                    f"windows-refs: {command} {field} {item.get(field)!r} "
                    f"is not {expected!r}"
                )
        if item.get("fixture_sha256_before") != item.get("fixture_sha256_after"):
            issues.append(f"windows-refs: {command} fixture digest changed")
    missing = set(WINDOWS_REFUSAL_COMMANDS) - set(observed)
    if missing:
        issues.append(
            f"windows-refs: missing native refusal command(s) {sorted(missing)}"
        )

    if not isinstance(paired_space_experiment, dict):
        issues.append("windows-refs: paired_space_experiment is not an object")
    else:
        if paired_space_experiment.get("status") != "not_run":
            issues.append(
                "windows-refs: paired space experiment is not explicitly NOT RUN"
            )
        if paired_space_experiment.get("supported") is not False:
            issues.append(
                "windows-refs: paired space experiment must be marked unsupported"
            )
        if paired_space_experiment.get("reason") != WINDOWS_PAIRED_SPACE_EXPERIMENT["reason"]:
            issues.append(
                "windows-refs: paired space experiment reason is not the exact "
                "unsupported reason"
            )
        if paired_space_experiment.get("metrics") != []:
            issues.append(
                "windows-refs: paired space experiment must not carry a fabricated metric"
            )
    return issues


def build_blocked_shard(
    *,
    kind: str,
    platform: str,
    fs: str,
    seed: int,
    iterations: int,
    repeats: int,
    refusal: Dict[str, Any],
    runner_spec_base: Optional[Any] = None,
    runner_spec_volume: Optional[Any] = None,
) -> Dict[str, Any]:
    """Build the explicit blocker the regression aggregate validates strictly."""

    if platform != "windows-refs" or fs != "refs":
        raise WindowsRefusalError(
            f"Windows refusal blocker requires windows-refs/refs, got {platform}/{fs}"
        )
    return {
        "schema": SHARD_SCHEMA,
        "kind": kind,
        "platform": platform,
        "fs": fs,
        "iterations": int(iterations),
        "repeats": int(repeats),
        "seed": int(seed),
        "status": "blocked",
        "reason": WINDOWS_BLOCKED_REASON,
        "build_outcome": "success",
        "native_refusal": refusal,
        "paired_space_experiment": dict(WINDOWS_PAIRED_SPACE_EXPERIMENT),
        "runner_spec_base": runner_spec_base,
        "runner_spec_volume": runner_spec_volume,
    }


def run_hosted_refusal(
    root: os.PathLike,
    binary: os.PathLike,
    out: os.PathLike,
    *,
    kind: str,
    platform: str,
    fs: str,
    seed: int,
    iterations: int,
    repeats: int,
    runner_spec_base: Optional[os.PathLike] = None,
    runner_spec_volume: Optional[os.PathLike] = None,
    filesystem_probe: Optional[Callable[[Path], str]] = None,
    environment: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """Create the fixture, verify the native refusal, and write ``shard.json``."""

    root_path = Path(root).resolve()
    fixture = root_path / "native-refusal-fixture"
    if fixture.exists():
        raise WindowsRefusalError(f"refusal fixture already exists: {fixture}")
    prepare_inert_fixture(fixture)
    refusal = verify_expected_refusal(
        Path(binary),
        fixture,
        filesystem_probe=filesystem_probe,
        environment=environment,
    )

    def _read_spec(path: Optional[os.PathLike]) -> Optional[Any]:
        if not path:
            return None
        candidate = Path(path)
        if not candidate.is_file():
            return None
        try:
            return json.loads(candidate.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    shard = build_blocked_shard(
        kind=kind,
        platform=platform,
        fs=fs,
        seed=seed,
        iterations=iterations,
        repeats=repeats,
        refusal=refusal,
        runner_spec_base=_read_spec(runner_spec_base),
        runner_spec_volume=_read_spec(runner_spec_volume),
    )
    output = Path(out)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(shard, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as stream:
            stream.write("## Windows shard: NOT RUN / expected refusal verified\n\n")
            stream.write(WINDOWS_BLOCKED_REASON + "\n")
    return shard