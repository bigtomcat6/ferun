"""Real pinned-sample paired smoke for a disposable hosted root.

This module is deliberately separate from two other harness surfaces:

* ``experiment.smoke`` is the generated temporary fixture with a test-only
  Ferun stub.  It is local plumbing coverage and is never hosted acceptance.
* The formal matrix is a 20- or 60-step, three-seed experiment.  This smoke is
  exactly 10 paired steps on the real ``pins.json`` sample and a real built
  Ferun binary.

The xcode-27 workflow builds the repository's Ferun binary and passes it here.
A missing command surface, a blocked apply capability, an uncertain audit, or
any failed step is fail-closed: the command exits non-zero and the uploaded
evidence records the real status instead of reporting a smoke pass.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from typing import Any, Dict, Optional

from .arms import ExperimentError, prepare_experiment, run_all
from .audit import REMOVAL_ACTIONS
from .report import write_reports
from .schedule import SMOKE_ITERATIONS
from .util import now_unix_ms, read_json, sha256_file, utc_now_iso, write_json

SMOKE_SAMPLE_SCHEMA = "ferun.experiment.smoke-sample/v1"
SMOKE_PROFILE = "smoke"

# A generated or test-only fixture is never hosted real acceptance.  The staged
# smoke path below uses pins.json with the public HTTPS repository and the
# workflow passes target/release/ferun; these guards make a mismatched caller
# fail closed instead of producing misleading evidence.
_BLOCKED_ERRORS = (
    "does not expose the provisional command surface",
    "Ferun CLI --help failed",
    "Ferun binary does not exist",
    "Arm B mutation core requires explicit --allow-apply",
    "CLI mutation is blocked",
    "test double",
    "test-only",
    "generated",
)


def _redacted_error(error: BaseException, root: Path) -> str:
    text = str(error)
    for raw in (str(root), str(root.resolve())):
        text = text.replace(raw, "<runner-temp-root>")
    return text


def _failure_status(error: BaseException) -> str:
    text = str(error)
    if any(marker.lower() in text.lower() for marker in _BLOCKED_ERRORS):
        return "blocked"
    return "failed"


def _command_surface(help_text: str) -> list[str]:
    return [
        command
        for command in ("du", "gc", "dedupe")
        if re.search(rf"\b{re.escape(command)}\b", help_text)
    ]


def _real_pin_manifest(pins_path: Path) -> Optional[Dict[str, Any]]:
    try:
        value = read_json(pins_path)
    except (OSError, ValueError):
        return None
    if not isinstance(value, dict):
        return None
    repo = value.get("repo") or {}
    url = str(repo.get("url") or "")
    name = str(repo.get("name") or "")
    if not re.match(r"^https?://", url) or name == "generated-smoke":
        return None
    return value


def _arm_summary(arms: list[dict]) -> list[dict]:
    out = []
    for arm in arms:
        out.append(
            {
                "arm": arm.get("arm"),
                "repeat": arm.get("repeat"),
                "status": arm.get("status"),
                "step_count": len(arm.get("steps") or []),
                "build_faults": arm.get("build_faults"),
                "dedupe_faults": arm.get("dedupe_faults"),
                "failures": arm.get("failures") or [],
                "uncertainties": arm.get("uncertainties") or [],
            }
        )
    return out


def _fault_evidence(arms: list[dict]) -> dict:
    build = []
    dedupe = []
    for arm in arms:
        name = arm.get("arm")
        bf = arm.get("build_faults") or {}
        df = arm.get("dedupe_faults") or {}
        build.append(
            {
                "arm": name,
                "status": bf.get("status"),
                "required": bf.get("required"),
                "landed": bf.get("landed"),
                "landed_steps": bf.get("landed_steps") or [],
                "ok": bf.get("ok"),
            }
        )
        dedupe.append(
            {
                "arm": name,
                "status": df.get("status"),
                "applicable": df.get("applicable"),
                "required": df.get("required"),
                "landed": df.get("landed"),
                "landed_steps": df.get("landed_steps") or [],
                "ok": df.get("ok"),
                "blocked_reason": df.get("blocked_reason"),
            }
        )
    return {"build_kills": build, "dedupe_kills": dedupe}


def _audited_mutations(arms: list[dict]) -> dict:
    actions = {"gc": REMOVAL_ACTIONS, "dedupe": {"dedupe-clone"}}
    successful = dict.fromkeys(actions, 0)
    for arm in arms:
        if arm.get("arm") != "b":
            continue
        for step in arm.get("steps") or []:
            for invocation in [*(step.get("maintenance") or []), step.get("concurrent_dedupe") or {}]:
                command = invocation.get("command")
                audit = invocation.get("audit") or {}
                if (command not in actions or invocation.get("apply") is not True
                        or invocation.get("exit_code") != 0 or invocation.get("cancelled")
                        or audit.get("ok") is not True or not audit.get("attributed")):
                    continue
                ok = audit.get("actions_ok") or {}
                successful[command] += sum(ok.get(action, 0) for action in actions[command])
    return successful


def _write_evidence(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    write_json(path, payload)


def run_smoke_sample(
    root: os.PathLike,
    pins_path: os.PathLike,
    *,
    seed: int,
    ferun_bin: os.PathLike,
    jobs: int = 4,
) -> Dict[str, Any]:
    """Run the real pinned 10-step pair and write ``smoke.json`` under root.

    The function always returns a status-bearing payload (including failures)
    so the workflow can upload evidence.  A test double or generated fixture is
    refused before any Cargo command runs.
    """
    root_path = Path(root).resolve()
    pins_file = Path(pins_path).resolve()
    binary = Path(ferun_bin).resolve()
    started = now_unix_ms()
    payload: Dict[str, Any] = {
        "schema": SMOKE_SAMPLE_SCHEMA,
        "generated_at": utc_now_iso(),
        "generated_unix_ms": started,
        "platform": "xcode-27",
        "runner_label": "xcode-27",
        "runner": os.environ.get("RUNNER_NAME") or "unknown",
        "arch": os.environ.get("RUNNER_ARCH") or "unknown",
        "image": os.environ.get("ImageOS") or "unknown",
        "requested_schedule_steps": SMOKE_ITERATIONS,
        "steps_per_arm": None,
        "seed": None,
        "profile": SMOKE_PROFILE,
        "paired": False,
        "formal_aggregate": False,
        "formal_acceptance": False,
        "faults_certified": False,
        "fault_requirements_not_certified": [
            "two verified dedupe checkpoint kills",
            "one verified build checkpoint kill",
        ],
        "test_double": False,
        "generated_fixture": False,
        "ferun_binary_name": binary.name,
        "ferun_binary_exists": binary.is_file(),
        "ferun_binary_sha256": None,
        "ferun_version": None,
        "ferun_help_has_commands": None,
        "hosted_root": "disposable-runner-temp",
        "provisioned_filesystem": False,
        "status": "failed",
        "faults": None,
        "verified": False,
        "not_certified": [
            "formal 20/60-step matrix",
            "update, revert_update, release, and clean_parallel operations",
            "formal fault minimum (two dedupe kills and one build kill)",
            "dedupe-only zero-rebuild evidence",
        ],
        "certified": [],
        "note": (
            "A real pinned-sample 10-step paired smoke with the built Ferun "
            "binary. This is separate from the formal matrix and never a "
            "substitute for it; the generated stub smoke is not hosted "
            "acceptance."
        ),
    }

    try:
        seed_value = int(seed)
    except (TypeError, ValueError):
        payload["reason"] = "seed must be an integer"
        _write_evidence(root_path / "smoke.json", payload)
        return payload
    payload["seed"] = seed_value
    if seed_value < 0:
        payload["reason"] = "seed must be non-negative"
        _write_evidence(root_path / "smoke.json", payload)
        return payload

    if root_path.exists() and any(root_path.iterdir()):
        # Do not clean or add files to an existing root: a non-empty path may
        # be a user directory, not a disposable hosted workspace.
        raise ExperimentError(f"smoke root is not empty: {root_path}")
    if os.environ.get("GITHUB_ACTIONS") == "true":
        import tempfile

        allowed = Path(
            os.environ.get("RUNNER_TEMP") or tempfile.gettempdir()
        ).resolve()
        if not root_path.is_relative_to(allowed):
            raise ExperimentError(
                "hosted smoke root must be under the runner's disposable temp root"
            )
    root_path.mkdir(parents=True, exist_ok=True)

    pins = _real_pin_manifest(pins_file)
    if pins is None:
        payload["status"] = "blocked"
        payload["reason"] = (
            "the real-sample smoke requires the public HTTPS pins.json sample; "
            "generated/test-only pins are refused"
        )
        _write_evidence(root_path / "smoke.json", payload)
        return payload
    payload["pins"] = {
        "path_name": pins_file.name,
        "name": (pins.get("repo") or {}).get("name"),
        "url": (pins.get("repo") or {}).get("url"),
        "commits": [
            {
                "tag": item.get("tag"),
                "sha": item.get("sha"),
            }
            for item in ((pins.get("repo") or {}).get("commits") or [])
        ],
    }

    if not binary.is_file():
        payload["status"] = "blocked"
        payload["reason"] = f"built Ferun binary is missing: {binary.name}"
        _write_evidence(root_path / "smoke.json", payload)
        return payload
    if "stub" in binary.name.lower():
        payload["status"] = "blocked"
        payload["test_double"] = True
        payload["reason"] = (
            "a generated/test-only Ferun stub is not hosted real acceptance"
        )
        _write_evidence(root_path / "smoke.json", payload)
        return payload
    try:
        version = subprocess.run(
            [str(binary), "--version"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        version_text = (version.stdout + "\n" + version.stderr).strip()
        payload["ferun_version"] = version_text
        if version.returncode != 0 or "stub" in version_text.lower():
            payload["status"] = "blocked"
            payload["test_double"] = "stub" in version_text.lower()
            payload["reason"] = (
                "the built Ferun binary did not produce a valid real --version "
                f"readout (exit {version.returncode}); hosted real acceptance "
                "cannot use a test double or an unreadable binary"
            )
            _write_evidence(root_path / "smoke.json", payload)
            return payload
        help_output = subprocess.run(
            [str(binary), "--help"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        help_text = (help_output.stdout + "\n" + help_output.stderr).strip()
        commands = _command_surface(help_text)
        payload["ferun_help_has_commands"] = help_output.returncode == 0 and bool(commands)
        payload["ferun_commands"] = commands
        if help_output.returncode != 0 or len(commands) != 3:
            missing = sorted({"du", "gc", "dedupe"} - set(commands))
            payload["status"] = "blocked"
            payload["reason"] = (
                "the built Ferun binary does not expose the provisional "
                "command surface; missing: " + ", ".join(missing)
            )
            _write_evidence(root_path / "smoke.json", payload)
            return payload
    except (OSError, subprocess.SubprocessError) as err:
        payload["status"] = "blocked"
        payload["reason"] = f"cannot execute Ferun preflight: {err}"
        _write_evidence(root_path / "smoke.json", payload)
        return payload
    try:
        payload["ferun_binary_sha256"] = sha256_file(binary)
    except OSError as err:
        payload["status"] = "blocked"
        payload["reason"] = f"cannot hash Ferun binary: {err}"
        _write_evidence(root_path / "smoke.json", payload)
        return payload

    try:
        context = prepare_experiment(
            root_path,
            pins_file,
            seed=seed_value,
            iterations=SMOKE_ITERATIONS,
            repeats=1,
            jobs=int(jobs),
            require_updates=False,
            mode=SMOKE_PROFILE,
            profile=SMOKE_PROFILE,
        )
        payload.update(
            {
                "schedule_sha256": context.get("schedule_sha256"),
                "schedule_profile": context.get("schedule_profile"),
                "smoke_subset": context.get("smoke_subset"),
                "snapshot_method": context.get("snapshot_method"),
                "root": "runner-temp",
            }
        )
        result = run_all(
            root_path,
            ferun_bin=str(binary),
            allow_apply=True,
            repeats_override=1,
            include_dedupe_only=False,
        )
        summary = write_reports(
            context,
            result["arms"],
            result["dedupe_only"],
            artifact=True,
        )
        arms = result["arms"]
        payload.update(
            {
                "status": summary.get("status"),
                "summary_status": summary.get("status"),
                "paired": {str(arm.get("arm")) for arm in arms} == {"a", "b"},
                "steps_per_arm": [len(arm.get("steps") or []) for arm in arms],
                "arms": _arm_summary(arms),
                "audited_mutations": _audited_mutations(arms),
                "faults": _fault_evidence(arms),
                "regressions": summary.get("regressions") or [],
                "uncertain": summary.get("uncertain") or [],
                "hosted_blockers": summary.get("hosted_blockers") or [],
                "blocked_cells": summary.get("blocked_cells") or [],
                "dedupe_only": "not-run (separate smoke does not certify zero-rebuild)",
                "summary": "summary.json",
                "summary_markdown": "summary.md",
                "artifact": "artifact",
            }
        )
        probe = next(
            (
                arm.get("ferun_probe")
                for arm in arms
                if arm.get("arm") == "b" and arm.get("ferun_probe")
            ),
            None,
        )
        if probe:
            help_text = (
                (probe.get("help_stdout") or "")
                + "\n"
                + (probe.get("help_stderr") or "")
            )
            commands = _command_surface(help_text)
            payload["ferun_version"] = probe.get("version_stdout")
            payload["ferun_help_has_commands"] = bool(commands)
            payload["ferun_commands"] = commands
        expected_steps = [SMOKE_ITERATIONS, SMOKE_ITERATIONS]
        if summary.get("status") != "ok":
            payload["reason"] = (
                "the real pinned smoke did not reach status ok; no hosted pass "
                "is claimed"
            )
            payload["verified"] = False
        elif (
            payload.get("paired") is not True
            or payload.get("steps_per_arm") != expected_steps
            or payload.get("ferun_help_has_commands") is not True
        ):
            payload["status"] = "failed"
            payload["reason"] = (
                "paired real smoke summary was ok but did not prove two complete "
                "10-step arms with the real command surface"
            )
            payload["verified"] = False
        elif not all(payload["audited_mutations"].values()):
            payload["status"] = "failed"
            payload["reason"] = "Arm B did not prove both a successful audited GC removal and dedupe clone"
            payload["verified"] = False
        else:
            payload["verified"] = True
            payload["certified"] = [
                "real public HTTPS pins",
                "built Ferun binary version/hash and provisional command surface",
                "10 paired steps per arm with identical command series",
                "real gc/dedupe apply and audit attribution in Arm B and maintenance",
            ]
    except Exception as err:
        payload["status"] = _failure_status(err)
        payload["verified"] = False
        payload["reason"] = _redacted_error(err, root_path)
        payload["error_type"] = type(err).__name__
    payload["finished_unix_ms"] = now_unix_ms()
    _write_evidence(root_path / "smoke.json", payload)
    return payload
