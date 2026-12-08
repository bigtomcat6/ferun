"""Command-line interface for the Ferun hosted experiment harness."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import EXPERIMENT_SCHEMA
from .arms import (
    ExperimentError,
    load_context,
    prepare_experiment,
    run_all,
    run_arm,
    run_dedupe_only,
)
from .ferun_cli import FerunError
from .report import load_results, publish_failed_bundle, write_reports
from .seed_cases import CASE_NAMES, DEFAULT_TIMEOUT_S as DEFAULT_SEED_TIMEOUT_S
from .seed_cases import run_seed_cases
from .spec import capture_spec
from .util import now_unix_ms, read_json, utc_now_iso, write_json
from .windows_refusal import (
    WINDOWS_BLOCKED_REASON,
    run_hosted_refusal,
    validate_native_refusal_evidence,
)

HERE = Path(__file__).resolve().parent
DEFAULT_PINS = HERE.parent / "pins.json"
APPLY_ENV = "FERUN_EXPERIMENT_APPLY"
# Hosted jobs point this at runner temp so the bundle is written directly off
# the measured APFS/loop volume.  When unset, the legacy in-root artifact path
# is preserved for uninstrumented callers.
ARTIFACT_ROOT_ENV = "FERUN_EXPERIMENT_ARTIFACT_ROOT"


def _print_json(value: Any) -> None:
    json.dump(value, sys.stdout, indent=2, sort_keys=True, ensure_ascii=False)
    sys.stdout.write("\n")


def _default_smoke_dir() -> Path:
    base = Path(os.environ.get("TMPDIR") or tempfile.gettempdir()) / "opencode"
    base.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix="ferun-experiment-smoke-", dir=str(base)))


def _apply_allowed(explicit: bool, mode: str) -> bool:
    if not explicit:
        return False
    if mode in ("formal", "smoke") and os.environ.get(APPLY_ENV) != "1":
        raise ExperimentError(
            f"{mode} --apply requires {APPLY_ENV}=1 in addition to --allow-apply"
        )
    return True


def cmd_spec(args: argparse.Namespace) -> int:
    root = Path(args.root or Path.cwd()).resolve()
    spec = capture_spec(root)
    if args.out:
        write_json(args.out, spec)
    _print_json(spec)
    return 0


def cmd_windows_refusal(args: argparse.Namespace) -> int:
    shard = run_hosted_refusal(
        Path(args.root),
        Path(args.ferun_bin),
        Path(args.out),
        kind=args.kind,
        platform=args.platform,
        fs=args.fs,
        seed=args.seed,
        iterations=args.iterations,
        repeats=args.repeats,
        runner_spec_base=args.runner_spec_base,
        runner_spec_volume=args.runner_spec_volume,
    )
    _print_json(
        {
            "status": shard["status"],
            "reason": shard["reason"],
            "native_refusal": shard["native_refusal"]["status"],
            "paired_space_experiment": shard["paired_space_experiment"]["status"],
            "out": str(Path(args.out).resolve()),
        }
    )
    return 0


def cmd_prepare(args: argparse.Namespace) -> int:
    mode = args.mode
    context = prepare_experiment(
        Path(args.root),
        Path(args.pins or DEFAULT_PINS),
        seed=args.seed,
        iterations=args.iterations,
        repeats=args.repeats,
        cargo_bin=args.cargo_bin,
        jobs=args.jobs,
        require_updates=(mode == "formal" and not args.allow_missing_updates),
        mode=mode,
        require_cargo_version=args.require_cargo_version,
        require_legacy_initial_locks=args.require_legacy_initial_locks,
    )
    _print_json(
        {
            "status": "ok",
            "root": context["root"],
            "schedule_sha256": context["schedule_sha256"],
            "snapshot_method": context["snapshot_method"],
            "fixture_toolchain": context.get("fixture_toolchain"),
            "initial_lock_protocol": context.get("initial_lock_protocol"),
        }
    )
    return 0


def cmd_run_arm(args: argparse.Namespace) -> int:
    context = load_context(args.root)
    allow = _apply_allowed(args.allow_apply, context.get("mode") or "local")
    result = run_arm(
        context,
        args.arm,
        repeat_index=args.repeat,
        ferun_bin=args.ferun_bin,
        allow_apply=allow,
        order=args.order,
    )
    _print_json(result)
    return 0 if result.get("status") == "ok" else 1


def cmd_all(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    raw_artifact_root = os.environ.get(ARTIFACT_ROOT_ENV)
    artifact_root = Path(raw_artifact_root) if raw_artifact_root else None
    context: Dict[str, Any] = {"root": str(root)}
    try:
        if not (root / "experiment.json").exists():
            mode = args.mode
            prepare_experiment(
                root,
                Path(args.pins or DEFAULT_PINS),
                seed=args.seed,
                iterations=args.iterations,
                repeats=args.repeats,
                cargo_bin=args.cargo_bin,
                jobs=args.jobs,
                require_updates=(mode == "formal" and not args.allow_missing_updates),
                mode=mode,
                require_cargo_version=args.require_cargo_version,
                require_legacy_initial_locks=args.require_legacy_initial_locks,
            )
        context = load_context(root)
        mode = context.get("mode") or "local"
        if mode == "formal" and not args.ferun_bin:
            raise ExperimentError("formal mode requires --ferun-bin")
        if mode == "formal" and not args.allow_apply:
            raise ExperimentError(
                "formal mode requires --allow-apply (and FERUN_EXPERIMENT_APPLY=1)"
            )
        allow = _apply_allowed(args.allow_apply, mode)
        result = run_all(
            root,
            ferun_bin=args.ferun_bin,
            allow_apply=allow,
            repeats_override=args.repeats_override,
            iterations_override=args.iterations_override,
        )
        summary = write_reports(
            context,
            result["arms"],
            result["dedupe_only"],
            artifact=True,
            artifact_root=artifact_root,
        )
    except BaseException as err:
        if artifact_root is not None:
            try:
                # Publish whatever exists even when the run fails before it can
                # write a summary.  This bundle is diagnostic only.
                publish_failed_bundle(context, err, artifact_root)
            except Exception as bundle_err:  # never mask the experiment failure
                print(
                    f"warning: failed to publish available bundle: {bundle_err}",
                    file=sys.stderr,
                )
        raise
    _print_json(
        {
            "status": summary.get("status"),
            "root": context["root"],
            "summary": str(root / "summary.json"),
            "artifact": (
                (summary.get("artifact") or {}).get("root")
                or str(root / "artifact")
            ),
        }
    )
    if summary.get("status") == "ok":
        return 0
    return 1 if summary.get("status") == "failed" else 2


def cmd_summarize(args: argparse.Namespace) -> int:
    context, arms, dedupe = load_results(args.root)
    raw_artifact_root = os.environ.get(ARTIFACT_ROOT_ENV)
    artifact_root = Path(raw_artifact_root) if raw_artifact_root else None
    summary = write_reports(
        context,
        arms,
        dedupe,
        artifact=not args.no_artifact,
        artifact_root=artifact_root,
    )
    _print_json(
        {
            "status": summary.get("status"),
            "summary": str(Path(args.root) / "summary.json"),
            "artifact": summary.get("artifact"),
        }
    )
    if summary.get("status") == "ok":
        return 0
    return 1 if summary.get("status") == "failed" else 2


def cmd_smoke(args: argparse.Namespace) -> int:
    from .smoke import smoke

    work_dir = Path(args.work_dir) if args.work_dir else _default_smoke_dir()
    result = smoke(work_dir, keep=True, seed=args.seed)
    _print_json(result)
    return 0


def cmd_smoke_sample(args: argparse.Namespace) -> int:
    from .smoke_sample import run_smoke_sample

    if not args.allow_apply:
        raise ExperimentError(
            "smoke-sample applies real Ferun gc/dedupe; --allow-apply is required"
        )
    _apply_allowed(True, "smoke")
    result = run_smoke_sample(
        Path(args.root),
        Path(args.pins or DEFAULT_PINS),
        seed=args.seed,
        ferun_bin=args.ferun_bin,
        jobs=args.jobs,
    )
    _print_json(result)
    status = str(result.get("status"))
    if status == "ok":
        return 0
    if status == "failed":
        return 1
    return 2


SEED_POISON_SUMMARY_SCHEMA = "ferun.experiment.seed-poison-summary/v1"
SEED_POISON_SUMMARY_FILE = "seed-poison-summary.json"
# A remaining absolute path means a fixture or tool path escaped redaction.
# Keep the local raw evidence under the disposable root; never surface host
# paths into the stdout job summary or a committed document.
_ABS_HOST_PATH_RE = re.compile(
    r"(?<![\w<>])(?:[A-Za-z]:[\\/]|/)(?:[^\s\"'<>]+)"
)
_SEED_POISON_UNSAFE_MARKERS = (
    "destination input",
    "input check",
    "worktree",
    ".git binding",
    "symlink",
    "reparse",
    "redirect",
    "escaped",
    "not an ordinary",
    "special directory",
    "special file",
    "outside the worktree",
    "fixture invalid",
    "target already existed",
    "binding",
)


def _seed_poison_git_roots() -> List[Path]:
    """Repositories/worktrees the disposable root must never live inside."""
    roots: List[Path] = []
    for start in (HERE, Path.cwd()):
        current: Optional[Path] = None
        for candidate in (start, *start.parents):
            marker = candidate / ".git"
            if marker.is_dir():
                current = candidate
                break
            if marker.is_file():
                try:
                    text = marker.read_text(encoding="utf-8", errors="replace").strip()
                except OSError:
                    current = candidate
                    break
                if text.startswith("gitdir:"):
                    gitdir = Path(text.split(":", 1)[1].strip())
                    if not gitdir.is_absolute():
                        gitdir = candidate / gitdir
                    for parent in (gitdir, *gitdir.parents):
                        if parent.name == ".git":
                            current = parent.parent
                            break
                    else:
                        current = candidate
                else:
                    current = candidate
                break
        if current is not None:
            try:
                roots.append(current.resolve())
            except OSError:
                roots.append(current)
    # The linked worktree root itself may be outside the main repository
    # (``.git`` is a gitdir: file); protect it explicitly as well.
    try:
        roots.append(HERE.parents[2].resolve())
    except (IndexError, OSError):
        pass
    unique: List[Path] = []
    for root in roots:
        if root not in unique:
            unique.append(root)
    return unique


def _seed_poison_repo_anchor(path: Path) -> Optional[Path]:
    for candidate in (path, *path.parents):
        marker = candidate / ".git"
        if marker.exists() or marker.is_symlink():
            return candidate
    return None


def _seed_poison_require_binary(value: str) -> Path:
    """Require an explicit absolute, executable built Ferun binary."""
    raw = Path(value)
    if not raw.is_absolute():
        raise ExperimentError(
            "--ferun-bin must be an absolute path to the built Ferun executable"
        )
    try:
        resolved = raw.resolve(strict=True)
    except OSError as err:
        raise ExperimentError(f"--ferun-bin does not exist: {raw.name}") from err
    if not resolved.is_file():
        raise ExperimentError(f"--ferun-bin is not a regular file: {raw.name}")
    if not os.access(resolved, os.X_OK):
        raise ExperimentError(f"--ferun-bin is not executable: {raw.name}")
    return resolved


def _seed_poison_safe_root(value: str) -> Path:
    """Require a new/empty absolute disposable root outside live source trees.

    ``seed_cases`` already refuses a non-empty work root, but it does not
    protect against a caller pointing it at a live repository, the harness
    source tree, a home directory, or a symlink.  Failing here keeps fixture
    setup and the candidate ``seed`` from ever writing into an owner tree.
    The candidate process itself is *not* sandboxed by this harness.
    """
    raw = Path(value)
    if not raw.is_absolute():
        raise ExperimentError("--root must be an absolute disposable directory")
    if raw.is_symlink():
        raise ExperimentError("--root must not be a symlink")
    try:
        resolved = raw.resolve()
    except OSError as err:
        raise ExperimentError("--root cannot be resolved") from err
    if resolved == Path(resolved.anchor):
        raise ExperimentError("--root must not be a filesystem root")
    home = Path.home().resolve()
    if resolved == home or resolved in home.parents:
        raise ExperimentError("--root must not be the home directory or its ancestor")
    if _seed_poison_repo_anchor(resolved) is not None:
        raise ExperimentError(
            "--root must not be inside or above a live source/experiment worktree"
        )
    for protected in _seed_poison_git_roots():
        if (
            resolved == protected
            or resolved.is_relative_to(protected)
            or protected.is_relative_to(resolved)
        ):
            raise ExperimentError(
                "--root must not be inside or above a live source/experiment worktree"
            )
    if raw.exists():
        if not raw.is_dir():
            raise ExperimentError("--root exists and is not a directory")
        try:
            non_empty = any(raw.iterdir())
        except OSError as err:
            raise ExperimentError("--root cannot be inspected") from err
        if non_empty:
            raise ExperimentError("--root is not empty; use a fresh disposable directory")
    return resolved


def _seed_poison_redactions(root: Path) -> List[Tuple[str, str]]:
    pairs: List[Tuple[str, str]] = [
        (str(root), "<work-root>"),
        (str(root.resolve()), "<work-root>"),
    ]
    try:
        home = Path.home().resolve()
        pairs.extend(((str(home), "<home>"), (str(Path.home()), "<home>")))
    except (OSError, RuntimeError):
        pass
    for protected in _seed_poison_git_roots():
        pairs.append((str(protected), "<source-root>"))
    try:
        cwd = Path.cwd().resolve()
        pairs.extend(((str(cwd), "<cwd>"), (str(Path.cwd()), "<cwd>")))
    except OSError:
        pass
    unique: List[Tuple[str, str]] = []
    for pair in sorted(pairs, key=lambda item: len(item[0]), reverse=True):
        if len(pair[0]) > 1 and pair not in unique:
            unique.append(pair)
    return unique


def _seed_poison_redact_text(text: str, pairs: List[Tuple[str, str]]) -> str:
    for needle, replacement in pairs:
        text = text.replace(needle, replacement)
    return _ABS_HOST_PATH_RE.sub("<host-path>", text)


def _seed_poison_redact(value: Any, pairs: List[Tuple[str, str]]) -> Any:
    if isinstance(value, str):
        return _seed_poison_redact_text(value, pairs)
    if isinstance(value, list):
        return [_seed_poison_redact(item, pairs) for item in value]
    if isinstance(value, dict):
        return {key: _seed_poison_redact(item, pairs) for key, item in value.items()}
    return value


def _seed_poison_relative(path: Any, root: Path) -> Optional[str]:
    if not path:
        return None
    raw = Path(str(path))
    try:
        return str(raw.resolve().relative_to(root))
    except (OSError, ValueError):
        pass
    try:
        return str(raw.relative_to(root))
    except ValueError:
        return raw.name


def _seed_poison_phase(phase: Any) -> Dict[str, Any]:
    if not isinstance(phase, dict) or not phase:
        return {}
    finished = phase.get("finished") or {}
    test = phase.get("test") or {}
    units: List[Dict[str, Any]] = []
    for unit in phase.get("required_units") or []:
        if not isinstance(unit, dict):
            continue
        units.append(
            {
                "label": unit.get("label"),
                "name": unit.get("name"),
                "kind": unit.get("kind"),
                "fresh": unit.get("fresh"),
                "expected_fresh": unit.get("expected_fresh"),
            }
        )
    return {
        "exit_code": phase.get("exit_code"),
        "timed_out": phase.get("timed_out"),
        "error": phase.get("error"),
        "build_finished": finished.get("success"),
        "test": {
            "observable": test.get("observable"),
            "passed": test.get("passed"),
            "failed": test.get("failed"),
            "ignored": test.get("ignored"),
            "suites": test.get("suites"),
        },
        "required_units": units,
        "json_errors": list(phase.get("json_errors") or []),
        "errors": list(phase.get("errors") or []),
    }


def _seed_poison_issue_is_unsafe(case: Dict[str, Any]) -> bool:
    if case.get("status") == "unsafe":
        return True
    for issue in case.get("issues") or []:
        text = str(issue).lower()
        if any(marker in text for marker in _SEED_POISON_UNSAFE_MARKERS):
            return True
    return False


def _seed_poison_case(case: Dict[str, Any], root: Path) -> Dict[str, Any]:
    fixture = case.get("fixture") or {}
    candidate = case.get("candidate") or {}
    evidence = case.get("evidence") or {}
    before = fixture.get("worktree_before")
    after = fixture.get("worktree_after")
    worktree_preserved: Optional[bool] = None
    if before is not None or after is not None:
        worktree_preserved = before is not None and before == after
    safety = {
        "fixture_inputs_untouched": fixture.get("inputs_untouched"),
        "worktree_preserved": worktree_preserved,
        "destination_target_absent_before_seed": fixture.get(
            "destination_target_absent_before_seed"
        ),
        "mtime_poison_established": fixture.get("mtime_poison_established"),
    }
    unsafe = _seed_poison_issue_is_unsafe(case) or any(
        value is False for value in safety.values()
    )
    return {
        "name": case.get("name"),
        "description": case.get("description"),
        "status": case.get("status") or "not_run",
        "unsafe": bool(unsafe),
        "issues": list(case.get("issues") or []),
        "safety": safety,
        "candidate": {
            "exit_code": candidate.get("exit_code"),
            "timed_out": candidate.get("timed_out"),
            "error": candidate.get("error"),
            "seed_observed": candidate.get("seed_observed"),
        },
        "source": _seed_poison_phase(case.get("source")),
        "checked": _seed_poison_phase(case.get("checked")),
        "baseline": _seed_poison_phase(case.get("baseline")),
        "evidence": {
            key: _seed_poison_relative(value, root)
            for key, value in evidence.items()
        },
    }


def _seed_poison_not_run(name: str) -> Dict[str, Any]:
    return {
        "name": name,
        "description": "not requested in this run",
        "status": "not_run",
        "unsafe": False,
        "issues": ["case was not requested; a subset run is never verified"],
        "safety": {},
        "candidate": {},
        "source": {},
        "checked": {},
        "baseline": {},
        "evidence": {},
    }


def _seed_poison_summary(
    result: Any, root: Path, requested: Tuple[str, ...]
) -> Dict[str, Any]:
    raw_cases: Dict[str, Dict[str, Any]] = {}
    for case in (result or {}).get("cases") or []:
        if isinstance(case, dict) and case.get("name"):
            raw_cases[str(case["name"])] = case
    ordered = list(CASE_NAMES)
    for name in raw_cases:
        if name not in ordered:
            ordered.append(name)
    cases = [
        _seed_poison_case(raw_cases[name], root)
        if name in raw_cases
        else _seed_poison_not_run(name)
        for name in ordered
    ]
    missing = [name for name in CASE_NAMES if name not in raw_cases]
    all_cases_run = bool(
        (result or {}).get("all_cases_run")
    ) and not missing and set(CASE_NAMES).issubset(raw_cases)
    unsafe = any(item["unsafe"] for item in cases)
    raw_status = (result or {}).get("status") or "incomplete"
    case_statuses = [item["status"] for item in cases]
    if unsafe:
        status = "unsafe"
    elif "failed" in case_statuses:
        status = "failed"
    elif "blocked" in case_statuses:
        status = "blocked"
    elif "uncertain" in case_statuses:
        status = "uncertain"
    elif not all_cases_run:
        status = "blocked" if raw_status == "blocked" and not raw_cases else "incomplete"
    elif raw_status in ("blocked", "failed", "uncertain"):
        status = raw_status
    elif all(item == "ok" for item in case_statuses):
        status = "ok"
    else:
        status = "failed"
    cases_ok = all(item == "ok" for item in case_statuses)
    verified = (
        bool((result or {}).get("verified"))
        and all_cases_run
        and cases_ok
        and not unsafe
    )
    summary = {
        "schema": SEED_POISON_SUMMARY_SCHEMA,
        "generated_at": (result or {}).get("generated_at"),
        "status": status,
        "raw_status": raw_status,
        "verified": verified,
        "all_cases_run": all_cases_run,
        "unsafe": unsafe,
        "requested_cases": list(requested),
        "missing_cases": missing,
        "reason": (result or {}).get("reason"),
        "cases": cases,
        "contract": {
            "work_root": "new/empty absolute disposable directory",
            "executable": "explicit absolute built Ferun binary",
            "candidate_sandbox": "owned by the caller; this harness does not sandbox it",
            "raw_evidence": "kept locally under the disposable root",
        },
        "acceptance": {
            "formal_acceptance": False,
            "installed_or_applied": False,
            "note": (
                "seed-poison is a per-case oracle; it is not a full experiment, "
                "an install/apply approval, or a published result"
            ),
        },
        "evidence": {
            "raw": "seed-cases.json" if (root / "seed-cases.json").exists() else None,
            "summary": SEED_POISON_SUMMARY_FILE,
        },
    }
    return _seed_poison_redact(summary, _seed_poison_redactions(root))


def _seed_poison_exit(summary: Dict[str, Any]) -> int:
    if summary.get("unsafe"):
        return 1
    status = str(summary.get("status"))
    if status == "ok":
        return 0 if summary.get("verified") and summary.get("all_cases_run") else 2
    if status == "failed":
        return 1
    if status == "uncertain":
        return 1
    return 2


def cmd_seed_poison(args: argparse.Namespace) -> int:
    """Run the disposable seed-poison cases against an explicit Ferun binary.

    The command is additive glue over ``seed_cases.run_seed_cases``.  It never
    installs, applies, or publishes anything: the caller must supply an
    explicit built executable and a new/empty disposable ``--root``, and any
    raw per-case logs stay under that root.  The stdout job summary is
    redacted.  Until the real Ferun ``seed <dest>`` core exists, callers (and
    the CLI tests) use injected stubs; a verified result requires all four
    cases and is not claimed by the stub path.
    """
    binary = _seed_poison_require_binary(args.ferun_bin)
    root = _seed_poison_safe_root(args.root)
    requested = tuple(args.case) if getattr(args, "case", None) else CASE_NAMES
    try:
        result = run_seed_cases(
            binary,
            work_root=root,
            cases=requested,
            cargo=getattr(args, "cargo", "cargo"),
            timeout_s=getattr(args, "timeout_s", DEFAULT_SEED_TIMEOUT_S),
        )
    except ValueError as err:
        raise ExperimentError(str(err)) from err
    summary = _seed_poison_summary(result, root, requested)
    write_json(root / SEED_POISON_SUMMARY_FILE, summary)
    _print_json(summary)
    return _seed_poison_exit(summary)


def cmd_dedupe_only(args: argparse.Namespace) -> int:
    context = load_context(args.root)
    allow = _apply_allowed(args.allow_apply, context.get("mode") or "local")
    result = run_dedupe_only(context, ferun_bin=args.ferun_bin, allow_apply=allow)
    _print_json(result)
    return 0 if result.get("status") == "ok" else 1


DEFAULT_BASE_SEED = 20261203
DEFAULT_FORMAL_SEEDS = (DEFAULT_BASE_SEED, DEFAULT_BASE_SEED + 1, DEFAULT_BASE_SEED + 2)
DEFAULT_REGRESSION_SEEDS = (DEFAULT_BASE_SEED,)
FULL_TIER_ITERATIONS = (20, 60)
MINI_ITERATIONS = 20
SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
MAX_BASE_SEED = 2**31 - 3
# Pair regressions with these metrics are correctness/identity failures. Any
# other regression (for example a timing delta) is a candidate for human
# interpretation, matching the core report's own status rules.
FATAL_REGRESSION_METRICS = (
    "command_series_sha256",
    "command_series.",
    "build_kill_match",
    "audit_uncertain",
    "arm_failure",
    "dedupe_fault_cell",
)

# One row per platform cell.  ``tier`` distinguishes the full Intel/XFS cells
# (three distinct seeds, 60 steps by default) from the one-seed mini cells.
# ``ubuntu-latest`` and ``windows-latest`` are the exact user-requested labels;
# the first harness step still captures the real runner image/architecture.
MATRIX_CELLS = {
    "formal": (
        {
            "kind": "experiment",
            "tier": "full",
            "platform": "macos-26-intel",
            "runner": "macos-26-intel",
            "fs": "apfs",
            "provision": "macos",
            "size": "10G",
        },
        {
            "kind": "experiment",
            "tier": "full",
            "platform": "linux-xfs",
            "runner": "ubuntu-latest",
            "fs": "xfs",
            "provision": "linux",
            "size": "10G",
        },
        {
            "kind": "experiment",
            "tier": "mini",
            "platform": "macos-26-arm",
            "runner": "macos-26",
            "fs": "apfs",
            "provision": "macos",
            "size": "10G",
        },
        {
            "kind": "experiment",
            "tier": "mini",
            "platform": "windows-refs",
            "runner": "windows-latest",
            "fs": "refs",
            "provision": "windows",
            "size": "10G",
        },
        {
            "kind": "experiment",
            "tier": "mini",
            "platform": "linux-btrfs",
            "runner": "ubuntu-latest",
            "fs": "btrfs",
            "provision": "linux",
            "size": "10G",
        },
    ),
    "regression": (
        {
            "kind": "regression",
            "tier": "mini",
            "platform": "macos-26-intel",
            "runner": "macos-26-intel",
            "fs": "apfs",
            "provision": "macos",
            "size": "8G",
        },
        {
            "kind": "regression",
            "tier": "mini",
            "platform": "linux-xfs",
            "runner": "ubuntu-latest",
            "fs": "xfs",
            "provision": "linux",
            # Observed run 48065215834 exhausted the old 8G loop during the
            # five-worktree warm snapshot (ficlone ENOSPC) while the host had
            # ~87G free.  Keep the formal cells unchanged; this regression
            # fixture gets 4x the failed capacity and the provision script
            # proves the mounted volume actually has it.
            "size": "32G",
        },
        {
            "kind": "regression",
            "tier": "mini",
            "platform": "windows-refs",
            "runner": "windows-latest",
            "fs": "refs",
            "provision": "windows",
            "size": "8G",
        },
    ),
}
SHARD_SCHEMA = "ferun.experiment.shard/v1"


def parse_seed_budget(value: Any) -> Tuple[int, ...]:
    """Parse a dispatch seed list safely and reject ambiguous budgets.

    The workflow passes a comma/whitespace-separated string; tests may pass a
    sequence of ints.  Booleans are rejected explicitly because ``bool`` is an
    ``int`` subclass in Python.
    """
    if value is None:
        return ()
    if isinstance(value, bool):
        raise ExperimentError(f"seed {value!r} is not an integer")
    if isinstance(value, int):
        tokens: List[Any] = [value]
    elif isinstance(value, str):
        tokens = [token for token in re.split(r"[,\s]+", value.strip()) if token]
    elif isinstance(value, (list, tuple)):
        tokens = list(value)
    else:
        raise ExperimentError("seeds must be a comma-separated string or a list")
    seeds: List[int] = []
    for token in tokens:
        if isinstance(token, bool):
            raise ExperimentError(f"seed {token!r} is not an integer")
        if isinstance(token, int):
            number = token
        elif isinstance(token, str):
            text = token.strip()
            if not re.fullmatch(r"[+-]?[0-9]+", text):
                raise ExperimentError(f"seed {token!r} is not an integer")
            number = int(text, 10)
        else:
            raise ExperimentError(f"seed {token!r} is not an integer")
        if number < 0 or number > MAX_BASE_SEED:
            raise ExperimentError(
                f"seed {number} must be between 0 and {MAX_BASE_SEED}"
            )
        seeds.append(number)
    if len(set(seeds)) != len(seeds):
        raise ExperimentError(f"duplicate seed in budget {seeds}")
    return tuple(seeds)


def _coerce_iterations(value: Any) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, bool):
        raise ExperimentError(f"iterations {value!r} is not an integer")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if not re.fullmatch(r"[+]?[0-9]+", text):
            raise ExperimentError(f"iterations {value!r} is not an integer")
        number = int(text, 10)
    else:
        raise ExperimentError(f"iterations {value!r} is not an integer")
    if number not in FULL_TIER_ITERATIONS:
        raise ExperimentError(
            f"iterations must be one of {FULL_TIER_ITERATIONS}, got {number}"
        )
    return number


def expected_shards(
    profile: str,
    *,
    seeds: Any = None,
    iterations: Any = None,
) -> Tuple[dict, ...]:
    """Build the exact one-shard-per-(platform, seed) budget.

    * formal: Intel APFS and Linux XFS at ``base``, ``base + 1`` and
      ``base + 2`` for the full tier; one base seed for the mini cells.
    * regression: one seed for the three short platforms.

    ``iterations`` only overrides the full tier; mini cells stay at 20 steps.
    ``repeats`` is always 1: the three full seeds are distinct schedules, not
    three vacuous repeats of the same value.
    """
    if profile not in MATRIX_CELLS:
        raise ExperimentError(f"unknown expected profile {profile!r}")

    if profile == "formal":
        seed_values = parse_seed_budget(seeds) if seeds not in (None, "") else DEFAULT_FORMAL_SEEDS
        if len(seed_values) == 1:
            base = seed_values[0]
            if base > MAX_BASE_SEED - 2:
                raise ExperimentError(
                    f"base seed {base} leaves no room for base + 1 and base + 2"
                )
            seed_values = (base, base + 1, base + 2)
        elif len(seed_values) != 3:
            raise ExperimentError(
                "formal dispatch needs either one base seed or exactly three "
                f"distinct seeds; got {seed_values}"
            )
        elif seed_values != tuple(sorted(seed_values)):
            raise ExperimentError(
                "an explicit three-seed formal budget must be ascending "
                f"(base, base + 1, base + 2); got {seed_values}"
            )
        full_iterations = _coerce_iterations(iterations)
        if full_iterations is None:
            full_iterations = 60
    else:
        seed_values = (
            parse_seed_budget(seeds) if seeds not in (None, "") else DEFAULT_REGRESSION_SEEDS
        )
        if len(seed_values) != 1:
            raise ExperimentError(
                "regression/PR runs need exactly one seed; "
                f"got {seed_values}"
            )
        requested = _coerce_iterations(iterations)
        if requested is not None and requested != MINI_ITERATIONS:
            raise ExperimentError(
                "regression/PR runs are fixed at 20 steps"
            )
        full_iterations = MINI_ITERATIONS

    seeds_sorted = tuple(sorted(seed_values))
    specs: List[dict] = []
    for cell in MATRIX_CELLS[profile]:
        if cell["tier"] == "full":
            cell_seeds = seeds_sorted
            cell_iterations = full_iterations
        else:
            cell_seeds = (seeds_sorted[0],)
            cell_iterations = MINI_ITERATIONS
        for seed in cell_seeds:
            spec = dict(cell)
            spec["seed"] = seed
            spec["iterations"] = cell_iterations
            spec["repeats"] = 1
            specs.append(spec)
    return tuple(specs)


EXPECTED_PROFILES = {
    "formal": expected_shards("formal"),
    "regression": expected_shards("regression"),
}


def _parse_switch(value: Any, *, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if not text:
        return default
    if text in ("true", "1", "yes", "on"):
        return True
    if text in ("false", "0", "no", "off"):
        return False
    raise ExperimentError(f"expected a boolean switch, got {value!r}")


def _placeholder_cell(kind: str) -> dict:
    """A skipped matrix row so the inactive profile is never an empty matrix."""
    return {
        "kind": kind,
        "tier": "placeholder",
        "platform": "none",
        "runner": "ubuntu-latest",
        "fs": "none",
        "provision": "none",
        "size": "1G",
        "seed": 0,
        "iterations": MINI_ITERATIONS,
        "repeats": 1,
    }


def cmd_matrix(args: argparse.Namespace) -> int:
    profile = str(args.profile)
    base_seed = args.base_seed if args.base_seed not in (None, "") else str(DEFAULT_BASE_SEED)
    seed_budget = args.seeds if args.seeds not in (None, "") else base_seed
    if profile == "formal":
        specs = expected_shards(
            profile, seeds=seed_budget, iterations=args.iterations
        )
    else:
        specs = expected_shards(profile, seeds=seed_budget)
    seeds = sorted({int(spec["seed"]) for spec in specs})
    base_seed_value = seeds[0]
    full_steps = (
        next(
            int(spec["iterations"])
            for spec in specs
            if spec["tier"] == "full"
        )
        if profile == "formal"
        else MINI_ITERATIONS
    )
    xcode_smoke = _parse_switch(args.xcode_smoke, default=True)
    if profile != "formal":
        xcode_smoke = False
    experiment_specs = [spec for spec in specs if spec["kind"] == "experiment"]
    regression_specs = [spec for spec in specs if spec["kind"] == "regression"]
    experiment = {
        "include": experiment_specs or [_placeholder_cell("experiment")]
    }
    regression = {
        "include": regression_specs or [_placeholder_cell("regression")]
    }
    payload = {
        "profile": profile,
        "base_seed": base_seed_value,
        "seeds": seeds,
        "full_steps": full_steps,
        "experiment": experiment,
        "regression": regression,
        "xcode_smoke": xcode_smoke,
    }
    if args.out:
        write_json(args.out, payload)
    if args.github_output:
        values = {
            "profile": profile,
            "base_seed": str(base_seed_value),
            "seeds": ",".join(str(seed) for seed in seeds),
            "full_steps": str(full_steps),
            "experiment_matrix": json.dumps(experiment, separators=(",", ":"), sort_keys=True),
            "regression_matrix": json.dumps(regression, separators=(",", ":"), sort_keys=True),
            "xcode_smoke": "true" if xcode_smoke else "false",
        }
        with open(args.github_output, "a", encoding="utf-8") as handle:
            for key in sorted(values):
                handle.write(f"{key}={values[key]}\n")
    _print_json(payload)
    return 0


def _shard_key(spec: dict) -> str:
    return f"{spec['kind']}:{spec['platform']}:{spec['fs']}:{spec['seed']}"


def _artifact_prefix(spec: dict) -> str:
    if spec["kind"] == "experiment":
        return f"ferun-experiment-{spec['platform']}-{spec['fs']}-{spec['seed']}-"
    return f"ferun-regression-{spec['platform']}-{spec['fs']}-{spec['seed']}-"


def _artifact_name_matches(artifact: Path, spec: dict) -> bool:
    prefix = _artifact_prefix(spec)
    if not artifact.name.startswith(prefix):
        return False
    suffix = artifact.name[len(prefix):]
    return suffix.isdigit()


def _evidence_file(artifact: Path, name: str) -> Tuple[Optional[Path], List[Path]]:
    candidates = [
        artifact / name,
        artifact / "ferun-evidence" / name,
    ]
    existing = [path for path in candidates if path.is_file()]
    if len(existing) == 1:
        return existing[0], []
    if len(existing) > 1:
        return None, existing
    return None, []




def _read_evidence_json(path: Path) -> Tuple[Any, Optional[str]]:
    try:
        return read_json(path), None
    except (OSError, ValueError) as err:
        return None, str(err)


def _is_sha256(value: Any) -> bool:
    return isinstance(value, str) and SHA256_HEX.fullmatch(value) is not None


def _is_real_int(value: Any) -> bool:
    """Reject JSON booleans where the contract requires an integer.

    Python's ``bool`` is an ``int`` subclass, so ``True == 1`` silently accepts
    a boolean ``repeats``/``repeat`` field.  Every numeric field that affects
    shard identity or acceptance goes through this predicate.
    """

    return isinstance(value, int) and not isinstance(value, bool)


def _fatal_regressions(regressions: Any) -> List[Any]:
    """Return fatal metric entries from a regression list.

    Non-list and non-object entries are rejected by the callers; this helper
    only classifies well-formed entries so a fatal audit_uncertain or identity
    regression cannot hide at either the summary or paired-comparison level.
    """

    if not isinstance(regressions, list):
        return []
    return [
        regression
        for regression in regressions
        if isinstance(regression, dict)
        and str(regression.get("metric", "")).startswith(FATAL_REGRESSION_METRICS)
    ]


def _validate_summary(summary: Any, spec: dict) -> Tuple[str, List[str]]:
    issues: List[str] = []
    if not isinstance(summary, dict):
        return "failed", ["shard summary is not a JSON object"]
    if summary.get("schema") != EXPERIMENT_SCHEMA:
        issues.append(
            f"{spec['platform']}: unexpected summary schema {summary.get('schema')!r}"
        )
    summary_seed = summary.get("seed")
    if not isinstance(summary_seed, int) or isinstance(summary_seed, bool):
        issues.append(f"{spec['platform']}: summary lacks an integer seed")
    elif summary_seed != spec["seed"]:
        issues.append(
            f"{spec['platform']}: summary seed {summary_seed} != expected "
            f"{spec['seed']} for this artifact"
        )
    if summary.get("mode") != "formal":
        issues.append(
            f"{spec['platform']}: summary mode {summary.get('mode')!r} is not 'formal'"
        )
    summary_iterations = summary.get("iterations")
    if not _is_real_int(summary_iterations):
        issues.append(
            f"{spec['platform']}: iterations {summary_iterations!r} is not an integer"
        )
    elif summary_iterations != spec["iterations"]:
        issues.append(
            f"{spec['platform']}: iterations {summary_iterations!r} "
            f"!= expected {spec['iterations']}"
        )
    summary_repeats = summary.get("repeats")
    if not _is_real_int(summary_repeats):
        issues.append(
            f"{spec['platform']}: repeats {summary_repeats!r} is not an integer"
        )
    elif summary_repeats != spec["repeats"]:
        issues.append(
            f"{spec['platform']}: repeats {summary_repeats!r} "
            f"!= expected {spec['repeats']}"
        )
    status = str(summary.get("status"))
    # A Windows summary is never a valid pass: the Task 1 v0.1 trial CLI
    # intentionally refuses gc/dedupe --apply on Windows until audited-handle
    # privacy exists. Evidence must arrive as an explicit blocker instead.
    if spec["platform"] == "windows-refs":
        return "failed", issues + [
            f"{spec['platform']}: Windows --apply is blocked; "
            "a pass summary is not valid evidence"
        ]
    if status not in ("ok", "failed", "uncertain", "incomplete", "blocked"):
        return "failed", issues + [f"{spec['platform']}: unknown summary status {status!r}"]
    if status == "blocked":
        blockers = summary.get("hosted_blockers") or summary.get("blockers")
        if not isinstance(blockers, list) or not blockers:
            issues.append(f"{spec['platform']}: blocked summary lacks an explicit reason")
            return "failed", issues
        return ("failed" if issues else "blocked"), issues
    if status != "ok":
        return status, issues

    schedule_hash = summary.get("schedule_sha256")
    if not _is_sha256(schedule_hash):
        issues.append(
            f"{spec['platform']}: summary lacks a valid 64-digit hexadecimal "
            "schedule_sha256"
        )

    arms = summary.get("arms")
    expected_arms = {
        (arm, repeat)
        for repeat in range(spec["repeats"])
        for arm in ("a", "b")
    }
    seen_arms = set()
    if not isinstance(arms, list):
        issues.append(f"{spec['platform']}: ok summary has no arm result list")
    else:
        if len(arms) != len(expected_arms):
            issues.append(
                f"{spec['platform']}: expected {len(expected_arms)} arm results "
                f"for {spec['repeats']} repeat(s), found {len(arms)}"
            )
        for arm in arms:
            if not isinstance(arm, dict):
                issues.append(f"{spec['platform']}: arm result is not an object")
                continue
            arm_name = arm.get("arm")
            repeat = arm.get("repeat")
            if arm_name not in ("a", "b"):
                issues.append(
                    f"{spec['platform']}: arm name {arm_name!r} is not 'a' or 'b'"
                )
            if (
                not isinstance(repeat, int)
                or isinstance(repeat, bool)
                or not 0 <= repeat < spec["repeats"]
            ):
                issues.append(
                    f"{spec['platform']}: arm {arm_name!r} has invalid repeat "
                    f"{repeat!r}"
                )
            else:
                key = (arm_name, repeat)
                if key in seen_arms:
                    issues.append(
                        f"{spec['platform']}: duplicate arm/repeat identity {key}"
                    )
                seen_arms.add(key)
            if arm.get("status") != "ok":
                issues.append(
                    f"{spec['platform']}: arm {arm_name!r} "
                    f"status {arm.get('status')!r} is not ok"
                )
        if seen_arms != expected_arms:
            issues.append(
                f"{spec['platform']}: arm identities {sorted(seen_arms)} do not "
                f"match expected {sorted(expected_arms)}"
            )

    pairs = summary.get("pairs")
    if not isinstance(pairs, list) or len(pairs) != spec["repeats"]:
        issues.append(
            f"{spec['platform']}: expected {spec['repeats']} paired comparison(s), "
            f"found {len(pairs) if isinstance(pairs, list) else 'none'}"
        )
    else:
        repeat_indices = set()
        for index, pair in enumerate(pairs):
            if not isinstance(pair, dict):
                issues.append(f"{spec['platform']}: paired comparison is not an object")
                continue
            repeat = pair.get("repeat")
            if not _is_real_int(repeat):
                issues.append(
                    f"{spec['platform']}: paired comparison repeat {repeat!r} "
                    "is not an integer"
                )
            else:
                if repeat != index:
                    issues.append(
                        f"{spec['platform']}: paired comparison repeat {repeat!r} "
                        f"!= expected {index}"
                    )
                repeat_indices.add(repeat)
            # Fatal evidence must be absent at both levels.  The summary
            # builder flattens pair regressions into ``summary.regressions``,
            # but accepting only the flattened copy lets a forged summary
            # tuck audit_uncertain exclusively inside a pair.  Reject every
            # pair-level fatal regression, uncertainty, and blocked cell here
            # as well as at the summary level below.
            pair_regressions = pair.get("regressions")
            if pair_regressions is not None:
                if not isinstance(pair_regressions, list):
                    issues.append(
                        f"{spec['platform']}: paired comparison {repeat!r} "
                        "regressions are not a list"
                    )
                else:
                    pair_fatal = _fatal_regressions(pair_regressions)
                    invalid_pair_regressions = [
                        regression
                        for regression in pair_regressions
                        if not isinstance(regression, dict)
                    ]
                    if invalid_pair_regressions:
                        issues.append(
                            f"{spec['platform']}: paired comparison {repeat!r} has "
                            "a non-object regression entry"
                        )
                    if pair_fatal:
                        issues.append(
                            f"{spec['platform']}: paired comparison {repeat!r} lists "
                            f"{len(pair_fatal)} fatal identity/outcome regression(s)"
                        )
            pair_uncertain = pair.get("uncertain")
            if pair_uncertain is not None:
                if not isinstance(pair_uncertain, list):
                    issues.append(
                        f"{spec['platform']}: paired comparison {repeat!r} uncertain "
                        "evidence is not a list"
                    )
                elif pair_uncertain:
                    issues.append(
                        f"{spec['platform']}: paired comparison {repeat!r} lists "
                        f"{len(pair_uncertain)} uncertain record(s)"
                    )
            pair_blocked = pair.get("blocked_cells")
            if pair_blocked is not None:
                if not isinstance(pair_blocked, list):
                    issues.append(
                        f"{spec['platform']}: paired comparison {repeat!r} blocked "
                        "cells are not a list"
                    )
                elif pair_blocked:
                    issues.append(
                        f"{spec['platform']}: paired comparison {repeat!r} lists "
                        "blocked mutation cell(s)"
                    )
            if pair.get("available") is not True:
                issues.append(
                    f"{spec['platform']}: paired comparison {repeat!r} is unavailable"
                )
                continue
            a = pair.get("a")
            b = pair.get("b")
            if not isinstance(a, dict) or not isinstance(b, dict):
                issues.append(
                    f"{spec['platform']}: paired comparison {repeat!r} lacks both "
                    "arm identities"
                )
                continue
            if a.get("arm") != "a" or b.get("arm") != "b":
                issues.append(
                    f"{spec['platform']}: paired comparison {repeat!r} arms are "
                    f"{a.get('arm')!r}/{b.get('arm')!r}, not 'a'/'b'"
                )
            a_repeat = a.get("repeat")
            b_repeat = b.get("repeat")
            if not _is_real_int(a_repeat) or not _is_real_int(b_repeat):
                issues.append(
                    f"{spec['platform']}: paired comparison {repeat!r} arm repeat "
                    f"indices {a_repeat!r}/{b_repeat!r} are not integers"
                )
            elif a_repeat != repeat or b_repeat != repeat:
                issues.append(
                    f"{spec['platform']}: paired comparison {repeat!r} arm repeat "
                    "indices do not match the pair"
                )
            a_steps = a.get("step_count")
            b_steps = b.get("step_count")
            if not _is_real_int(a_steps) or not _is_real_int(b_steps):
                issues.append(
                    f"{spec['platform']}: paired step count {a_steps!r}/{b_steps!r} "
                    "is not an integer"
                )
            elif a_steps != spec["iterations"] or b_steps != spec["iterations"]:
                issues.append(
                    f"{spec['platform']}: paired step count {a_steps!r}/{b_steps!r} "
                    f"!= expected {spec['iterations']}"
                )
            a_series = a.get("command_series_sha256")
            b_series = b.get("command_series_sha256")
            if not _is_sha256(a_series) or not _is_sha256(b_series):
                issues.append(
                    f"{spec['platform']}: paired command series identity is not a "
                    "valid 64-digit hexadecimal SHA-256"
                )
            elif a_series != b_series:
                issues.append(
                    f"{spec['platform']}: paired command series identity differs "
                    "between the A and B arms"
                )
            pair_schedule = pair.get("schedule_sha256")
            a_schedule = a.get("schedule_sha256")
            b_schedule = b.get("schedule_sha256")
            if a_schedule is not None or b_schedule is not None:
                if (
                    not _is_sha256(a_schedule)
                    or not _is_sha256(b_schedule)
                    or a_schedule != b_schedule
                ):
                    issues.append(
                        f"{spec['platform']}: arm schedule identities "
                        f"{a_schedule!r}/{b_schedule!r} are missing, invalid, or "
                        "different"
                    )
                elif pair_schedule is not None and pair_schedule != a_schedule:
                    issues.append(
                        f"{spec['platform']}: pair schedule identity "
                        f"{pair_schedule!r} != arm identity {a_schedule!r}"
                    )
                elif pair_schedule is None:
                    pair_schedule = a_schedule
            # The summary-level schedule_sha256 is the core worker's existing
            # identity contract for the one schedule both arms replayed in this
            # shard. Pair/arm identities are optional additions; whenever the
            # core worker exposes them they must be valid and equal to the
            # summary. This keeps strict validation without requiring a core
            # file edit that is outside this workflow worker's scope.
            pair_schedule = pair_schedule or schedule_hash
            if not _is_sha256(pair_schedule):
                issues.append(
                    f"{spec['platform']}: pair schedule identity {pair_schedule!r} "
                    "is not a valid 64-digit hexadecimal SHA-256"
                )
            elif pair_schedule != schedule_hash:
                issues.append(
                    f"{spec['platform']}: pair schedule identity {pair_schedule!r} "
                    f"!= summary {schedule_hash!r}"
                )
        if repeat_indices != set(range(spec["repeats"])):
            issues.append(
                f"{spec['platform']}: paired repeat indices {sorted(repeat_indices)} "
                f"do not match expected 0..{spec['repeats'] - 1}"
            )

    summary_regressions = summary.get("regressions")
    if summary_regressions is not None:
        if not isinstance(summary_regressions, list):
            issues.append(
                f"{spec['platform']}: report regressions is not a list"
            )
        else:
            invalid_regressions = [
                regression
                for regression in summary_regressions
                if not isinstance(regression, dict)
            ]
            if invalid_regressions:
                issues.append(
                    f"{spec['platform']}: report has a non-object regression entry"
                )
            fatal = _fatal_regressions(summary_regressions)
            if fatal:
                issues.append(
                    f"{spec['platform']}: report lists {len(fatal)} fatal "
                    "identity/outcome regression(s)"
                )
    summary_uncertain = summary.get("uncertain")
    if summary_uncertain is not None:
        if not isinstance(summary_uncertain, list):
            issues.append(
                f"{spec['platform']}: report uncertain is not a list"
            )
        elif summary_uncertain:
            issues.append(
                f"{spec['platform']}: report lists {len(summary_uncertain)} uncertain record(s)"
            )
    summary_blocked = summary.get("blocked_cells")
    if summary_blocked is not None:
        if not isinstance(summary_blocked, list):
            issues.append(
                f"{spec['platform']}: report blocked_cells is not a list"
            )
        elif summary_blocked:
            issues.append(f"{spec['platform']}: report lists blocked mutation cell(s)")
    if summary.get("dedupe_only_ok") is not True:
        issues.append(f"{spec['platform']}: dedupe-only zero-rebuild evidence is not ok")
    return ("failed" if issues else "ok"), issues


def _validate_blocker(
    blocker: Any, spec: dict
) -> Tuple[str, List[str], str, bool]:
    """Validate an explicit shard blocker.

    A blocker is not a general escape hatch.  Only the Windows ReFS shard has
    an approved expected refusal, and that refusal must carry the exact native
    status/reason/no-side-effect evidence plus an explicitly NOT RUN paired
    experiment.  Every other platform must provide a validated summary.
    """

    issues: List[str] = []
    if not isinstance(blocker, dict):
        return "failed", ["shard blocker is not a JSON object"], "", False
    checks = {
        "schema": SHARD_SCHEMA,
        "kind": spec["kind"],
        "platform": spec["platform"],
        "fs": spec["fs"],
        "status": "blocked",
    }
    for field, expected in checks.items():
        if blocker.get(field) != expected:
            issues.append(
                f"{spec['platform']}: blocker {field} {blocker.get(field)!r} "
                f"!= expected {expected!r}"
            )
    for field in ("iterations", "repeats"):
        value = blocker.get(field)
        if not _is_real_int(value):
            issues.append(
                f"{spec['platform']}: blocker {field} {value!r} is not an integer"
            )
        elif value != spec[field]:
            issues.append(
                f"{spec['platform']}: blocker {field} {value!r} "
                f"!= expected {spec[field]!r}"
            )
    blocker_seed = blocker.get("seed")
    if not _is_real_int(blocker_seed):
        issues.append(f"{spec['platform']}: blocker lacks an integer seed")
    elif blocker_seed != spec["seed"]:
        issues.append(
            f"{spec['platform']}: blocker seed {blocker_seed} != expected "
            f"{spec['seed']} for this artifact"
        )
    reason = blocker.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        issues.append(f"{spec['platform']}: blocker lacks a non-empty reason")
        reason = ""
    build_outcome = blocker.get("build_outcome")
    if build_outcome != "success":
        issues.append(
            f"{spec['platform']}: blocker build_outcome is {build_outcome!r}, "
            "not a successfully built blocked state"
        )
    expected_refusal = False
    if spec["platform"] == "windows-refs":
        expected_refusal = True
        if reason != WINDOWS_BLOCKED_REASON:
            issues.append(
                f"{spec['platform']}: blocker reason is not the exact Windows "
                "NOT RUN expected-refusal reason"
            )
        issues.extend(
            validate_native_refusal_evidence(
                blocker.get("native_refusal"),
                blocker.get("paired_space_experiment"),
            )
        )
    else:
        issues.append(
            f"{spec['platform']}: only the Windows ReFS expected refusal may be "
            "an explicit blocker"
        )
    if issues:
        return "failed", issues, "", False
    return "blocked", [], reason, expected_refusal


def merge_artifact_shards(
    source: Path,
    profile: str,
    *,
    seeds: Any = None,
    iterations: Any = None,
) -> Tuple[dict, int]:
    expected = [dict(spec) for spec in expected_shards(
        profile, seeds=seeds, iterations=iterations
    )]
    expected_by_key = {_shard_key(spec): spec for spec in expected}
    expected_seeds = sorted({int(spec["seed"]) for spec in expected})
    shards: List[dict] = []
    matched: Dict[str, dict] = {}
    missing: List[str] = []
    duplicates: List[str] = []
    unexpected: List[str] = []
    issues: List[str] = []
    blocked: List[dict] = []
    runs: List[dict] = []
    observed_seeds: List[int] = []

    artifact_dirs = sorted(p for p in source.iterdir() if p.is_dir()) if source.is_dir() else []
    for artifact in artifact_dirs:
        spec = next(
            (
                candidate
                for candidate in expected
                if _artifact_name_matches(artifact, candidate)
            ),
            None,
        )
        if spec is None:
            if artifact.name.startswith(("ferun-experiment-", "ferun-regression-")):
                unexpected.append(artifact.name)
            continue
        key = _shard_key(spec)
        if key in matched:
            duplicates.append(key)
            issues.append(
                f"{spec['platform']}: more than one artifact matches the expected shard"
            )
            continue
        matched[key] = spec

        summary_path, summary_duplicates = _evidence_file(artifact, "summary.json")
        blocker_path, blocker_duplicates = _evidence_file(artifact, "shard.json")
        if summary_duplicates or blocker_duplicates:
            duplicates.append(key)
            issues.append(
                f"{spec['platform']}: multiple summary/blocker files at the artifact root"
            )
            continue
        if summary_path and blocker_path:
            duplicates.append(key)
            issues.append(
                f"{spec['platform']}: artifact contains both a summary and a blocker"
            )
            continue

        entry: Dict[str, Any] = {
            "platform": spec["platform"],
            "fs": spec["fs"],
            "kind": spec["kind"],
            "seed": spec["seed"],
            "iterations": spec["iterations"],
            "repeats": spec["repeats"],
            "schedule_sha256": None,
            "artifact": artifact.name,
            "status": "incomplete",
            "expected_refusal": False,
            "issues": [],
        }
        if summary_path:
            summary, read_error = _read_evidence_json(summary_path)
            if read_error is not None:
                status = "failed"
                summary_issues = [
                    f"{spec['platform']}: unreadable summary.json: {read_error}"
                ]
            else:
                status, summary_issues = _validate_summary(summary, spec)
            entry["status"] = status
            entry["issues"] = summary_issues
            issues.extend(summary_issues)
            if isinstance(summary, dict):
                entry["seed"] = summary.get("seed")
                entry["schedule_sha256"] = summary.get("schedule_sha256")
                entry["summary"] = summary
                runs.append(summary)
                if _is_real_int(summary.get("seed")):
                    observed_seeds.append(int(summary["seed"]))
                if status == "blocked":
                    blockers = (
                        summary.get("hosted_blockers")
                        or summary.get("blockers")
                        or []
                    )
                    blocked.append(
                        {
                            "platform": spec["platform"],
                            "fs": spec["fs"],
                            "reason": "; ".join(str(item) for item in blockers)
                            or "summary reported a blocked state",
                            "artifact": artifact.name,
                        }
                    )
        elif blocker_path:
            blocker, read_error = _read_evidence_json(blocker_path)
            if read_error is not None:
                status = "failed"
                blocker_issues = [
                    f"{spec['platform']}: unreadable shard.json: {read_error}"
                ]
                reason = ""
                expected_refusal = False
            else:
                status, blocker_issues, reason, expected_refusal = _validate_blocker(
                    blocker, spec
                )
            entry["status"] = status
            entry["issues"] = blocker_issues
            entry["expected_refusal"] = expected_refusal
            issues.extend(blocker_issues)
            if isinstance(blocker, dict):
                entry["seed"] = blocker.get("seed")
                entry["blocker"] = blocker
                if _is_real_int(blocker.get("seed")):
                    observed_seeds.append(int(blocker["seed"]))
            if status == "blocked":
                blocked.append(
                    {
                        "platform": spec["platform"],
                        "fs": spec["fs"],
                        "reason": reason,
                        "artifact": artifact.name,
                    }
                )
        else:
            entry["issues"] = [
                f"{spec['platform']}: artifact has no summary.json or shard.json"
            ]
            issues.extend(entry["issues"])
        shards.append(entry)

    seen_keys = set()
    for artifact_dir in artifact_dirs:
        matched_spec = next(
            (spec for spec in expected if _artifact_name_matches(artifact_dir, spec)),
            None,
        )
        if matched_spec is not None:
            seen_keys.add(_shard_key(matched_spec))
    for key in expected_by_key:
        if key not in matched or key not in seen_keys:
            missing.append(key)

    if set(observed_seeds) - set(expected_seeds):
        issues.append(
            f"expected shards ran with unexpected seed(s) {sorted(set(observed_seeds))}; "
            f"this budget allows {expected_seeds}"
        )
    # Missing (platform, seed) artifacts are reported through ``missing`` and
    # keep the aggregate ``incomplete``; there is no separate seed-summary
    # check that could turn a missing shard into a hard failure.

    shard_statuses = [shard["status"] for shard in shards]
    if issues or duplicates or unexpected or "failed" in shard_statuses:
        status = "failed"
    elif missing or "incomplete" in shard_statuses:
        status = "incomplete"
    elif "uncertain" in shard_statuses:
        status = "uncertain"
    elif "blocked" in shard_statuses:
        status = "blocked"
    else:
        status = "ok"

    merged = {
        "schema": EXPERIMENT_SCHEMA,
        "generated_at": utc_now_iso(),
        "generated_unix_ms": now_unix_ms(),
        "profile": profile,
        "status": status,
        "expected": expected,
        "shards": shards,
        "missing": missing,
        "duplicates": duplicates,
        "unexpected": unexpected,
        "issues": issues,
        "blocked": blocked,
        "seeds": sorted(set(observed_seeds)),
        "expected_seeds": expected_seeds,
        "expected_steps": (
            int(next(spec["iterations"] for spec in expected if spec["tier"] == "full"))
            if any(spec["tier"] == "full" for spec in expected)
            else MINI_ITERATIONS
        ),
        "runs": runs,
        "run_count": len(runs),
    }
    if status == "ok":
        exit_code = 0
    elif status == "failed":
        exit_code = 1
    elif status == "blocked":
        # The PR regression has exactly one approved expected refusal: the
        # Windows ReFS shard proves the native --apply refusal and explicitly
        # does not run the paired space experiment.  Accepting that assertion
        # keeps the short regression meaningful without claiming a Windows
        # pass.  Formal dispatch stays strict (exit 2) because the paired
        # experiment is not run and no formal acceptance can be claimed.
        expected_only = (
            profile == "regression"
            and bool(shards)
            and all(
                shard["status"] == "ok" or shard.get("expected_refusal")
                for shard in shards
            )
            and any(shard.get("expected_refusal") for shard in shards)
        )
        exit_code = 0 if expected_only else 2
    elif status == "uncertain":
        exit_code = 3
    else:
        exit_code = 4
    return merged, exit_code


def cmd_merge_artifacts(args: argparse.Namespace) -> int:
    source = Path(args.dir).resolve()
    out = Path(args.out).resolve()
    merged, exit_code = merge_artifact_shards(
        source,
        args.expect,
        seeds=args.seeds,
        iterations=args.iterations,
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    write_json(out, merged)
    lines = [
        "# Ferun merged hosted experiment summary",
        "",
        f"- Status: **{merged['status']}**",
        f"- Expected profile: `{merged['profile']}`",
        f"- Expected shards: {len(merged['expected'])}; validated shards: {len(merged['shards'])}",
        f"- Expected seeds: {merged['expected_seeds']}; observed: {merged['seeds']}",
        f"- Full-cell steps: {merged['expected_steps']}",
        f"- Missing: {len(merged['missing'])}; duplicate: {len(merged['duplicates'])}; unexpected: {len(merged['unexpected'])}",
        "",
        "| Shard | FS | Seed | Expected | Status | Artifact |",
        "|---|---|---:|---|---|---|",
    ]
    for shard in merged["shards"]:
        lines.append(
            f"| `{shard['platform']}` | `{shard['fs']}` | {shard.get('seed')} | "
            f"{shard['iterations']}x{shard['repeats']} | **{shard['status']}** | "
            f"`{shard.get('artifact')}` |"
        )
    lines.append("")
    if merged["blocked"]:
        lines.append("## Explicit blockers\n")
        for item in merged["blocked"]:
            lines.append(
                f"- `{item.get('platform')}/{item.get('fs')}`: {item.get('reason')}"
            )
        lines.append("")
    if merged["missing"]:
        lines.append("## Missing expected shards\n")
        for item in merged["missing"]:
            lines.append(f"- `{item}`")
        lines.append("")
    if merged["duplicates"] or merged["unexpected"] or merged["issues"]:
        lines.append("## Rejected or mismatched shard evidence\n")
        for item in merged["duplicates"]:
            lines.append(f"- duplicate shard `{item}`")
        for item in merged["unexpected"]:
            lines.append(f"- unexpected artifact `{item}`")
        for item in merged["issues"]:
            lines.append(f"- {item}")
        lines.append("")
    (out.with_suffix(".md")).write_text("\n".join(lines) + "\n", encoding="utf-8")
    _print_json(
        {
            "status": merged["status"],
            "shards": len(merged["shards"]),
            "missing": merged["missing"],
            "duplicates": merged["duplicates"],
            "out": str(out),
        }
    )
    return exit_code


def cmd_validate_audit(args: argparse.Namespace) -> int:
    from .audit import validate_audit
    from .ferun_cli import read_audit_slice

    records = read_audit_slice(args.file, 0)
    invocation = {
        "command": args.command,
        "apply": True,
        "started_unix_ms": args.start_ms,
        "ended_unix_ms": args.end_ms,
        "exit_code": 0,
        "report": None,
        "report_fresh": True,
    }
    result = validate_audit(records, invocation)
    _print_json(result)
    return 0 if result.get("ok") else 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ferun-experiment",
        description="Ferun hosted A/B experiment harness (provisional contracts).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("spec", help="capture real runner/filesystem/toolchain specs")
    p.add_argument("--root", default=".")
    p.add_argument("--out")
    p.set_defaults(func=cmd_spec)

    p = sub.add_parser(
        "windows-refusal",
        help="verify the native Windows --apply refusal on an inert ReFS fixture",
    )
    p.add_argument("--root", required=True)
    p.add_argument("--ferun-bin", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--kind", choices=("experiment", "regression"), required=True)
    p.add_argument("--platform", default="windows-refs")
    p.add_argument("--fs", default="refs")
    p.add_argument("--seed", type=int, required=True)
    p.add_argument("--iterations", type=int, required=True)
    p.add_argument("--repeats", type=int, required=True)
    p.add_argument("--runner-spec-base")
    p.add_argument("--runner-spec-volume")
    p.set_defaults(func=cmd_windows_refusal)

    p = sub.add_parser("prepare", help="clone pins, warm worktrees, make the initial snapshot")
    p.add_argument("--root", required=True)
    p.add_argument("--pins", default=str(DEFAULT_PINS))
    p.add_argument("--seed", type=int, default=20261203)
    p.add_argument("--iterations", type=int, choices=(20, 60), default=20)
    p.add_argument("--repeats", type=int, default=1)
    p.add_argument("--cargo-bin", default="cargo")
    p.add_argument("--jobs", type=int, default=4)
    p.add_argument("--mode", choices=("formal", "local"), default="local")
    p.add_argument("--allow-missing-updates", action="store_true")
    p.add_argument(
        "--require-cargo-version",
        default=None,
        help="fail unless the effective fixture Cargo and rustc report exactly this version",
    )
    p.add_argument(
        "--require-legacy-initial-locks",
        action="store_true",
        help="fail unless every initial target profile carries only .cargo-lock",
    )
    p.set_defaults(func=cmd_prepare)

    p = sub.add_parser("run-arm", help="run one arm/repeat from a prepared snapshot")
    p.add_argument("--root", required=True)
    p.add_argument("--arm", choices=("a", "b"), required=True)
    p.add_argument("--repeat", type=int, default=0)
    p.add_argument("--ferun-bin")
    p.add_argument("--allow-apply", action="store_true")
    p.add_argument("--order", default="manual")
    p.set_defaults(func=cmd_run_arm)

    p = sub.add_parser("all", help="prepare if needed, run all arms/repeats, write reports")
    p.add_argument("--root", required=True)
    p.add_argument("--pins", default=str(DEFAULT_PINS))
    p.add_argument("--seed", type=int, default=20261203)
    p.add_argument("--iterations", type=int, choices=(20, 60), default=20)
    p.add_argument("--repeats", type=int, default=1)
    p.add_argument("--repeats-override", type=int)
    p.add_argument("--iterations-override", type=int)
    p.add_argument("--cargo-bin", default="cargo")
    p.add_argument("--jobs", type=int, default=4)
    p.add_argument("--mode", choices=("formal", "local"), default="local")
    p.add_argument("--ferun-bin")
    p.add_argument("--allow-apply", action="store_true")
    p.add_argument("--allow-missing-updates", action="store_true")
    p.add_argument(
        "--require-cargo-version",
        default=None,
        help="when preparing, fail unless the effective fixture Cargo/rustc is exactly this version",
    )
    p.add_argument(
        "--require-legacy-initial-locks",
        action="store_true",
        help="when preparing, fail unless every initial target profile carries only .cargo-lock",
    )
    p.set_defaults(func=cmd_all)

    p = sub.add_parser("summarize", help="write summary/artifact/regression reports")
    p.add_argument("--root", required=True)
    p.add_argument("--no-artifact", action="store_true")
    p.set_defaults(func=cmd_summarize)

    p = sub.add_parser("smoke", help="generated temporary-directory end-to-end smoke")
    p.add_argument("--work-dir")
    p.add_argument("--seed", type=int, default=7)
    p.set_defaults(func=cmd_smoke)

    p = sub.add_parser(
        "smoke-sample",
        help="real pinned 10-step paired smoke with a built Ferun binary (hosted only)",
    )
    p.add_argument("--root", required=True)
    p.add_argument("--pins", default=str(DEFAULT_PINS))
    p.add_argument("--seed", type=int, default=20261203)
    p.add_argument("--ferun-bin", required=True)
    p.add_argument("--jobs", type=int, default=4)
    p.add_argument("--allow-apply", action="store_true")
    p.set_defaults(func=cmd_smoke_sample)

    p = sub.add_parser(
        "seed-poison",
        help="run the four disposable seed-poison cases against an explicit built Ferun binary",
        description=(
            "Run the disposable Cargo/Git seed-poison oracle. The caller must "
            "provide an explicit absolute built Ferun executable and a new or "
            "empty absolute disposable --root outside live worktrees. Raw "
            "per-case evidence remains under --root; stdout is a redacted "
            "job summary. No install, apply, publish, or history change occurs."
        ),
    )
    p.add_argument(
        "--ferun-bin",
        required=True,
        help="absolute path to the built Ferun executable",
    )
    p.add_argument(
        "--root",
        "--work-root",
        dest="root",
        required=True,
        help="absolute new/empty disposable directory for this run",
    )
    p.add_argument(
        "--case",
        action="append",
        dest="case",
        choices=CASE_NAMES,
        help="run only this case (repeatable); omitting it runs all four",
    )
    p.add_argument("--cargo", default="cargo")
    p.add_argument("--timeout-s", type=float, default=DEFAULT_SEED_TIMEOUT_S)
    p.set_defaults(func=cmd_seed_poison)

    p = sub.add_parser("dedupe-only", help="apply dedupe only and prove zero rebuilds")
    p.add_argument("--root", required=True)
    p.add_argument("--ferun-bin", required=True)
    p.add_argument("--allow-apply", action="store_true")
    p.set_defaults(func=cmd_dedupe_only)

    p = sub.add_parser("matrix", help="build the validated (platform, seed) matrix for Actions")
    p.add_argument("--profile", choices=("formal", "regression"), required=True)
    p.add_argument("--base-seed")
    p.add_argument("--seeds")
    p.add_argument("--iterations")
    p.add_argument("--xcode-smoke")
    p.add_argument("--out")
    p.add_argument("--github-output")
    p.set_defaults(func=cmd_matrix)

    p = sub.add_parser("merge-artifacts", help="validate and merge one report/blocker per expected matrix shard")
    p.add_argument("--dir", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--expect", choices=("formal", "regression"), required=True)
    p.add_argument(
        "--seeds",
        "--seed",
        dest="seeds",
        help="comma-separated dispatched seeds (base, base+1, base+2 for formal)",
    )
    p.add_argument(
        "--iterations",
        help=f"dispatched full-tier steps ({FULL_TIER_ITERATIONS[0]} or "
        f"{FULL_TIER_ITERATIONS[1]}); mini cells stay at {MINI_ITERATIONS}",
    )
    p.set_defaults(func=cmd_merge_artifacts)

    p = sub.add_parser("validate-audit", help="validate a ferun.audit/v1 JSONL file")
    p.add_argument("--file", required=True)
    p.add_argument("--command", choices=("gc", "dedupe"), required=True)
    p.add_argument("--start-ms", type=int, required=True)
    p.add_argument("--end-ms", type=int, required=True)
    p.set_defaults(func=cmd_validate_audit)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (ExperimentError, FerunError, RuntimeError, OSError) as err:
        print(f"ferun-experiment: {err}", file=sys.stderr)
        return 3
