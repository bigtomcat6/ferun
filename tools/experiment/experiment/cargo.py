"""Cargo command construction, JSON observations, and test-count parsing."""

from __future__ import annotations

import os
import re
import threading
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from .process import ProcessRegistry, ProcessResult, confirmed_interruption, run_process
from .repos import PinSet
from .util import read_jsonl, sha256_file, tail_text, write_json

TEST_RESULT_RE = re.compile(
    r"test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored"
)

# Cargo's fingerprint trace is diagnostic evidence only.  It is enabled for
# the measured A/B commands, written directly to an off-volume stderr file, and
# never parsed into the artifact counts or the command series.
CARGO_FINGERPRINT_FILTER = "cargo::core::compiler::fingerprint=info"
CARGO_FINGERPRINT_ENV = "CARGO_LOG"
ARTIFACT_ROOT_ENV = "FERUN_EXPERIMENT_ARTIFACT_ROOT"


def cargo_fingerprint_staging_root(artifact_root: os.PathLike) -> Path:
    """Existing off-volume artifact staging area for fingerprint logs.

    The bundle directory is replaced when reports are written, so the genuine
    process stderr files live in a sibling staging directory and are copied
    into the bundle afterwards.
    """
    root = Path(artifact_root)
    return root.parent / f"{root.name}-cargo-fingerprint"


def cargo_fingerprint_root(context: Dict[str, Any]) -> tuple[Optional[Path], Optional[str]]:
    """Resolve the off-volume fingerprint staging root without new config.

    ``FERUN_EXPERIMENT_ARTIFACT_ROOT`` is the existing off-volume artifact
    destination.  Its device/containment rules are reused unchanged; when it
    is absent or unsafe, measured stderr stays on the existing logs path and
    the reason is recorded instead of pretending a capture happened.
    """
    raw = os.environ.get(ARTIFACT_ROOT_ENV)
    if not raw:
        return None, (
            "FERUN_EXPERIMENT_ARTIFACT_ROOT is not set; Cargo fingerprint "
            "logging is unavailable off the measured volume"
        )
    staging = cargo_fingerprint_staging_root(raw)
    try:
        # Import lazily: report imports this module for evidence helpers.
        from .report import validate_artifact_destination

        resolved = validate_artifact_destination(staging, context["root"])
    except Exception as err:
        return None, f"off-volume Cargo fingerprint staging is unavailable: {err}"
    return resolved, None

# Environment that must not leak from the user's Cargo configuration into the
# measurement.  External compile caches (sccache, cargo wrapper, a global
# CARGO_TARGET_DIR) are deliberately not used.
SCRUB_ENV = (
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_TARGET_DIR",
    "CARGO_BUILD_TARGET",
    "CARGO_BUILD_TARGET_DIR",
    "CARGO_LOG",
    "SCCACHE_DIR",
    "SCCACHE_SERVER_PORT",
    "SCCACHE_IDLE_TIMEOUT",
    "SCCACHE_LOG",
)


def cargo_env(
    cargo_home: Path,
    *,
    offline: bool,
    jobs: int = 4,
    extra: Optional[Dict[str, str]] = None,
) -> Dict[str, str]:
    env = os.environ.copy()
    for key in SCRUB_ENV:
        env.pop(key, None)
    cargo_home.mkdir(parents=True, exist_ok=True)
    env["CARGO_HOME"] = str(cargo_home)
    env["CARGO_NET_OFFLINE"] = "true" if offline else "false"
    env["CARGO_INCREMENTAL"] = "0"
    env["CARGO_TERM_COLOR"] = "never"
    env["CARGO_TERM_PROGRESS_WHEN"] = "never"
    env["CARGO_NET_RETRY"] = "2"
    env["CARGO_HTTP_TIMEOUT"] = "60"
    env["CARGO_BUILD_JOBS"] = str(max(1, jobs))
    env["NO_COLOR"] = "1"
    env["RUST_BACKTRACE"] = "1"
    if extra:
        env.update({str(k): str(v) for k, v in extra.items()})
    return env


def parse_cargo_json(path: Path) -> Dict[str, Any]:
    """Summarize cargo's JSON message stream without retaining every message."""
    artifacts = 0
    fresh = 0
    compiled = 0
    build_scripts: List[dict] = []
    compilations: List[dict] = []
    errors: List[str] = []
    finished = None
    invalid_artifacts = 0
    for message in read_jsonl(path):
        if not isinstance(message, dict):
            continue
        if "_json_error" in message:
            errors.append(str(message))
            continue
        reason = message.get("reason")
        if reason == "compiler-artifact":
            is_fresh = message.get("fresh")
            if type(is_fresh) is not bool:
                invalid_artifacts += 1
                continue
            artifacts += 1
            if is_fresh:
                fresh += 1
            else:
                compiled += 1
            target = message.get("target") or {}
            compilations.append(
                {
                    "package_id": message.get("package_id"),
                    "name": target.get("name"),
                    "kind": target.get("kind"),
                    "fresh": is_fresh,
                }
            )
        elif reason == "build-script-executed":
            build_scripts.append(
                {
                    "package_id": message.get("package_id"),
                    "out_dir": message.get("out_dir"),
                }
            )
        elif reason == "build-finished":
            finished = {"success": message.get("success")}
            break  # Cargo can stream plain test-harness output after this record.
        elif reason == "compiler-message":
            level = (message.get("message") or {}).get("level")
            if level == "error":
                rendered = (message.get("message") or {}).get("rendered")
                errors.append(str(rendered or message.get("message")))
    return {
        "artifacts": artifacts,
        "fresh_artifacts": fresh,
        "compiled_artifacts": compiled,
        "invalid_artifacts": invalid_artifacts,
        "build_scripts": build_scripts,
        "compilations": compilations,
        "errors": errors[:20],
        "finished": finished,
    }


ARTIFACT_COMMANDS = {"build", "check", "test", "release"}
CARGO_COMMANDS = ARTIFACT_COMMANDS | {"clean_p", "update"}


def cargo_step_invocations(step: dict) -> List[tuple]:
    """Include expected parallel slots even when their process records are missing."""
    kind = step.get("kind")
    result = step.get("result") or {}
    if kind == "clean_parallel":
        plan = step.get("subcommands")
        indices = plan[1]["worktrees"] if plan else [None] * 3
        parallel = result.get("parallel") or []
        return [("clean_p", step.get("worktree"), result.get("clean") or {})] + [
            ("check", indices[i] if i < len(indices) else None,
             parallel[i] or {} if i < len(parallel) else {})
            for i in range(max(len(indices), len(parallel)))
        ]
    return [(kind, step.get("worktree"), result)] if kind in CARGO_COMMANDS else []


def cargo_evidence_problem(command: str, result: dict) -> Optional[str]:
    if command == "update" and result.get("skipped") is True:
        return None
    if type(result.get("exit_code")) is not int or not result.get("argv") or result.get("error"):
        return "missing Cargo process evidence"
    if (command in ("build", "release") and result.get("expected_kill")
            and not result.get("cancelled")
            and confirmed_interruption(result) and result.get("kill_trigger") == "activity"
            and result.get("progress_evidence")):
        return None
    if result["exit_code"] != 0 or result.get("timed_out") or result.get("cancelled"):
        return "Cargo did not complete successfully"
    if command in ARTIFACT_COMMANDS:
        messages = result.get("cargo_messages") or {}
        total, fresh, rebuilt = (messages.get(key) for key in
                                 ("artifacts", "fresh_artifacts", "compiled_artifacts"))
        if (not all(type(n) is int and n >= 0 for n in (total, fresh, rebuilt))
                or total < 1 or total != fresh + rebuilt or messages.get("invalid_artifacts")
                or messages.get("errors")
                or (messages.get("finished") or {}).get("success") is not True):
            return "missing or invalid compiler-artifact observations"
    if command == "test" and (result.get("tests") or {}).get("observable") is not True:
        return "missing test outcome observations"
    return None


def parse_test_counts(stdout: str, stderr: str) -> Dict[str, Any]:
    text = stdout + "\n" + stderr
    passed = failed = ignored = 0
    suites = 0
    for match in TEST_RESULT_RE.finditer(text):
        suites += 1
        passed += int(match.group(2))
        failed += int(match.group(3))
        ignored += int(match.group(4))
    return {
        "suites": suites,
        "passed": passed,
        "failed": failed,
        "ignored": ignored,
        "total": passed + failed + ignored,
        "observable": suites > 0,
    }


def parse_update_output(stdout: str, stderr: str) -> Dict[str, Any]:
    text = stdout + "\n" + stderr
    changes: List[dict] = []
    for line in text.splitlines():
        match = re.match(
            r"\s*(Updating|Downgrading|Adding|Removing)\s+(\S+)\s+v([^\s]+)(?:\s+->\s+v([^\s]+))?",
            line,
        )
        if match:
            changes.append(
                {
                    "action": match.group(1).lower(),
                    "package": match.group(2),
                    "from": match.group(3),
                    "to": match.group(4),
                }
            )
    return {"changes": changes}


class CargoRunner:
    def __init__(
        self,
        pins: PinSet,
        cargo_bin: str,
        cargo_home: Path,
        logs_dir: Path,
        *,
        offline: bool,
        jobs: int = 4,
        registry: Optional[ProcessRegistry] = None,
        fingerprint_root: Optional[os.PathLike] = None,
    ) -> None:
        self.pins = pins
        self.cargo_bin = cargo_bin
        self.cargo_home = cargo_home
        self.logs_dir = logs_dir
        self.offline = offline
        self.jobs = jobs
        self.registry = registry
        self.fingerprint_root = (
            Path(fingerprint_root) if fingerprint_root is not None else None
        )
        self.fingerprint_records: List[dict] = []
        self.env = cargo_env(cargo_home, offline=offline, jobs=jobs)

    def env_for(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        if not extra:
            return dict(self.env)
        merged = dict(self.env)
        merged.update(extra)
        return merged

    def command(self, name: str) -> List[str]:
        args = self.pins.cargo.get(name)
        if not isinstance(args, list):
            raise KeyError(f"pin manifest has no cargo command {name!r}")
        return [self.cargo_bin, *[str(a) for a in args]]

    def run(
        self,
        step_index: int,
        arm: str,
        worktree_index: int,
        command_name: str,
        worktree: Path,
        *,
        message_format: Optional[str] = None,
        timeout_s: float = 1800.0,
        kill_after_ms: Optional[float] = None,
        kill_after_activity_ms: Optional[float] = None,
        activity_paths: Iterable[Path] = (),
        activity_suffixes: Sequence[str] = (),
        activity_name_contains: Sequence[str] = (),
        activity_max_depth: int = 0,
        kill_activity_timeout_s: float = 30.0,
        extra_env: Optional[Dict[str, str]] = None,
        log_label: Optional[str] = None,
        fingerprint: bool = True,
    ) -> Dict[str, Any]:
        argv = self.command(command_name)
        if message_format:
            argv.extend(["--message-format", message_format])
        return self.run_argv(
            step_index,
            arm,
            worktree_index,
            argv,
            worktree,
            timeout_s=timeout_s,
            kill_after_ms=kill_after_ms,
            kill_after_activity_ms=kill_after_activity_ms,
            activity_paths=activity_paths,
            activity_suffixes=activity_suffixes,
            activity_name_contains=activity_name_contains,
            activity_max_depth=activity_max_depth,
            kill_activity_timeout_s=kill_activity_timeout_s,
            extra_env=extra_env,
            log_label=log_label or command_name,
            parse_messages=bool(message_format and message_format.startswith("json")),
            command_name=command_name,
            fingerprint=fingerprint,
        )

    def run_argv(
        self,
        step_index: int,
        arm: str,
        worktree_index: int,
        argv: Sequence[str],
        worktree: Path,
        *,
        timeout_s: float = 1800.0,
        kill_after_ms: Optional[float] = None,
        kill_after_activity_ms: Optional[float] = None,
        activity_paths: Iterable[Path] = (),
        activity_suffixes: Sequence[str] = (),
        activity_name_contains: Sequence[str] = (),
        activity_max_depth: int = 0,
        kill_activity_timeout_s: float = 30.0,
        extra_env: Optional[Dict[str, str]] = None,
        log_label: str = "command",
        parse_messages: bool = False,
        command_name: Optional[str] = None,
        fingerprint: bool = True,
    ) -> Dict[str, Any]:
        argv = [str(a) for a in argv]
        prefix = self.logs_dir / arm / f"step-{step_index:03d}-wt-{worktree_index:02d}-{log_label}"
        prefix.parent.mkdir(parents=True, exist_ok=True)
        stdout_path = prefix.with_suffix(".stdout")
        stderr_path = prefix.with_suffix(".stderr")
        fingerprint_path: Optional[Path] = None
        if self.fingerprint_root is not None and fingerprint:
            fingerprint_path = (
                self.fingerprint_root / arm / f"step-{step_index:03d}-wt-{worktree_index:02d}-{log_label}.stderr"
            )
            fingerprint_path.parent.mkdir(parents=True, exist_ok=True)
        run_env = self.env_for(extra_env)
        if fingerprint_path is not None:
            # Genuine process stderr, written directly to the off-volume
            # artifact staging file.  Cargo's JSON stdout and the metric
            # definition are untouched.
            run_env = dict(run_env)
            run_env[CARGO_FINGERPRINT_ENV] = CARGO_FINGERPRINT_FILTER
        result = run_process(
            argv,
            worktree,
            run_env,
            stdout_path,
            fingerprint_path if fingerprint_path is not None else stderr_path,
            timeout_s=timeout_s,
            kill_after_ms=kill_after_ms,
            kill_after_activity_ms=kill_after_activity_ms,
            activity_paths=activity_paths,
            activity_suffixes=activity_suffixes,
            activity_name_contains=activity_name_contains,
            activity_max_depth=activity_max_depth,
            kill_activity_timeout_s=kill_activity_timeout_s,
            registry=self.registry,
            extra={"command_name": command_name or log_label, "worktree_index": worktree_index,
                   "overlap_role": "cargo"},
        )
        parsed: Dict[str, Any] = {"cargo": result.as_dict()}
        if fingerprint_path is not None:
            record: Dict[str, Any] = {
                "status": "captured",
                "path": str(fingerprint_path),
                "relative": str(fingerprint_path.relative_to(self.fingerprint_root)),
                "filter": CARGO_FINGERPRINT_FILTER,
                "env": CARGO_FINGERPRINT_ENV,
                "arm": arm,
                "step": step_index,
                "worktree": worktree_index,
                "command": command_name or log_label,
                "bytes": None,
                "sha256": None,
                "error": None,
            }
            try:
                info = fingerprint_path.stat()
                record["bytes"] = int(info.st_size)
                record["sha256"] = sha256_file(fingerprint_path)
            except OSError as err:
                record.update(status="unavailable", error=str(err))
            parsed["cargo_fingerprint_log"] = record
            self.fingerprint_records.append(record)
        if parse_messages:
            json_path = prefix.with_suffix(".jsonl")
            try:
                raw = Path(result.stdout_path).read_bytes()
                json_path.write_bytes(raw)
                parsed["cargo_messages"] = parse_cargo_json(json_path)
                parsed["cargo_messages_path"] = str(json_path)
            except OSError as err:
                parsed["cargo_messages_error"] = str(err)
        if command_name == "test":
            parsed["tests"] = parse_test_counts(
                Path(result.stdout_path).read_text("utf-8", "replace"),
                Path(result.stderr_path).read_text("utf-8", "replace"),
            )
        elif command_name == "test_no_run":
            parsed["tests"] = {"observable": False, "reason": "--no-run"}
        else:
            parsed["tests"] = {"observable": False, "reason": "not a test execution"}
        if command_name == "update":
            parsed["update"] = parse_update_output(
                Path(result.stdout_path).read_text("utf-8", "replace"),
                Path(result.stderr_path).read_text("utf-8", "replace"),
            )
        parsed["exit_code"] = result.exit_code
        parsed["duration_ms"] = result.duration_ms
        parsed["process_id"] = result.pid
        parsed["killed"] = result.killed
        parsed["cancelled"] = result.cancelled
        parsed["cancel_requested"] = result.cancel_requested
        parsed["cancel_race"] = result.cancel_race
        parsed["alive_at_kill"] = result.alive_at_kill
        parsed["activity_observed"] = result.activity_observed
        parsed["kill_trigger"] = result.kill_trigger
        parsed["progress_evidence"] = result.progress_evidence
        parsed["termination"] = result.termination
        parsed["timed_out"] = result.timed_out
        parsed["argv"] = argv
        parsed["worktree"] = str(worktree)
        return parsed

    def run_parallel(
        self,
        step_index: int,
        arm: str,
        worktree_indices: Sequence[int],
        worktrees: Sequence[Path],
        command_name: str,
        *,
        message_format: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        results: List[Optional[Dict[str, Any]]] = [None] * len(worktrees)
        errors: List[str] = []

        def one(slot: int, index: int, path: Path) -> None:
            try:
                results[slot] = self.run(
                    step_index,
                    arm,
                    index,
                    command_name,
                    path,
                    message_format=message_format,
                    log_label=f"parallel-{slot}-{command_name}",
                )
            except Exception as err:  # pragma: no cover - defensive
                errors.append(f"worktree {index}: {err}")
                results[slot] = {
                    "exit_code": None,
                    "error": str(err),
                    "worktree": str(path),
                }

        threads = [
            threading.Thread(target=one, args=(slot, index, path), daemon=True)
            for slot, (index, path) in enumerate(zip(worktree_indices, worktrees))
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        return [r for r in results if r is not None]

    def fetch(self, worktree: Path, log_path: Path) -> ProcessResult:
        argv = [self.cargo_bin, "fetch", "--locked"]
        return run_process(
            argv,
            worktree,
            self.env,
            log_path.with_suffix(".stdout"),
            log_path.with_suffix(".stderr"),
            timeout_s=1800.0,
        )

    def warm(
        self,
        worktrees: Sequence[Path],
        out_dir: Path,
    ) -> List[Dict[str, Any]]:
        out_dir.mkdir(parents=True, exist_ok=True)
        results: List[Dict[str, Any]] = []
        for index, worktree in enumerate(worktrees):
            for command_name in ("build", "test_no_run", "clippy"):
                result = self.run(
                    0,
                    "prepare",
                    index,
                    command_name,
                    worktree,
                    message_format="json-render-diagnostics"
                    if command_name in ("build", "test_no_run")
                    else None,
                    timeout_s=3600.0,
                    log_label=f"warm-{command_name}",
                )
                result["warm_command"] = command_name
                results.append(result)
                write_json(
                    out_dir / f"wt-{index:02d}-{command_name}.json",
                    result,
                )
                if result.get("exit_code") != 0:
                    raise RuntimeError(
                        f"initial warm {command_name} failed in {worktree}: "
                        f"{tail_text(result.get('cargo', {}).get('stderr_path', ''), 2000)}"
                    )
        return results

    def build_json(self, step_index: int, arm: str, worktree_index: int, worktree: Path) -> Dict[str, Any]:
        result = self.run(
            step_index,
            arm,
            worktree_index,
            "build",
            worktree,
            message_format="json-render-diagnostics",
            timeout_s=3600.0,
            log_label="fresh-json",
        )
        messages = result.get("cargo_messages") or {}
        result["zero_rebuild"] = {
            "compiled_artifacts": messages.get("compiled_artifacts"),
            "fresh_artifacts": messages.get("fresh_artifacts"),
            "artifacts": messages.get("artifacts"),
            "errors": messages.get("errors"),
            "finished": messages.get("finished"),
            "ok": result.get("exit_code") == 0
            and messages.get("compiled_artifacts") == 0
            and (messages.get("artifacts") or 0) > 0,
        }
        return result
