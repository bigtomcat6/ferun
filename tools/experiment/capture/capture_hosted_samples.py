#!/usr/bin/env python3
"""Capture exact external-command samples on a disposable macOS runner.

This is a standalone PR #5 capture tool.  It does not install Ferun, seed a
space, run maintenance, use ``--apply``, or touch a developer machine.  Every
mutation is confined to a fresh directory under the runner's temporary root:

* one small sparse APFS image is created, attached, inspected, touched with
  the two index sentinels, and detached;
* one uniquely named transient LaunchAgent is bootstrapped, kicked, read with
  ``launchctl print`` before/while/after a completed run, and booted out;
* tiny Git, Rust workspace, and C fixtures are built under the temporary root.

Raw stdout, stderr, and exit status are stored byte-for-byte.  A separate
``manifest.json`` records the exact argv, cwd, environment overrides, runner
image, macOS build, GitHub run identity, hashes, and per-sample expectations.
No ambient environment dump and no secret is recorded.

``launchctl print`` raw output is published only after a fixture-only verifier
proves the target, plist, program, fixed arguments, GUI domain, and environment
allowlist, with no inherited environment.  Otherwise the raw files stay in the
private work tree and the manifest records only booleans, field/key names, and
a limitation; failed verification content is never printed.

The tool requires ``GITHUB_ACTIONS=true`` and an absolute ``RUNNER_TEMP``.  It
allocates its own fresh private work directory under ``RUNNER_TEMP`` and
removes only that directory; ``--out`` must also be under ``RUNNER_TEMP``.

Usage:
    GITHUB_ACTIONS=true RUNNER_TEMP=/path capture_hosted_samples.py \
        --out ARTIFACT_DIR [--groups GROUPS]

Groups: meta, disk, volume, launchctl, git, cargo, macho, dwarfdump, lldb.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable

SCHEMA = "ferun.hosted-sample-capture/v1"
CATALOG_SCHEMA = "ferun.hosted-sample-catalog/v1"
CATALOG_VERSION = "2026-12-08.1"
DEFAULT_TIMEOUT = 120
GROUP_ORDER = (
    "meta",
    "disk",
    "volume",
    "launchctl",
    "git",
    "cargo",
    "macho",
    "dwarfdump",
    "lldb",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("w", encoding="utf-8", newline="\n") as stream:
        json.dump(payload, stream, indent=2, sort_keys=True)
        stream.write("\n")
    os.replace(temporary, path)


def tail_text(path: Path, limit: int = 4096) -> str:
    try:
        data = path.read_bytes()
    except OSError:
        return ""
    return data[-limit:].decode("utf-8", "replace")


def jsonl_messages(data: bytes) -> list[dict]:
    messages: list[dict] = []
    for line in data.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            messages.append(value)
    return messages


def parse_macos(sw_vers: bytes | None) -> dict[str, str | None]:
    result: dict[str, str | None] = {
        "product_name": None,
        "product_version": None,
        "build_version": None,
    }
    if not sw_vers:
        return result
    for line in sw_vers.decode("utf-8", "replace").splitlines():
        key, separator, value = line.partition(":")
        if not separator:
            continue
        key = key.strip()
        value = value.strip()
        if key == "ProductName":
            result["product_name"] = value
        elif key == "ProductVersion":
            result["product_version"] = value
        elif key == "BuildVersion":
            result["build_version"] = value
    return result


@dataclass(frozen=True)
class SampleSpec:
    id: str
    group: str
    argv: tuple[str, ...]
    cwd: str
    expected: str = "zero"
    required: bool = False
    notes: str = ""
    env: dict[str, str] = field(default_factory=dict)
    stdin: bytes | None = None
    timeout_seconds: int = DEFAULT_TIMEOUT
    publish_policy: str = "always"
    publish_context: dict[str, str] = field(default_factory=dict)


LAUNCHCTL_ENV_KEYS = frozenset({"OSLogRateLimit", "XPC_SERVICE_NAME"})
LAUNCHCTL_DEFAULT_KEYS = frozenset({"PATH"})
LAUNCHCTL_DEFAULT_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
LAUNCHCTL_COALITION_KEYS = frozenset({"ID", "type", "state", "active count", "name"})
LAUNCHCTL_PLAIN_FIELDS = tuple(
    re.compile(pattern)
    for pattern in (
        r"active count = [0-9]+",
        r"state = .+",
        r"asid = [0-9]+",
        r"minimum runtime = [0-9]+",
        r"exit timeout = [0-9]+",
        r"runs = [0-9]+",
        r"pid = [0-9]+",
        r"last exit code = .+",
        r"immediate reason = .+",
        r"forks = [0-9]+",
        r"execs = [0-9]+",
        r"initialized = [0-9]+",
        r"trampolined = [0-9]+",
        r"started suspended = [0-9]+",
        r"proxy started suspended = [0-9]+",
        r"checked allocations = .+",
        r"checked allocations reason = .+",
        r"checked allocations flags = .+",
        r"spawn type = .+",
        r"jetsam priority = .+",
        r"jetsam memory limit \(active\) = .+",
        r"jetsam memory limit \(inactive\) = .+",
        r"jetsamproperties category = .+",
        r"jetsam thread limit = .+",
        r"cpumon = .+",
        r"properties = .+",
    )
)


def _withheld_launchctl(
    result: dict, reason: str, field_name: str | None = None
) -> dict:
    result["safe"] = False
    result["reason"] = reason
    if field_name:
        result["unexpected_field_names"].append(field_name)
    return result


def verify_launchctl_fixture(
    stdout: bytes,
    stderr: bytes,
    *,
    target: str,
    label: str,
    plist: str,
) -> dict:
    """Verify a launchctl print is a fixture-only job before publishing bytes.

    The verifier deliberately never returns or logs a value.  It only reports
    booleans and field/key names, so a failed verification can be recorded in
    the manifest without copying inherited host environment into the artifact.
    """

    result = {
        "safe": False,
        "reason": "",
        "stderr_empty": not stderr,
        "has_inherited_environment": False,
        "inherited_environment_key_names": [],
        "environment_key_names": [],
        "default_environment_key_names": [],
        "unexpected_field_names": [],
        "fixture_identity_match": False,
    }
    if stderr:
        return _withheld_launchctl(result, "stderr is not empty")
    try:
        text = stdout.decode("utf-8")
    except UnicodeDecodeError:
        return _withheld_launchctl(result, "stdout is not valid UTF-8")
    lines = text.splitlines()
    if len(lines) < 2 or lines[0] != f"{target} = {{" or lines[-1] != "}":
        return _withheld_launchctl(result, "target header or footer mismatch")
    section: str | None = None
    saw_path = False
    saw_program = False
    arguments: list[str] = []
    for line in lines[1:-1]:
        if not line.strip():
            continue
        if line.startswith("\t\t"):
            if section is None:
                return _withheld_launchctl(result, "indented content outside a section")
            content = line.strip()
            if section == "inherited":
                key, separator, _ = content.partition(" => ")
                result["inherited_environment_key_names"].append(
                    key if separator else "<malformed>"
                )
                continue
            if section == "environment":
                key, separator, _ = content.partition(" => ")
                if not separator or key not in LAUNCHCTL_ENV_KEYS:
                    return _withheld_launchctl(
                        result,
                        "environment key outside fixture allowlist",
                        key if separator else "<malformed>",
                    )
                result["environment_key_names"].append(key)
                continue
            if section == "default":
                key, separator, value = content.partition(" => ")
                if (
                    not separator
                    or key not in LAUNCHCTL_DEFAULT_KEYS
                    or value != LAUNCHCTL_DEFAULT_PATH
                ):
                    return _withheld_launchctl(
                        result,
                        "default environment is not the fixed fixture PATH",
                        key if separator else "<malformed>",
                    )
                result["default_environment_key_names"].append(key)
                continue
            if section == "arguments":
                if content not in ("/bin/sleep", "2"):
                    return _withheld_launchctl(
                        result, "arguments are not the fixed fixture program"
                    )
                arguments.append(content)
                continue
            if section in ("resource coalition", "jetsam coalition"):
                key, separator, value = content.partition(" = ")
                if not separator or key not in LAUNCHCTL_COALITION_KEYS:
                    return _withheld_launchctl(
                        result,
                        "coalition field outside fixture allowlist",
                        key if separator else "<malformed>",
                    )
                if key == "name" and value != label:
                    return _withheld_launchctl(
                        result, "coalition name is not the fixture label"
                    )
                continue
            return _withheld_launchctl(result, "unknown indented section")
        if not line.startswith("\t"):
            return _withheld_launchctl(result, "non-indented content")
        field = line.strip()
        if field == "}":
            if section == "inherited":
                return _withheld_launchctl(
                    result, "inherited environment section is present"
                )
            section = None
            continue
        if section is not None:
            return _withheld_launchctl(result, "unterminated section")
        if field == "inherited environment = {":
            section = "inherited"
            result["has_inherited_environment"] = True
            continue
        if field == "environment = {":
            section = "environment"
            continue
        if field == "default environment = {":
            section = "default"
            continue
        if field == "arguments = {":
            section = "arguments"
            continue
        if field == "resource coalition = {":
            section = "resource coalition"
            continue
        if field == "jetsam coalition = {":
            section = "jetsam coalition"
            continue
        if field.startswith("path = "):
            if field != f"path = {plist}":
                return _withheld_launchctl(result, "path is not the fixture plist")
            saw_path = True
            continue
        if field.startswith("program = "):
            if field != "program = /bin/sleep":
                return _withheld_launchctl(result, "program is not the fixture program")
            saw_program = True
            continue
        if field.startswith("type = "):
            if field != "type = LaunchAgent":
                return _withheld_launchctl(result, "type is not LaunchAgent")
            continue
        if field.startswith("domain = "):
            if not re.fullmatch(r"domain = gui/[0-9]+ \[[0-9]+\]", field):
                return _withheld_launchctl(result, "domain is not the fixture GUI domain")
            continue
        if not any(pattern.fullmatch(field) for pattern in LAUNCHCTL_PLAIN_FIELDS):
            name = field.split(" = ", 1)[0] if " = " in field else "<unrecognized-line>"
            return _withheld_launchctl(
                result, "top-level field outside fixture allowlist", name
            )
    if section is not None:
        return _withheld_launchctl(result, "unterminated section")
    if result["has_inherited_environment"]:
        return _withheld_launchctl(result, "inherited environment section is present")
    if not saw_path or not saw_program or sorted(arguments) != ["/bin/sleep", "2"]:
        return _withheld_launchctl(result, "fixture identity fields did not match")
    result["fixture_identity_match"] = True
    result["safe"] = True
    result["reason"] = "fixture-only"
    return result


class Collector:
    def __init__(self, out: Path, work: Path) -> None:
        self.out = out
        self.work = work
        self.raw = out / "raw"
        self.commands = out / "commands"
        self.fixtures = out / "fixtures"
        self.staging = work / "staging"
        for directory in (
            self.out,
            self.raw,
            self.commands,
            self.fixtures,
            self.work,
            self.staging,
        ):
            directory.mkdir(parents=True, exist_ok=True)
        self.started_at = utc_now()
        self.records: list[dict] = []
        self.errors: list[dict] = []
        self.limitations: list[str] = []
        self.ids: set[str] = set()
        self.base_env = self._make_base_env()

    def _make_base_env(self) -> dict[str, str]:
        home = str(Path.home())
        parent_path = os.environ.get("PATH", "")
        # GitHub's macOS images install rustup through Homebrew and add its
        # bin directory to ~/.bashrc.  Actions runs a non-interactive
        # `bash --noprofile --norc`, so that directory is not guaranteed to be
        # in PATH.  Preserve the parent PATH and add the known Homebrew and
        # cargo shim locations explicitly.
        tool_paths = [
            str(Path(home) / ".cargo" / "bin"),
            "/opt/homebrew/opt/rustup/bin",
            "/usr/local/opt/rustup/bin",
            "/opt/homebrew/bin",
            "/usr/local/bin",
            "/usr/bin",
            "/bin",
            "/usr/sbin",
            "/sbin",
        ]
        path_parts: list[str] = []
        for part in [*parent_path.split(os.pathsep), *tool_paths]:
            if part and part not in path_parts:
                path_parts.append(part)
        env = {
            "PATH": os.pathsep.join(path_parts),
            "HOME": home,
            "TMPDIR": str(self.work / "tmp"),
            "LANG": "C",
            "LC_ALL": "C",
            "TZ": "UTC",
            "TERM": "dumb",
            "NO_COLOR": "1",
            "CARGO_TERM_COLOR": "never",
            "PYTHONHASHSEED": "0",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ASKPASS": "/usr/bin/false",
            "SSH_ASKPASS": "/usr/bin/false",
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        for key in ("CARGO_HOME", "RUSTUP_HOME"):
            value = os.environ.get(key)
            if value:
                env[key] = value
        (self.work / "tmp").mkdir(parents=True, exist_ok=True)
        return env

    def add_error(self, phase: str, error: BaseException) -> None:
        self.errors.append(
            {
                "phase": phase,
                "error": f"{type(error).__name__}: {error}",
                "traceback": traceback.format_exc(limit=8),
                "recorded_at": utc_now(),
            }
        )

    def add_limitation(self, text: str) -> None:
        self.limitations.append(text)

    def resolve_tool(self, name: str) -> str | None:
        """Resolve an exact tool path, preferring the workflow-pinned export."""

        explicit = os.environ.get(f"CAPTURE_{name.upper()}")
        if explicit:
            candidate = Path(explicit)
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
        found = shutil.which(name, path=self.base_env["PATH"])
        if found:
            return found
        rustup = shutil.which("rustup", path=self.base_env["PATH"])
        if rustup:
            try:
                completed = subprocess.run(
                    [rustup, "which", "--toolchain", "1.100.1", name],
                    env=self.base_env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    timeout=30,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError):
                return None
            value = completed.stdout.strip()
            if completed.returncode == 0 and value and Path(value).is_file():
                return value
        return None

    def capture(self, spec: SampleSpec) -> dict:
        if spec.id in self.ids:
            raise ValueError(f"duplicate sample id: {spec.id}")
        self.ids.add(spec.id)
        argv = [str(part) for part in spec.argv]
        env = dict(self.base_env)
        env.update(spec.env)
        started = time.monotonic()
        stdout = b""
        stderr = b""
        timed_out = False
        spawn_error: str | None = None
        status = 127
        kwargs: dict[str, object] = {
            "cwd": spec.cwd,
            "env": env,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "timeout": spec.timeout_seconds,
            "check": False,
        }
        if spec.stdin is not None:
            kwargs["input"] = spec.stdin
        else:
            kwargs["stdin"] = subprocess.DEVNULL
        try:
            completed = subprocess.run(argv, **kwargs)  # type: ignore[arg-type]
            status = completed.returncode
            stdout = completed.stdout or b""
            stderr = completed.stderr or b""
        except subprocess.TimeoutExpired as error:
            timed_out = True
            status = 124
            stdout = error.stdout or b""
            stderr = error.stderr or b""
            if isinstance(stdout, str):
                stdout = stdout.encode("utf-8", "replace")
            if isinstance(stderr, str):
                stderr = stderr.encode("utf-8", "replace")
        except OSError as error:
            spawn_error = str(error)
            status = 127
        duration_ms = int((time.monotonic() - started) * 1000)

        staging_stdout = self.staging / f"{spec.id}.stdout"
        staging_stderr = self.staging / f"{spec.id}.stderr"
        staging_status = self.staging / f"{spec.id}.status"
        staging_stdout.write_bytes(stdout)
        staging_stderr.write_bytes(stderr)
        staging_status.write_text(f"{status}\n", encoding="ascii")

        if spec.expected == "zero":
            expectation_met = status == 0 and not timed_out and spawn_error is None
        elif spec.expected == "nonzero":
            expectation_met = status != 0 and not timed_out and spawn_error is None
        else:
            expectation_met = not timed_out and spawn_error is None

        published = True
        publish_verification: dict | None = None
        withheld_reason: str | None = None
        if spec.publish_policy == "launchctl_fixture_only":
            publish_verification = verify_launchctl_fixture(
                stdout, stderr, **spec.publish_context
            )
            published = bool(publish_verification["safe"])
            if not published:
                withheld_reason = str(publish_verification["reason"])
                self.add_limitation(
                    f"{spec.id} raw output withheld: {withheld_reason}; "
                    "has_inherited_environment="
                    f"{publish_verification['has_inherited_environment']}; "
                    "inherited_environment_key_names="
                    f"{publish_verification['inherited_environment_key_names']}; "
                    "environment_key_names="
                    f"{publish_verification['environment_key_names']}; "
                    "default_environment_key_names="
                    f"{publish_verification['default_environment_key_names']}"
                )
        elif spec.publish_policy != "always":
            raise ValueError(f"unknown publish policy: {spec.publish_policy}")

        if published:
            (self.raw / f"{spec.id}.stdout").write_bytes(stdout)
            (self.raw / f"{spec.id}.stderr").write_bytes(stderr)
            (self.raw / f"{spec.id}.status").write_text(
                f"{status}\n", encoding="ascii"
            )

        record = {
            "id": spec.id,
            "group": spec.group,
            "argv": argv,
            "cwd": spec.cwd,
            "expected": spec.expected,
            "required": spec.required,
            "notes": spec.notes,
            "env_overrides": dict(spec.env),
            "stdin_bytes": len(spec.stdin or b""),
            "timeout_seconds": spec.timeout_seconds,
            "status": status,
            "timed_out": timed_out,
            "spawn_error": spawn_error,
            "duration_ms": duration_ms,
            "expectation_met": expectation_met,
            "published": published,
            "publish_policy": spec.publish_policy,
            "stdout": {
                "bytes": len(stdout),
                "sha256": sha256_bytes(stdout),
            },
            "stderr": {
                "bytes": len(stderr),
                "sha256": sha256_bytes(stderr),
            },
            "status_path": None,
            "captured_at": utc_now(),
        }
        if published:
            record["stdout"]["path"] = f"raw/{spec.id}.stdout"
            record["stderr"]["path"] = f"raw/{spec.id}.stderr"
            record["status_path"] = f"raw/{spec.id}.status"
        else:
            record["withheld_reason"] = withheld_reason
        if publish_verification is not None:
            record["publish_verification"] = publish_verification
        self.records.append(record)
        print(
            f"[{spec.group}] {spec.id}: status={status} "
            f"stdout={len(stdout)} stderr={len(stderr)} "
            f"met={expectation_met} published={published}",
            flush=True,
        )
        return record

    def record_by_id(self, sample_id: str) -> dict | None:
        for record in self.records:
            if record["id"] == sample_id:
                return record
        return None

    def read_stdout(self, record: dict) -> bytes:
        return (self.out / record["stdout"]["path"]).read_bytes()

    def summary(self) -> dict:
        required_failures = [
            record["id"]
            for record in self.records
            if record["required"] and not record["expectation_met"]
        ]
        by_group: dict[str, int] = {}
        for record in self.records:
            by_group[record["group"]] = by_group.get(record["group"], 0) + 1
        return {
            "total": len(self.records),
            "expectation_met": sum(
                1 for record in self.records if record["expectation_met"]
            ),
            "required": sum(1 for record in self.records if record["required"]),
            "required_failures": required_failures,
            "timed_out": sum(1 for record in self.records if record["timed_out"]),
            "spawn_errors": sum(
                1 for record in self.records if record["spawn_error"] is not None
            ),
            "withheld": sum(1 for record in self.records if not record["published"]),
            "withheld_ids": [
                record["id"] for record in self.records if not record["published"]
            ],
            "by_group": by_group,
        }

    def write_artifacts(self) -> dict:
        summary = self.summary()
        ok = not self.errors and not summary["required_failures"]
        sw_vers_record = self.record_by_id("meta.sw_vers")
        macos = parse_macos(
            self.read_stdout(sw_vers_record) if sw_vers_record else None
        )
        github_keys = (
            "GITHUB_ACTIONS",
            "GITHUB_SERVER_URL",
            "GITHUB_REPOSITORY",
            "GITHUB_WORKFLOW",
            "GITHUB_JOB",
            "GITHUB_RUN_ID",
            "GITHUB_RUN_NUMBER",
            "GITHUB_RUN_ATTEMPT",
            "GITHUB_EVENT_NAME",
            "GITHUB_REF",
            "GITHUB_REF_NAME",
            "GITHUB_SHA",
        )
        github = {
            key.removeprefix("GITHUB_").lower(): os.environ.get(key)
            for key in github_keys
            if os.environ.get(key) is not None
        }
        runner = {
            "platform": platform.system(),
            "machine": platform.machine(),
            "kernel_release": platform.release(),
            "python": sys.version.split()[0],
            "python_executable": sys.executable,
            "runner_os": os.environ.get("RUNNER_OS"),
            "runner_arch": os.environ.get("RUNNER_ARCH"),
            "image_os": os.environ.get("ImageOS"),
            "image_version": os.environ.get("ImageVersion"),
        }
        naming = {
            "raw_dir": "raw",
            "stdout": "raw/<sample-id>.stdout",
            "stderr": "raw/<sample-id>.stderr",
            "status": "raw/<sample-id>.status",
            "status_format": "decimal process exit status followed by one newline",
            "manifest": "manifest.json",
            "catalog": "catalog.json",
            "commands_dir": "commands",
            "fixtures_dir": "fixtures",
        }
        catalog_samples = [
            {
                "id": record["id"],
                "group": record["group"],
                "argv": record["argv"],
                "cwd": record["cwd"],
                "expected": record["expected"],
                "required": record["required"],
                "notes": record["notes"],
            }
            for record in self.records
        ]
        catalog = {
            "schema": CATALOG_SCHEMA,
            "catalog_version": CATALOG_VERSION,
            "generated_at": utc_now(),
            "sample_naming": naming,
            "groups": [group for group in GROUP_ORDER if group in summary["by_group"]],
            "samples": catalog_samples,
        }
        if not ok:
            status = "partial"
        elif summary["withheld"]:
            status = "complete-with-withheld"
        else:
            status = "complete"
        manifest = {
            "schema": SCHEMA,
            "catalog_version": CATALOG_VERSION,
            "status": status,
            "ok": ok,
            "started_at": self.started_at,
            "generated_at": utc_now(),
            "github": github,
            "runner": runner,
            "macos": macos,
            "base_env": dict(self.base_env),
            "sample_naming": naming,
            "summary": summary,
            "errors": self.errors,
            "limitations": self.limitations,
            "samples": self.records,
        }
        write_json(self.out / "catalog.json", catalog)
        write_json(self.out / "manifest.json", manifest)
        return manifest


def split_groups(value: str | None) -> set[str] | None:
    if not value:
        return None
    groups = {part.strip() for part in value.split(",") if part.strip()}
    unknown = groups.difference(GROUP_ORDER)
    if unknown:
        raise SystemExit(f"unknown capture group(s): {', '.join(sorted(unknown))}")
    return groups


def capture_meta(collector: Collector) -> None:
    def cap(
        sample_id: str,
        argv: Iterable[str],
        *,
        expected: str = "zero",
        required: bool = False,
        notes: str = "",
        timeout: int = DEFAULT_TIMEOUT,
    ) -> dict:
        return collector.capture(
            SampleSpec(
                sample_id,
                "meta",
                tuple(argv),
                "/",
                expected=expected,
                required=required,
                notes=notes,
                timeout_seconds=timeout,
            )
        )

    cap("meta.sw_vers", ("/usr/bin/sw_vers",), required=True)
    cap("meta.sw_vers_product_version", ("/usr/bin/sw_vers", "-productVersion"))
    cap("meta.sw_vers_build_version", ("/usr/bin/sw_vers", "-buildVersion"))
    cap("meta.uname_a", ("/usr/bin/uname", "-a"), required=True)
    cap("meta.uname_m", ("/usr/bin/uname", "-m"), required=True)
    cap("meta.sysctl_ncpu", ("/usr/sbin/sysctl", "-n", "hw.ncpu"))
    cap("meta.sysctl_memsize", ("/usr/sbin/sysctl", "-n", "hw.memsize"))
    cap("meta.df_root", ("/bin/df", "-kP", "/"))
    cap("meta.df_runner_temp", ("/bin/df", "-kP", os.environ.get("RUNNER_TEMP", "/tmp")))
    cap("meta.xcode_select", ("/usr/bin/xcode-select", "-p"))
    cap("meta.xcodebuild_version", ("/usr/bin/xcodebuild", "-version"), timeout=180)
    cap("meta.lldb_version", ("/usr/bin/lldb", "--version"))
    cap("meta.xcrun_find_lldb", ("/usr/bin/xcrun", "--find", "lldb"))
    cap("meta.xcrun_find_dwarfdump", ("/usr/bin/xcrun", "--find", "dwarfdump"))
    cap("meta.dwarfdump_version", ("/usr/bin/xcrun", "dwarfdump", "--version"))
    cap("meta.clang_version", ("/usr/bin/clang", "--version"))
    cargo = collector.resolve_tool("cargo")
    rustc = collector.resolve_tool("rustc")
    if cargo:
        cap(
            "meta.cargo_version_verbose",
            (cargo, "--version", "--verbose"),
            required=True,
            timeout=60,
        )
    else:
        collector.add_limitation("cargo was not found on PATH or via rustup")
    if rustc:
        cap("meta.rustc_version_verbose", (rustc, "-vV"), required=True, timeout=60)
    else:
        collector.add_limitation("rustc was not found on PATH or via rustup")


def capture_disk(collector: Collector) -> None:
    root = "/"
    data = "/System/Volumes/Data"

    def cap(
        sample_id: str,
        argv: Iterable[str],
        *,
        expected: str = "zero",
        required: bool = False,
        notes: str = "",
    ) -> dict:
        return collector.capture(
            SampleSpec(
                sample_id,
                "disk",
                tuple(argv),
                "/",
                expected=expected,
                required=required,
                notes=notes,
            )
        )

    cap("disk.diskutil_plist_root", ("/usr/sbin/diskutil", "info", "-plist", root), required=True)
    cap("disk.diskutil_plist_data", ("/usr/sbin/diskutil", "info", "-plist", data), required=True)
    cap("disk.diskutil_text_root", ("/usr/sbin/diskutil", "info", root))
    cap("disk.diskutil_text_data", ("/usr/sbin/diskutil", "info", data))
    cap("disk.df_root", ("/bin/df", "-kP", root), required=True)
    cap("disk.df_data", ("/bin/df", "-kP", data), required=True)
    cap("disk.mount", ("/sbin/mount",))
    for label, path in (("root", root), ("data", data)):
        cap(
            f"disk.stat_identity_{label}",
            (
                "/usr/bin/stat",
                "-f",
                "%d %i %m %z %l %u %g %p %HT %N",
                path,
            ),
        )
        cap(f"disk.stat_dev_{label}", ("/usr/bin/stat", "-f", "%d", path))
        cap(f"disk.stat_mode_{label}", ("/usr/bin/stat", "-f", "%Mp%Lp", path))
        cap(f"disk.stat_lp_{label}", ("/usr/bin/stat", "-f", "%Lp", path))
        cap(f"disk.stat_owner_{label}", ("/usr/bin/stat", "-f", "%u", path))
        cap(
            f"disk.realpath_python_{label}",
            (
                sys.executable,
                "-c",
                "import os, sys; print(os.path.realpath(sys.argv[1]))",
                path,
            ),
        )
        cap(
            f"disk.python_stat_{label}",
            (
                sys.executable,
                "-c",
                "import os, sys; s=os.stat(sys.argv[1]); "
                "print('st_dev=%d st_ino=%d st_mode=%d st_nlink=%d st_size=%d st_mtime_ns=%d' "
                "% (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_size, s.st_mtime_ns))",
                path,
            ),
        )
        cap(f"disk.ls_blde_{label}", ("/bin/ls", "-blde", path))
        cap(f"disk.mdutil_status_{label}", ("/usr/bin/mdutil", "-s", path))
    realpath = shutil.which("realpath", path=collector.base_env["PATH"])
    for label, path in (("root", root), ("data", data)):
        if realpath:
            cap(f"disk.realpath_command_{label}", (realpath, path), required=True)
        else:
            cap(
                f"disk.realpath_command_{label}",
                ("/usr/bin/realpath", path),
                expected="nonzero",
                notes=(
                    "macOS 26 has no /usr/bin/realpath or PATH realpath; this sample "
                    "documents the spawn-failure path used by the embedded parser's run()"
                ),
            )


def capture_volume(collector: Collector, work: Path) -> None:
    base = work / "volume"
    mount = base / "apfs"
    image = base / "fixture.sparseimage"
    base.mkdir(parents=True, exist_ok=True)
    mount.mkdir(parents=True, exist_ok=True)
    attached = False
    detached = False
    device: str | None = None

    def cap(
        sample_id: str,
        argv: Iterable[str],
        *,
        expected: str = "zero",
        required: bool = False,
        notes: str = "",
        timeout: int = DEFAULT_TIMEOUT,
        cwd: str | None = None,
    ) -> dict:
        return collector.capture(
            SampleSpec(
                sample_id,
                "volume",
                tuple(argv),
                cwd or str(base),
                expected=expected,
                required=required,
                notes=notes,
                timeout_seconds=timeout,
            )
        )

    try:
        create = cap(
            "volume.hdiutil_create",
            (
                "/usr/bin/hdiutil",
                "create",
                "-quiet",
                "-type",
                "SPARSE",
                "-size",
                "1g",
                "-fs",
                "APFS",
                "-volname",
                "FerunCapture",
                str(image),
            ),
            required=True,
            timeout=300,
        )
        if not create["expectation_met"]:
            collector.add_limitation("APFS image creation failed; volume samples skipped")
            return
        attach = cap(
            "volume.hdiutil_attach_plist",
            (
                "/usr/bin/hdiutil",
                "attach",
                "-plist",
                "-nobrowse",
                "-mountpoint",
                str(mount),
                str(image),
            ),
            required=True,
            timeout=300,
        )
        if not attach["expectation_met"]:
            collector.add_limitation("APFS image attach failed; volume samples skipped")
            return
        attached = True
        try:
            payload = plistlib.loads(collector.read_stdout(attach))
            entities = payload["system-entities"]
            mounted = [
                row
                for row in entities
                if isinstance(row, dict) and row.get("mount-point") == str(mount)
            ]
            if len(mounted) == 1:
                device = str(mounted[0].get("dev-entry"))
            else:
                collector.add_limitation(
                    f"attach plist did not contain exactly one mounted entity for {mount}"
                )
        except Exception as error:
            collector.add_limitation(f"could not parse attach plist: {error}")

        cap("volume.diskutil_plist", ("/usr/sbin/diskutil", "info", "-plist", str(mount)), required=True)
        cap("volume.diskutil_text", ("/usr/sbin/diskutil", "info", str(mount)))
        cap("volume.mount", ("/sbin/mount",), cwd="/")
        cap("volume.hdiutil_info_plist_attached", ("/usr/bin/hdiutil", "info", "-plist"))
        cap("volume.df", ("/bin/df", "-kP", str(mount)))
        cap(
            "volume.stat_identity",
            ("/usr/bin/stat", "-f", "%d %i %m %z %l %u %g %p %HT %N", str(mount)),
        )
        cap(
            "volume.realpath_python",
            (
                sys.executable,
                "-c",
                "import os, sys; print(os.path.realpath(sys.argv[1]))",
                str(mount),
            ),
        )
        cap("volume.ls_blde", ("/bin/ls", "-blde", str(mount)))

        allow = mount / "acl-allow"
        deny = mount / "acl-deny"
        allow.mkdir()
        deny.mkdir()
        cap("volume.chmod_acl_allow", ("/bin/chmod", "+a", "everyone allow read", str(allow)))
        cap("volume.ls_acl_allow", ("/bin/ls", "-blde", str(allow)))
        cap("volume.chmod_acl_deny", ("/bin/chmod", "+a", "everyone deny delete", str(deny)))
        cap("volume.ls_acl_deny", ("/bin/ls", "-blde", str(deny)))

        cap("volume.mdutil_status_initial", ("/usr/bin/mdutil", "-s", str(mount)))
        enable = cap("volume.mdutil_enable", ("/usr/bin/mdutil", "-i", "on", str(mount)))
        if not enable["expectation_met"]:
            cap(
                "volume.mdutil_enable_sudo",
                ("/usr/bin/sudo", "-n", "/usr/bin/mdutil", "-i", "on", str(mount)),
                notes="fallback mirroring the scenario script; no secret or password is used",
            )
        cap("volume.mdutil_status_enabled", ("/usr/bin/mdutil", "-s", str(mount)))
        disable = cap("volume.mdutil_disable", ("/usr/bin/mdutil", "-i", "off", str(mount)))
        if not disable["expectation_met"]:
            cap(
                "volume.mdutil_disable_sudo",
                ("/usr/bin/sudo", "-n", "/usr/bin/mdutil", "-i", "off", str(mount)),
                notes="fallback mirroring the scenario script; no secret or password is used",
            )
        cap(
            "volume.mdutil_status_disabled",
            ("/usr/bin/mdutil", "-s", str(mount)),
            required=True,
        )

        write_bytes(mount / ".metadata_never_index", b"ferun capture sentinel\n")
        write_bytes(mount / ".fseventsd" / "no_log", b"ferun capture sentinel\n")
        sentinel_status = cap(
            "volume.mdutil_status_sentinel",
            ("/usr/bin/mdutil", "-s", str(mount)),
        )
        combined = collector.read_stdout(sentinel_status) + (
            collector.out / sentinel_status["stderr"]["path"]
        ).read_bytes()
        lowered = combined.decode("utf-8", "replace").lower()
        if "disabled" not in lowered and "not indexed" not in lowered:
            cap(
                "volume.mdutil_disable_sentinel",
                ("/usr/bin/mdutil", "-i", "off", str(mount)),
            )
        cap(
            "volume.mdutil_status_disabled_sentinel",
            ("/usr/bin/mdutil", "-s", str(mount)),
            required=True,
        )

        detach = cap(
            "volume.hdiutil_detach",
            ("/usr/bin/hdiutil", "detach", str(mount)),
            required=True,
            timeout=180,
        )
        detached = detach["expectation_met"]
        if not detached:
            force = cap(
                "volume.hdiutil_detach_force",
                ("/usr/bin/hdiutil", "detach", "-force", str(mount)),
                timeout=180,
            )
            detached = force["expectation_met"]
        cap("volume.mount_after_detach", ("/sbin/mount",), cwd="/")
        cap("volume.hdiutil_info_plist_detached", ("/usr/bin/hdiutil", "info", "-plist"))
        cap(
            "volume.diskutil_plist_after_detach",
            ("/usr/sbin/diskutil", "info", "-plist", str(mount)),
            expected="nonzero",
        )
    finally:
        if attached and not detached:
            subprocess.run(
                ["/usr/bin/hdiutil", "detach", "-force", str(mount)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        try:
            image.unlink()
        except OSError:
            pass
        try:
            mount.rmdir()
        except OSError:
            pass


def capture_launchctl(collector: Collector, work: Path) -> None:
    base = work / "launchctl"
    base.mkdir(parents=True, exist_ok=True)
    base.chmod(0o700)
    run_id = os.environ.get("GITHUB_RUN_ID") or "local"
    label = f"io.github.ferun.capture.{run_id}.{uuid.uuid4().hex[:8]}"
    domain = f"gui/{os.getuid()}"
    target = f"{domain}/{label}"
    plist = base / f"{label}.plist"
    write_text(
        plist,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
        "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        "<plist version=\"1.0\">\n"
        "<dict>\n"
        f"  <key>Label</key><string>{label}</string>\n"
        "  <key>ProgramArguments</key>\n"
        "  <array>\n"
        "    <string>/bin/sleep</string>\n"
        "    <string>2</string>\n"
        "  </array>\n"
        "  <key>RunAtLoad</key><false/>\n"
        "  <key>ProcessType</key><string>Background</string>\n"
        "</dict>\n"
        "</plist>\n",
    )
    plist.chmod(0o600)
    bootstrapped = False
    booted_out = False

    def cap(
        sample_id: str,
        argv: Iterable[str],
        *,
        expected: str = "zero",
        required: bool = False,
        notes: str = "",
        timeout: int = DEFAULT_TIMEOUT,
        publish_policy: str = "always",
        publish_context: dict[str, str] | None = None,
    ) -> dict:
        return collector.capture(
            SampleSpec(
                sample_id,
                "launchctl",
                tuple(argv),
                str(base),
                expected=expected,
                required=required,
                notes=notes,
                timeout_seconds=timeout,
                publish_policy=publish_policy,
                publish_context=publish_context or {},
            )
        )

    fixture_context = {"target": target, "label": label, "plist": str(plist)}

    try:
        cap(
            "launchctl.print_absent_before_bootstrap",
            ("/bin/launchctl", "print", target),
            expected="nonzero",
            required=True,
            notes=f"unique transient target {target}",
        )
        cap("launchctl.plutil_lint", ("/usr/bin/plutil", "-lint", str(plist)), required=True)
        bootstrap = cap(
            "launchctl.bootstrap",
            ("/bin/launchctl", "bootstrap", domain, str(plist)),
            required=True,
        )
        bootstrapped = bootstrap["expectation_met"]
        cap(
            "launchctl.print_present_idle",
            ("/bin/launchctl", "print", target),
            required=bootstrapped,
            notes="RunAtLoad=false so the job is registered but never exited",
            publish_policy="launchctl_fixture_only",
            publish_context=fixture_context,
        )
        cap(
            "launchctl.kickstart",
            ("/bin/launchctl", "kickstart", target),
            required=bootstrapped,
        )
        cap(
            "launchctl.print_running",
            ("/bin/launchctl", "print", target),
            notes="best-effort immediate read; the 2s job may already have exited",
            publish_policy="launchctl_fixture_only",
            publish_context=fixture_context,
        )
        deadline = time.monotonic() + 20
        while bootstrapped and time.monotonic() < deadline:
            completed = subprocess.run(
                ["/bin/launchctl", "print", target],
                env=collector.base_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
                check=False,
            )
            if (
                completed.returncode == 0
                and b"state = not running" in completed.stdout
                and b"last exit code = 0" in completed.stdout
            ):
                break
            time.sleep(0.5)
        cap(
            "launchctl.print_completed",
            ("/bin/launchctl", "print", target),
            required=bootstrapped,
            notes="expected runs=1, active count=0, last exit code=0",
            publish_policy="launchctl_fixture_only",
            publish_context=fixture_context,
        )
        bootout = cap(
            "launchctl.bootout",
            ("/bin/launchctl", "bootout", target),
            required=bootstrapped,
        )
        booted_out = bootout["expectation_met"]
        cap(
            "launchctl.print_absent_after_bootout",
            ("/bin/launchctl", "print", target),
            expected="nonzero",
            required=bootstrapped,
        )
        cap(
            "launchctl.print_absent_system",
            ("/bin/launchctl", "print", f"system/io.github.ferun.capture.absent.{uuid.uuid4().hex[:8]}"),
            expected="nonzero",
            notes="system-domain absent-label shape",
        )
    finally:
        if bootstrapped and not booted_out:
            subprocess.run(
                ["/bin/launchctl", "bootout", target],
                env=collector.base_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )


def capture_git(collector: Collector, work: Path) -> None:
    base = work / "git"
    repo = base / "repo"
    home = base / "home"
    worktree = base / "worktree"
    base.mkdir(parents=True, exist_ok=True)
    home.mkdir(parents=True, exist_ok=True)
    git_env = {
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "GIT_CONFIG_GLOBAL": str(home / ".gitconfig"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_AUTHOR_NAME": "Ferun Capture",
        "GIT_AUTHOR_EMAIL": "capture@example.invalid",
        "GIT_COMMITTER_NAME": "Ferun Capture",
        "GIT_COMMITTER_EMAIL": "capture@example.invalid",
        "GIT_AUTHOR_DATE": "2026-01-01T00:00:00+0000",
        "GIT_COMMITTER_DATE": "2026-01-01T00:00:00+0000",
    }
    commit_env = dict(git_env)

    def cap(
        sample_id: str,
        argv: Iterable[str],
        *,
        expected: str = "zero",
        required: bool = False,
        notes: str = "",
        env: dict[str, str] | None = None,
        cwd: str | None = None,
    ) -> dict:
        overrides = dict(git_env)
        if env:
            overrides.update(env)
        return collector.capture(
            SampleSpec(
                sample_id,
                "git",
                tuple(argv),
                cwd or str(base),
                expected=expected,
                required=required,
                notes=notes,
                env=overrides,
            )
        )

    cap("git.version", ("/usr/bin/git", "--version"))
    cap("git.init", ("/usr/bin/git", "init", "--initial-branch=main", str(repo)), required=True)
    write_text(repo / "README.md", "ferun capture fixture\n")
    cap(
        "git.status_before_add",
        ("/usr/bin/git", "-C", str(repo), "status", "--porcelain=v2", "--branch"),
        required=True,
    )
    cap("git.add", ("/usr/bin/git", "-C", str(repo), "add", "README.md"), required=True)
    cap(
        "git.status_staged",
        ("/usr/bin/git", "-C", str(repo), "status", "--porcelain=v2", "--branch"),
    )
    cap(
        "git.commit",
        (
            "/usr/bin/git",
            "-C",
            str(repo),
            "-c",
            "user.name=Ferun Capture",
            "-c",
            "user.email=capture@example.invalid",
            "commit",
            "-m",
            "capture fixture",
        ),
        required=True,
        env=commit_env,
    )
    cap("git.rev_parse_head", ("/usr/bin/git", "-C", str(repo), "rev-parse", "HEAD"), required=True)
    cap(
        "git.rev_parse_show_toplevel",
        ("/usr/bin/git", "-C", str(repo), "rev-parse", "--show-toplevel"),
    )
    cap(
        "git.rev_parse_git_common_dir",
        ("/usr/bin/git", "-C", str(repo), "rev-parse", "--git-common-dir"),
    )
    cap(
        "git.rev_parse_git_path_hooks",
        ("/usr/bin/git", "-C", str(repo), "rev-parse", "--git-path", "hooks"),
    )
    if worktree.exists():
        shutil.rmtree(worktree)
    cap(
        "git.worktree_add",
        (
            "/usr/bin/git",
            "-c",
            "core.hooksPath=/dev/null",
            "-C",
            str(repo),
            "worktree",
            "add",
            "--detach",
            str(worktree),
            "HEAD",
        ),
        required=True,
        notes="exact detached-worktree shape used for disposable checkouts",
    )
    cap(
        "git.worktree_list_porcelain",
        ("/usr/bin/git", "-C", str(repo), "worktree", "list", "--porcelain"),
        required=True,
    )
    cap(
        "git.status_worktree",
        ("/usr/bin/git", "-C", str(worktree), "status", "--porcelain=v2", "--branch"),
    )
    cap("git.ls_files_stage", ("/usr/bin/git", "-C", str(repo), "ls-files", "-s"))
    cap("git.cat_file_commit", ("/usr/bin/git", "-C", str(repo), "cat-file", "-p", "HEAD"))
    cap(
        "git.config_hooks_absent",
        ("/usr/bin/git", "config", "--global", "--get", "core.hooksPath"),
        expected="nonzero",
        required=True,
    )
    cap(
        "git.config_hooks_set",
        ("/usr/bin/git", "config", "--global", "core.hooksPath", str(repo / ".git" / "hooks")),
        required=True,
    )
    cap(
        "git.config_hooks_present",
        ("/usr/bin/git", "config", "--global", "--get", "core.hooksPath"),
        required=True,
    )
    cap(
        "git.config_hooks_unset",
        ("/usr/bin/git", "config", "--global", "--unset", "core.hooksPath"),
    )
    cap(
        "git.config_hooks_absent_after_unset",
        ("/usr/bin/git", "config", "--global", "--get", "core.hooksPath"),
        expected="nonzero",
    )
    cap(
        "git.rev_parse_zero_oid",
        ("/usr/bin/git", "-C", str(repo), "rev-parse", "0" * 40),
        expected="zero",
        notes=(
            "a syntactically valid 40-zero object name resolves successfully; "
            "the all-zero pin placeholder must be rejected by an explicit validator"
        ),
    )
    cap(
        "git.rev_parse_missing_ref",
        ("/usr/bin/git", "-C", str(repo), "rev-parse", "refs/heads/ferun-capture-missing"),
        expected="nonzero",
    )
    cap(
        "git.config_missing",
        ("/usr/bin/git", "-C", str(repo), "config", "--get", "ferun.missing"),
        expected="nonzero",
    )
    cap(
        "git.worktree_remove",
        (
            "/usr/bin/git",
            "-c",
            "core.hooksPath=/dev/null",
            "-C",
            str(repo),
            "worktree",
            "remove",
            "--force",
            str(worktree),
        ),
    )
    cap(
        "git.worktree_list_after_remove",
        ("/usr/bin/git", "-C", str(repo), "worktree", "list", "--porcelain"),
    )


def find_project_paths(
    collector: Collector, build: dict, target: Path
) -> tuple[Path | None, Path | None, Path | None]:
    messages = jsonl_messages(collector.read_stdout(build))
    executable = None
    rlibs: list[Path] = []
    for message in messages:
        value = message.get("executable")
        if isinstance(value, str) and value:
            executable = Path(value)
        for name in message.get("filenames") or []:
            if isinstance(name, str) and name.endswith(".rlib"):
                rlibs.append(Path(name))
    dep_rlib = next((path for path in rlibs if path.name.startswith("libdep")), None)
    if dep_rlib is None and rlibs:
        dep_rlib = rlibs[0]
    if dep_rlib is None:
        candidate = target / "debug" / "libdep.rlib"
        if candidate.exists():
            dep_rlib = candidate
    dep_object = None
    for directory in (target / "debug" / "build" / "dep", target / "debug" / "deps"):
        if not directory.exists():
            continue
        objects = sorted(directory.rglob("*.o"))
        if objects:
            dep_object = objects[0]
            break
    return executable, dep_rlib, dep_object


def capture_rust_and_macho(
    collector: Collector,
    work: Path,
    *,
    want_cargo: bool,
    want_macho: bool,
    want_dwarfdump: bool,
    want_lldb: bool,
) -> None:
    base = work / "rust"
    app = base / "app"
    dep = base / "dep"
    target = base / "target"
    write_text(
        base / "Cargo.toml",
        "[workspace]\n"
        "members = [\"app\", \"dep\"]\n"
        "resolver = \"2\"\n"
        "\n"
        "[profile.dev]\n"
        "debug = 2\n"
        "incremental = false\n",
    )
    write_text(
        app / "Cargo.toml",
        "[package]\n"
        "name = \"capture-app\"\n"
        "version = \"0.0.0\"\n"
        "edition = \"2021\"\n"
        "\n"
        "[dependencies]\n"
        "dep = { path = \"../dep\" }\n",
    )
    write_text(
        dep / "Cargo.toml",
        "[package]\n"
        "name = \"dep\"\n"
        "version = \"0.0.0\"\n"
        "edition = \"2021\"\n",
    )
    dep_source = (
        "#[inline(never)]\n"
        "pub fn marker(input: &str) -> String {\n"
        "    let owed = input.len() + 7;\n"
        "    format!(\"{input} {owed}\")\n"
        "}\n"
    )
    write_text(dep / "src" / "lib.rs", dep_source)
    write_text(
        app / "src" / "main.rs",
        "fn main() {\n"
        "    let value = dep::marker(\"capture\");\n"
        "    println!(\"{value}\");\n"
        "}\n",
    )
    write_text(
        collector.fixtures / "rust" / "Cargo.toml",
        (base / "Cargo.toml").read_text(encoding="utf-8"),
    )
    write_text(
        collector.fixtures / "rust" / "dep" / "src" / "lib.rs",
        dep_source,
    )
    write_text(
        collector.fixtures / "rust" / "app" / "src" / "main.rs",
        (app / "src" / "main.rs").read_text(encoding="utf-8"),
    )
    marker_line = dep_source.splitlines().index("    let owed = input.len() + 7;") + 1
    marker_text = "    let owed = input.len() + 7;"

    cargo = collector.resolve_tool("cargo")
    rustc = collector.resolve_tool("rustc")
    if not cargo or not rustc:
        collector.add_error(
            "rust", RuntimeError("the Rust toolchain (cargo/rustc) is unavailable")
        )
        return
    cargo_env = {
        "CARGO_TARGET_DIR": str(target),
        "CARGO_INCREMENTAL": "0",
        "CARGO_HOME": str(base / "cargo-home"),
        "RUSTFLAGS": "",
        "RUST_BACKTRACE": "0",
    }
    rustup_home = os.environ.get("RUSTUP_HOME")
    if rustup_home:
        cargo_env["RUSTUP_HOME"] = rustup_home

    def cap(
        sample_id: str,
        group: str,
        argv: Iterable[str],
        *,
        expected: str = "zero",
        required: bool = False,
        notes: str = "",
        timeout: int = DEFAULT_TIMEOUT,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
    ) -> dict:
        overrides = dict(cargo_env)
        if env:
            overrides.update(env)
        return collector.capture(
            SampleSpec(
                sample_id,
                group,
                tuple(argv),
                cwd or str(base),
                expected=expected,
                required=required,
                notes=notes,
                timeout_seconds=timeout,
                env=overrides,
            )
        )

    cap(
        "cargo.version_verbose",
        "cargo",
        (cargo, "--version", "--verbose"),
        required=True,
        timeout=60,
    )
    cap(
        "rustc.version_verbose",
        "cargo",
        (rustc, "-vV"),
        required=True,
        timeout=60,
    )
    cap(
        "cargo.metadata_no_deps",
        "cargo",
        (cargo, "metadata", "--format-version", "1", "--no-deps", "--offline"),
        required=True,
        timeout=120,
    )
    clean = cap(
        "cargo.build_json_clean",
        "cargo",
        (cargo, "build", "--offline", "--message-format=json"),
        required=True,
        timeout=180,
    )
    if not clean["expectation_met"]:
        collector.add_limitation(
            "cargo clean build failed; skipping dependent Rust/Mach-O/DWARF/LLDB probes"
        )
        return
    fresh = cap(
        "cargo.build_json_fresh",
        "cargo",
        (cargo, "build", "--offline", "--message-format=json"),
        required=True,
        timeout=180,
    )
    if not fresh["expectation_met"]:
        collector.add_limitation(
            "cargo fresh build failed; skipping dependent Rust/Mach-O/DWARF/LLDB probes"
        )
        return
    cap(
        "cargo.build_verbose_fresh",
        "cargo",
        (cargo, "build", "--offline", "-v"),
        timeout=120,
    )
    cap(
        "cargo.tree",
        "cargo",
        (cargo, "tree", "--offline"),
        timeout=60,
    )
    cap(
        "cargo.metadata_full",
        "cargo",
        (cargo, "metadata", "--format-version", "1", "--offline"),
        timeout=120,
    )

    executable, dep_rlib, dep_object = find_project_paths(collector, clean, target)
    app_exe = executable or (target / "debug" / "capture-app")
    dep_rlib_path = dep_rlib or (target / "debug" / "libdep.rlib")
    if executable is None:
        collector.add_limitation("Cargo JSON did not name an executable; using the expected path")

    caller_source = base / "caller.rs"
    caller_source_text = (
        "fn main() {\n"
        "    let value = dep::marker(\"capture\");\n"
        "    println!(\"PROVENANCE_CALLED {value}\");\n"
        "}\n"
    )
    write_text(caller_source, caller_source_text)
    write_text(collector.fixtures / "rust" / "caller.rs", caller_source_text)
    caller_exe = base / "diagnostic-caller"
    caller_argv = [
        rustc,
        "--edition",
        "2021",
        "-C",
        "debuginfo=0",
        "-C",
        "metadata=ferun-capture-caller",
        "-C",
        "strip=none",
        "-o",
        str(caller_exe),
        str(caller_source),
        "--extern",
        f"dep={dep_rlib_path}",
        "-L",
        f"dependency={target / 'debug'}",
    ]
    if dep_object:
        caller_argv.extend(
            [
                "-L",
                f"dependency={dep_object.parent}",
                "-L",
                f"native={dep_object.parent}",
            ]
        )
    caller_record = cap(
        "cargo.rustc_compile_extern",
        "cargo",
        caller_argv,
        required=True,
        notes=(
            "scenario compile_unit shape: stock rustc, debuginfo=0, exact "
            "rlib via --extern, dependency/native search dirs; caller prints "
            "PROVENANCE_CALLED at runtime"
        ),
        timeout=120,
    )
    caller_ok = caller_record["expectation_met"]
    if not caller_ok:
        collector.add_limitation(
            "external caller compile failed; LLDB probes on the caller are skipped"
        )

    c_base = work / "c"
    c_source = c_base / "capture.c"
    c_source_text = (
        "#include <stdio.h>\n"
        "\n"
        "__attribute__((noinline)) int capture_marker(int input) {\n"
        "    int owed = input + 7;\n"
        "    return owed;\n"
        "}\n"
        "\n"
        "int main(void) {\n"
        "    int value = capture_marker(35);\n"
        "    printf(\"%d\\n\", value);\n"
        "    return value == 42 ? 0 : 1;\n"
        "}\n"
    )
    write_text(c_source, c_source_text)
    write_text(collector.fixtures / "c" / "capture.c", c_source_text)
    c_marker_line = c_source_text.splitlines().index("    int owed = input + 7;") + 1
    c_unsigned = c_base / "capture-c-unsigned"
    c_object = c_base / "capture-c-unsigned.o"
    c_ok = False
    c_object_ok = False
    if want_macho or want_dwarfdump or want_lldb:
        c_compile = cap(
            "macho.clang_compile_unsigned",
            "macho",
            (
                "/usr/bin/clang",
                "-g",
                "-O0",
                "-Wl,-no_adhoc_codesign",
                "-o",
                str(c_unsigned),
                str(c_source),
            ),
            required=True,
            timeout=120,
        )
        c_ok = c_compile["expectation_met"]
        if not c_ok:
            collector.add_limitation(
                "C executable compile failed; dependent C probes are skipped"
            )
        c_object_compile = cap(
            "macho.clang_compile_object",
            "macho",
            (
                "/usr/bin/clang",
                "-g",
                "-O0",
                "-c",
                "-o",
                str(c_object),
                str(c_source),
            ),
            required=True,
            timeout=120,
        )
        c_object_ok = c_object_compile["expectation_met"]
        if not c_object_ok:
            collector.add_limitation(
                "C object compile failed; dependent C object probes are skipped"
            )

    if want_macho:
        cap("macho.file_app", "macho", ("/usr/bin/file", str(app_exe)), required=True)
        cap("macho.otool_L_app", "macho", ("/usr/bin/otool", "-L", str(app_exe)), required=True)
        cap("macho.otool_l_app", "macho", ("/usr/bin/otool", "-l", str(app_exe)))
        cap("macho.otool_hv_app", "macho", ("/usr/bin/otool", "-hv", str(app_exe)))
        cap("macho.size_app", "macho", ("/usr/bin/size", str(app_exe)))
        cap("macho.nm_gU_app", "macho", ("/usr/bin/nm", "-gU", str(app_exe)))
        cap(
            "macho.codesign_display_app",
            "macho",
            ("/usr/bin/codesign", "-dvvv", str(app_exe)),
            required=True,
        )
        cap(
            "macho.codesign_verify_app",
            "macho",
            ("/usr/bin/codesign", "--verify", "--strict", "--verbose=4", str(app_exe)),
            required=True,
        )
        cap(
            "macho.codesign_entitlements_app",
            "macho",
            ("/usr/bin/codesign", "-d", "--entitlements", ":-", str(app_exe)),
        )
        cap("macho.file_dep_rlib", "macho", ("/usr/bin/file", str(dep_rlib_path)))
        cap("macho.otool_l_dep_rlib", "macho", ("/usr/bin/otool", "-l", str(dep_rlib_path)))
        if dep_object:
            cap("macho.file_dep_object", "macho", ("/usr/bin/file", str(dep_object)))
            cap("macho.otool_l_dep_object", "macho", ("/usr/bin/otool", "-l", str(dep_object)))
            cap("macho.size_dep_object", "macho", ("/usr/bin/size", str(dep_object)))

        if c_ok:
            cap(
                "macho.file_c_unsigned",
                "macho",
                ("/usr/bin/file", str(c_unsigned)),
                required=True,
            )
            cap("macho.otool_L_c_unsigned", "macho", ("/usr/bin/otool", "-L", str(c_unsigned)))
            cap("macho.otool_l_c_unsigned", "macho", ("/usr/bin/otool", "-l", str(c_unsigned)))
            cap(
                "macho.codesign_display_c_unsigned",
                "macho",
                ("/usr/bin/codesign", "-dvvv", str(c_unsigned)),
                expected="nonzero",
                required=True,
                notes="built with -Wl,-no_adhoc_codesign to capture the unsigned shape",
            )
            cap(
                "macho.codesign_verify_c_unsigned",
                "macho",
                ("/usr/bin/codesign", "--verify", "--strict", "--verbose=4", str(c_unsigned)),
                expected="nonzero",
            )
            cap(
                "macho.codesign_entitlements_c_unsigned",
                "macho",
                ("/usr/bin/codesign", "-d", "--entitlements", ":-", str(c_unsigned)),
                expected="nonzero",
            )
            cap(
                "macho.codesign_sign_c",
                "macho",
                (
                    "/usr/bin/codesign",
                    "--force",
                    "--sign",
                    "-",
                    "--timestamp=none",
                    str(c_unsigned),
                ),
                required=True,
            )
            cap("macho.file_c_signed", "macho", ("/usr/bin/file", str(c_unsigned)))
            cap(
                "macho.codesign_display_c_signed",
                "macho",
                ("/usr/bin/codesign", "-dvvv", str(c_unsigned)),
                required=True,
            )
            cap(
                "macho.codesign_verify_c_signed",
                "macho",
                ("/usr/bin/codesign", "--verify", "--strict", "--verbose=4", str(c_unsigned)),
                required=True,
            )
            cap(
                "macho.codesign_entitlements_c_signed",
                "macho",
                ("/usr/bin/codesign", "-d", "--entitlements", ":-", str(c_unsigned)),
            )
        if c_object_ok:
            cap("macho.file_c_object", "macho", ("/usr/bin/file", str(c_object)), required=True)
            cap("macho.otool_l_c_object", "macho", ("/usr/bin/otool", "-l", str(c_object)))

    if want_dwarfdump:
        dwarfdump = "/usr/bin/xcrun"
        cap(
            "dwarfdump.debug_info_app",
            "dwarfdump",
            (dwarfdump, "dwarfdump", "--debug-info", str(app_exe)),
            notes="linked executable; macOS may keep CU data only in object files",
        )
        cap(
            "dwarfdump.debug_line_app",
            "dwarfdump",
            (dwarfdump, "dwarfdump", "--debug-line", str(app_exe)),
        )
        cap(
            "dwarfdump.uuid_app",
            "dwarfdump",
            (dwarfdump, "dwarfdump", "--uuid", str(app_exe)),
        )
        cap(
            "dwarfdump.debug_info_rlib",
            "dwarfdump",
            (dwarfdump, "dwarfdump", "--debug-info", str(dep_rlib_path)),
            required=True,
            notes="the scenario parser selects the exact rlib from Cargo JSON",
        )
        cap(
            "dwarfdump.debug_line_rlib",
            "dwarfdump",
            (dwarfdump, "dwarfdump", "--debug-line", str(dep_rlib_path)),
            required=True,
        )
        cap(
            "dwarfdump.debug_frame_rlib",
            "dwarfdump",
            (dwarfdump, "dwarfdump", "--debug-frame", str(dep_rlib_path)),
        )
        if dep_object:
            cap(
                "dwarfdump.debug_info_dep_object",
                "dwarfdump",
                (dwarfdump, "dwarfdump", "--debug-info", str(dep_object)),
                required=True,
            )
            cap(
                "dwarfdump.debug_line_dep_object",
                "dwarfdump",
                (dwarfdump, "dwarfdump", "--debug-line", str(dep_object)),
                required=True,
            )
            cap(
                "dwarfdump.debug_frame_dep_object",
                "dwarfdump",
                (dwarfdump, "dwarfdump", "--debug-frame", str(dep_object)),
            )
        if c_ok:
            cap(
                "dwarfdump.debug_info_c",
                "dwarfdump",
                (dwarfdump, "dwarfdump", "--debug-info", str(c_unsigned)),
                notes="linked executable; macOS may keep CU data only in object files",
            )
            cap(
                "dwarfdump.debug_line_c",
                "dwarfdump",
                (dwarfdump, "dwarfdump", "--debug-line", str(c_unsigned)),
            )
            cap(
                "dwarfdump.debug_frame_c",
                "dwarfdump",
                (dwarfdump, "dwarfdump", "--debug-frame", str(c_unsigned)),
            )
        if c_object_ok:
            cap(
                "dwarfdump.debug_info_c_object",
                "dwarfdump",
                (dwarfdump, "dwarfdump", "--debug-info", str(c_object)),
                required=True,
                notes="tiny C object with a compact DWARF CU and source line",
            )
            cap(
                "dwarfdump.debug_line_c_object",
                "dwarfdump",
                (dwarfdump, "dwarfdump", "--debug-line", str(c_object)),
                required=True,
            )
            cap(
                "dwarfdump.debug_frame_c_object",
                "dwarfdump",
                (dwarfdump, "dwarfdump", "--debug-frame", str(c_object)),
            )

    if want_lldb and caller_ok:
        lldb_home = base / "lldb-home"
        lldb_home.mkdir(parents=True, exist_ok=True)
        lldb_env = {"HOME": str(lldb_home)}
        rust_scenario = collector.commands / "lldb-rust-scenario.lldb"
        write_text(
            rust_scenario,
            "settings set target.process.stop-on-sharedlibrary-events false\n"
            "settings set interpreter.prompt-on-quit false\n"
            f'breakpoint set --file "{dep / "src" / "lib.rs"}" --line {marker_line}\n'
            "run\n"
            "frame info\n"
            "script import lldb; f=lldb.frame; le=(f.GetLineEntry() if f else None); "
            'print("PROVENANCE_DISPLAYED=%s:%s" % '
            "(le.GetFileSpec().fullpath if le else \"none\", "
            "le.GetLine() if le else 0))\n"
            "script import lldb; f=lldb.frame; le=(f.GetLineEntry() if f else None); "
            "p=(le.GetFileSpec().fullpath if le else \"\"); "
            "n=(le.GetLine() if le else 0); "
            "ci=lldb.debugger.GetCommandInterpreter(); "
            "ro=lldb.SBCommandReturnObject(); "
            "ci.HandleCommand('source list -f \"%s\" -l %d -c 5' % (p, max(1, n - 2)), ro); "
            'print("PROVENANCE_SOURCE_BEGIN"); print(ro.GetOutput()); '
            'print("PROVENANCE_SOURCE_END"); '
            'print("PROVENANCE_SOURCE_ERR_BEGIN"); print(ro.GetError() or ""); '
            'print("PROVENANCE_SOURCE_ERR_END")\n'
            "continue\n"
            "quit\n",
        )
        cap(
            "lldb.rust_scenario",
            "lldb",
            ("/usr/bin/lldb", "--batch", "--source", str(rust_scenario), str(caller_exe)),
            required=True,
            notes=(
                "scenario-one lldb_command_file shape on the external rustc "
                f"caller (not the Cargo app); source {dep / 'src' / 'lib.rs'}:"
                f"{marker_line} {marker_text!r}; caller prints PROVENANCE_CALLED"
            ),
            timeout=180,
            env=lldb_env,
        )
        rust_stack = collector.commands / "lldb-rust-stack.lldb"
        write_text(
            rust_stack,
            "settings set target.process.stop-on-sharedlibrary-events false\n"
            "settings set interpreter.prompt-on-quit false\n"
            f'breakpoint set --file "{dep / "src" / "lib.rs"}" --line {marker_line}\n'
            "run\n"
            "frame info\n"
            "frame variable\n"
            "image lookup -v -a $pc\n"
            "bt\n"
            "quit\n",
        )
        cap(
            "lldb.rust_stack",
            "lldb",
            ("/usr/bin/lldb", "--batch", "--source", str(rust_stack), str(caller_exe)),
            required=True,
            notes=(
                "debug/function/file/stack on the external rustc caller: "
                "frame info, image lookup, bt"
            ),
            timeout=180,
            env=lldb_env,
        )
        cap(
            "lldb.rust_symbol_lookup",
            "lldb",
            (
                "/usr/bin/lldb",
                "--batch",
                "--no-lldbinit",
                "-o",
                "image lookup -n dep::marker",
                "-o",
                "quit",
                str(caller_exe),
            ),
            notes="function/symbol lookup shape on the external rustc caller",
            timeout=180,
            env=lldb_env,
        )
        if c_ok:
            c_commands = collector.commands / "lldb-c-probe.lldb"
            write_text(
                c_commands,
                "settings set target.process.stop-on-sharedlibrary-events false\n"
                "settings set interpreter.prompt-on-quit false\n"
                "breakpoint set --name capture_marker\n"
                "run\n"
                "frame info\n"
                "frame variable\n"
                "image lookup -v -a $pc\n"
                "bt\n"
                "source list --count 5\n"
                "quit\n",
            )
            cap(
                "lldb.c_probe",
                "lldb",
                ("/usr/bin/lldb", "--batch", "--source", str(c_commands), str(c_unsigned)),
                required=True,
                notes=(
                    f"tiny C fixture; source {c_source}:{c_marker_line} "
                    f"{c_source_text.splitlines()[c_marker_line - 1]!r}"
                ),
                timeout=180,
                env=lldb_env,
            )


def main(argv: list[str]) -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(
        description="Capture exact hosted macOS external-command samples for PR #5"
    )
    parser.add_argument("--out", default=None, help="artifact directory to write")
    parser.add_argument(
        "--groups",
        default=None,
        help="comma-separated groups to run; default all",
    )
    parser.add_argument("--list-groups", action="store_true", help="print groups and exit")
    args = parser.parse_args(argv)
    if args.list_groups:
        print("\n".join(GROUP_ORDER))
        return 0
    if not args.out:
        parser.error("--out is required unless --list-groups is used")
    if os.environ.get("GITHUB_ACTIONS") != "true":
        parser.error(
            "capture requires a GitHub-hosted runner (GITHUB_ACTIONS=true); "
            "it creates an APFS image and a transient LaunchAgent"
        )
    runner_temp_raw = os.environ.get("RUNNER_TEMP")
    if not runner_temp_raw or not Path(runner_temp_raw).is_absolute():
        parser.error("RUNNER_TEMP must be an absolute hosted-runner path")
    runner_temp = Path(runner_temp_raw).resolve()
    out = Path(args.out).resolve()
    if out != runner_temp and runner_temp not in out.parents:
        parser.error("--out must be under RUNNER_TEMP")
    selected = split_groups(args.groups)
    # Never reuse or recursively delete a caller-selected directory.  Allocate
    # one fresh private work tree under the hosted runner's temporary root.
    work = Path(
        tempfile.mkdtemp(prefix="ferun-capture-work-", dir=runner_temp)
    ).resolve()
    collector = Collector(out, work)

    def want(group: str) -> bool:
        return selected is None or group in selected

    phases: list[tuple[str, Callable[[], None]]] = []
    if want("meta"):
        phases.append(("meta", lambda: capture_meta(collector)))
    if want("disk"):
        phases.append(("disk", lambda: capture_disk(collector)))
    if want("volume"):
        phases.append(("volume", lambda: capture_volume(collector, work)))
    if want("launchctl"):
        phases.append(("launchctl", lambda: capture_launchctl(collector, work)))
    if want("git"):
        phases.append(("git", lambda: capture_git(collector, work)))
    if any(want(group) for group in ("cargo", "macho", "dwarfdump", "lldb")):
        phases.append(
            (
                "rust",
                lambda: capture_rust_and_macho(
                    collector,
                    work,
                    want_cargo=want("cargo"),
                    want_macho=want("macho"),
                    want_dwarfdump=want("dwarfdump"),
                    want_lldb=want("lldb"),
                ),
            )
        )
    for name, phase in phases:
        try:
            phase()
        except Exception as error:
            collector.add_error(name, error)
            print(f"phase {name} failed: {type(error).__name__}: {error}", file=sys.stderr)
            traceback.print_exc()

    try:
        manifest = collector.write_artifacts()
    finally:
        shutil.rmtree(work, ignore_errors=True)
    summary = manifest["summary"]
    print(
        "capture summary: "
        f"total={summary['total']} met={summary['expectation_met']} "
        f"required_failures={len(summary['required_failures'])} "
        f"withheld={summary['withheld']} "
        f"errors={len(manifest['errors'])} ok={manifest['ok']}",
        flush=True,
    )
    if summary["withheld_ids"]:
        print(
            "security-withheld samples: " + ", ".join(summary["withheld_ids"]),
            flush=True,
        )
    if summary["required_failures"]:
        print(
            "required failures: " + ", ".join(summary["required_failures"]),
            file=sys.stderr,
        )
    return 0 if manifest["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
