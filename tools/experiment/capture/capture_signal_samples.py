#!/usr/bin/env python3
"""Capture exact parser signals on a disposable Intel macOS runner.

This is a deliberately small companion to ``capture_apfs_identity.py``.  It
does not install or run Ferun, touch a LaunchAgent or any other service, run
the benchmark, or run a preflight.  It records only:

* ``/usr/bin/mdutil -s`` against a known-missing private path under
  ``RUNNER_TEMP``.  Hosted run 47977579704 proved that this prints
  ``Error: invalid path`` on stdout and exits zero, so it is retained as a
  status-zero invalid-path negative, not as the production non-zero gate;
* ``/usr/bin/mdutil`` with no argv, a deliberate usage error.  This exercises
  the non-zero status branch only and is explicitly not a normal ``-s path``
  invocation; no genuinely non-zero normal status path is known;
* ``/usr/bin/stat -f %z`` against a freshly written scratch file whose exact
  size is known.

Raw stdout, stderr, and exit status are stored byte-for-byte.  The manifest
records argv, cwd, hashes, the scratch subject, the exact macOS build, the
runner image, and the GitHub run identity.  It never dumps the ambient
environment and records no secret.

Usage:
    capture_signal_samples.py --out ARTIFACT_DIR
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

SCHEMA = "ferun.signal-sample-capture/v1"
MDUTIL = "/usr/bin/mdutil"
STAT = "/usr/bin/stat"
SCRATCH_NAME = "stat-size-scratch.txt"
SCRATCH_BYTES = b"ferun\n"
WORK_PREFIX = "ferun-signal-work."
SAMPLE_TIMEOUT = 20


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_json(path: Path, payload: object) -> None:
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("w", encoding="utf-8", newline="\n") as stream:
        json.dump(payload, stream, indent=2, sort_keys=True)
        stream.write("\n")
    os.replace(temporary, path)


def prepare_out(value: str) -> Path:
    if not value or not os.path.isabs(value):
        raise ValueError(f"artifact output must be absolute: {value!r}")
    runner_temp = os.environ.get("RUNNER_TEMP")
    if not runner_temp or not os.path.isabs(runner_temp):
        raise ValueError("RUNNER_TEMP must be an absolute path")
    if os.path.islink(value):
        raise ValueError(f"artifact output must not be a symlink: {value!r}")
    temp_root = Path(os.path.realpath(runner_temp))
    out = Path(os.path.realpath(value))
    if out == temp_root or temp_root not in out.parents:
        raise ValueError(
            f"artifact output must be below RUNNER_TEMP: out={str(out)!r} "
            f"runner_temp={str(temp_root)!r}"
        )
    if out.exists():
        if not out.is_dir() or any(out.iterdir()):
            raise ValueError(
                f"artifact output must be an empty directory: {str(out)!r}"
            )
    else:
        out.mkdir(mode=0o700)
    return out


def prepare_work(runner_temp: Path) -> Path:
    work = Path(
        os.path.realpath(
            tempfile.mkdtemp(prefix=WORK_PREFIX, dir=str(runner_temp))
        )
    )
    if work.parent != runner_temp or not work.name.startswith(WORK_PREFIX):
        raise ValueError(f"work directory escaped RUNNER_TEMP: {str(work)!r}")
    work.chmod(0o700)
    return work


def remove_work(work: Path, runner_temp: Path) -> None:
    if work.parent != runner_temp or not work.name.startswith(WORK_PREFIX):
        return
    shutil.rmtree(work, ignore_errors=True)


def invalid_path_stdout(path: Path) -> bytes:
    """Exact Darwin ``mdutil -s`` stdout for a path mdutil cannot resolve."""

    return f"Error: invalid path `{path}'.\n".encode("utf-8")


def expectation_met(
    *,
    status: int,
    stdout: bytes,
    timed_out: bool,
    spawn_error: str | None,
    expected: str,
    expected_stdout: bytes | None,
) -> bool:
    if expected == "zero":
        status_ok = status == 0
    elif expected == "nonzero":
        status_ok = status != 0
    else:
        raise ValueError(f"unknown expectation: {expected!r}")
    return (
        status_ok
        and not timed_out
        and spawn_error is None
        and (expected_stdout is None or stdout == expected_stdout)
    )


def signal_sample_specs(missing: Path, scratch: Path) -> list[dict]:
    """The exact, testable capture plan for the signals mode."""

    return [
        {
            "sample_id": "mdutil.usage_no_argv",
            "argv": [MDUTIL],
            "expected": "nonzero",
            "notes": (
                "deliberate missing-argument usage error; this is not a normal "
                "`mdutil -s path` invocation and exercises only the non-zero "
                "status branch, because a genuinely non-zero normal status "
                "path is not known"
            ),
            "subject": {
                "kind": "usage_error",
                "argv": [MDUTIL],
            },
            "expected_stdout": None,
        },
        {
            "sample_id": "mdutil.missing_path",
            "argv": [MDUTIL, "-s", str(missing)],
            "expected": "zero",
            "notes": (
                "known-missing private temp path; hosted run 47977579704 "
                "proved mdutil prints `Error: invalid path` on stdout and "
                "exits zero, so this is a status-zero invalid-path negative, "
                "not the non-zero production gate"
            ),
            "subject": {
                "kind": "missing_path",
                "path": str(missing),
                "exists_before": False,
            },
            "expected_stdout": invalid_path_stdout(missing),
        },
        {
            "sample_id": "stat.size_exact",
            "argv": [STAT, "-f", "%z", str(scratch)],
            "expected": "zero",
            "notes": (
                "exact production stat_size argv and output for a scratch "
                "file whose byte size is known"
            ),
            "subject": {
                "kind": "scratch_file",
                "path": str(scratch),
                "bytes": len(SCRATCH_BYTES),
                "sha256": sha256_bytes(SCRATCH_BYTES),
                "content_utf8": SCRATCH_BYTES.decode("utf-8"),
            },
            "expected_stdout": f"{len(SCRATCH_BYTES)}\n".encode("ascii"),
        },
    ]


def base_environment(work: Path) -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin:/usr/sbin:/sbin"),
        "HOME": str(Path.home()),
        "TMPDIR": str(work / "tmp"),
        "LANG": "C",
        "LC_ALL": "C",
        "TZ": "UTC",
        "TERM": "dumb",
        "NO_COLOR": "1",
    }


def probe(argv: list[str], cwd: Path, env: dict[str, str]) -> dict:
    completed = subprocess.run(
        argv,
        cwd=str(cwd),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=SAMPLE_TIMEOUT,
        check=False,
    )
    stdout = completed.stdout or b""
    stderr = completed.stderr or b""
    return {
        "argv": argv,
        "status": completed.returncode,
        "stdout": stdout.decode("utf-8", "replace"),
        "stderr": stderr.decode("utf-8", "replace"),
        "stdout_sha256": sha256_bytes(stdout),
        "stderr_sha256": sha256_bytes(stderr),
    }


def capture_sample(
    out: Path,
    sample_id: str,
    argv: list[str],
    cwd: Path,
    env: dict[str, str],
    *,
    expected: str,
    notes: str,
    subject: dict,
    expected_stdout: bytes | None = None,
) -> dict:
    started = time.monotonic()
    status = 127
    stdout = b""
    stderr = b""
    timed_out = False
    spawn_error = None
    try:
        completed = subprocess.run(
            argv,
            cwd=str(cwd),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=SAMPLE_TIMEOUT,
            check=False,
        )
        status = completed.returncode
        stdout = completed.stdout or b""
        stderr = completed.stderr or b""
    except subprocess.TimeoutExpired as error:
        timed_out = True
        status = 124
        stdout = (
            error.stdout.encode() if isinstance(error.stdout, str)
            else error.stdout or b""
        )
        stderr = (
            error.stderr.encode() if isinstance(error.stderr, str)
            else error.stderr or b""
        )
    except OSError as error:
        spawn_error = str(error)
    duration_ms = int((time.monotonic() - started) * 1000)

    met = expectation_met(
        status=status,
        stdout=stdout,
        timed_out=timed_out,
        spawn_error=spawn_error,
        expected=expected,
        expected_stdout=expected_stdout,
    )

    stdout_path = f"raw/{sample_id}.stdout"
    stderr_path = f"raw/{sample_id}.stderr"
    status_path = f"raw/{sample_id}.status"
    (out / stdout_path).write_bytes(stdout)
    (out / stderr_path).write_bytes(stderr)
    (out / status_path).write_text(f"{status}\n", encoding="ascii")

    record = {
        "id": sample_id,
        "group": "signals",
        "argv": argv,
        "cwd": str(cwd),
        "expected": expected,
        "expected_stdout": (
            None if expected_stdout is None
            else {
                "text": expected_stdout.decode("utf-8", "replace"),
                "bytes": len(expected_stdout),
                "sha256": sha256_bytes(expected_stdout),
            }
        ),
        "required": True,
        "notes": notes,
        "subject": subject,
        "timeout_seconds": SAMPLE_TIMEOUT,
        "status": status,
        "timed_out": timed_out,
        "spawn_error": spawn_error,
        "duration_ms": duration_ms,
        "expectation_met": met,
        "published": True,
        "status_path": status_path,
        "stdout": {
            "path": stdout_path,
            "bytes": len(stdout),
            "sha256": sha256_bytes(stdout),
        },
        "stderr": {
            "path": stderr_path,
            "bytes": len(stderr),
            "sha256": sha256_bytes(stderr),
        },
        "captured_at": utc_now(),
    }
    print(
        f"[signals] {sample_id}: status={status} met={met}",
        flush=True,
    )
    return record


def assert_hosted() -> dict:
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise ValueError("this capture must run in GitHub Actions")
    if os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise ValueError("this capture requires a GitHub-hosted runner")
    if platform.system() != "Darwin":
        raise ValueError("this capture requires macOS")
    machine = os.uname().machine
    runner_arch = os.environ.get("RUNNER_ARCH")
    machine_ok = machine == "x86_64" and runner_arch in (None, "X64")
    assertion = {
        "expected": "x86_64",
        "observed": machine,
        "runner_arch": runner_arch,
        "ok": machine_ok,
    }
    if not machine_ok:
        raise ValueError(
            "refusing to capture: expected macos-26-intel (x86_64), "
            f"observed machine={machine!r} runner_arch={runner_arch!r}"
        )
    return assertion


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, help="fresh directory below RUNNER_TEMP")
    args = parser.parse_args(argv)

    report = {
        "schema": SCHEMA,
        "generated_at": utc_now(),
        "ok": False,
        "status": "failed",
        "errors": [],
        "argv": [sys.executable, *sys.argv],
        "samples": [],
    }
    out: Path | None = None
    work: Path | None = None
    runner_temp: Path | None = None
    try:
        runner_temp = Path(os.path.realpath(os.environ.get("RUNNER_TEMP", "")))
        out = prepare_out(args.out)
        (out / "raw").mkdir(mode=0o700)
        work = prepare_work(runner_temp)
        (work / "tmp").mkdir(mode=0o700)
        env = base_environment(work)
        report["provenance"] = {
            "command": [sys.executable, *sys.argv],
            "cwd": os.getcwd(),
            "runner": {
                "name": os.environ.get("RUNNER_NAME"),
                "os": os.environ.get("RUNNER_OS"),
                "arch": os.environ.get("RUNNER_ARCH"),
                "environment": os.environ.get("RUNNER_ENVIRONMENT"),
                "temp": str(runner_temp),
            },
            "image": {
                "ImageOS": os.environ.get("ImageOS"),
                "ImageVersion": os.environ.get("ImageVersion"),
            },
            "github": {
                "workflow": os.environ.get("GITHUB_WORKFLOW"),
                "job": os.environ.get("GITHUB_JOB"),
                "run_id": os.environ.get("GITHUB_RUN_ID"),
                "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
                "ref": os.environ.get("GITHUB_REF"),
                "ref_name": os.environ.get("GITHUB_REF_NAME"),
                "sha": os.environ.get("GITHUB_SHA"),
                "event_name": os.environ.get("GITHUB_EVENT_NAME"),
            },
            "macos": {
                "sw_vers": probe(["/usr/bin/sw_vers"], Path("/"), env),
                "uname_all": probe(["/usr/bin/uname", "-a"], Path("/"), env),
                "uname_machine": probe(["/usr/bin/uname", "-m"], Path("/"), env),
            },
            "python": {
                "version": platform.python_version(),
                "executable": sys.executable,
                "system": platform.system(),
                "release": platform.release(),
                "machine": platform.machine(),
            },
            "euid": os.geteuid(),
            "uid": os.getuid(),
        }
        report["provenance"]["machine_assertion"] = assert_hosted()
        report["environment"] = dict(env)

        missing = work / "mdutil-missing" / "absent"
        if os.path.lexists(missing):
            raise RuntimeError(f"missing mdutil path unexpectedly exists: {missing}")
        scratch = work / SCRATCH_NAME
        scratch.write_bytes(SCRATCH_BYTES)
        for spec in signal_sample_specs(missing, scratch):
            report["samples"].append(
                capture_sample(
                    out,
                    spec["sample_id"],
                    spec["argv"],
                    work,
                    env,
                    expected=spec["expected"],
                    notes=spec["notes"],
                    subject=spec["subject"],
                    expected_stdout=spec["expected_stdout"],
                )
            )
        if os.path.lexists(missing):
            raise RuntimeError(f"mdutil unexpectedly created the missing path: {missing}")

        failed = [
            sample["id"]
            for sample in report["samples"]
            if not sample["expectation_met"]
        ]
        report["summary"] = {
            "total": len(report["samples"]),
            "expectation_met": len(report["samples"]) - len(failed),
            "required_failures": failed,
        }
        report["ok"] = not failed
        report["status"] = "complete" if report["ok"] else "partial"
        if failed:
            report["errors"].append(
                "required sample expectation not met: " + ", ".join(failed)
            )
    except Exception as error:
        report["errors"].append(f"{type(error).__name__}: {error}")
        report["errors"].append(traceback.format_exc(limit=8))
        report["status"] = "failed"
    finally:
        if work is not None and runner_temp is not None:
            remove_work(work, runner_temp)

    try:
        if out is not None and out.is_dir():
            write_json(out / "manifest.json", report)
    except OSError as error:
        print(f"could not write manifest.json: {error}", file=sys.stderr)

    print(
        json.dumps(
            {
                "schema": report.get("schema"),
                "ok": report.get("ok"),
                "status": report.get("status"),
                "errors": report.get("errors"),
                "summary": report.get("summary"),
            },
            sort_keys=True,
        )
    )
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))