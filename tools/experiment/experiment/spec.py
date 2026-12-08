"""Runner, filesystem, and toolchain specifications.

This is the first thing every hosted job records.  It is intentionally
factual: it reports what the runner actually looks like instead of assuming
that a label implies a particular kernel, filesystem, or CoW capability.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import SPEC_SCHEMA
from .materialize import probe_cow
from .util import env_subset, host_summary, now_unix_ms, utc_now_iso


def _cmd(argv: List[str], timeout: int = 30) -> Dict[str, Any]:
    try:
        completed = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return {
            "argv": argv,
            "exit_code": completed.returncode,
            "stdout": completed.stdout.strip(),
            "stderr": completed.stderr.strip(),
        }
    except FileNotFoundError:
        return {"argv": argv, "error": "not found"}
    except subprocess.TimeoutExpired:
        return {"argv": argv, "error": "timeout"}
    except Exception as err:  # pragma: no cover - defensive
        return {"argv": argv, "error": str(err)}


def _memory_bytes() -> Optional[int]:
    try:
        if sys.platform == "darwin":
            out = subprocess.run(
                ["sysctl", "-n", "hw.memsize"], capture_output=True, text=True, timeout=20
            ).stdout.strip()
            return int(out) if out else None
        if os.name == "nt":
            import ctypes

            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(stat)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                return int(stat.ullTotalPhys)
            return None
        with open("/proc/meminfo", "r", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) * 1024
    except Exception:
        return None
    return None


def _cpu_model() -> Optional[str]:
    try:
        if sys.platform == "darwin":
            out = subprocess.run(
                ["sysctl", "-n", "machdep.cpu.brand_string"],
                capture_output=True,
                text=True,
                timeout=20,
            ).stdout.strip()
            return out or None
        if sys.platform.startswith("linux"):
            with open("/proc/cpuinfo", "r", encoding="utf-8") as handle:
                for line in handle:
                    if line.lower().startswith("model name") or line.lower().startswith(
                        "hardware"
                    ):
                        return line.split(":", 1)[1].strip()
        if os.name == "nt":
            out = subprocess.run(
                ["wmic", "cpu", "get", "name"],
                capture_output=True,
                text=True,
                timeout=20,
            ).stdout
            lines = [line.strip() for line in out.splitlines() if line.strip()]
            return lines[1] if len(lines) > 1 else None
    except Exception:
        return None
    return None


def _filesystem_details(root: Path) -> Dict[str, Any]:
    usage = shutil.disk_usage(root)
    details: Dict[str, Any] = {
        "root": str(root),
        "exists": root.exists(),
        "total_bytes": int(usage.total),
        "used_bytes": int(usage.used),
        "free_bytes": int(usage.free),
    }
    if root.exists():
        probe = probe_cow(root)
        details["cow"] = probe.as_dict()
        details["filesystem"] = probe.filesystem
    if sys.platform == "darwin":
        details["diskutil"] = _cmd(["diskutil", "info", str(root)])
        details["df"] = _cmd(["df", "-k", str(root)])
    elif os.name == "nt":
        drive = (root.resolve().drive or "C:") + "\\"
        details["fsutil"] = _cmd(["fsutil", "fsinfo", "volumeinfo", drive])
        details["volumes"] = _cmd(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-Volume | Select-Object DriveLetter,FileSystem,Size,SizeRemaining | ConvertTo-Json",
            ]
        )
    else:
        details["findmnt"] = _cmd(["findmnt", "-T", str(root), "-J"])
        details["df"] = _cmd(["df", "-k", str(root)])
    return details


def capture_spec(root: os.PathLike, *, include_cow_probe: bool = True) -> Dict[str, Any]:
    root_path = Path(root)
    root_path.mkdir(parents=True, exist_ok=True)
    fs = _filesystem_details(root_path) if include_cow_probe else {
        "root": str(root_path),
        "exists": root_path.exists(),
    }
    env_names = [
        "RUNNER_NAME",
        "RUNNER_OS",
        "RUNNER_ARCH",
        "RUNNER_IMAGE",
        "RUNNER_TEMP",
        "ImageOS",
        "ImageVersion",
        "GITHUB_ACTIONS",
        "GITHUB_WORKFLOW",
        "GITHUB_JOB",
        "GITHUB_RUN_ID",
        "GITHUB_SHA",
        "CI",
        "CARGO_HOME",
        "CARGO_TARGET_DIR",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "SCCACHE_DIR",
        "CARGO_NET_OFFLINE",
        "CARGO_INCREMENTAL",
    ]
    spec = {
        "schema": SPEC_SCHEMA,
        "captured_at": utc_now_iso(),
        "captured_unix_ms": now_unix_ms(),
        "host": host_summary(),
        "memory_bytes": _memory_bytes(),
        "cpu_model": _cpu_model(),
        "root": str(root_path.resolve()),
        "filesystem": fs,
        "toolchain": {
            "rustc_version": _cmd(["rustc", "--version", "--verbose"]),
            "cargo_version": _cmd(["cargo", "--version", "--verbose"]),
            "rustup": _cmd(["rustup", "show", "active-toolchain"]),
            "git_version": _cmd(["git", "--version"]),
            "python": sys.version,
            "python_executable": sys.executable,
        },
        "environment": env_subset(env_names),
        "os_readout": {
            "uname": _cmd(["uname", "-a"]) if os.name != "nt" else None,
            "sw_vers": _cmd(["sw_vers"]) if sys.platform == "darwin" else None,
            "systeminfo": _cmd(["systeminfo"]) if os.name == "nt" else None,
        },
    }
    return spec
