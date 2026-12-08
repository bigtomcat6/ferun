"""Small, dependency-free helpers shared by the experiment harness."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional


def now_unix_ms() -> int:
    return int(time.time() * 1000)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def monotonic_ms() -> float:
    return time.monotonic() * 1000.0


def sha256_file(path: os.PathLike, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sha256_json(value: Any) -> str:
    return sha256_bytes(canonical_json_bytes(value))


def read_json(path: os.PathLike, default: Any = None) -> Any:
    p = Path(path)
    if not p.exists():
        return default
    with p.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def write_json(path: os.PathLike, value: Any) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + f".tmp-{os.getpid()}")
    with tmp.open("w", encoding="utf-8") as handle:
        json.dump(value, handle, indent=2, sort_keys=True, ensure_ascii=False)
        handle.write("\n")
    os.replace(tmp, p)
    return p


def append_jsonl(path: os.PathLike, value: Any) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(value, sort_keys=True, ensure_ascii=False) + "\n")
        handle.flush()


def read_jsonl(path: os.PathLike) -> List[Any]:
    p = Path(path)
    if not p.exists():
        return []
    out: List[Any] = []
    with p.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError as err:
                out.append({"_json_error": str(err), "_raw": line[:1000]})
    return out


def tail_text(path: os.PathLike, limit: int = 4000) -> str:
    p = Path(path)
    if not p.exists():
        return ""
    with p.open("rb") as handle:
        try:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - limit))
        except OSError:
            pass
        return handle.read().decode("utf-8", "replace")


def human_bytes(value: Optional[int]) -> str:
    if value is None:
        return "unknown"
    size = float(value)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024.0 or unit == "TiB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024.0
    return f"{value} B"


def median(values: Iterable[float]) -> Optional[float]:
    vals = sorted(float(v) for v in values)
    if not vals:
        return None
    mid = len(vals) // 2
    if len(vals) % 2:
        return vals[mid]
    return (vals[mid - 1] + vals[mid]) / 2.0


def percentile(values: Iterable[float], pct: float) -> Optional[float]:
    vals = sorted(float(v) for v in values)
    if not vals:
        return None
    if len(vals) == 1:
        return vals[0]
    rank = (len(vals) - 1) * pct
    lower = int(rank)
    upper = min(lower + 1, len(vals) - 1)
    weight = rank - lower
    return vals[lower] * (1.0 - weight) + vals[upper] * weight


def sanitize_component(value: str) -> str:
    return "".join(c if c.isalnum() or c in "-._" else "-" for c in value)


def host_summary() -> Dict[str, Any]:
    return {
        "hostname": platform.node(),
        "system": platform.system(),
        "release": platform.release(),
        "version": platform.version(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "python": sys.version.split()[0],
        "python_executable": sys.executable,
        "cpu_count": os.cpu_count(),
    }


def env_subset(names: Iterable[str]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for name in names:
        value = os.environ.get(name)
        if value is not None:
            out[name] = value
    return out


def rmtree_force(path: os.PathLike) -> None:
    from .materialize import remove_tree

    remove_tree(path)


def ensure_empty_dir(path: os.PathLike) -> Path:
    p = Path(path)
    if p.exists():
        if any(p.iterdir()):
            raise RuntimeError(f"directory is not empty: {p}")
    else:
        p.mkdir(parents=True)
    return p


def free_path(path: os.PathLike) -> Dict[str, int]:
    usage = shutil.disk_usage(path)
    return {
        "total": int(usage.total),
        "used": int(usage.used),
        "free": int(usage.free),
    }
