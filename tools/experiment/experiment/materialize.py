"""Copy-on-write snapshots that preserve Cargo-relevant file state.

Cargo incremental/fingerprint freshness is driven by file paths, mtimes, and
inode/link topology.  A snapshot therefore must preserve:

* exact absolute paths when it is restored (the caller owns that policy),
* mtimes with nanosecond precision,
* permission bits,
* symlinks as symlinks,
* hard-link groups as hard-link groups.

The copy primitive is native CoW when the destination filesystem supports it
(APFS clonefile, XFS/btrfs FICLONE, ReFS block cloning).  A physical copy is
only allowed after a capability probe says CoW is unavailable; if the probe
says CoW is supported but a clone fails, this module raises instead of
silently falling back.
"""

from __future__ import annotations

import ctypes
import errno
import hashlib
import os
import shutil
import stat
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Dict, List, Optional, Tuple

FICLONE = 0x40049409
AT_FDCWD = -2


class SnapshotError(RuntimeError):
    pass


class CowUnsupported(SnapshotError):
    pass


@dataclass(frozen=True)
class CowResult:
    supported: bool
    method: str
    reason: str
    filesystem: str
    verified: bool = False

    def as_dict(self) -> dict:
        return {
            "supported": self.supported,
            "method": self.method,
            "reason": self.reason,
            "filesystem": self.filesystem,
            "verified": self.verified,
        }


def _refs_shared_extents(path: Path) -> Optional[bool]:
    """Ask ReFS whether any cluster of ``path`` has more than one reference."""
    try:
        out = subprocess.run(
            ["fsutil", "file", "queryExtentsAndRefCounts", str(path)],
            capture_output=True,
            text=True,
            timeout=60,
        ).stdout
    except Exception:
        return None
    refs = [int(m.group(1), 16) for m in re.finditer(r"Ref:\s*0x([0-9a-fA-F]+)", out)]
    if not refs:
        return None
    return any(ref > 1 for ref in refs)


def _errno_name(err: OSError) -> str:
    name = errno.errorcode.get(err.errno or 0)
    return f"{name or 'ERRNO'}: {err}"


def _volume_filesystem(path: Path) -> str:
    """Best-effort filesystem kind without shelling out on every file."""
    path = path.resolve()
    if os.name == "nt":
        drive = path.drive or (str(path)[:2] if str(path)[:2].endswith(":") else "")
        if not drive:
            return "unknown"
        try:
            out = subprocess.run(
                ["fsutil", "fsinfo", "volumeinfo", drive + "\\"],
                capture_output=True,
                text=True,
                timeout=30,
            ).stdout
            for line in out.splitlines():
                if "File System Name" in line:
                    return line.split(":", 1)[1].strip().lower()
        except Exception:
            return "unknown"
        return "unknown"
    try:
        if sys.platform == "darwin":
            out = subprocess.run(
                ["mount"], capture_output=True, text=True, timeout=30
            ).stdout
            best_mount = ""
            best_fs = "unknown"
            for line in out.splitlines():
                if " on " not in line or " (" not in line:
                    continue
                mount = line.split(" on ", 1)[1].split(" (", 1)[0]
                fs = line.split(" (", 1)[1].split(",", 1)[0].strip().lower()
                if str(path).startswith(mount) and len(mount) >= len(best_mount):
                    best_mount = mount
                    best_fs = fs
            return best_fs
        out = subprocess.run(
            ["stat", "-f", "-c", "%T", str(path)],
            capture_output=True,
            text=True,
            timeout=30,
        ).stdout.strip()
        return out.lower() if out else "unknown"
    except Exception:
        return "unknown"


def _macos_clonefile(src: Path, dst: Path) -> None:
    libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    fn = libc.clonefile
    fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32]
    fn.restype = ctypes.c_int
    if fn(os.fsencode(src), os.fsencode(dst), 0) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), str(dst))


def _linux_ficlone(src: Path, dst: Path) -> None:
    import fcntl

    src_fd = os.open(src, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    try:
        dst_fd = os.open(
            dst,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0),
            0o600,
        )
        try:
            fcntl.ioctl(dst_fd, FICLONE, src_fd)
        finally:
            os.close(dst_fd)
    finally:
        os.close(src_fd)


def _windows_copyfile(src: Path, dst: Path) -> None:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    fn = kernel32.CopyFileW
    fn.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_int]
    fn.restype = ctypes.c_int
    if fn(str(src), str(dst), 1) == 0:
        raise OSError(ctypes.get_last_error(), "CopyFileW failed", str(dst))


def clone_file(src: Path, dst: Path, method: str) -> None:
    """Clone one regular file with the selected native primitive."""
    if method == "clonefile":
        if sys.platform != "darwin":
            raise CowUnsupported(f"clonefile requested on {sys.platform}")
        _macos_clonefile(src, dst)
    elif method == "ficlone":
        if not sys.platform.startswith("linux"):
            raise CowUnsupported(f"FICLONE requested on {sys.platform}")
        _linux_ficlone(src, dst)
    elif method == "refs-block-clone":
        if os.name != "nt":
            raise CowUnsupported("ReFS block clone requested on non-Windows")
        _windows_copyfile(src, dst)
    elif method == "copy":
        shutil.copyfile(src, dst)
    else:
        raise CowUnsupported(f"unknown clone method {method}")


def probe_cow(path: Path) -> CowResult:
    """Probe CoW on the filesystem that contains ``path``.

    The probe creates two small files *in the destination directory*; it does
    not rely on files elsewhere on the volume.  The source is cloned into a
    destination and bytes are compared before both files are removed.
    """
    path = path.resolve()
    path.mkdir(parents=True, exist_ok=True)
    fs = _volume_filesystem(path)
    stamp = f"{os.getpid()}-{time.time_ns()}"
    src = path / f".ferun-cow-probe-src-{stamp}"
    dst = path / f".ferun-cow-probe-dst-{stamp}"
    try:
        src.write_bytes(b"ferun cow probe\n")
        if sys.platform == "darwin":
            methods = ["clonefile"]
        elif sys.platform.startswith("linux"):
            methods = ["ficlone"]
        elif os.name == "nt":
            # CopyFileW only block-clones on ReFS; verify the volume advertises
            # the capability before claiming a clone.
            supports = False
            try:
                out = subprocess.run(
                    ["fsutil", "fsinfo", "volumeinfo", path.drive + "\\"],
                    capture_output=True,
                    text=True,
                    timeout=30,
                ).stdout
                supports = "Supports Block Cloning" in out and "ReFS" in out
            except Exception:
                supports = False
            methods = ["refs-block-clone"] if supports else []
        else:
            methods = []
        for method in methods:
            if dst.exists():
                dst.unlink()
            try:
                clone_file(src, dst, method)
                if dst.read_bytes() != src.read_bytes():
                    raise SnapshotError("CoW probe clone content mismatch")
                if method == "refs-block-clone":
                    shared = _refs_shared_extents(dst)
                    if shared is True:
                        return CowResult(
                            True,
                            method,
                            "CopyFileW clone shares ReFS clusters (refcount > 1)",
                            fs,
                            verified=True,
                        )
                    if shared is False:
                        return CowResult(
                            False,
                            "copy",
                            "CopyFileW produced an independent copy (no shared extents)",
                            fs,
                            verified=True,
                        )
                    return CowResult(
                        False,
                        "copy",
                        "CopyFileW succeeded but ReFS extent refcounts were not "
                        "parseable; treating CoW as unverified",
                        fs,
                        verified=False,
                    )
                return CowResult(
                    True, method, "native clone probe succeeded", fs, verified=True
                )
            except (OSError, CowUnsupported):
                continue
        return CowResult(False, "copy", "no supported native clone primitive", fs)
    finally:
        for p in (src, dst):
            try:
                p.unlink()
            except FileNotFoundError:
                pass


def _set_metadata(src: os.stat_result, dst: Path, *, is_dir: bool) -> None:
    """Apply mode and nanosecond timestamps without following symlinks."""
    try:
        if is_dir and os.name != "nt":
            os.chmod(dst, stat.S_IMODE(src.st_mode))
        else:
            os.chmod(dst, stat.S_IMODE(src.st_mode))
    except OSError:
        if os.name != "nt":
            raise
    try:
        os.utime(
            dst,
            ns=(src.st_atime_ns, src.st_mtime_ns),
            follow_symlinks=False,
        )
    except (NotImplementedError, OSError):
        if os.name == "nt" and is_dir:
            os.utime(dst, ns=(src.st_atime_ns, src.st_mtime_ns))


def _symlink_metadata(path: Path) -> os.stat_result:
    return os.stat(path, follow_symlinks=False)


def _unique_key(stat_result: os.stat_result) -> Tuple[int, int]:
    return (int(getattr(stat_result, "st_dev", 0)), int(stat_result.st_ino))


def _is_regular(stat_result: os.stat_result) -> bool:
    return stat.S_ISREG(stat_result.st_mode)

def _relative(path: Path, root: Path) -> str:
    return PurePosixPath(path.relative_to(root)).as_posix()


class Snapshotter:
    def __init__(self, method: str, root: Path) -> None:
        self.method = method
        self.root = root
        self.entries: List[dict] = []
        self.hardlinks: Dict[Tuple[int, int], str] = {}
        self.cow_files = 0
        self.copied_files = 0
        self.hardlink_files = 0
        self.symlinks = 0
        self.dirs = 0
        self.bytes = 0
        self.allocated = 0
        self.errors: List[str] = []

    def copy_tree(self, src_root: Path, dst_root: Path) -> None:
        src_root = src_root.resolve()
        dst_root = dst_root.resolve()
        if not src_root.is_dir():
            raise SnapshotError(f"snapshot source is not a directory: {src_root}")
        dst_root.mkdir(parents=True, exist_ok=True)
        self._walk(src_root, dst_root, src_root)

    def _walk(self, src_dir: Path, dst_dir: Path, src_root: Path) -> None:
        entries = sorted(os.scandir(src_dir), key=lambda e: e.name)
        for entry in entries:
            src = Path(entry.path)
            dst = dst_dir / entry.name
            st = _symlink_metadata(src)
            rel = _relative(src, src_root)
            try:
                if stat.S_ISLNK(st.st_mode):
                    target = os.readlink(src)
                    os.symlink(target, dst)
                    try:
                        os.utime(
                            dst,
                            ns=(st.st_atime_ns, st.st_mtime_ns),
                            follow_symlinks=False,
                        )
                    except (NotImplementedError, OSError):
                        pass
                    self.symlinks += 1
                    self.entries.append(
                        {
                            "path": rel,
                            "kind": "symlink",
                            "target": target,
                            "size": 0,
                            "mtime_ns": st.st_mtime_ns,
                            "mode": stat.S_IMODE(st.st_mode),
                            "method": "symlink",
                        }
                    )
                elif stat.S_ISDIR(st.st_mode):
                    dst.mkdir()
                    self.dirs += 1
                    self._walk(src, dst, src_root)
                    _set_metadata(st, dst, is_dir=True)
                    self.entries.append(
                        {
                            "path": rel,
                            "kind": "dir",
                            "size": 0,
                            "mtime_ns": st.st_mtime_ns,
                            "mode": stat.S_IMODE(st.st_mode),
                            "method": "dir",
                        }
                    )
                elif _is_regular(st):
                    self._copy_regular(src, dst, st, rel)
                else:
                    raise SnapshotError(
                        f"unsupported special file in snapshot: {src} "
                        f"(mode {oct(st.st_mode)})"
                    )
            except Exception as err:
                self.errors.append(f"{rel}: {err}")
                raise

    def _copy_regular(
        self, src: Path, dst: Path, st: os.stat_result, rel: str
    ) -> None:
        key = _unique_key(st)
        nlink = int(getattr(st, "st_nlink", 1))
        if nlink > 1 and key in self.hardlinks:
            os.link(self.hardlinks[key], dst)
            self.hardlink_files += 1
            self.entries.append(
                {
                    "path": rel,
                    "kind": "file",
                    "size": int(st.st_size),
                    "mtime_ns": st.st_mtime_ns,
                    "mode": stat.S_IMODE(st.st_mode),
                    "method": "hardlink",
                    "link_group": self.hardlinks[key],
                    "inode": key[1],
                }
            )
            return
        if key in self.hardlinks:
            # A hard-link group was already represented by an earlier path.
            os.link(self.hardlinks[key], dst)
            self.hardlink_files += 1
            method = "hardlink"
        else:
            if self.method == "copy":
                clone_file(src, dst, "copy")
                self.copied_files += 1
                method = "copy"
                if dst.stat().st_size != st.st_size:
                    raise SnapshotError(f"copy size mismatch for {src}")
            else:
                try:
                    clone_file(src, dst, self.method)
                except OSError as err:
                    raise SnapshotError(
                        f"CoW clone failed for {src} with {self.method}: {_errno_name(err)}; "
                        "refusing to silently fall back to a physical copy"
                    ) from err
                self.cow_files += 1
                method = self.method
                if dst.stat().st_size != st.st_size:
                    raise SnapshotError(f"clone size mismatch for {src}")
            if nlink > 1:
                self.hardlinks[key] = str(dst)
        _set_metadata(st, dst, is_dir=False)
        self.bytes += int(st.st_size)
        allocated = int(getattr(st, "st_blocks", 0)) * 512
        self.allocated += allocated
        self.entries.append(
            {
                "path": rel,
                "kind": "file",
                "size": int(st.st_size),
                "mtime_ns": st.st_mtime_ns,
                "mode": stat.S_IMODE(st.st_mode),
                "method": method,
                "link_group": self.hardlinks.get(key),
                "inode": key[1],
            }
        )

    def manifest(self, elapsed_ms: float) -> dict:
        return {
            "schema": "ferun.experiment.snapshot/v1",
            "method": self.method,
            "root": str(self.root),
            "elapsed_ms": round(elapsed_ms, 3),
            "counts": {
                "dirs": self.dirs,
                "files": self.cow_files + self.copied_files,
                "hardlinks": self.hardlink_files,
                "symlinks": self.symlinks,
                "bytes": self.bytes,
                "allocated_bytes_estimate": self.allocated,
            },
            "entries": self.entries,
        }


def snapshot_tree(src_root: os.PathLike, dst_root: os.PathLike, *, method: str = "auto") -> dict:
    """Materialize ``src_root`` at ``dst_root`` preserving Cargo state.

    ``method='auto'`` probes the destination parent and uses the native CoW
    primitive it reports.  ``method='copy'`` is the explicit unsupported
    fallback used by tests and for filesystems without CoW.
    """
    src = Path(src_root)
    dst = Path(dst_root)
    started = time.monotonic()
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        try:
            if any(dst.iterdir()):
                raise SnapshotError(f"snapshot destination is not empty: {dst}")
        except NotADirectoryError as err:
            raise SnapshotError(f"snapshot destination is not a directory: {dst}") from err
    fs = _volume_filesystem(dst.parent)
    if method == "auto":
        probe_dir = dst.parent
        probe = probe_cow(probe_dir)
        method = probe.method if probe.supported else "copy"
    else:
        probe = CowResult(method != "copy", method, "explicit", fs)
    if method != "copy":
        src_dev = os.stat(src).st_dev
        dst_dev = os.stat(dst.parent).st_dev
        if src_dev != dst_dev:
            raise SnapshotError(
                f"snapshot crosses filesystems ({src_dev} -> {dst_dev}); CoW cannot preserve sharing"
            )
    snapshotter = Snapshotter(method, dst)
    snapshotter.copy_tree(src, dst)
    elapsed = (time.monotonic() - started) * 1000.0
    manifest = snapshotter.manifest(elapsed)
    manifest["probe"] = probe.as_dict()
    manifest["source"] = str(src)
    manifest["destination"] = str(dst)
    return manifest


def structural_manifest(root: os.PathLike) -> dict:
    """Metadata-only manifest used to verify a restored Cargo state.

    Hard links are represented by a stable group label (the first relative
    path seen for that inode).  We deliberately do not hash the whole target
    here: hashing every multi-gigabyte artifact would dominate the experiment.
    CoW byte correctness is covered by ``probe_cow`` and unit tests; this
    manifest proves path/mtime/mode/link topology equality.
    """
    root = Path(root)
    entries: List[dict] = []
    groups: Dict[Tuple[int, int], str] = {}
    total = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        base = Path(dirpath)
        for name in dirnames + filenames:
            p = base / name
            st = _symlink_metadata(p)
            rel = _relative(p, root)
            if stat.S_ISLNK(st.st_mode):
                # Symlink mtimes are not a Cargo freshness input and are not
                # portable to every platform; content/target and link itself
                # are what the manifest verifies.
                entries.append(
                    {
                        "path": rel,
                        "kind": "symlink",
                        "target": os.readlink(p),
                    }
                )
            elif stat.S_ISDIR(st.st_mode):
                entries.append(
                    {
                        "path": rel,
                        "kind": "dir",
                        "mtime_ns": st.st_mtime_ns,
                        "mode": stat.S_IMODE(st.st_mode),
                    }
                )
            elif stat.S_ISREG(st.st_mode):
                key = _unique_key(st)
                if int(getattr(st, "st_nlink", 1)) > 1 and key not in groups:
                    groups[key] = rel
                entries.append(
                    {
                        "path": rel,
                        "kind": "file",
                        "size": int(st.st_size),
                        "mtime_ns": st.st_mtime_ns,
                        "mode": stat.S_IMODE(st.st_mode),
                        "link_group": groups.get(key),
                    }
                )
                total += int(st.st_size)
            else:
                entries.append({"path": rel, "kind": "special", "mode": st.st_mode})
    entries.sort(key=lambda e: e["path"])
    return {
        "schema": "ferun.experiment.structural-manifest/v1",
        "root": str(root),
        "file_bytes": total,
        "entries_sha256": hashlib.sha256(
            canonical_json_bytes(entries)
        ).hexdigest(),
        "entries": entries,
    }


def canonical_json_bytes(value: object) -> bytes:
    import json

    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def compare_structural(expected: dict, actual: dict) -> dict:
    """Compare two manifests and return a compact equality verdict."""
    exp = {e["path"]: e for e in expected.get("entries", [])}
    act = {e["path"]: e for e in actual.get("entries", [])}
    missing = sorted(set(exp) - set(act))
    extra = sorted(set(act) - set(exp))
    mismatched: List[str] = []
    fields = ("kind", "size", "mtime_ns", "mode", "target", "link_group")
    for path in sorted(set(exp) & set(act)):
        for field in fields:
            if exp[path].get(field) != act[path].get(field):
                mismatched.append(f"{path}:{field}")
                break
    return {
        "equal": not missing and not extra and not mismatched,
        "missing": missing[:20],
        "extra": extra[:20],
        "mismatched": mismatched[:20],
        "counts": {
            "expected": len(exp),
            "actual": len(act),
            "missing": len(missing),
            "extra": len(extra),
            "mismatched": len(mismatched),
        },
        "expected_sha256": expected.get("entries_sha256"),
        "actual_sha256": actual.get("entries_sha256"),
    }


def remove_tree(path: os.PathLike) -> None:
    """Remove a tree even if Cargo left read-only files behind."""
    p = Path(path)
    if not p.exists():
        return
    if p.is_symlink():
        p.unlink()
        return

    def onerror(func, arg, excinfo):  # pragma: no cover - platform permissions
        try:
            os.chmod(arg, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
            func(arg)
        except Exception:
            raise

    shutil.rmtree(p, onerror=onerror)


def disk_usage(path: os.PathLike) -> dict:
    usage = shutil.disk_usage(path)
    return {
        "path": str(path),
        "total_bytes": int(usage.total),
        "used_bytes": int(usage.used),
        "free_bytes": int(usage.free),
    }


def tree_usage(path: os.PathLike) -> dict:
    """Logical bytes and unique allocated bytes for a tree (hardlinks once)."""
    root = Path(path)
    files = 0
    dirs = 0
    links = 0
    logical = 0
    allocated = 0
    seen: set = set()
    if not root.exists():
        return {"path": str(root), "exists": False}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirs += len(dirnames)
        for name in filenames:
            p = Path(dirpath) / name
            try:
                st = _symlink_metadata(p)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                links += 1
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            files += 1
            logical += int(st.st_size)
            key = _unique_key(st)
            if int(getattr(st, "st_nlink", 1)) > 1:
                if key in seen:
                    continue
                seen.add(key)
            allocated += int(getattr(st, "st_blocks", 0)) * 512
    return {
        "path": str(root),
        "exists": True,
        "dirs": dirs,
        "files": files,
        "symlinks": links,
        "logical_bytes": logical,
        "allocated_bytes_estimate": allocated,
    }


def now_ns() -> int:
    return time.time_ns()
