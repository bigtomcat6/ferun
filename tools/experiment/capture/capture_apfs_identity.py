#!/usr/bin/env python3
"""Capture the exact APFS volume/device identity observed on an Intel runner.

This is deliberately a small diagnostic collector, not a general benchmark
collector.  It creates one disposable sparse APFS image under RUNNER_TEMP,
attaches it at a private mountpoint, and records:

  * raw stdout, stderr, and status for diskutil/hdiutil/mount commands;
  * diskutil info -plist for the disposable volume, /, and Data;
  * hdiutil attach/info -plist around the attach lifecycle;
  * Python st_dev, statvfs f_fsid, and nofollow device-node st_rdev/mode;
  * parent/whole device nodes named by the actual diskutil/attach reports;
  * image, parent-directory, open mount FD, and backing-image metadata;
  * x86_64/macOS/runner provenance.

The raw global hdiutil/mount inventories are staged outside the upload
directory.  They are copied byte-for-byte only when all entries are known
stock entries or this run's exact fixture and no credential pattern matches.
A failed safety gate withholds the whole stdout/stderr stream; it never edits it.

The only disk mutation is the disposable image attach and its exact detach.
The image and mountpoint are removed with exact, guarded paths.  No service-manager invocation,
no product install, no scenario script, and no preflight run is involved.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import plistlib
import re
import stat
import subprocess
import sys
import tempfile
import time
import traceback

SCHEMA = "ferun.apfs-identity-capture/v1"
COMMANDS_SCHEMA = "ferun.apfs-identity-capture.commands/v1"
HDIUTIL = "/usr/bin/hdiutil"
DISKUTIL = "/usr/sbin/diskutil"
MOUNT = "/sbin/mount"
IMAGE_SIZE = "1g"
VOLUME_NAME = "FerunApfsIdentity"
IMAGE_NAME = "identity.sparseimage"
MOUNT_NAME = "mnt"
WORK_PREFIX = "ferun-apfs-work."
DISK_RE = re.compile(r"/dev/disk[0-9]+(?:s[0-9]+)*\Z")
DISKUTIL_FIELDS = (
    "MountPoint",
    "DeviceIdentifier",
    "DeviceNode",
    "FilesystemType",
    "FilesystemName",
    "FilesystemUserVisibleName",
    "FileSystemPersonality",
    "WholeDisk",
    "ParentWholeDisk",
    "APFSContainerReference",
    "APFSPhysicalStores",
    "VolumeUUID",
    "DiskUUID",
    "BusProtocol",
    "Internal",
    "Removable",
    "Writable",
)
SENSITIVE_PATTERNS = (
    re.compile(rb"(?i)https?://[^/\s:@]+:[^/\s@]+@"),
    re.compile(rb"(?i)\b(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|authorization)\b\s*[:=]\s*[^\s,;]+"),
    re.compile(rb"(?i)\b(?:ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|xox[baprs]-|AKIA[0-9A-Z]{16})"),
    re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(rb"(?i)\b(?:token|secret|password)=[^&\s]+"),
    re.compile(rb"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{12,}"),
)
# Exact stock paths observed in the hosted-raw inventory samples (47840685697).
SIRI_ASSET = (
    "/System/Library/AssetsV2/com_apple_MobileAsset_UAF_Siri_Understanding/"
    "purpose_auto/c10eb90af2d4996616c3cd0f6bac0833eb4925fa.asset"
)
PKI_ASSET = (
    "/System/Library/AssetsV2/com_apple_MobileAsset_PKITrustStore/"
    "purpose_auto/6dd55b0d06633a00de6f57ccb910a66a5ba2409a.asset"
)
STOCK_IMAGE_MOUNTS = {
    SIRI_ASSET + "/AssetData/Restore/UC_SIRI_ASR_ASSISTANT_EN_US_EN_US_MACVM_Cryptex.dmg": (
        SIRI_ASSET + "/.AssetData"
    ),
    PKI_ASSET + "/AssetData/Restore/SECUREPKITRUSTSTOREASSETS_SECUREPKITRUSTSTORE_Cryptex.dmg": (
        PKI_ASSET + "/.AssetData"
    ),
}
STOCK_DISK_MOUNTS = {
    "/",
    "/System/Volumes/VM",
    "/System/Volumes/Preboot",
    "/System/Volumes/Update",
    "/System/Volumes/xarts",
    "/System/Volumes/iSCPreboot",
    "/System/Volumes/Hardware",
    "/System/Volumes/Data",
    *STOCK_IMAGE_MOUNTS.values(),
}
STOCK_PSEUDO_MOUNTS = {
    "devfs": "/dev",
    "map auto_home": "/System/Volumes/Data/home",
}


def now_utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def as_bytes(value) -> bytes:
    if value is None:
        return b""
    if isinstance(value, bytes):
        return value
    return str(value).encode("utf-8", "replace")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    digest = hashlib.sha256()
    try:
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    finally:
        os.close(fd)
    return digest.hexdigest()


def slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "command"


def json_safe(value):
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, bytes):
        return {"bytes": len(value), "sha256": sha256_bytes(value)}
    if isinstance(value, dict):
        return {str(key): json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_safe(item) for item in value]
    return repr(value)


def file_type(mode: int) -> str:
    checks = (
        ("block", stat.S_ISBLK),
        ("character", stat.S_ISCHR),
        ("directory", stat.S_ISDIR),
        ("fifo", stat.S_ISFIFO),
        ("regular", stat.S_ISREG),
        ("socket", stat.S_ISSOCK),
        ("symlink", stat.S_ISLNK),
    )
    for name, predicate in checks:
        if predicate(mode):
            return name
    return "unknown"


def stat_record(info: os.stat_result) -> dict:
    rdev = int(getattr(info, "st_rdev", 0))
    record = {
        "st_dev": int(info.st_dev),
        "st_ino": int(info.st_ino),
        "st_mode": int(info.st_mode),
        "mode_octal": format(info.st_mode, "o"),
        "file_type": file_type(info.st_mode),
        "is_block": stat.S_ISBLK(info.st_mode),
        "is_char": stat.S_ISCHR(info.st_mode),
        "is_dir": stat.S_ISDIR(info.st_mode),
        "is_regular": stat.S_ISREG(info.st_mode),
        "is_symlink": stat.S_ISLNK(info.st_mode),
        "st_nlink": int(info.st_nlink),
        "st_uid": int(info.st_uid),
        "st_gid": int(info.st_gid),
        "st_size": int(info.st_size),
        "st_mtime_ns": int(info.st_mtime_ns),
        "st_blocks": int(getattr(info, "st_blocks", 0)),
        "st_rdev": rdev,
        "rdev_major": os.major(rdev),
        "rdev_minor": os.minor(rdev),
    }
    flags = getattr(info, "st_flags", None)
    if flags is not None:
        record["st_flags"] = int(flags)
    return record


def stat_path(path: str, *, follow: bool) -> dict:
    try:
        info = os.stat(path, follow_symlinks=follow)
    except OSError as error:
        return {
            "ok": False,
            "path": path,
            "follow": follow,
            "error": f"{type(error).__name__}: {error}",
        }
    return {"ok": True, "path": path, "follow": follow, "stat": stat_record(info)}


def fsid_int(value):
    if isinstance(value, int):
        return value
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def statvfs_record(target) -> dict:
    try:
        info = os.statvfs(target)
    except OSError as error:
        return {"ok": False, "error": f"{type(error).__name__}: {error}"}
    fsid = fsid_int(info.f_fsid)
    return {
        "ok": True,
        "f_bsize": int(info.f_bsize),
        "f_frsize": int(info.f_frsize),
        "f_blocks": int(info.f_blocks),
        "f_bfree": int(info.f_bfree),
        "f_bavail": int(info.f_bavail),
        "f_files": int(info.f_files),
        "f_ffree": int(info.f_ffree),
        "f_favail": int(info.f_favail),
        "f_fsid": fsid,
        "f_fsid_raw": repr(info.f_fsid) if fsid is None else None,
        "f_flag": int(info.f_flag),
        "f_namemax": int(info.f_namemax),
    }


def open_directory(path: str):
    flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    return fd, stat_record(os.fstat(fd))


def identity(record: dict) -> dict:
    fields = ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink")
    return {field: record.get(field) for field in fields}


def same_identity(left: dict, right: dict) -> bool:
    return all(left.get(field) == right.get(field) for field in ("st_dev", "st_ino"))


class CommandResult:
    def __init__(self, record: dict, stdout: bytes, stderr: bytes):
        self.record = record
        self.stdout = stdout
        self.stderr = stderr

    @property
    def status(self) -> int:
        return int(self.record["status"])


class Capture:
    """Write command streams privately, then publish only vetted streams."""

    def __init__(self, out: str, staging: str):
        self.out = out
        self.private_raw = os.path.join(staging, "raw")
        self.public_raw = os.path.join(out, "raw")
        os.makedirs(self.private_raw, mode=0o700, exist_ok=True)
        os.makedirs(self.public_raw, mode=0o700, exist_ok=True)
        self.records: list[dict] = []
        self.sequence = 0

    def run(self, name: str, argv: list[str], *, cwd: str | None = None,
            timeout: int = 120) -> CommandResult:
        self.sequence += 1
        stem = f"{self.sequence:03d}-{slug(name)}"
        started_at = now_utc()
        started = time.monotonic()
        timed_out = False
        spawn_error = None
        stdout = b""
        stderr = b""
        try:
            completed = subprocess.run(
                argv,
                cwd=cwd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=False,
                timeout=timeout,
            )
            stdout = completed.stdout or b""
            stderr = completed.stderr or b""
            status = int(completed.returncode)
        except subprocess.TimeoutExpired as error:
            stdout = as_bytes(error.stdout)
            stderr = as_bytes(error.stderr)
            status = 124
            timed_out = True
        except OSError as error:
            stderr = f"{type(error).__name__}: {error}".encode("utf-8", "replace")
            status = 127
            spawn_error = f"{type(error).__name__}: {error}"
        duration_ms = int((time.monotonic() - started) * 1000)
        private_paths = {}
        for stream_name, data in (("stdout", stdout), ("stderr", stderr),
                                  ("status", f"{status}\n".encode())):
            path = os.path.join(self.private_raw, f"{stem}.{stream_name}")
            with open(path, "wb") as stream:
                stream.write(data)
            private_paths[stream_name] = path
        record = {
            "id": name,
            "argv": list(argv),
            "cwd": cwd,
            "started_at": started_at,
            "duration_ms": duration_ms,
            "status": status,
            "timed_out": timed_out,
            "spawn_error": spawn_error,
            "published": False,
            "withheld": False,
            "withheld_reason": None,
            "private": private_paths,
        }
        self.records.append(record)
        return CommandResult(record, stdout, stderr)

    def publish(self, record: dict) -> None:
        if record.get("withheld"):
            return
        for stream_name in ("stdout", "stderr", "status"):
            source = record["private"][stream_name]
            target = os.path.join(
                self.public_raw,
                os.path.basename(source),
            )
            with open(source, "rb") as source_stream:
                data = source_stream.read()
            with open(target, "wb") as target_stream:
                target_stream.write(data)
            os.chmod(target, 0o600)
            record[f"{stream_name}_published"] = {
                "path": os.path.relpath(target, self.out),
                "bytes": len(data),
                "sha256": sha256_bytes(data),
            }
        record["published"] = True

    def withhold(self, record: dict, reason: str) -> None:
        record["published"] = False
        record["withheld"] = True
        record["withheld_reason"] = reason

    def write_commands(self) -> None:
        commands = []
        for record in self.records:
            item = {
                "id": record["id"],
                "argv": record["argv"],
                "cwd": record["cwd"],
                "started_at": record["started_at"],
                "duration_ms": record["duration_ms"],
                "status": record["status"],
                "timed_out": record["timed_out"],
                "spawn_error": record["spawn_error"],
                "published": record["published"],
                "withheld": record["withheld"],
                "withheld_reason": record["withheld_reason"],
            }
            for stream_name in ("stdout", "stderr", "status"):
                published = record.get(f"{stream_name}_published")
                if published is not None:
                    item[stream_name] = published
                else:
                    item[stream_name] = {
                        "withheld": record["withheld"],
                        "bytes": os.path.getsize(record["private"][stream_name]),
                    }
            commands.append(item)
        path = os.path.join(self.out, "commands.json")
        with open(path, "w", encoding="utf-8") as stream:
            json.dump({"schema": COMMANDS_SCHEMA, "commands": commands},
                      stream, indent=2, sort_keys=True)
            stream.write("\n")


def prepare_out(path: str) -> str:
    if not os.path.isabs(path):
        raise ValueError(f"artifact output must be absolute: {path!r}")
    real = os.path.realpath(path)
    temp_root = os.path.realpath(
        os.environ.get("RUNNER_TEMP") or tempfile.gettempdir()
    )
    if real == temp_root or os.path.commonpath((temp_root, real)) != temp_root:
        raise ValueError(
            f"artifact output must be below the runner temp root: "
            f"out={real!r} runner_temp={temp_root!r}"
        )
    if os.path.islink(path):
        raise ValueError(f"artifact output must not be a symlink: {path!r}")
    os.makedirs(path, mode=0o700, exist_ok=True)
    info = os.lstat(path)
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise ValueError(f"artifact output is not a real directory: {path!r}")
    if info.st_uid != os.geteuid():
        raise ValueError(
            f"artifact output is not owned by this user: "
            f"uid={info.st_uid!r} euid={os.geteuid()!r}"
        )
    return real


def prepare_work() -> str:
    temp_root = os.path.realpath(
        os.environ.get("RUNNER_TEMP") or tempfile.gettempdir()
    )
    path = os.path.realpath(tempfile.mkdtemp(prefix=WORK_PREFIX, dir=temp_root))
    if path == temp_root or os.path.commonpath((temp_root, path)) != temp_root:
        raise ValueError(f"work directory escaped runner temp: {path!r}")
    os.chmod(path, 0o700)
    info = os.lstat(path)
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != os.geteuid() or info.st_mode & 0o077):
        raise ValueError(
            f"work directory is not private: path={path!r} "
            f"mode={info.st_mode:o} uid={info.st_uid!r} euid={os.geteuid()!r}"
        )
    return path


def has_sensitive_bytes(data: bytes) -> str | None:
    for pattern in SENSITIVE_PATTERNS:
        match = pattern.search(data)
        if match is not None:
            return pattern.pattern.decode("utf-8", "replace")
    return None


def read_private(record: dict, stream_name: str) -> bytes:
    with open(record["private"][stream_name], "rb") as stream:
        return stream.read()


def sw_vers_fields(data: bytes) -> dict:
    fields = {}
    for line in data.decode("utf-8", "replace").splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            fields[key.strip()] = value.strip()
    return fields


def parse_mount_rows(data: bytes) -> list[dict]:
    rows = []
    for line in data.decode("utf-8", "replace").split("\n"):
        if not line:
            continue
        source, sep, rest = line.partition(" on ")
        target, options, _ = rest.rpartition(" (")
        if not (sep and options and line.endswith(")")):
            # Unrecognized lines must fail the publication gate.
            source = target = ""
        rows.append({"line": line, "source": source, "target": target})
    return rows


def parse_hdiutil_info(data: bytes) -> dict:
    try:
        payload = plistlib.loads(data)
    except Exception as error:
        return {"ok": False, "error": f"{type(error).__name__}: {error}"}
    images = payload.get("images") if isinstance(payload, dict) else None
    if not isinstance(images, list):
        return {"ok": False, "error": "plist has no images array"}
    return {"ok": True, "images": images}


def summarize_hdiutil_image(row: dict) -> dict:
    entities = row.get("system-entities")
    return {
        "image_path": row.get("image-path"),
        "owner_uid": row.get("owner-uid"),
        "writeable": row.get("writeable"),
        "blockcount": row.get("blockcount"),
        "blocksize": row.get("blocksize"),
        "system_entities": [
            {
                "dev_entry": item.get("dev-entry"),
                "mount_point": item.get("mount-point"),
                "content_hint": item.get("content-hint"),
                "volume_kind": item.get("volume-kind"),
            }
            for item in entities
            if isinstance(item, dict)
        ] if isinstance(entities, list) else None,
    }


def hdiutil_image_matches(info: dict, image_path: str) -> list[dict]:
    return [
        row for row in info.get("images", [])
        if isinstance(row, dict) and row.get("image-path") == image_path
    ]


def parse_attach(data: bytes, mount: str) -> dict:
    try:
        payload = plistlib.loads(data)
    except Exception as error:
        return {"ok": False, "error": f"{type(error).__name__}: {error}"}
    entities = payload.get("system-entities") if isinstance(payload, dict) else None
    if not isinstance(entities, list):
        return {"ok": False, "error": "attach plist has no system-entities array"}
    mounted = [
        row for row in entities
        if isinstance(row, dict) and row.get("mount-point") == mount
    ]
    all_entries = sorted({
        row.get("dev-entry") for row in entities
        if isinstance(row, dict) and isinstance(row.get("dev-entry"), str)
    })
    if len(mounted) != 1:
        return {
            "ok": False,
            "error": f"expected one mounted entity, observed {mounted!r}",
            "entities": [json_safe(row) for row in entities],
            "all_dev_entries": all_entries,
        }
    device = mounted[0].get("dev-entry")
    if not isinstance(device, str) or not DISK_RE.fullmatch(device):
        return {
            "ok": False,
            "error": f"mounted entity has no exact device node: {mounted[0]!r}",
            "entities": [json_safe(row) for row in entities],
            "all_dev_entries": all_entries,
        }
    return {
        "ok": True,
        "device": device,
        "mounted_entity": json_safe(mounted[0]),
        "entities": [json_safe(row) for row in entities],
        "all_dev_entries": all_entries,
    }


def parse_diskutil(result: CommandResult) -> dict:
    if result.status != 0:
        return {
            "ok": False,
            "status": result.status,
            "error": "diskutil exited nonzero",
        }
    try:
        report = plistlib.loads(result.stdout)
    except Exception as error:
        return {"ok": False, "error": f"{type(error).__name__}: {error}"}
    if not isinstance(report, dict):
        return {"ok": False, "error": f"plist root is {type(report).__name__}"}
    return {
        "ok": True,
        "report": report,
        "fields": {
            field: json_safe(report.get(field))
            for field in DISKUTIL_FIELDS
        },
    }


def collect_node(candidates: dict[str, set[str]], node, source: str) -> None:
    if not isinstance(node, str):
        return
    node = node.strip()
    if not node:
        return
    if not node.startswith("/dev/"):
        node = "/dev/" + node
    if not DISK_RE.fullmatch(node):
        return
    candidates.setdefault(node, set()).add(source)


def derive_nodes(report: dict, attach_entries: list[dict] | None = None) -> dict:
    candidates: dict[str, set[str]] = {}
    collect_node(candidates, report.get("DeviceNode"), "diskutil.DeviceNode")
    collect_node(candidates, report.get("DeviceIdentifier"),
                 "diskutil.DeviceIdentifier")
    collect_node(candidates, report.get("ParentWholeDisk"),
                 "diskutil.ParentWholeDisk")
    collect_node(candidates, report.get("APFSContainerReference"),
                 "diskutil.APFSContainerReference")
    stores = report.get("APFSPhysicalStores")
    if isinstance(stores, list):
        for row in stores:
            if isinstance(row, dict):
                collect_node(candidates, row.get("APFSPhysicalStore"),
                             "diskutil.APFSPhysicalStores")
    for row in attach_entries or []:
        if isinstance(row, dict):
            collect_node(candidates, row.get("dev-entry"),
                         "hdiutil.attach.system-entities")
    for node in list(candidates):
        whole = re.fullmatch(r"/dev/(disk[0-9]+)(?:s[0-9]+)+\Z", node)
        if whole is not None:
            collect_node(candidates, "/dev/" + whole.group(1),
                         "derived.whole-disk")
        parent = re.fullmatch(r"(/dev/disk[0-9]+(?:s[0-9]+)*)s[0-9]+\Z", node)
        if parent is not None:
            collect_node(candidates, parent.group(1),
                         "derived.parent-node")
    return {
        node: sorted(sources)
        for node, sources in sorted(candidates.items())
    }


def whole_from_node(node: str | None) -> str | None:
    if not isinstance(node, str):
        return None
    match = re.fullmatch(r"/dev/(disk[0-9]+)(?:s[0-9]+)*\Z", node)
    return "/dev/" + match.group(1) if match else None


def node_evidence(candidates: dict) -> dict:
    result = {}
    for node, sources in candidates.items():
        result[node] = {
            "path": node,
            "sources": sources,
            "stat_nofollow": stat_path(node, follow=False),
        }
    return result


def image_snapshot(capture: Capture, label: str, image: str,
                   parent_fd: int | None) -> dict:
    snapshot = {
        "label": label,
        "path": image,
        "lstat": stat_path(image, follow=False),
        "stat": stat_path(image, follow=True),
    }
    if parent_fd is not None:
        try:
            info = os.stat(os.path.basename(image), dir_fd=parent_fd,
                           follow_symlinks=False)
            snapshot["parent_fd_lstat"] = {
                "ok": True,
                "stat": stat_record(info),
            }
        except OSError as error:
            snapshot["parent_fd_lstat"] = {
                "ok": False,
                "error": f"{type(error).__name__}: {error}",
            }
    try:
        snapshot["sha256"] = {
            "ok": True,
            "sha256": sha256_file(image),
        }
    except OSError as error:
        snapshot["sha256"] = {
            "ok": False,
            "error": f"{type(error).__name__}: {error}",
        }
    return snapshot


def path_evidence(path: str, *, keep_fd: bool = False) -> tuple[dict, int | None]:
    evidence = {
        "path": path,
        "stat": stat_path(path, follow=True),
        "lstat": stat_path(path, follow=False),
        "statvfs": statvfs_record(path),
        "access": {
            "read": os.access(path, os.R_OK),
            "write": os.access(path, os.W_OK),
            "execute": os.access(path, os.X_OK),
        },
    }
    fd = None
    try:
        fd, fd_stat = open_directory(path)
        evidence["open_fd"] = {
            "ok": True,
            "fd": fd,
            "fstat": fd_stat,
            "fstatvfs": statvfs_record(fd),
        }
    except OSError as error:
        evidence["open_fd"] = {
            "ok": False,
            "error": f"{type(error).__name__}: {error}",
        }
    if fd is not None and not keep_fd:
        os.close(fd)
        fd = None
    return evidence, fd


def command_errors(capture: Capture, required_ids: set[str]) -> list[str]:
    errors = []
    for record in capture.records:
        if record["id"] in required_ids and record["status"] != 0:
            errors.append(
                f"{record['id']} exited {record['status']}"
                + (f": {record['spawn_error']}" if record["spawn_error"] else "")
            )
    return errors


REASON_CREDENTIAL = "credential_like_content"
REASON_UNRELATED = "unrelated_mount_row"
REASON_PARSE = "global_inventory_unparseable"
REASON_ABSENT = "global_stream_absent"
REASON_STDERR = "global_stderr_present"


def mount_row_safe(row: dict, mount: str) -> bool:
    if not isinstance(row, dict):
        return False
    target = row.get("target")
    source = row.get("source")
    if not isinstance(target, str) or not target or not isinstance(source, str):
        return False
    if DISK_RE.fullmatch(source):
        return target == mount or target in STOCK_DISK_MOUNTS
    return STOCK_PSEUDO_MOUNTS.get(source) == target


def hdiutil_image_row_safe(row: dict, image: str, mount: str) -> bool:
    if not isinstance(row, dict):
        return False
    image_path = row.get("image-path")
    if not isinstance(image_path, str) or not image_path:
        return False
    expected_mount = (
        mount if image_path == image else STOCK_IMAGE_MOUNTS.get(image_path)
    )
    if not expected_mount:
        return False
    entities = row.get("system-entities")
    return isinstance(entities, list) and all(
        isinstance(entity, dict)
        and isinstance(entity.get("dev-entry"), str)
        and DISK_RE.fullmatch(entity["dev-entry"])
        and entity.get("mount-point") in (None, expected_mount)
        for entity in entities
    )


def global_stream_gate(capture: Capture, image: str, mount: str) -> dict:
    """Classify the global hdiutil/mount streams without leaking their rows.

    full:     every row is stock-system or this run's disposable fixture.
    filtered: unrelated rows exist; raw streams stay private, and only safe
              system/fixture rows may appear in the report.
    withheld: credential-like bytes or an unparseable inventory; no global
              row bytes or derived inventory rows are published.

    Reason codes are fixed strings.  Offending paths/patterns are never logged.
    """
    global_ids = [
        record["id"] for record in capture.records
        if record["id"].startswith(("hdiutil_info", "mount"))
    ]
    if not global_ids:
        return {
            "mode": "absent",
            "published": False,
            "reason_code": REASON_ABSENT,
            "global_command_ids": [],
        }
    for record in capture.records:
        if record["id"] not in global_ids:
            continue
        for stream_name in ("stdout", "stderr"):
            if has_sensitive_bytes(read_private(record, stream_name)) is not None:
                return {
                    "mode": "withheld",
                    "published": False,
                    "reason_code": REASON_CREDENTIAL,
                    "global_command_ids": global_ids,
                }
        if read_private(record, "stderr").strip():
            # Stock inventory is silent on stderr.  Any diagnostic could name
            # an unrelated path, so keep the whole global stream private.
            return {
                "mode": "withheld",
                "published": False,
                "reason_code": REASON_STDERR,
                "global_command_ids": global_ids,
            }
    unrelated = False
    for record in capture.records:
        if not record["id"].startswith("hdiutil_info"):
            continue
        parsed = parse_hdiutil_info(read_private(record, "stdout"))
        if not parsed.get("ok"):
            return {
                "mode": "withheld",
                "published": False,
                "reason_code": REASON_PARSE,
                "global_command_ids": global_ids,
            }
        for row in parsed["images"]:
            if not hdiutil_image_row_safe(row, image, mount):
                unrelated = True
    for record in capture.records:
        if not record["id"].startswith("mount"):
            continue
        for row in parse_mount_rows(read_private(record, "stdout")):
            if not mount_row_safe(row, mount):
                unrelated = True
    if unrelated:
        return {
            "mode": "filtered",
            "published": False,
            "reason_code": REASON_UNRELATED,
            "global_command_ids": global_ids,
        }
    return {
        "mode": "full",
        "published": True,
        "reason_code": None,
        "global_command_ids": global_ids,
    }


def publish_evidence(capture: Capture, image: str, mount: str) -> dict:
    gate = global_stream_gate(capture, image, mount)
    for record in capture.records:
        if record["id"] in gate["global_command_ids"]:
            if gate["published"]:
                capture.publish(record)
            else:
                capture.withhold(record, gate["reason_code"])
        else:
            capture.publish(record)
    capture.write_commands()
    return {
        "mode": gate["mode"],
        "published": gate["published"],
        "reason_code": gate["reason_code"],
        "full_b_claim_possible": gate["published"],
        "scope": "hdiutil info -plist and mount stdout/stderr (all stages)",
        "withheld_command_ids": [] if gate["published"] else gate["global_command_ids"],
    }


def cleanup_attachment(capture: Capture, work: str, image: str, mount: str,
                       parent_fd: int | None, mount_fd: int | None,
                       saved_fd: int | None, device: str | None,
                       attached: bool, attach_attempted: bool,
                       mount_before: dict | None,
                       image_before: dict | None) -> dict:
    errors = []
    for name, fd in (("mount_fd", mount_fd), ("saved_fd", saved_fd)):
        if fd is not None:
            try:
                os.close(fd)
            except OSError as error:
                errors.append(f"close {name}: {type(error).__name__}: {error}")
    detach = None
    target = device
    # Query the live inventory even when attach returned timeout/nonzero: the
    # disk-image helper may have completed after the Python call was cut off.
    info_before_detach = None
    before_parsed: dict = {}
    image_present = False
    for attempt in range(4):
        name = "hdiutil_info_before_detach" if attempt == 0 else (
            f"hdiutil_info_before_detach_retry{attempt}"
        )
        info_before_detach = capture.run(name, [HDIUTIL, "info", "-plist"])
        before_parsed = parse_hdiutil_info(info_before_detach.stdout)
        image_present = False
        if before_parsed.get("ok"):
            matches = hdiutil_image_matches(before_parsed, image)
            image_present = bool(matches)
            if matches:
                # The unique image-path match is this run's disposable image.
                # Derive the detach target from that row, not from stale attach
                # stdout.  Prefer the exact mountpoint entity; otherwise use
                # the last device entry in the same row (the APFS volume).
                entities = matches[0].get("system-entities", [])
                exact = [
                    entity for entity in entities
                    if isinstance(entity, dict)
                    and entity.get("mount-point") == mount
                    and isinstance(entity.get("dev-entry"), str)
                    and DISK_RE.fullmatch(entity["dev-entry"])
                ]
                if exact:
                    target = exact[0]["dev-entry"]
                else:
                    candidates = [
                        entity.get("dev-entry") for entity in entities
                        if isinstance(entity, dict)
                        and isinstance(entity.get("dev-entry"), str)
                        and DISK_RE.fullmatch(entity["dev-entry"])
                    ]
                    target = candidates[-1] if candidates else None
            if image_present:
                break
        if not attach_attempted and not attached:
            break
        # A timed-out attach may still be completing in diskimages-helper.
        time.sleep(2)
    if image_present:
        if target is None:
            errors.append("cannot detach: exact disposable device is unknown")
        else:
            detach = capture.run("hdiutil_detach", [HDIUTIL, "detach", target],
                                 timeout=120)
            if detach.status != 0:
                time.sleep(1)
                detach = capture.run("hdiutil_detach_retry",
                                     [HDIUTIL, "detach", target], timeout=120)
            if detach.status != 0:
                errors.append(f"hdiutil detach exited {detach.status}")
            else:
                attached = False
    elif attached:
        if before_parsed.get("ok"):
            # The attach attempt left no matching image, so there is nothing
            # to detach; the exact file may still be removed below.
            attached = False
        else:
            errors.append("cannot prove exact disposable image is absent")
    elif attach_attempted and not before_parsed.get("ok"):
        errors.append("cannot prove attach attempt left no disposable image")
    info_after = capture.run("hdiutil_info_after_detach",
                             [HDIUTIL, "info", "-plist"])
    mount_after = capture.run("mount_after_detach", [MOUNT], cwd="/")
    info_parsed = parse_hdiutil_info(info_after.stdout)
    image_absent = False
    if info_parsed.get("ok"):
        image_absent = not hdiutil_image_matches(info_parsed, image)
    mount_rows = parse_mount_rows(mount_after.stdout)
    mount_absent = not any(row.get("target") == mount for row in mount_rows)
    mountpoint_after = stat_path(mount, follow=False)
    saved_lstat = None
    if isinstance(mount_before, dict):
        saved_lstat = mount_before.get("lstat")
    mountpoint_restored = bool(
        saved_lstat is not None
        and saved_lstat.get("ok")
        and mountpoint_after.get("ok")
        and same_identity(saved_lstat["stat"], mountpoint_after["stat"])
    )
    image_after = image_snapshot(capture, "after_detach", image, parent_fd)
    imageinfo_after = capture.run(
        "hdiutil_imageinfo_after_detach",
        [HDIUTIL, "imageinfo", "-plist", image],
        timeout=120,
    )
    image_identity_stable = bool(
        image_before is not None
        and image_before.get("lstat", {}).get("ok")
        and image_after.get("lstat", {}).get("ok")
        and identity(image_before["lstat"]["stat"])
        == identity(image_after["lstat"]["stat"])
    )
    attachment_cleared = bool(
        not attached and image_absent and mount_absent and mountpoint_restored
    )
    if not attachment_cleared:
        errors.append("attachment was not proven cleared; image/work retained")
    # Removal is intentionally separate: the private evidence directory must
    # survive until the publish gate has copied or withheld every stream.
    return {
        "detach_target": target,
        "detach": {
            "status": detach.status if detach is not None else None,
            "timed_out": detach.record["timed_out"] if detach is not None else None,
        },
        "hdiutil_info_before_detach": {
            "ok": before_parsed.get("ok"),
            "image_present": image_present,
            "error": before_parsed.get("error"),
        },
        "hdiutil_info_after": {
            "ok": info_parsed.get("ok"),
            "image_absent": image_absent,
            "error": info_parsed.get("error"),
        },
        "mount_after": {
            "mount_absent": mount_absent,
            "rows": len(mount_rows),
        },
        "mountpoint_after": mountpoint_after,
        "mountpoint_restored": mountpoint_restored,
        "image_after": image_after,
        "imageinfo_after_status": imageinfo_after.status,
        "image_identity_before": identity(image_before["lstat"]["stat"])
        if image_before and image_before.get("lstat", {}).get("ok") else None,
        "image_identity_after": identity(image_after["lstat"]["stat"])
        if image_after.get("lstat", {}).get("ok") else None,
        "image_identity_stable": image_identity_stable,
        "attachment_cleared": attachment_cleared,
        "image_unlinked": False,
        "mount_dir_removed": False,
        "work_dir_removed": False,
        "errors": errors,
    }


def remove_disposable(work: str, image: str, mount: str, parent_fd: int | None,
                      cleanup: dict) -> dict:
    """Remove only this run's exact image, mountpoint, and evidence paths."""
    errors = list(cleanup.get("errors", []))
    safe_shape = bool(
        work
        and os.path.basename(work).startswith(WORK_PREFIX)
        and os.path.dirname(image) == work
        and os.path.dirname(mount) == work
    )
    if not safe_shape:
        errors.append("refusing cleanup: work/image/mount shape is not this run")
    if safe_shape and cleanup.get("attachment_cleared"):
        # Exact paths only.  The parent FD is bound to this run's private work
        # directory, and both basenames are constants.
        try:
            if parent_fd is not None:
                os.unlink(os.path.basename(image), dir_fd=parent_fd)
            else:
                os.unlink(image)
            cleanup["image_unlinked"] = True
        except FileNotFoundError:
            cleanup["image_unlinked"] = True
        except OSError as error:
            errors.append(f"unlink image: {type(error).__name__}: {error}")
        # Close the directory FD before removing its directory; some Darwin
        # filesystems refuse rmdir while a descriptor is still open.
        if parent_fd is not None:
            try:
                os.close(parent_fd)
            except OSError:
                pass
            parent_fd = None
        try:
            os.rmdir(mount)
            cleanup["mount_dir_removed"] = True
        except FileNotFoundError:
            cleanup["mount_dir_removed"] = True
        except OSError as error:
            errors.append(f"rmdir mountpoint: {type(error).__name__}: {error}")
        evidence = os.path.join(work, "evidence")
        private_raw = os.path.join(evidence, "raw")
        try:
            if os.path.isdir(private_raw):
                for name in os.listdir(private_raw):
                    candidate = os.path.join(private_raw, name)
                    if not os.path.islink(candidate) and os.path.isfile(candidate):
                        os.unlink(candidate)
                os.rmdir(private_raw)
            if os.path.isdir(evidence):
                os.rmdir(evidence)
            if os.path.isdir(work):
                os.rmdir(work)
            cleanup["work_dir_removed"] = True
        except OSError as error:
            errors.append(f"rmdir work: {type(error).__name__}: {error}")
    if parent_fd is not None:
        try:
            os.close(parent_fd)
        except OSError:
            pass
    cleanup["errors"] = errors
    return cleanup


def base_report(out: str, work: str, argv: list[str]) -> dict:
    return {
        "schema": SCHEMA,
        "generated_at": now_utc(),
        "ok": False,
        "status": "failed",
        "errors": [],
        "warnings": [],
        "out": out,
        "work": work,
        "argv": argv,
    }


def provenance(capture: Capture, sw: CommandResult, uname_all: CommandResult,
               uname_machine: CommandResult, arch: CommandResult,
               python_version: CommandResult) -> dict:
    return {
        "command": [sys.executable, *sys.argv],
        "cwd": os.getcwd(),
        "runner": {
            "name": os.environ.get("RUNNER_NAME"),
            "os": os.environ.get("RUNNER_OS"),
            "arch": os.environ.get("RUNNER_ARCH"),
            "temp": os.environ.get("RUNNER_TEMP"),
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
            "sha": os.environ.get("GITHUB_SHA"),
            "event_name": os.environ.get("GITHUB_EVENT_NAME"),
        },
        "macos": {
            "sw_vers": sw_vers_fields(sw.stdout),
            "uname_all": uname_all.stdout.decode("utf-8", "replace").strip(),
            "uname_machine": uname_machine.stdout.decode("utf-8", "replace").strip(),
            "arch": arch.stdout.decode("utf-8", "replace").strip(),
        },
        "python": {
            "version": python_version.stdout.decode("utf-8", "replace").strip(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "executable": sys.executable,
        },
        "euid": os.geteuid(),
        "uid": os.getuid(),
    }


def build_authority(report: dict, mount_path: str, measurements: dict,
                    reports: dict, nodes: dict, attach: dict,
                    info_attached: dict, mount_rows: list[dict],
                    parent_stat: dict, parent_fd_stat: dict,
                    image_lstat: dict, mount_fd_initial: dict | None,
                    mount_fd_final: dict | None,
                    saved_fd_stat: dict | None) -> dict:
    checks: dict[str, bool] = {}
    details: dict[str, dict] = {}
    per_path = {}
    device = attach.get("device")
    mount_sources = [
        row.get("source") for row in mount_rows
        if row.get("target") == mount_path
    ]
    nodes_by_path = {}
    for path, parsed in reports.items():
        fields = parsed.get("fields", {})
        device_node = fields.get("DeviceNode")
        node = device_node if isinstance(device_node, str) else None
        nodes_by_path[path] = node
        path_stat = measurements[path]["stat"].get("stat", {})
        fsid = measurements[path]["statvfs"].get("f_fsid")
        node_stat = nodes.get(node, {}).get("stat_nofollow", {}).get("stat", {})
        rdev = node_stat.get("st_rdev")
        st_dev = path_stat.get("st_dev")
        per_path[path] = {
            "filesystem_st_dev": st_dev,
            "filesystem_f_fsid": fsid,
            "device_node": node,
            "device_node_st_dev": node_stat.get("st_dev"),
            "device_node_st_rdev": rdev,
            "device_node_block": node_stat.get("is_block"),
            "rdev_equals_st_dev": rdev == st_dev,
            "rdev_equals_f_fsid": rdev == fsid,
            "f_fsid_equals_st_dev": fsid == st_dev,
            "whole_from_device_node": whole_from_node(node),
            "ParentWholeDisk": fields.get("ParentWholeDisk"),
            "APFSContainerReference": fields.get("APFSContainerReference"),
            "APFSPhysicalStores": fields.get("APFSPhysicalStores"),
        }
        checks[f"diskutil_mountpoint_exact:{path}"] = (
            fields.get("MountPoint") == path
        )
        checks[f"diskutil_device_node_exact:{path}"] = (
            isinstance(node, str)
            and node == "/dev/" + str(fields.get("DeviceIdentifier"))
        )
        checks[f"diskutil_node_regex:{path}"] = (
            isinstance(node, str) and DISK_RE.fullmatch(node) is not None
        )
        checks[f"filesystem_type_apfs:{path}"] = (
            fields.get("FilesystemType") == "apfs"
        )
        checks[f"device_node_block:{path}"] = bool(node_stat.get("is_block"))
        checks[f"device_node_rdev_equals_st_dev:{path}"] = rdev == st_dev
        checks[f"device_node_rdev_equals_f_fsid:{path}"] = rdev == fsid
        details[f"path:{path}"] = per_path[path]
    path_nodes = [nodes_by_path.get(path) for path in reports]
    checks["diskutil_nodes_distinct"] = (
        all(isinstance(node, str) for node in path_nodes)
        and len(set(path_nodes)) == len(path_nodes)
    )
    path_devs = [
        measurements[path]["stat"].get("stat", {}).get("st_dev")
        for path in reports
    ]
    checks["filesystem_st_devs_distinct"] = (
        all(isinstance(dev, int) for dev in path_devs)
        and len(set(path_devs)) == len(path_devs)
    )
    path_rdevs = [
        details.get(f"path:{path}", {}).get("device_node_st_rdev")
        for path in reports
    ]
    checks["device_node_rdevs_distinct"] = (
        all(isinstance(dev, int) for dev in path_rdevs)
        and len(set(path_rdevs)) == len(path_rdevs)
    )
    mount_whole = whole_from_node(nodes_by_path.get(mount_path))
    other_wholes = {
        whole_from_node(nodes_by_path.get(path))
        for path in reports if path != mount_path
    }
    checks["mount_whole_not_system_or_data"] = (
        mount_whole is not None and mount_whole not in other_wholes
    )
    checks["mount_source_matches_device"] = (
        len(mount_sources) == 1
        and mount_sources[0] == device
        and isinstance(device, str)
    )
    checks["attach_mounted_entity_exact"] = bool(attach.get("ok"))
    checks["image_inventory_unique"] = bool(
        len(hdiutil_image_matches(info_attached, report["image"]["path"])) == 1
    )
    image_matches = hdiutil_image_matches(info_attached, report["image"]["path"])
    if len(image_matches) == 1:
        entities = image_matches[0].get("system-entities", [])
        mounted = [
            entity for entity in entities
            if isinstance(entity, dict)
            and entity.get("mount-point") == mount_path
        ]
        checks["image_inventory_exact_mount"] = (
            len(mounted) == 1 and mounted[0].get("dev-entry") == device
        )
        checks["image_inventory_no_extra_mounts"] = not any(
            isinstance(entity, dict)
            and entity.get("mount-point") not in (None, mount_path)
            for entity in entities
        )
    else:
        checks["image_inventory_exact_mount"] = False
        checks["image_inventory_no_extra_mounts"] = False
    checks["private_work_directory"] = bool(
        parent_stat.get("ok")
        and parent_stat["stat"].get("st_uid") == os.geteuid()
        and parent_stat["stat"].get("is_dir")
        and not parent_stat["stat"].get("is_symlink")
        and not (parent_stat["stat"].get("st_mode", 0) & 0o077)
        and parent_fd_stat.get("ok")
        and same_identity(parent_stat["stat"], parent_fd_stat["stat"])
    )
    image_stat = image_lstat.get("stat", {}) if image_lstat.get("ok") else {}
    checks["backing_image_regular_private"] = bool(
        image_stat.get("is_regular")
        and image_stat.get("st_nlink") == 1
        and image_stat.get("st_uid") == os.geteuid()
        and not (image_stat.get("st_mode", 0) & 0o022)
        and image_stat.get("st_dev") == parent_stat.get("stat", {}).get("st_dev")
    )
    checks["saved_mount_fd_matches_path"] = bool(
        mount_fd_initial is not None
        and mount_fd_final is not None
        and same_identity(mount_fd_initial, mount_fd_final)
        and same_identity(
            mount_fd_final,
            measurements[mount_path]["stat"].get("stat", {}),
        )
    )
    checks["saved_mount_fd_owner_is_euid"] = bool(
        mount_fd_initial is not None
        and mount_fd_initial.get("st_uid") == os.geteuid()
    )
    checks["saved_dup_fd_matches"] = bool(
        saved_fd_stat is not None
        and mount_fd_final is not None
        and same_identity(saved_fd_stat, mount_fd_final)
    )
    checks["mountpoint_restored_after_detach"] = bool(
        report.get("cleanup", {}).get("mountpoint_restored")
    )
    checks["image_identity_stable"] = bool(
        report.get("cleanup", {}).get("image_identity_stable")
    )
    return {
        "checks": checks,
        "failed_checks": sorted(name for name, ok in checks.items() if not ok),
        "all_pass": all(checks.values()),
        "details": details,
    }



def filter_global_report(report: dict, mount: str, mode: str,
                         reason_code: str | None) -> None:
    """Keep unrelated global rows out of the published report."""
    table = report.get("mount_table_attached")
    if isinstance(table, dict):
        rows = table.get("rows")
        if mode == "withheld":
            report["mount_table_attached"] = {
                "withheld": True,
                "reason_code": reason_code,
            }
        elif isinstance(rows, list):
            safe = [row for row in rows if mount_row_safe(row, mount)]
            table["rows"] = safe
            table["mount_source"] = next(
                (row["source"] for row in safe if row["target"] == mount), None
            )
            table["withheld_row_count"] = len(rows) - len(safe)
            if mode == "filtered":
                table["reason_code"] = reason_code
    info = report.get("hdiutil_info_attached")
    if isinstance(info, dict) and mode in {"filtered", "withheld"}:
        report["hdiutil_info_attached"] = {
            "withheld": True,
            "reason_code": reason_code,
        }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True,
                        help="artifact directory below RUNNER_TEMP")
    args = parser.parse_args(argv)

    out = ""
    work = ""
    image = ""
    mount = ""
    parent_fd = None
    mount_fd = None
    saved_fd = None
    attached = False
    attach_attempted = False
    probe_started = False
    device = None
    mount_before = None
    image_before = None
    capture = None
    cleanup = None
    authority_inputs = None
    required_ids: set[str] = set()
    report = {
        "schema": SCHEMA,
        "generated_at": now_utc(),
        "ok": False,
        "status": "failed",
        "errors": [],
        "warnings": [],
        "argv": list(sys.argv),
    }
    try:
        out = prepare_out(args.out)
        work = prepare_work()
        capture = Capture(out, os.path.join(work, "evidence"))
        report = base_report(out, work, list(sys.argv))
        image = os.path.join(work, IMAGE_NAME)
        mount = os.path.join(work, MOUNT_NAME)
        os.mkdir(mount, 0o700)

        sw = capture.run("sw_vers", ["/usr/bin/sw_vers"])
        uname_all = capture.run("uname_all", ["/usr/bin/uname", "-a"])
        uname_machine = capture.run("uname_machine", ["/usr/bin/uname", "-m"])
        arch = capture.run("arch", ["/usr/bin/arch"])
        python_version = capture.run("python_version",
                                     [sys.executable, "--version"])
        report["provenance"] = provenance(
            capture, sw, uname_all, uname_machine, arch, python_version
        )
        machine = os.uname().machine
        runner_arch = os.environ.get("RUNNER_ARCH")
        machine_ok = machine == "x86_64" and runner_arch in (None, "X64")
        report["provenance"]["machine_assertion"] = {
            "expected": "x86_64",
            "observed": machine,
            "runner_arch": runner_arch,
            "ok": machine_ok,
        }
        if not machine_ok:
            raise RuntimeError(
                f"refusing to probe: expected x86_64 macOS Intel runner, "
                f"observed machine={machine!r} runner_arch={runner_arch!r}"
            )

        probe_started = True
        mount_before, _ = path_evidence(mount)
        parent_fd, parent_fd_stat = open_directory(work)
        parent_stat = stat_path(work, follow=False)
        report["work"] = {
            "path": work,
            "realpath": os.path.realpath(work),
            "mount": mount,
            "image": image,
            "stat": parent_stat,
            "open_fd_stat": {
                "ok": True,
                "fd": parent_fd,
                "stat": parent_fd_stat,
            },
        }
        report["mountpoint_before_attach"] = mount_before

        create = capture.run(
            "hdiutil_create",
            [HDIUTIL, "create", "-quiet", "-type", "SPARSE",
             "-size", IMAGE_SIZE, "-fs", "APFS", "-volname", VOLUME_NAME,
             image],
            timeout=300,
        )
        if create.status != 0:
            raise RuntimeError(f"hdiutil create exited {create.status}")

        created = image_snapshot(capture, "after_create", image, parent_fd)
        image_before = created
        report["image"] = {
            "path": image,
            "requested_size": IMAGE_SIZE,
            "volume_name": VOLUME_NAME,
            "snapshots": {"after_create": created},
            "sha256": {"after_create": created.get("sha256", {}).get("sha256")},
        }
        imageinfo = capture.run(
            "hdiutil_imageinfo_after_create",
            [HDIUTIL, "imageinfo", "-plist", image],
            timeout=120,
        )
        info_before = capture.run("hdiutil_info_before_attach",
                                  [HDIUTIL, "info", "-plist"])
        mount_before_cmd = capture.run("mount_before_attach", [MOUNT], cwd="/")
        report["stages"] = {
            "before_attach": {
                "image": created,
                "imageinfo_status": imageinfo.status,
                "hdiutil_info_status": info_before.status,
                "mount_status": mount_before_cmd.status,
            }
        }

        attach_attempted = True
        attach_result = capture.run(
            "hdiutil_attach",
            [HDIUTIL, "attach", "-plist", "-nobrowse",
             "-mountpoint", mount, image],
            timeout=300,
        )
        parsed_attach = parse_attach(attach_result.stdout, mount)
        parsed_attach["mount"] = mount
        report["attach"] = {
            "status": attach_result.status,
            "ok": parsed_attach.get("ok"),
            "device": parsed_attach.get("device"),
            "mount": mount,
            "mounted_entity": parsed_attach.get("mounted_entity"),
            "entities": parsed_attach.get("entities"),
            "all_dev_entries": parsed_attach.get("all_dev_entries"),
            "error": parsed_attach.get("error"),
        }
        device = parsed_attach.get("device")
        if attach_result.status != 0:
            raise RuntimeError(f"hdiutil attach exited {attach_result.status}")
        if not parsed_attach.get("ok"):
            raise RuntimeError(f"attach plist: {parsed_attach.get('error')}")
        attached = True

        info_attached_cmd = capture.run("hdiutil_info_attached",
                                        [HDIUTIL, "info", "-plist"])
        mount_attached_cmd = capture.run("mount_attached", [MOUNT], cwd="/")
        imageinfo_attached = capture.run(
            "hdiutil_imageinfo_attached",
            [HDIUTIL, "imageinfo", "-plist", image],
            timeout=120,
        )
        attached_image = image_snapshot(capture, "attached", image, parent_fd)
        report["image"]["snapshots"]["attached"] = attached_image
        report["image"]["sha256"]["attached"] = attached_image.get(
            "sha256", {}
        ).get("sha256")
        info_attached = parse_hdiutil_info(info_attached_cmd.stdout)
        mount_rows_attached = parse_mount_rows(mount_attached_cmd.stdout)

        mount_after_attach, mount_fd = path_evidence(mount, keep_fd=True)
        if mount_fd is None:
            raise RuntimeError("could not open the disposable mountpoint")
        mount_fd_initial = mount_after_attach["open_fd"]["fstat"]
        saved_fd = os.dup(mount_fd)
        saved_fd_stat = stat_record(os.fstat(saved_fd))
        mount_listing = []
        try:
            mount_listing = os.listdir(mount_fd)
        except OSError as error:
            report["warnings"].append(
                f"mount root listing failed: {type(error).__name__}: {error}"
            )

        measurement_results = {
            "mount": capture.run("diskutil_info_mount",
                                 [DISKUTIL, "info", "-plist", mount]),
            "/": capture.run("diskutil_info_root",
                             [DISKUTIL, "info", "-plist", "/"]),
            "/System/Volumes/Data": capture.run(
                "diskutil_info_data",
                [DISKUTIL, "info", "-plist", "/System/Volumes/Data"],
            ),
        }
        reports = {}
        paths = {
            "mount": mount,
            "/": "/",
            "/System/Volumes/Data": "/System/Volumes/Data",
        }
        for key, result in measurement_results.items():
            reports[paths[key]] = parse_diskutil(result)
        report["measurements"] = {}
        all_attach_entities = parsed_attach.get("entities") or []
        for key, path in paths.items():
            evidence, _ = path_evidence(path, keep_fd=False)
            evidence["diskutil"] = reports[path]
            evidence["diskutil_fields"] = reports[path].get("fields")
            evidence["node_derivation"] = derive_nodes(
                reports[path].get("report", {}),
                all_attach_entities if key == "mount" else None,
            )
            report["measurements"][path] = evidence
        mount_fd_final = stat_record(os.fstat(mount_fd))
        report["mount_fd"] = {
            "initial": mount_fd_initial,
            "final": mount_fd_final,
            "saved_dup": saved_fd_stat,
            "initial_matches_path": same_identity(
                mount_fd_initial,
                report["measurements"][mount]["stat"].get("stat", {}),
            ),
            "final_matches_path": same_identity(
                mount_fd_final,
                report["measurements"][mount]["stat"].get("stat", {}),
            ),
            "listing": sorted(mount_listing),
            "listing_count": len(mount_listing),
        }

        candidates: dict[str, set[str]] = {}
        for path in reports:
            for node, sources in derive_nodes(
                reports[path].get("report", {}),
                all_attach_entities if path == mount else None,
            ).items():
                candidates.setdefault(node, set()).update(sources)
        nodes = node_evidence(candidates)
        report["device_nodes"] = nodes
        report["hdiutil_info_attached"] = {
            "ok": info_attached.get("ok"),
            "error": info_attached.get("error"),
            "match_count": len(hdiutil_image_matches(
                info_attached, image
            )) if info_attached.get("ok") else None,
            "matches": [
                summarize_hdiutil_image(row)
                for row in hdiutil_image_matches(info_attached, image)
            ] if info_attached.get("ok") else [],
        }
        report["mount_table_attached"] = {
            "rows": mount_rows_attached,
            "mount_source": next(
                (row["source"] for row in mount_rows_attached
                 if row["target"] == mount),
                None,
            ),
        }
        report["stages"]["after_attach"] = {
            "image": attached_image,
            "imageinfo_status": imageinfo_attached.status,
            "hdiutil_info_status": info_attached_cmd.status,
            "mount_status": mount_attached_cmd.status,
            "diskutil_statuses": {
                key: result.status
                for key, result in measurement_results.items()
            },
        }

        authority_inputs = {
            "measurements": report["measurements"],
            "reports": reports,
            "nodes": nodes,
            "attach": parsed_attach,
            "info_attached": info_attached if info_attached.get("ok") else {},
            "mount_rows": mount_rows_attached,
            "parent_stat": parent_stat,
            "parent_fd_stat": {"ok": True, "stat": parent_fd_stat},
            "image_lstat": created["lstat"],
            "mount_fd_initial": mount_fd_initial,
            "mount_fd_final": mount_fd_final,
            "saved_fd_stat": saved_fd_stat,
        }
        required_ids = {
            "hdiutil_create",
            "hdiutil_attach",
            "hdiutil_info_attached",
            "hdiutil_info_after_detach",
            "diskutil_info_mount",
            "diskutil_info_root",
            "diskutil_info_data",
            "mount_attached",
            "hdiutil_imageinfo_after_create",
        }

        # Close the saved descriptors before detach; cleanup still retries the
        # exact image if the attach call itself timed out.
        if saved_fd is not None:
            os.close(saved_fd)
            saved_fd = None
        if mount_fd is not None:
            os.close(mount_fd)
            mount_fd = None
        cleanup = cleanup_attachment(
            capture, work, image, mount, parent_fd, None, None, device,
            attached, attach_attempted, mount_before, image_before,
        )
        report["cleanup"] = cleanup
        report.setdefault("stages", {})["after_detach"] = {
            "image": cleanup.get("image_after"),
            "imageinfo_status": cleanup.get("imageinfo_after_status"),
            "hdiutil_info": cleanup.get("hdiutil_info_after"),
            "mount": cleanup.get("mount_after"),
            "mountpoint_restored": cleanup.get("mountpoint_restored"),
            "image_identity_stable": cleanup.get("image_identity_stable"),
        }
        if "image" in report and isinstance(cleanup.get("image_after"), dict):
            report["image"].setdefault("snapshots", {})["after_detach"] = (
                cleanup["image_after"]
            )
            after_hash = cleanup["image_after"].get("sha256", {})
            if after_hash.get("ok"):
                report["image"].setdefault("sha256", {})["after_detach"] = (
                    after_hash.get("sha256")
                )
    except Exception as error:
        report["errors"].append(f"{type(error).__name__}: {error}")
        report["traceback"] = traceback.format_exc()
    finally:
        if capture is not None:
            if cleanup is None:
                try:
                    if probe_started:
                        cleanup = cleanup_attachment(
                            capture, work, image, mount, parent_fd,
                            mount_fd, saved_fd, device, attached,
                            attach_attempted, mount_before, image_before,
                        )
                    else:
                        # The architecture assertion failed before any disk
                        # probe.  There is no attachment to detach; removal is
                        # limited to this run's fresh staging paths.
                        cleanup = {
                            "attachment_cleared": True,
                            "errors": [],
                        }
                    report["cleanup"] = cleanup
                    report.setdefault("stages", {})["after_detach"] = {
                        "image": cleanup.get("image_after"),
                        "imageinfo_status": cleanup.get("imageinfo_after_status"),
                        "hdiutil_info": cleanup.get("hdiutil_info_after"),
                        "mount": cleanup.get("mount_after"),
                        "mountpoint_restored": cleanup.get("mountpoint_restored"),
                        "image_identity_stable": cleanup.get("image_identity_stable"),
                    }
                    if "image" in report and isinstance(cleanup.get("image_after"), dict):
                        report["image"].setdefault("snapshots", {})[
                            "after_detach"
                        ] = cleanup["image_after"]
                        after_hash = cleanup["image_after"].get("sha256", {})
                        if after_hash.get("ok"):
                            report["image"].setdefault("sha256", {})[
                                "after_detach"
                            ] = after_hash.get("sha256")
                except Exception as error:
                    report["errors"].append(
                        f"cleanup: {type(error).__name__}: {error}"
                    )
            try:
                report["global_streams"] = publish_evidence(capture, image, mount)
            except Exception:
                # The fixed code is intentionally path-free.
                report["global_streams"] = {
                    "mode": "withheld",
                    "published": False,
                    "reason_code": "publish_gate_failed",
                    "full_b_claim_possible": False,
                    "withheld_command_ids": [
                        record["id"] for record in capture.records
                        if record["id"].startswith(
                            ("hdiutil_info", "mount")
                        )
                    ],
                }
            try:
                filter_global_report(
                    report, mount,
                    report["global_streams"].get("mode", "withheld"),
                    report["global_streams"].get("reason_code"),
                )
            except Exception as error:
                report["errors"].append(
                    f"filter global report: {type(error).__name__}: {error}"
                )
            if cleanup is not None:
                try:
                    cleanup = remove_disposable(work, image, mount, parent_fd,
                                                cleanup)
                    parent_fd = None
                    report["cleanup"] = cleanup
                    report["errors"].extend(cleanup.get("errors", []))
                except Exception as error:
                    report["errors"].append(
                        f"remove disposable: {type(error).__name__}: {error}"
                    )
            if required_ids:
                present = {record["id"] for record in capture.records}
                for command_id in sorted(required_ids - present):
                    report["errors"].append(
                        f"{command_id} was not captured"
                    )
                report["errors"].extend(
                    command_errors(capture, required_ids)
                )
            if authority_inputs is not None and cleanup is not None:
                try:
                    report["authority"] = build_authority(
                        report, mount, **authority_inputs
                    )
                except Exception as error:
                    report["errors"].append(
                        f"authority summary: {type(error).__name__}: {error}"
                    )
            report["ok"] = not report["errors"]
            report["status"] = "complete" if report["ok"] else "failed"
            try:
                with open(os.path.join(out, "report.json"), "w",
                          encoding="utf-8") as stream:
                    json.dump(json_safe(report), stream, indent=2,
                              sort_keys=True)
                    stream.write("\n")
            except OSError as error:
                print(f"could not write report.json: {error}", file=sys.stderr)
            print(json.dumps({
                "schema": report.get("schema"),
                "ok": report.get("ok"),
                "status": report.get("status"),
                "errors": report.get("errors"),
                "global_streams": report.get("global_streams"),
                "authority_all_pass": report.get("authority", {}).get(
                    "all_pass"
                ),
                "authority_failed_checks": report.get("authority", {}).get(
                    "failed_checks"
                ),
            }, sort_keys=True))
        return 0 if report.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
