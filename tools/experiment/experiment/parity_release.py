"""Read-only release evidence for the verified disposable guest runner.

The parity matrix needs one immutable record of the *official* cargo-fork
release that will be installed into each disposable macOS guest:

* the ``huacnlee/cargo`` GitHub ``releases/latest`` response is resolved exactly
  **once** per run, with the caller explicitly attesting the API origin,
* the concrete version tag, release id, immutable asset ids, and the SHA-256
  digest GitHub publishes for the *installer* and for the archive that matches
  the guest's macOS architecture are pinned,
* the installer and archive are read through an anchored no-follow regular
  file descriptor, checked against the pinned size, and hashed as bounded
  immutable bytes; the archive is then parsed from that same private snapshot,
  never by reopening the path, and only gzip-compressed tar is accepted,
* the ``cargo`` payload must be the exact expected path, an ordinary
  non-sparse executable regular file, and its bounded digest is recorded.

The module deliberately performs no network I/O, no installation, and no
process execution.  A future guest runner fetches the JSON and the two assets
with its own verified transport and passes them here; this module only pins,
checks, and records.  The only field names it emits are the ones ``parity.py``
already validates for its ``release`` block.

Trust limits
------------
The module cannot itself prove that the JSON came from GitHub.  The caller must
pass the exact trusted API origin *and* the response must carry the matching
``api.github.com`` release URL; an unauthenticated rehearsal blob is refused
rather than silently promoted to official evidence.  GitHub asset ``digest``
values are published by GitHub rather than by the fork's mutable
``SHA256SUMS`` file, so they are the minimum independent digest available
without a signing key.  They are still not signed by an independent notary:
whoever can publish a new release can publish new bytes and new asset ids.  The
pin is therefore only meaningful when the tag/asset ids/digests are recorded
once, reused unchanged for every arm in the run, and compared rather than
re-resolved.  A missing digest, a missing architecture-specific archive, an
untrusted origin, or a non-version tag is a hard ``blocked`` result; this
module never falls back to an older release, to a different architecture, or
to ``curl | sh``.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import stat
import tarfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from .util import now_unix_ms

RELEASE_SCHEMA = "ferun.experiment.parity.release/v1"
PINNED = "pinned"
BLOCKED = "blocked"
VERIFIED = "verified"
HASHED = "hashed"

# The caller-attested origin contract.  Rehearsal/synthetic JSON has a distinct
# origin and is never accepted as official evidence.
TRUSTED_API_ORIGIN = "https://api.github.com"
REHEARSAL_ORIGIN = "rehearsal://synthetic"

# The fork's own release is the "official latest" installable release: it
# ships a shell installer plus one archive per target, each with a GitHub
# published digest.  Local ``refs/cargo-<fork>`` is the source for these names.
OFFICIAL_REPOSITORY = "huacnlee/cargo"
INSTALLER_NAME = "install.sh"
PAYLOAD_MEMBER = "cargo"
ARCHIVE_TEMPLATE = "cargo-{version}-{arch}.tar.gz"

# Bounds are deliberately well above the current fork assets (archive ~17 MiB,
# installer ~10 KiB) but still small enough to fail closed on a hostile blob.
DEFAULT_MAX_PAYLOAD_BYTES = 128 * 1024 * 1024
DEFAULT_MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
DEFAULT_MAX_DECOMPRESSED_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_INSTALLER_BYTES = 8 * 1024 * 1024
DEFAULT_MAX_MEMBERS = 64

MACOS_ARCHES = ("aarch64-apple-darwin", "x86_64-apple-darwin")

# Read-only contract with experiment/parity.py release evidence.
RELEASE_FIELDS = (
    "official",
    "resolved_once",
    "resolved_at_unix_ms",
    "installer_sha256",
    "archive_sha256",
    "payload_sha256",
    "stock_cargo_sha256",
    "fork_cargo_sha256",
    "fork_executable_sha256",
    "fork_executable_arch",
    "stock_proxy_sha256",
)

_VERSION_TAG_RE = re.compile(
    r"^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z][0-9A-Za-z.-]*)?$"
)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_GITHUB_HOSTS = ("github.com", "www.github.com")
_CHUNK = 1024 * 1024
_REGULAR_TYPES = (b"0", b"\x00")
_SUPPORTED_TYPES = (
    b"0", b"\x00", b"1", b"2", b"3", b"4", b"5", b"6", b"7"
)
_LINK_TYPES = (b"1", b"2")
_SPECIAL_TYPES = (b"3", b"4", b"6")


class ReleaseLockedError(RuntimeError):
    """Raised when the official release is resolved a second time."""


class _TarError(Exception):
    """A malformed or unsupported tar structure; always fail closed."""


@dataclass(frozen=True)
class PinnedAsset:
    name: str
    asset_id: int
    size: int
    sha256: str
    state: Optional[str] = None

    def as_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "id": self.asset_id,
            "size": self.size,
            "sha256": self.sha256,
            "state": self.state,
        }


@dataclass(frozen=True)
class ReleasePin:
    """Deeply immutable release/arch/asset identity."""

    schema: str
    status: str
    repository: Optional[str]
    origin: Optional[str]
    release_id: Optional[int]
    tag: Optional[str]
    version: Optional[str]
    arch: Optional[str]
    resolved_once: bool
    resolved_at_unix_ms: Optional[int]
    installer: Optional[PinnedAsset]
    archive: Optional[PinnedAsset]
    payload_member: Optional[str]
    reasons: Tuple[str, ...] = ()

    def as_dict(self) -> Dict[str, Any]:
        return {
            "schema": self.schema,
            "status": self.status,
            "repository": self.repository,
            "origin": self.origin,
            "release_id": self.release_id,
            "tag": self.tag,
            "version": self.version,
            "arch": self.arch,
            "resolved_once": self.resolved_once,
            "resolved_at_unix_ms": self.resolved_at_unix_ms,
            "assets": {
                "installer": self.installer.as_dict() if self.installer else None,
                "archive": self.archive.as_dict() if self.archive else None,
            },
            "payload_member": self.payload_member,
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True)
class FileVerification:
    status: str
    sha256: Optional[str]
    size: Optional[int]
    expected_sha256: Optional[str]
    data: Optional[bytes] = field(default=None, repr=False)
    reasons: Tuple[str, ...] = ()

    def as_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "sha256": self.sha256,
            "size": self.size,
            "expected_sha256": self.expected_sha256,
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True)
class ArchiveSnapshot:
    """Verified archive bytes held privately; never reopened from the path."""

    status: str
    sha256: Optional[str]
    size: Optional[int]
    data: Optional[bytes] = field(default=None, repr=False)
    reasons: Tuple[str, ...] = ()

    def as_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "sha256": self.sha256,
            "size": self.size,
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True)
class PayloadDigest:
    status: str
    member: Optional[str]
    size: Optional[int]
    sha256: Optional[str]
    reasons: Tuple[str, ...] = ()

    def as_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "member": self.member,
            "size": self.size,
            "sha256": self.sha256,
            "reasons": list(self.reasons),
        }


class ReleaseResolver:
    """Resolve the official latest release at most once per run."""

    def __init__(self) -> None:
        self._pin: Optional[ReleasePin] = None

    @property
    def pin(self) -> Optional[ReleasePin]:
        return self._pin

    def resolve(
        self,
        metadata: Mapping[str, Any],
        *,
        arch: str,
        origin: str,
        toolchain: Optional[str] = None,
        now_ms: Optional[int] = None,
    ) -> ReleasePin:
        if self._pin is not None:
            raise ReleaseLockedError("official latest release was already resolved")
        result = pin_official_release(
            metadata,
            arch=arch,
            origin=origin,
            toolchain=toolchain,
            now_ms=now_ms,
            resolution_count=1,
        )
        self._pin = result
        return result


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_sha256(value: Any) -> bool:
    return isinstance(value, str) and _SHA256_RE.fullmatch(value.lower()) is not None


def _asset_dict(asset: Optional[PinnedAsset]) -> Optional[Dict[str, Any]]:
    return asset.as_dict() if asset is not None else None


def _is_official_pin(pin: ReleasePin) -> bool:
    return (
        isinstance(pin, ReleasePin)
        and pin.status == PINNED
        and pin.repository == OFFICIAL_REPOSITORY
        and pin.origin == TRUSTED_API_ORIGIN
        and pin.payload_member == PAYLOAD_MEMBER
    )


def _blocked_pin(
    reasons: Sequence[str],
    *,
    origin: Optional[str],
    arch: Optional[str],
    resolved_at: Optional[int],
) -> ReleasePin:
    return ReleasePin(
        schema=RELEASE_SCHEMA,
        status=BLOCKED,
        repository=OFFICIAL_REPOSITORY,
        origin=origin,
        release_id=None,
        tag=None,
        version=None,
        arch=arch,
        resolved_once=False,
        resolved_at_unix_ms=resolved_at,
        installer=None,
        archive=None,
        payload_member=PAYLOAD_MEMBER,
        reasons=tuple(reasons),
    )


def _published_digest(asset: Mapping[str, Any]) -> Optional[str]:
    """Return GitHub's published lowercase sha256, never a self-reported one."""
    digest = asset.get("digest")
    if not isinstance(digest, str):
        return None
    value = digest.strip().lower()
    if value.startswith("sha256:"):
        value = value[len("sha256:"):]
    return value if _SHA256_RE.fullmatch(value) else None


def _release_version(tag: Any) -> Optional[str]:
    if not isinstance(tag, str) or _VERSION_TAG_RE.fullmatch(tag) is None:
        return None
    return tag[1:] if tag.startswith("v") else tag


def _toolchain_matches(version: str, toolchain: Optional[str]) -> bool:
    if not toolchain:
        return True
    base = version.split("-", 1)[0].split("+", 1)[0]
    return base == toolchain or base.startswith(toolchain + ".")


def _github_url_matches(url: Any) -> bool:
    if not isinstance(url, str) or not url:
        return False
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    if parsed.scheme != "https" or parsed.netloc not in _GITHUB_HOSTS:
        return False
    return parsed.path.rstrip("/").startswith(f"/{OFFICIAL_REPOSITORY}/releases/")


def _api_url_matches(url: Any, release_id: Any) -> bool:
    if not isinstance(url, str) or not url:
        return False
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    if parsed.scheme != "https" or parsed.netloc != "api.github.com":
        return False
    path = parsed.path.rstrip("/")
    if _is_int(release_id) and release_id > 0:
        return path == f"/repos/{OFFICIAL_REPOSITORY}/releases/{release_id}"
    return path.startswith(f"/repos/{OFFICIAL_REPOSITORY}/releases/")


def _select_asset(
    assets: Sequence[Any],
    name: Optional[str],
    reasons: List[str],
    *,
    label: str,
) -> Optional[PinnedAsset]:
    if not name:
        reasons.append(f"could not derive the expected {label} asset name")
        return None
    matches = [
        asset
        for asset in assets
        if isinstance(asset, Mapping) and asset.get("name") == name
    ]
    if len(matches) != 1:
        reasons.append(
            f"release must contain exactly one {label} asset named {name!r}; "
            f"found {len(matches)}"
        )
        return None
    asset = matches[0]
    asset_id = asset.get("id")
    if not _is_int(asset_id) or asset_id <= 0:
        reasons.append(f"{label} asset {name!r} has no immutable asset id")
    size = asset.get("size")
    if not _is_int(size) or size <= 0:
        reasons.append(f"{label} asset {name!r} size is missing/invalid")
    state = asset.get("state")
    if state is not None and str(state) != "uploaded":
        reasons.append(f"{label} asset {name!r} state {state!r} is not uploaded")
    digest = _published_digest(asset)
    if digest is None:
        reasons.append(
            f"{label} asset {name!r} has no independently published sha256 "
            "digest; self-reported checksums are not trusted"
        )
    if reasons:
        return None
    return PinnedAsset(
        name=name,
        asset_id=asset_id,
        size=size,
        sha256=digest,
        state=state,
    )


def pin_official_release(
    metadata: Mapping[str, Any],
    *,
    arch: str,
    origin: str,
    toolchain: Optional[str] = None,
    now_ms: Optional[int] = None,
    resolution_count: int = 1,
) -> ReleasePin:
    """Pin one caller-attested ``releases/latest`` payload, or block.

    ``origin`` is the caller's explicit attestation of where the JSON came
    from; only :data:`TRUSTED_API_ORIGIN` can produce official evidence.
    ``resolution_count`` encodes "resolved exactly once": anything other than
    one is blocked rather than silently re-using or re-fetching the endpoint.
    """
    resolved_at = now_unix_ms() if now_ms is None else now_ms
    reasons: List[str] = []
    if not _is_int(resolved_at):
        reasons.append("release resolution timestamp is missing/invalid")
        resolved_at = None
    if not isinstance(origin, str) or origin != TRUSTED_API_ORIGIN:
        reasons.append(
            f"release metadata origin {origin!r} is not the trusted GitHub API"
        )
    if not _is_int(resolution_count) or resolution_count != 1:
        reasons.append(
            "official latest must be resolved exactly once per run; "
            f"got resolution_count={resolution_count!r}"
        )
    if arch not in MACOS_ARCHES:
        reasons.append(f"unsupported macOS architecture {arch!r}")
    if not isinstance(metadata, Mapping):
        reasons.append("release metadata is not an object")
        return _blocked_pin(
            reasons,
            origin=origin if isinstance(origin, str) else None,
            arch=arch,
            resolved_at=resolved_at,
        )

    if not _github_url_matches(metadata.get("html_url")):
        reasons.append(
            "release metadata does not identify the official GitHub "
            f"repository {OFFICIAL_REPOSITORY!r}"
        )
    if metadata.get("draft") is True:
        reasons.append("release is a draft")
    if metadata.get("prerelease") is True:
        reasons.append("release is a prerelease")
    release_id = metadata.get("id")
    if not _is_int(release_id) or release_id <= 0:
        reasons.append("release id is missing/invalid")
    if not _api_url_matches(metadata.get("url"), release_id):
        reasons.append(
            "release metadata does not identify the trusted api.github.com "
            "release endpoint"
        )

    tag = metadata.get("tag_name")
    version = _release_version(tag)
    if version is None:
        reasons.append(f"release tag {tag!r} is not an immutable version tag")
    elif not _toolchain_matches(version, toolchain):
        reasons.append(
            f"release version {version!r} does not match the pinned "
            f"toolchain {toolchain!r}"
        )

    assets = metadata.get("assets")
    if not isinstance(assets, list):
        reasons.append("release assets are missing")
        assets = []
    installer = _select_asset(
        assets, INSTALLER_NAME, reasons, label="installer"
    )
    archive_name = (
        ARCHIVE_TEMPLATE.format(version=version, arch=arch)
        if version is not None
        else None
    )
    archive = _select_asset(assets, archive_name, reasons, label="archive")

    if reasons:
        return _blocked_pin(
            reasons,
            origin=origin,
            arch=arch,
            resolved_at=resolved_at,
        )
    return ReleasePin(
        schema=RELEASE_SCHEMA,
        status=PINNED,
        repository=OFFICIAL_REPOSITORY,
        origin=origin,
        release_id=release_id,
        tag=tag,
        version=version,
        arch=arch,
        resolved_once=True,
        resolved_at_unix_ms=resolved_at,
        installer=installer,
        archive=archive,
        payload_member=PAYLOAD_MEMBER,
        reasons=(),
    )


def _read_anchored(
    path: Any, *, max_bytes: int
) -> Tuple[Optional[bytes], Optional[int], List[str]]:
    """Read a bounded immutable snapshot through a no-follow regular fd."""
    reasons: List[str] = []
    if not _is_int(max_bytes) or max_bytes <= 0:
        return None, None, ["file read bound is missing/invalid"]
    if not isinstance(path, (str, os.PathLike)):
        return None, None, ["file path is missing/invalid"]
    nofollow = getattr(os, "O_NOFOLLOW", None)
    if nofollow is None:  # pragma: no cover - POSIX/macOS target
        return None, None, ["safe no-follow open is unsupported on this platform"]
    flags = (
        os.O_RDONLY
        | nofollow
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(os.fspath(path), flags)
    except OSError as err:
        return None, None, [f"file could not be opened safely: {err}"]
    try:
        try:
            st = os.fstat(fd)
        except OSError as err:
            return None, None, [f"file could not be inspected: {err}"]
        if not stat.S_ISREG(st.st_mode):
            return None, None, ["file is not a regular file"]
        declared = int(st.st_size)
        if declared < 0 or declared > max_bytes:
            return (
                None,
                declared,
                [f"file size {declared} is outside the allowed bound {max_bytes}"],
            )
        chunks: List[bytes] = []
        total = 0
        while total <= max_bytes:
            try:
                chunk = os.read(fd, min(_CHUNK, max_bytes - total + 1))
            except OSError as err:
                return None, declared, [f"file could not be read: {err}"]
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return (
                    None,
                    declared,
                    [f"file exceeded the {max_bytes}-byte read bound"],
                )
            chunks.append(chunk)
        return b"".join(chunks), declared, reasons
    finally:
        os.close(fd)


def verify_installer(
    path: Any,
    *,
    expected_sha256: Any,
    expected_size: Any,
    max_bytes: int = DEFAULT_MAX_INSTALLER_BYTES,
) -> FileVerification:
    """Verify the official installer bytes against the pinned asset.

    The pinned size is checked before reading and the bytes are read through
    an anchored no-follow regular fd.
    """
    reasons: List[str] = []
    expected = None
    if _is_sha256(expected_sha256):
        expected = expected_sha256.lower()
    else:
        reasons.append("expected independently published sha256 is missing/invalid")
    if not _is_int(expected_size) or expected_size <= 0:
        reasons.append("expected installer size is missing/invalid")
    elif expected_size > max_bytes:
        reasons.append(
            f"expected installer size {expected_size} exceeds the "
            f"{max_bytes}-byte bound"
        )
    if reasons:
        return FileVerification(
            status=BLOCKED,
            sha256=None,
            size=None,
            expected_sha256=expected,
            reasons=tuple(reasons),
        )
    data, declared, read_reasons = _read_anchored(path, max_bytes=expected_size)
    reasons.extend(read_reasons)
    if data is not None and (len(data) != expected_size or declared != expected_size):
        reasons.append("installer bytes do not match the pinned size")
    actual = hashlib.sha256(data).hexdigest() if data is not None else None
    if data is not None and expected is not None and actual != expected:
        reasons.append(
            "installer bytes do not match the independently published sha256"
        )
    return FileVerification(
        status=VERIFIED if not reasons else BLOCKED,
        sha256=actual,
        size=len(data) if data is not None else None,
        expected_sha256=expected,
        data=data,
        reasons=tuple(reasons),
    )


def snapshot_archive(
    path: Any,
    *,
    expected_sha256: Any,
    expected_size: Any,
    max_bytes: int = DEFAULT_MAX_ARCHIVE_BYTES,
) -> ArchiveSnapshot:
    """Read one bounded immutable archive snapshot and verify it.

    The path is opened once with ``O_NOFOLLOW``; the returned bytes are the
    only bytes later parsed, so a path swap cannot change the evidence.
    """
    reasons: List[str] = []
    expected = None
    if _is_sha256(expected_sha256):
        expected = expected_sha256.lower()
    else:
        reasons.append("expected independently published sha256 is missing/invalid")
    if not _is_int(expected_size) or expected_size <= 0:
        reasons.append("expected archive size is missing/invalid")
    elif expected_size > max_bytes:
        reasons.append(
            f"expected archive size {expected_size} exceeds the "
            f"{max_bytes}-byte bound"
        )
    if reasons:
        return ArchiveSnapshot(
            status=BLOCKED,
            sha256=None,
            size=None,
            data=None,
            reasons=tuple(reasons),
        )
    data, declared, read_reasons = _read_anchored(path, max_bytes=expected_size)
    reasons.extend(read_reasons)
    if data is not None and (len(data) != expected_size or declared != expected_size):
        reasons.append("archive bytes do not match the pinned size")
    actual = hashlib.sha256(data).hexdigest() if data is not None else None
    if data is not None and expected is not None and actual != expected:
        reasons.append(
            "archive bytes do not match the independently published sha256"
        )
    if reasons:
        return ArchiveSnapshot(
            status=BLOCKED,
            sha256=actual,
            size=len(data) if data is not None else None,
            data=None,
            reasons=tuple(reasons),
        )
    return ArchiveSnapshot(
        status=VERIFIED,
        sha256=actual,
        size=len(data) if data is not None else None,
        data=data,
        reasons=(),
    )


def verify_pinned_installer(
    path: Any,
    pin: ReleasePin,
    *,
    max_bytes: int = DEFAULT_MAX_INSTALLER_BYTES,
) -> FileVerification:
    """Verify the installer against the exact pinned release identity."""
    if not _is_official_pin(pin) or pin.installer is None:
        return FileVerification(
            status=BLOCKED,
            sha256=None,
            size=None,
            expected_sha256=None,
            reasons=("release pin is not a pinned installer identity",),
        )
    return verify_installer(
        path,
        expected_sha256=pin.installer.sha256,
        expected_size=pin.installer.size,
        max_bytes=max_bytes,
    )


def snapshot_pinned_archive(
    path: Any,
    pin: ReleasePin,
    *,
    max_bytes: int = DEFAULT_MAX_ARCHIVE_BYTES,
) -> ArchiveSnapshot:
    """Snapshot the archive only from the exact architecture-pinned identity."""
    if not _is_official_pin(pin) or pin.archive is None:
        return ArchiveSnapshot(
            status=BLOCKED,
            sha256=None,
            size=None,
            reasons=("release pin is not a pinned archive identity",),
        )
    return snapshot_archive(
        path,
        expected_sha256=pin.archive.sha256,
        expected_size=pin.archive.size,
        max_bytes=max_bytes,
    )


def _decompress_gzip(
    data: bytes, *, max_bytes: int
) -> Tuple[Optional[bytes], List[str]]:
    """Bound gzip output and read through EOF so its trailer is checked."""
    if not data.startswith(b"\x1f\x8b"):
        return None, ["unsupported archive format; expected gzip"]
    chunks: List[bytes] = []
    total = 0
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
            while True:
                chunk = stream.read(min(_CHUNK, max_bytes - total + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    return (
                        None,
                        [f"decompressed archive exceeds the {max_bytes}-byte bound"],
                    )
                chunks.append(chunk)
    except (OSError, EOFError, ValueError, zlib.error) as err:
        return None, [f"archive decompression failed: {err}"]
    return b"".join(chunks), []


def _tar_number(field: bytes, *, label: str) -> int:
    raw = field.split(b"\x00", 1)[0].strip(b" ")
    if not raw:
        return 0
    if raw[0:1] in (b"\x80", b"\xff"):
        raise _TarError(f"{label} uses an unsupported base-256 encoding")
    if any(byte not in b"01234567" for byte in raw):
        raise _TarError(f"{label} is not an octal number")
    return int(raw, 8)


@dataclass(frozen=True)
class _TarEntry:
    name: str
    typeflag: bytes
    mode: int
    size: int
    data_start: int


def _tar_header(block: bytes, offset: int) -> _TarEntry:
    if len(block) != 512:
        raise _TarError("tar header is not one 512-byte block")
    stored = _tar_number(block[148:156], label="checksum")
    unsigned = (
        sum(block[:148]) + 8 * 0x20 + sum(block[156:])
    )
    signed = (
        sum(byte if byte < 0x80 else byte - 0x100 for byte in block[:148])
        + 8 * 0x20
        + sum(byte if byte < 0x80 else byte - 0x100 for byte in block[156:])
    )
    if stored not in (unsigned, signed):
        raise _TarError("tar header checksum is invalid")
    if block[257:263] != b"ustar\x00" or block[263:265] != b"00":
        raise _TarError("unsupported tar magic/version")
    prefix = block[345:500].split(b"\x00", 1)[0]
    name_raw = block[:100].split(b"\x00", 1)[0]
    full = prefix + b"/" + name_raw if prefix else name_raw
    if not full:
        raise _TarError("tar member name is empty")
    try:
        name = full.decode("utf-8")
    except UnicodeDecodeError as err:
        raise _TarError(f"tar member name is not valid utf-8: {err}") from err
    typeflag = block[156:157]
    if typeflag in (b"x", b"g", b"L", b"K"):
        raise _TarError("extended tar headers are unsupported")
    if typeflag == b"S":
        raise _TarError("sparse tar members are unsupported")
    if typeflag not in _SUPPORTED_TYPES:
        raise _TarError(f"unsupported tar member type {typeflag!r}")
    mode = _tar_number(block[100:108], label="mode")
    size = _tar_number(block[124:136], label="size")
    if typeflag in _LINK_TYPES + _SPECIAL_TYPES + (b"5",) and size != 0:
        raise _TarError("non-regular tar member has a nonzero size")
    return _TarEntry(
        name=name,
        typeflag=typeflag,
        mode=mode,
        size=size,
        data_start=offset + 512,
    )


def _scan_ustar(data: bytes, *, max_members: int) -> List[_TarEntry]:
    """Strict ustar walk that rejects truncated/malformed trailing headers."""
    if len(data) < 1024 or len(data) % 512 != 0:
        raise _TarError("tar archive is not a whole number of 512-byte blocks")
    if any(data[-1024:]):
        raise _TarError("tar archive does not end with the two zero blocks")
    entries: List[_TarEntry] = []
    offset = 0
    while offset + 512 <= len(data):
        block = data[offset:offset + 512]
        if not any(block):
            if any(data[offset:]):
                raise _TarError("tar archive has nonzero data after the end marker")
            return entries
        if len(entries) >= max_members:
            raise _TarError(f"tar member count exceeds {max_members}")
        entry = _tar_header(block, offset)
        padded_end = entry.data_start + ((entry.size + 511) // 512) * 512
        if padded_end > len(data) - 1024:
            raise _TarError("tar member is truncated before the end marker")
        entries.append(entry)
        offset = padded_end
    raise _TarError("tar archive has no end marker")


def _normalize_member(name: Any) -> Optional[str]:
    """Return a safe relative archive path, or ``None`` for traversal/absolute."""
    if not isinstance(name, str) or not name or "\x00" in name or "\\" in name:
        return None
    if name.startswith("/"):
        return None
    parts: List[str] = []
    for part in name.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            return None
        parts.append(part)
    return "/".join(parts) if parts else None


def _cross_check_member(
    data: bytes,
    *,
    expected_member: str,
    target: _TarEntry,
    max_members: int,
) -> Tuple[Optional[bytes], List[str]]:
    """Independently confirm the exact member with a limited tarfile use."""
    try:
        with tarfile.open(
            fileobj=io.BytesIO(data), mode="r:", errorlevel=2
        ) as tar:
            info = None
            count = 0
            for candidate in tar:
                count += 1
                if count > max_members:
                    raise _TarError(f"tar member count exceeds {max_members}")
                if candidate.name == expected_member:
                    if info is not None:
                        raise _TarError("tar member appears more than once")
                    info = candidate
            if info is None:
                raise _TarError("tar parser did not find the expected member")
            if not info.isfile() or info.issym() or info.islnk() or info.issparse():
                raise _TarError("tar parser disagrees with the member header")
            same_regular = (
                info.type in _REGULAR_TYPES and target.typeflag in _REGULAR_TYPES
            )
            if (
                info.size != target.size
                or info.mode != target.mode
                or (not same_regular and info.type != target.typeflag)
            ):
                raise _TarError("tar parser disagrees with the member header")
            handle = tar.extractfile(info)
            if handle is None:
                raise _TarError("tar member could not be read as a file")
            chunks: List[bytes] = []
            total = 0
            with handle:
                while total < target.size:
                    chunk = handle.read(min(_CHUNK, target.size - total))
                    if not chunk:
                        break
                    total += len(chunk)
                    chunks.append(chunk)
            if total != target.size:
                raise _TarError("tar member content is truncated")
            return b"".join(chunks), []
    except _TarError as err:
        return None, [str(err)]
    except (tarfile.TarError, EOFError, OSError, ValueError) as err:
        return None, [f"tar parser rejected the archive: {err}"]


def payload_sha256(
    snapshot: ArchiveSnapshot,
    *,
    max_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES,
    max_decompressed_bytes: int = DEFAULT_MAX_DECOMPRESSED_BYTES,
    max_members: int = DEFAULT_MAX_MEMBERS,
) -> PayloadDigest:
    """Hash the exact ``cargo`` executable from verified gzip archive bytes.

    A filesystem path is deliberately rejected: the caller must pass the
    :class:`ArchiveSnapshot` produced by :func:`snapshot_archive`, so there is
    no reopen window between verification and parsing.
    """
    if not isinstance(snapshot, ArchiveSnapshot):
        raise TypeError("payload extraction requires a verified ArchiveSnapshot")
    reasons: List[str] = []
    if snapshot.status != VERIFIED or snapshot.data is None:
        return PayloadDigest(
            status=BLOCKED,
            member=None,
            size=None,
            sha256=None,
            reasons=("archive snapshot is not verified",),
        )
    if (
        snapshot.sha256 is None
        or hashlib.sha256(snapshot.data).hexdigest() != snapshot.sha256
        or len(snapshot.data) != snapshot.size
    ):
        return PayloadDigest(
            status=BLOCKED,
            member=None,
            size=None,
            sha256=None,
            reasons=("archive snapshot bytes do not match its verified digest",),
        )
    if not _is_int(max_bytes) or max_bytes <= 0:
        reasons.append("payload read bound is missing/invalid")
    if not _is_int(max_decompressed_bytes) or max_decompressed_bytes <= 0:
        reasons.append("decompressed archive bound is missing/invalid")
    if not _is_int(max_members) or max_members <= 0:
        reasons.append("tar member scan bound is missing/invalid")
    expected_member = PAYLOAD_MEMBER
    if reasons:
        return PayloadDigest(
            status=BLOCKED,
            member=expected_member,
            size=None,
            sha256=None,
            reasons=tuple(reasons),
        )

    data, decompress_reasons = _decompress_gzip(
        snapshot.data, max_bytes=max_decompressed_bytes
    )
    if data is None:
        return PayloadDigest(
            status=BLOCKED,
            member=expected_member,
            size=None,
            sha256=None,
            reasons=tuple(decompress_reasons),
        )

    try:
        entries = _scan_ustar(data, max_members=max_members)
    except ( _TarError, ValueError, OSError) as err:
        return PayloadDigest(
            status=BLOCKED,
            member=expected_member,
            size=None,
            sha256=None,
            reasons=(f"unsafe tar structure: {err}",),
        )

    unsafe: List[str] = []
    ambiguous: List[str] = []
    for entry in entries:
        normalized = _normalize_member(entry.name)
        if normalized is None:
            unsafe.append(entry.name)
        elif normalized == expected_member and entry.name != expected_member:
            ambiguous.append(entry.name)
    if unsafe:
        return PayloadDigest(
            status=BLOCKED,
            member=expected_member,
            size=None,
            sha256=None,
            reasons=(f"archive contains unsafe member paths: {unsafe[:3]}",),
        )
    if ambiguous:
        return PayloadDigest(
            status=BLOCKED,
            member=expected_member,
            size=None,
            sha256=None,
            reasons=(
                f"archive member path is not exact: {ambiguous[:3]}",
            ),
        )
    matches = [entry for entry in entries if entry.name == expected_member]
    if len(matches) != 1:
        return PayloadDigest(
            status=BLOCKED,
            member=expected_member,
            size=None,
            sha256=None,
            reasons=(
                f"archive must contain exactly one exact member "
                f"{expected_member!r}; found {len(matches)}",
            ),
        )
    target = matches[0]
    if target.typeflag not in _REGULAR_TYPES:
        return PayloadDigest(
            status=BLOCKED,
            member=expected_member,
            size=None,
            sha256=None,
            reasons=(
                f"expected member {expected_member!r} is not an ordinary "
                "regular file",
            ),
        )
    if target.mode & 0o111 == 0:
        return PayloadDigest(
            status=BLOCKED,
            member=expected_member,
            size=None,
            sha256=None,
            reasons=(
                f"expected member {expected_member!r} is not executable "
                f"(mode {target.mode:04o})",
            ),
        )
    if target.mode & 0o7000:
        return PayloadDigest(
            status=BLOCKED,
            member=expected_member,
            size=None,
            sha256=None,
            reasons=(
                f"expected member {expected_member!r} has special permission "
                f"bits (mode {target.mode:04o})",
            ),
        )
    if target.size <= 0:
        return PayloadDigest(
            status=BLOCKED,
            member=expected_member,
            size=None,
            sha256=None,
            reasons=(f"expected member {expected_member!r} size is invalid",),
        )
    if target.size > max_bytes:
        return PayloadDigest(
            status=BLOCKED,
            member=expected_member,
            size=None,
            sha256=None,
            reasons=(
                f"expected member {expected_member!r} size {target.size} "
                f"exceeds the {max_bytes}-byte read bound",
            ),
        )

    content = data[target.data_start:target.data_start + target.size]
    if len(content) != target.size:
        return PayloadDigest(
            status=BLOCKED,
            member=expected_member,
            size=None,
            sha256=None,
            reasons=("expected member content is truncated",),
        )
    cross_content, cross_reasons = _cross_check_member(
        data,
        expected_member=expected_member,
        target=target,
        max_members=max_members,
    )
    if cross_content is None:
        return PayloadDigest(
            status=BLOCKED,
            member=expected_member,
            size=None,
            sha256=None,
            reasons=tuple(cross_reasons),
        )
    if hashlib.sha256(content).digest() != hashlib.sha256(cross_content).digest():
        return PayloadDigest(
            status=BLOCKED,
            member=expected_member,
            size=None,
            sha256=None,
            reasons=("tar parsers disagree about the payload bytes",),
        )
    return PayloadDigest(
        status=HASHED,
        member=expected_member,
        size=len(content),
        sha256=hashlib.sha256(content).hexdigest(),
        reasons=(),
    )


def release_evidence(
    pin: ReleasePin,
    *,
    installer: FileVerification,
    archive: ArchiveSnapshot,
    stock_cargo_sha256: Any,
    stock_proxy_sha256: Any,
    max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES,
    max_decompressed_bytes: int = DEFAULT_MAX_DECOMPRESSED_BYTES,
    max_members: int = DEFAULT_MAX_MEMBERS,
) -> Dict[str, Any]:
    """Assemble the exact ``release`` block ``parity.py`` consumes.

    Only measured bytes count: the installer and archive must be the successful
    verifications of the pinned assets, and the fork payload/executable digest
    is read from the verified archive snapshot.  Callers cannot supply a free
    fork digest.  The separately observed stock Cargo and stock rustup proxy
    identities are the only caller-provided values, and the stock Cargo digest
    must differ from the measured fork payload.
    """
    if not _is_official_pin(pin):
        raise ValueError(
            f"release evidence requires a pinned official {OFFICIAL_REPOSITORY} "
            f"release with exact payload member {PAYLOAD_MEMBER!r}"
        )
    if pin.installer is None or pin.archive is None:
        raise ValueError("release pin is missing its installer/archive identity")
    if not isinstance(installer, FileVerification) or installer.status != VERIFIED:
        raise ValueError("release evidence requires a verified installer")
    if not isinstance(archive, ArchiveSnapshot) or archive.status != VERIFIED:
        raise ValueError("release evidence requires a verified archive snapshot")
    if installer.data is None or installer.sha256 is None:
        raise ValueError("verified installer bytes are not retained")
    if hashlib.sha256(installer.data).hexdigest() != installer.sha256:
        raise ValueError("verified installer bytes do not match their digest")
    if len(installer.data) != installer.size:
        raise ValueError("verified installer size does not match its bytes")
    if archive.data is None or archive.sha256 is None:
        raise ValueError("verified archive bytes are not retained")
    if hashlib.sha256(archive.data).hexdigest() != archive.sha256:
        raise ValueError("verified archive bytes do not match their digest")
    if len(archive.data) != archive.size:
        raise ValueError("verified archive size does not match its bytes")
    if installer.sha256 != pin.installer.sha256 or installer.size != pin.installer.size:
        raise ValueError("verified installer does not match the pinned installer")
    if archive.sha256 != pin.archive.sha256 or archive.size != pin.archive.size:
        raise ValueError("verified archive does not match the pinned archive")
    if not _is_sha256(stock_cargo_sha256):
        raise ValueError("stock Cargo digest is missing/invalid")
    if not _is_sha256(stock_proxy_sha256):
        raise ValueError("stock rustup proxy identity is missing/invalid")
    payload = payload_sha256(
        archive,
        max_bytes=max_payload_bytes,
        max_decompressed_bytes=max_decompressed_bytes,
        max_members=max_members,
    )
    if payload.status != HASHED or payload.sha256 is None:
        raise ValueError(
            "verified archive does not contain the executable payload: "
            + "; ".join(payload.reasons)
        )
    if stock_cargo_sha256.lower() == payload.sha256:
        raise ValueError("stock Cargo digest must differ from the fork payload")
    return {
        "official": True,
        "resolved_once": pin.resolved_once is True,
        "resolved_at_unix_ms": pin.resolved_at_unix_ms,
        "installer_sha256": installer.sha256,
        "archive_sha256": archive.sha256,
        "payload_sha256": payload.sha256,
        "stock_cargo_sha256": stock_cargo_sha256.lower(),
        "fork_cargo_sha256": payload.sha256,
        "fork_executable_sha256": payload.sha256,
        "fork_executable_arch": pin.arch,
        "stock_proxy_sha256": stock_proxy_sha256.lower(),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="parity_release",
        description=(
            "Pin the trusted official cargo-fork release and measure its "
            "payload from one verified archive snapshot. Reads local files "
            "only; never downloads, installs, or executes."
        ),
    )
    parser.add_argument(
        "--metadata",
        required=True,
        help="local JSON copy of the GitHub releases/latest response",
    )
    parser.add_argument(
        "--origin",
        required=True,
        metavar="URL",
        help=f"caller-attested origin; only {TRUSTED_API_ORIGIN} is trusted",
    )
    parser.add_argument("--arch", required=True, choices=list(MACOS_ARCHES))
    parser.add_argument("--toolchain", default=None)
    parser.add_argument("--now-ms", type=int, default=None)
    parser.add_argument("--installer-file", default=None)
    parser.add_argument("--archive-file", default=None)
    parser.add_argument("--max-payload-bytes", type=int, default=None)
    parser.add_argument("--max-archive-bytes", type=int, default=None)
    parser.add_argument("--max-decompressed-bytes", type=int, default=None)
    parser.add_argument("--max-members", type=int, default=None)
    parser.add_argument("--stock-cargo-sha256", default=None)
    parser.add_argument("--stock-proxy-sha256", default=None)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        metadata = json.loads(Path(args.metadata).read_text("utf-8"))
    except (OSError, json.JSONDecodeError) as err:
        print(
            json.dumps(
                {
                    "schema": RELEASE_SCHEMA,
                    "status": BLOCKED,
                    "reasons": [f"release metadata could not be read: {err}"],
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 3

    pin = pin_official_release(
        metadata,
        arch=args.arch,
        origin=args.origin,
        toolchain=args.toolchain,
        now_ms=args.now_ms,
    )
    result: Dict[str, Any] = {"pin": pin.as_dict()}
    ok = pin.status == PINNED
    installer: Optional[FileVerification] = None
    archive: Optional[ArchiveSnapshot] = None
    if ok and args.installer_file:
        assert pin.installer is not None
        installer = verify_pinned_installer(args.installer_file, pin)
        result["installer"] = installer.as_dict()
        ok = installer.status == VERIFIED
    if ok and args.archive_file:
        assert pin.archive is not None
        archive = snapshot_pinned_archive(
            args.archive_file,
            pin,
            max_bytes=(
                args.max_archive_bytes
                if args.max_archive_bytes is not None
                else DEFAULT_MAX_ARCHIVE_BYTES
            ),
        )
        result["archive"] = archive.as_dict()
        ok = archive.status == VERIFIED
        if ok:
            payload = payload_sha256(
                archive,
                max_bytes=(
                    args.max_payload_bytes
                    if args.max_payload_bytes is not None
                    else DEFAULT_MAX_PAYLOAD_BYTES
                ),
                max_decompressed_bytes=(
                    args.max_decompressed_bytes
                    if args.max_decompressed_bytes is not None
                    else DEFAULT_MAX_DECOMPRESSED_BYTES
                ),
                max_members=(
                    args.max_members
                    if args.max_members is not None
                    else DEFAULT_MAX_MEMBERS
                ),
            )
            result["payload"] = payload.as_dict()
            ok = payload.status == HASHED
    if (
        ok
        and installer is not None
        and archive is not None
        and args.stock_cargo_sha256
        and args.stock_proxy_sha256
    ):
        try:
            result["release"] = release_evidence(
                pin,
                installer=installer,
                archive=archive,
                stock_cargo_sha256=args.stock_cargo_sha256,
                stock_proxy_sha256=args.stock_proxy_sha256,
                max_payload_bytes=(
                    args.max_payload_bytes
                    if args.max_payload_bytes is not None
                    else DEFAULT_MAX_PAYLOAD_BYTES
                ),
                max_decompressed_bytes=(
                    args.max_decompressed_bytes
                    if args.max_decompressed_bytes is not None
                    else DEFAULT_MAX_DECOMPRESSED_BYTES
                ),
                max_members=(
                    args.max_members
                    if args.max_members is not None
                    else DEFAULT_MAX_MEMBERS
                ),
            )
        except ValueError as err:
            result["release"] = {
                "status": BLOCKED,
                "reasons": [str(err)],
            }
            ok = False
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if ok else 2


if __name__ == "__main__":  # pragma: no cover - thin CLI seam
    raise SystemExit(main())
