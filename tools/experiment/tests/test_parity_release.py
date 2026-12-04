"""Fixture regressions for the hardened release-evidence resolver.

These tests never download, execute, install, or mutate anything.  They feed
synthetic trusted-origin GitHub ``releases/latest`` responses and synthetic
archives to ``experiment.parity_release`` and assert the read-only
pinned/blocked/measured contract the verified disposable guest runner records
for the parity evidence.

The faults include path symlinks, a post-verification path swap, tar
symlink/hardlink/directory/contiguous/sparse members, mode 0644 payloads,
unsafe member paths, oversized/decompressed bombs, and malformed trailing
headers that ``tarfile`` alone silently accepts.
"""

from __future__ import annotations

import bz2
import contextlib
import dataclasses
import gzip
import hashlib
import inspect
import io
import json
import lzma
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from experiment.parity_release import (
    DEFAULT_MAX_PAYLOAD_BYTES,
    HASHED,
    MACOS_ARCHES,
    OFFICIAL_REPOSITORY,
    PINNED,
    REHEARSAL_ORIGIN,
    RELEASE_FIELDS,
    RELEASE_SCHEMA,
    TRUSTED_API_ORIGIN,
    VERIFIED,
    ArchiveSnapshot,
    FileVerification,
    PinnedAsset,
    ReleaseLockedError,
    ReleasePin,
    ReleaseResolver,
    main,
    payload_sha256,
    pin_official_release,
    release_evidence,
    snapshot_archive,
    snapshot_pinned_archive,
    verify_installer,
    verify_pinned_installer,
)

ARCH = "aarch64-apple-darwin"
OTHER_ARCH = "x86_64-apple-darwin"
TAG = "v0.103.0-2"
VERSION = "0.103.0-2"
INSTALLER_NAME = "install.sh"
ARCHIVE_NAME = f"cargo-{VERSION}-{ARCH}.tar.gz"
STOCK_CARGO = hashlib.sha256(b"stock-cargo").hexdigest()
STOCK_PROXY = hashlib.sha256(b"stock-rustup-proxy").hexdigest()

PARITY_RELEASE_FIELDS = (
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


def _sha(tag: str) -> str:
    return hashlib.sha256(tag.encode()).hexdigest()


def _asset(asset_id, name, blob, *, digest=None, state="uploaded", size=None):
    return {
        "id": asset_id,
        "name": name,
        "size": len(blob) if size is None else size,
        "state": state,
        "digest": ("sha256:" + hashlib.sha256(blob).hexdigest())
        if digest is None
        else digest,
    }


def _release(**overrides):
    installer = b"#!/bin/sh\necho installer\n"
    archive = b"synthetic archive bytes"
    data = {
        "id": 464595317,
        "tag_name": TAG,
        "draft": False,
        "prerelease": False,
        "immutable": False,
        "html_url": (
            f"https://github.com/{OFFICIAL_REPOSITORY}/releases/tag/{TAG}"
        ),
        "url": (
            f"https://api.github.com/repos/{OFFICIAL_REPOSITORY}/releases/"
            "464595317"
        ),
        "assets": [
            _asset(1, INSTALLER_NAME, installer),
            _asset(2, ARCHIVE_NAME, archive),
            _asset(3, f"cargo-{VERSION}-{OTHER_ARCH}.tar.gz", archive),
            _asset(4, "SHA256SUMS", b"self reported mutable checksums"),
        ],
    }
    data.update(overrides)
    return data


def _find_asset(data, name):
    for asset in data["assets"]:
        if asset["name"] == name:
            return asset
    raise AssertionError(f"fixture asset {name!r} is missing")


def _pin(**overrides):
    return pin_official_release(
        _release(**overrides), arch=ARCH, origin=TRUSTED_API_ORIGIN, now_ms=7
    )


def _tar_raw(entries):
    """Build uncompressed ustar bytes. entries: name/kind/payload/mode."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for entry in entries:
            info = tarfile.TarInfo(entry["name"])
            info.mode = entry.get("mode", 0o755)
            kind = entry.get("kind", "file")
            if kind == "file":
                info.size = len(entry["payload"])
                tar.addfile(info, io.BytesIO(entry["payload"]))
            elif kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = entry["linkname"]
                tar.addfile(info)
            elif kind == "hardlink":
                info.type = tarfile.LNKTYPE
                info.linkname = entry["linkname"]
                tar.addfile(info)
            elif kind == "dir":
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            elif kind == "contig":
                info.type = tarfile.CONTTYPE
                info.size = len(entry["payload"])
                tar.addfile(info, io.BytesIO(entry["payload"]))
            else:  # pragma: no cover - fixture misuse
                raise AssertionError(f"unknown fixture kind {kind!r}")
    return buf.getvalue()


def _compressed(raw, fmt="gz"):
    if fmt == "gz":
        return gzip.compress(raw)
    if fmt == "xz":
        return lzma.compress(raw)
    if fmt == "bz2":
        return bz2.compress(raw)
    if fmt == "tar":
        return raw
    raise AssertionError(f"unknown fixture format {fmt!r}")


def _snap(data):
    return ArchiveSnapshot(
        status=VERIFIED,
        sha256=hashlib.sha256(data).hexdigest(),
        size=len(data),
        data=data,
    )


def _raw_header(name, size, mode=0o755, typeflag=b"0"):
    block = bytearray(512)
    encoded = name.encode("utf-8")
    block[: len(encoded)] = encoded
    block[100:108] = f"{mode:07o}\x00".encode("ascii")
    block[124:136] = f"{size:011o}\x00".encode("ascii")
    block[156:157] = typeflag
    block[257:263] = b"ustar\x00"
    block[263:265] = b"00"
    block[148:156] = b" " * 8
    total = sum(block[:148]) + 8 * 0x20 + sum(block[156:])
    block[148:156] = f"{total:06o}\x00 ".encode("ascii")
    return bytes(block)


def _patch_type(raw, typeflag):
    block = bytearray(raw[:512])
    block[156:157] = typeflag
    block[148:156] = b" " * 8
    total = sum(block[:148]) + 8 * 0x20 + sum(block[156:])
    block[148:156] = f"{total:06o}\x00 ".encode("ascii")
    return bytes(block) + raw[512:]


def _write(path, data):
    Path(path).write_bytes(data)
    return Path(path)


def _verified_installer(tmp, content):
    path = _write(Path(tmp) / "install.sh", content)
    return verify_installer(
        path,
        expected_sha256=hashlib.sha256(content).hexdigest(),
        expected_size=len(content),
    )


def _verified_archive(tmp, content):
    path = _write(Path(tmp) / "cargo.tar.gz", content)
    return snapshot_archive(
        path,
        expected_sha256=hashlib.sha256(content).hexdigest(),
        expected_size=len(content),
    )


def _metadata_for_files(installer, archive):
    data = _release()
    _find_asset(data, INSTALLER_NAME)["digest"] = (
        "sha256:" + hashlib.sha256(installer).hexdigest()
    )
    _find_asset(data, INSTALLER_NAME)["size"] = len(installer)
    _find_asset(data, ARCHIVE_NAME)["digest"] = (
        "sha256:" + hashlib.sha256(archive).hexdigest()
    )
    _find_asset(data, ARCHIVE_NAME)["size"] = len(archive)
    return data


class PinTests(unittest.TestCase):
    def test_valid_release_is_deeply_pinned(self):
        pin = _pin()
        self.assertIsInstance(pin, ReleasePin)
        self.assertEqual(pin.status, PINNED)
        self.assertEqual(pin.schema, RELEASE_SCHEMA)
        self.assertEqual(pin.repository, "huacnlee/cargo")
        self.assertEqual(pin.payload_member, "cargo")
        self.assertEqual(pin.origin, TRUSTED_API_ORIGIN)
        self.assertEqual(pin.release_id, 464595317)
        self.assertEqual(pin.tag, TAG)
        self.assertEqual(pin.version, VERSION)
        self.assertEqual(pin.arch, ARCH)
        self.assertTrue(pin.resolved_once)
        self.assertEqual(pin.resolved_at_unix_ms, 7)
        self.assertIsInstance(pin.installer, PinnedAsset)
        self.assertEqual(pin.installer.asset_id, 1)
        self.assertEqual(pin.installer.name, INSTALLER_NAME)
        self.assertEqual(pin.archive.asset_id, 2)
        self.assertEqual(pin.archive.name, ARCHIVE_NAME)
        self.assertEqual(len(pin.installer.sha256), 64)
        self.assertEqual(len(pin.archive.sha256), 64)
        self.assertEqual(pin.reasons, ())

    def test_pinned_identity_is_immutable(self):
        pin = _pin()
        with self.assertRaises(dataclasses.FrozenInstanceError):
            pin.status = "other"
        with self.assertRaises(dataclasses.FrozenInstanceError):
            pin.installer.sha256 = _sha("other")
        snapshot = pin.as_dict()
        snapshot["assets"]["installer"]["sha256"] = _sha("other")
        self.assertEqual(
            pin.installer.sha256,
            hashlib.sha256(b"#!/bin/sh\necho installer\n").hexdigest(),
        )

    def test_missing_independent_digest_blocks(self):
        for name in (INSTALLER_NAME, ARCHIVE_NAME):
            with self.subTest(asset=name):
                data = _release()
                _find_asset(data, name)["digest"] = None
                pin = pin_official_release(
                    data, arch=ARCH, origin=TRUSTED_API_ORIGIN, now_ms=1
                )
                self.assertEqual(pin.status, "blocked")
                self.assertTrue(
                    any("digest" in reason for reason in pin.reasons), pin.reasons
                )

    def test_mutated_self_reported_checksum_is_ignored(self):
        data = _release()
        _find_asset(data, "SHA256SUMS")["digest"] = "sha256:" + _sha("tampered")
        pin = pin_official_release(
            data, arch=ARCH, origin=TRUSTED_API_ORIGIN, now_ms=1
        )
        self.assertEqual(pin.status, PINNED)

    def test_non_sha256_digest_algorithm_blocks(self):
        data = _release()
        _find_asset(data, ARCHIVE_NAME)["digest"] = "md5:" + "a" * 32
        pin = pin_official_release(
            data, arch=ARCH, origin=TRUSTED_API_ORIGIN, now_ms=1
        )
        self.assertEqual(pin.status, "blocked")

    def test_uppercase_digest_is_normalized(self):
        data = _release()
        _find_asset(data, INSTALLER_NAME)["digest"] = (
            "sha256:" + _sha("installer-bytes").upper()
        )
        pin = pin_official_release(
            data, arch=ARCH, origin=TRUSTED_API_ORIGIN, now_ms=1
        )
        self.assertEqual(pin.status, PINNED)
        self.assertEqual(pin.installer.sha256, _sha("installer-bytes"))

    def test_missing_matching_arch_blocks_without_fallback(self):
        data = _release()
        data["assets"] = [
            asset for asset in data["assets"] if asset["name"] != ARCHIVE_NAME
        ]
        pin = pin_official_release(
            data, arch=ARCH, origin=TRUSTED_API_ORIGIN, now_ms=1
        )
        self.assertEqual(pin.status, "blocked")
        self.assertIsNone(pin.archive)

    def test_unknown_arch_blocks(self):
        pin = pin_official_release(
            _release(),
            arch="powerpc-apple-darwin",
            origin=TRUSTED_API_ORIGIN,
            now_ms=1,
        )
        self.assertEqual(pin.status, "blocked")
        self.assertTrue(any("architecture" in r for r in pin.reasons))

    def test_mutable_or_malformed_tag_blocks(self):
        for tag in ("latest", "main", "v0.103", "0.103", ""):
            with self.subTest(tag=tag):
                pin = pin_official_release(
                    _release(tag_name=tag),
                    arch=ARCH,
                    origin=TRUSTED_API_ORIGIN,
                    now_ms=1,
                )
                self.assertEqual(pin.status, "blocked")

    def test_draft_and_prerelease_block(self):
        for overrides in ({"draft": True}, {"prerelease": True}):
            with self.subTest(overrides=overrides):
                pin = pin_official_release(
                    _release(**overrides),
                    arch=ARCH,
                    origin=TRUSTED_API_ORIGIN,
                    now_ms=1,
                )
                self.assertEqual(pin.status, "blocked")

    def test_untrusted_origin_blocks_even_with_valid_metadata(self):
        for origin in (REHEARSAL_ORIGIN, "", "https://example.com", None):
            with self.subTest(origin=origin):
                pin = pin_official_release(
                    _release(), arch=ARCH, origin=origin, now_ms=1
                )
                self.assertEqual(pin.status, "blocked")
                self.assertTrue(any("origin" in r for r in pin.reasons))

    def test_repository_host_path_and_api_endpoint_must_match(self):
        for field, value in (
            ("html_url", "https://example.com/evil/cargo/releases/tag/v0.1.0"),
            ("html_url", "https://github.com/other/repo/releases/tag/v0.1.0"),
            ("html_url", "http://github.com/huacnlee/cargo/releases/tag/v0.1.0"),
            ("html_url", None),
            ("url", "https://example.com/repos/huacnlee/cargo/releases/1"),
            ("url", "https://api.github.com/repos/other/repo/releases/1"),
            ("url", "https://api.github.com/repos/huacnlee/cargo/releases/999"),
            ("url", None),
        ):
            with self.subTest(field=field, value=value):
                pin = pin_official_release(
                    _release(**{field: value}),
                    arch=ARCH,
                    origin=TRUSTED_API_ORIGIN,
                    now_ms=1,
                )
                self.assertEqual(pin.status, "blocked", pin.as_dict())

    def test_duplicate_assets_block(self):
        data = _release()
        data["assets"].append(
            _asset(9, ARCHIVE_NAME, b"duplicate", digest="sha256:" + _sha("duplicate"))
        )
        pin = pin_official_release(
            data, arch=ARCH, origin=TRUSTED_API_ORIGIN, now_ms=1
        )
        self.assertEqual(pin.status, "blocked")

    def test_missing_asset_id_or_bad_state_blocks(self):
        for mutation in (
            lambda data: _find_asset(data, INSTALLER_NAME).update({"id": None}),
            lambda data: _find_asset(data, INSTALLER_NAME).update({"size": 0}),
            lambda data: _find_asset(data, ARCHIVE_NAME).update({"state": "new"}),
        ):
            with self.subTest(mutation=mutation):
                data = _release()
                mutation(data)
                pin = pin_official_release(
                    data, arch=ARCH, origin=TRUSTED_API_ORIGIN, now_ms=1
                )
                self.assertEqual(pin.status, "blocked")

    def test_resolution_must_happen_once(self):
        for count in (0, 2, "1", None, True):
            with self.subTest(count=count):
                pin = pin_official_release(
                    _release(),
                    arch=ARCH,
                    origin=TRUSTED_API_ORIGIN,
                    now_ms=1,
                    resolution_count=count,
                )
                self.assertEqual(pin.status, "blocked")
                self.assertTrue(any("once" in r for r in pin.reasons))

    def test_toolchain_mismatch_blocks(self):
        def tagged(tag):
            data = _release(tag_name=tag)
            for asset in data["assets"]:
                asset["name"] = asset["name"].replace(VERSION, tag.lstrip("v"))
            return data

        pin = pin_official_release(
            tagged("1.101.0"),
            arch=ARCH,
            origin=TRUSTED_API_ORIGIN,
            toolchain="1.100",
            now_ms=1,
        )
        self.assertEqual(pin.status, "blocked")
        match = pin_official_release(
            tagged("1.100.1"),
            arch=ARCH,
            origin=TRUSTED_API_ORIGIN,
            toolchain="1.100",
            now_ms=1,
        )
        self.assertEqual(match.status, PINNED)

    def test_missing_timestamp_blocks(self):
        pin = pin_official_release(
            _release(), arch=ARCH, origin=TRUSTED_API_ORIGIN, now_ms="now"
        )
        self.assertEqual(pin.status, "blocked")


class ResolverOnceTests(unittest.TestCase):
    def test_resolver_pins_once_then_locks(self):
        resolver = ReleaseResolver()
        pin = resolver.resolve(
            _release(), arch=ARCH, origin=TRUSTED_API_ORIGIN, now_ms=1
        )
        self.assertEqual(pin.status, PINNED)
        self.assertIs(resolver.pin, pin)
        with self.assertRaises(ReleaseLockedError):
            resolver.resolve(
                _release(), arch=ARCH, origin=TRUSTED_API_ORIGIN, now_ms=2
            )

    def test_resolver_locks_after_a_blocked_resolution(self):
        resolver = ReleaseResolver()
        blocked = resolver.resolve(
            _release(prerelease=True),
            arch=ARCH,
            origin=TRUSTED_API_ORIGIN,
            now_ms=1,
        )
        self.assertEqual(blocked.status, "blocked")
        with self.assertRaises(ReleaseLockedError):
            resolver.resolve(
                _release(), arch=ARCH, origin=TRUSTED_API_ORIGIN, now_ms=1
            )

    def test_resolver_blocks_metadata_from_another_repository(self):
        resolver = ReleaseResolver()
        pin = resolver.resolve(
            _release(
                html_url=f"https://github.com/example/cargo/releases/tag/{TAG}",
                url="https://api.github.com/repos/example/cargo/releases/464595317",
            ),
            arch=ARCH,
            origin=TRUSTED_API_ORIGIN,
            now_ms=1,
        )
        self.assertEqual(pin.status, "blocked")


class VerifyInstallerTests(unittest.TestCase):
    def test_matching_bytes_are_verified(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = _verified_installer(tmp, b"the installer bytes")
            self.assertEqual(result.status, VERIFIED, result.as_dict())
            self.assertEqual(
                result.sha256, hashlib.sha256(b"the installer bytes").hexdigest()
            )
            self.assertEqual(result.size, len(b"the installer bytes"))
            self.assertEqual(result.reasons, ())

    def test_tampered_bytes_are_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(Path(tmp) / "install.sh", b"tampered")
            result = verify_installer(
                path, expected_sha256=_sha("original"), expected_size=6
            )
            self.assertEqual(result.status, "blocked", result.as_dict())

    def test_size_mismatch_and_missing_digest_block(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(Path(tmp) / "install.sh", b"abc")
            self.assertEqual(
                verify_installer(
                    path,
                    expected_sha256=hashlib.sha256(b"abc").hexdigest(),
                    expected_size=4,
                ).status,
                "blocked",
            )
            self.assertEqual(
                verify_installer(path, expected_sha256=None, expected_size=3).status,
                "blocked",
            )

    def test_missing_file_is_blocked_not_raised(self):
        result = verify_installer(
            Path("/nonexistent/does-not-exist"),
            expected_sha256=_sha("x"),
            expected_size=1,
        )
        self.assertEqual(result.status, "blocked")

    def test_symlink_path_is_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            real = _write(Path(tmp) / "real-install.sh", b"installer")
            link = Path(tmp) / "install.sh"
            link.symlink_to(real)
            result = verify_installer(
                link,
                expected_sha256=hashlib.sha256(b"installer").hexdigest(),
                expected_size=len(b"installer"),
            )
            self.assertEqual(result.status, "blocked", result.as_dict())

    def test_expected_size_over_bound_blocks_before_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(Path(tmp) / "install.sh", b"abc")
            result = verify_installer(
                path,
                expected_sha256=hashlib.sha256(b"abc").hexdigest(),
                expected_size=3,
                max_bytes=2,
            )
            self.assertEqual(result.status, "blocked")


class SnapshotArchiveTests(unittest.TestCase):
    def test_matching_bytes_are_verified_and_retained(self):
        with tempfile.TemporaryDirectory() as tmp:
            content = _compressed(_tar_raw([
                {"name": "cargo", "payload": b"payload"}
            ]))
            snapshot = _verified_archive(tmp, content)
            self.assertEqual(snapshot.status, VERIFIED, snapshot.as_dict())
            self.assertEqual(snapshot.sha256, hashlib.sha256(content).hexdigest())
            self.assertEqual(snapshot.size, len(content))
            self.assertEqual(snapshot.data, content)
            self.assertNotIn("data", snapshot.as_dict())

    def test_tampered_or_size_mismatched_archive_is_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            content = _compressed(_tar_raw([
                {"name": "cargo", "payload": b"payload"}
            ]))
            path = _write(Path(tmp) / "cargo.tar.gz", content)
            tampered = snapshot_archive(
                path, expected_sha256=_sha("other"), expected_size=len(content)
            )
            self.assertEqual(tampered.status, "blocked")
            self.assertIsNone(tampered.data)
            size_bad = snapshot_archive(
                path,
                expected_sha256=hashlib.sha256(content).hexdigest(),
                expected_size=len(content) + 1,
            )
            self.assertEqual(size_bad.status, "blocked")

    def test_symlink_path_and_missing_path_block(self):
        with tempfile.TemporaryDirectory() as tmp:
            real = _write(Path(tmp) / "real.tar.gz", b"bytes")
            link = Path(tmp) / "cargo.tar.gz"
            link.symlink_to(real)
            linked = snapshot_archive(
                link,
                expected_sha256=hashlib.sha256(b"bytes").hexdigest(),
                expected_size=len(b"bytes"),
            )
            self.assertEqual(linked.status, "blocked")
            self.assertEqual(
                snapshot_archive(
                    Path(tmp) / "missing.tar.gz",
                    expected_sha256=_sha("x"),
                    expected_size=1,
                ).status,
                "blocked",
            )

    def test_forged_snapshot_bytes_are_blocked(self):
        data = _tar_raw([{"name": "cargo", "payload": b"payload"}])
        forged = ArchiveSnapshot(
            status=VERIFIED,
            sha256=_sha("other"),
            size=len(data),
            data=data,
        )
        result = payload_sha256(forged)
        self.assertEqual(result.status, "blocked")
        self.assertTrue(any("snapshot" in r for r in result.reasons))

    def test_path_is_not_accepted_by_payload_parser(self):
        with self.assertRaises(TypeError):
            payload_sha256(Path("/tmp/cargo.tar.gz"))  # type: ignore[arg-type]

    def test_no_writes_during_snapshot_and_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            content = _compressed(_tar_raw([
                {"name": "cargo", "payload": b"payload"}
            ]))
            snapshot = _verified_archive(tmp, content)
            before = sorted(p.name for p in Path(tmp).iterdir())
            payload_sha256(snapshot)
            after = sorted(p.name for p in Path(tmp).iterdir())
            self.assertEqual(before, after)

    def test_payload_uses_verified_snapshot_after_archive_path_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cargo.tar.gz"
            content = _compressed(_tar_raw([
                {"name": "cargo", "payload": b"original"}
            ]))
            snapshot = _verified_archive(tmp, content)
            replacement = _compressed(_tar_raw([
                {"name": "cargo", "payload": b"replacement"}
            ]))
            _write(Path(tmp) / "replacement.tar.gz", replacement).replace(path)
            result = payload_sha256(snapshot)
            self.assertEqual(result.status, HASHED, result.as_dict())
            self.assertEqual(result.sha256, hashlib.sha256(b"original").hexdigest())


class PinnedWrapperTests(unittest.TestCase):
    def test_pinned_wrappers_use_the_exact_pin_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            installer = b"installer"
            archive = _compressed(_tar_raw([
                {"name": "cargo", "payload": b"payload", "mode": 0o755}
            ]))
            pin = pin_official_release(
                _metadata_for_files(installer, archive),
                arch=ARCH,
                origin=TRUSTED_API_ORIGIN,
                now_ms=1,
            )
            installer_path = _write(Path(tmp) / "install.sh", installer)
            archive_path = _write(Path(tmp) / "cargo.tar.gz", archive)
            self.assertEqual(
                verify_pinned_installer(installer_path, pin).status, VERIFIED
            )
            self.assertEqual(
                snapshot_pinned_archive(archive_path, pin).status, VERIFIED
            )

            blocked_pin = pin_official_release(
                _release(prerelease=True),
                arch=ARCH,
                origin=TRUSTED_API_ORIGIN,
                now_ms=1,
            )
            self.assertEqual(
                verify_pinned_installer(installer_path, blocked_pin).status,
                "blocked",
            )
            self.assertEqual(
                snapshot_pinned_archive(archive_path, blocked_pin).status,
                "blocked",
            )

            other = _write(Path(tmp) / "other.tar.gz", b"different bytes")
            self.assertEqual(
                snapshot_pinned_archive(other, pin).status, "blocked"
            )

            for overrides in (
                {"repository": "example/cargo"},
                {"payload_member": "bin/other"},
            ):
                with self.subTest(overrides=overrides):
                    wrong_pin = dataclasses.replace(pin, **overrides)
                    self.assertEqual(
                        (
                            verify_pinned_installer(installer_path, wrong_pin).status,
                            snapshot_pinned_archive(archive_path, wrong_pin).status,
                        ),
                        ("blocked", "blocked"),
                    )


class PayloadTests(unittest.TestCase):
    def test_exact_regular_executable_member_is_hashed(self):
        raw = _tar_raw([
            {"name": "cargo", "payload": b"the cargo payload", "mode": 0o755}
        ])
        result = payload_sha256(
            _snap(_compressed(raw)), max_decompressed_bytes=len(raw)
        )
        self.assertEqual(result.status, HASHED, result.as_dict())
        self.assertEqual(
            result.sha256, hashlib.sha256(b"the cargo payload").hexdigest()
        )
        self.assertEqual(result.size, len(b"the cargo payload"))
        self.assertEqual(result.member, "cargo")

    def test_nested_cargo_does_not_match_the_exact_member(self):
        data = _compressed(_tar_raw([{"name": "bin/cargo", "payload": b"nested cargo"}]))
        result = payload_sha256(_snap(data))
        self.assertEqual(result.status, "blocked", result.as_dict())
        self.assertTrue(any("exact member" in r for r in result.reasons))

    def test_mode_0644_is_rejected(self):
        data = _tar_raw([{"name": "cargo", "payload": b"payload", "mode": 0o644}])
        result = payload_sha256(_snap(_compressed(data)))
        self.assertEqual(result.status, "blocked")
        self.assertTrue(any("executable" in r for r in result.reasons))

    def test_special_permission_bits_are_rejected(self):
        data = _tar_raw([{"name": "cargo", "payload": b"payload", "mode": 0o4755}])
        result = payload_sha256(_snap(_compressed(data)))
        self.assertEqual(result.status, "blocked")

    def test_symlink_hardlink_directory_and_contiguous_are_rejected(self):
        cases = (
            _tar_raw([{"name": "cargo", "kind": "symlink", "linkname": "/etc/passwd"}]),
            _tar_raw([
                {"name": "real-cargo", "payload": b"bytes"},
                {"name": "cargo", "kind": "hardlink", "linkname": "real-cargo"},
            ]),
            _tar_raw([{"name": "cargo", "kind": "dir"}]),
            _tar_raw([{"name": "cargo", "kind": "contig", "payload": b"bytes"}]),
        )
        for data in cases:
            with self.subTest(data=data[:16]):
                result = payload_sha256(_snap(_compressed(data)))
                self.assertEqual(result.status, "blocked", result.as_dict())

    def test_sparse_header_is_rejected(self):
        raw = _patch_type(
            _tar_raw([{"name": "cargo", "payload": b"payload"}]), b"S"
        )
        result = payload_sha256(_snap(_compressed(raw)))
        self.assertEqual(result.status, "blocked")
        self.assertTrue(any("sparse" in r for r in result.reasons))

    def test_missing_duplicate_ambiguous_and_unsafe_paths_block(self):
        cases = {
            "missing": _tar_raw([{"name": "not-cargo", "payload": b"x"}]),
            "duplicate": _tar_raw([
                {"name": "cargo", "payload": b"a"},
                {"name": "cargo", "payload": b"b"},
            ]),
            "ambiguous": _tar_raw([{"name": "./cargo", "payload": b"a"}]),
            "traversal": _tar_raw([
                {"name": "cargo", "payload": b"a"},
                {"name": "../escape", "payload": b"evil"},
            ]),
            "absolute": _tar_raw([
                {"name": "cargo", "payload": b"a"},
                {"name": "/tmp/escape", "payload": b"evil"},
            ]),
        }
        for label, data in cases.items():
            with self.subTest(case=label):
                result = payload_sha256(_snap(_compressed(data)))
                self.assertEqual(result.status, "blocked", result.as_dict())

    def test_empty_and_oversized_member_block(self):
        empty = _tar_raw([{"name": "cargo", "payload": b""}])
        self.assertEqual(
            payload_sha256(_snap(_compressed(empty))).status, "blocked"
        )
        oversized = _tar_raw([{"name": "cargo", "payload": b"x" * 1024}])
        result = payload_sha256(_snap(_compressed(oversized)), max_bytes=16)
        self.assertEqual(result.status, "blocked")

    def test_decompressed_bound_blocks_before_scan(self):
        data = _tar_raw([{"name": "cargo", "payload": b"x" * 4096}])
        result = payload_sha256(
            _snap(_compressed(data)), max_decompressed_bytes=1024
        )
        self.assertEqual(result.status, "blocked")
        self.assertIsNone(result.sha256)
        self.assertTrue(
            any("decompressed archive exceeds" in r for r in result.reasons)
        )

    def test_member_count_bound_blocks_before_member_work(self):
        data = _tar_raw([
            {"name": "a", "payload": b"1"},
            {"name": "b", "payload": b"2"},
            {"name": "cargo", "payload": b"3"},
        ])
        result = payload_sha256(_snap(_compressed(data)), max_members=2)
        self.assertEqual(result.status, "blocked")

    def test_malformed_trailing_header_is_rejected_even_though_tarfile_ignores_it(self):
        raw = _tar_raw([{"name": "cargo", "payload": b"payload"}])
        malformed = raw + b"x" * 512
        with tarfile.open(fileobj=io.BytesIO(malformed), mode="r:") as tar:
            self.assertEqual([info.name for info in tar], ["cargo"])
        result = payload_sha256(_snap(_compressed(malformed)))
        self.assertEqual(result.status, "blocked", result.as_dict())

    def test_invalid_header_checksum_is_rejected(self):
        raw = bytearray(_tar_raw([{"name": "cargo", "payload": b"payload"}]))
        raw[0] ^= 0xFF
        result = payload_sha256(_snap(_compressed(bytes(raw))))
        self.assertEqual(result.status, "blocked")
        self.assertTrue(any("checksum" in r for r in result.reasons))

    def test_declared_size_past_end_marker_is_rejected(self):
        raw = _raw_header("cargo", 2048) + b"\x00" * 1024
        result = payload_sha256(_snap(_compressed(raw)))
        self.assertEqual(result.status, "blocked")
        self.assertTrue(any("truncated" in r for r in result.reasons))

    def test_missing_end_marker_or_short_tar_is_rejected(self):
        raw = _tar_raw([{"name": "cargo", "payload": b"payload"}])
        for candidate in (raw[:1024], raw[:512], b"not a tar"):
            with self.subTest(candidate=candidate[:8]):
                result = payload_sha256(_snap(_compressed(candidate)))
                self.assertEqual(result.status, "blocked")

    def test_unsupported_compression_is_rejected(self):
        result = payload_sha256(_snap(b"\x28\xb5\x2f\xfdnot-standard"))
        self.assertEqual(result.status, "blocked")
        self.assertTrue(any("unsupported" in r for r in result.reasons))


class EvidenceTests(unittest.TestCase):
    def _evidence_fixture(self, tmp, archive=None):
        installer = b"rehearsal-installer"
        if archive is None:
            archive = _compressed(_tar_raw([
                {"name": "cargo", "payload": b"measured-cargo", "mode": 0o755}
            ]))
        pin = pin_official_release(
            _metadata_for_files(installer, archive),
            arch=ARCH,
            origin=TRUSTED_API_ORIGIN,
            now_ms=7,
        )
        return (
            pin,
            _verified_installer(tmp, installer),
            _verified_archive(tmp, archive),
        )

    def test_release_fields_match_the_parity_contract(self):
        self.assertEqual(tuple(RELEASE_FIELDS), PARITY_RELEASE_FIELDS)

    def test_evidence_is_built_only_from_measured_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            pin, installer, archive = self._evidence_fixture(tmp)
            evidence = release_evidence(
                pin,
                installer=installer,
                archive=archive,
                stock_cargo_sha256=STOCK_CARGO,
                stock_proxy_sha256=STOCK_PROXY,
            )
            self.assertEqual(tuple(evidence), PARITY_RELEASE_FIELDS)
            self.assertTrue(evidence["official"])
            self.assertTrue(evidence["resolved_once"])
            self.assertEqual(evidence["resolved_at_unix_ms"], 7)
            self.assertEqual(evidence["installer_sha256"], installer.sha256)
            self.assertEqual(evidence["archive_sha256"], archive.sha256)
            self.assertEqual(
                evidence["payload_sha256"], hashlib.sha256(b"measured-cargo").hexdigest()
            )
            self.assertEqual(
                evidence["fork_cargo_sha256"], evidence["payload_sha256"]
            )
            self.assertEqual(
                evidence["fork_executable_sha256"], evidence["payload_sha256"]
            )
            self.assertEqual(evidence["fork_executable_arch"], ARCH)
            self.assertEqual(evidence["stock_cargo_sha256"], STOCK_CARGO)
        self.assertEqual(evidence["stock_proxy_sha256"], STOCK_PROXY)
        self.assertNotEqual(evidence["fork_executable_sha256"], STOCK_CARGO)

    def test_evidence_rejects_manually_assembled_pin_with_wrong_identity(self):
        data = _compressed(_tar_raw([
            {"name": "cargo", "payload": b"measured-cargo"},
            {"name": "bin/other", "payload": b"other executable"},
        ]))
        with tempfile.TemporaryDirectory() as tmp:
            pin, installer, archive = self._evidence_fixture(tmp, data)
            for overrides in (
                {"repository": "example/cargo"},
                {"origin": REHEARSAL_ORIGIN},
                {"payload_member": "bin/other"},
                {"payload_member": "./cargo"},
                {"payload_member": None},
            ):
                with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                    release_evidence(
                        dataclasses.replace(pin, **overrides),
                        installer=installer,
                        archive=archive,
                        stock_cargo_sha256=STOCK_CARGO,
                        stock_proxy_sha256=STOCK_PROXY,
                    )

    def test_evidence_rejects_non_gzip_even_when_size_and_digest_match(self):
        raw = _tar_raw([{"name": "cargo", "payload": b"measured-cargo"}])
        for fmt in ("tar", "bz2", "xz"):
            for suffix in (b"", b"trailing bytes"):
                with (
                    self.subTest(fmt=fmt, suffix=suffix),
                    tempfile.TemporaryDirectory() as tmp,
                ):
                    pin, installer, archive = self._evidence_fixture(
                        tmp, _compressed(raw, fmt) + suffix
                    )
                    with self.assertRaisesRegex(ValueError, "gzip"):
                        release_evidence(
                            pin,
                            installer=installer,
                            archive=archive,
                            stock_cargo_sha256=STOCK_CARGO,
                            stock_proxy_sha256=STOCK_PROXY,
                        )

    def test_evidence_rejects_corrupt_gzip_even_when_size_and_digest_match(self):
        raw = _tar_raw([{"name": "cargo", "payload": b"measured-cargo"}])
        data = _compressed(raw)
        for label, candidate in (
            ("CRC", data[:-8] + bytes([data[-8] ^ 1]) + data[-7:]),
            ("size", data[:-4] + bytes([data[-4] ^ 1]) + data[-3:]),
            ("truncated", data[:-1]),
            ("trailing garbage", data + b"trailing bytes"),
        ):
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                pin, installer, archive = self._evidence_fixture(tmp, candidate)
                with self.assertRaisesRegex(ValueError, "decompression failed"):
                    release_evidence(
                        pin,
                        installer=installer,
                        archive=archive,
                        stock_cargo_sha256=STOCK_CARGO,
                        stock_proxy_sha256=STOCK_PROXY,
                        max_decompressed_bytes=len(raw),
                    )

    def test_evidence_does_not_accept_caller_fork_hashes(self):
        params = inspect.signature(release_evidence).parameters
        self.assertNotIn("fork_cargo_sha256", params)
        self.assertNotIn("fork_executable_sha256", params)
        self.assertNotIn("payload_sha256", params)

    def test_evidence_rejects_blocked_or_unverified_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            pin, installer, archive = self._evidence_fixture(tmp)
            with self.assertRaises(ValueError):
                release_evidence(
                    _pin(prerelease=True),
                    installer=installer,
                    archive=archive,
                    stock_cargo_sha256=STOCK_CARGO,
                    stock_proxy_sha256=STOCK_PROXY,
                )
            with self.assertRaises(ValueError):
                release_evidence(
                    pin,
                    installer=FileVerification(
                        status="blocked",
                        sha256=None,
                        size=None,
                        expected_sha256=pin.installer.sha256,
                    ),
                    archive=archive,
                    stock_cargo_sha256=STOCK_CARGO,
                    stock_proxy_sha256=STOCK_PROXY,
                )
            with self.assertRaises(ValueError):
                release_evidence(
                    pin,
                    installer=installer,
                    archive=ArchiveSnapshot(
                        status="blocked",
                        sha256=archive.sha256,
                        size=archive.size,
                    ),
                    stock_cargo_sha256=STOCK_CARGO,
                    stock_proxy_sha256=STOCK_PROXY,
                )

    def test_evidence_rejects_mismatched_verifications_and_equal_stock(self):
        with tempfile.TemporaryDirectory() as tmp:
            pin, installer, archive = self._evidence_fixture(tmp)
            with self.assertRaises(ValueError):
                release_evidence(
                    pin,
                    installer=FileVerification(
                        status=VERIFIED,
                        sha256=_sha("other-installer"),
                        size=installer.size,
                        expected_sha256=pin.installer.sha256,
                        data=installer.data,
                    ),
                    archive=archive,
                    stock_cargo_sha256=STOCK_CARGO,
                    stock_proxy_sha256=STOCK_PROXY,
                )
            with self.assertRaises(ValueError):
                release_evidence(
                    pin,
                    installer=installer,
                    archive=ArchiveSnapshot(
                        status=VERIFIED,
                        sha256=_sha("other-archive"),
                        size=archive.size,
                        data=archive.data,
                    ),
                    stock_cargo_sha256=STOCK_CARGO,
                    stock_proxy_sha256=STOCK_PROXY,
                )
            payload = hashlib.sha256(b"measured-cargo").hexdigest()
            with self.assertRaises(ValueError):
                release_evidence(
                    pin,
                    installer=installer,
                    archive=archive,
                    stock_cargo_sha256=payload,
                    stock_proxy_sha256=STOCK_PROXY,
                )

    def test_evidence_rejects_tampered_retained_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            pin, installer, archive = self._evidence_fixture(tmp)
            with self.assertRaises(ValueError):
                release_evidence(
                    pin,
                    installer=FileVerification(
                        status=VERIFIED,
                        sha256=installer.sha256,
                        size=installer.size,
                        expected_sha256=installer.expected_sha256,
                        data=b"tampered",
                    ),
                    archive=archive,
                    stock_cargo_sha256=STOCK_CARGO,
                    stock_proxy_sha256=STOCK_PROXY,
                )
            with self.assertRaises(ValueError):
                release_evidence(
                    pin,
                    installer=installer,
                    archive=ArchiveSnapshot(
                        status=VERIFIED,
                        sha256=archive.sha256,
                        size=archive.size,
                        data=(archive.data or b"") + b"x",
                    ),
                    stock_cargo_sha256=STOCK_CARGO,
                    stock_proxy_sha256=STOCK_PROXY,
                )

    def test_evidence_is_json_serializable(self):
        with tempfile.TemporaryDirectory() as tmp:
            pin, installer, archive = self._evidence_fixture(tmp)
            evidence = release_evidence(
                pin,
                installer=installer,
                archive=archive,
                stock_cargo_sha256=STOCK_CARGO,
                stock_proxy_sha256=STOCK_PROXY,
            )
            encoded = json.dumps({"pin": pin.as_dict(), "release": evidence})
            self.assertIn(RELEASE_SCHEMA, encoded)


class CliTests(unittest.TestCase):
    def _run(self, args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(args)
        return code, out.getvalue()

    def _write_metadata(self, tmp, data):
        path = Path(tmp) / "release.json"
        path.write_text(json.dumps(data), "utf-8")
        return path

    def test_cli_resolves_trusted_local_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            meta = self._write_metadata(tmp, _release())
            code, output = self._run([
                "--metadata", str(meta),
                "--origin", TRUSTED_API_ORIGIN,
                "--arch", ARCH,
                "--now-ms", "9",
            ])
            self.assertEqual(code, 0, output)
            payload = json.loads(output)
            self.assertEqual(payload["pin"]["status"], PINNED)
            self.assertEqual(payload["pin"]["resolved_at_unix_ms"], 9)

    def test_cli_measures_installer_archive_and_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            installer = b"installer bytes"
            archive = _compressed(_tar_raw([
                {"name": "cargo", "payload": b"archive payload", "mode": 0o755}
            ]))
            meta = self._write_metadata(
                tmp, _metadata_for_files(installer, archive)
            )
            installer_path = _write(Path(tmp) / "install.sh", installer)
            archive_path = _write(Path(tmp) / "cargo.tar.gz", archive)
            code, output = self._run([
                "--metadata", str(meta),
                "--origin", TRUSTED_API_ORIGIN,
                "--arch", ARCH,
                "--now-ms", "9",
                "--installer-file", str(installer_path),
                "--archive-file", str(archive_path),
                "--stock-cargo-sha256", STOCK_CARGO,
                "--stock-proxy-sha256", STOCK_PROXY,
            ])
            self.assertEqual(code, 0, output)
            payload = json.loads(output)
            self.assertEqual(payload["installer"]["status"], VERIFIED)
            self.assertEqual(payload["archive"]["status"], VERIFIED)
            self.assertEqual(payload["payload"]["status"], HASHED)
            self.assertEqual(payload["release"]["official"], True)
            self.assertEqual(
                payload["payload"]["sha256"],
                hashlib.sha256(b"archive payload").hexdigest(),
            )

    def test_cli_cannot_select_another_repository_or_member(self):
        other_repository = "example/cargo"
        installer = b"installer bytes"
        archive = _compressed(_tar_raw([
            {"name": "cargo", "payload": b"archive payload"},
            {"name": "other", "payload": b"another executable"},
        ]))
        official = _metadata_for_files(installer, archive)
        other = dict(official)
        for field in ("html_url", "url"):
            other[field] = other[field].replace("huacnlee/cargo", other_repository)

        with tempfile.TemporaryDirectory() as tmp:
            installer_path = _write(Path(tmp) / "install.sh", installer)
            archive_path = _write(Path(tmp) / ARCHIVE_NAME, archive)
            for flag, value, metadata in (
                ("--repository", other_repository, other),
                ("--payload-member", "other", official),
            ):
                with self.subTest(flag=flag):
                    meta = self._write_metadata(tmp, metadata)
                    args = [
                        "--metadata", str(meta),
                        "--origin", TRUSTED_API_ORIGIN,
                        "--arch", ARCH,
                        "--installer-file", str(installer_path),
                        "--archive-file", str(archive_path),
                        "--stock-cargo-sha256", STOCK_CARGO,
                        "--stock-proxy-sha256", STOCK_PROXY,
                        flag, value,
                    ]
                    with contextlib.redirect_stderr(io.StringIO()):
                        try:
                            code, output = self._run(args)
                        except SystemExit as err:
                            code, output = err.code, ""
                    self.assertNotEqual(code, 0, output)
                    if output:
                        self.assertNotIn("release", json.loads(output))

    def test_cli_has_no_independent_payload_archive_argument(self):
        with tempfile.TemporaryDirectory() as tmp:
            meta = self._write_metadata(tmp, _release())
            with self.assertRaises(SystemExit):
                main([
                    "--metadata", str(meta),
                    "--origin", TRUSTED_API_ORIGIN,
                    "--arch", ARCH,
                    "--payload-archive", str(Path(tmp) / "cargo.tar.gz"),
                ])

    def test_cli_returns_nonzero_for_untrusted_origin_or_blocked_pin(self):
        with tempfile.TemporaryDirectory() as tmp:
            meta = self._write_metadata(tmp, _release())
            code, output = self._run([
                "--metadata", str(meta),
                "--origin", REHEARSAL_ORIGIN,
                "--arch", ARCH,
                "--now-ms", "9",
            ])
            self.assertEqual(code, 2)
            self.assertEqual(json.loads(output)["pin"]["status"], "blocked")

            prerelease = self._write_metadata(tmp, _release(prerelease=True))
            code, output = self._run([
                "--metadata", str(prerelease),
                "--origin", TRUSTED_API_ORIGIN,
                "--arch", ARCH,
                "--now-ms", "9",
            ])
            self.assertEqual(code, 2)
            self.assertEqual(json.loads(output)["pin"]["status"], "blocked")

    def test_cli_returns_nonzero_for_unreadable_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, output = self._run([
                "--metadata", str(Path(tmp) / "missing.json"),
                "--origin", TRUSTED_API_ORIGIN,
                "--arch", ARCH,
            ])
            self.assertEqual(code, 3)
            self.assertEqual(json.loads(output)["status"], "blocked")

    def test_cli_rejects_an_unknown_arch(self):
        with tempfile.TemporaryDirectory() as tmp:
            meta = self._write_metadata(tmp, _release())
            with self.assertRaises(SystemExit):
                main([
                    "--metadata", str(meta),
                    "--origin", TRUSTED_API_ORIGIN,
                    "--arch", "not-an-arch",
                ])


class ConstantsTests(unittest.TestCase):
    def test_documented_constants(self):
        self.assertEqual(OFFICIAL_REPOSITORY, "huacnlee/cargo")
        self.assertEqual(
            MACOS_ARCHES, ("aarch64-apple-darwin", "x86_64-apple-darwin")
        )
        self.assertEqual(TRUSTED_API_ORIGIN, "https://api.github.com")
        self.assertNotEqual(TRUSTED_API_ORIGIN, REHEARSAL_ORIGIN)
        self.assertGreater(DEFAULT_MAX_PAYLOAD_BYTES, 0)


if __name__ == "__main__":
    unittest.main()
