"""Fail-closed inert checks for df sampling, fixture manifests and volumes.

These tests never mount a volume, call Ferun, run Cargo, or mutate a user
filesystem.  They extract the runner's embedded helpers and exercise them on a
temporary directory: stable df sampling, unstable-path failure, exact nofollow
manifest equality, persisted manifest diffs, and the static volume-verification
contract (sentinels, mdutil status, non-system identity, bounded journal probe).
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import plistlib
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "scenario-one-apfs.sh"
PYTHON = os.environ.get("PYTHON", "python3")


def _embedded(name: str) -> str:
    text = SCRIPT.read_text(encoding="utf-8")
    start = text.index(f'{name}="$(cat <<\'PY\'\n')
    start += len(f'{name}="$(cat <<\'PY\'\n')
    end = text.index("\nPY\n)\"", start)
    return text[start:end]


class DfSamplingTests(unittest.TestCase):
    def test_short_stable_sample_retains_count_and_peak_to_peak_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "sample.json"
            completed = subprocess.run(
                [
                    PYTHON, "-c", _embedded("DF_SAMPLE_PY"),
                    "--path", str(root), "--out", str(out), "--label", "unit",
                    "--max-reads", "64", "--interval-ms", "100",
                ],
                capture_output=True, text=True, check=False,
            )
            payload = json.loads(out.read_text())
            self.assertTrue(payload["synced_before_sampling"])
            self.assertEqual(
                payload["read_count"], len(payload["samples_used_kib"])
            )
            self.assertEqual(
                payload["drift_kib"],
                max(payload["samples_used_kib"])
                - min(payload["samples_used_kib"]),
            )
            if completed.returncode == 0:
                self.assertTrue(payload["ok"])
                self.assertTrue(payload["stable"])
                self.assertGreaterEqual(payload["read_count"], 2)
                self.assertEqual(
                    payload["used_kib"], payload["samples_used_kib"][-1]
                )
            else:
                self.assertEqual(completed.returncode, 3)
                self.assertFalse(payload["ok"])
                self.assertFalse(payload["stable"])
                self.assertEqual(payload["read_count"], 64)
                self.assertIn("did not produce two consecutive", payload["error"])

    def test_missing_or_wrong_device_is_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "sample.json"
            missing = subprocess.run(
                [
                    PYTHON, "-c", _embedded("DF_SAMPLE_PY"),
                    "--path", str(root / "absent"), "--out", str(out),
                    "--label", "missing", "--max-reads", "2", "--interval-ms", "0",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(missing.returncode, 0)

            wrong = subprocess.run(
                [
                    PYTHON, "-c", _embedded("DF_SAMPLE_PY"),
                    "--path", str(root), "--out", str(out), "--label", "wrong",
                    "--expected-device", "/dev/not-the-expected-device",
                    "--max-reads", "3", "--interval-ms", "0",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(wrong.returncode, 0)
            payload = json.loads(out.read_text())
            self.assertFalse(payload["ok"])
            self.assertIn("expected", payload["error"])


class FixtureManifestTests(unittest.TestCase):
    def _snapshot(self, root: Path, out: Path, label: str) -> None:
        completed = subprocess.run(
            [
                PYTHON, "-c", _embedded("FIXTURE_MANIFEST_PY"),
                "snapshot", "--root", str(root), "--out", str(out),
                "--label", label,
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_empty_or_missing_manifest_cannot_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            empty = root / "empty"
            empty.mkdir()
            out = root / "empty.json"
            completed = subprocess.run(
                [
                    PYTHON, "-c", _embedded("FIXTURE_MANIFEST_PY"),
                    "snapshot", "--root", str(empty), "--out", str(out),
                    "--label", "empty",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(completed.returncode, 0)
            self.assertIn("empty", completed.stderr)

            missing = subprocess.run(
                [
                    PYTHON, "-c", _embedded("FIXTURE_MANIFEST_PY"),
                    "snapshot", "--root", str(root / "absent"),
                    "--out", str(out), "--label", "missing",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(missing.returncode, 0)

    def test_manifest_is_exact_nofollow_and_persists_diff_on_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            fixture = root / "fixture"
            fixture.mkdir()
            (fixture / "file.bin").write_bytes(b"one")
            os.symlink("file.bin", fixture / "link")
            before = root / "before.json"
            after = root / "after.json"
            diff = root / "diff.json"
            self._snapshot(fixture, before, "before")
            self._snapshot(fixture, after, "after")
            equal = subprocess.run(
                [
                    PYTHON, "-c", _embedded("FIXTURE_MANIFEST_PY"),
                    "diff", "--before", str(before), "--after", str(after),
                    "--out", str(diff),
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(equal.returncode, 0, equal.stderr)
            self.assertTrue(json.loads(diff.read_text())["equal"])

            (fixture / "file.bin").write_bytes(b"two-two")
            self._snapshot(fixture, after, "after")
            changed = subprocess.run(
                [
                    PYTHON, "-c", _embedded("FIXTURE_MANIFEST_PY"),
                    "diff", "--before", str(before), "--after", str(after),
                    "--out", str(diff),
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(changed.returncode, 0)
            payload = json.loads(diff.read_text())
            self.assertFalse(payload["equal"])
            self.assertEqual(payload["changed_count"], 1)
            self.assertEqual(payload["changed"][0]["path"], "file.bin")
            self.assertIn("size", payload["changed"][0]["changes"])
            self.assertFalse(payload["follows_symlinks"])


class VolumeVerificationRefusalTests(unittest.TestCase):
    @staticmethod
    def _entities(point):
        return [
            {"dev-entry": "/dev/disk7", "content-hint": "GUID_partition_scheme"},
            {"dev-entry": "/dev/disk7s1", "content-hint": "Apple_APFS"},
            {"dev-entry": "/dev/disk8", "content-hint": "Apple_APFS_Container"},
            {"dev-entry": "/dev/disk8s1", "volume-kind": "apfs", "mount-point": point},
        ]

    def test_attach_selects_only_exact_mounted_entity(self):
        helper = {"__name__": "helper"}
        exec(_embedded("VOLUME_VERIFY_PY"), helper)
        point = "/Users/runner/work/_temp/private/apfs"
        entities = self._entities(point)
        self.assertEqual(helper["mounted_entity"](entities, point), "/dev/disk8s1")
        for rejected in (entities[:-1], entities + [dict(entities[-1])]):
            with self.assertRaises(ValueError):
                helper["mounted_entity"](rejected, point)

    def _exercise_authority(self, case):
        with tempfile.TemporaryDirectory(dir=Path.home()) as tmp:
            root = Path(tmp).resolve()
            point = root / "apfs"
            point.mkdir(mode=0o700)
            outside = root / "untouched"
            outside.mkdir()
            backing = root / "fixture.sparseimage"
            backing.touch(mode=0o600)
            attach = root / "attach.plist"
            out = root / "out.json"
            helper = {"__name__": "helper"}
            exec(_embedded("VOLUME_VERIFY_PY"), helper)
            saved_dev = point.stat().st_dev
            system, data = "/", "/System/Volumes/Data"
            paths = {str(point): ("disk8s1", saved_dev), system: ("disk3s1s1", saved_dev + 1),
                     data: ("disk3s5", saved_dev + 2)}
            fsids = {str(point): saved_dev, system: saved_dev + 1, data: saved_dev + 2}
            devices = {f"/dev/{node}": dev for node, dev in paths.values()}
            entities = self._entities(str(point))
            attach.write_bytes(plistlib.dumps({"system-entities": entities}))
            inventory = {"images": [{"image-path": str(backing), "system-entities": entities}]}
            kernel_device = "/dev/disk8s1"
            if case in ("wrong-image", "detach-wrong-image"):
                inventory["images"][0]["image-path"] = str(root / "other.sparseimage")
            elif case == "wrong-device":
                kernel_device = "/dev/disk19s1"
            elif case == "wrong-path":
                attach.write_bytes(plistlib.dumps({"system-entities": self._entities(str(outside))}))
            elif case == "mount-link":
                point.rmdir()
                point.symlink_to(outside)
            elif case == "fsid-mismatch":
                fsids[str(point)] = saved_dev + 99
            elif case == "fsid-missing":
                fsids[data] = None
            elif case == "fsid-collision":
                fsids[data] = fsids[str(point)]
                devices[f"/dev/{paths[data][0]}"] = fsids[data]

            def check_output(argv, **kwargs):
                if argv == ["/usr/bin/hdiutil", "info", "-plist"]:
                    return plistlib.dumps(inventory)
                if argv[:2] == ["/bin/ls", "-blde"]:
                    return "permissions (no ACL)\n" + (
                        "0: group:everyone allow write,delete_child\n" if case == "unsafe-acl" else ""
                    )
                self.fail(f"unexpected command: {argv!r}")

            def run(argv, **kwargs):
                if argv == ["/sbin/mount"]:
                    stdout = f"{kernel_device} on {point} (apfs, local, noowners)\n"
                elif argv[:3] == ["/usr/sbin/diskutil", "info", "-plist"]:
                    path = argv[3]
                    if (case == "no-system" and path == system) or (case == "no-data" and path == data):
                        return SimpleNamespace(returncode=1, stderr=b"no such volume")
                    node, _ = paths[path]
                    label = ("mount" if path == str(point)
                             else "system" if path == system else "data")
                    # macOS 26 plist shape: FileSystemPersonality is absent;
                    # FilesystemType is the authoritative APFS key.
                    report = {
                        "MountPoint": path,
                        "DeviceIdentifier": node,
                        "DeviceNode": f"/dev/{node}",
                        "FilesystemType": "apfs",
                        "FilesystemName": "APFS",
                        "FilesystemUserVisibleName": "APFS",
                    }
                    if case == "missing-filesystem-type" and label == "mount":
                        report.pop("FilesystemType")
                    elif case == "wrong-filesystem-type" and label == "mount":
                        report["FilesystemType"] = "hfs"
                    elif case == "wrong-case-filesystem-type" and label == "mount":
                        report["FilesystemType"] = "APFS"
                    elif case == "malformed-bytes-filesystem-type" and label == "mount":
                        report["FilesystemType"] = b"apfs"
                    elif case == "malformed-bytes-mount-point" and label == "mount":
                        report["MountPoint"] = path.encode()
                    elif case == "wrong-diskutil-mount-point" and label == "mount":
                        report["MountPoint"] = str(outside)
                    elif case == "wrong-diskutil-device-node" and label == "mount":
                        report["DeviceNode"] = "/dev/disk19s1"
                    elif case == f"{label}-wrong-filesystem-type":
                        report["FilesystemType"] = "hfs"
                    elif case == f"{label}-missing-filesystem-type":
                        report.pop("FilesystemType")
                    stdout = plistlib.dumps(report)
                elif argv == ["/usr/bin/mdutil", "-s", str(point)]:
                    if case == "swap-after-status":
                        point.rename(root / "old")
                        point.symlink_to(outside)
                        stdout = "Indexing enabled."
                    elif case == "swap-after-off":
                        stdout = "Indexing enabled."
                    else:
                        stdout = "Indexing disabled."
                elif argv == ["/usr/bin/mdutil", "-i", "off", str(point)] and case == "swap-after-off":
                    point.rename(root / "old")
                    point.symlink_to(outside)
                    return SimpleNamespace(returncode=1, stdout="", stderr="simulated failure")
                else:
                    self.fail(f"unexpected command: {argv!r}")
                return SimpleNamespace(returncode=0, stdout=stdout, stderr="")

            def volume_stat(path, *args, **kwargs):
                if path in (system, data) and not args and not kwargs:
                    return SimpleNamespace(st_dev=paths[path][1])
                if path in devices:
                    return SimpleNamespace(st_rdev=devices[path], st_mode=stat.S_IFBLK)
                return os.stat(path, *args, **kwargs)

            helper["os"] = SimpleNamespace(**vars(os))
            helper["os"].stat = volume_stat
            helper["statvfs_fsid"] = (
                lambda path, fd=None: fsids[path] if path in fsids else None
            )
            helper["subprocess"] = SimpleNamespace(**vars(subprocess))
            helper["subprocess"].run = run
            helper["subprocess"].check_output = check_output
            args = ["--mount", str(point), "--image", str(backing),
                    "--parent-id", f"{root.stat().st_dev}:{root.stat().st_ino}",
                    "--image-id", f"{saved_dev}:{backing.stat().st_ino}",
                    "--label", "test", "--attach-log", str(attach), "--out", str(out)]
            if case == "replaced-backing":
                backing.rename(root / "old.sparseimage")
                backing.touch(mode=0o600)
            if case == "detach-wrong-image":
                with contextlib.redirect_stderr(io.StringIO()):
                    rc = helper["main"](args + ["--action", "detach", "--binding",
                                                f"/dev/disk8s1 {saved_dev}:{point.stat().st_ino}"])
                self.assertEqual(rc, 3)
                self.assertTrue(backing.exists())
                self.assertEqual(list(point.iterdir()), [])
                return
            with contextlib.redirect_stdout(io.StringIO()):
                rc = helper["main"](args)
            report = json.loads(out.read_text())
            if case == "success":
                self.assertEqual(rc, 0, report["errors"])
                self.assertEqual(report["source_device"], "/dev/disk8s1")
                self.assertTrue((point / ".metadata_never_index").is_file())
                self.assertTrue((point / ".fseventsd/no_log").is_file())
            else:
                self.assertEqual(rc, 3, report)
                self.assertFalse((point / ".metadata_never_index").exists())
                self.assertFalse((point / ".fseventsd/no_log").exists())
                self.assertEqual(list(outside.iterdir()), [])
                self.assertIsNone(report["mdutil_off"])
                if case not in ("swap-after-status", "swap-after-off"):
                    self.assertTrue(report["aborted_before_mutation"])
                error = " ".join(report["errors"])
                if case == "missing-filesystem-type":
                    self.assertIn("not an APFS volume", error)
                    self.assertIn('"FilesystemType": null', error)
                elif case == "wrong-filesystem-type":
                    self.assertIn("not an APFS volume", error)
                    self.assertIn('"FilesystemType": "hfs"', error)
                elif case == "wrong-case-filesystem-type":
                    self.assertIn("not an APFS volume", error)
                    self.assertIn('"FilesystemType": "APFS"', error)
                elif case == "system-wrong-filesystem-type":
                    self.assertIn("not an APFS volume: /", error)
                    self.assertIn('"FilesystemType": "hfs"', error)
                elif case == "data-wrong-filesystem-type":
                    self.assertIn("not an APFS volume: /System/Volumes/Data", error)
                    self.assertIn('"FilesystemType": "hfs"', error)
                elif case == "system-missing-filesystem-type":
                    self.assertIn("not an APFS volume: /", error)
                    self.assertIn('"FilesystemType": null', error)
                elif case == "data-missing-filesystem-type":
                    self.assertIn("not an APFS volume: /System/Volumes/Data", error)
                    self.assertIn('"FilesystemType": null', error)
                elif case == "malformed-bytes-filesystem-type":
                    self.assertIn("FilesystemType=b'apfs'", error)
                    self.assertIn('"b\'apfs\'"', error)
                elif case == "malformed-bytes-mount-point":
                    self.assertIn(str(point), error)
                    self.assertIn('"b\'', error)
                elif case == "wrong-diskutil-mount-point":
                    self.assertIn(f"no exact diskutil mount identity for {point}", error)
                    self.assertIn(str(outside), error)
                elif case == "wrong-diskutil-device-node":
                    self.assertIn(f"no diskutil device identity for {point}", error)
                    self.assertIn("expected_node='/dev/disk8s1'", error)
                    self.assertIn("DeviceNode='/dev/disk19s1'", error)
                elif case == "wrong-device":
                    self.assertIn("/dev/disk19s1", error)
                    self.assertIn("/dev/disk8s1", error)
                elif case == "fsid-mismatch":
                    self.assertIn("does not match the filesystem f_fsid", error)
                    self.assertIn(f"filesystem_f_fsid={saved_dev + 99}", error)
                elif case == "fsid-missing":
                    self.assertIn(
                        "statvfs f_fsid is missing for /System/Volumes/Data", error
                    )
                elif case == "fsid-collision":
                    self.assertIn("not distinct from System and Data", error)
                    self.assertIn("fsids=", error)
                    self.assertIn(
                        f"[{fsids[str(point)]}, {fsids[system]}, {fsids[data]}]",
                        error,
                    )
                elif case == "wrong-path":
                    self.assertIn(str(outside), error)
                elif case == "replaced-backing":
                    self.assertIn("saved backing image identity changed", error)
                    self.assertIn("expected_image_id=", error)
                    self.assertIn("actual_image_id=", error)

    def test_live_authority_matches_attach_and_saved_nofollow_mount_before_mutating(self):
        for case in ("success", "wrong-image", "wrong-device", "wrong-path", "mount-link",
                     "no-system", "no-data", "unsafe-acl", "replaced-backing", "swap-after-status",
                     "swap-after-off", "detach-wrong-image", "missing-filesystem-type",
                     "wrong-filesystem-type", "wrong-case-filesystem-type",
                     "system-wrong-filesystem-type", "data-wrong-filesystem-type",
                     "system-missing-filesystem-type", "data-missing-filesystem-type",
                     "malformed-bytes-filesystem-type", "malformed-bytes-mount-point",
                     "wrong-diskutil-mount-point", "wrong-diskutil-device-node",
                     "fsid-mismatch", "fsid-missing", "fsid-collision"):
            with self.subTest(case=case):
                self._exercise_authority(case)

    def test_identity_failure_aborts_before_sentinels_or_mdutil(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            attach = root / "attach.log"
            attach.write_text("/dev/not-the-mounted-device\n", encoding="utf-8")
            out = root / "volume.json"
            completed = subprocess.run(
                [
                    PYTHON, "-c", _embedded("VOLUME_VERIFY_PY"),
                    "--mount", str(root), "--label", "refusal",
                    "--attach-log", str(attach), "--out", str(out),
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(completed.returncode, 3)
            payload = json.loads(out.read_text())
            self.assertFalse(payload["ok"])
            self.assertTrue(payload["aborted_before_mutation"])
            self.assertEqual(payload["sentinels"], [])
            self.assertIsNone(payload["mdutil_before"])
            self.assertFalse((root / ".metadata_never_index").exists())
            self.assertFalse((root / ".fseventsd").exists())

    def test_statvfs_fsid_uses_verified_fd_and_fails_closed(self):
        helper = {"__name__": "helper"}
        exec(_embedded("VOLUME_VERIFY_PY"), helper)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            observed = helper["statvfs_fsid"](str(root))
            self.assertIsInstance(observed, int)
            self.assertEqual(observed, int(os.statvfs(root).f_fsid))

            helper["os"] = SimpleNamespace(**vars(os))
            helper["os"].fstatvfs = lambda fd: SimpleNamespace(f_fsid=None)
            with self.assertRaises(ValueError) as caught:
                helper["statvfs_fsid"](str(root))
            self.assertIn("statvfs f_fsid is missing", str(caught.exception))

    def test_collection_refuses_identity_and_membership_before_later_probes(self):
        helper = {"__name__": "helper"}
        exec(_embedded("VOLUME_VERIFY_PY"), helper)
        mount = "/fixture/mnt"
        image = "/fixture/image.sparseimage"
        device = "/dev/disk9s1"
        args = SimpleNamespace(mount=mount, image=image, image_id="1:1", parent_id="1:2")
        saved = {"dev": 9, "ino": 9}

        with tempfile.TemporaryDirectory() as tmp:
            calls: list[str] = []
            helper["private_parent"] = lambda _args: os.open(tmp, os.O_RDONLY)
            helper["mount_source"] = (
                lambda _mount: calls.append("mount_source") or (None, None)
            )
            helper["diskutil"] = (
                lambda _path: calls.append("diskutil") or (None, {})
            )
            helper["statvfs_fsid"] = (
                lambda _path, fd=None: calls.append("statvfs_fsid") or 9
            )

            # A changed saved backing image fails before image_rows and every
            # later inventory/mount/disk probe.
            helper["backing_identity"] = lambda _args, _parent_fd: "2:2"
            helper["image_rows"] = lambda: calls.append("image_rows") or []
            with self.assertRaises(ValueError) as caught:
                helper["collect_volume_authority"](args, device, 9, saved)
            self.assertIn("saved backing image identity changed", str(caught.exception))
            self.assertEqual(calls, [])

            # A foreign image mount fails immediately after image_rows, before
            # mount_source and the disk probes.
            helper["backing_identity"] = lambda _args, _parent_fd: "1:1"
            calls.clear()

            def foreign_rows():
                calls.append("image_rows")
                return []

            helper["image_rows"] = foreign_rows
            with self.assertRaises(ValueError) as caught:
                helper["collect_volume_authority"](args, device, 9, saved)
            self.assertIn("does not belong uniquely", str(caught.exception))
            self.assertEqual(calls, ["image_rows"])

            # An extra mounted volume in the saved image fails at the same point.
            calls.clear()

            def extra_mount_rows():
                calls.append("image_rows")
                return [{
                    "image-path": image,
                    "system-entities": [
                        {"dev-entry": device, "mount-point": mount},
                        {"dev-entry": "/dev/disk8s2", "mount-point": "/elsewhere"},
                    ],
                }]

            helper["image_rows"] = extra_mount_rows
            with self.assertRaises(ValueError) as caught:
                helper["collect_volume_authority"](args, device, 9, saved)
            self.assertIn(
                "unexpected additional mounted volume", str(caught.exception)
            )
            self.assertEqual(calls, ["image_rows"])


class FixtureWritePathTests(unittest.TestCase):
    def test_cargo_and_a3_write_paths_check_before_creation_and_require_same_device(self):
        helper = {"__name__": "helper"}
        exec(_embedded("VOLUME_VERIFY_PY"), helper)
        inspect = helper["fixture_directories"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            fixture, host, measured = (root / name for name in ("fixture", "host", "measured"))
            for directory in (fixture, host, measured):
                directory.mkdir()
            measured_home = host / "measured-home"
            measured_home.mkdir()
            dev = str(root.stat().st_dev)
            excluded = [str(measured), str(measured_home)]
            home = fixture / "home"
            tmpdir = home / "tmp"
            cargo = host / ".cargo"
            target = host / "hosted_maintenance/target"
            build = host / "hosted_maintenance/build"

            def request(anchor, path, mode="create"):
                return str(anchor), f"{dev}:{anchor.stat().st_ino}", str(path), mode

            paths = [request(fixture, home), request(fixture, tmpdir), request(host, cargo),
                     request(host, target), request(host, build)]
            alias = host / "link"
            alias.symlink_to(measured)
            for invalid in (request(host, alias / "cargo"), request(host, measured_home / "target"),
                            request(host, host / "MEASURED-HOME/build"), request(host, ""),
                            request(host, host / "missing-source", "required"),
                            (str(host), f"{int(dev) + 1}:{host.stat().st_ino}", str(target), "create")):
                with self.subTest(invalid=invalid), self.assertRaises((ValueError, OSError)):
                    inspect("-1", excluded, [*paths, invalid], create=True)
                self.assertFalse(home.exists(), "batch performed writes before validating all paths")
                self.assertFalse(cargo.exists())
                self.assertEqual(list(measured.iterdir()), [])
                self.assertEqual(list(measured_home.iterdir()), [])
            with self.assertRaises(ValueError):
                inspect(dev, excluded, paths, create=True)
            rows = inspect("-1", excluded, paths, create=True)
            self.assertEqual({row["path"] for row in rows}, {str(p) for p in (home, tmpdir, cargo, target, build)})
            build.rmdir()
            with self.assertRaises(FileNotFoundError):
                inspect("-1", excluded, paths)
            self.assertFalse(build.exists(), "postcheck recreated a missing A3 path")


class A3MaintenanceWiringTests(unittest.TestCase):
    def _parse_code(self) -> str:
        text = SCRIPT.read_text(encoding="utf-8")
        marker = 'parent_summary="$(run_before_preflight_reserve "$PYTHON" - "$parent_stdout" "$parent_stderr" \\'
        start = text.index(marker)
        start = text.index("<<'PY'\n", start) + len("<<'PY'\n")
        return text[start:text.index("\nPY\n", start)]

    def test_a3_case_is_run_once_exactly_from_the_shared_artifact(self):
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertIn(
            'HOSTED_MAINTENANCE_PARENT_PATHS_CASE='
            '"hosted_maintenance_ignores_parent_cargo_target_and_build_dirs"',
            text,
        )
        self.assertEqual(
            text.count(
                '--ignored --exact "$HOSTED_MAINTENANCE_PARENT_PATHS_CASE" --nocapture'
            ),
            1,
        )
        self.assertIn(
            '--ignored --exact "$HOSTED_MAINTENANCE_PARENT_PATHS_CASE" --nocapture',
            text,
        )
        self.assertIn(
            'FERUN_HOSTED_MAINTENANCE_ENV_EVIDENCE status=passed '
            'test=hosted_maintenance_ignores_parent_cargo_target_and_build_dirs '
            'local_target=target locks=3 parent_target_untouched=true '
            'parent_build_untouched=true ferun_exit=1 test_exit=0',
            text,
        )
        self.assertIn('"proof_supported": status == "passed"', text)
        self.assertIn('"a3_proof_supported": parent_ok == "true"', text)
        self.assertIn('"all_required_proofs_supported"', text)
        self.assertIn('"actual_argv": load_argv(original_argv_path)', text)
        self.assertIn('"actual_argv": load_argv(parent_argv_path)', text)
        self.assertIn('"exactly_one_pass": parent_ok == "true"', text)
        self.assertIn('"exact_1_pass_plus_marker"', text)

    def test_a3_marker_is_required_in_addition_to_one_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stdout = root / "stdout"
            stderr = root / "stderr"
            case = "hosted_maintenance_ignores_parent_cargo_target_and_build_dirs"
            marker = (
                "FERUN_HOSTED_MAINTENANCE_ENV_EVIDENCE status=passed "
                f"test={case} local_target=target locks=3 "
                "parent_target_untouched=true parent_build_untouched=true "
                "ferun_exit=1 test_exit=0"
            )
            stderr.write_text("")
            for text, expected in (
                (
                    f"test {case} ... ok\n{marker}\n"
                    "test result: ok. 1 passed; 0 failed; 0 ignored; "
                    "0 measured; 0 filtered out\n",
                    "ok 1 0 1 1 0 0 1",
                ),
                (
                    f"test {case} ... ok\n"
                    "test result: ok. 1 passed; 0 failed; 0 ignored; "
                    "0 measured; 0 filtered out\n",
                    "ok 1 0 1 1 0 0 0",
                ),
            ):
                stdout.write_text(text)
                completed = subprocess.run(
                    [
                        PYTHON, "-c", self._parse_code(),
                        str(stdout), str(stderr), case,
                        "skipping: set GITHUB_ACTIONS=true to run the hosted maintenance regression",
                        marker,
                    ],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertEqual(completed.stdout.strip(), expected)


class PostKickstartRecordTests(unittest.TestCase):
    def _record_code(self) -> str:
        text = SCRIPT.read_text(encoding="utf-8")
        start = text.index('  "$PYTHON" - "$record" "$diagnostic" "$index" "$worktree" <<\'PY\'\n')
        start = text.index("<<'PY'\n", start) + len("<<'PY'\n")
        return text[start:text.index("\nPY\n", start)]

    def test_decisions_are_nested_and_unmatched_evidence_is_explicit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            record = root / "gc.json"
            diagnostic = root / "post.json"
            record.write_text(json.dumps({
                "schema": "ferun.scenario-one.gc/v1",
                "target": str(root / "target"),
                "loose_object_diagnostic": {"schema": "x"},
            }), encoding="utf-8")
            decision = {
                "target_root": str(root / "target"),
                "path": "debug/build/pkg/hash/out/obj.o",
                "layout": "modern-build-out",
                "dev": 1,
                "ino": 2,
                "nlink": 1,
                "status": "unresolved",
                "reason_code": "unmatched_cargo",
                "reason": "no cargo state",
            }
            diagnostic.write_text(json.dumps({
                "schema": "ferun.scenario-one.loose-diagnostic/v1",
                "phase": "post-launchctl-kickstart",
                "after_kickstart": True,
                "loose_object_decisions": [decision],
                "decision_count": 1,
                "unresolved_decision_count": 1,
                "decision_counts_by_status": {"unresolved": 1},
            }), encoding="utf-8")
            completed = subprocess.run(
                [
                    PYTHON, "-c", self._record_code(),
                    str(record), str(diagnostic), "0", str(root),
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            payload = json.loads(record.read_text())
            self.assertEqual(payload["loose_object_decisions"], [decision])
            self.assertEqual(
                payload["loose_object_diagnostic"]["loose_object_decisions"],
                [decision],
            )
            self.assertEqual(payload["loose_object_unresolved_decision_count"], 1)
            self.assertEqual(payload["unresolved_gc_issue_count"], 1)
            self.assertEqual(
                payload["unresolved_gc_issues"][0]["reason_code"],
                "unmatched_cargo",
            )
            self.assertNotIn("loose_object_decision_problems", payload)


class VolumeVerificationContractTests(unittest.TestCase):
    def test_volume_verifier_records_identity_sentinels_mdutil_and_probe(self):
        text = SCRIPT.read_text(encoding="utf-8")
        for required in (
            '".metadata_never_index"',
            '.fseventsd", "no_log"',
            '"mdutil_before"',
            '"mdutil_off"',
            '"mdutil_after"',
            '"non_system_identity"',
            '"owner_matches_euid"',
            '"source_fsevents_journal_probe"',
            '"no_erase_or_index_rebuild"',
            '"attach_log"',
            '/usr/sbin/diskutil',
            '/usr/bin/mdutil',
        ):
            self.assertIn(required, text)
        self.assertNotIn("mdutil -E", text)
        self.assertNotIn("diskutil erase", text)

    def test_volume_authority_decision_is_pure_and_compares_f_fsid(self):
        code = _embedded("VOLUME_VERIFY_PY")
        decision = code[code.index("def volume_authority_decision("):]
        decision = decision[:decision.index("def volume_authority(")]
        for forbidden in ("os.", "subprocess.", "open(", "fstatvfs"):
            self.assertNotIn(forbidden, decision)
        self.assertIn('observations["fsids"]', decision)
        self.assertIn("len(set(fsids)) != 3", decision)
        self.assertIn('"filesystem_identity_basis": "statvfs f_fsid"', code)
        self.assertIn("def statvfs_fsid(path, fd=None):", code)
        self.assertIn("os.fstatvfs(fd)", code)

    def test_fixture_integrity_checks_both_df_and_manifest(self):
        text = SCRIPT.read_text(encoding="utf-8")
        body = text[text.index("fixture_integrity_end() {"):]
        body = body[:body.index("\n}\n") + 3]
        self.assertIn('"$FIXTURE_INTEGRITY_DF_BEFORE" = "$df_after"', body)
        self.assertIn("manifest_ok", body)
        self.assertIn("diff_persisted", body)
        self.assertIn("separate_devices", body)
        self.assertIn("fixture_paths_identity_equal", body)
        self.assertIn("fixture integrity", text)
        self.assertIn("aborted_before_mutation", text)
        self.assertIn("source_journal_conclusion", text)
        self.assertIn("no_log_unchanged", text)


if __name__ == "__main__":
    unittest.main()
