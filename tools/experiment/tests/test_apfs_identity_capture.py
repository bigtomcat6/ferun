import json
import plistlib
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

CAPTURE = Path(__file__).resolve().parents[1] / "capture"
sys.path.insert(0, str(CAPTURE))

import capture_apfs_identity as capture  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures/hosted-raw/raw"
FIXTURE_WORK = "/Users/runner/work/_temp/ferun-capture/work/volume"
FIXTURE_IMAGE = FIXTURE_WORK + "/fixture.sparseimage"
FIXTURE_MOUNT = FIXTURE_WORK + "/apfs"


class AuthenticStockInventoryTests(unittest.TestCase):
    """Parse the existing unmodified hosted samples; never rewrite them."""

    def make_recorder(self, tmp):
        out = Path(tmp) / "out"
        work = Path(tmp) / "work"
        out.mkdir()
        work.mkdir()
        return capture.Capture(str(out), str(work)), out

    def test_stock_mount_rows_include_devfs_and_fixture(self):
        rows = capture.parse_mount_rows(
            (FIXTURES / "volume.mount.stdout").read_bytes()
        )
        self.assertTrue(rows)
        for row in rows:
            self.assertTrue(capture.mount_row_safe(row, FIXTURE_MOUNT), row)
        devfs = [row for row in rows if row["target"] == "/dev"]
        self.assertEqual(len(devfs), 1)
        self.assertEqual(devfs[0]["source"], "devfs")

    def test_stock_hdiutil_rows_are_safe(self):
        parsed = capture.parse_hdiutil_info(
            (FIXTURES / "volume.hdiutil_info_plist_attached.stdout").read_bytes()
        )
        self.assertTrue(parsed["ok"])
        self.assertTrue(parsed["images"])
        for row in parsed["images"]:
            self.assertTrue(capture.hdiutil_image_row_safe(
                row, FIXTURE_IMAGE, FIXTURE_MOUNT
            ), row)

    def test_unrelated_mount_is_not_safe(self):
        self.assertFalse(capture.mount_row_safe(
            {"source": "//example.invalid/share", "target": "/Volumes/private"},
            FIXTURE_MOUNT,
        ))

    def test_filtered_report_withholds_unrelated_rows(self):
        rows = capture.parse_mount_rows(
            (FIXTURES / "volume.mount.stdout").read_bytes()
        )
        unrelated = {"source": "//example.invalid/share",
                     "target": FIXTURE_MOUNT}
        report = {"mount_table_attached": {
            "rows": [unrelated] + rows, "mount_source": unrelated["source"],
        }}
        capture.filter_global_report(
            report, FIXTURE_MOUNT, "filtered", capture.REASON_UNRELATED
        )
        table = report["mount_table_attached"]
        self.assertEqual(table["withheld_row_count"], 1)
        self.assertNotIn(unrelated["source"], json.dumps(table))

    def test_withheld_report_drops_all_global_rows(self):
        report = {
            "mount_table_attached": {
                "rows": [{"source": "//example.invalid/share",
                          "target": "/Volumes/private"}],
            },
            "hdiutil_info_attached": {
                "matches": [{"image_path": "/Volumes/private/image.dmg"}],
            },
        }
        capture.filter_global_report(
            report, FIXTURE_MOUNT, "withheld", capture.REASON_CREDENTIAL
        )
        payload = json.dumps(report)
        self.assertNotIn("/Volumes/private", payload)
        self.assertTrue(report["mount_table_attached"]["withheld"])
        self.assertTrue(report["hdiutil_info_attached"]["withheld"])

    def test_authentic_volume_nodes_use_reported_fields(self):
        report = plistlib.loads(
            (FIXTURES / "volume.diskutil_plist.stdout").read_bytes()
        )
        nodes = capture.derive_nodes(report)
        self.assertIn("/dev/disk8s1", nodes)
        self.assertIn("diskutil.DeviceNode", nodes["/dev/disk8s1"])
        self.assertIn("/dev/disk8", nodes)
        self.assertIn("diskutil.ParentWholeDisk", nodes["/dev/disk8"])
        self.assertIn("/dev/disk7s1", nodes)
        self.assertIn("diskutil.APFSPhysicalStores", nodes["/dev/disk7s1"])
        self.assertIn("/dev/disk7", nodes)

    def test_publishes_authentic_stock_inventory_byte_for_byte(self):
        with tempfile.TemporaryDirectory() as tmp:
            recorder, out = self.make_recorder(tmp)
            samples = {
                "mount_attached": "volume.mount",
                "hdiutil_info_attached": "volume.hdiutil_info_plist_attached",
            }
            for command_id, stem in samples.items():
                result = subprocess.CompletedProcess(
                    [], int((FIXTURES / f"{stem}.status").read_bytes()),
                    (FIXTURES / f"{stem}.stdout").read_bytes(),
                    (FIXTURES / f"{stem}.stderr").read_bytes(),
                )
                with patch.object(capture.subprocess, "run", return_value=result):
                    recorder.run(command_id, ["inventory"])
            gate = capture.publish_evidence(recorder, FIXTURE_IMAGE, FIXTURE_MOUNT)
            self.assertEqual(gate["mode"], "full")
            self.assertTrue(gate["published"])
            manifest = json.loads((out / "commands.json").read_text())
            for command in manifest["commands"]:
                stem = samples[command["id"]]
                for stream in ("stdout", "stderr", "status"):
                    self.assertEqual(
                        (out / command[stream]["path"]).read_bytes(),
                        (FIXTURES / f"{stem}.{stream}").read_bytes(),
                    )

    def test_unknown_inventory_entries_withhold_raw(self):
        mount_raw = (FIXTURES / "volume.mount.stdout").read_bytes()
        info_raw = (FIXTURES / "volume.hdiutil_info_plist_attached.stdout").read_bytes()
        cases = (
            ("mount_attached", mount_raw +
             b"/dev/disk9s1 on /System/Volumes/Data/Users/private (apfs, local)\n"),
            ("mount_attached", mount_raw +
             f"/dev/disk9s1 on {FIXTURE_MOUNT}/private (apfs, local)\n".encode()),
            ("mount_attached", mount_raw +
             b"map private on /System/Volumes/Data/home (autofs, automounted)\n"),
            ("mount_attached", mount_raw + b"unrecognized /private/var/private\n"),
            ("hdiutil_info_attached", info_raw.replace(
                FIXTURE_IMAGE.encode(), b"/private/var/private.dmg",
            )),
            ("hdiutil_info_attached", info_raw.replace(
                FIXTURE_IMAGE.encode(), (FIXTURE_WORK + "/private.sparseimage").encode(),
            )),
            ("hdiutil_info_attached", info_raw.replace(
                FIXTURE_MOUNT.encode(), (FIXTURE_MOUNT + "/private").encode(),
            )),
        )
        for case, (command_id, stdout) in enumerate(cases):
            with self.subTest(command_id=command_id, case=case), tempfile.TemporaryDirectory() as tmp:
                recorder, out = self.make_recorder(tmp)
                result = subprocess.CompletedProcess([], 0, stdout, b"")
                with patch.object(capture.subprocess, "run", return_value=result):
                    recorder.run(command_id, ["inventory"])
                gate = capture.publish_evidence(recorder, FIXTURE_IMAGE, FIXTURE_MOUNT)
                self.assertEqual(gate["reason_code"], "unrelated_mount_row")
                self.assertFalse(gate["published"])
                self.assertEqual(list((out / "raw").iterdir()), [])
                manifest = (out / "commands.json").read_text()
                self.assertNotIn("private", manifest)

    def test_filtered_report_omits_unknown_fixture_mount(self):
        info = plistlib.loads(
            (FIXTURES / "volume.hdiutil_info_plist_attached.stdout").read_bytes()
        )
        image = next(row for row in info["images"]
                     if row["image-path"] == FIXTURE_IMAGE)
        image["system-entities"].append({
            "dev-entry": "/dev/disk9s1", "mount-point": FIXTURE_MOUNT + "/private",
        })
        report = {"hdiutil_info_attached": {
            "matches": [capture.summarize_hdiutil_image(image)],
        }}
        capture.filter_global_report(
            report, FIXTURE_MOUNT, "filtered", capture.REASON_UNRELATED
        )
        self.assertNotIn("private", json.dumps(report))

    def test_authentic_attach_plist_names_exact_mount(self):
        parsed = capture.parse_attach(
            (FIXTURES / "volume.hdiutil_attach_plist.stdout").read_bytes(),
            FIXTURE_MOUNT,
        )
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["device"], "/dev/disk8s1")
        self.assertIn("/dev/disk7", parsed["all_dev_entries"])
        self.assertIn("/dev/disk8s1", parsed["all_dev_entries"])


class WorkflowShapeTests(unittest.TestCase):
    def test_dispatch_only_with_pinned_actions(self):
        workflow = (Path(__file__).resolve().parents[3]
                    / ".github/workflows/experiment-capture.yml").read_text()
        self.assertIn("workflow_dispatch:", workflow)
        self.assertNotIn("push:", workflow)
        self.assertNotIn("pull_request:", workflow)
        self.assertNotIn("pull_request_target", workflow)
        self.assertNotIn("secrets.", workflow)
        self.assertIn("runs-on: macos-26-intel", workflow)
        uses = re.findall(r"uses:\s*(\S+)", workflow)
        self.assertTrue(uses)
        for reference in uses:
            self.assertRegex(reference, r"^[^@\s]+@[0-9a-f]{40}$")
        self.assertNotIn("launchctl", workflow.lower())

    def test_collector_has_no_service_manager_or_pr_target(self):
        source = (CAPTURE / "capture_apfs_identity.py").read_text()
        self.assertNotIn("launchctl", source.lower())
        self.assertNotIn("pull_request_target", source)


if __name__ == "__main__":
    unittest.main()
