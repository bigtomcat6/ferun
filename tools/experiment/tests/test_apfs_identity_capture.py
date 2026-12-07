import re
import sys
import unittest
from pathlib import Path

CAPTURE = Path(__file__).resolve().parents[1] / "capture"
sys.path.insert(0, str(CAPTURE))

import capture_apfs_identity as capture  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures/hosted-raw/raw"
FIXTURE_WORK = "/Users/runner/work/_temp/ferun-capture/work/volume"
FIXTURE_MOUNT = FIXTURE_WORK + "/apfs"


class AuthenticStockInventoryTests(unittest.TestCase):
    """Parse the existing unmodified hosted samples; never rewrite them."""

    def test_stock_mount_rows_include_devfs_and_fixture(self):
        rows = capture.parse_mount_rows(
            (FIXTURES / "volume.mount.stdout").read_bytes()
        )
        self.assertTrue(rows)
        self.assertTrue(all(capture.mount_row_safe(row, FIXTURE_WORK)
                            for row in rows))
        devfs = [row for row in rows if row["target"] == "/dev"]
        self.assertEqual(len(devfs), 1)
        self.assertEqual(devfs[0]["source"], "devfs")

    def test_stock_hdiutil_rows_are_safe(self):
        parsed = capture.parse_hdiutil_info(
            (FIXTURES / "volume.hdiutil_info_plist_attached.stdout").read_bytes()
        )
        self.assertTrue(parsed["ok"])
        self.assertTrue(parsed["images"])
        self.assertTrue(all(
            capture.hdiutil_image_row_safe(row, FIXTURE_WORK)
            for row in parsed["images"]
        ))

    def test_unrelated_mount_is_not_safe(self):
        self.assertFalse(capture.mount_row_safe(
            {"source": "//example.invalid/share", "target": "/Volumes/private"},
            FIXTURE_WORK,
        ))

    def test_filtered_report_withholds_unrelated_rows(self):
        import json

        rows = capture.parse_mount_rows(
            (FIXTURES / "volume.mount.stdout").read_bytes()
        )
        unrelated = {"source": "//example.invalid/share",
                     "target": "/Volumes/private"}
        report = {"mount_table_attached": {"rows": rows + [unrelated]}}
        capture.filter_global_report(
            report, FIXTURE_WORK, "filtered", capture.REASON_UNRELATED
        )
        table = report["mount_table_attached"]
        self.assertEqual(table["withheld_row_count"], 1)
        self.assertNotIn("/Volumes/private", json.dumps(table))

    def test_withheld_report_drops_all_global_rows(self):
        import json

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
            report, FIXTURE_WORK, "withheld", capture.REASON_CREDENTIAL
        )
        payload = json.dumps(report)
        self.assertNotIn("/Volumes/private", payload)
        self.assertTrue(report["mount_table_attached"]["withheld"])
        self.assertTrue(report["hdiutil_info_attached"]["withheld"])

    def test_authentic_volume_nodes_use_reported_fields(self):
        import plistlib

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

    def test_gate_accepts_authentic_stock_inventory(self):
        from types import SimpleNamespace

        records = []
        for sample_id, stem in (
            ("mount_attached", "volume.mount"),
            ("hdiutil_info_attached",
             "volume.hdiutil_info_plist_attached"),
        ):
            records.append({
                "id": sample_id,
                "private": {
                    stream: str(FIXTURES / f"{stem}.{stream}")
                    for stream in ("stdout", "stderr", "status")
                },
            })
        gate = capture.global_stream_gate(
            SimpleNamespace(records=records), FIXTURE_WORK
        )
        self.assertEqual(gate["mode"], "full")
        self.assertTrue(gate["published"])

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
