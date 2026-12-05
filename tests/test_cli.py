import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from blueaudit.cli import main, render_banner


class CliTests(unittest.TestCase):
    def test_banner_neutral_and_no_banner(self):
        banner = render_banner(tool_name="blueaudit", own_links=[])
        self.assertIn("blueaudit", banner)
        self.assertIn("authorized", banner.lower())
        self.assertNotIn("buymeacoffee", banner.lower())
        self.assertNotIn("instagram", banner.lower())
        self.assertNotIn("github.com", banner.lower())

    def test_banner_own_links_configurable(self):
        banner = render_banner(tool_name="blueaudit", own_links=["https://example.invalid/me"])
        self.assertIn("https://example.invalid/me", banner)

    def test_version_command(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["--version"])
        self.assertEqual(code, 0)
        self.assertIn("blueaudit", out.getvalue())

    def test_no_banner_and_fake_scan_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = io.StringIO()
            with redirect_stdout(out):
                code = main([
                    "--no-banner",
                    "scan",
                    "--adapter", "fake",
                    "--active",
                    "--owned", "AA",
                    "--report-dir", tmp,
                    "--formats", "json",
                ])
            self.assertEqual(code, 0)
            text = out.getvalue()
            self.assertNotIn("Authorized owned/authorized testing only.", text.split("\n")[0])
            report = json.loads((Path(tmp) / "blueaudit-report.json").read_text())
            self.assertEqual(report["schema"], "blueaudit-report-v1")

    def test_firmware_command_local(self):
        with tempfile.TemporaryDirectory() as tmp:
            fw = Path(tmp) / "fw.bin"
            fw.write_bytes(b"firmware\x00password=x\x00")
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(["--no-banner", "firmware", str(fw)])
            self.assertEqual(code, 0)
            data = json.loads(out.getvalue())
            self.assertTrue(data["read_only"])
            self.assertNotIn("password=x", json.dumps(data))


if __name__ == "__main__":
    unittest.main()
