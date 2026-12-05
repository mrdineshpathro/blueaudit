import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from blueaudit.cli import main, render_banner


class CliTests(unittest.TestCase):
    def test_banner_shows_author_and_safety(self):
        banner = render_banner(tool_name="blueaudit", own_links=[])
        self.assertIn("blueaudit", banner)
        self.assertIn("authorized", banner.lower())
        self.assertIn("https://github.com/mrdineshpathro", banner)
        self.assertIn("https://www.instagram.com/mr_dineshpatro", banner)
        self.assertIn("https://buymeacoffee.com/mrdineshpathro", banner)
        self.assertNotIn("\x1b", banner)

    def test_banner_own_links_configurable(self):
        banner = render_banner(tool_name="blueaudit", own_links=["https://example.invalid/me"])
        self.assertIn("https://example.invalid/me", banner)

    def test_banner_colors_and_escape_untrusted_links(self):
        banner = render_banner(own_links=['https://example.invalid/\x1b[2J'], color=True)
        self.assertIn('\x1b[1;36m', banner)
        self.assertIn('\\x1b[2J', banner)
        self.assertNotIn('\x1b[2J', banner)

    def test_redirected_scan_keeps_stdout_json_clean(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(main(['scan', '--adapter', 'fake']), 0)
        self.assertEqual(json.loads(out.getvalue().splitlines()[0])['event'], 'scan_started')
        self.assertIn('https://github.com/mrdineshpathro', err.getvalue())
        self.assertNotIn('\x1b', err.getvalue())

    def test_no_banner_suppresses_links(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(main(['--no-banner', 'scan', '--adapter', 'fake']), 0)
        self.assertNotIn('mrdineshpathro', out.getvalue() + err.getvalue())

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
                ])
            self.assertEqual(code, 0)
            text = out.getvalue()
            self.assertNotIn("Authorized owned/authorized testing only.", text.split("\n")[0])
            events = [json.loads(line) for line in text.splitlines()]
            self.assertEqual([event["event"] for event in events], ["scan_started", "scan_complete"])
            self.assertEqual(list(Path(tmp).iterdir()), [])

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
