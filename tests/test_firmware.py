import tempfile
import unittest
from pathlib import Path

from blueaudit.firmware import analyze_firmware, extract_strings, scan_secrets
from blueaudit.models import Severity


class FirmwareTests(unittest.TestCase):
    def test_analyze_legal_firmware_without_modifying_input(self):
        data = b"Firmware v1.2.3\x00" + b"password=hunter2\x00" + b"A" * 100 + b"\x89PNG\r\n\x1a\n"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fw.bin"
            path.write_bytes(data)
            before = path.read_bytes()
            result = analyze_firmware(path)
            after = path.read_bytes()
        self.assertEqual(before, after)
        self.assertNotEqual(result.original_sha256, "")
        self.assertTrue(any(s.startswith("Firmware") for s in result.strings))
        self.assertTrue(any(f.category == "firmware-secret" for f in result.findings))
        self.assertTrue(any(f.severity in {Severity.LOW, Severity.MEDIUM, Severity.HIGH} for f in result.findings))
        self.assertTrue(any("signature" in f.title.lower() for f in result.findings))
        self.assertTrue(result.embedded_signatures)

    def test_secret_value_not_included_in_findings(self):
        findings = scan_secrets(b"api_key=SUPERSECRETVALUE\x00")
        rendered = str([f.to_dict() for f in findings])
        self.assertNotIn("SUPERSECRETVALUE", rendered)
        self.assertIn("api_key", rendered.lower())

    def test_extract_strings_min_len(self):
        strings = extract_strings(b"abc\x00abcd\x00abcde")
        self.assertIn("abcd", strings)
        self.assertIn("abcde", strings)
        self.assertNotIn("abc", strings)

    def test_known_key_material_flagged_without_revealing_value(self):
        data = b"-----BEGIN RSA PRIVATE KEY-----\nABC\n-----END RSA PRIVATE KEY-----"
        findings = scan_secrets(data)
        self.assertTrue(any("private key" in f.title.lower() for f in findings))
        self.assertNotIn("ABC", str([f.to_dict() for f in findings]))

    def test_no_modification_and_no_flashing(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fw.bin"
            path.write_bytes(b"x")
            result = analyze_firmware(path)
        self.assertTrue(result.read_only)
        self.assertFalse(result.modified)


if __name__ == "__main__":
    unittest.main()
