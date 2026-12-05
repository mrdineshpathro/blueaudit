import json
import unittest

from blueaudit.models import Device, Finding, Severity
from blueaudit.orchestrator import AuditResult
from blueaudit.report import render_json


class RedactionTests(unittest.TestCase):
    def test_render_json_redacts_raw_gatt_advertising_and_secret_keys(self):
        device = Device(address="AA", manufacturer_data={1: b"secret"}, service_data={"u": b"token"})
        result = AuditResult(devices=[device], findings=[Finding(title="x", severity=Severity.INFO, description="x", evidence={"value_hex": "6f726967", "raw_hex": "00", "password": "p", "original_value_hex": "x"})])
        rendered = render_json(result)
        self.assertNotIn("6f726967", rendered)
        self.assertNotIn("secret", rendered)
        self.assertNotIn("token", rendered)
        self.assertNotIn('"password": "p"', rendered)
        self.assertIn("[redacted]", rendered)
        # ensure valid json
        json.loads(rendered)


if __name__ == "__main__":
    unittest.main()
