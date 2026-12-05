import io
import json
import unittest

from blueaudit.terminal import render_event


class TerminalRenderTests(unittest.TestCase):
    def test_human_finding_shows_risk_and_guidance_without_control_sequences(self):
        out = io.StringIO()
        render_event('finding', {'title': 'Bad\x1b[2J', 'severity': 'high', 'description': 'Exposure',
                                 'remediation': 'Restrict access', 'confidence': 'unknown'}, style='human', output=out)
        self.assertIn('[HIGH]', out.getvalue())
        self.assertIn('Restrict access', out.getvalue())
        self.assertNotIn('\x1b', out.getvalue())

    def test_json_output_redacts_secret_values(self):
        out = io.StringIO()
        render_event('device', {'name': 'test', 'manufacturer_data': {'1': 'sensitive'}}, style='json', output=out)
        self.assertEqual(json.loads(out.getvalue())['data']['manufacturer_data'], '[redacted]')
