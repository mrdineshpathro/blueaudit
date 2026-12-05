import json
import tempfile
import unittest
from pathlib import Path

from blueaudit.models import Finding, Severity
from blueaudit.orchestrator import AuditResult
from blueaudit.report import render_html, render_json, render_pdf, write_reports


class ReportTests(unittest.TestCase):
    def _result(self):
        return AuditResult(findings=[Finding(title="Write access does not require encryption", severity=Severity.HIGH, description="x", evidence={"uuid": "..."}, remediation="Require encryption.", confidence="observed", category="gatt-permission")])

    def test_json_schema_and_serialization(self):
        data = json.loads(render_json(self._result(), tool_name="blueaudit"))
        self.assertEqual(data["tool"], "blueaudit")
        self.assertEqual(data["schema"], "blueaudit-report-v1")
        self.assertEqual(data["findings"][0]["severity"], "high")
        self.assertIn("scope", data)

    def test_self_contained_html_escapes_and_no_remote_assets(self):
        result = AuditResult(findings=[Finding(title="<script>alert(1)</script>", severity=Severity.INFO, description="x", category="x")])
        html = render_html(result, tool_name="blueaudit", own_links=["https://example.invalid/own"])
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("src=\"http", html)
        self.assertIn("https://example.invalid/own", html)

    def test_pdf_is_valid_minimal_and_local(self):
        pdf = render_pdf(self._result(), tool_name="blueaudit")
        self.assertTrue(pdf.startswith(b"%PDF-1.4"))
        self.assertIn(b"%%EOF", pdf)
        self.assertIn(b"/Type /Page", pdf)
        self.assertIn(b"Write access", pdf)

    def test_write_json_html_pdf_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = write_reports(self._result(), Path(tmp), tool_name="blueaudit", formats={"json", "html", "pdf"})
            self.assertTrue(paths["json"].exists())
            self.assertTrue(paths["html"].exists())
            self.assertTrue(paths["pdf"].exists())
            self.assertEqual(json.loads(paths["json"].read_text())["schema"], "blueaudit-report-v1")


if __name__ == "__main__":
    unittest.main()
