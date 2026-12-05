import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from blueaudit.classic import check_update_authenticity
from blueaudit.cli import main
from blueaudit.models import Finding, Severity
from blueaudit.orchestrator import AuditResult
from blueaudit.policy import evaluate_policy
from blueaudit.redact import redact_sensitive
from blueaudit.report import render_csv, render_html, render_json, render_markdown, render_pdf
from blueaudit.threat_checks import AttackClass, check_attack_readiness


class HardeningFixTests(unittest.TestCase):
    def test_firmware_advisories_version_collision_fixed(self):
        adv = {"id": "CVE-X", "package": "pkg", "version": "1"}
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "adv.json"
            p.write_text(json.dumps([adv]))
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(["--no-banner", "firmware-advisories", str(p), "--package", "pkg", "--fw-version", "1"])
            self.assertEqual(code, 0)
            text = out.getvalue()
            self.assertIn("CVE-X", text)
            self.assertNotIn("blueaudit 0.1.0", text)

    def test_check_update_authenticity_requires_hashes_and_signature(self):
        self.assertEqual(check_update_authenticity(None, None, True), "unverified_or_mismatch")
        self.assertEqual(check_update_authenticity("", "", True), "unverified_or_mismatch")
        self.assertEqual(check_update_authenticity("a", None, True), "unverified_or_mismatch")
        self.assertEqual(check_update_authenticity(None, "a", True), "unverified_or_mismatch")
        self.assertEqual(check_update_authenticity("a", "b", True), "unverified_or_mismatch")
        self.assertEqual(check_update_authenticity("a", "a", None), "unverified_or_mismatch")
        self.assertEqual(check_update_authenticity("a" * 64, "a" * 64, True), "authentic")

    def test_policy_fail_closed_unknown_severity_and_unknown_minimum(self):
        findings = [{"title": "x", "severity": "unknown"}]
        self.assertTrue(evaluate_policy(findings, {"minimum_severity": "high"})["violations"])
        self.assertFalse(evaluate_policy(findings, {"minimum_severity": "high"})["passed"])
        self.assertTrue(evaluate_policy([{"title": "x"}], {"minimum_severity": "high"})["violations"])
        self.assertTrue(evaluate_policy([{"title": "x", "severity": "critical "}], {"minimum_severity": "high"})["violations"])
        self.assertTrue(evaluate_policy([], {"minimum_severity": "not-a-severity"})["passed"] is False)

    def test_policy_output_redacted(self):
        findings = [{"title": "x", "severity": "high", "evidence": {"pin": "1234", "secret": "s"}}]
        out = evaluate_policy(findings, {"minimum_severity": "high"})
        self.assertNotIn("1234", json.dumps(out))
        self.assertNotIn('"secret": "s"', json.dumps(out))

    def test_mitm_unknown_pairing_mode_not_hardened(self):
        result = check_attack_readiness(AttackClass.BLUETOOTH_MITM, evidence={"pairing_mode": "unknown"}, scope_authorized=True)
        self.assertEqual(result.readiness, "unknown")

    def test_threat_scope_tautology_and_hardcoded_scan_scope(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["--no-banner", "threat-check", "--threat", "pin_brute_force", "--evidence", '{"owned_test_pin":"123456"}', "--owned-test"])
        self.assertEqual(code, 0)
        self.assertNotIn("123456", out.getvalue())
        data = json.loads(out.getvalue())
        self.assertFalse(data["scope_authorized"])

    def test_nested_case_variant_unknown_key_pin_redacted(self):
        evidence = {"extra": {"owned_test_pin": "654321"}, "items": [{"Owned_Test_Pin": "999999"}], "pin_code": "1234"}
        result = check_attack_readiness(AttackClass.PIN_BRUTE_FORCE, evidence=evidence, scope_authorized=True, owned_test=True)
        rendered = json.dumps(result.to_dict())
        self.assertNotIn("654321", rendered)
        self.assertNotIn("999999", rendered)
        self.assertNotIn("1234", rendered)

    def test_redact_sensitive_additional_keys(self):
        rendered = json.dumps(redact_sensitive({"owned_test_pin": "1", "pin_code": "2", "passcode": "3", "psk": "4", "x": {"ltk": "5"}}))
        for value in ("1", "2", "3", "4", "5"):
            self.assertNotIn(f'"{value}"', rendered)

    def test_policy_finding_diff_cli_redacted(self):
        findings = {"findings": [{"title": "x", "severity": "high", "evidence": {"pin": "1234", "secret": "s"}}]}
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "f.json"
            p.write_text(json.dumps(findings))
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(["--no-banner", "policy", str(p), "--minimum-severity", "high"])
            self.assertEqual(code, 0)
            self.assertNotIn("1234", out.getvalue())
            self.assertNotIn('"secret": "s"', out.getvalue())

    def test_render_csv_markdown_html_pdf_json_redacted(self):
        result = AuditResult(findings=[Finding(title="x", severity=Severity.HIGH, description="x", evidence={"pin": "1234"})])
        for rendered in (render_json(result), render_csv(result), render_markdown(result), render_html(result), render_pdf(result).decode("latin-1")):
            self.assertNotIn("1234", rendered)

    def test_cli_catches_missing_file_cleanly(self):
        err = io.StringIO()
        code = main(["--no-banner", "firmware", "/no/such/file.bin"])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
