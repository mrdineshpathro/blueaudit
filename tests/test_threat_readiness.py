import json
import unittest

from blueaudit.models import Finding, Severity
from blueaudit.scope import AuthorizationScope
from blueaudit.threat_checks import AttackClass, check_attack_readiness, readiness_profile


class ThreatReadinessTests(unittest.TestCase):
    def test_ten_attack_classes_defined(self):
        classes = list(AttackClass)
        self.assertEqual(len(classes), 20)
        names = {c.value for c in classes}
        self.assertTrue(
            {
                "bluesnarfing",
                "bluebugging",
                "blueborne",
                "bluejacking",
                "bluetooth_mitm",
                "bluetooth_spoofing",
                "bluetooth_eavesdropping",
                "pairing_downgrade",
                "pin_brute_force",
                "bluetooth_dos",
            }.issubset(names)
        )

    def test_unknown_is_not_secure_and_not_attacked(self):
        result = check_attack_readiness(AttackClass.BLUETOOTH_MITM, evidence={}, scope_authorized=True)
        data = result.to_dict()
        self.assertEqual(data["readiness"], "unknown")
        self.assertFalse(data["attacked"])
        self.assertTrue(data["not_attacked"])
        self.assertTrue(data["scope_authorized"])
        self.assertNotIn("secure", data["readiness"].lower())

    def test_scope_required(self):
        result = check_attack_readiness(AttackClass.BLUESNARFING, evidence={"exposed_services": ["0000112f-0000-1000-8000-00805f9b34fb"]}, scope_authorized=False)
        self.assertEqual(result.readiness, "unknown")
        self.assertTrue(any("scope" in f.description.lower() or "authorized" in f.description.lower() for f in result.findings))

    def test_bluesnarfing_exposed_sensitive_service(self):
        result = check_attack_readiness(
            AttackClass.BLUESNARFING,
            evidence={"exposed_services": ["0000112f-0000-1000-8000-00805f9b34fb"], "unprotected_sensitive_reads": True},
            scope_authorized=True,
        )
        self.assertEqual(result.readiness, "at_risk")
        self.assertTrue(result.findings)

    def test_bluebugging_unprotected_function_service(self):
        result = check_attack_readiness(
            AttackClass.BLUEBUGGING,
            evidence={"unprotected_function_service": True, "profiles": ["hfp", "hsp"]},
            scope_authorized=True,
        )
        self.assertEqual(result.readiness, "at_risk")

    def test_blueborne_unknown_version_and_offline_advisory(self):
        unknown = check_attack_readiness(AttackClass.BLUEBORNE, evidence={}, scope_authorized=True)
        self.assertEqual(unknown.readiness, "unknown")
        matched = check_attack_readiness(
            AttackClass.BLUEBORNE,
            evidence={"version": "1.0", "package": "bluetooth-stack", "offline_advisories": [{"id": "CVE-X", "package": "bluetooth-stack", "version": "1.0"}]},
            scope_authorized=True,
        )
        self.assertTrue(any(f.category == "blueborne" for f in matched.findings))

    def test_bluejacking_no_message_sent(self):
        result = check_attack_readiness(AttackClass.BLUEJACKING, evidence={"opp_exposed": True}, scope_authorized=True)
        self.assertFalse(result.attacked)
        rendered = json.dumps(result.to_dict())
        self.assertNotIn("message sent", rendered.lower().replace("no message sent", ""))

    def test_mitm_just_works_not_secure(self):
        result = check_attack_readiness(
            AttackClass.BLUETOOTH_MITM,
            evidence={"pairing_mode": "just_works", "secure_connections": False, "mitm_protection": False, "encrypted_after_reconnect": False},
            scope_authorized=True,
        )
        self.assertEqual(result.readiness, "at_risk")
        self.assertTrue(result.findings)

    def test_spoofing_bonding_unknown_not_secure(self):
        result = check_attack_readiness(AttackClass.BLUETOOTH_SPOOFING, evidence={}, scope_authorized=True)
        self.assertEqual(result.readiness, "unknown")

    def test_eavesdropping_unprotected_notify_and_sensitive(self):
        result = check_attack_readiness(
            AttackClass.BLUETOOTH_EAVESDROPPING,
            evidence={"unprotected_notify": True, "sensitive": True, "encrypted": False},
            scope_authorized=True,
        )
        self.assertEqual(result.readiness, "at_risk")

    def test_pairing_downgrade_detects_weaker(self):
        result = check_attack_readiness(
            AttackClass.PAIRING_DOWNGRADE,
            evidence={"legacy_pairing": True, "secure_connections": False, "pairing_weakened": True},
            scope_authorized=True,
        )
        self.assertEqual(result.readiness, "at_risk")

    def test_pin_brute_force_never_performed_and_pin_not_output(self):
        result = check_attack_readiness(
            AttackClass.PIN_BRUTE_FORCE,
            evidence={"legacy_pin": True, "owned_test_pin": "123456", "secure_connections": False},
            scope_authorized=True,
            owned_test=True,
        )
        rendered = json.dumps(result.to_dict())
        self.assertNotIn("123456", rendered)
        self.assertFalse(result.attacked)
        self.assertTrue(any("brute" in f.description.lower() or "not" in f.description.lower() for f in result.findings))

    def test_bluetooth_dos_not_performed(self):
        result = check_attack_readiness(AttackClass.BLUETOOTH_DOS, evidence={"malformed_safe": True}, scope_authorized=True, owned_test=True)
        self.assertFalse(result.attacked)
        self.assertNotEqual(result.readiness, "at_risk")
        rendered = json.dumps(result.to_dict()).lower()
        self.assertNotIn("dos performed", rendered)
        self.assertNotIn("flood performed", rendered)

    def test_readiness_profile_returns_all_ten(self):
        profile = readiness_profile(evidence={}, scope_authorized=True)
        self.assertEqual(len(profile), 20)
        self.assertEqual({r.threat_class for r in profile}, {c.value for c in AttackClass})


if __name__ == "__main__":
    unittest.main()
