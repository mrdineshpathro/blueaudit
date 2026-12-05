import json
import unittest

from blueaudit.threat_checks import AttackClass, check_attack_readiness, readiness_profile


EXTENDED = {
    AttackClass.KNOB,
    AttackClass.BIAS,
    AttackClass.BLESA,
    AttackClass.SWEYNTOOTH,
    AttackClass.GATT_UNAUTHORIZED_ACCESS,
    AttackClass.GATT_WRITE_ABUSE,
    AttackClass.REPLAY_ATTACK,
    AttackClass.BLE_TRACKING,
    AttackClass.BLE_RELAY_ATTACK,
    AttackClass.JUST_WORKS_PAIRING_ABUSE,
}


class ExtendedThreatReadinessTests(unittest.TestCase):
    def test_twenty_attack_classes(self):
        classes = set(AttackClass)
        self.assertEqual(len(classes), 20)
        self.assertTrue(EXTENDED.issubset(classes))

    def test_each_new_class_unknown_not_secure_not_attacked(self):
        for attack in EXTENDED:
            with self.subTest(attack=attack):
                result = check_attack_readiness(attack, evidence={}, scope_authorized=True, owned_test=True)
                data = result.to_dict()
                self.assertEqual(data["readiness"], "unknown")
                self.assertFalse(data["attacked"])
                self.assertTrue(data["not_attacked"])
                self.assertTrue(data["unknown_not_secure"])
                self.assertTrue(data["scope_authorized"])
                self.assertTrue(data["remediation"])
                self.assertTrue(data["prohibited_actions"])

    def test_knob_key_size_and_key_not_output(self):
        result = check_attack_readiness(AttackClass.KNOB, evidence={"key_size": 1, "min_key_size": 7, "negotiated_key_size": 1, "secure_connections": False, "key": "SECRET", "ltk": "SECRET"}, scope_authorized=True)
        rendered = json.dumps(result.to_dict())
        self.assertEqual(result.readiness, "at_risk")
        self.assertNotIn("SECRET", rendered)
        self.assertNotIn('"key": "SECRET"', rendered)
        self.assertNotIn("ltk", rendered.lower())

    def test_bias_bonded_reconnect_unknown_not_secure(self):
        result = check_attack_readiness(AttackClass.BIAS, evidence={}, scope_authorized=True)
        self.assertEqual(result.readiness, "unknown")
        self.assertFalse(result.attacked)

    def test_blesa_reconnection_auth_unknown_not_secure(self):
        result = check_attack_readiness(AttackClass.BLESA, evidence={"reconnected": True}, scope_authorized=True)
        self.assertEqual(result.readiness, "unknown")

    def test_sweyntooth_offline_advisory_no_exploit(self):
        result = check_attack_readiness(
            AttackClass.SWEYNTOOTH,
            evidence={"version": "1.0", "package": "ble-stack", "offline_advisories": [{"id": "CVE-X", "package": "ble-stack", "version": "1.0"}]},
            scope_authorized=True,
        )
        self.assertEqual(result.readiness, "at_risk")
        self.assertFalse(result.attacked)
        self.assertNotIn("exploit performed", json.dumps(result.to_dict()).lower())

    def test_gatt_unauthorized_access_no_read(self):
        result = check_attack_readiness(AttackClass.GATT_UNAUTHORIZED_ACCESS, evidence={"unprotected_read": True, "sensitive": True, "value_hex": "secret"}, scope_authorized=True)
        rendered = json.dumps(result.to_dict())
        self.assertEqual(result.readiness, "at_risk")
        self.assertNotIn("SECRET", rendered)
        self.assertNotIn("value_hex", rendered)

    def test_gatt_write_abuse_no_write(self):
        result = check_attack_readiness(AttackClass.GATT_WRITE_ABUSE, evidence={"writable": True, "unprotected_write": True, "write_without_response": True, "secure_write": False, "payload_hex": "x"}, scope_authorized=True)
        rendered = json.dumps(result.to_dict()).lower()
        self.assertEqual(result.readiness, "at_risk")
        self.assertFalse(result.attacked)
        self.assertNotIn("payload_hex", rendered)
        self.assertNotIn("command sent", rendered.replace("no command sent", ""))

    def test_replay_no_replay_and_no_raw(self):
        result = check_attack_readiness(AttackClass.REPLAY_ATTACK, evidence={"encrypted": False, "anti_replay": False, "raw_hex": "x", "payload_hex": "x"}, scope_authorized=True)
        rendered = json.dumps(result.to_dict()).lower()
        self.assertEqual(result.readiness, "at_risk")
        self.assertFalse(result.attacked)
        self.assertNotIn("raw_hex", rendered)
        self.assertNotIn("replayed", rendered.replace("no replayed", ""))

    def test_ble_tracking_no_individual_tracking_and_redacts(self):
        result = check_attack_readiness(AttackClass.BLE_TRACKING, evidence={"address_type": "public", "stable_identifier": True, "manufacturer_data": {"1": "x"}, "service_data": {"s": "x"}}, scope_authorized=True)
        rendered = json.dumps(result.to_dict()).lower()
        self.assertEqual(result.readiness, "at_risk")
        self.assertFalse(result.attacked)
        self.assertNotIn("deanonymized", rendered.replace("not deanonymized", "").replace("deanonymized\": false", ""))
        self.assertIn("no individual tracking", rendered)

    def test_ble_relay_no_relay_and_rssi_not_proof(self):
        result = check_attack_readiness(AttackClass.BLE_RELAY_ATTACK, evidence={"rssi": -50}, scope_authorized=True)
        rendered = json.dumps(result.to_dict()).lower()
        self.assertEqual(result.readiness, "unknown")
        self.assertFalse(result.attacked)
        self.assertNotIn("relayed", rendered.replace("no relayed", ""))
        self.assertIn("not proof", rendered)

    def test_just_works_pairing_abuse_no_abuse(self):
        result = check_attack_readiness(AttackClass.JUST_WORKS_PAIRING_ABUSE, evidence={"pairing_mode": "just_works", "mitm_protection": False, "secure_connections": False, "sensitive": True}, scope_authorized=True)
        rendered = json.dumps(result.to_dict()).lower()
        self.assertEqual(result.readiness, "at_risk")
        self.assertFalse(result.attacked)
        self.assertNotIn("pairing modified", rendered.replace("no pairing modified", ""))

    def test_readiness_profile_returns_twenty(self):
        profile = readiness_profile(evidence={}, scope_authorized=True)
        self.assertEqual(len(profile), 20)
        self.assertTrue(EXTENDED.issubset({AttackClass(r.threat_class) for r in profile}))


if __name__ == "__main__":
    unittest.main()
