import unittest

from blueaudit.models import Severity
from blueaudit.pairing import PairingInfo, PairingMode, assess_pin, audit_pairing, run_owned_reconnect_test
from blueaudit.scope import AuthorizationScope, ScopeViolation


class PairingTests(unittest.TestCase):
    def test_just_works_is_weak(self):
        findings = audit_pairing(PairingInfo(address="AA", mode=PairingMode.JUST_WORKS, secure_connections=False, mitm_protection=False))
        self.assertTrue(any(f.severity in {Severity.HIGH, Severity.CRITICAL} for f in findings))
        self.assertTrue(any("just works" in f.title.lower() for f in findings))

    def test_legacy_pairing_flagged(self):
        findings = audit_pairing(PairingInfo(address="AA", mode=PairingMode.LEGACY_PIN, legacy_pairing=True))
        self.assertTrue(any("legacy" in f.title.lower() for f in findings))

    def test_weak_default_pin_flagged_without_revealing_value(self):
        result = assess_pin("123456")
        self.assertTrue(result.weak)
        self.assertTrue(result.default)
        self.assertEqual(result.length, 6)
        self.assertNotIn("123456", result.to_dict().values())

    def test_short_pin_flagged(self):
        self.assertTrue(assess_pin("1234").weak)
        self.assertFalse(assess_pin("827364").weak)

    def test_secure_passkey_pairing_not_flagged_as_just_works(self):
        findings = audit_pairing(PairingInfo(address="AA", mode=PairingMode.PASSKEY, secure_connections=True, mitm_protection=True, bonding=True))
        self.assertFalse(any("just works" in f.title.lower() for f in findings))

    def test_bonding_trusted_review(self):
        findings = audit_pairing(PairingInfo(address="AA", mode=PairingMode.PASSKEY, bonding=True, trusted=True))
        self.assertTrue(any(f.category == "bonding" for f in findings))

    def test_owned_reconnect_test_requires_authorization(self):
        class FakeAdapter:
            async def reconnect(self, address):
                return True
            async def is_encrypted(self, address):
                return True

        scope = AuthorizationScope(owned_addresses=set(), authorized_addresses=set())
        with self.assertRaises(ScopeViolation):
            __import__("asyncio").run(run_owned_reconnect_test(FakeAdapter(), "AA", scope))

    def test_owned_reconnect_test_success(self):
        class FakeAdapter:
            async def reconnect(self, address):
                return True
            async def is_encrypted(self, address):
                return True

        scope = AuthorizationScope(owned_addresses={"AA"}, authorized_addresses=set())
        result = __import__("asyncio").run(run_owned_reconnect_test(FakeAdapter(), "AA", scope))
        self.assertTrue(result.reconnected)
        self.assertTrue(result.encrypted_after_reconnect)
        self.assertFalse(result.modified_bond)


if __name__ == "__main__":
    unittest.main()
