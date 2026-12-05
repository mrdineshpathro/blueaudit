import unittest

from blueaudit.models import AdvertisingEvent, Device, DeviceType, Finding, Severity
from blueaudit.scope import AuthorizationScope, ScopeViolation


class ModelTests(unittest.TestCase):
    def test_device_round_trip_json(self):
        device = Device(
            address="AA:BB:CC:DD:EE:FF",
            name="Test Speaker",
            device_type=DeviceType.SPEAKER,
            address_type="public",
            rssi=-45,
            discoverable=True,
            connectable=True,
            advertised_services=["0000feaa-0000-1000-8000-00805f9b34fb"],
        )
        data = device.to_dict()
        self.assertEqual(data["address"], "AA:BB:CC:DD:EE:FF")
        self.assertEqual(data["device_type"], "speaker")
        self.assertEqual(Device.from_dict(data), device)

    def test_advertising_event_to_dict(self):
        event = AdvertisingEvent(
            address="11:22:33:44:55:66",
            timestamp=1.0,
            rssi=-70,
            payload=b"\x02\x01\x06",
            ad_type="flags",
            parsed={"flags": 6},
        )
        self.assertEqual(event.to_dict()["payload_hex"], "020106")
        self.assertEqual(event.to_dict()["parsed"], {"flags": 6})

    def test_finding_defaults_and_serialization(self):
        finding = Finding(
            title="Writable characteristic without encryption",
            severity=Severity.HIGH,
            description="A writable GATT characteristic does not require encryption.",
            evidence={"uuid": "..."},
            remediation="Require encrypted links for writes.",
            confidence="high",
            category="gatt-permission",
        )
        data = finding.to_dict()
        self.assertEqual(data["severity"], "high")
        self.assertEqual(data["remediation"], "Require encrypted links for writes.")
        self.assertTrue(data["id"])


class ScopeTests(unittest.TestCase):
    def test_authorization_required_for_active_audit(self):
        scope = AuthorizationScope(owned_addresses=set(), authorized_addresses=set())
        with self.assertRaises(ScopeViolation):
            scope.require_authorized("AA:BB:CC:DD:EE:FF", active=True)

    def test_owned_or_authorized_address_allowed_when_active(self):
        scope = AuthorizationScope(
            owned_addresses={"AA:BB:CC:DD:EE:FF"},
            authorized_addresses={"11:22:33:44:55:66"},
        )
        scope.require_authorized("AA:BB:CC:DD:EE:FF", active=True)
        scope.require_authorized("11:22:33:44:55:66", active=True)

    def test_passive_discovery_does_not_require_target_authorization(self):
        scope = AuthorizationScope(owned_addresses=set(), authorized_addresses=set())
        scope.require_authorized("AA:BB:CC:DD:EE:FF", active=False)

    def test_case_insensitive_address_matching(self):
        scope = AuthorizationScope(owned_addresses={"aa:bb:cc:dd:ee:ff"}, authorized_addresses=set())
        scope.require_authorized("AA:BB:CC:DD:EE:FF", active=True)


if __name__ == "__main__":
    unittest.main()
