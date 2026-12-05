import unittest

from blueaudit.gatt import GattCharacteristic, GattProfile, GattService, gatt_findings, inspect_permissions
from blueaudit.models import Severity


class GattTests(unittest.TestCase):
    def test_enumerate_model_serialization(self):
        profile = GattProfile(
            address="AA:BB:CC:DD:EE:FF",
            services=[
                GattService(
                    uuid="0000180f-0000-1000-8000-00805f9b34fb",
                    characteristics=[
                        GattCharacteristic(
                            uuid="00002a19-0000-1000-8000-00805f9b34fb",
                            service_uuid="0000180f-0000-1000-8000-00805f9b34fb",
                            properties={"read", "notify"},
                            value_hex="55",
                        )
                    ],
                )
            ],
        )
        data = profile.to_dict()
        self.assertEqual(len(data["services"]), 1)
        self.assertEqual(data["services"][0]["characteristics"][0]["value_hex"], "55")

    def test_inspect_read_write_notify_and_encryption_permissions(self):
        char = GattCharacteristic(
            uuid="u",
            service_uuid="s",
            properties={"read", "write", "notify", "indicate"},
            secure_read=True,
            secure_write=False,
            authenticated_read=True,
            authenticated_write=False,
        )
        perms = inspect_permissions(char)
        self.assertTrue(perms.can_read)
        self.assertTrue(perms.can_write)
        self.assertTrue(perms.can_notify)
        self.assertTrue(perms.can_indicate)
        self.assertTrue(perms.encryption_required_read)
        self.assertFalse(perms.encryption_required_write)
        self.assertTrue(perms.authenticated_read)
        self.assertFalse(perms.authenticated_write)

    def test_write_without_response_counts_as_write(self):
        char = GattCharacteristic(uuid="u", service_uuid="s", properties={"write_without_response"})
        self.assertTrue(inspect_permissions(char).can_write)

    def test_unknown_security_marked_unverified(self):
        char = GattCharacteristic(uuid="u", service_uuid="s", properties={"read", "write"})
        perms = inspect_permissions(char)
        self.assertIsNone(perms.encryption_required_read)
        self.assertIsNone(perms.encryption_required_write)

    def test_gatt_findings_flag_unprotected_write_and_exposed_service(self):
        profile = GattProfile(
            address="AA:BB:CC:DD:EE:FF",
            services=[
                GattService(
                    uuid="0000fff0-0000-1000-8000-00805f9b34fb",
                    characteristics=[
                        GattCharacteristic(
                            uuid="0000fff1-0000-1000-8000-00805f9b34fb",
                            service_uuid="0000fff0-0000-1000-8000-00805f9b34fb",
                            properties={"write"},
                            secure_write=False,
                        )
                    ],
                )
            ],
        )
        findings = gatt_findings(profile)
        self.assertTrue(any(f.severity == Severity.HIGH and "write" in f.title.lower() for f in findings))
        self.assertTrue(any(f.category == "gatt-exposed-service" for f in findings))


if __name__ == "__main__":
    unittest.main()
