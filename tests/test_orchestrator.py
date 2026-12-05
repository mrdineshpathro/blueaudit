import asyncio
import unittest

from blueaudit.adapters.fake import FakeAdapter
from blueaudit.gatt import GattCharacteristic, GattProfile, GattService
from blueaudit.models import Device, DeviceType
from blueaudit.orchestrator import run_pipeline
from blueaudit.pairing import PairingInfo, PairingMode
from blueaudit.scope import AuthorizationScope


class OrchestratorTests(unittest.TestCase):
    def test_combined_pipeline_with_fake_adapter(self):
        address = "AA:BB:CC:DD:EE:FF"
        device = Device(address=address, name="JBL Flip", discoverable=True, connectable=True, address_type="public")
        gatt = GattProfile(
            address=address,
            services=[
                GattService(
                    uuid="0000fff0-0000-1000-8000-00805f9b34fb",
                    characteristics=[GattCharacteristic(uuid="0000fff1-0000-1000-8000-00805f9b34fb", service_uuid="0000fff0-0000-1000-8000-00805f9b34fb", properties={"write"}, secure_write=False)],
                )
            ],
        )
        adapter = FakeAdapter(
            devices=[device],
            gatt_profiles={address: gatt},
            pairing_info={address: PairingInfo(address=address, mode=PairingMode.JUST_WORKS, secure_connections=False, mitm_protection=False)},
        )
        scope = AuthorizationScope(owned_addresses={address}, authorized_addresses=set())
        result = asyncio.run(run_pipeline(adapter, scope, active=True, classic=True))
        self.assertEqual(len(result.devices), 1)
        self.assertEqual(result.devices[0].device_type, DeviceType.SPEAKER)
        self.assertTrue(any(f.category == "advertising-privacy" for f in result.findings))
        self.assertTrue(any(f.category == "gatt-permission" for f in result.findings))
        self.assertTrue(any(f.category == "pairing" for f in result.findings))
        self.assertIn("devices", result.to_dict())

    def test_active_pipeline_skips_unauthorized_devices(self):
        address = "AA"
        adapter = FakeAdapter(devices=[Device(address=address, name="Other")])
        scope = AuthorizationScope(owned_addresses=set(), authorized_addresses=set())
        result = asyncio.run(run_pipeline(adapter, scope, active=True))
        self.assertEqual(len(result.devices), 1)
        self.assertFalse(result.gatt_profiles)
        self.assertTrue(any("not authorized" in note.lower() for note in result.notes))


if __name__ == "__main__":
    unittest.main()
