import unittest

from blueaudit.adapters.bluez import BluezClassicAdapter, parse_bluetoothctl_devices, parse_sdptool_records
from blueaudit.scope import AuthorizationScope


class BluezTests(unittest.TestCase):
    def test_parse_bluetoothctl_devices(self):
        text = "Device AA:BB:CC:DD:EE:FF JBL Flip\nDevice 11:22:33:44:55:66 Pixel 9\n"
        devices = parse_bluetoothctl_devices(text)
        self.assertEqual(len(devices), 2)
        self.assertEqual(devices[0].address, "AA:BB:CC:DD:EE:FF")
        self.assertEqual(devices[0].name, "JBL Flip")
        self.assertTrue(devices[0].classic)
        self.assertFalse(devices[0].ble)

    def test_parse_sdptool_records(self):
        text = """
Service Name: Audio Sink
Service Class ID List:
  \"Audio Sink\" (0x110b)
UUID: 0x110b
"""
        records = parse_sdptool_records(text)
        self.assertTrue(any(r.uuid.startswith("0000110b") for r in records))

    def test_bluez_adapter_scope_gates_sdp(self):
        adapter = BluezClassicAdapter(scope=AuthorizationScope(owned_addresses=set(), authorized_addresses=set()))
        import asyncio
        with self.assertRaises(Exception):
            asyncio.run(adapter.get_classic_sdp("AA:BB:CC:DD:EE:FF"))


if __name__ == "__main__":
    unittest.main()
