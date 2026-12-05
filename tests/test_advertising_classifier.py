import unittest

from blueaudit.advertising import parse_advertising_payload, privacy_findings
from blueaudit.classifier import classify_device, proximity_label
from blueaudit.models import Device, DeviceType, Severity


class AdvertisingTests(unittest.TestCase):
    def test_parse_flags_complete_local_name_and_tx_power(self):
        payload = bytes.fromhex("020106") + b"\x0c\x09TestSpeaker" + bytes.fromhex("020a00")
        parsed = parse_advertising_payload(payload)
        self.assertEqual(parsed["flags"], 0x06)
        self.assertEqual(parsed["complete_local_name"], "TestSpeaker")
        self.assertEqual(parsed["tx_power"], 0)

    def test_parse_service_uuids_16_bit(self):
        payload = bytes.fromhex("0303aafe")
        parsed = parse_advertising_payload(payload)
        self.assertIn("0000feaa-0000-1000-8000-00805f9b34fb", parsed["service_uuids_16"])

    def test_parse_appearance(self):
        payload = bytes.fromhex("03199c01")
        parsed = parse_advertising_payload(payload)
        self.assertEqual(parsed["appearance"], 0x019c)

    def test_malformed_ad_structure_does_not_raise(self):
        parsed = parse_advertising_payload(b"\x05\x01\x06")
        self.assertTrue(parsed["malformed"])

    def test_privacy_findings_discoverable_connectable_and_stable_address(self):
        device = Device(
            address="AA:BB:CC:DD:EE:FF",
            name="Speaker",
            discoverable=True,
            connectable=True,
            address_type="public",
            advertised_services=["0000fff0-0000-1000-8000-00805f9b34fb"],
        )
        findings = privacy_findings(device)
        titles = {f.title for f in findings}
        self.assertIn("Device is discoverable", titles)
        self.assertIn("Device is connectable", titles)
        self.assertTrue(any("identifier" in f.title.lower() for f in findings))
        self.assertTrue(all(f.severity in {Severity.INFO, Severity.LOW, Severity.MEDIUM} for f in findings))


class ClassifierTests(unittest.TestCase):
    def test_classify_headphones_earbuds_tws_speaker_phone(self):
        cases = [
            (Device(address="1", name="WH-1000XM5"), DeviceType.HEADPHONES),
            (Device(address="2", name="AirPods"), DeviceType.TWS_EARBUDS),
            (Device(address="3", name="Pixel Buds"), DeviceType.TWS_EARBUDS),
            (Device(address="4", name="JBL Flip"), DeviceType.SPEAKER),
            (Device(address="5", name="Pixel 9", classic=True, class_of_device=0x5A020C), DeviceType.PHONE),
        ]
        for device, expected in cases:
            self.assertEqual(classify_device(device), expected, device.name)

    def test_ble_appearance_headphones(self):
        device = Device(address="1", name=None, appearance=0x0941)
        self.assertEqual(classify_device(device), DeviceType.HEADPHONES)

    def test_unknown_when_no_signal(self):
        self.assertEqual(classify_device(Device(address="1", name="XYZ123")), DeviceType.UNKNOWN)

    def test_proximity_labels_from_rssi(self):
        self.assertEqual(proximity_label(-40), "very_close")
        self.assertEqual(proximity_label(-60), "close")
        self.assertEqual(proximity_label(-75), "nearby")
        self.assertEqual(proximity_label(-90), "far")
        self.assertEqual(proximity_label(None), "unknown")


if __name__ == "__main__":
    unittest.main()
