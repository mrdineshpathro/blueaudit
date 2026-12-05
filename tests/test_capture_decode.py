import struct
import tempfile
import unittest
from pathlib import Path

from blueaudit.capture import CaptureUnavailable, hci_capture_command, require_capture_authorized
from blueaudit.decode import read_pcap, timeline_events
from blueaudit.scope import AuthorizationScope, ScopeViolation


def make_pcap(packet: bytes) -> bytes:
    global_header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 201)  # DLT_BLUETOOTH_HCI_H4
    record = struct.pack("<IIII", 1, 500000, len(packet), len(packet)) + packet
    return global_header + record


class CaptureTests(unittest.TestCase):
    def test_hci_capture_command_uses_btmon_and_output(self):
        cmd = hci_capture_command(Path("/tmp/out.pcap"), interface="hci0")
        self.assertEqual(cmd[0], "btmon")
        self.assertIn("-w", cmd)
        self.assertIn("/tmp/out.pcap", cmd)

    def test_passive_capture_requires_authorized_environment_or_address(self):
        scope = AuthorizationScope(owned_addresses=set(), authorized_addresses=set())
        with self.assertRaises(ScopeViolation):
            require_capture_authorized(scope, address=None, authorized_environment=False)
        require_capture_authorized(scope, address=None, authorized_environment=True)
        scope2 = AuthorizationScope(owned_addresses={"AA"}, authorized_addresses=set())
        require_capture_authorized(scope2, address="AA", authorized_environment=False)

    def test_capture_unavailable_is_explicit(self):
        self.assertTrue(issubclass(CaptureUnavailable, RuntimeError))


class DecodeTests(unittest.TestCase):
    def test_read_pcap_round_trip(self):
        packet = b"\x02\x0e\x04\x00"
        data = make_pcap(packet)
        packets = read_pcap(data)
        self.assertEqual(len(packets), 1)
        self.assertEqual(packets[0].data, packet)
        self.assertEqual(packets[0].linktype, 201)
        self.assertEqual(packets[0].timestamp, 1.5)

    def test_malformed_pcap_rejected(self):
        with self.assertRaises(ValueError):
            read_pcap(b"not a pcap")

    def test_truncated_record_rejected(self):
        data = make_pcap(b"\x00") + b"\x00"
        with self.assertRaises(ValueError):
            read_pcap(data)

    def test_filter_pcap_to_authorized_addresses(self):
        from blueaudit.decode import filter_pcap_to_addresses, write_pcap
        from blueaudit.decode import Packet

        addr = bytes.fromhex("AABBCCDDEEFF")
        in_scope = Packet(timestamp=1.0, data=b"\x00" + addr + b"\x00", linktype=201, original_length=8)
        out_scope = Packet(timestamp=2.0, data=b"\x00" + bytes.fromhex("112233445566") + b"\x00", linktype=201, original_length=8)
        raw = write_pcap([in_scope, out_scope], linktype=201)
        filtered = read_pcap(filter_pcap_to_addresses(raw, {"AA:BB:CC:DD:EE:FF"}))
        self.assertEqual(len(filtered), 1)
        self.assertIn(addr, filtered[0].data)

    def test_timeline_events_sorted_and_minimal(self):
        data = make_pcap(b"\x02\x0e\x04\x00") + struct.pack("<IIII", 2, 0, 4, 4) + b"\x04\x0e\x02\x00"
        events = timeline_events(read_pcap(data))
        self.assertEqual(len(events), 2)
        self.assertLessEqual(events[0]["timestamp"], events[1]["timestamp"])
        self.assertIn("timeline", events[0])


if __name__ == "__main__":
    unittest.main()
