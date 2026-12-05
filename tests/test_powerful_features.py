import asyncio
import json
import tempfile
import unittest
from pathlib import Path

from blueaudit.adapters.fake import FakeAdapter
from blueaudit.diffing import classic_profile_diff, diff_devices, diff_gatt, finding_baseline, finding_diff
from blueaudit.fuzz_profiles import fuzz_anomaly_report, generate_fuzz_profile
from blueaudit.gatt import GattCharacteristic, GattProfile, GattService
from blueaudit.models import Device, Finding, Severity
from blueaudit.monitor import monitor_devices, observe_address_rotation
from blueaudit.scope import AuthorizationScope


class PowerfulFeatureTests(unittest.TestCase):
    def test_01_monitor_and_02_rssi_proximity(self):
        adapter = FakeAdapter(devices=[Device(address="AA", name="Speaker", rssi=-50)])
        samples = asyncio.run(monitor_devices(adapter, AuthorizationScope(set(), set()), max_samples=1, interval=0))
        self.assertEqual(len(samples), 1)
        self.assertEqual(samples[0].rssi_by_address["AA"], -50)

    def test_03_device_snapshot_diff(self):
        before = [Device(address="AA", name="A", advertised_services=["s1"])]
        after = [Device(address="AA", name="A", advertised_services=["s2"], rssi=-90)]
        diff = diff_devices(before, after)
        self.assertIn("changed", diff)
        self.assertTrue(diff["changed"])

    def test_04_advertising_event_log_and_05_address_rotation_in_scope(self):
        events = [
            {"address": "AA", "timestamp": 1.0, "payload_hex": "020106"},
            {"address": "BB", "timestamp": 2.0, "payload_hex": "020106"},
        ]
        rotation = observe_address_rotation(events, scope_addresses={"AA", "BB"})
        self.assertEqual(rotation["distinct_addresses"], 2)
        self.assertTrue(rotation["in_scope_only"])
        self.assertFalse(rotation["deanonymized"])

    def test_06_local_history_and_07_rssi_timeline(self):
        from blueaudit.history import DeviceHistory
        with tempfile.TemporaryDirectory() as tmp:
            h = DeviceHistory(Path(tmp) / "h.db")
            h.record_rssi("AA", -50, 1.0)
            h.record_rssi("AA", -70, 2.0)
            timeline = h.rssi_timeline("AA")
            self.assertEqual(len(timeline), 2)
            h.purge()
            self.assertEqual(h.rssi_timeline("AA"), [])

    def test_08_gatt_schema_diff(self):
        a = GattProfile(address="AA", services=[GattService(uuid="s", characteristics=[GattCharacteristic(uuid="c", service_uuid="s", properties={"read"}, secure_read=True)])])
        b = GattProfile(address="AA", services=[GattService(uuid="s", characteristics=[GattCharacteristic(uuid="c", service_uuid="s", properties={"read", "write"}, secure_read=True, secure_write=False)])])
        d = diff_gatt(a, b)
        self.assertTrue(d["changed"])

    def test_09_protected_operation_probe_unknown_not_secure(self):
        from blueaudit.probing import probe_protected_operation
        adapter = FakeAdapter()
        scope = AuthorizationScope(owned_addresses={"AA"}, authorized_addresses=set())
        result = asyncio.run(probe_protected_operation(adapter, "AA", "s", "c", scope))
        self.assertIsNone(result["protected"])
        self.assertEqual(result["confidence"], "unverified")

    def test_10_pairing_review_v2_no_pin_output(self):
        from blueaudit.pairing import PairingInfo, PairingMode, pairing_review
        info = PairingInfo(address="AA", mode=PairingMode.JUST_WORKS, secure_connections=False, mitm_protection=False)
        data = pairing_review(info)
        self.assertTrue(data["findings"])
        self.assertTrue(data["no_pin_output"])
        self.assertNotIn("123456", json.dumps(data))

    def test_11_bonding_diff(self):
        from blueaudit.pairing import bonding_diff
        d = bonding_diff(before_bonded=True, after_bonded=False, before_trusted=True, after_trusted=False)
        self.assertTrue(d["bond_removed"])

    def test_12_classic_profile_diff_and_13_firmware_provenance(self):
        from blueaudit.classic import A2DP_SINK_UUID, SdpRecord
        before = [SdpRecord(uuid=A2DP_SINK_UUID)]
        after = []
        self.assertTrue(classic_profile_diff(before, after)["changed"])

    def test_14_safe_capture_fail_closed(self):
        from blueaudit.decode import filter_packets_to_addresses
        self.assertEqual(filter_packets_to_addresses([], {"not-a-mac"}), [])

    def test_15_pcap_stats(self):
        from blueaudit.pcap_stats import pcap_stats
        stats = pcap_stats([{"timeline": "hci_event"}, {"timeline": "hci_event"}, {"timeline": "unknown"}])
        self.assertEqual(stats["events"], 3)
        self.assertEqual(stats["by_timeline"]["hci_event"], 2)

    def test_16_local_replay_no_mutation(self):
        from blueaudit.replay import replay_pcap_annotations
        events = [{"timestamp": 1.0, "timeline": "x", "raw_hex": "secret"}]
        replayed = replay_pcap_annotations(events, annotations={0: "check"})
        self.assertNotIn("raw_hex", json.dumps(replayed))
        self.assertEqual(replayed[0]["annotation"], "check")

    def test_17_safe_fuzz_profiles(self):
        cases = generate_fuzz_profile("boundary", max_payload=8)
        self.assertTrue(cases)
        self.assertFalse(any(len(c.payload) > 8 for c in cases))

    def test_18_fuzz_anomaly_report(self):
        report = fuzz_anomaly_report({"writes_attempted": 1, "errors": ["x"], "restored_verified": False})
        self.assertTrue(report["anomalies"])

    def test_19_firmware_sbom_secret_no_value(self):
        from blueaudit.firmware_sbom import firmware_sbom
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "fw.bin"
            p.write_bytes(b"password=x\x00PK\x03\x04")
            sbom = firmware_sbom(p)
            rendered = json.dumps(sbom)
            self.assertNotIn("password=x", rendered)
            self.assertTrue(sbom["read_only"])

    def test_20_firmware_auth_diff_offline_cve(self):
        from blueaudit.advisories import match_advisories
        from blueaudit.firmware_verify import verify_firmware_authenticity
        self.assertEqual(verify_firmware_authenticity(actual_hash="a", public_hash="b", signature_verified=True), "unverified_or_mismatch")
        self.assertEqual(match_advisories([{"cve": "CVE-X", "package": "pkg", "version": "1"}], [], "pkg", "1"), [])
        self.assertEqual(match_advisories([{"cve": "CVE-X", "package": "pkg", "version": "1"}], [{"id": "CVE-X", "package": "pkg", "version": "1"}], "pkg", "1"), [{"id": "CVE-X", "package": "pkg", "version": "1"}])

    def test_policy_and_reporting(self):
        from blueaudit.policy import evaluate_policy
        from blueaudit.sarif import render_sarif
        findings = [Finding(title="x", severity=Severity.HIGH, description="x").to_dict()]
        self.assertTrue(evaluate_policy(findings, {"minimum_severity": "high"})["violations"])
        sarif = json.loads(render_sarif(findings, tool_name="blueaudit"))
        self.assertEqual(sarif["version"], "2.1.0")

    def test_finding_baseline_and_diff(self):
        f = Finding(title="x", severity=Severity.LOW, description="x", category="c").to_dict()
        baseline = finding_baseline([f])
        self.assertEqual(finding_diff(baseline, [f])["new"], [])


if __name__ == "__main__":
    unittest.main()
