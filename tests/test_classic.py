import unittest

from blueaudit.classic import (
    A2DP_SINK_UUID,
    AVRCP_TARGET_UUID,
    HFP_UUID,
    FirmwareInfo,
    SdpRecord,
    check_update_authenticity,
    classify_classic_profiles,
    classic_findings,
)


class ClassicTests(unittest.TestCase):
    def test_classify_a2dp_hfp_avrcp(self):
        records = [
            SdpRecord(uuid=A2DP_SINK_UUID, service_name="A2DP Sink", attributes={}),
            SdpRecord(uuid=HFP_UUID, service_name="Handsfree", attributes={}),
            SdpRecord(uuid=AVRCP_TARGET_UUID, service_name="AVRCP Target", attributes={}),
        ]
        profiles = classify_classic_profiles(records)
        self.assertTrue(profiles.a2dp)
        self.assertTrue(profiles.hfp)
        self.assertTrue(profiles.avrcp)
        self.assertIn("a2dp", profiles.supported_profiles)
        self.assertIn("hfp", profiles.supported_profiles)
        self.assertIn("avrcp", profiles.supported_profiles)

    def test_audio_capabilities_preserved(self):
        records = [SdpRecord(uuid=A2DP_SINK_UUID, service_name="A2DP", attributes={"codecs": ["SBC", "AAC"]})]
        profiles = classify_classic_profiles(records)
        self.assertEqual(profiles.audio_capabilities.get("codecs"), ["SBC", "AAC"])

    def test_firmware_version_included(self):
        info = FirmwareInfo(version="1.2.3", public_url="https://example.invalid/fw", update_authenticity="unverified")
        self.assertEqual(info.version, "1.2.3")

    def test_update_authenticity_hash_match_and_mismatch(self):
        ok = check_update_authenticity(actual_hash="a" * 64, public_hash="a" * 64, signature_verified=True)
        bad = check_update_authenticity(actual_hash="a" * 64, public_hash="b" * 64, signature_verified=None)
        self.assertEqual(ok, "authentic")
        self.assertEqual(bad, "unverified_or_mismatch")

    def test_authenticity_mismatch_not_authentic_even_if_signature_flag(self):
        bad = check_update_authenticity(actual_hash="a" * 64, public_hash="b" * 64, signature_verified=True)
        self.assertEqual(bad, "unverified_or_mismatch")

    def test_authentic_firmware_does_not_add_unverified_finding(self):
        records = [SdpRecord(uuid=HFP_UUID, service_name="HFP", attributes={})]
        findings = classic_findings(records, FirmwareInfo(version="1.0", update_authenticity="authentic"))
        self.assertFalse(any(f.title == "Firmware update authenticity unverified" for f in findings))

    def test_classic_findings_do_not_claim_unverified_security(self):
        records = [SdpRecord(uuid=HFP_UUID, service_name="HFP", attributes={})]
        findings = classic_findings(records, FirmwareInfo(version=None, update_authenticity="unverified"))
        self.assertTrue(any(f.category == "classic-profile" for f in findings))
        self.assertTrue(any(f.confidence == "unverified" for f in findings))


if __name__ == "__main__":
    unittest.main()
