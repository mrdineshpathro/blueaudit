"""Classic Bluetooth SDP profile inspection (A2DP/HFP/AVRCP) and firmware authenticity."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .models import Finding, Severity

A2DP_SOURCE_UUID = "0000110a-0000-1000-8000-00805f9b34fb"
A2DP_SINK_UUID = "0000110b-0000-1000-8000-00805f9b34fb"
HFP_UUID = "0000111e-0000-1000-8000-00805f9b34fb"
HFP_AG_UUID = "0000111f-0000-1000-8000-00805f9b34fb"
HSP_UUID = "00001108-0000-1000-8000-00805f9b34fb"
AVRCP_UUID = "0000110e-0000-1000-8000-00805f9b34fb"  # A/V Remote Control
AVRCP_CONTROLLER_UUID = "0000110f-0000-1000-8000-00805f9b34fb"
AVRCP_TARGET_UUID = "0000110c-0000-1000-8000-00805f9b34fb"


@dataclass
class SdpRecord:
    uuid: str
    service_name: str | None = None
    attributes: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"uuid": self.uuid, "service_name": self.service_name, "attributes": self.attributes}


@dataclass
class ClassicProfiles:
    a2dp: bool
    hfp: bool
    avrcp: bool
    hsp: bool
    supported_profiles: list[str]
    audio_capabilities: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


@dataclass
class FirmwareInfo:
    version: str | None = None
    public_url: str | None = None
    update_authenticity: str = "unverified"
    actual_hash: str | None = None
    public_hash: str | None = None
    signature_verified: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


def _norm_uuid(uuid: str) -> str:
    return uuid.lower()


def classify_classic_profiles(records: list[SdpRecord]) -> ClassicProfiles:
    uuids = {_norm_uuid(r.uuid) for r in records}
    a2dp = A2DP_SOURCE_UUID in uuids or A2DP_SINK_UUID in uuids
    hfp = HFP_UUID in uuids or HFP_AG_UUID in uuids
    avrcp = AVRCP_UUID in uuids or AVRCP_CONTROLLER_UUID in uuids or AVRCP_TARGET_UUID in uuids
    hsp = HSP_UUID in uuids
    supported: list[str] = []
    if a2dp:
        supported.append("a2dp")
    if hfp:
        supported.append("hfp")
    if avrcp:
        supported.append("avrcp")
    if hsp:
        supported.append("hsp")

    audio_capabilities: dict[str, Any] = {}
    for record in records:
        u = _norm_uuid(record.uuid)
        if u in {A2DP_SOURCE_UUID, A2DP_SINK_UUID, HFP_UUID, HFP_AG_UUID, AVRCP_UUID, AVRCP_CONTROLLER_UUID, AVRCP_TARGET_UUID}:
            for key, value in record.attributes.items():
                audio_capabilities[key] = value
    return ClassicProfiles(a2dp=a2dp, hfp=hfp, avrcp=avrcp, hsp=hsp, supported_profiles=supported, audio_capabilities=audio_capabilities)


@dataclass
class FirmwareProvenance:
    version: str | None = None
    source: str | None = None
    confidence: str = "unknown"
    update_authenticity: str = "unverified"


def check_update_authenticity(actual_hash: str | None, public_hash: str | None, signature_verified: bool | None) -> str:
    if not actual_hash or not public_hash:
        return "unverified_or_mismatch"
    if actual_hash.lower() != public_hash.lower():
        return "unverified_or_mismatch"
    if signature_verified is not True:
        return "unverified_or_mismatch"
    return "authentic"


def classic_findings(records: list[SdpRecord], firmware: FirmwareInfo | None = None) -> list[Finding]:
    profiles = classify_classic_profiles(records)
    findings: list[Finding] = [
        Finding(
            title=f"Classic Bluetooth profile supported: {profile}",
            severity=Severity.INFO,
            description=f"Device advertises {profile}. Verify profile security and pairing requirements.",
            evidence=profiles.to_dict(),
            remediation="Review profile security; require pairing/encryption where appropriate.",
            confidence="observed",
            category="classic-profile",
        )
        for profile in profiles.supported_profiles
    ]
    if profiles.audio_capabilities:
        findings.append(
            Finding(
                title="Audio capabilities advertised",
                severity=Severity.INFO,
                description="A2DP/HFP/AVRCP capabilities were advertised; verify only needed codecs/features are enabled.",
                evidence=profiles.audio_capabilities,
                remediation="Disable unused profiles/codecs; require encryption.",
                confidence="observed",
                category="classic-audio",
            )
        )
    if firmware is not None:
        findings.append(
            Finding(
                title="Firmware version / update authenticity",
                severity=Severity.INFO if firmware.update_authenticity == "authentic" else Severity.LOW,
                description=f"Firmware version: {firmware.version or 'unknown'}; update authenticity: {firmware.update_authenticity}.",
                evidence=firmware.to_dict(),
                remediation="Use signed firmware; verify hash/signature; update from authenticated vendor source.",
                confidence="observed" if firmware.version else "unverified",
                category="firmware",
            )
        )
        if firmware.update_authenticity != "authentic":
            findings.append(
                Finding(
                    title="Firmware update authenticity unverified",
                    severity=Severity.LOW,
                    description="Could not verify firmware update authenticity from publicly available information.",
                    evidence=firmware.to_dict(),
                    remediation="Verify signature/hash; update from authenticated source; do not flash in audit.",
                    confidence="unverified",
                    category="firmware",
                )
            )
    return findings
