"""BLE advertising payload parsing and privacy analysis."""
from __future__ import annotations

from .models import Device, Finding, Severity

BLE_BASE_UUID = "0000{uuid:04x}-0000-1000-8000-00805f9b34fb"

AD_NAMES = {
    0x01: "flags",
    0x02: "incomplete_16_bit_service_uuids",
    0x03: "complete_16_bit_service_uuids",
    0x04: "incomplete_32_bit_service_uuids",
    0x05: "complete_32_bit_service_uuids",
    0x06: "incomplete_128_bit_service_uuids",
    0x07: "complete_128_bit_service_uuids",
    0x08: "shortened_local_name",
    0x09: "complete_local_name",
    0x0A: "tx_power",
    0x16: "service_data_16_bit_uuid",
    0xFF: "manufacturer_specific_data",
}


def _uuid16(value: int) -> str:
    return BLE_BASE_UUID.format(uuid=value)


def parse_advertising_payload(payload: bytes) -> dict[str, object]:
    parsed: dict[str, object] = {"malformed": False, "service_uuids": []}
    services16: list[str] = []
    services128: list[str] = []
    idx = 0
    n = len(payload)
    while idx < n:
        length = payload[idx]
        if length == 0:
            break
        if idx + 1 + length > n:
            parsed["malformed"] = True
            break
        ad_type = payload[idx + 1]
        value = payload[idx + 2 : idx + 1 + length]
        name = AD_NAMES.get(ad_type, f"unknown_0x{ad_type:02x}")
        parsed.setdefault(name, []).append(value.hex()) if isinstance(parsed.get(name), list) else parsed.setdefault(name, value.hex())

        if ad_type == 0x01 and value:
            parsed["flags"] = value[0]
        elif ad_type == 0x09:
            parsed["complete_local_name"] = value.decode("utf-8", errors="replace")
        elif ad_type == 0x08:
            parsed["shortened_local_name"] = value.decode("utf-8", errors="replace")
        elif ad_type == 0x0A and value:
            parsed["tx_power"] = int.from_bytes(value[:1], "little", signed=True)
        elif ad_type == 0x19 and len(value) >= 2:
            parsed["appearance"] = int.from_bytes(value[:2], "little")
        elif ad_type in (0x02, 0x03):
            for i in range(0, len(value) - 1, 2):
                services16.append(_uuid16(int.from_bytes(value[i : i + 2], "little")))
        elif ad_type in (0x06, 0x07):
            for i in range(0, len(value) - 15, 16):
                chunk = value[i : i + 16]
                # 128-bit UUIDs in BLE are little-endian.
                uuid = chunk[::-1].hex()
                uuid = f"{uuid[0:8]}-{uuid[8:12]}-{uuid[12:16]}-{uuid[16:20]}-{uuid[20:32]}"
                services128.append(uuid)
        elif ad_type == 0x16 and len(value) >= 2:
            uuid = _uuid16(int.from_bytes(value[:2], "little"))
            data = value[2:].hex()
            parsed.setdefault("service_data_16_bit_uuid_parsed", {})[uuid] = data  # type: ignore[index]
        elif ad_type == 0xFF and len(value) >= 2:
            company = int.from_bytes(value[:2], "little")
            parsed.setdefault("manufacturer_data_parsed", {})[str(company)] = value[2:].hex()  # type: ignore[index]

        idx += 1 + length

    parsed["service_uuids_16"] = services16
    parsed["service_uuids_128"] = services128
    parsed["service_uuids"] = services16 + services128
    return parsed


def privacy_findings(device: Device) -> list[Finding]:
    findings: list[Finding] = []
    if device.discoverable:
        findings.append(
            Finding(
                title="Device is discoverable",
                severity=Severity.LOW,
                description="Device advertises discoverable mode. Confirm this is required.",
                evidence={"address": device.address},
                remediation="Disable discoverable mode when not pairing.",
                confidence="observed",
                category="advertising-privacy",
            )
        )
    if device.connectable:
        findings.append(
            Finding(
                title="Device is connectable",
                severity=Severity.INFO,
                description="Device accepts connections. Confirm pairing/authorization requirements.",
                evidence={"address": device.address},
                remediation="Require pairing/encryption; disable connectable mode when not needed.",
                confidence="observed",
                category="advertising-privacy",
            )
        )
    if device.address_type == "public":
        findings.append(
            Finding(
                title="Stable public identifier advertised",
                severity=Severity.LOW,
                description="Public address may allow tracking; assess device activity exposure.",
                evidence={"address": device.address, "address_type": device.address_type},
                remediation="Use resolvable private addresses where supported; avoid unnecessary advertising.",
                confidence="observed",
                category="privacy-identifier",
            )
        )
    if device.advertised_services:
        findings.append(
            Finding(
                title="Services advertised before connection",
                severity=Severity.LOW,
                description="Advertised services reveal capabilities; verify they need to be public.",
                evidence={"services": device.advertised_services},
                remediation="Advertise only necessary services; require encryption for sensitive operations.",
                confidence="observed",
                category="advertising-exposure",
            )
        )
    return findings
