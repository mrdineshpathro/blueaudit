"""Safe GATT fuzz profiles for owned isolated test peripherals."""
from __future__ import annotations

from .fuzz import GattFuzzCase, MAX_PAYLOAD, generate_gatt_fuzz_cases

PROFILES = {"empty", "boundary", "long", "malformed", "unicode", "deterministic-random"}


def generate_fuzz_profile(profile: str, max_payload: int = 64) -> list[GattFuzzCase]:
    max_payload = min(max(0, max_payload), MAX_PAYLOAD)
    if profile not in PROFILES:
        raise ValueError(f"Unknown fuzz profile {profile!r}; choose from {sorted(PROFILES)}")
    base = generate_gatt_fuzz_cases(max_payload=max_payload)
    if profile == "empty":
        return [GattFuzzCase(payload=b"", note="empty payload")]
    if profile == "boundary":
        return [c for c in base if len(c.payload) in {0, 1, max_payload} or len(c.payload) == max_payload]
    if profile == "long":
        return [GattFuzzCase(payload=b"A" * max_payload, note=f"long length {max_payload}"), GattFuzzCase(payload=b"\x00" * max_payload, note="long zero")]
    if profile == "malformed":
        return [GattFuzzCase(payload=b"\xff" * max_payload, note="0xff malformed"), GattFuzzCase(payload=b"\x00\xff" * (max_payload // 2 or 1), note="alternating malformed")]
    if profile == "unicode":
        return [GattFuzzCase(payload="\x00".encode(), note="nul"), GattFuzzCase(payload="é".encode("utf-8"), note="utf8"), GattFuzzCase(payload=b"\xed\xa0\x80", note="invalid utf8")]
    return [c for c in base if "random" in c.note]


def fuzz_anomaly_report(result: dict[str, object]) -> dict[str, object]:
    anomalies: list[str] = []
    errors = result.get("errors", [])
    if errors:
        anomalies.append("errors_observed")
    if result.get("restored_verified") is False:
        anomalies.append("restore_not_verified")
    if result.get("writes_attempted", 0) and not result.get("restored_original", False):
        anomalies.append("writes_without_verified_restore")
    return {"anomalies": anomalies, "severity": "review" if anomalies else "none", "result": result}
