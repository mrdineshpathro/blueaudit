"""Pairing, bonding, weak-PIN, and owned reconnect auditing."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol

from .models import Finding, Severity
from .scope import AuthorizationScope

WEAK_PINS = {
    "0000",
    "000000",
    "00000000",
    "1111",
    "111111",
    "11111111",
    "1234",
    "123456",
    "12345678",
    "123456789",
    "0123",
    "01234567",
    "9999",
    "999999",
    "99999999",
    "1212",
    "2580",
    "6969",
    "131313",
    "password",
    "0000000000",
}


class PairingMode(str, Enum):
    JUST_WORKS = "just_works"
    PASSKEY = "passkey"
    NUMERIC_COMPARISON = "numeric_comparison"
    OOB = "oob"
    LEGACY_PIN = "legacy_pin"
    UNKNOWN = "unknown"


@dataclass
class PairingInfo:
    address: str
    mode: PairingMode = PairingMode.UNKNOWN
    secure_connections: bool | None = None
    mitm_protection: bool | None = None
    bonding: bool | None = None
    trusted: bool | None = None
    legacy_pairing: bool | None = None
    io_capability: str | None = None
    # Do not store or print actual PIN/passkey values. Only assess a user-supplied owned test PIN.
    pin_assessment: "PinAssessment | None" = None


@dataclass
class PinAssessment:
    weak: bool
    default: bool
    length: int
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {"weak": self.weak, "default": self.default, "length": self.length, "reason": self.reason}


@dataclass
class ReconnectTestResult:
    address: str
    reconnected: bool
    encrypted_after_reconnect: bool | None
    modified_bond: bool | None
    notes: list[str]


def assess_pin(pin: str) -> PinAssessment:
    normalized = pin.strip()
    length = len(normalized)
    default = normalized in WEAK_PINS
    # Numeric PINs shorter than 6 digits are weak; 6-digit random passkeys are stronger but not "secure" by themselves.
    short = normalized.isdigit() and length < 6
    trivial = len(set(normalized)) == 1 and length > 0
    sequential = normalized in {"0123", "1234", "2345", "3456", "4567", "5678", "6789", "012345", "123456", "234567", "345678", "456789", "01234567", "12345678"}
    weak = default or short or trivial or sequential
    reason = "default" if default else "short" if short else "trivial" if trivial else "sequential" if sequential else "not_known_weak"
    return PinAssessment(weak=weak, default=default, length=length, reason=reason)


def audit_pairing(info: PairingInfo) -> list[Finding]:
    findings: list[Finding] = []
    address = info.address

    unknown_fields = [name for name in ("secure_connections", "mitm_protection", "bonding", "trusted", "legacy_pairing") if getattr(info, name) is None]
    if info.mode == PairingMode.UNKNOWN or unknown_fields:
        findings.append(Finding(
            title="Pairing security information unverified", severity=Severity.INFO,
            description="The backend could not verify one or more pairing properties; unknown does not mean secure.",
            evidence={"address": address, "mode": info.mode.value, "unknown_fields": unknown_fields},
            remediation="Review pairing and bonding settings with trusted device documentation or management tools.",
            confidence="unverified", category="pairing"))

    if info.mode == PairingMode.JUST_WORKS:
        findings.append(
            Finding(
                title="Just Works pairing",
                severity=Severity.HIGH,
                description="Just Works does not protect against man-in-the-middle; no user confirmation.",
                evidence={"address": address, "mode": info.mode.value},
                remediation="Use Passkey/PIN/OOB or Numeric Comparison with MITM protection where supported.",
                confidence="observed",
                category="pairing",
            )
        )
    if info.legacy_pairing or info.mode == PairingMode.LEGACY_PIN:
        findings.append(
            Finding(
                title="Legacy pairing",
                severity=Severity.HIGH,
                description="Legacy Bluetooth pairing lacks Secure Connections protections.",
                evidence={"address": address, "mode": info.mode.value},
                remediation="Require Secure Connections; disable legacy pairing.",
                confidence="observed",
                category="pairing",
            )
        )
    if info.secure_connections is False:
        findings.append(
            Finding(
                title="Secure Connections not enabled",
                severity=Severity.MEDIUM,
                description="Device did not confirm Secure Connections.",
                evidence={"address": address},
                remediation="Enable Secure Connections (LESC for BLE).",
                confidence="observed",
                category="pairing",
            )
        )
    if info.mitm_protection is False:
        findings.append(
            Finding(
                title="MITM protection not enabled",
                severity=Severity.MEDIUM,
                description="Pairing does not confirm man-in-the-middle protection.",
                evidence={"address": address},
                remediation="Require MITM-protected pairing.",
                confidence="observed",
                category="pairing",
            )
        )
    if info.pin_assessment and info.pin_assessment.weak:
        findings.append(
            Finding(
                title="Weak or default PIN on owned test device",
                severity=Severity.HIGH,
                description="Pairing PIN/passkey is weak/default. PIN value is not included in the report.",
                evidence={"address": address, **info.pin_assessment.to_dict()},
                remediation="Use a random 6-digit passkey or stronger; avoid defaults; rotate after testing.",
                confidence="observed",
                category="pairing",
            )
        )
    if info.bonding:
        findings.append(
            Finding(
                title="Device bonding enabled",
                severity=Severity.INFO,
                description="Bonded key material is stored; review trusted-device hygiene.",
                evidence={"address": address, "trusted": info.trusted},
                remediation="Remove stale bonds; re-pair on suspicion; protect local key store.",
                confidence="observed",
                category="bonding",
            )
        )
    if info.trusted:
        findings.append(
            Finding(
                title="Trusted-device entry present",
                severity=Severity.INFO,
                description="Device is trusted; verify trusted list and revocation.",
                evidence={"address": address},
                remediation="Review trusted-device list; remove unknown devices.",
                confidence="observed",
                category="bonding",
            )
        )
    return findings


def pairing_review(info: PairingInfo) -> dict[str, object]:
    findings = audit_pairing(info)
    return {
        "address": info.address,
        "mode": info.mode.value,
        "secure_connections": info.secure_connections,
        "mitm_protection": info.mitm_protection,
        "bonding": info.bonding,
        "trusted": info.trusted,
        "legacy_pairing": info.legacy_pairing,
        "pin_assessment": info.pin_assessment.to_dict() if info.pin_assessment else None,
        "findings": [f.to_dict() for f in findings],
        "confidence": "unknown" if info.mode == PairingMode.UNKNOWN else "observed",
        "no_pin_output": True,
        "no_bruteforce": True,
    }


def bonding_diff(before_bonded: bool | None, after_bonded: bool | None, before_trusted: bool | None = None, after_trusted: bool | None = None) -> dict[str, object]:
    bond_added = before_bonded is False and after_bonded is True
    bond_removed = before_bonded is True and after_bonded is False
    trusted_added = before_trusted is False and after_trusted is True
    trusted_removed = before_trusted is True and after_trusted is False
    return {
        "before_bonded": before_bonded,
        "after_bonded": after_bonded,
        "before_trusted": before_trusted,
        "after_trusted": after_trusted,
        "bond_added": bond_added,
        "bond_removed": bond_removed,
        "trusted_added": trusted_added,
        "trusted_removed": trusted_removed,
        "unknown": before_bonded is None or after_bonded is None or before_trusted is None or after_trusted is None,
        "auto_modify_bond": False,
    }


class ReconnectAdapter(Protocol):
    async def reconnect(self, address: str) -> bool: ...
    async def is_encrypted(self, address: str) -> bool | None: ...
    async def is_bonded(self, address: str) -> bool | None: ...


async def _bond_state(adapter: ReconnectAdapter, address: str) -> bool | None:
    try:
        if hasattr(adapter, "is_bonded"):
            return await adapter.is_bonded(address)  # type: ignore[attr-defined]
    except NotImplementedError:
        return None
    return None


async def run_owned_reconnect_test(adapter: ReconnectAdapter, address: str, scope: AuthorizationScope) -> ReconnectTestResult:
    scope.require_authorized(address, active=True)
    was_bonded = await _bond_state(adapter, address)
    reconnected = await adapter.reconnect(address)
    encrypted: bool | None
    try:
        encrypted = await adapter.is_encrypted(address)
    except NotImplementedError:
        encrypted = None
    now_bonded = await _bond_state(adapter, address)
    modified_bond: bool | None
    if was_bonded is None or now_bonded is None:
        modified_bond = None
    else:
        modified_bond = was_bonded != now_bonded
    notes: list[str] = []
    if reconnected and encrypted is not True:
        notes.append("Reconnect succeeded but encryption after reconnect is not confirmed.")
    if encrypted is None:
        notes.append("Encryption state could not be verified.")
    if modified_bond is None:
        notes.append("Bond state before/after could not be verified.")
    return ReconnectTestResult(
        address=address,
        reconnected=reconnected,
        encrypted_after_reconnect=encrypted,
        modified_bond=modified_bond,
        notes=notes,
    )
