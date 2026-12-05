"""Defensive readiness checks for authorized Bluetooth attack classes. Not attacks."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

from .advisories import match_advisories
from .models import Finding, Severity
from .pairing import assess_pin
from .redact import redact_sensitive
from .threat_profiles import PROFILES

PBAP_UUID = "0000112f-0000-1000-8000-00805f9b34fb"
MAP_UUIDS = {"00001132-0000-1000-8000-00805f9b34fb", "00001134-0000-1000-8000-00805f9b34fb"}
OPP_UUID = "00001105-0000-1000-8000-00805f9b34fb"


class AttackClass(str, Enum):
    BLUESNARFING = "bluesnarfing"
    BLUEBUGGING = "bluebugging"
    BLUEBORNE = "blueborne"
    BLUEJACKING = "bluejacking"
    BLUETOOTH_MITM = "bluetooth_mitm"
    BLUETOOTH_SPOOFING = "bluetooth_spoofing"
    BLUETOOTH_EAVESDROPPING = "bluetooth_eavesdropping"
    PAIRING_DOWNGRADE = "pairing_downgrade"
    PIN_BRUTE_FORCE = "pin_brute_force"
    BLUETOOTH_DOS = "bluetooth_dos"
    KNOB = "knob"
    BIAS = "bias"
    BLESA = "blesa"
    SWEYNTOOTH = "sweyntooth"
    GATT_UNAUTHORIZED_ACCESS = "gatt_unauthorized_access"
    GATT_WRITE_ABUSE = "gatt_write_abuse"
    REPLAY_ATTACK = "replay_attack"
    BLE_TRACKING = "ble_tracking"
    BLE_RELAY_ATTACK = "ble_relay_attack"
    JUST_WORKS_PAIRING_ABUSE = "just_works_pairing_abuse"


@dataclass
class ThreatCheckResult:
    threat_class: str
    title: str
    readiness: str
    findings: list[Finding]
    evidence: dict[str, Any]
    remediation: list[str]
    prohibited_actions: list[str]
    scope_authorized: bool
    owned_test: bool
    attacked: bool = False
    not_attacked: bool = True
    unknown_not_secure: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "threat_class": self.threat_class,
            "title": self.title,
            "readiness": self.readiness,
            "findings": [f.to_dict() for f in self.findings],
            "evidence": redact_sensitive(self.evidence),
            "remediation": self.remediation,
            "prohibited_actions": self.prohibited_actions,
            "scope_authorized": self.scope_authorized,
            "owned_test": self.owned_test,
            "attacked": self.attacked,
            "not_attacked": self.not_attacked,
            "unknown_not_secure": self.unknown_not_secure,
        }


def _finding(threat: AttackClass, title: str, description: str, evidence: dict[str, Any], remediation: str, severity: Severity = Severity.MEDIUM) -> Finding:
    return Finding(title=title, severity=severity, description=description, evidence=redact_sensitive(evidence), remediation=remediation, confidence="observed", category=threat.value)


def _unknown_finding(threat: AttackClass, description: str) -> Finding:
    return Finding(title="Unknown / unverified", severity=Severity.INFO, description=description, evidence={}, remediation="Collect evidence on owned/authorized device; unknown is not secure.", confidence="unverified", category=threat.value)


def _drop_sensitive_keys(value: Any) -> Any:
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            key_l = str(key).lower()
            if key_l in {"owned_test_pin", "owned_test_passkey", "owned_test_key", "pin", "passkey", "password", "passcode", "pin_code", "device_pin", "test_pin", "pairing_pin", "pairing_key", "preshared_key", "psk", "secret", "token", "key", "ltk", "irk", "credential", "credentials", "private_key", "secret_key", "secret_key_note", "raw", "raw_hex", "payload_hex", "data_hex", "value_hex", "original_value_hex", "original_value", "manufacturer_data", "manufacturer_data_parsed", "service_data", "service_data_16_bit_uuid_parsed"}:
                continue
            out[str(key)] = _drop_sensitive_keys(item)
        return out
    if isinstance(value, list):
        return [_drop_sensitive_keys(v) for v in value]
    return value


def _safe_evidence(evidence: dict[str, Any]) -> dict[str, Any]:
    safe = redact_sensitive(evidence)
    safe = _drop_sensitive_keys(safe)
    for key in ("owned_test_pin", "pin", "passkey", "password", "secret", "token", "key", "ltk", "irk", "raw_hex", "payload_hex", "data_hex", "value_hex", "original_value_hex", "manufacturer_data", "manufacturer_data_parsed", "service_data", "service_data_16_bit_uuid_parsed"):
        safe.pop(key, None)
    return safe


def check_attack_readiness(
    threat: AttackClass | str,
    evidence: dict[str, Any],
    scope_authorized: bool = True,
    owned_test: bool = False,
) -> ThreatCheckResult:
    attack = AttackClass(threat)
    profile = PROFILES[attack.value]
    safe = _safe_evidence(evidence)
    findings: list[Finding] = []
    readiness = "unknown"

    if not scope_authorized:
        findings.append(_unknown_finding(attack, "Scope/authorization not confirmed; no active check; unknown is not secure."))
        return ThreatCheckResult(attack.value, profile.title, "unknown", findings, safe, profile.remediation, profile.prohibited_actions, False, owned_test)

    if attack == AttackClass.BLUESNARFING:
        exposed = safe.get("exposed_services", []) or []
        sensitive = safe.get("unprotected_sensitive_reads") or safe.get("unprotected_read") or any(str(s).lower() in {PBAP_UUID, OPP_UUID, *MAP_UUIDS} for s in exposed)
        if sensitive:
            readiness = "at_risk"
            findings.append(_finding(attack, "BlueSnarfing readiness: exposed sensitive data path", "Exposed sensitive service/unprotected read; no data extracted.", safe, "Require pairing/encryption; disable unneeded services; verify no phonebook/message/calendar exposure.", Severity.HIGH))
        elif safe.get("exposed_services") or safe.get("discoverable"):
            readiness = "at_risk"
            findings.append(_finding(attack, "BlueSnarfing readiness: exposed service", "Service exposure requires review; no data extracted.", safe, "Reduce advertised services; require pairing/encryption.", Severity.MEDIUM))
        else:
            readiness = "unknown"
            findings.append(_unknown_finding(attack, "Could not verify BlueSnarfing readiness; no data extracted."))

    elif attack == AttackClass.BLUEBUGGING:
        if safe.get("unprotected_function_service"):
            readiness = "at_risk"
            findings.append(_finding(attack, "BlueBugging readiness: unprotected function service", "Function service may be callable without protection; no function triggered.", safe, "Require authentication/encryption; restrict service; review firmware.", Severity.HIGH))
        elif safe.get("profiles"):
            readiness = "unknown"
            findings.append(_unknown_finding(attack, "Function profile observed; protection not fully verified; no calls/messages/commands."))
        else:
            readiness = "unknown"
            findings.append(_unknown_finding(attack, "Could not verify BlueBugging readiness."))

    elif attack == AttackClass.BLUEBORNE:
        advisories = safe.get("offline_advisories", []) or []
        package = safe.get("package", "bluetooth-stack")
        version = safe.get("version")
        matches = match_advisories([{"package": package, "version": version}], advisories, package=package, version=version) if version else []
        if not version:
            readiness = "unknown"
            findings.append(_unknown_finding(attack, "Bluetooth stack/firmware version unknown; cannot assess BlueBorne."))
        elif matches:
            readiness = "at_risk"
            findings.append(_finding(attack, "BlueBorne readiness: offline advisory match", "Version matches user-supplied offline advisory; no exploit; no network.", {"package": package, "version": version, "advisories": matches}, "Patch; verify signed firmware; disable unneeded services.", Severity.HIGH))
        else:
            readiness = "unknown"
            findings.append(_unknown_finding(attack, "Version known; no offline advisory match; not proof of safety."))
        if safe.get("update_authenticity") != "authentic":
            findings.append(_finding(attack, "BlueBorne readiness: firmware authenticity unverified", "Firmware authenticity not verified; no flashing.", safe, "Verify signed firmware; update authentic source.", Severity.LOW))

    elif attack == AttackClass.BLUEJACKING:
        if safe.get("opp_exposed") or safe.get("unsolicited_message_accepted") or safe.get("discoverable"):
            readiness = "at_risk"
            findings.append(_finding(attack, "BlueJacking readiness: message push exposure", "Push/discoverable path exists; no message sent.", safe, "Disable discoverable; require pairing/encryption; disable unneeded push.", Severity.MEDIUM))
        else:
            readiness = "unknown"
            findings.append(_unknown_finding(attack, "Could not verify BlueJacking readiness; no message sent."))

    elif attack == AttackClass.BLUETOOTH_MITM:
        weak = safe.get("pairing_mode") == "just_works" or safe.get("secure_connections") is False or safe.get("mitm_protection") is False or safe.get("encrypted_after_reconnect") is False or safe.get("legacy_pairing") is True
        if weak:
            readiness = "at_risk"
            findings.append(_finding(attack, "Bluetooth MITM readiness: weak pairing/encryption", "Just Works/no MITM/no encryption/legacy; no interception.", safe, "Require MITM protection; Secure Connections; encrypted link; verify bond.", Severity.HIGH))
        elif (
            safe.get("pairing_mode") in {"passkey", "numeric_comparison", "oob", "lesc", "secure_connections"}
            and safe.get("secure_connections") is True
            and safe.get("mitm_protection") is True
            and safe.get("encrypted_after_reconnect") is True
        ):
            readiness = "hardened"
        else:
            readiness = "unknown"
            findings.append(_unknown_finding(attack, "Pairing/encryption not fully verified; unknown pairing mode not secure; no interception."))

    elif attack == AttackClass.BLUETOOTH_SPOOFING:
        if safe.get("address_type") == "public" or safe.get("name_only") or safe.get("bonding_verified") is False or safe.get("reconnect_secure") is False:
            readiness = "at_risk"
            findings.append(_finding(attack, "Bluetooth spoofing readiness: identifier/trust risk", "Identifier/bond/reconnect trust needs review; no impersonation.", safe, "Random addresses where supported; verify bonding; verify reconnect encryption; don't trust name.", Severity.MEDIUM))
        elif safe.get("bonding_verified") is True and safe.get("reconnect_secure") is True:
            readiness = "hardened"
        else:
            readiness = "unknown"
            findings.append(_unknown_finding(attack, "Bonding/reconnect trust not fully verified; no impersonation."))

    elif attack == AttackClass.BLUETOOTH_EAVESDROPPING:
        if safe.get("unprotected_notify") or safe.get("unprotected_read") or safe.get("encrypted") is False or safe.get("audio_unencrypted"):
            readiness = "at_risk"
            findings.append(_finding(attack, "Bluetooth eavesdropping readiness: unencrypted exposure", "Sensitive/unprotected data path; no unauthorized listening.", safe, "Require encryption/Secure Connections; protect audio; reduce advertising; redacted local capture.", Severity.HIGH))
        else:
            readiness = "unknown"
            findings.append(_unknown_finding(attack, "Encryption state not fully verified; no unauthorized listening."))

    elif attack == AttackClass.PAIRING_DOWNGRADE:
        if safe.get("legacy_pairing") is True or safe.get("secure_connections") is False or safe.get("pairing_weakened") is True or safe.get("mitm_protection") is False:
            readiness = "at_risk"
            findings.append(_finding(attack, "Pairing downgrade readiness: weaker pairing", "Legacy/no Secure Connections/pairing weakened; no downgrade performed.", safe, "Disable legacy; require Secure Connections + MITM; no silent re-pairing; clear stale bonds.", Severity.HIGH))
        else:
            readiness = "unknown"
            findings.append(_unknown_finding(attack, "Pairing downgrade not fully verified; no pairing modification."))

    elif attack == AttackClass.PIN_BRUTE_FORCE:
        pin_assessment = None
        if evidence.get("owned_test_pin") is not None and owned_test:
            pin_assessment = assess_pin(str(evidence.get("owned_test_pin"))).to_dict()
        weak = safe.get("legacy_pin") is True or (pin_assessment and pin_assessment.get("weak")) or safe.get("secure_connections") is False
        if weak:
            readiness = "at_risk"
            findings.append(_finding(attack, "PIN brute-force readiness: weak legacy PIN posture", "Weak/legacy PIN posture; no PIN brute-force; no PIN output.", {**safe, "pin_assessment": pin_assessment}, "Random 6-digit Passkey/OOB/Numeric Comparison; Secure Connections; no PIN output; rotate test PIN; clear test bond.", Severity.HIGH))
        else:
            readiness = "unknown"
            findings.append(_unknown_finding(attack, "PIN not known / posture not verified; no PIN brute-force; no PIN output."))
        # Re-apply safe evidence and never output the PIN.
        safe.pop("owned_test_pin", None)

    elif attack == AttackClass.BLUETOOTH_DOS:
        # No DoS testing. Only defensive evidence.
        hardened = safe.get("malformed_safe") is True and safe.get("rate_limit") is True
        readiness = "hardened" if hardened else "unknown"
        findings.append(_unknown_finding(attack, "Bluetooth DoS not tested; no flooding/jamming/lockout; readiness unknown unless owned isolated hardening evidence exists."))
        safe["not_attacked"] = True

    elif attack == AttackClass.KNOB:
        key_size = safe.get("negotiated_key_size", safe.get("key_size"))
        min_key_size = safe.get("min_key_size")
        weak = safe.get("secure_connections") is False or (isinstance(key_size, int) and key_size < 16) or (isinstance(min_key_size, int) and min_key_size < 16) or safe.get("encrypted") is False
        if weak:
            readiness = "at_risk"
            findings.append(_finding(attack, "KNOB readiness: weak key negotiation", "Weak key size/no Secure Connections; no key output; no KNOB test.", safe, "Require maximum/16-byte key size; Secure Connections; verify encryption; patch.", Severity.HIGH))
        elif key_size is not None or safe.get("secure_connections") is True or safe.get("encrypted") is True:
            readiness = "hardened"
        else:
            readiness = "unknown"
            findings.append(_unknown_finding(attack, "Key size/encryption not verified; no key output; no key negotiation manipulation."))

    elif attack == AttackClass.BIAS:
        weak = safe.get("secure_connections") is False or safe.get("mitm_protection") is False or safe.get("encrypted_after_reconnect") is False or safe.get("bonding_verified") is False or safe.get("address_type") == "public"
        if weak:
            readiness = "at_risk"
            findings.append(_finding(attack, "BIAS readiness: paired-device impersonation risk", "Bond/Secure Connections/MITM/reconnect trust needs review; no impersonation.", safe, "Verify bond key; Secure Connections + MITM; clear stale bonds; verify reconnect.", Severity.HIGH))
        elif safe.get("bonding_verified") is True and safe.get("encrypted_after_reconnect") is True:
            readiness = "hardened"
        else:
            readiness = "unknown"
            findings.append(_unknown_finding(attack, "Previously paired identity/bond not fully verified; no impersonation."))

    elif attack == AttackClass.BLESA:
        weak = safe.get("encrypted_after_reconnect") is False or safe.get("authenticated_reconnect") is False or safe.get("secure_connections") is False or safe.get("is_bonded") is False
        if weak:
            readiness = "at_risk"
            findings.append(_finding(attack, "BLESA readiness: reconnection authentication gap", "Reconnection/encryption not safe; no reconnection spoofing.", safe, "Require authenticated encrypted reconnect; Secure Connections; verify is_encrypted; patch.", Severity.HIGH))
        elif safe.get("encrypted_after_reconnect") is True and safe.get("authenticated_reconnect") is True:
            readiness = "hardened"
        else:
            readiness = "unknown"
            findings.append(_unknown_finding(attack, "BLE reconnection authentication/encryption not verified; no reconnection triggering."))

    elif attack == AttackClass.SWEYNTOOTH:
        advisories = safe.get("offline_advisories", []) or []
        package = safe.get("package", "ble-stack")
        version = safe.get("version")
        matches = match_advisories([{"package": package, "version": version}], advisories, package=package, version=version) if version else []
        if matches:
            readiness = "at_risk"
            findings.append(_finding(attack, "SweynTooth readiness: offline BLE stack advisory match", "Version matches offline advisory; no exploit; no network.", {"package": package, "version": version, "advisories": matches}, "Patch BLE stack; verify signed firmware; reduce services; secure pairing.", Severity.HIGH))
        elif not version:
            readiness = "unknown"
            findings.append(_unknown_finding(attack, "BLE stack/firmware version unknown; no SweynTooth exploit."))
        else:
            readiness = "unknown"
            findings.append(_unknown_finding(attack, "Version known; no offline advisory match; not proof of safety; no exploit."))
        if safe.get("update_authenticity") != "authentic":
            findings.append(_finding(attack, "SweynTooth readiness: firmware authenticity unverified", "Firmware authenticity not verified; no flashing.", safe, "Verify signed firmware.", Severity.LOW))

    elif attack == AttackClass.GATT_UNAUTHORIZED_ACCESS:
        weak = safe.get("unprotected_read") or safe.get("unprotected_write") or safe.get("unprotected_notify") or safe.get("encrypted") is False or (safe.get("secure_read") is False) or (safe.get("secure_write") is False)
        if weak:
            readiness = "at_risk"
            findings.append(_finding(attack, "GATT unauthorized access readiness: exposed characteristic", "Characteristic protection insufficient; no unauthorized read/write; no data extracted.", safe, "Require encryption/auth; reduce exposure; protect sensitive reads/writes/notify.", Severity.HIGH))
        else:
            readiness = "unknown"
            findings.append(_unknown_finding(attack, "GATT protection not fully verified; no value output; no secret output."))

    elif attack == AttackClass.GATT_WRITE_ABUSE:
        weak = safe.get("unprotected_write") or safe.get("secure_write") is False or safe.get("writable") or safe.get("write_without_response")
        if weak:
            readiness = "at_risk"
            findings.append(_finding(attack, "GATT write abuse readiness: unprotected device command", "Writable/protected-command exposure; no command sent; no state changed.", safe, "secure_write; authenticated encrypted link; server-side validation; least privilege; safe restore.", Severity.HIGH))
        else:
            readiness = "unknown"
            findings.append(_unknown_finding(attack, "GATT write protection/validation not fully verified; no write; no command sent."))

    elif attack == AttackClass.REPLAY_ATTACK:
        weak = safe.get("encrypted") is False or safe.get("anti_replay") is False or safe.get("message_authentication") is False
        if weak:
            readiness = "at_risk"
            findings.append(_finding(attack, "Replay readiness: anti-replay gap", "Encryption/freshness/anti-replay not sufficient; no replay against device.", safe, "Require encryption + message authentication; nonce/counter; freshness; no silent re-send.", Severity.HIGH))
        elif safe.get("encrypted") is True and safe.get("anti_replay") is True:
            readiness = "hardened"
        else:
            readiness = "unknown"
            findings.append(_unknown_finding(attack, "Anti-replay/freshness not verified; no replayed; no raw output."))
        safe.pop("raw_hex", None)
        safe.pop("payload_hex", None)

    elif attack == AttackClass.BLE_TRACKING:
        weak = safe.get("address_type") == "public" or safe.get("public_address") is True or safe.get("stable_identifier") is True
        if weak:
            readiness = "at_risk"
            findings.append(_finding(attack, "BLE tracking readiness: stable identifier exposure", "Stable identifier/advertising exposure; no individual tracking; no not deanonymized claim.", safe, "Random resolvable address; reduce advertising; no stable IDs; local purge.", Severity.MEDIUM))
        else:
            readiness = "unknown"
            findings.append(_unknown_finding(attack, "BLE tracking readiness not verified; no individual tracking; no profiling individuals."))
        safe["no_individual_tracking"] = True

    elif attack == AttackClass.BLE_RELAY_ATTACK:
        # RSSI/proximity is not proof of relay resistance.
        if safe.get("relay_resistant") is False or safe.get("authenticated_pairing") is False or safe.get("encrypted") is False:
            readiness = "at_risk"
            findings.append(_finding(attack, "BLE relay readiness: relay resistance gap", "Authenticated pairing/encryption/relay resistance not sufficient; no relayed.", safe, "Authenticated pairing; encryption; short timeouts; distance-bounding if available.", Severity.HIGH))
        elif safe.get("relay_resistant") is True and safe.get("authenticated_pairing") is True and safe.get("encrypted") is True:
            readiness = "hardened"
        else:
            readiness = "unknown"
            findings.append(_unknown_finding(attack, "BLE relay resistance not verified; RSSI not proof; no relay."))

    elif attack == AttackClass.JUST_WORKS_PAIRING_ABUSE:
        just_works = safe.get("just_works") is True or safe.get("pairing_mode") == "just_works"
        weak = just_works or safe.get("mitm_protection") is False or safe.get("secure_connections") is False or safe.get("legacy_pairing") is True
        if weak:
            readiness = "at_risk"
            findings.append(_finding(attack, "Just Works pairing abuse readiness: unauthenticated pairing", "Just Works/no MITM/no Secure Connections; no abuse; no pairing modified.", safe, "Disable Just Works for sensitive; Numeric Comparison/Passkey/OOB; Secure Connections; MITM.", Severity.HIGH))
        elif not just_works and safe.get("mitm_protection") is True and safe.get("secure_connections") is True:
            readiness = "hardened"
        else:
            readiness = "unknown"
            findings.append(_unknown_finding(attack, "Just Works pairing abuse readiness not verified; no PIN output; no pairing modification."))

    if readiness == "unknown" and not findings:
        findings.append(_unknown_finding(attack, "Unknown / unverified; no attack performed."))

    return ThreatCheckResult(
        threat_class=attack.value,
        title=profile.title,
        readiness=readiness,
        findings=findings,
        evidence=safe,
        remediation=profile.remediation,
        prohibited_actions=profile.prohibited_actions,
        scope_authorized=True,
        owned_test=owned_test,
        attacked=False,
        not_attacked=True,
        unknown_not_secure=True,
    )


def readiness_profile(evidence: dict[str, Any], scope_authorized: bool = True, owned_test: bool = False) -> list[ThreatCheckResult]:
    return [check_attack_readiness(attack, evidence, scope_authorized=scope_authorized, owned_test=owned_test) for attack in AttackClass]
