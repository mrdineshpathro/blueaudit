"""Defensive profiles for authorized Bluetooth attack-class readiness."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ThreatProfile:
    threat_class: str
    title: str
    evidence_required: list[str]
    remediation: list[str]
    prohibited_actions: list[str]


PROFILES: dict[str, ThreatProfile] = {
    "bluesnarfing": ThreatProfile(
        "bluesnarfing",
        "Unauthorized access to exposed device data",
        ["exposed OBEX/PBAP/OPP/MAP services", "unprotected sensitive reads", "pairing/encryption state", "discoverable/connectable"],
        ["Require pairing/encryption/authorization", "Disable unneeded services", "Disable discoverable", "Review MAP/PBAP/OPP", "Do not extract data"],
        ["no unauthorized access", "no data extraction", "no third-party target"],
    ),
    "bluebugging": ThreatProfile(
        "bluebugging",
        "Exploitation of vulnerable Bluetooth device functions",
        ["HFP/HSP/modem/AT/call/messaging/device-management services", "protected operation state"],
        ["Require authentication/encryption", "Restrict services", "Review vendor firmware", "No calling/messaging/commands"],
        ["no exploitation", "no calls", "no messages", "no AT commands", "no function triggering"],
    ),
    "blueborne": ThreatProfile(
        "blueborne",
        "Bluetooth implementation vulnerabilities",
        ["Bluetooth stack/firmware version where public", "advertised services", "offline advisory match", "firmware authenticity"],
        ["Patch", "Verify signed firmware", "Disable unneeded services", "Require encryption", "No exploit"],
        ["no BlueBorne exploit", "no brute-force", "no DoS", "no network", "no fabricated CVE"],
    ),
    "bluejacking": ThreatProfile(
        "bluejacking",
        "Sending unsolicited Bluetooth messages",
        ["OPP/OBEX/MAP exposure", "discoverable/connectable", "user confirmation requirement"],
        ["Disable discoverable", "Require pairing/encryption", "Disable unneeded push services", "Verify user confirmation"],
        ["no message sending", "no unsolicited message test", "no third-party target"],
    ),
    "bluetooth_mitm": ThreatProfile(
        "bluetooth_mitm",
        "Intercepting or manipulating a connection",
        ["pairing mode", "Secure Connections", "MITM protection", "encryption after reconnect", "bond state", "pairing diff"],
        ["Require MITM protection", "Secure Connections", "Encrypted link", "Verify bond", "Rotate keys if suspicion"],
        ["no interception", "no relay", "no manipulation", "no unauthorized listening", "no pairing modification"],
    ),
    "bluetooth_spoofing": ThreatProfile(
        "bluetooth_spoofing",
        "Impersonating another Bluetooth device",
        ["address type", "name spoofing risk", "bonding/trusted key verification", "secure reconnect"],
        ["Random addresses where supported", "Require pairing/bonding", "Verify reconnect encryption", "Don't trust name", "Clear stale bonds"],
        ["no impersonation", "no cloning", "no replay", "no spoofed device"],
    ),
    "bluetooth_eavesdropping": ThreatProfile(
        "bluetooth_eavesdropping",
        "Unauthorized listening to exposed communications",
        ["encryption required for reads/writes/notify", "audio encryption", "unencrypted advertising", "authorized passive capture"],
        ["Require encryption/Secure Connections", "Reduce advertising", "Protect audio", "Local redacted capture"],
        ["no unauthorized listening", "no third-party sniffing", "no secret output", "no raw output"],
    ),
    "pairing_downgrade": ThreatProfile(
        "pairing_downgrade",
        "Weakening pairing security",
        ["legacy pairing", "Secure Connections", "MITM", "pairing mode before/after", "bond/trusted diff"],
        ["Disable legacy", "Require Secure Connections + MITM", "Verify pairing method", "No silent re-pairing", "Clear stale bonds"],
        ["no active downgrade", "no forcing weak pairing", "no pairing modification", "no unbond"],
    ),
    "pin_brute_force": ThreatProfile(
        "pin_brute_force",
        "Guessing weak legacy pairing PINs",
        ["legacy PIN", "known owned test PIN assessment", "Secure Connections", "MITM", "lockout"],
        ["Random 6-digit Passkey/OOB/Numeric Comparison", "Secure Connections", "Rotate test PIN", "Clear test bond", "No PIN output"],
        ["no PIN brute-force", "no guessing", "no rate-limit bypass", "no lockout bypass", "no third-party testing", "no PIN output"],
    ),
    "knob": ThreatProfile(
        "knob",
        "Bluetooth encryption key negotiation",
        ["key_size", "min_key_size", "negotiated_key_size", "secure_connections", "encrypted"],
        ["Require maximum/16-byte key size", "Secure Connections", "Verify encryption", "Patch", "No key output"],
        ["no KNOB test", "no key negotiation manipulation", "no key output", "no MITM"],
    ),
    "bias": ThreatProfile(
        "bias",
        "Impersonation of previously paired devices",
        ["is_bonded", "bonding_verified", "secure_connections", "mitm_protection", "encrypted_after_reconnect", "address_type", "trusted"],
        ["Verify bond key", "Secure Connections + MITM", "Clear stale bonds", "Don't trust name/address", "Verify reconnect"],
        ["no impersonation", "no spoofed paired device", "no replay", "no pairing modification", "no unbond"],
    ),
    "blesa": ThreatProfile(
        "blesa",
        "BLE authentication and reconnection",
        ["reconnected", "encrypted_after_reconnect", "authenticated_reconnect", "is_bonded", "secure_connections"],
        ["Require authenticated encrypted reconnect", "Secure Connections", "Verify is_encrypted", "Safe state", "Patch"],
        ["no reconnection spoofing", "no out-of-sync manipulation", "no reconnection triggering", "no hardware claim"],
    ),
    "sweyntooth": ThreatProfile(
        "sweyntooth",
        "Vulnerabilities in BLE stack implementations",
        ["version", "package", "offline_advisories", "update_authenticity", "advertised_services"],
        ["Patch BLE stack", "Verify signed firmware", "Reduce services", "Secure pairing", "No exploit"],
        ["no SweynTooth exploit", "no network", "no fabricated CVE", "no firmware flashing"],
    ),
    "gatt_unauthorized_access": ThreatProfile(
        "gatt_unauthorized_access",
        "Exposed BLE characteristics",
        ["unprotected_read", "unprotected_write", "unprotected_notify", "secure_read", "secure_write", "encrypted", "sensitive", "exposed_services"],
        ["Require encryption/auth", "Reduce exposed characteristics", "Protect sensitive reads/writes/notify", "Pairing"],
        ["no unauthorized read", "no data extraction", "no secret output", "no value output"],
    ),
    "gatt_write_abuse": ThreatProfile(
        "gatt_write_abuse",
        "Improperly protected device commands",
        ["writable", "write_without_response", "unprotected_write", "secure_write", "authenticated_write", "command_characteristic", "validation_unknown"],
        ["secure_write", "Authenticated encrypted link", "Server-side validation", "Least privilege", "Safe restore"],
        ["no command sent", "no write", "no state change", "no third-party target"],
    ),
    "replay_attack": ThreatProfile(
        "replay_attack",
        "Reuse of previously captured messages",
        ["encrypted", "nonce", "counter", "anti_replay", "message_authentication", "timestamp"],
        ["Require encryption + message authentication", "Nonce/counter", "Freshness", "No silent re-send"],
        ["no replay against device", "no replayed", "no raw output", "no secret output", "read-only local replay only"],
    ),
    "ble_tracking": ThreatProfile(
        "ble_tracking",
        "Device identification through advertising data",
        ["address_type", "public_address", "stable_identifier", "advertising", "name", "manufacturer_data", "service_data"],
        ["Random resolvable address", "Reduce advertising", "No stable IDs", "Disable discoverable when not pairing", "Local purge"],
        ["no individual tracking", "no not deanonymized", "no profiling individuals", "no third-party tracking", "manufacturer_data/service_data redacted"],
    ),
    "ble_relay_attack": ThreatProfile(
        "ble_relay_attack",
        "Relaying communications between devices",
        ["authenticated_pairing", "encrypted", "relay_resistant", "timeout", "rssi", "proximity"],
        ["Authenticated pairing", "Encryption", "Short timeouts", "Distance-bounding if available", "Verify pairing"],
        ["no relay", "no relayed", "no man-in-the-middle", "RSSI not proof", "no relay test"],
    ),
    "just_works_pairing_abuse": ThreatProfile(
        "just_works_pairing_abuse",
        "Weaknesses in unauthenticated pairing",
        ["pairing_mode", "just_works", "mitm_protection", "secure_connections", "sensitive", "legacy_pairing"],
        ["Disable Just Works for sensitive devices", "Numeric Comparison/Passkey/OOB", "Secure Connections", "MITM", "Verify pairing"],
        ["no abuse", "no pairing modified", "no MITM attack", "no PIN output", "no pairing downgrade", "no unbond", "no active pairing"],
    ),
    "bluetooth_dos": ThreatProfile(
        "bluetooth_dos",
        "Disrupting Bluetooth availability",
        ["malformed packet handling", "pairing lockout", "rate limits", "recovery", "owned isolated test"],
        ["Harden implementation", "Limit rates", "Safe reset", "Verify recovery", "Owned isolated testing only"],
        ["no Bluetooth DoS", "no flooding", "no jamming", "no malformed storms", "no disconnect floods", "no lockout", "no availability disruption"],
    ),
}
