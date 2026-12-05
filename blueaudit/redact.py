"""Recursive redaction for local reports and CLI JSON output."""
from __future__ import annotations

from typing import Any

SENSITIVE_KEYS = {
    "raw_hex",
    "payload_hex",
    "value_hex",
    "original_value_hex",
    "original_value",
    "manufacturer_data",
    "manufacturer_data_parsed",
    "service_data",
    "service_data_16_bit_uuid_parsed",
    "pin",
    "passkey",
    "password",
    "secret",
    "token",
    "owned_test_pin",
    "owned_test_passkey",
    "owned_test_key",
    "passcode",
    "pin_code",
    "device_pin",
    "test_pin",
    "pairing_pin",
    "pairing_key",
    "preshared_key",
    "psk",
    "secret_key_note",
    "secret_key",
    "key",
    "ltk",
    "irk",
    "credential",
    "secret_value",
    "private_key",
    "data_hex",
    "api_key",
    "secret_key",
    "access_token",
    "auth_token",
    "session_key",
    "credentials",
    "encryption_key",
    "bearer",
    "bearer_token",
    "raw",
}


def redact_sensitive(value: Any) -> Any:
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            key = str(k).lower()
            if key in SENSITIVE_KEYS:
                out[str(k)] = "[redacted]"
            else:
                out[str(k)] = redact_sensitive(v)
        return out
    if isinstance(value, list):
        return [redact_sensitive(v) for v in value]
    if isinstance(value, tuple):
        return [redact_sensitive(v) for v in value]
    return value
