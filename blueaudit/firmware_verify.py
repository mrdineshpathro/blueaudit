"""Firmware authenticity verification. Unknown is not verified; no flashing."""
from __future__ import annotations

from .classic import check_update_authenticity


def verify_firmware_authenticity(actual_hash: str | None, public_hash: str | None, signature_verified: bool | None) -> str:
    return check_update_authenticity(actual_hash, public_hash, signature_verified)
