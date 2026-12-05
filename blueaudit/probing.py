"""Owned protected-operation probing. No brute-force; unknown is not secure."""
from __future__ import annotations

from typing import Any

from .adapters.base import BluetoothAdapter
from .gatt import GattProfile, inspect_permissions
from .scope import AuthorizationScope


async def probe_protected_operation(
    adapter: BluetoothAdapter,
    address: str,
    service_uuid: str,
    characteristic_uuid: str,
    scope: AuthorizationScope,
    owned_test: bool = False,
) -> dict[str, Any]:
    scope.require_authorized(address, active=True)
    if owned_test and not scope.is_owned(address):
        raise ValueError("owned_test requires an owned target.")
    try:
        profile = await adapter.gatt_enumerate(address)
    except NotImplementedError:
        profile = GattProfile(address=address, services=[])
    protected: bool | None = None
    can_read = can_write = can_notify = None
    for service in profile.services:
        if service.uuid != service_uuid:
            continue
        for char in service.characteristics:
            if char.uuid != characteristic_uuid:
                continue
            perms = inspect_permissions(char)
            can_read = perms.can_read
            can_write = perms.can_write
            can_notify = perms.can_notify
            if perms.encryption_required_read is True or perms.encryption_required_write is True:
                protected = True
            elif perms.encryption_required_read is False or perms.encryption_required_write is False:
                protected = False
    return {
        "address": address,
        "service_uuid": service_uuid,
        "characteristic_uuid": characteristic_uuid,
        "can_read": can_read,
        "can_write": can_write,
        "can_notify": can_notify,
        "protected": protected,
        "confidence": "observed" if protected is not None else "unverified",
        "owned_test": owned_test,
        "note": "Unknown security is not reported as secure; no brute-force; no third-party target.",
    }
