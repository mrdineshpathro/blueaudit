"""Cross-platform BLE adapter backed by `bleak` (optional dependency).

Install with `pip install .[ble]`. Hardware features that cannot be verified
return unknown/None rather than inventing security guarantees.
"""
from __future__ import annotations

import asyncio
from typing import Any, Callable

from ..classic import SdpRecord
from ..gatt import GattCharacteristic, GattProfile, GattService
from ..models import Device, DeviceType
from ..pairing import PairingInfo, PairingMode
from ..scope import AuthorizationScope, ScopeViolation

try:
    from bleak import BleakClient, BleakScanner  # type: ignore[import-not-found]
except Exception:  # noqa: BLE001
    BleakClient = None  # type: ignore[assignment]
    BleakScanner = None  # type: ignore[assignment]


def _require_bleak() -> None:
    if BleakScanner is None or BleakClient is None:
        raise RuntimeError("bleak is not installed; install blueaudit[ble] or provide another adapter.")


def _device_from_bleak(raw: Any, adv: Any = None) -> Device:
    name = getattr(raw, "name", None) or (getattr(adv, "local_name", None) if adv else None)
    rssi = getattr(raw, "rssi", None)
    if rssi is None and adv is not None:
        rssi = getattr(adv, "rssi", None)
    service_uuids = list(getattr(raw, "service_uuids", []) or [])
    if not service_uuids and adv is not None:
        service_uuids = list(getattr(adv, "service_uuids", []) or [])
    return Device(
        address=getattr(raw, "address"),
        name=name,
        device_type=DeviceType.UNKNOWN,
        address_type=str(getattr(raw, "address_type", None) or getattr(adv, "address_type", None) or ""),
        rssi=rssi,
        connectable=getattr(adv, "connectable", None) if adv is not None else None,
        ble=True,
        advertised_services=service_uuids,
        manufacturer_data=dict(getattr(adv, "manufacturer_data", {}) or {}) if adv is not None else {},
        service_data=dict(getattr(adv, "service_data", {}) or {}) if adv is not None else {},
    )


class BleakAdapter:
    def __init__(self, scope: AuthorizationScope | None = None, owned_only_writes: bool = True, interface: str | None = None) -> None:
        self.scope = scope
        self.owned_only_writes = owned_only_writes
        self.interface = interface

    def _adapter_kwargs(self) -> dict[str, str]:
        return {"adapter": self.interface} if self.interface else {}

    def _require_scope(self, address: str, active: bool = True) -> None:
        if self.scope is None:
            raise ScopeViolation("BleakAdapter requires AuthorizationScope for active Bluetooth operations.")
        self.scope.require_authorized(address, active=active)

    async def discover(self, timeout: float = 5.0) -> list[Device]:
        _require_bleak()
        discovered = await BleakScanner.discover(timeout=timeout, return_adv=True, **self._adapter_kwargs())  # type: ignore[union-attr]
        devices: list[Device] = []
        # bleak returns dict[address] -> (BLEDevice, AdvertisementData) in modern versions.
        if isinstance(discovered, dict):
            for raw, adv in discovered.values():
                devices.append(_device_from_bleak(raw, adv))
        else:
            for raw in discovered:  # pragma: no cover - version compatibility
                devices.append(_device_from_bleak(raw))
        return devices

    async def discover_stream(self, timeout: float, on_device: Callable[[Device], None]) -> list[Device]:
        """Stream first sightings while retaining the latest advertisement per address."""
        _require_bleak()
        devices: dict[str, Device] = {}

        def detected(raw: Any, advertisement: Any) -> None:
            device = _device_from_bleak(raw, advertisement)
            key = device.address.upper()
            first = key not in devices
            devices[key] = device
            if first:
                on_device(device)

        async with BleakScanner(detection_callback=detected, **self._adapter_kwargs()):  # type: ignore[misc]
            await asyncio.sleep(max(0.0, timeout))
        return list(devices.values())

    async def gatt_enumerate(self, address: str) -> GattProfile:
        self._require_scope(address)
        _require_bleak()
        profile = GattProfile(address=address, services=[])
        async with BleakClient(address, **self._adapter_kwargs()) as client:  # type: ignore[union-attr]
            services = client.services
            for service in services:
                chars: list[GattCharacteristic] = []
                for char in service.characteristics:
                    value_hex = None
                    if "read" in char.properties:
                        try:
                            value = await client.read_gatt_char(char.uuid)
                            value_hex = value.hex()
                        except Exception:  # noqa: BLE001
                            value_hex = None
                    chars.append(
                        GattCharacteristic(
                            uuid=char.uuid,
                            service_uuid=service.uuid,
                            properties=set(char.properties),
                            value_hex=value_hex,
                            secure_read=None,
                            secure_write=None,
                            authenticated_read=None,
                            authenticated_write=None,
                            descriptors=[{"uuid": d.uuid} for d in char.descriptors],
                        )
                    )
                profile.services.append(GattService(uuid=service.uuid, characteristics=chars, primary=True))
        return profile

    async def get_pairing_info(self, address: str) -> PairingInfo:
        # bleak does not reliably expose pairing mode/legacy/Secure Connections cross-platform.
        return PairingInfo(address=address, mode=PairingMode.UNKNOWN, secure_connections=None, mitm_protection=None, bonding=None, trusted=None, legacy_pairing=None)

    async def get_classic_sdp(self, address: str) -> list[SdpRecord]:
        # Classic SDP is handled by a BlueZ classic adapter; BLE-only adapter returns none.
        return []

    async def reconnect(self, address: str) -> bool:
        self._require_scope(address)
        _require_bleak()
        try:
            async with BleakClient(address, **self._adapter_kwargs()) as client:  # type: ignore[union-attr]
                return bool(client.is_connected)
        except Exception:  # noqa: BLE001
            return False

    async def is_encrypted(self, address: str) -> bool | None:
        # Not portable via bleak; do not claim encryption.
        return None

    async def is_bonded(self, address: str) -> bool | None:
        return None

    async def read_gatt(self, address: str, service_uuid: str, characteristic_uuid: str) -> bytes:
        self._require_scope(address)
        _require_bleak()
        async with BleakClient(address, **self._adapter_kwargs()) as client:  # type: ignore[union-attr]
            return bytes(await client.read_gatt_char(characteristic_uuid))

    async def write_gatt(self, address: str, service_uuid: str, characteristic_uuid: str, payload: bytes) -> None:
        if self.scope is None:
            raise ScopeViolation("write_gatt requires AuthorizationScope.")
        self.scope.require_authorized(address, active=True)
        if self.owned_only_writes and not self.scope.is_owned(address):
            raise ScopeViolation("write_gatt requires an owned target; authorized-only scope is insufficient.")
        _require_bleak()
        async with BleakClient(address, **self._adapter_kwargs()) as client:  # type: ignore[union-attr]
            await client.write_gatt_char(characteristic_uuid, payload)
