"""In-memory adapter for tests, dry runs, and offline demos."""
from __future__ import annotations

from ..classic import SdpRecord
from ..gatt import GattProfile
from ..models import Device
from ..pairing import PairingInfo, PairingMode


class FakeAdapter:
    def __init__(
        self,
        devices: list[Device] | None = None,
        gatt_profiles: dict[str, GattProfile] | None = None,
        pairing_info: dict[str, PairingInfo] | None = None,
        classic_sdp: dict[str, list[SdpRecord]] | None = None,
        encrypted: bool | None = True,
        reconnect: bool = True,
    ) -> None:
        self.devices = devices or []
        self.gatt_profiles = gatt_profiles or {}
        self.pairing_info = pairing_info or {}
        self.classic_sdp = classic_sdp or {}
        self.encrypted = encrypted
        self.reconnect_result = reconnect
        self.gatt_values: dict[tuple[str, str, str], bytes] = {}
        self.writes: list[tuple[str, str, str, bytes]] = []

    async def discover(self, timeout: float = 5.0) -> list[Device]:
        return list(self.devices)

    async def gatt_enumerate(self, address: str) -> GattProfile:
        return self.gatt_profiles.get(address, GattProfile(address=address, services=[]))

    async def get_pairing_info(self, address: str) -> PairingInfo:
        return self.pairing_info.get(address, PairingInfo(address=address, mode=PairingMode.UNKNOWN))

    async def get_classic_sdp(self, address: str) -> list[SdpRecord]:
        return list(self.classic_sdp.get(address, []))

    async def reconnect(self, address: str) -> bool:
        return self.reconnect_result

    async def is_encrypted(self, address: str) -> bool | None:
        return self.encrypted

    async def is_bonded(self, address: str) -> bool | None:
        return None

    async def read_gatt(self, address: str, service_uuid: str, characteristic_uuid: str) -> bytes:
        return self.gatt_values.get((address, service_uuid, characteristic_uuid), b"")

    async def write_gatt(self, address: str, service_uuid: str, characteristic_uuid: str, payload: bytes) -> None:
        self.writes.append((address, service_uuid, characteristic_uuid, payload))
        self.gatt_values[(address, service_uuid, characteristic_uuid)] = payload
