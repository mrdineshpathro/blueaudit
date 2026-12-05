"""Continuous authorized monitoring. No individual tracking or location inference."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from .adapters.base import BluetoothAdapter
from .classifier import classify_device, proximity_label, rssi_fluctuation
from .models import Device
from .scope import AuthorizationScope

SleepFn = Callable[[float], Awaitable[None]]


@dataclass
class MonitorSample:
    timestamp: float
    devices: list[Device]
    rssi_by_address: dict[str, int]
    proximity_by_address: dict[str, str]
    fluctuation_by_address: dict[str, dict[str, float | int | None]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "devices": [d.to_dict() for d in self.devices],
            "rssi_by_address": self.rssi_by_address,
            "proximity_by_address": self.proximity_by_address,
            "fluctuation_by_address": self.fluctuation_by_address,
        }


async def monitor_devices(
    adapter: BluetoothAdapter,
    scope: AuthorizationScope,
    max_samples: int = 10,
    interval: float = 1.0,
    timeout: float = 5.0,
    sleep: SleepFn = asyncio.sleep,
    on_sample: Callable[[MonitorSample], None] | None = None,
) -> list[MonitorSample]:
    samples: list[MonitorSample] = []
    history: dict[str, list[int]] = {}
    count = max(0, int(max_samples))
    for _ in range(count):
        devices = await adapter.discover(timeout=timeout)
        for device in devices:
            device.device_type = classify_device(device)
        rssi_by_address: dict[str, int] = {}
        for device in devices:
            if device.rssi is not None:
                history.setdefault(device.address, []).append(device.rssi)
                rssi_by_address[device.address] = device.rssi
        proximity = {addr: proximity_label(rssi) for addr, rssi in rssi_by_address.items()}
        fluctuation = {addr: rssi_fluctuation(vals) for addr, vals in history.items()}
        samples.append(
            MonitorSample(
                timestamp=asyncio.get_event_loop().time(),
                devices=devices,
                rssi_by_address=rssi_by_address,
                proximity_by_address=proximity,
                fluctuation_by_address=fluctuation,
            )
        )
        if on_sample is not None:
            on_sample(samples[-1])
        if len(samples) < count and interval > 0:
            await sleep(interval)
    return samples


def observe_address_rotation(events: list[dict[str, Any]], scope_addresses: set[str]) -> dict[str, Any]:
    """Observe in-scope address rotation only; never deanonymize individuals."""
    norm_scope = {a.strip().upper().replace("-", ":").replace(".", ":") for a in scope_addresses}
    scoped = [e for e in events if str(e.get("address", "")).strip().upper().replace("-", ":").replace(".", ":") in norm_scope]
    addresses = sorted({str(e.get("address", "")).upper() for e in scoped})
    return {
        "distinct_addresses": len(addresses),
        "addresses": addresses,
        "events_considered": len(scoped),
        "in_scope_only": True,
        "deanonymized": False,
        "notes": ["Address rotation observation is not individual tracking; no claim of deanonymization."],
    }
