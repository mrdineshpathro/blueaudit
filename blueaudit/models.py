"""Core data model for Bluetooth security auditing."""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from .redact import redact_sensitive


class DeviceType(str, Enum):
    UNKNOWN = "unknown"
    HEADPHONES = "headphones"
    EARBUDS = "earbuds"
    TWS_EARBUDS = "tws_earbuds"
    SPEAKER = "speaker"
    PHONE = "phone"
    COMPUTER = "computer"
    WEARABLE = "wearable"
    OTHER = "other"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


def _enum_value(value: Any) -> Any:
    return value.value if isinstance(value, Enum) else value


@dataclass
class Device:
    address: str
    name: str | None = None
    device_type: DeviceType = DeviceType.UNKNOWN
    address_type: str | None = None
    rssi: int | None = None
    discoverable: bool | None = None
    connectable: bool | None = None
    paired: bool | None = None
    bonded: bool | None = None
    classic: bool = False
    ble: bool = True
    advertised_services: list[str] = field(default_factory=list)
    manufacturer_data: dict[int, bytes] = field(default_factory=dict)
    service_data: dict[str, bytes] = field(default_factory=dict)
    class_of_device: int | None = None
    appearance: int | None = None
    confidence: str = "unknown"
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": self.address,
            "name": self.name,
            "device_type": _enum_value(self.device_type),
            "address_type": self.address_type,
            "rssi": self.rssi,
            "discoverable": self.discoverable,
            "connectable": self.connectable,
            "paired": self.paired,
            "bonded": self.bonded,
            "classic": self.classic,
            "ble": self.ble,
            "advertised_services": list(self.advertised_services),
            "manufacturer_data": {str(k): v.hex() for k, v in self.manufacturer_data.items()},
            "service_data": {k: v.hex() for k, v in self.service_data.items()},
            "class_of_device": self.class_of_device,
            "appearance": self.appearance,
            "confidence": self.confidence,
            "notes": list(self.notes),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Device":
        return cls(
            address=data["address"],
            name=data.get("name"),
            device_type=DeviceType(data.get("device_type", DeviceType.UNKNOWN.value)),
            address_type=data.get("address_type"),
            rssi=data.get("rssi"),
            discoverable=data.get("discoverable"),
            connectable=data.get("connectable"),
            paired=data.get("paired"),
            bonded=data.get("bonded"),
            classic=data.get("classic", False),
            ble=data.get("ble", True),
            advertised_services=list(data.get("advertised_services", [])),
            manufacturer_data={int(k): bytes.fromhex(v) for k, v in data.get("manufacturer_data", {}).items()},
            service_data={k: bytes.fromhex(v) for k, v in data.get("service_data", {}).items()},
            class_of_device=data.get("class_of_device"),
            appearance=data.get("appearance"),
            confidence=data.get("confidence", "unknown"),
            notes=list(data.get("notes", [])),
        )


@dataclass
class AdvertisingEvent:
    address: str
    timestamp: float
    rssi: int | None
    payload: bytes
    ad_type: str | None = None
    parsed: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": self.address,
            "timestamp": self.timestamp,
            "rssi": self.rssi,
            "payload_hex": self.payload.hex(),
            "ad_type": self.ad_type,
            "parsed": self.parsed,
        }


@dataclass
class Finding:
    title: str
    severity: Severity
    description: str
    evidence: dict[str, Any] = field(default_factory=dict)
    remediation: str = ""
    confidence: str = "unknown"
    category: str = "general"
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    references: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        out = {
            "id": self.id,
            "title": self.title,
            "severity": _enum_value(self.severity),
            "description": self.description,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "confidence": self.confidence,
            "category": self.category,
            "references": list(self.references),
        }
        # ensure callers can't serialize secret-bearing evidence by accident
        return redact_sensitive(out)
