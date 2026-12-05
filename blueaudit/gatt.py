"""GATT enumeration, permission inspection, and findings."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .models import Finding, Severity

WRITE_PROPERTIES = {"write", "write_without_response"}
READ_PROPERTIES = {"read"}
NOTIFY_PROPERTIES = {"notify", "indicate"}


@dataclass
class GattCharacteristic:
    uuid: str
    service_uuid: str
    properties: set[str] = field(default_factory=set)
    value_hex: str | None = None
    secure_read: bool | None = None
    secure_write: bool | None = None
    authenticated_read: bool | None = None
    authenticated_write: bool | None = None
    descriptors: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "uuid": self.uuid,
            "service_uuid": self.service_uuid,
            "properties": sorted(self.properties),
            "value_hex": self.value_hex,
            "secure_read": self.secure_read,
            "secure_write": self.secure_write,
            "authenticated_read": self.authenticated_read,
            "authenticated_write": self.authenticated_write,
            "descriptors": self.descriptors,
        }


@dataclass
class GattService:
    uuid: str
    characteristics: list[GattCharacteristic] = field(default_factory=list)
    primary: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "uuid": self.uuid,
            "primary": self.primary,
            "characteristics": [c.to_dict() for c in self.characteristics],
        }


@dataclass
class GattProfile:
    address: str
    services: list[GattService] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"address": self.address, "services": [s.to_dict() for s in self.services]}


@dataclass
class GattPermissionReport:
    can_read: bool
    can_write: bool
    can_notify: bool
    can_indicate: bool
    write_without_response: bool
    encryption_required_read: bool | None
    encryption_required_write: bool | None
    authenticated_read: bool | None
    authenticated_write: bool | None

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


def inspect_permissions(characteristic: GattCharacteristic) -> GattPermissionReport:
    props = characteristic.properties
    can_write = bool(props & WRITE_PROPERTIES)
    can_read = bool(props & READ_PROPERTIES)
    can_notify = "notify" in props
    can_indicate = "indicate" in props
    write_without_response = "write_without_response" in props

    enc_read: bool | None
    if not can_read:
        enc_read = None
    elif characteristic.secure_read is True or characteristic.authenticated_read is True:
        enc_read = True
    elif characteristic.secure_read is False and characteristic.authenticated_read is not True:
        enc_read = False
    else:
        enc_read = None

    enc_write: bool | None
    if not can_write:
        enc_write = None
    elif characteristic.secure_write is True or characteristic.authenticated_write is True:
        enc_write = True
    elif characteristic.secure_write is False and characteristic.authenticated_write is not True:
        enc_write = False
    else:
        enc_write = None

    return GattPermissionReport(
        can_read=can_read,
        can_write=can_write,
        can_notify=can_notify,
        can_indicate=can_indicate,
        write_without_response=write_without_response,
        encryption_required_read=enc_read,
        encryption_required_write=enc_write,
        authenticated_read=characteristic.authenticated_read,
        authenticated_write=characteristic.authenticated_write,
    )


def gatt_findings(profile: GattProfile) -> list[Finding]:
    findings: list[Finding] = []
    address = profile.address
    for service in profile.services:
        if service.uuid.lower().startswith("0000fff"):
            findings.append(
                Finding(
                    title="Custom/vendor service exposed",
                    severity=Severity.LOW,
                    description="Vendor-specific GATT service is visible; verify necessity and access controls.",
                    evidence={"address": address, "service_uuid": service.uuid},
                    remediation="Expose only required services; require pairing/encryption.",
                    confidence="observed",
                    category="gatt-exposed-service",
                )
            )
        for char in service.characteristics:
            perms = inspect_permissions(char)
            evidence = {
                "address": address,
                "service_uuid": service.uuid,
                "characteristic_uuid": char.uuid,
                "properties": sorted(char.properties),
            }
            if perms.can_write and perms.encryption_required_write is False:
                findings.append(
                    Finding(
                        title="Write access does not require encryption",
                        severity=Severity.HIGH,
                        description="Write access is available without encrypted/authenticated link.",
                        evidence=evidence,
                        remediation="Require encryption and authentication for writes.",
                        confidence="observed",
                        category="gatt-permission",
                    )
                )
            elif perms.can_write and perms.encryption_required_write is None:
                findings.append(
                    Finding(
                        title="Writable GATT characteristic encryption requirement unverified",
                        severity=Severity.MEDIUM,
                        description="Write access exists; could not confirm encryption requirement.",
                        evidence=evidence,
                        remediation="Verify secure write requirement; require encryption.",
                        confidence="unverified",
                        category="gatt-permission",
                    )
                )
            if perms.write_without_response:
                findings.append(
                    Finding(
                        title="Write-without-response supported",
                        severity=Severity.LOW,
                        description="Client can write without confirmation; verify validation and access control.",
                        evidence=evidence,
                        remediation="Validate inputs; require encryption; consider disabling if unused.",
                        confidence="observed",
                        category="gatt-permission",
                    )
                )
            if perms.can_read and perms.encryption_required_read is False:
                findings.append(
                    Finding(
                        title="Readable GATT characteristic does not require encryption",
                        severity=Severity.INFO,
                        description="Read access available without encrypted/authenticated link; verify data sensitivity.",
                        evidence=evidence,
                        remediation="Require encryption for sensitive reads.",
                        confidence="observed",
                        category="gatt-permission",
                    )
                )
            elif perms.can_read and perms.encryption_required_read is None:
                findings.append(Finding(
                    title="Readable GATT characteristic encryption requirement unverified",
                    severity=Severity.INFO,
                    description="Read capability is advertised, but its encryption requirement is unknown.",
                    evidence=evidence,
                    remediation="Check the device configuration and verify protections for sensitive data.",
                    confidence="unverified", category="gatt-permission"))
    return findings
