"""Combine scanning, auditing, analysis, and finding generation."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from .adapters.base import BluetoothAdapter
from .advertising import privacy_findings
from .classic import ClassicProfiles, classic_findings
from .classifier import classify_device
from .gatt import GattProfile, gatt_findings
from .models import Device, Finding
from .pairing import PairingInfo, audit_pairing
from .redact import redact_sensitive
from .scope import AuthorizationScope, ScopeViolation


@dataclass
class AuditResult:
    devices: list[Device] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    gatt_profiles: list[GattProfile] = field(default_factory=list)
    pairing_infos: list[PairingInfo] = field(default_factory=list)
    classic_profiles: list[ClassicProfiles] = field(default_factory=list)
    timeline: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = {
            "devices": [d.to_dict() for d in self.devices],
            "findings": [f.to_dict() for f in self.findings],
            "gatt_profiles": [g.to_dict() for g in self.gatt_profiles],
            "pairing_infos": [
                {
                    "address": p.address,
                    "mode": p.mode.value,
                    "secure_connections": p.secure_connections,
                    "mitm_protection": p.mitm_protection,
                    "bonding": p.bonding,
                    "trusted": p.trusted,
                    "legacy_pairing": p.legacy_pairing,
                }
                for p in self.pairing_infos
            ],
            "classic_profiles": [c.to_dict() for c in self.classic_profiles],
            "timeline": self.timeline,
            "notes": self.notes,
        }
        return redact_sensitive(data)


async def run_pipeline(
    adapter: BluetoothAdapter,
    scope: AuthorizationScope,
    timeout: float = 5.0,
    active: bool = False,
    classic: bool = True,
    on_event: Callable[[str, dict[str, Any]], None] | None = None,
) -> AuditResult:
    result = AuditResult()
    if hasattr(adapter, "scope"):
        adapter.scope = scope  # type: ignore[attr-defined]
    def emit(kind: str, data: dict[str, Any]) -> None:
        if on_event:
            on_event(kind, redact_sensitive(data))

    def discovered(device: Device) -> None:
        device.device_type = classify_device(device)
        emit("device", device.to_dict())

    streamed = on_event is not None and callable(getattr(adapter, "discover_stream", None))
    try:
        if streamed:
            devices = await adapter.discover_stream(timeout=timeout, on_device=discovered)  # type: ignore[attr-defined]
        else:
            devices = await adapter.discover(timeout=timeout)
    except Exception as exc:  # noqa: BLE001
        result.notes.append(f"Discovery failed; returning empty safe result: {exc}")
        return result
    for device in devices:
        device.device_type = classify_device(device)
        if not streamed:
            discovered(device)
        result.devices.append(device)
        findings = privacy_findings(device)
        result.findings.extend(findings)
        for finding in findings:
            emit("finding", finding.to_dict())

    if active:
        for device in list(result.devices):
            try:
                scope.require_authorized(device.address, active=True)
            except ScopeViolation:
                note = f"Target not authorized; skipped active audit for {device.address}."
                result.notes.append(note)
                emit("note", {"message": note})
                continue

            try:
                gatt = await adapter.gatt_enumerate(device.address)
                result.gatt_profiles.append(gatt)
                emit("gatt", gatt.to_dict())
                findings = gatt_findings(gatt)
                result.findings.extend(findings)
                for finding in findings:
                    emit("finding", finding.to_dict())
            except Exception as exc:  # noqa: BLE001
                note = f"GATT enumeration failed for {device.address}: {exc}"
                result.notes.append(note)
                emit("note", {"message": note})

            try:
                pairing = await adapter.get_pairing_info(device.address)
                result.pairing_infos.append(pairing)
                findings = audit_pairing(pairing)
                result.findings.extend(findings)
                emit("pairing", {"address": pairing.address, "mode": pairing.mode.value, "secure_connections": pairing.secure_connections, "mitm_protection": pairing.mitm_protection, "bonding": pairing.bonding, "trusted": pairing.trusted, "legacy_pairing": pairing.legacy_pairing})
                for finding in findings:
                    emit("finding", finding.to_dict())
            except Exception as exc:  # noqa: BLE001
                note = f"Pairing audit failed for {device.address}: {exc}"
                result.notes.append(note)
                emit("note", {"message": note})

            if classic and device.classic:
                try:
                    sdp = await adapter.get_classic_sdp(device.address)
                    findings = classic_findings(sdp, None)
                    result.findings.extend(findings)
                    for finding in findings:
                        emit("finding", finding.to_dict())
                    # Recover profile object from evidence generated by classic_findings is lossy; recompute.
                    from .classic import classify_classic_profiles

                    classic_profile = classify_classic_profiles(sdp)
                    result.classic_profiles.append(classic_profile)
                    emit("classic", classic_profile.to_dict())
                except Exception as exc:  # noqa: BLE001
                    note = f"Classic SDP inspection failed for {device.address}: {exc}"
                    result.notes.append(note)
                    emit("note", {"message": note})

    return result
