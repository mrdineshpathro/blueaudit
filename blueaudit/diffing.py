"""Snapshot/diff, GATT drift, classic profile drift, and finding baseline."""
from __future__ import annotations

from typing import Any

from .classic import SdpRecord, classify_classic_profiles
from .gatt import GattProfile
from .models import Device


def _dev_key(d: Device) -> str:
    return d.address.upper()


def diff_devices(before: list[Device], after: list[Device]) -> dict[str, Any]:
    b = {_dev_key(d): d for d in before}
    a = {_dev_key(d): d for d in after}
    added = sorted(set(a) - set(b))
    removed = sorted(set(b) - set(a))
    changed = []
    for key in sorted(set(a) & set(b)):
        bd = b[key].to_dict()
        ad = a[key].to_dict()
        fields = [k for k in bd if bd[k] != ad.get(k)]
        if fields:
            changed.append({"address": key, "fields": fields, "before": {k: bd[k] for k in fields}, "after": {k: ad.get(k) for k in fields}})
    return {"added": added, "removed": removed, "changed": changed, "unchanged": len(set(a) & set(b)) - len(changed)}


def diff_gatt(before: GattProfile, after: GattProfile) -> dict[str, Any]:
    def shape(p: GattProfile) -> dict[str, Any]:
        out = {}
        for s in p.services:
            for c in s.characteristics:
                out[(s.uuid, c.uuid)] = {
                    "properties": sorted(c.properties),
                    "secure_read": c.secure_read,
                    "secure_write": c.secure_write,
                    "authenticated_read": c.authenticated_read,
                    "authenticated_write": c.authenticated_write,
                }
        return out
    b = shape(before)
    a = shape(after)
    changed = [k for k in b.keys() & a.keys() if b[k] != a[k]]
    before_services = {service.uuid for service in before.services}
    after_services = {service.uuid for service in after.services}
    added_services = sorted(after_services - before_services)
    removed_services = sorted(before_services - after_services)
    return {
        "added": sorted(a.keys() - b.keys()),
        "removed": sorted(b.keys() - a.keys()),
        "added_services": added_services,
        "removed_services": removed_services,
        "changed_items": [{"service_uuid": k[0], "characteristic_uuid": k[1], "before": b[k], "after": a[k]} for k in sorted(changed)],
        "changed": bool(changed or (a.keys() - b.keys()) or (b.keys() - a.keys()) or added_services or removed_services),
    }


def classic_profile_diff(before: list[SdpRecord], after: list[SdpRecord]) -> dict[str, Any]:
    b = classify_classic_profiles(before).to_dict()
    a = classify_classic_profiles(after).to_dict()
    changed = [k for k in b if b[k] != a.get(k)]
    return {"before": b, "after": a, "changed_fields": changed, "changed": bool(changed)}


def finding_baseline(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return findings


def _finding_key(f: dict[str, Any]) -> str:
    return "|".join([str(f.get("category", "")), str(f.get("title", "")), str(f.get("evidence", {}).get("address", ""))])


def finding_diff(baseline: list[dict[str, Any]], current: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    b = {_finding_key(f): f for f in baseline}
    c = {_finding_key(f): f for f in current}
    return {
        "new": [c[k] for k in c.keys() - b.keys()],
        "fixed": [b[k] for k in b.keys() - c.keys()],
        "regressed": [c[k] for k in c.keys() & b.keys() if c[k].get("severity") != b[k].get("severity")],
        "unchanged": [c[k] for k in c.keys() & b.keys() if c[k].get("severity") == b[k].get("severity")],
    }
