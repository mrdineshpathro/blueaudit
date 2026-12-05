"""Compare successfully collected, explicitly authorized audit observations."""
from __future__ import annotations

from typing import Any
from .diffing import diff_gatt
from .gatt import GattCharacteristic, GattProfile, GattService
from .scope import AuthorizationScope


def _profile(data: dict[str, Any]) -> GattProfile:
    return GattProfile(address=data['address'], services=[
        GattService(uuid=s['uuid'], characteristics=[GattCharacteristic(
            uuid=c['uuid'], service_uuid=c.get('service_uuid', s['uuid']),
            properties=set(c.get('properties', [])), secure_read=c.get('secure_read'),
            secure_write=c.get('secure_write'), authenticated_read=c.get('authenticated_read'),
            authenticated_write=c.get('authenticated_write')) for c in s.get('characteristics', [])])
        for s in data.get('services', [])])


def compare_authorized_baseline(before: dict[str, Any], after: dict[str, Any], scope: AuthorizationScope) -> list[dict[str, Any]]:
    """No missing-device claims; only compare profiles present on both sides."""
    changes = []
    for category in ('gatt_profiles', 'pairing_infos'):
        old = {str(p['address']).upper(): p for p in before.get(category, []) if isinstance(p, dict) and p.get('address')}
        new = {str(p['address']).upper(): p for p in after.get(category, []) if isinstance(p, dict) and p.get('address')}
        for address in sorted(old.keys() & new.keys()):
            if not scope.is_authorized(address):
                continue
            if category == 'gatt_profiles':
                diff = diff_gatt(_profile(old[address]), _profile(new[address]))
                if diff['changed']:
                    changes.append({'kind': 'gatt_change', 'address': address, 'changes': diff,
                                    'note': 'Observed differences require review; unknown permissions are not secure.'})
            else:
                fields = ('mode', 'secure_connections', 'mitm_protection', 'bonding', 'trusted', 'legacy_pairing')
                changed = {key: {'before': old[address].get(key), 'after': new[address].get(key)}
                           for key in fields if old[address].get(key) != new[address].get(key)}
                if changed:
                    changes.append({'kind': 'pairing_change', 'address': address, 'changes': changed,
                                    'note': 'Unknown values remain unverified; changes are not proof of compromise.'})
    return changes
