"""Explicitly maintained local inventory; entries never grant scan authorization."""
from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path


def normalize_address(address: str) -> str:
    address = address.strip().upper().replace('-', ':')
    if not re.fullmatch(r'(?:[0-9A-F]{2}:){5}[0-9A-F]{2}', address):
        raise ValueError('Expected a Bluetooth address like AA:BB:CC:DD:EE:FF.')
    return address


class Inventory:
    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        if self.path != ':memory:':
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path)
        self.conn.execute('''CREATE TABLE IF NOT EXISTS inventory (
            address TEXT PRIMARY KEY, name TEXT NOT NULL, ownership TEXT NOT NULL,
            tags TEXT NOT NULL, notes TEXT NOT NULL)''')
        columns = {row[1] for row in self.conn.execute('PRAGMA table_info(inventory)')}
        if 'last_seen' not in columns:
            self.conn.execute('ALTER TABLE inventory ADD COLUMN last_seen REAL')
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def put(self, address: str, name: str, ownership: str, tags: list[str], notes: str) -> None:
        address = normalize_address(address)
        if ownership not in {'owned', 'authorized', 'unknown'}:
            raise ValueError('Ownership must be owned, authorized, or unknown.')
        if not all(isinstance(item, str) for item in tags):
            raise ValueError('Tags must be strings.')
        with self.conn:
            self.conn.execute('''INSERT INTO inventory (address, name, ownership, tags, notes) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(address) DO UPDATE SET name=excluded.name, ownership=excluded.ownership,
                tags=excluded.tags, notes=excluded.notes''',
                (address, name, ownership, json.dumps(tags), notes))

    def list(self) -> list[dict]:
        rows = self.conn.execute('SELECT address, name, ownership, tags, notes, last_seen FROM inventory ORDER BY address')
        return [dict(address=a, name=n, ownership=o, tags=json.loads(t), notes=notes, last_seen=last) for a, n, o, t, notes, last in rows]

    def observe(self, addresses: list[str], timestamp: float) -> dict[str, list[str]]:
        """Record only existing entries; missing means not observed in this scan."""
        known = {entry['address'] for entry in self.list()}
        observed = set()
        for address in addresses:
            try:
                observed.add(normalize_address(address))
            except ValueError:
                continue  # Some platforms use opaque identifiers instead of MACs.
        seen = known & observed
        with self.conn:
            self.conn.executemany('UPDATE inventory SET last_seen=? WHERE address=?',
                                  [(timestamp, addr) for addr in seen])
        return {'known_seen': sorted(seen), 'not_seen': sorted(known - observed),
                'unrecognized': sorted(observed - known)}

    def remove(self, address: str) -> bool:
        with self.conn:
            return self.conn.execute('DELETE FROM inventory WHERE address=?', (normalize_address(address),)).rowcount > 0
