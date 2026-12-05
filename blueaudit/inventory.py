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
            self.conn.execute('''INSERT INTO inventory VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(address) DO UPDATE SET name=excluded.name, ownership=excluded.ownership,
                tags=excluded.tags, notes=excluded.notes''',
                (address, name, ownership, json.dumps(tags), notes))

    def list(self) -> list[dict]:
        rows = self.conn.execute('SELECT address, name, ownership, tags, notes FROM inventory ORDER BY address')
        return [dict(address=a, name=n, ownership=o, tags=json.loads(t), notes=notes) for a, n, o, t, notes in rows]

    def remove(self, address: str) -> bool:
        with self.conn:
            return self.conn.execute('DELETE FROM inventory WHERE address=?', (normalize_address(address),)).rowcount > 0
