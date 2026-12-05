"""Optional local SQLite history. No secrets, PINs, raw keys, or raw payloads stored."""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any


class DeviceHistory:
    def __init__(self, db_path: Path | str = ":memory:") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.db_path)
        self.conn.execute("CREATE TABLE IF NOT EXISTS rssi (address TEXT, ts REAL, rssi INTEGER)")
        self.conn.execute("CREATE TABLE IF NOT EXISTS advertising (address TEXT, ts REAL, ad_type TEXT, parsed_json TEXT)")
        self.conn.commit()

    def record_rssi(self, address: str, rssi: int, timestamp: float) -> None:
        self.conn.execute("INSERT INTO rssi VALUES (?,?,?)", (address, timestamp, rssi))
        self.conn.commit()

    def record_advertising(self, address: str, timestamp: float, ad_type: str | None, parsed: dict[str, Any] | None) -> None:
        # Do not store payload_hex, raw_hex, manufacturer data, service data, secrets, PINs.
        safe = {k: v for k, v in (parsed or {}).items() if k not in {"payload_hex", "raw_hex", "manufacturer_data", "service_data", "secret", "token", "password", "pin"}}
        import json
        self.conn.execute("INSERT INTO advertising VALUES (?,?,?,?)", (address, timestamp, ad_type, json.dumps(safe, default=str)))
        self.conn.commit()

    def rssi_timeline(self, address: str) -> list[dict[str, Any]]:
        cur = self.conn.execute("SELECT ts, rssi FROM rssi WHERE address=? ORDER BY ts", (address,))
        return [{"timestamp": row[0], "rssi": row[1]} for row in cur.fetchall()]

    def purge(self) -> None:
        self.conn.execute("DELETE FROM rssi")
        self.conn.execute("DELETE FROM advertising")
        self.conn.commit()

    def retain_last_n(self, n: int) -> None:
        self.conn.execute("DELETE FROM rssi WHERE rowid NOT IN (SELECT rowid FROM rssi ORDER BY ts DESC LIMIT ?)", (max(0, n),))
        self.conn.commit()
