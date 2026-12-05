"""Read-only local replay + annotations. No replay against devices; no evidence mutation; no raw secret output."""
from __future__ import annotations

from typing import Any

SENSITIVE = {"raw_hex", "payload_hex", "data_hex", "value_hex", "secret", "token", "password", "pin", "key", "ltk", "irk"}


def replay_pcap_annotations(events: list[dict[str, Any]], annotations: dict[int, str] | None = None) -> list[dict[str, Any]]:
    annotations = annotations or {}
    out: list[dict[str, Any]] = []
    for idx, event in enumerate(events):
        safe = {k: v for k, v in event.items() if k not in SENSITIVE}
        safe["annotation"] = annotations.get(idx)
        safe["replayed_read_only"] = True
        out.append(safe)
    return out
