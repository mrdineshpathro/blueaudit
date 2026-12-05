"""PCAP/event statistics. No raw secret output."""
from __future__ import annotations

from collections import Counter
from typing import Any


def pcap_stats(events: list[dict[str, Any]]) -> dict[str, Any]:
    timelines = Counter(str(e.get("timeline", "unknown")) for e in events)
    lengths = [int(e.get("length", 0)) for e in events if isinstance(e.get("length", 0), int)]
    timestamps = sorted(float(e["timestamp"]) for e in events if "timestamp" in e)
    duration = (timestamps[-1] - timestamps[0]) if len(timestamps) >= 2 else 0.0
    return {
        "events": len(events),
        "by_timeline": dict(timelines),
        "malformed": sum(1 for e in events if e.get("malformed")),
        "total_length": sum(lengths),
        "duration": duration,
        "unknown": timelines.get("unknown", 0),
    }
