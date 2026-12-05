"""Safe, line-oriented rendering for live scan events."""
from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from .redact import redact_sensitive


def _clean(value: Any) -> str:
    # Escape terminal control characters in untrusted device names and evidence.
    text = str(value)
    return ''.join(c if c.isprintable() else f'\\x{ord(c):02x}' for c in text)


def render_event(kind: str, data: dict[str, Any], *, style: str, output: TextIO | None = None) -> None:
    out = output or sys.stdout
    safe = redact_sensitive(data)
    if style == 'json':
        print(json.dumps({'event': kind, 'data': safe}, default=str), file=out, flush=True)
    elif kind == 'device':
        print(f"DEVICE   {_clean(safe.get('address', '?'))}  {_clean(safe.get('name') or '(unnamed)')}  RSSI: {_clean(safe.get('rssi') if safe.get('rssi') is not None else 'unknown')}", file=out, flush=True)
        services = safe.get('advertised_services') or []
        if services:
            print('         Services: ' + ', '.join(_clean(uuid) for uuid in services), file=out, flush=True)
    elif kind == 'finding':
        print(f"FINDING  [{_clean(safe.get('severity', 'unknown')).upper()}] {_clean(safe.get('title', 'unknown'))}\n         {_clean(safe.get('description', ''))}\n         Remediation: {_clean(safe.get('remediation') or 'not provided')}\n         Confidence: {_clean(safe.get('confidence', 'unknown'))}\n         Evidence: {json.dumps(safe.get('evidence', {}), ensure_ascii=True, default=str)}", file=out, flush=True)
    elif kind == 'note':
        print(f"NOTE     {_clean(safe.get('message', ''))}", file=out, flush=True)
    elif kind == 'scan_started':
        print(f"Scanning for {_clean(safe.get('timeout_seconds'))} seconds (active audit: {_clean(safe.get('active'))})...", file=out, flush=True)
    elif kind == 'scan_complete':
        print(f"Complete: {_clean(safe.get('devices'))} devices, {_clean(safe.get('findings'))} findings. Severity: {json.dumps(safe.get('severity_counts', {}))}", file=out, flush=True)
    else:
        # JSON escaping protects the terminal from control sequences in nested data.
        print(f"{_clean(kind).upper()}  {json.dumps(safe, ensure_ascii=True, default=str)}", file=out, flush=True)
