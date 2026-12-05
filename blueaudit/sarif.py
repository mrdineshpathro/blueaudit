"""Local SARIF 2.1.0 output. No remote assets; no secret output."""
from __future__ import annotations

import json
from typing import Any

from .redact import redact_sensitive

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def render_sarif(findings: list[dict[str, Any]], tool_name: str = "blueaudit") -> str:
    safe = redact_sensitive(findings)
    results = []
    for finding in safe:
        results.append(
            {
                "ruleId": finding.get("category", "blueaudit"),
                "level": SARIF_LEVEL.get(str(finding.get("severity", "info")).lower(), "note"),
                "message": {"text": str(finding.get("title", "")) + ": " + str(finding.get("description", ""))},
                "properties": {"severity": finding.get("severity"), "confidence": finding.get("confidence"), "remediation": finding.get("remediation")},
            }
        )
    sarif = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": [{"tool": {"driver": {"name": tool_name, "informationUri": None}}, "results": results}]}
    return json.dumps(sarif, indent=2, default=str)
