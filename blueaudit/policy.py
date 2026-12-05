"""Configurable policy. Cannot weaken authorization or secret safety."""
from __future__ import annotations

from typing import Any

from .redact import redact_sensitive

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
UNKNOWN_SEVERITY_RANK = 999
DEFAULT_MINIMUM_SEVERITY = "info"


def _severity_rank(value: Any, *, unknown_fail_closed: bool = True) -> int:
    severity = str(value if value is not None else "unknown").strip().lower()
    if severity in SEVERITY_ORDER:
        return SEVERITY_ORDER[severity]
    if severity in {"unknown", "unverified"}:
        return UNKNOWN_SEVERITY_RANK
    return UNKNOWN_SEVERITY_RANK if unknown_fail_closed else 0


def evaluate_policy(findings: list[dict[str, Any]], policy: dict[str, Any]) -> dict[str, Any]:
    minimum_raw = policy.get("minimum_severity", DEFAULT_MINIMUM_SEVERITY)
    minimum_key = str(minimum_raw if minimum_raw is not None else DEFAULT_MINIMUM_SEVERITY).strip().lower()
    if minimum_key not in SEVERITY_ORDER:
        return redact_sensitive(
            {
                "violations": list(findings),
                "passed": False,
                "cannot_weaken_authorization": True,
                "cannot_disable_secret_redaction": True,
                "error": f"Unknown minimum_severity {minimum_raw!r}; fail closed.",
            }
        )

    min_sev = SEVERITY_ORDER[minimum_key]
    exceptions = set(policy.get("exceptions", []))
    violations = []
    for finding in findings:
        if finding.get("id") in exceptions or finding.get("title") in exceptions:
            continue
        if _severity_rank(finding.get("severity", "unknown")) >= min_sev:
            violations.append(finding)

    return redact_sensitive(
        {
            "violations": violations,
            "passed": not violations,
            "cannot_weaken_authorization": True,
            "cannot_disable_secret_redaction": True,
        }
    )
