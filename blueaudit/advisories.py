"""Optional offline advisory import. No network; no fabricated CVE matches."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def load_offline_advisories(path: Path | str) -> list[dict[str, Any]]:
    data = json.loads(Path(path).read_text())
    if isinstance(data, dict):
        data = data.get("advisories", [])
    return [x for x in data if isinstance(x, dict)]


def match_advisories(
    packages: list[dict[str, Any]],
    advisories: list[dict[str, Any]],
    package: str | None = None,
    version: str | None = None,
) -> list[dict[str, Any]]:
    # Existing call style match_advisories(packages, advisories, pkg, version) not needed; accept explicit lists.
    advs = advisories
    if package is not None and version is not None:
        packages = [{"package": package, "version": version}]
    matches: list[dict[str, Any]] = []
    for adv in advs:
        pkg_name = adv.get("package") or adv.get("name")
        ver = adv.get("version")
        # Missing identifiers are not wildcards; only exact evidence is actionable.
        if not isinstance(pkg_name, str) or not pkg_name.strip() or not isinstance(ver, str) or not ver.strip():
            continue
        for pkg in packages:
            if pkg_name != (pkg.get("package") or pkg.get("name")) or ver != pkg.get("version"):
                continue
            matches.append(adv)
            break
    return matches


def explain_advisory_matches(advisories: list[dict[str, Any]], package: str, version: str) -> dict[str, Any]:
    """Describe exact local matches without assuming the supplied identity is verified."""
    matches = match_advisories([], advisories, package=package, version=version)
    return {
        "input": {"package": package, "version": version, "source": "user supplied"},
        "matches": [{"advisory": item, "confidence": "possible_exact_match",
                     "evidence": {"package": package, "version": version},
                     "note": "Identity, applicability and advisory provenance require independent verification."}
                    for item in matches],
        "vulnerability_confirmed": False,
        "note": "No match does not establish security; advisory data may be incomplete or outdated.",
    }
