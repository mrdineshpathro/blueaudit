"""Read-only local firmware SBOM-style output; no secret values; no flashing."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .firmware import analyze_firmware


def firmware_sbom(path: Path | str) -> dict[str, Any]:
    analysis = analyze_firmware(path)
    return {
        "format": "CycloneDX-style-local-json",
        "read_only": True,
        "modified": False,
        "sha256": analysis.original_sha256,
        "size": analysis.size,
        "components": [{"type": "file", "name": Path(path).name, "hashes": [{"alg": "SHA-256", "content": analysis.original_sha256}]}],
        "embedded_signatures": analysis.embedded_signatures,
        "secret_findings": [
            {k: v for k, v in f.to_dict().items() if k not in {"evidence"} or not isinstance(v, dict)} for f in analysis.findings if f.category == "firmware-secret"
        ],
        "secret_values_included": False,
        "firmware_flashed": False,
    }
