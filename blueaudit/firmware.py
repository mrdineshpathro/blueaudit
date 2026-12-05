"""Read-only static analysis of legally obtained firmware."""
from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import Finding, Severity

SECRET_PATTERNS = [
    re.compile(rb"(?i)(password|passwd|pwd)\s*[=:]\s*[^\s\x00]{1,128}"),
    re.compile(rb"(?i)(api[_-]?key|secret|token)\s*[=:]\s*[^\s\x00]{1,128}"),
    re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    re.compile(rb"(?i)aws_secret_access_key\s*[=:]\s*[^\s\x00]{1,128}"),
]
KNOWN_KEY_MARKERS = [b"-----BEGIN RSA PRIVATE KEY-----", b"-----BEGIN PRIVATE KEY-----", b"-----BEGIN OPENSSH PRIVATE KEY-----"]
EMBEDDED_SIGNATURES = {
    b"\x89PNG\r\n\x1a\n": "PNG",
    b"\xff\xd8\xff": "JPEG",
    b"PK\x03\x04": "ZIP",
    b"\x7fELF": "ELF",
    b"MZ": "PE",
    b"\x1f\x8b": "gzip",
    b"SQLite format 3\x00": "SQLite",
}


@dataclass
class FirmwareAnalysis:
    path: str
    size: int
    original_sha256: str
    strings: list[str]
    findings: list[Finding]
    embedded_signatures: list[str]
    entropy: float
    read_only: bool = True
    modified: bool = False
    signature_verified: bool | None = None
    update_authenticity: str = "unverified"
    cve_matches: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "size": self.size,
            "original_sha256": self.original_sha256,
            "strings_count": len(self.strings),
            "findings": [f.to_dict() for f in self.findings],
            "embedded_signatures": self.embedded_signatures,
            "entropy": self.entropy,
            "read_only": self.read_only,
            "modified": self.modified,
            "signature_verified": self.signature_verified,
            "update_authenticity": self.update_authenticity,
            "cve_matches": self.cve_matches,
        }


def extract_strings(data: bytes, min_len: int = 4) -> list[str]:
    return [m.group().decode("ascii", errors="replace") for m in re.finditer(rb"[ -~]{%d,}" % min_len, data)]


def _credential_type(match: bytes) -> str:
    text = match.decode("ascii", errors="ignore").lower()
    if "password" in text or "passwd" in text or "pwd" in text:
        return "password"
    if "api_key" in text or "api-key" in text or "apikey" in text:
        return "api_key"
    if "secret" in text:
        return "secret"
    if "token" in text:
        return "token"
    if "private key" in text:
        return "private_key"
    if "aws_secret_access_key" in text:
        return "aws_secret_access_key"
    return "credential"


def scan_secrets(data: bytes) -> list[Finding]:
    findings: list[Finding] = []
    for pattern in SECRET_PATTERNS:
        for match in pattern.finditer(data):
            # Do not include matched secret content. Only pattern/offset/length.
            findings.append(
                Finding(
                    title="Hardcoded credential material",
                    severity=Severity.HIGH,
                    description="Firmware contains credential-like material; secret value is not included in report.",
                    evidence={"pattern": pattern.pattern.decode("ascii", errors="replace"), "credential_type": _credential_type(match.group()), "offset": match.start(), "length": match.end() - match.start()},
                    remediation="Remove secrets from firmware; use device-specific provisioning; rotate exposed keys.",
                    confidence="observed",
                    category="firmware-secret",
                )
            )
    for marker in KNOWN_KEY_MARKERS:
        idx = data.find(marker)
        if idx >= 0:
            findings.append(
                Finding(
                    title="Private key material",
                    severity=Severity.CRITICAL,
                    description="Firmware contains private key marker; secret value is not included in report.",
                    evidence={"offset": idx, "marker": marker.decode("ascii", errors="replace")},
                    remediation="Remove private keys; use secure key storage; rotate keys.",
                    confidence="observed",
                    category="firmware-secret",
                )
            )
    return findings


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def analyze_firmware(path: Path | str) -> FirmwareAnalysis:
    p = Path(path)
    data = p.read_bytes()  # read-only; never write to input
    original_sha256 = hashlib.sha256(data).hexdigest()
    strings = extract_strings(data)
    findings = scan_secrets(data)
    embedded: list[str] = [name for sig, name in EMBEDDED_SIGNATURES.items() if sig in data]
    entropy = _entropy(data)
    if embedded:
        findings.append(
            Finding(
                title="Embedded file signature",
                severity=Severity.INFO,
                description=f"Embedded file signatures detected: {', '.join(embedded)}.",
                evidence={"embedded": embedded},
                remediation="Review embedded artifacts; ensure integrity and signing.",
                confidence="observed",
                category="firmware-embedded",
            )
        )
    if entropy > 7.5:
        findings.append(
            Finding(
                title="High entropy region in firmware",
                severity=Severity.LOW,
                description="High entropy may indicate compression/encryption; verify provenance and signing.",
                evidence={"entropy": entropy},
                remediation="Verify firmware signature; document compression; avoid untrusted images.",
                confidence="observed",
                category="firmware-entropy",
            )
        )
    findings.append(
        Finding(
            title="Firmware signature not verified",
            severity=Severity.LOW,
            description="Firmware signature/update authenticity not verified by this read-only scan.",
            evidence={"sha256": original_sha256},
            remediation="Verify vendor signature and hash; update from authenticated source; do not flash in audit.",
            confidence="unverified",
            category="firmware-signature",
        )
    )
    return FirmwareAnalysis(
        path=str(p),
        size=len(data),
        original_sha256=original_sha256,
        strings=strings,
        findings=findings,
        embedded_signatures=embedded,
        entropy=entropy,
        read_only=True,
        modified=False,
        signature_verified=None,
        update_authenticity="unverified",
        cve_matches=[],
    )
