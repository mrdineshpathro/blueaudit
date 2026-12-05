"""Local-first JSON, self-contained HTML, and minimal PDF reporting."""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .orchestrator import AuditResult
from .redact import redact_sensitive

SCHEMA = "blueaudit-report-v1"


def _base(result: AuditResult, tool_name: str) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "tool": tool_name,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scope": "authorized owned/authorized testing only; local report; no telemetry",
        "summary": {
            "devices": len(result.devices),
            "findings": len(result.findings),
            "gatt_profiles": len(result.gatt_profiles),
            "pairing_infos": len(result.pairing_infos),
            "classic_profiles": len(result.classic_profiles),
        },
        **result.to_dict(),
    }


def render_json(result: AuditResult, tool_name: str = "blueaudit") -> str:
    return json.dumps(redact_sensitive(_base(result, tool_name)), indent=2, sort_keys=True, default=str)


def render_csv(result: AuditResult) -> str:
    import csv
    import io

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "title", "severity", "category", "description", "remediation", "confidence"])
    for f in result.findings:
        writer.writerow([f.id, f.title, f.severity.value, f.category, f.description, f.remediation, f.confidence])
    return buf.getvalue()


def render_markdown(result: AuditResult, tool_name: str = "blueaudit") -> str:
    lines = [f"# {tool_name} audit report", "", f"Schema: {SCHEMA}", "Authorized owned/authorized testing only. Unknown/unverified not secure.", ""]
    lines.append(f"Devices: {len(result.devices)} Findings: {len(result.findings)}")
    for finding in result.findings:
        lines.append(f"- **{finding.severity.value}** `{finding.category}` {finding.title}: {finding.description} Remediation: {finding.remediation}")
    return "\n".join(lines) + "\n"


def render_html(result: AuditResult, tool_name: str = "blueaudit", own_links: list[str] | None = None) -> str:
    data = _base(result, tool_name)
    findings_html = "".join(
        f"<li><strong>{html.escape(f.title)}</strong> "
        f"<span class='sev {html.escape(f.severity.value)}'>{html.escape(f.severity.value)}</span><br>"
        f"{html.escape(f.description)}<br><em>{html.escape(f.remediation)}</em></li>"
        for f in result.findings
    )
    devices_html = "".join(
        f"<li>{html.escape(d.name or 'unknown')} ({html.escape(d.address)}) — {html.escape(d.device_type.value)}</li>" for d in result.devices
    )
    links = "".join(f"<li>{html.escape(link)}</li>" for link in (own_links or []))
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(tool_name)} audit report</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;color:#111;background:#fff}}
.sev{{padding:.1rem .4rem;border-radius:.2rem;font-size:.8rem}}
.high,.critical{{background:#fee}}
.medium{{background:#ffe}}
.low,.info{{background:#eef}}
code,pre{{background:#f5f5f5;padding:.2rem}}
</style></head><body>
<h1>{html.escape(tool_name)} audit report</h1>
<p>Schema: {html.escape(SCHEMA)} · Generated: {html.escape(data['generated_at'])}</p>
<p>Authorized owned/authorized testing only. Local report; no remote assets; no telemetry. Unverified items are marked.</p>
<h2>Summary</h2><pre>{html.escape(json.dumps(data['summary'], indent=2))}</pre>
<h2>Devices</h2><ul>{devices_html}</ul>
<h2>Findings</h2><ul>{findings_html}</ul>
{f'<h2>Own links</h2><ul>{links}</ul>' if links else ''}
</body></html>"""


def _pdf_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)").replace("\n", " ").replace("\r", " ")


def render_pdf(result: AuditResult, tool_name: str = "blueaudit") -> bytes:
    lines = [f"{tool_name} audit report", f"Schema: {SCHEMA}", "Authorized owned/authorized testing only.", ""]
    lines.append(f"Devices: {len(result.devices)} Findings: {len(result.findings)}")
    for finding in result.findings:
        lines.append(f"[{finding.severity.value}] {finding.title}")
        if finding.remediation:
            lines.append(f"  Remediation: {finding.remediation}")
    # Keep simple; wrap long lines.
    wrapped: list[str] = []
    for line in lines:
        while len(line) > 100:
            wrapped.append(line[:100])
            line = line[100:]
        wrapped.append(line)
    content_lines = ["BT", "/F1 10 Tf", "72 720 Td"]
    for i, line in enumerate(wrapped):
        if i:
            content_lines.append("0 -12 Td")
        content_lines.append(f"({_pdf_escape(line)}) Tj")
    content_lines.append("ET")
    stream = "\n".join(content_lines).encode("latin-1", errors="replace")

    objects: list[bytes] = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"\nendstream",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for idx, obj in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{idx} 0 obj\n".encode("ascii") + obj + b"\nendobj\n"
    xref_pos = len(out)
    out += f"xref\n0 {len(objects)+1}\n".encode("ascii")
    out += b"0000000000 65535 f \n"
    for offset in offsets[1:]:
        out += f"{offset:010d} 00000 n \n".encode("ascii")
    out += f"trailer\n<< /Size {len(objects)+1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF".encode("ascii")
    return bytes(out)


def write_reports(
    result: AuditResult,
    output_dir: Path | str,
    tool_name: str = "blueaudit",
    formats: set[str] | None = None,
    own_links: list[str] | None = None,
) -> dict[str, Path]:
    formats = formats or {"json", "html", "pdf"}
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths: dict[str, Path] = {}
    if "json" in formats:
        p = out / "blueaudit-report.json"
        p.write_text(render_json(result, tool_name=tool_name))
        paths["json"] = p
    if "html" in formats:
        p = out / "blueaudit-report.html"
        p.write_text(render_html(result, tool_name=tool_name, own_links=own_links))
        paths["html"] = p
    if "pdf" in formats:
        p = out / "blueaudit-report.pdf"
        p.write_bytes(render_pdf(result, tool_name=tool_name))
        paths["pdf"] = p
    if "sarif" in formats:
        from .sarif import render_sarif

        p = out / "blueaudit-report.sarif"
        p.write_text(render_sarif([f.to_dict() for f in result.findings], tool_name=tool_name))
        paths["sarif"] = p
    if "csv" in formats:
        p = out / "blueaudit-report.csv"
        p.write_text(render_csv(result))
        paths["csv"] = p
    if "markdown" in formats:
        p = out / "blueaudit-report.md"
        p.write_text(render_markdown(result, tool_name=tool_name))
        paths["markdown"] = p
    return paths
