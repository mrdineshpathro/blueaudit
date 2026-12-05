"""Authorized HCI/sniffer capture wrappers."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

from .decode import filter_pcap_to_addresses
from .scope import AuthorizationScope, ScopeViolation


class CaptureUnavailable(RuntimeError):
    pass


def hci_capture_command(output: Path | str, interface: str = "hci0") -> list[str]:
    return ["btmon", "-w", str(output), "-i", interface]


def require_capture_authorized(
    scope: AuthorizationScope,
    address: str | None = None,
    authorized_environment: bool = False,
) -> None:
    if address is not None:
        scope.require_authorized(address, active=True)
        return
    if not authorized_environment:
        raise ScopeViolation("Passive capture requires authorized_environment=True or an authorized target address.")


def capture_hci(
    output: Path | str,
    duration_seconds: float,
    scope: AuthorizationScope,
    address: str | None = None,
    authorized_environment: bool = False,
    interface: str = "hci0",
) -> Path:
    require_capture_authorized(scope, address=address, authorized_environment=authorized_environment)
    if shutil.which("btmon") is None:
        raise CaptureUnavailable("btmon not found; install BlueZ btmon or provide a sniffer pcap separately.")
    out = Path(output)
    out.parent.mkdir(parents=True, exist_ok=True)
    raw_tmp: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(prefix="blueaudit-btmon-", suffix=".pcap", delete=False) as tmp:
            raw_tmp = Path(tmp.name)
        cmd = hci_capture_command(raw_tmp, interface=interface)
        try:
            # Suppress child stdout/stderr: btmon can print SMP pairing keys/LTK/IRK/PINs.
            subprocess.run(cmd, timeout=duration_seconds + 2.0, check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except subprocess.TimeoutExpired:
            # btmon is live capture; timeout after duration is expected. Verify output exists below.
            pass
        if raw_tmp is None or not raw_tmp.exists():
            raise CaptureUnavailable(f"Capture output was not created: {raw_tmp}")
        raw = raw_tmp.read_bytes()
        if address is not None:
            raw = filter_pcap_to_addresses(raw, {address})
        out.write_bytes(raw)
    finally:
        if raw_tmp is not None:
            try:
                raw_tmp.unlink(missing_ok=True)
            except OSError:
                pass
    if not out.exists():
        raise CaptureUnavailable(f"Capture output was not created: {out}")
    return out
