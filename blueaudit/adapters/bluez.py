"""Classic Bluetooth BlueZ adapter.

Requires Linux BlueZ `bluetoothctl` / `sdptool` and appropriate permissions.
Offline tests cover parsing; hardware behavior is not claimed verified.
"""
from __future__ import annotations

import asyncio
import os
import re
import shutil
import subprocess
import tempfile
import time
from typing import Callable

from ..classic import SdpRecord
from ..gatt import GattProfile
from ..models import Device
from ..pairing import PairingInfo, PairingMode
from ..scope import AuthorizationScope, ScopeViolation
from .controllers import controller_address

BLE_BASE = "0000{uuid:04x}-0000-1000-8000-00805f9b34fb"


def _norm_addr(address: str) -> str:
    raw = address.strip().upper().replace("-", ":").replace(".", ":").replace(":", "")
    if len(raw) == 12:
        try:
            bytes.fromhex(raw)
            return ":".join(raw[i : i + 2] for i in range(0, 12, 2))
        except ValueError:
            pass
    return address.strip().upper().replace("-", ":").replace(".", ":")


def parse_bluetoothctl_devices(text: str) -> list[Device]:
    devices: list[Device] = []
    for line in text.splitlines():
        line = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", line).strip()
        line = re.sub(r"^\[[^]]*\]#\s*", "", line)
        if not line.startswith("Device "):
            continue
        parts = line.split(None, 2)
        if len(parts) < 2:
            continue
        address = _norm_addr(parts[1])
        name = parts[2] if len(parts) >= 3 else None
        devices.append(Device(address=address, name=name, classic=True, ble=False, discoverable=None, connectable=None))
    return devices


def _uuid16_to_full(value: str) -> str:
    value = value.lower()
    if len(value) == 4:
        return BLE_BASE.format(uuid=int(value, 16))
    return value


def parse_sdptool_records(text: str) -> list[SdpRecord]:
    records: list[SdpRecord] = []
    uuids = re.findall(r"UUID:\s*(?:0x)?([0-9A-Fa-f]{4,32})", text)
    service_name = None
    for line in text.splitlines():
        if line.lower().startswith("service name:"):
            service_name = line.split(":", 1)[1].strip()
    for uuid in uuids:
        if len(uuid) == 4:
            full = _uuid16_to_full(uuid)
        elif len(uuid) == 32:
            full = f"{uuid[0:8]}-{uuid[8:12]}-{uuid[12:16]}-{uuid[16:20]}-{uuid[20:32]}".lower()
        else:
            full = uuid.lower()
        records.append(SdpRecord(uuid=full, service_name=service_name, attributes={}))
    return records


class BluezClassicAdapter:
    def __init__(self, scope: AuthorizationScope | None = None, interface: str | None = None) -> None:
        self.scope = scope
        self.interface = interface

    def _require_scope(self, address: str) -> None:
        if self.scope is None:
            raise ScopeViolation("BluezClassicAdapter requires AuthorizationScope for active operations.")
        self.scope.require_authorized(address, active=True)

    def _run(self, cmd: list[str], timeout: float = 10.0) -> str:
        try:
            proc = subprocess.run(cmd, timeout=timeout, check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        except subprocess.TimeoutExpired:
            return ""
        return proc.stdout

    def _ctl(self, command: str, timeout: float, scan_seconds: float = 0) -> str:
        if self.interface is None and not scan_seconds:
            return self._run(["bluetoothctl", *command.split()], timeout=timeout)
        address = controller_address(self.interface) if self.interface else None
        # Keep one shell alive: bluetoothctl's selection is per process, not global.
        # A temporary file avoids filling a pipe while discovery notifications arrive.
        with tempfile.TemporaryFile(mode="w+t") as output:
            proc = subprocess.Popen(["bluetoothctl"], stdin=subprocess.PIPE, stdout=output,
                                    stderr=subprocess.STDOUT, text=True)
            try:
                assert proc.stdin is not None
                if address:
                    proc.stdin.write(f"select {address}\n")
                if scan_seconds:
                    proc.stdin.write("scan on\n")
                    proc.stdin.flush()
                    time.sleep(scan_seconds)
                    proc.stdin.write("scan off\n")
                proc.stdin.write(f"{command}\nquit\n")
                proc.stdin.flush()
                proc.wait(timeout=timeout + 5)
            except (subprocess.TimeoutExpired, BrokenPipeError) as exc:
                proc.kill()
                proc.wait()
                raise RuntimeError("bluetoothctl failed or timed out; check the Bluetooth service.") from exc
            finally:
                if proc.stdin:
                    proc.stdin.close()
            output.seek(0)
            text = output.read()
        lower = text.lower()
        if proc.returncode != 0 or any(message in lower for message in (
            "not available", "failed to select", "no default controller", "failed to start discovery", "no controller available"
        )):
            raise RuntimeError(f"bluetoothctl could not use {self.interface or 'the default controller'}; check Bluetooth is running and powered on.")
        return text

    async def discover(self, timeout: float = 5.0) -> list[Device]:
        if shutil.which("bluetoothctl") is None:
            raise RuntimeError("bluetoothctl not found; install BlueZ.")
        text = self._ctl("devices", timeout=5.0, scan_seconds=max(0.0, timeout))
        return parse_bluetoothctl_devices(text)

    async def discover_stream(self, timeout: float, on_device: Callable[[Device], None]) -> list[Device]:
        """Stream BlueZ discovery notifications from one selected-controller session."""
        if shutil.which("bluetoothctl") is None:
            raise RuntimeError("bluetoothctl not found; install BlueZ.")
        address = controller_address(self.interface) if self.interface else None
        env = {**os.environ, "LC_ALL": "C", "TERM": "dumb"}
        proc = await asyncio.create_subprocess_exec("bluetoothctl", stdin=asyncio.subprocess.PIPE,
                                                     stdout=asyncio.subprocess.PIPE,
                                                     stderr=asyncio.subprocess.STDOUT, env=env)
        assert proc.stdin is not None and proc.stdout is not None
        devices: dict[str, Device] = {}
        errors = ("not available", "failed to select", "no default controller", "failed to start discovery", "no controller available")
        try:
            if address:
                proc.stdin.write(f"select {address}\n".encode())
            proc.stdin.write(b"scan on\n")
            await proc.stdin.drain()
            loop = asyncio.get_running_loop()
            deadline = loop.time() + max(0.0, timeout)
            while loop.time() < deadline:
                try:
                    line = await asyncio.wait_for(proc.stdout.readline(), timeout=max(0.001, deadline - loop.time()))
                except asyncio.TimeoutError:
                    break
                if not line:
                    raise RuntimeError("bluetoothctl exited during discovery; check Bluetooth service and adapter.")
                text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", line.decode('utf-8', 'replace'))
                if any(error in text.lower() for error in errors):
                    raise RuntimeError("BlueZ discovery failed; check the controller and Bluetooth service.")
                # [NEW] notifications represent sightings; [CHG] lines are property updates.
                match = re.search(r"\[NEW\]\s+Device\s+((?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})(?:\s+([^\r\n]+))?", text)
                if match:
                    addr = match.group(1).upper()
                    device = Device(address=addr, name=match.group(2), classic=True, ble=False,
                                    discoverable=None, connectable=None)
                    if addr not in devices:
                        devices[addr] = device
                        on_device(device)
            return list(devices.values())
        finally:
            if proc.returncode is None:
                try:
                    proc.stdin.write(b"scan off\nquit\n")
                    await proc.stdin.drain()
                    await asyncio.wait_for(proc.wait(), timeout=3)
                except (BrokenPipeError, ConnectionResetError, asyncio.TimeoutError):
                    if proc.returncode is None:
                        proc.kill()
                        await proc.wait()
            proc.stdin.close()

    async def gatt_enumerate(self, address: str) -> GattProfile:
        self._require_scope(address)
        return GattProfile(address=address, services=[])

    async def get_pairing_info(self, address: str) -> PairingInfo:
        return PairingInfo(address=address, mode=PairingMode.UNKNOWN)

    async def get_classic_sdp(self, address: str) -> list[SdpRecord]:
        self._require_scope(address)
        if shutil.which("sdptool") is None:
            raise RuntimeError("sdptool not found; install BlueZ sdptool.")
        text = self._run(["sdptool", *(["-i", self.interface] if self.interface else []), "browse", _norm_addr(address)], timeout=10.0)
        return parse_sdptool_records(text)

    async def reconnect(self, address: str) -> bool:
        self._require_scope(address)
        normalized = _norm_addr(address)
        if not re.fullmatch(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}", normalized):
            raise ValueError("Invalid Bluetooth device address.")
        if shutil.which("bluetoothctl") is None:
            return False
        out = self._ctl(f"connect {normalized}", timeout=10.0)
        return "connection successful" in out.lower()

    async def is_encrypted(self, address: str) -> bool | None:
        return None

    async def is_bonded(self, address: str) -> bool | None:
        return None

    async def read_gatt(self, address: str, service_uuid: str, characteristic_uuid: str) -> bytes:
        self._require_scope(address)
        raise NotImplementedError("Classic Bluetooth adapter does not implement BLE GATT reads.")

    async def write_gatt(self, address: str, service_uuid: str, characteristic_uuid: str, payload: bytes) -> None:
        self._require_scope(address)
        raise NotImplementedError("Classic Bluetooth adapter does not implement BLE GATT writes.")
