"""Safe GATT input fuzzing for owned, isolated test peripherals."""
from __future__ import annotations

import asyncio
import random
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Protocol

from .scope import AuthorizationScope, ScopeViolation

SleepFn = Callable[[float], Awaitable[None]]
MIN_RATE_LIMIT_SECONDS = 0.01
MAX_PAYLOAD = 4096
MAX_WRITES = 512


@dataclass
class GattFuzzCase:
    payload: bytes
    note: str

    def to_dict(self) -> dict[str, Any]:
        return {"payload_hex": self.payload.hex(), "note": self.note}


@dataclass
class GattFuzzResult:
    address: str
    service_uuid: str
    characteristic_uuid: str
    writes_attempted: int
    original_value_length: int | None
    restored_original: bool
    restored_verified: bool
    modified_only_owned_test_device: bool
    errors: list[str] = field(default_factory=list)
    cases: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": self.address,
            "service_uuid": self.service_uuid,
            "characteristic_uuid": self.characteristic_uuid,
            "writes_attempted": self.writes_attempted,
            "original_value_length": self.original_value_length,
            "restored_original": self.restored_original,
            "restored_verified": self.restored_verified,
            "modified_only_owned_test_device": self.modified_only_owned_test_device,
            "errors": self.errors,
            "cases": self.cases,
        }


def generate_gatt_fuzz_cases(max_payload: int = 64) -> list[GattFuzzCase]:
    max_payload = min(max(0, max_payload), MAX_PAYLOAD)
    sizes = sorted({0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 255, max_payload} & {s for s in {0,1,2,3,4,7,8,15,16,31,32,63,64,127,128,255,max_payload} if s <= max_payload})
    cases: list[GattFuzzCase] = [GattFuzzCase(payload=b"", note="empty payload")]
    for size in sizes:
        if size == 0:
            continue
        cases.append(GattFuzzCase(payload=b"\x00" * size, note=f"zero-filled length {size}"))
        cases.append(GattFuzzCase(payload=b"\xff" * size, note=f"0xff-filled length {size}"))
    rng = random.Random(0)
    for size in sizes:
        if size == 0:
            continue
        payload = bytes(rng.randrange(0, 256) for _ in range(size))
        cases.append(GattFuzzCase(payload=payload, note=f"deterministic random length {size}"))
    cases.append(GattFuzzCase(payload=b"\xff" * max_payload, note=f"max boundary length {max_payload}"))
    return cases


class GattFuzzAdapter(Protocol):
    async def read_gatt(self, address: str, service_uuid: str, characteristic_uuid: str) -> bytes: ...
    async def write_gatt(self, address: str, service_uuid: str, characteristic_uuid: str, payload: bytes) -> None: ...


class GattFuzzer:
    def __init__(
        self,
        adapter: GattFuzzAdapter,
        scope: AuthorizationScope,
        sleep: SleepFn = asyncio.sleep,
    ) -> None:
        self.adapter = adapter
        self.scope = scope
        self.sleep = sleep

    async def fuzz_characteristic(
        self,
        address: str,
        service_uuid: str,
        characteristic_uuid: str,
        owned_test: bool,
        max_writes: int = 32,
        rate_limit_seconds: float = 0.05,
        max_payload: int = 64,
        profile: str | None = None,
    ) -> GattFuzzResult:
        self.scope.require_authorized(address, active=True)
        if not owned_test:
            raise ScopeViolation("GATT fuzzing requires owned_test=True for an isolated owned test peripheral.")
        if not self.scope.is_owned(address):
            raise ScopeViolation("GATT fuzzing requires an owned target; authorized-only scope is insufficient.")

        errors: list[str] = []
        original: bytes | None = None
        try:
            original = await self.adapter.read_gatt(address, service_uuid, characteristic_uuid)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"Could not read original value; snapshot-or-refuse: {exc}")
            return GattFuzzResult(
                address=address,
                service_uuid=service_uuid,
                characteristic_uuid=characteristic_uuid,
                writes_attempted=0,
                original_value_length=None,
                restored_original=False,
                restored_verified=False,
                modified_only_owned_test_device=False,
                errors=errors,
                cases=[],
            )

        max_writes = min(max(0, int(max_writes)), MAX_WRITES)
        effective_rate_limit = max(MIN_RATE_LIMIT_SECONDS, float(rate_limit_seconds))
        if profile is None:
            cases = generate_gatt_fuzz_cases(max_payload=max(0, int(max_payload)))[:max_writes]
        else:
            from .fuzz_profiles import generate_fuzz_profile

            cases = generate_fuzz_profile(profile, max_payload=max(0, int(max_payload)))[:max_writes]
        attempted = 0
        used: list[dict[str, Any]] = []
        for case in cases:
            try:
                await self.adapter.write_gatt(address, service_uuid, characteristic_uuid, case.payload)
                attempted += 1
                used.append(case.to_dict())
            except Exception as exc:  # noqa: BLE001
                errors.append(f"Write failed for {case.note}: {exc}")
            if effective_rate_limit > 0:
                await self.sleep(effective_rate_limit)

        restored = False
        restored_verified = False
        if original is not None and attempted > 0:
            try:
                if effective_rate_limit > 0:
                    await self.sleep(effective_rate_limit)
                await self.adapter.write_gatt(address, service_uuid, characteristic_uuid, original)
                restored = True
                readback = await self.adapter.read_gatt(address, service_uuid, characteristic_uuid)
                restored_verified = readback == original
                if not restored_verified:
                    errors.append("Could not verify restored original value after restore; restore failed read-back check.")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"Could not restore original value; restore failed: {exc}")
                restored = False
                restored_verified = False
        else:
            # No writes attempted; original value was not modified by this tool.
            restored = original is not None
            restored_verified = original is not None

        return GattFuzzResult(
            address=address,
            service_uuid=service_uuid,
            characteristic_uuid=characteristic_uuid,
            writes_attempted=attempted,
            original_value_length=len(original) if original is not None else None,
            restored_original=restored and restored_verified,
            restored_verified=restored_verified,
            modified_only_owned_test_device=owned_test and self.scope.is_owned(address),
            errors=errors,
            cases=used,
        )
