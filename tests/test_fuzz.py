import asyncio
import json
import unittest

from blueaudit.fuzz import GattFuzzer, generate_gatt_fuzz_cases
from blueaudit.scope import AuthorizationScope, ScopeViolation


class FuzzTests(unittest.TestCase):
    def test_generate_safe_bounded_cases(self):
        cases = generate_gatt_fuzz_cases(max_payload=8)
        self.assertTrue(any(c.payload == b"" for c in cases))
        self.assertTrue(any(c.payload == b"\x00" * 8 for c in cases))
        self.assertTrue(any(c.payload == b"\xff" * 8 for c in cases))
        self.assertTrue(any(len(c.payload) == 8 for c in cases))
        self.assertFalse(any(len(c.payload) > 8 for c in cases))
        self.assertTrue(all(c.note for c in cases))

    def test_fuzz_requires_authorization_and_owned_test(self):
        class FakeAdapter:
            async def read_gatt(self, *args): return b"orig"
            async def write_gatt(self, *args): pass

        fuzzer = GattFuzzer(adapter=FakeAdapter(), scope=AuthorizationScope(owned_addresses=set(), authorized_addresses=set()))
        with self.assertRaises(ScopeViolation):
            asyncio.run(fuzzer.fuzz_characteristic(address="AA", service_uuid="s", characteristic_uuid="c", owned_test=True))
        scope = AuthorizationScope(owned_addresses={"AA"}, authorized_addresses=set())
        fuzzer2 = GattFuzzer(adapter=FakeAdapter(), scope=scope)
        with self.assertRaises(ScopeViolation):
            asyncio.run(fuzzer2.fuzz_characteristic(address="AA", service_uuid="s", characteristic_uuid="c", owned_test=False))

    def test_fuzz_restores_original_value_and_rate_limits(self):
        writes: list[bytes] = []

        class FakeAdapter:
            async def read_gatt(self, address, service_uuid, characteristic_uuid):
                return b"orig"
            async def write_gatt(self, address, service_uuid, characteristic_uuid, payload):
                writes.append(payload)

        sleeps: list[float] = []

        async def fake_sleep(seconds):
            sleeps.append(seconds)

        scope = AuthorizationScope(owned_addresses={"AA"}, authorized_addresses=set())
        fuzzer = GattFuzzer(adapter=FakeAdapter(), scope=scope, sleep=fake_sleep)
        result = asyncio.run(fuzzer.fuzz_characteristic(address="AA", service_uuid="s", characteristic_uuid="c", owned_test=True, max_writes=3, rate_limit_seconds=0.01))
        self.assertEqual(result.writes_attempted, 3)
        self.assertTrue(result.restored_original)
        self.assertEqual(writes[-1], b"orig")
        self.assertTrue(all(s == 0.01 for s in sleeps))
        self.assertTrue(result.modified_only_owned_test_device)

    def test_max_writes_negative_clamped(self):
        class FakeAdapter:
            async def read_gatt(self, *args): return b"orig"
            async def write_gatt(self, *args): pass

        scope = AuthorizationScope(owned_addresses={"AA"}, authorized_addresses=set())
        fuzzer = GattFuzzer(adapter=FakeAdapter(), scope=scope)
        result = asyncio.run(fuzzer.fuzz_characteristic(address="AA", service_uuid="s", characteristic_uuid="c", owned_test=True, max_writes=-1))
        self.assertEqual(result.writes_attempted, 0)

    def test_snapshot_or_refuse_does_not_write_if_original_unreadable(self):
        writes: list[bytes] = []

        class FakeAdapter:
            async def read_gatt(self, *args): raise RuntimeError("no read")
            async def write_gatt(self, address, service_uuid, characteristic_uuid, payload): writes.append(payload)

        scope = AuthorizationScope(owned_addresses={"AA"}, authorized_addresses=set())
        fuzzer = GattFuzzer(adapter=FakeAdapter(), scope=scope)
        result = asyncio.run(fuzzer.fuzz_characteristic(address="AA", service_uuid="s", characteristic_uuid="c", owned_test=True, max_writes=1))
        self.assertEqual(writes, [])
        self.assertEqual(result.writes_attempted, 0)
        self.assertFalse(result.restored_original)

    def test_restored_original_requires_readback_verification(self):
        class FakeAdapter:
            def __init__(self): self.restored = False
            async def read_gatt(self, *args):
                return b"orig" if not self.restored else b"not-orig"
            async def write_gatt(self, address, service_uuid, characteristic_uuid, payload):
                if payload == b"orig": self.restored = True

        scope = AuthorizationScope(owned_addresses={"AA"}, authorized_addresses=set())
        fuzzer = GattFuzzer(adapter=FakeAdapter(), scope=scope)
        result = asyncio.run(fuzzer.fuzz_characteristic(address="AA", service_uuid="s", characteristic_uuid="c", owned_test=True, max_writes=1, rate_limit_seconds=0.01))
        self.assertFalse(result.restored_original)
        self.assertTrue(any("restore" in e.lower() for e in result.errors))

    def test_fuzz_owned_only_not_authorized_only(self):
        class FakeAdapter:
            async def read_gatt(self, *args): return b"orig"
            async def write_gatt(self, *args): pass

        scope = AuthorizationScope(owned_addresses=set(), authorized_addresses={"AA"})
        fuzzer = GattFuzzer(adapter=FakeAdapter(), scope=scope)
        with self.assertRaises(ScopeViolation):
            asyncio.run(fuzzer.fuzz_characteristic(address="AA", service_uuid="s", characteristic_uuid="c", owned_test=True))

    def test_original_value_hex_not_serialized(self):
        class FakeAdapter:
            async def read_gatt(self, *args): return b"orig"
            async def write_gatt(self, *args): pass

        scope = AuthorizationScope(owned_addresses={"AA"}, authorized_addresses=set())
        fuzzer = GattFuzzer(adapter=FakeAdapter(), scope=scope)
        result = asyncio.run(fuzzer.fuzz_characteristic(address="AA", service_uuid="s", characteristic_uuid="c", owned_test=True, max_writes=0, rate_limit_seconds=0.01))
        rendered = json.dumps(result.to_dict())
        self.assertNotIn("original_value_hex", rendered)
        self.assertNotIn("6f726967", rendered)  # hex for b"orig"
        self.assertNotIn('"orig"', rendered)

    def test_restore_failure_reported(self):
        class FakeAdapter:
            async def read_gatt(self, *args): return b"orig"
            async def write_gatt(self, address, service_uuid, characteristic_uuid, payload):
                if payload == b"orig":
                    raise RuntimeError("restore failed")

        scope = AuthorizationScope(owned_addresses={"AA"}, authorized_addresses=set())
        fuzzer = GattFuzzer(adapter=FakeAdapter(), scope=scope)
        result = asyncio.run(fuzzer.fuzz_characteristic(address="AA", service_uuid="s", characteristic_uuid="c", owned_test=True, max_writes=1, rate_limit_seconds=0))
        self.assertFalse(result.restored_original)
        self.assertTrue(any("restore" in e.lower() for e in result.errors))


if __name__ == "__main__":
    unittest.main()
