import asyncio
import unittest

from blueaudit.adapters.bleak_adapter import BleakAdapter
from blueaudit.scope import AuthorizationScope, ScopeViolation


class BleakAdapterScopeTests(unittest.TestCase):
    def test_read_gatt_requires_authorization_before_backend(self):
        adapter = BleakAdapter(scope=AuthorizationScope(owned_addresses=set(), authorized_addresses=set()))
        with self.assertRaises(ScopeViolation):
            asyncio.run(adapter.read_gatt("AA", "s", "c"))

    def test_gatt_enumerate_requires_authorization_before_backend(self):
        adapter = BleakAdapter(scope=AuthorizationScope(owned_addresses=set(), authorized_addresses=set()))
        with self.assertRaises(ScopeViolation):
            asyncio.run(adapter.gatt_enumerate("AA"))

    def test_reconnect_requires_authorization_before_backend(self):
        adapter = BleakAdapter(scope=AuthorizationScope(owned_addresses=set(), authorized_addresses=set()))
        with self.assertRaises(ScopeViolation):
            asyncio.run(adapter.reconnect("AA"))

    def test_write_requires_authorization_and_owned_only(self):
        adapter = BleakAdapter(scope=AuthorizationScope(owned_addresses=set(), authorized_addresses={"AA"}))
        with self.assertRaises(ScopeViolation):
            asyncio.run(adapter.write_gatt("AA", "s", "c", b"x"))

    def test_write_without_scope_rejected(self):
        adapter = BleakAdapter()
        with self.assertRaises(ScopeViolation):
            asyncio.run(adapter.write_gatt("AA", "s", "c", b"x"))


if __name__ == "__main__":
    unittest.main()
