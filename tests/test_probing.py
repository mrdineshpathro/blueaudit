import asyncio
import unittest

from blueaudit.probing import probe_protected_operation
from blueaudit.scope import AuthorizationScope


class ProbingTests(unittest.TestCase):
    def test_gatt_not_implemented_returns_unverified_unknown_not_name_error(self):
        class NotImplementedAdapter:
            async def gatt_enumerate(self, address):
                raise NotImplementedError

        scope = AuthorizationScope(owned_addresses={"AA"}, authorized_addresses=set())
        result = asyncio.run(probe_protected_operation(NotImplementedAdapter(), "AA", "s", "c", scope))
        self.assertIsNone(result["protected"])
        self.assertEqual(result["confidence"], "unverified")


if __name__ == "__main__":
    unittest.main()
