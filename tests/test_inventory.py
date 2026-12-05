import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path

from blueaudit.cli import main
from blueaudit.inventory import Inventory, normalize_address
from blueaudit.scope import AuthorizationScope


class InventoryTests(unittest.TestCase):
    def test_put_list_update_remove_and_persist(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'inventory.db'
            inv = Inventory(path)
            inv.put('aa-bb-cc-dd-ee-ff', 'Headset', 'owned', ['office'], 'lab')
            inv.close()
            inv = Inventory(path)
            self.assertEqual(inv.list()[0]['tags'], ['office'])
            inv.put('AA:BB:CC:DD:EE:FF', 'New', 'authorized', [], '')
            self.assertEqual(len(inv.list()), 1)
            self.assertEqual(inv.list()[0]['name'], 'New')
            self.assertTrue(inv.remove('aa:bb:cc:dd:ee:ff'))
            self.assertFalse(inv.remove('aa:bb:cc:dd:ee:ff'))
            inv.close()

    def test_validation_and_no_implicit_authorization(self):
        with self.assertRaises(ValueError):
            normalize_address('AA')
        inv = Inventory(':memory:')
        with self.assertRaises(ValueError):
            inv.put('AA:BB:CC:DD:EE:FF', '', 'other', [], '')
        inv.put('AA:BB:CC:DD:EE:FF', '', 'owned', [], '')
        self.assertFalse(AuthorizationScope(set(), set()).is_authorized('AA:BB:CC:DD:EE:FF'))
        inv.close()

    def test_cli(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
            db = str(Path(tmp) / 'inventory.db')
            self.assertEqual(main(['--no-banner', 'inventory', '--db', db, 'put', '--address', 'AA:BB:CC:DD:EE:FF', '--tag', 'lab']), 0)
            self.assertFalse(json.loads(out.getvalue())['authorization_granted'])
            out.seek(0); out.truncate()
            self.assertEqual(main(['--no-banner', 'inventory', '--db', db, 'list']), 0)
            self.assertEqual(json.loads(out.getvalue())[0]['tags'], ['lab'])

class OfflineAdvisoryTests(unittest.TestCase):
    def test_only_exact_identified_matches(self):
        from blueaudit.advisories import match_advisories
        advisories = [{'id': 'missing'}, {'package': 'pkg'}, {'version': '1'},
                      {'package': 'pkg', 'version': '2'}, {'package': 'pkg', 'version': '1'}]
        self.assertEqual(match_advisories([], advisories, 'pkg', '1'), [advisories[-1]])
