import asyncio
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from blueaudit.adapters.bluez import BluezClassicAdapter
from blueaudit.advisories import explain_advisory_matches
from blueaudit.baselines import compare_authorized_baseline
from blueaudit.gatt import GattCharacteristic, GattProfile, GattService, gatt_findings
from blueaudit.inventory import Inventory
from blueaudit.pairing import PairingInfo, audit_pairing
from blueaudit.scope import AuthorizationScope


class RoadmapFeaturesTests(unittest.TestCase):
    def test_classic_sightings_stream_before_completion(self):
        class Writer:
            def __init__(self): self.commands = []
            def write(self, value): self.commands.append(value)
            async def drain(self): pass
            def close(self): pass
        class Reader:
            def __init__(self): self.calls = 0
            async def readline(self):
                self.calls += 1
                if self.calls <= 2:
                    return b'[NEW] Device AA:BB:CC:DD:EE:FF Demo\n'
                await asyncio.sleep(1)
                return b''
        class Process:
            def __init__(self):
                self.stdin = Writer(); self.stdout = Reader(); self.returncode = None
            async def wait(self): self.returncode = 0
            def kill(self): self.returncode = -9
        proc = Process()
        seen = []
        with patch('blueaudit.adapters.bluez.shutil.which', return_value='/usr/bin/bluetoothctl'), \
             patch('blueaudit.adapters.bluez.controller_address', return_value='11:22:33:44:55:66'), \
             patch('blueaudit.adapters.bluez.asyncio.create_subprocess_exec', new=AsyncMock(return_value=proc)):
            result = asyncio.run(BluezClassicAdapter(interface='hci2').discover_stream(0.02, seen.append))
        self.assertEqual(len(result), 1)
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0].name, 'Demo')
        self.assertIn(b'select 11:22:33:44:55:66\n', proc.stdin.commands)
        self.assertIn(b'scan off\nquit\n', proc.stdin.commands)

    def test_classic_failure_stops_scan_and_reports_failure(self):
        class Writer:
            def write(self, data): pass
            async def drain(self): pass
            def close(self): pass
        class Reader:
            async def readline(self): return b'Failed to start discovery\n'
        class Process:
            def __init__(self): self.stdin = Writer(); self.stdout = Reader(); self.returncode = None
            async def wait(self): self.returncode = 0
            def kill(self): self.returncode = -9
        with patch('blueaudit.adapters.bluez.shutil.which', return_value='/usr/bin/bluetoothctl'), \
             patch('blueaudit.adapters.bluez.asyncio.create_subprocess_exec', new=AsyncMock(return_value=Process())):
            with self.assertRaisesRegex(RuntimeError, 'discovery failed'):
                asyncio.run(BluezClassicAdapter().discover_stream(1, lambda device: None))

    def test_baseline_cli_requires_authorization(self):
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from blueaudit.cli import main
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as error:
            self.assertEqual(main(['--no-banner', 'scan', '--adapter', 'fake', '--active', '--baseline', 'missing.json']), 2)
            self.assertIn('explicitly scoped', error.getvalue())

    def test_inventory_migration_and_observation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / 'old.db')
            con = sqlite3.connect(path)
            con.execute('CREATE TABLE inventory (address TEXT PRIMARY KEY, name TEXT NOT NULL, ownership TEXT NOT NULL, tags TEXT NOT NULL, notes TEXT NOT NULL)')
            con.commit(); con.close()
            inv = Inventory(path)
            inv.put('AA:BB:CC:DD:EE:FF', 'lab', 'owned', [], '')
            obs = inv.observe(['AA:BB:CC:DD:EE:FF', '11:22:33:44:55:66'], 42)
            self.assertEqual(obs['unrecognized'], ['11:22:33:44:55:66'])
            self.assertEqual(inv.list()[0]['last_seen'], 42)
            self.assertEqual(inv.observe([], 43)['not_seen'], ['AA:BB:CC:DD:EE:FF'])
            self.assertEqual(len(inv.list()), 1)
            inv.close()

    def test_authorized_baseline_comparison_only(self):
        address = 'AA:BB:CC:DD:EE:FF'
        before = {'gatt_profiles': [{'address': address, 'services': [{'uuid': 's', 'characteristics': [{'uuid': 'c', 'properties': ['read']}]}]}],
                  'pairing_infos': [{'address': address, 'mode': 'unknown'}]}
        after = {'gatt_profiles': [{'address': address, 'services': [{'uuid': 's', 'characteristics': [{'uuid': 'c', 'properties': ['read', 'write']}]}]}],
                 'pairing_infos': [{'address': address, 'mode': 'just_works'}]}
        self.assertEqual(compare_authorized_baseline(before, after, AuthorizationScope(set(), set())), [])
        changes = compare_authorized_baseline(before, after, AuthorizationScope({address}, set()))
        self.assertEqual({x['kind'] for x in changes}, {'gatt_change', 'pairing_change'})
        self.assertEqual(compare_authorized_baseline(before, {}, AuthorizationScope({address}, set())), [])

    def test_empty_service_changes_detected(self):
        from blueaudit.diffing import diff_gatt
        before = GattProfile('AA', [])
        after = GattProfile('AA', [GattService('s', [])])
        changes = diff_gatt(before, after)
        self.assertTrue(changes['changed'])
        self.assertEqual(changes['added_services'], ['s'])

    def test_rfkill_status_when_available(self):
        from blueaudit.adapters.controllers import list_controllers
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dev = root / 'hci0' / 'device' / 'rfkill' / 'rfkill1'
            dev.mkdir(parents=True)
            (dev / 'soft').write_text('1')
            (dev / 'hard').write_text('0')
            with patch('blueaudit.adapters.controllers.sys.platform', 'linux'):
                result = list_controllers(sysfs=root)
            self.assertIs(result[0]['blocked'], True)
            (dev / 'hard').unlink()
            with patch('blueaudit.adapters.controllers.sys.platform', 'linux'):
                self.assertIsNone(list_controllers(sysfs=root)[0]['blocked'])

    def test_unverified_pairing_and_read_permissions(self):
        self.assertTrue(any(f.confidence == 'unverified' for f in audit_pairing(PairingInfo(address='AA'))))
        gatt = GattProfile('AA', [GattService('s', [GattCharacteristic('c', 's', {'read'})])])
        self.assertTrue(any(f.confidence == 'unverified' and 'readable' in f.title.lower() for f in gatt_findings(gatt)))

    def test_advisory_explanation_no_security_claim(self):
        result = explain_advisory_matches([{'id': 'CVE-X', 'package': 'stack', 'version': '1'}], 'stack', '1')
        self.assertEqual(result['matches'][0]['confidence'], 'possible_exact_match')
        self.assertFalse(result['vulnerability_confirmed'])
        self.assertIn('does not establish security', result['note'])
