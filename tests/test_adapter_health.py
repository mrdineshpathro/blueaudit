import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from blueaudit.adapters.controllers import controller_health


class AdapterHealthTests(unittest.TestCase):
    def test_power_status_and_advice(self):
        items = [{'interface': 'hci1', 'address': 'AA:BB:CC:DD:EE:FF', 'powered': None, 'blocked': None, 'capabilities': None}]
        with patch('shutil.which', return_value='/usr/bin/bluetoothctl'), patch('subprocess.run', return_value=SimpleNamespace(returncode=0, stdout='\tName: Lab\n\tPowered: no\n')) as run:
            result = controller_health(items)[0]
        self.assertFalse(result['powered'])
        self.assertEqual(result['name'], 'Lab')
        self.assertIsNone(result['blocked'])
        self.assertTrue(result['advice'])
        self.assertEqual(run.call_args.args[0][-1], items[0]['address'])

    def test_failure_stays_unknown(self):
        items = [{'interface': 'hci0', 'address': 'AA:BB:CC:DD:EE:FF', 'powered': None}]
        with patch('shutil.which', return_value='/bin/bluetoothctl'), patch('subprocess.run', side_effect=subprocess.TimeoutExpired('bluetoothctl', 5)):
            result = controller_health(items)[0]
        self.assertIsNone(result['powered'])
        self.assertIn('timed out', result['advice'][0])
