import asyncio
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import patch

from blueaudit.adapters.bleak_adapter import BleakAdapter
from blueaudit.adapters.fake import FakeAdapter
from blueaudit.cli import main
from blueaudit.models import Device
from blueaudit.monitor import monitor_devices
from blueaudit.orchestrator import run_pipeline
from blueaudit.scope import AuthorizationScope


class TerminalStreamTests(unittest.TestCase):
    def test_ble_sightings_emitted_during_scan_and_deduplicated(self):
        scanner_instances = []
        class Scanner:
            def __init__(self, detection_callback, **kwargs):
                self.callback = detection_callback
                self.kwargs = kwargs
                scanner_instances.append(self)
            async def __aenter__(self):
                self.callback(SimpleNamespace(address='AA', name='Demo'), SimpleNamespace(rssi=-50, manufacturer_data={1: b'secret'}))
                self.callback(SimpleNamespace(address='AA', name='Demo'), SimpleNamespace(rssi=-40))
                return self
            async def __aexit__(self, *args):
                return False
        seen = []
        async def sleep(_):
            self.assertEqual(len(seen), 1, 'sighting must arrive before scan ends')
        with patch('blueaudit.adapters.bleak_adapter.BleakScanner', Scanner), \
             patch('blueaudit.adapters.bleak_adapter.BleakClient', object()), \
             patch('blueaudit.adapters.bleak_adapter.asyncio.sleep', sleep):
            devices = asyncio.run(BleakAdapter(interface='hci2').discover_stream(1, seen.append))
        self.assertEqual(scanner_instances[0].kwargs['adapter'], 'hci2')
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0].rssi, -40)

    def test_events_redacted_and_active_scope_enforced(self):
        class StreamingFake(FakeAdapter):
            async def discover_stream(self, timeout, on_device):
                for d in self.devices:
                    on_device(d)
                return self.devices
            async def gatt_enumerate(self, address):
                raise AssertionError('out-of-scope target must not be audited')
        dev = Device(address='AA', manufacturer_data={1: b'private'})
        events = []
        result = asyncio.run(run_pipeline(StreamingFake(devices=[dev]), AuthorizationScope(set(), set()), active=True,
                                         on_event=lambda name, data: events.append((name, data))))
        self.assertEqual(events[0][0], 'device')
        self.assertEqual(events[0][1]['manufacturer_data'], '[redacted]')
        self.assertTrue(any('not authorized' in note for note in result.notes))
        self.assertTrue(any(e[0] == 'note' for e in events))

    def test_cli_no_files_outputs_lines(self):
        device = Device(address='AA', name='Test', manufacturer_data={1: b'private'})
        out = io.StringIO()
        with patch('blueaudit.cli._adapter', return_value=FakeAdapter(devices=[device])), redirect_stdout(out):
            self.assertEqual(main(['--no-banner', 'scan', '--adapter', 'fake']), 0)
        events = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual(events[0]['event'], 'scan_started')
        self.assertTrue(any(event['event'] == 'device' for event in events))
        self.assertEqual(events[-1]['event'], 'scan_complete')
        self.assertNotIn('70726976617465', out.getvalue())

    def test_scan_never_creates_report_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            previous = os.getcwd()
            try:
                os.chdir(tmp)
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(main(['--no-banner', 'scan', '--adapter', 'fake']), 0)
                self.assertEqual(os.listdir(tmp), [])
            finally:
                os.chdir(previous)

    def test_monitor_emits_before_next_sample(self):
        seen = []
        async def sleep(_):
            self.assertEqual(len(seen), 1)
        asyncio.run(monitor_devices(FakeAdapter(), AuthorizationScope(set(), set()), max_samples=2,
                                    interval=1, sleep=sleep, on_sample=seen.append))
        self.assertEqual(len(seen), 2)


if __name__ == '__main__':
    unittest.main()
