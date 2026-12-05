import asyncio
import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

from blueaudit.adapters.controllers import ControllerUnavailable, controller_address, list_controllers, select_controller
from blueaudit.adapters.bleak_adapter import BleakAdapter
from blueaudit.adapters.bluez import BluezClassicAdapter, parse_bluetoothctl_devices
from blueaudit.cli import main
from blueaudit.scope import AuthorizationScope, ScopeViolation


class ControllerSelectionTests(unittest.TestCase):
    def test_listing_controllers_reports_unknown_status(self):
        with tempfile.TemporaryDirectory() as tmp, patch('blueaudit.adapters.controllers.sys.platform', 'linux'):
            root = Path(tmp)
            (root / 'hci2').mkdir()
            (root / 'hci0').mkdir()
            (root / 'hci0' / 'address').write_text('AA:BB:CC:DD:EE:FF')
            result = list_controllers(sysfs=root)
            self.assertEqual([x['interface'] for x in result], ['hci0', 'hci2'])
            self.assertEqual(result[0]['address'], 'AA:BB:CC:DD:EE:FF')
            self.assertIsNone(result[0]['powered'])
            self.assertIsNone(result[1]['address'])

    def test_auto_and_explicit_linux_selection(self):
        with tempfile.TemporaryDirectory() as tmp, patch('blueaudit.adapters.controllers.sys.platform', 'linux'):
            path = Path(tmp)
            for name in ('hci10', 'hci2', 'hci1', 'not-hci3'):
                (path / name).mkdir()
            self.assertEqual(select_controller(sysfs=path), 'hci1')
            self.assertEqual(select_controller('hci10', sysfs=path), 'hci10')
            with self.assertRaisesRegex(ControllerUnavailable, 'not found'):
                select_controller('hci0', sysfs=path)
            for invalid in ('../hci1', 'hci01', 'hci1\nquit'):
                with self.assertRaises(ControllerUnavailable):
                    select_controller(invalid, sysfs=path)

    def test_interactive_selection_retries_and_shows_adapters(self):
        with tempfile.TemporaryDirectory() as tmp, patch('blueaudit.adapters.controllers.sys.platform', 'linux'):
            root = Path(tmp)
            for name, address in [('hci0', 'AA:BB:CC:DD:EE:FF'), ('hci2', '11:22:33:44:55:66')]:
                (root / name).mkdir()
                (root / name / 'address').write_text(address)
            stdin = io.StringIO('bad\n3\n2\n')
            stdin.isatty = lambda: True
            with patch('blueaudit.adapters.controllers.sys.stdin', stdin), redirect_stderr(io.StringIO()) as err:
                self.assertEqual(select_controller(sysfs=root), 'hci2')
            self.assertIn('1. hci0 (AA:BB:CC:DD:EE:FF)', err.getvalue())
            self.assertIn('2. hci2 (11:22:33:44:55:66)', err.getvalue())
            self.assertEqual(err.getvalue().count('Invalid selection'), 2)

    def test_interactive_cancellation_and_explicit_override(self):
        with tempfile.TemporaryDirectory() as tmp, patch('blueaudit.adapters.controllers.sys.platform', 'linux'):
            root = Path(tmp)
            (root / 'hci0').mkdir()
            for response in ('q\n', ''):
                stdin = io.StringIO(response)
                stdin.isatty = lambda: True
                with patch('blueaudit.adapters.controllers.sys.stdin', stdin), redirect_stderr(io.StringIO()):
                    with self.assertRaisesRegex(ControllerUnavailable, 'cancelled'):
                        select_controller(sysfs=root)
            stdin = io.StringIO('q\n')
            stdin.isatty = lambda: True
            with patch('blueaudit.adapters.controllers.sys.stdin', stdin), redirect_stderr(io.StringIO()) as err:
                self.assertEqual(select_controller('hci0', sysfs=root), 'hci0')
                self.assertEqual(err.getvalue(), '')

    def test_cli_uses_choice_before_starting_scan(self):
        from blueaudit.orchestrator import AuditResult
        with tempfile.TemporaryDirectory() as tmp, patch('blueaudit.adapters.controllers.sys.platform', 'linux'):
            root = Path(tmp)
            (root / 'hci0').mkdir()
            (root / 'hci2').mkdir()
            stdin = io.StringIO('2\n')
            stdin.isatty = lambda: True
            original_select = select_controller
            with patch('blueaudit.adapters.controllers.sys.stdin', stdin), redirect_stderr(io.StringIO()), \
                 redirect_stdout(io.StringIO()), \
                 patch('blueaudit.cli.select_controller', side_effect=lambda interface: original_select(interface, sysfs=root)), \
                 patch('blueaudit.cli.BleakAdapter') as backend, \
                 patch('blueaudit.cli.run_pipeline', new_callable=AsyncMock, return_value=AuditResult()) as pipeline:
                self.assertEqual(main(['--no-banner', 'scan', '--report-dir', tmp, '--formats', 'json']), 0)
            self.assertEqual(backend.call_args.kwargs['interface'], 'hci2')
            pipeline.assert_awaited_once()

    def test_no_controller_and_non_linux(self):
        with tempfile.TemporaryDirectory() as tmp, patch('blueaudit.adapters.controllers.sys.platform', 'linux'):
            with self.assertRaisesRegex(ControllerUnavailable, 'No Bluetooth controller'):
                select_controller(sysfs=Path(tmp))
        with patch('blueaudit.adapters.controllers.sys.platform', 'darwin'):
            self.assertIsNone(select_controller())
            with self.assertRaisesRegex(ControllerUnavailable, 'only supported on Linux'):
                select_controller('hci0')

    def test_read_controller_address(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'hci2').mkdir()
            (root / 'hci2' / 'address').write_text('aa:bb:cc:dd:ee:ff\n')
            self.assertEqual(controller_address('hci2', sysfs=root), 'AA:BB:CC:DD:EE:FF')
            (root / 'hci2' / 'address').write_text('invalid')
            with self.assertRaises(ControllerUnavailable):
                controller_address('hci2', sysfs=root)

    def test_bleak_passes_selected_adapter_to_scan_and_client(self):
        scope = AuthorizationScope(owned_addresses={'AA'}, authorized_addresses=set())
        adapter = BleakAdapter(scope=scope, interface='hci2')
        scanner = MagicMock()
        scanner.discover = AsyncMock(return_value={})
        client = MagicMock()
        context = MagicMock()
        context.__aenter__ = AsyncMock(return_value=client)
        context.__aexit__ = AsyncMock(return_value=False)
        client.read_gatt_char = AsyncMock(return_value=b'x')
        with patch('blueaudit.adapters.bleak_adapter.BleakScanner', scanner), patch('blueaudit.adapters.bleak_adapter.BleakClient', return_value=context) as client_factory:
            asyncio.run(adapter.discover())
            asyncio.run(adapter.read_gatt('AA', 's', 'c'))
        scanner.discover.assert_awaited_once_with(timeout=5.0, return_adv=True, adapter='hci2')
        client_factory.assert_called_once_with('AA', adapter='hci2')

    def test_bluez_passes_controller_for_sdp_and_guards_connect_input(self):
        addr = 'AA:BB:CC:DD:EE:FF'
        adapter = BluezClassicAdapter(AuthorizationScope(owned_addresses={addr}, authorized_addresses=set()), interface='hci3')
        with patch('blueaudit.adapters.bluez.shutil.which', return_value='/usr/bin/sdptool'), patch.object(adapter, '_run', return_value='') as run:
            asyncio.run(adapter.get_classic_sdp(addr))
        self.assertEqual(run.call_args.args[0], ['sdptool', '-i', 'hci3', 'browse', addr])
        malicious = 'AA\nscan on'
        adapter.scope = AuthorizationScope(owned_addresses={malicious}, authorized_addresses=set())
        with self.assertRaises(ValueError):
            asyncio.run(adapter.reconnect(malicious))

    def test_bluez_selects_controller_in_same_scan_session(self):
        adapter = BluezClassicAdapter(interface='hci2')
        process = MagicMock()
        process.stdin = MagicMock()
        process.returncode = 0
        with patch('blueaudit.adapters.bluez.controller_address', return_value='AA:BB:CC:DD:EE:FF'), \
             patch('blueaudit.adapters.bluez.subprocess.Popen', return_value=process), \
             patch('blueaudit.adapters.bluez.time.sleep') as sleep:
            adapter._ctl('devices', timeout=5, scan_seconds=3)
        self.assertEqual([c.args[0] for c in process.stdin.write.call_args_list],
                         ['select AA:BB:CC:DD:EE:FF\n', 'scan on\n', 'scan off\n', 'devices\nquit\n'])
        sleep.assert_called_once_with(3)

    def test_bluetoothctl_prompt_parsing(self):
        devices = parse_bluetoothctl_devices('\x1b[0;94m[bluetooth]#\x1b[0m Device AA:BB:CC:DD:EE:FF Test\n')
        self.assertEqual(devices[0].name, 'Test')

    def test_cli_fake_offline_and_no_hardware_error(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
            with patch('blueaudit.cli.select_controller', side_effect=ControllerUnavailable('No Bluetooth controller found')) as select:
                self.assertEqual(main(['--no-banner', 'scan', '--adapter', 'fake', '--report-dir', tmp, '--formats', 'json']), 0)
                select.assert_not_called()
                self.assertEqual(main(['--no-banner', 'scan', '--report-dir', tmp]), 2)
                self.assertIn('No Bluetooth controller found', err.getvalue())

    def test_cli_selects_requested_interface_and_surfaces_discovery_failure(self):
        from blueaudit.orchestrator import AuditResult
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
            with patch('blueaudit.cli.select_controller', return_value='hci2') as select, \
                 patch('blueaudit.cli.BleakAdapter') as backend, \
                 patch('blueaudit.cli.run_pipeline', new_callable=AsyncMock,
                       return_value=AuditResult(notes=['Discovery failed; returning empty safe result: powered off'])):
                code = main(['--no-banner', 'scan', '--interface', 'hci2', '--report-dir', tmp])
            self.assertEqual(code, 2)
            select.assert_called_once_with('hci2')
            self.assertEqual(backend.call_args.kwargs['interface'], 'hci2')
            self.assertIn('powered off', err.getvalue())
            self.assertFalse((Path(tmp) / 'blueaudit-result.json').exists())

    def test_capture_scope_before_selection(self):
        with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()), patch('blueaudit.cli.select_controller') as select:
            self.assertEqual(main(['--no-banner', 'capture', '--output', 'out.pcap']), 2)
            select.assert_not_called()

    def test_fake_rejects_interface(self):
        with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
            self.assertEqual(main(['--no-banner', 'scan', '--adapter', 'fake', '--interface', 'hci0']), 2)


if __name__ == '__main__':
    unittest.main()
