import io
import unittest
from blueaudit.guided import guided_scan_args


class GuidedTests(unittest.TestCase):
    def input(self, text):
        stream = io.StringIO(text)
        stream.isatty = lambda: True
        return stream

    def test_passive_and_invalid_retry(self):
        out = io.StringIO()
        self.assertEqual(guided_scan_args(self.input('wrong\n3\n1\n'), out), ['scan', '--adapter', 'fake'])
        self.assertIn('Invalid choice', out.getvalue())

    def test_active_requires_explicit_scope(self):
        with self.assertRaisesRegex(ValueError, 'explicit'):
            guided_scan_args(self.input('1\n2\n\n\n'), io.StringIO())
        args = guided_scan_args(self.input('1\n2\nAA:BB:CC:DD:EE:FF\n\n'), io.StringIO())
        self.assertIn('--active', args)
        self.assertIn('AA:BB:CC:DD:EE:FF', args)

    def test_cancel_and_noninteractive(self):
        with self.assertRaisesRegex(ValueError, 'cancelled'):
            guided_scan_args(self.input('q\n'), io.StringIO())
        with self.assertRaisesRegex(ValueError, 'interactive'):
            guided_scan_args(io.StringIO(''), io.StringIO())
