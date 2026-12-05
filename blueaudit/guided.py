"""Interactive scan setup; never infers authorization from discovery or inventory."""
from __future__ import annotations

import sys
from typing import TextIO


def guided_scan_args(stdin: TextIO | None = None, output: TextIO | None = None) -> list[str]:
    inp, out = stdin or sys.stdin, output or sys.stderr
    if not inp.isatty():
        raise ValueError('Guided scan requires an interactive terminal; use the scan command for scripts.')

    def ask(prompt: str) -> str:
        print(prompt, end='', file=out, flush=True)
        value = inp.readline()
        if not value:
            raise ValueError('Guided scan cancelled.')
        return value.strip()

    def choose(prompt: str, choices: dict[str, str]) -> str:
        while True:
            value = ask(prompt).lower()
            if value in {'q', 'quit'}:
                raise ValueError('Guided scan cancelled.')
            if value in choices:
                return choices[value]
            print('Invalid choice. Try again or enter q to cancel.', file=out)

    print('Blueaudit guided scan — only audit devices you own or are authorized to test.', file=out)
    backend = choose('Backend: [1] BLE (Bleak), [2] Classic (BlueZ), [3] offline demo: ',
                     {'1': 'bleak', '2': 'bluez', '3': 'fake'})
    mode = choose('Scan: [1] passive discovery, [2] authorized active audit: ', {'1': 'passive', '2': 'active'})
    args = ['scan', '--adapter', backend]
    if mode == 'active':
        owned = ask('Owned device addresses (comma-separated; blank if none): ')
        authorized = ask('Other explicitly authorized addresses (comma-separated; blank if none): ')
        if not owned and not authorized:
            raise ValueError('Active audit requires at least one explicit owned or authorized address.')
        args.extend(['--active', '--owned', owned, '--authorized', authorized])
    return args
