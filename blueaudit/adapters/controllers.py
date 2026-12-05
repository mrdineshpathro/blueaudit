"""Select local Linux Bluetooth controllers without changing their configuration."""
from __future__ import annotations

import re
import sys
from pathlib import Path


class ControllerUnavailable(RuntimeError):
    """No usable controller could be selected."""


def select_controller(interface: str | None = None, *, sysfs: Path = Path('/sys/class/bluetooth')) -> str | None:
    """Select an HCI controller, or validate an explicit selection.

    Interactive terminals prompt before starting; non-interactive runs choose the
    lowest numbered controller so scripts do not block.

    Non-Linux platforms retain Bleak's native default unless explicitly specified.
    Presence in sysfs does not imply that a controller is powered or operational.
    """
    if interface is not None and not re.fullmatch(r'hci(?:0|[1-9][0-9]*)', interface):
        raise ControllerUnavailable('Invalid interface; use an HCI name such as hci0.')
    if sys.platform != 'linux':
        if interface is not None:
            raise ControllerUnavailable('--interface selection is only supported on Linux.')
        return None
    try:
        controllers = sorted((p.name for p in sysfs.iterdir() if re.fullmatch(r'hci(?:0|[1-9][0-9]*)', p.name)),
                             key=lambda name: int(name[3:]))
    except FileNotFoundError:
        controllers = []
    except OSError as exc:
        raise ControllerUnavailable(f'Cannot list Bluetooth controllers: {exc}') from exc
    if interface is not None:
        if interface not in controllers:
            raise ControllerUnavailable(f'Bluetooth controller {interface} not found. Check bluetoothctl list and USB passthrough.')
        return interface
    if not controllers:
        raise ControllerUnavailable('No Bluetooth controller found. Connect an adapter, check USB passthrough, and start Bluetooth. Use --adapter fake for an offline demo.')
    if not sys.stdin.isatty():
        return controllers[0]

    print("Available Bluetooth adapters:", file=sys.stderr)
    for index, name in enumerate(controllers, 1):
        try:
            address = controller_address(name, sysfs=sysfs)
        except ControllerUnavailable:
            address = "address unavailable"
        print(f"  {index}. {name} ({address})", file=sys.stderr)
    while True:
        print("Select adapter number (or q to cancel): ", end="", file=sys.stderr, flush=True)
        try:
            choice = sys.stdin.readline()
        except OSError as exc:
            raise ControllerUnavailable(f"Cannot read adapter selection: {exc}") from exc
        if not choice or choice.strip().lower() in {"q", "quit"}:
            raise ControllerUnavailable("Bluetooth adapter selection cancelled.")
        choice = choice.strip()
        if choice.isascii() and choice.isdigit() and len(choice) <= 9:
            number = int(choice)
            if 1 <= number <= len(controllers):
                selected = controllers[number - 1]
                if not (sysfs / selected).exists():
                    raise ControllerUnavailable(f"Bluetooth controller {selected} is no longer available; try again.")
                return selected
        print("Invalid selection. Enter a listed number or q to cancel.", file=sys.stderr)


def controller_address(interface: str, *, sysfs: Path = Path('/sys/class/bluetooth')) -> str:
    try:
        address = (sysfs / interface / 'address').read_text().strip().upper()
    except OSError as exc:
        raise ControllerUnavailable(f'Cannot read address for {interface}: {exc}') from exc
    if not re.fullmatch(r'(?:[0-9A-F]{2}:){5}[0-9A-F]{2}', address):
        raise ControllerUnavailable(f'Invalid controller address for {interface}.')
    return address


def list_controllers(*, sysfs: Path = Path('/sys/class/bluetooth')) -> list[dict[str, str | None]]:
    """List kernel-visible HCI names and addresses; unsupported status is unknown."""
    if sys.platform != 'linux':
        raise ControllerUnavailable('Adapter listing is only supported on Linux.')
    try:
        names = sorted((p.name for p in sysfs.iterdir() if re.fullmatch(r'hci(?:0|[1-9][0-9]*)', p.name)),
                       key=lambda name: int(name[3:]))
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise ControllerUnavailable(f'Cannot list Bluetooth controllers: {exc}') from exc
    result = []
    for name in names:
        try:
            address = controller_address(name, sysfs=sysfs)
        except ControllerUnavailable:
            address = None
        result.append({'interface': name, 'address': address, 'powered': None, 'blocked': None,
                       'capabilities': None})
    return result
