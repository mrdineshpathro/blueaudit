<p align="center">
  <img src="assets/logo.png" alt="blueaudit logo" width="240">
</p>

<h1 align="center">blueaudit</h1>

<p align="center">
  <b>Authorized Bluetooth (Classic + BLE) security auditing tool for Kali Linux.</b><br>
  Discover and audit Bluetooth devices you own — local-first, no telemetry, unknown is never reported as secure.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Version-0.3.0-2563eb" alt="Version 0.3.0">
  <img src="https://img.shields.io/badge/Python-%3E%3D3.11-3776AB?logo=python&logoColor=white" alt="Python >= 3.11">
  <img src="https://img.shields.io/badge/Platform-Kali%20Linux%20%7C%20Linux-367BF0?logo=kali-linux&logoColor=white" alt="Kali Linux">
  <img src="https://img.shields.io/badge/License-MIT-green" alt="License MIT">
  <img src="https://img.shields.io/badge/Authorized%20Use%20Only-Yes-critical" alt="Authorized use only">
</p>

<p align="center">
  <a href="https://github.com/mrdineshpathro"><img src="https://img.shields.io/badge/GitHub-mrdineshpathro-181717?logo=github&logoColor=white" alt="GitHub"></a>
  <a href="https://www.instagram.com/mr_dineshpatro"><img src="https://img.shields.io/badge/Instagram-mr_dineshpatro-E4405F?logo=instagram&logoColor=white" alt="Instagram"></a>
  <a href="https://buymeacoffee.com/mrdineshpathro"><img src="https://img.shields.io/badge/Buy%20Me%20a%20Coffee-mrdineshpathro-FFDD00?logo=buy-me-a-coffee&logoColor=black" alt="Buy Me a Coffee"></a>
</p>

> ⚠️ **Authorized use only.** Test only devices you own or have explicit written permission to assess.
> No telemetry. Local-first. No credential printing. No firmware flashing. No out-of-scope active auditing. Explicit captures and local data may contain sensitive information; protect them.

**Tags:** `bluetooth` · `bluetooth-security` · `ble` · `bluetooth-low-energy` · `security-audit` · `kali-linux` · `python` · `bluez` · `bleak` · `gatt` · `wireless-security` · `cybersecurity` · `infosec`

---

## 📑 Table of Contents

- [Quick start](#-quick-start)
- [Description](#-description)
- [Features](#-features)
- [Requirements](#-requirements)
- [Installation on Kali Linux (Step by Step)](#-installation-on-kali-linux-step-by-step)
- [Usage](#-usage)
- [Python API](#-python-api)
- [Safety Model](#️-safety-model)
- [Testing](#-testing)
- [Local device inventory](#local-device-inventory)
- [Physical adapter verification](#physical-adapter-verification-checklist)
- [Troubleshooting](#-troubleshooting-kali-linux)
- [Author & Support](#-author--support)
- [Not Claimed](#-not-claimed)
- [License](#-license)

## ⚡ Quick start

Already installed? Start with an offline check, then choose your adapter in the
guided menu:

```bash
blueaudit --version
blueaudit --no-banner scan --adapter fake    # offline; no hardware needed
blueaudit guided                              # interactive setup
```

For installation, follow the [Kali Linux steps](#-installation-on-kali-linux-step-by-step).
Only audit devices you own or have explicit permission to test. **Hardware behavior,
including live Classic discovery, still needs verification on physical adapters.**

## 📝 Description

**blueaudit** is a Python security-auditing tool for Bluetooth Classic and Bluetooth Low Energy (BLE) devices. It discovers nearby devices, classifies them (headphones, earbuds/TWS, speakers, phones, and more), reviews advertising and privacy exposure, audits pairing/bonding, enumerates GATT services and Classic SDP profiles, performs authorized HCI capture to PCAP, runs safe bounded fuzzing only against your own isolated test peripheral, statically analyses legally obtained firmware, and streams scan results to the terminal.

Everything runs locally with **no telemetry**. Security facts that cannot be verified are reported as `unknown`/`unverified` — never as "secure". Active auditing is fail-closed behind an explicit authorization scope: passive discovery is never treated as permission to audit.

## ✨ Features

- **Discovery:** nearby Classic + BLE devices; name/address/address type/class/appearance; RSSI; rough proximity; discoverable/connectable; MAC-randomization notes.
- **Classification:** headphones, earbuds, TWS earbuds, speakers, phones, other; confidence/source.
- **Advertising/privacy:** AD parsing; advertised services; identifier exposure; not individual tracking.
- **Pairing/bonding:** Just Works vs Passkey/OOB/Numeric Comparison/legacy; Secure Connections; MITM; bonding/trusted review; weak/default PIN assessment without revealing PIN; owned reconnect test.
- **GATT:** service/characteristic/descriptor enumeration; read/write/notify/indicate; encryption/auth status; exposed custom services; protected-operation checks.
- **Classic:** SDP; A2DP/HFP/AVRCP/HSP; audio capabilities; firmware version where public; update authenticity where public; no flashing.
- **Capture/analysis:** authorized HCI `btmon` to PCAP; optional sniffer pcap; read-only pcap; minimal HCI timeline; malformed-packet safe; no evidence mutation.
- **Fuzzing:** owned isolated test peripheral only; safe bounded GATT cases; rate limit; restore original; audit results; no third-party targets.
- **Firmware:** read-only legal-firmware static analysis; strings; secret marker scan without printing secret values; known private-key marker; entropy; embedded signature; sha256; signature not invented; no CVE claims without a source.
- **Terminal output:** live scan events, human-readable on a terminal or newline-delimited JSON for scripts; monitoring emits JSON samples. No automatic scan report files.
- **Pipeline:** combined discovery, authorized audit, and terminal findings.
- **Powerful additions:** `monitor`, `snapshot`, `diff`, `gatt-diff`, `classic-diff`, `bonding-diff`, `pairing-review`, `probe`, `capture-safe`, `pcap-stats`, `replay`, safe fuzz profiles and anomaly analysis, `firmware-sbom`, `firmware-verify`, `firmware-diff`, `firmware-advisories`, `policy`, `finding-diff`, `history`. All remain authorized-only, local-first, secret-safe, unknown-not-secure, no firmware flashing, no brute-force, no unauthorized capture, no hardware claims.
- **Defensive attack-class readiness:** `threat-check`, `scan --threat-profile attack-classes`; maps 20 attack classes to evidence + remediation: BlueSnarfing, BlueBugging, BlueBorne, BlueJacking, Bluetooth MITM, Bluetooth spoofing, Bluetooth eavesdropping, pairing downgrade, PIN brute-force readiness, Bluetooth DoS readiness, KNOB, BIAS, BLESA, SweynTooth, GATT Unauthorized Access, GATT Write Abuse, Replay Attack, BLE Tracking, BLE Relay Attack, and Just Works Pairing Abuse. **No offensive capability**; no unauthorized access, data extraction, message sending, impersonation, interception/manipulation, unauthorized listening, pairing downgrade, PIN brute-force, lockout bypass, flooding/jamming, DoS, or hardware claims. Unknown/unverified not secure.

## 📋 Requirements

| Requirement | Notes |
|---|---|
| Kali Linux | Debian-based; instructions below target Kali. Other Linux distros with BlueZ work similarly. |
| Python | `>= 3.11` (check with `python3 --version`) |
| Bluetooth adapter | USB BT adapter or built-in adapter visible to Kali (VMs need USB passthrough) — only needed for real hardware scans, not for offline tests |
| System tools | `git`, `bluez` (`bluetoothctl`, `btmon`), `dbus`, `python3-venv` |
| Python packages | None required for the core. Optional: `bleak` for real BLE scanning (`pip install '.[ble]'` or `'.[all]'`) |

## 🐉 Installation on Kali Linux (Step by Step)

### Step 1 — Update your Kali system

```bash
sudo apt update
sudo apt upgrade -y        # optional, recommended on a fresh install
```

### Step 2 — Install system dependencies

```bash
sudo apt install -y git python3 python3-pip python3-venv bluez bluez-tools dbus rfkill
```

- `bluez` provides the Bluetooth stack plus `bluetoothctl` and `btmon` (used by the `capture` command).
- `python3-venv` lets you install blueaudit in an isolated virtual environment (see Step 5).

Verify the Python version (must be 3.11 or newer):

```bash
python3 --version
```

### Step 3 — Enable the Bluetooth service and unblock the adapter

```bash
sudo systemctl enable --now bluetooth
sudo rfkill unblock bluetooth
bluetoothctl power on
bluetoothctl show        # check for "Powered: yes"
```

> 💡 **VM users:** a hypervisor does not expose the host's built-in Bluetooth by default. Pass through a USB Bluetooth adapter to the Kali VM (e.g. VirtualBox/VMware USB filtering), or use a machine with a real adapter.

### Step 4 — Clone the repository

```bash
git clone https://github.com/mrdineshpathro/blueaudit.git
cd blueaudit
```

### Step 5 — Create and activate a virtual environment (recommended)

Kali ships Python with PEP 668 "externally managed" protection, so a plain `pip install` into the system Python will be refused. A virtual environment avoids that cleanly:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
```

Your prompt should now start with `(.venv)`.

### Step 6 — Install blueaudit

```bash
# Full install: core + bleak BLE backend (recommended for real hardware)
pip install '.[all]'

# — or choose what you need:
pip install .            # core only (offline/fake adapter and tests)
pip install '.[ble]'     # core + bleak BLE backend
pip install '.[dev]'     # core + pytest (for running the test suite)
```

Notes:

- The `classic` extra needs no PyPI packages: Classic SDP uses the system BlueZ tools.
- Versions are resolved by pip at install time; nothing is pinned from memory.

### Step 7 — Verify the installation

```bash
blueaudit --version

# Offline smoke test (no Bluetooth hardware needed):
blueaudit --no-banner scan --adapter fake
```

If this succeeds, blueaudit is installed correctly. 🎉 Scans show readable live terminal events (or newline-delimited JSON when output is redirected) and do not create report files.
BLE sightings appear during the scan; findings and active-audit details appear as processing completes.
The BlueZ Classic backend streams discovery notifications during the scan (hardware behavior still needs verification).
Monitoring prints each sample as it completes. The explicit `snapshot`, `capture`, and `history`
commands can still write local data when requested; previously saved reports are not deleted.

### Step 8 — First real scan (your own devices only)

Passive scan first — just look at what is around you:

```bash
blueaudit --no-banner scan --adapter bleak --timeout 10
```

On Linux, blueaudit lists detected HCI adapters and asks you to select one **before**
the hardware operation starts. Enter the number shown (or `q` to cancel). The prompt
appears for each interactive hardware command, so you can choose a different adapter
when hardware changes. To skip the prompt, specify an interface directly:

```bash
blueaudit --no-banner adapters --health  # list controllers and query BlueZ power state
blueaudit --no-banner scan --interface hci2 --timeout 10
```

Without a terminal, blueaudit selects the lowest-numbered controller automatically.
`--interface hciN` also works with `monitor`, `snapshot`, `probe`, `fuzz`,
`capture`, and `capture-safe`. It selects hardware, while `--adapter` selects the
software backend (`bleak`, `bluez`, or `fake`). The fake backend needs no hardware
and does not accept `--interface`. On non-Linux systems Bleak uses its native default;
manual HCI selection is Linux-only. Detection does not ensure that an adapter is powered
or working, and selection does not power it on or unblock it. Use `bluetoothctl list`,
`bluetoothctl show`, and Step 3 to check its status.

Active auditing of a device **you own** (replace the address with your own device's):

```bash
blueaudit --no-banner scan --adapter bleak --active \
  --owned AA:BB:CC:DD:EE:FF
```

### Step 9 — (Optional) Authorized HCI capture with `btmon`

```bash
blueaudit --no-banner capture --output capture.pcap --duration 10 --authorized-environment
blueaudit --no-banner decode capture.pcap
```

Capture requires an authorized address or `--authorized-environment`, and uses the BlueZ `btmon` tool installed in Step 2. Use `--authorized-environment` **only** when you have permission to capture the entire environment. Capture files may contain sensitive traffic or credentials: protect them and delete them when no longer needed.

### Updating later

```bash
git pull
pip install '.[all]'
```

### Uninstalling

```bash
pip uninstall blueaudit         # optional; run while the venv is active
deactivate                      # leave the virtual environment
rm -rf .venv                    # optional cleanup
```

## 🚀 Usage

| Goal | Command |
|---|---|
| Guided setup | `blueaudit guided` |
| List adapters and check power | `blueaudit adapters --health` |
| Offline demo | `blueaudit scan --adapter fake` |
| Live BLE scan | `blueaudit scan --adapter bleak --timeout 10` |
| Live Classic scan | `blueaudit scan --adapter bluez --timeout 10` |
| Stream JSON events | `blueaudit --no-banner scan --output-style json` |
| Command help | `blueaudit --help` or `blueaudit scan --help` |

Global options such as `--no-banner` go **before** the subcommand; scan-specific
options go after `scan`. Results may contain device identifiers: protect terminal
logs and any explicitly saved data.

```bash
blueaudit --version
blueaudit --no-banner scan --adapter fake
```

Real BLE scan (owned/authorized scope required for `--active`):

```bash
blueaudit --no-banner scan --adapter bleak --timeout 5
blueaudit --no-banner scan --adapter bleak --active --owned AA:BB:CC:DD:EE:FF
```

Capture (authorized environment or authorized address):

```bash
blueaudit --no-banner capture --output capture.pcap --duration 10 --authorized-environment
blueaudit --no-banner decode capture.pcap
```

Legal firmware analysis (read-only):

```bash
blueaudit --no-banner firmware ./firmware.bin
```

Owned-test GATT fuzzing (explicit; isolated test peripheral):

```bash
blueaudit --no-banner fuzz --address AA:BB:CC:DD:EE:FF --service SERVICE_UUID --characteristic CHAR_UUID --owned-test --owned AA:BB:CC:DD:EE:FF
```

Monitor, snapshot, and defensive threat-readiness checks:

```bash
blueaudit --no-banner monitor --adapter bleak --max-samples 10
blueaudit --no-banner snapshot --adapter bleak --output snapshot.json
blueaudit --no-banner threat-check --threat just_works_pairing_abuse --evidence @evidence.json
blueaudit --no-banner scan --adapter bleak --threat-profile attack-classes
```

The startup banner shows the author’s GitHub, Instagram and Buy Me a Coffee links. Use `--no-banner` to suppress it. When standard output is redirected, the banner is sent to standard error to keep JSON output clean. Color is used only on compatible terminals and respects `NO_COLOR`.
You can add another attribution link:

```bash
blueaudit --own-link "https://github.com/mrdineshpathro" scan --adapter fake
```

### Guided scan and terminal output

Run the guided setup in an interactive terminal:

```bash
blueaudit guided
```

Choose a BLE, Classic, or offline fake backend, then passive discovery or an
active audit. For active audits, supply the addresses you own or have explicit
permission to test. Hardware selection follows the existing adapter prompt.
Use `q` to cancel a menu. Inventory records never grant authorization.

Scans choose a readable view on a terminal and newline-delimited JSON when
redirected. Override the format if needed:

```bash
blueaudit --no-banner scan --adapter fake --output-style human
blueaudit --no-banner scan --adapter fake --output-style json
blueaudit --no-banner adapters --health
```

The health command queries BlueZ for the controller name and power state. It
never changes controller settings. If unavailable, the status is unknown;
rfkill block status is shown when available; supported capabilities may remain unknown.
BLE and Classic sightings are streamed as they arrive. Hardware behavior has not
been verified on physical adapters. Explicit `snapshot`,
`capture`, and `history` commands may still save data; normal scans do not
write report files. Existing saved reports are not deleted.

## 🐍 Python API

```python
import asyncio
from blueaudit.adapters.fake import FakeAdapter
from blueaudit.orchestrator import run_pipeline
from blueaudit.scope import AuthorizationScope

scope = AuthorizationScope(owned_addresses={"AA:BB:CC:DD:EE:FF"}, authorized_addresses=set())
result = asyncio.run(run_pipeline(FakeAdapter(), scope, active=False))
print(result.to_dict())
```

## 🛡️ Safety Model

- Passive discovery is not permission to audit.
- Active GATT/pairing/classic audit requires `AuthorizationScope.require_authorized`.
- Fuzzing requires `owned_test=True`, authorized scope, rate limits, max payload, restore-original attempt, and no third-party targets.
- Capture requires authorized address or `authorized_environment=True`.
- Weak-PIN checks don't print the PIN; don't brute-force third-party pairing; don't bypass lockout.
- The banner displays the author’s links; additional attribution links are optional (`--own-link`).
- Terminal output may contain sensitive device identifiers. Protect any terminal logs or files you explicitly save.

## 🧪 Testing

```bash
python3 -m unittest discover -s tests -v
python3 -m compileall blueaudit
```

No Bluetooth hardware is required for offline tests. Hardware behavior is not claimed verified by offline tests.

## Local device inventory

Record device metadata locally (do not put passwords, keys, or other secrets in notes):

```bash
blueaudit --no-banner inventory --db inventory.db put --address AA:BB:CC:DD:EE:FF \
  --name "Lab headset" --ownership owned --tag lab
blueaudit --no-banner inventory --db inventory.db list
```

To compare a scan against the inventory and update last-seen timestamps for known
entries, explicitly opt in:

```bash
blueaudit --no-banner scan --inventory-db inventory.db
```

The terminal displays unrecognized and not-seen addresses. Not seen means only
that an entry was not observed during this scan; unrecognized does not imply a
threat. Randomized addresses can change. Observations of unrecognized devices
are not added to the inventory automatically.

To compare collected GATT and pairing information, first create an explicit
active snapshot of your authorized device, then scan against it:

```bash
blueaudit --no-banner snapshot --active --owned AA:BB:CC:DD:EE:FF --output snapshot.json
blueaudit --no-banner scan --active --owned AA:BB:CC:DD:EE:FF --baseline snapshot.json
```

Only successfully collected profiles for addresses present in both snapshots and
explicitly authorized are compared. Missing data is not treated as a secure result
or proof a device is absent. The scan does not update the baseline.

Inventory records are user-supplied metadata, **not proof of ownership or authorization**.
They do not grant permission or change scan scope; provide `--owned` or `--authorized`
explicitly for active operations. The database is local and is not encrypted by blueaudit.
Offline firmware advisory matching requires an exact package and version in both the
input and the imported advisory; a match is not proof that a device is vulnerable.
Use `firmware-advisories advisories.json --package PACKAGE --fw-version VERSION --explain`
for match evidence and uncertainty (prepend `blueaudit --no-banner` to run it). Maintain the offline advisory file yourself; no
network updates or advisory provenance verification are performed.

### Physical adapter verification checklist

Automated tests use fake or mocked backends and cannot establish hardware
compatibility. On an authorized Kali host, test each built-in or USB adapter:

1. Run `blueaudit --no-banner adapters --health` and compare its state with
   `bluetoothctl list`, `bluetoothctl show`, and `rfkill list`.
2. Run `blueaudit scan --adapter bleak --timeout 15` and verify that an owned,
   advertising BLE device appears during discovery. Try `--interface hciN`
   if more than one adapter is available.
3. Run `blueaudit scan --adapter bluez --timeout 15` and check that an owned
   discoverable Classic device appears. Bluetooth and BlueZ versions may vary.
4. Only with explicit permission, use `--active --owned ADDRESS` for an owned
   test device. Confirm unknown security properties remain marked unverified.
5. Repeat after disconnecting or blocking the adapter and verify errors are clear;
   do not interpret missing discoveries as proof that a device is absent or safe.

## 🔧 Troubleshooting (Kali Linux)

| Problem | Fix |
|---|---|
| `externally-managed-environment` from pip | Use the virtual environment from Step 5 (`source .venv/bin/activate`) — do not force-install into the system Python. |
| `blueaudit: command not found` | Activate the venv (`source .venv/bin/activate`), or reinstall with `pip install '.[all]'` from the repo root. |
| No Bluetooth adapter found | Run Step 3 (`systemctl enable --now bluetooth`, `rfkill unblock bluetooth`, `bluetoothctl power on`). In a VM, pass through a USB BT adapter. |
| Permission denied talking to Bluetooth/D-Bus | Make sure the `bluetooth` service and D-Bus are running (`systemctl status bluetooth dbus`), then log out/in or reboot. |
| BLE scan finds nothing with `bleak` | Confirm `pip install '.[ble]'` was used, the adapter is powered (`bluetoothctl show`), and the target device is advertising/connectable. |
| `btmon` not found during capture | Install BlueZ: `sudo apt install -y bluez` (Step 2). |
| Python too old (`requires-python >= 3.11`) | Update Kali (`sudo apt update && sudo apt upgrade`) or use a newer `python3` from Kali's repositories. |

## 👤 Author & Support

Created and maintained by **Dinesh Pathro** ([@mrdineshpathro](https://github.com/mrdineshpathro)).

| | Link |
|---|---|
| 💻 GitHub | [github.com/mrdineshpathro](https://github.com/mrdineshpathro) |
| 📸 Instagram | [instagram.com/mr_dineshpatro](https://www.instagram.com/mr_dineshpatro) |
| ☕ Buy Me a Coffee | [buymeacoffee.com/mrdineshpathro](https://buymeacoffee.com/mrdineshpathro) |

If blueaudit helps your Bluetooth security work, consider supporting development — scan the QR code or tap the link above:

<p align="center">
  <a href="https://buymeacoffee.com/mrdineshpathro">
    <img src="assets/qr-buymeacoffee.png" alt="Scan to support Dinesh Pathro on Buy Me a Coffee" width="200">
  </a>
  <br>
  <a href="https://buymeacoffee.com/mrdineshpathro"><b>buymeacoffee.com/mrdineshpathro</b></a>
</p>

## 🚫 Not Claimed

No full Wireshark-class BLE/classic decoder, no exhaustive SDP parser, no vendor firmware signature verification without vendor keys, no automatic CVE correlation without a source, no guarantee that unknown security flags mean insecure, no safe fuzzing of non-owned devices, no proof of reconnect security without hardware verification.

## 📄 License

MIT — see `pyproject.toml`.

---

<p align="center">
  Made with ❤️ by <a href="https://github.com/mrdineshpathro">Dinesh Pathro</a> ·
  <a href="https://www.instagram.com/mr_dineshpatro">Instagram</a> ·
  <a href="https://buymeacoffee.com/mrdineshpathro">Buy Me a Coffee</a>
</p>
