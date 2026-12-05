# blueaudit

Authorized Bluetooth security auditing. **Test only devices you own or have explicit written permission to assess.**

No telemetry. Local-first. No third-party promo injected. No credential printing. No firmware flashing. No out-of-scope active auditing.

## Status

v0.1.0. Core logic is tested offline with a fake adapter. Hardware paths are adapter-based; verify on your owned adapter/device before relying on results. Unverified findings are marked `unverified`; unknown encryption/pairing/firmware authenticity is not reported as secure.

## Features

- Discovery: nearby classic + BLE devices; name/address/address type/class/appearance; RSSI; rough proximity; discoverable/connectable; MAC-randomization notes.
- Classification: headphones, earbuds, TWS earbuds, speakers, phones, other; confidence/source.
- Advertising/privacy: AD parsing; advertised services; identifier exposure; not individual tracking.
- Pairing/bonding: Just Works vs Passkey/OOB/Numeric Comparison/legacy; Secure Connections; MITM; bonding/trusted review; weak/default PIN assessment without revealing PIN; owned reconnect test.
- GATT: service/characteristic/descriptor enumeration; read/write/notify/indicate; encryption/auth status; exposed custom services; protected-operation checks.
- Classic: SDP; A2DP/HFP/AVRCP/HSP; audio capabilities; firmware version where public; update authenticity where public; no flashing.
- Capture/analysis: authorized HCI `btmon` to PCAP; optional sniffer pcap; read-only pcap; minimal HCI timeline; malformed-packet safe; no evidence mutation.
- Fuzzing: owned isolated test peripheral only; safe bounded GATT cases; rate limit; restore original; audit results; no third-party targets.
- Firmware: read-only legal-firmware static analysis; strings; secret marker scan without printing secret values; known private-key marker; entropy; embedded signature; sha256; signature not invented; no CVE claims without a source.
- Reports: schema `blueaudit-report-v1`; local JSON; self-contained HTML; minimal local PDF; no remote assets; no telemetry.
- Pipeline: combined discover + audit + classic + findings + reports.
- Powerful additions: `monitor`, `snapshot`, `diff`, `gatt-diff`, `classic-diff`, `bonding-diff`, `pairing-review`, `probe`, `capture-safe`, `pcap-stats`, `replay`, safe fuzz profiles + `fuzz-anomaly`, `firmware-sbom`, `firmware-verify`, `firmware-diff`, `firmware-advisories`, `policy`, `finding-diff`, `history`, SARIF/CSV/Markdown/JSON/HTML/PDF reporting. All remain authorized-only, local-first, secret-safe, unknown-not-secure, no firmware flashing, no brute-force, no out-of-scope capture, no hardware claims.
- Defensive attack-class readiness: `threat-check`, `scan --threat-profile attack-classes`; maps 20 attack classes to evidence + remediation: BlueSnarfing, BlueBugging, BlueBorne, BlueJacking, Bluetooth MITM, Bluetooth spoofing, Bluetooth eavesdropping, pairing downgrade, PIN brute-force readiness, Bluetooth DoS readiness, KNOB, BIAS, BLESA, SweynTooth, GATT Unauthorized Access, GATT Write Abuse, Replay Attack, BLE Tracking, BLE Relay Attack, and Just Works Pairing Abuse. **No offensive capability**; no unauthorized access, data extraction, message sending, impersonation, interception/manipulation, unauthorized listening, pairing downgrade, PIN brute-force, lockout bypass, flooding/jamming, DoS, or hardware claims. Unknown/unverified not secure.

## Stack

Python package. Core has no required external Python packages. Optional BLE backend: `bleak`. Linux capture uses BlueZ `btmon`. Classic SDP on real hardware requires platform BlueZ tooling/adapters. Versions are resolved at install/setup time; none are pinned from memory.

```bash
pip install .          # core
pip install '.[ble]'   # optional bleak BLE backend
pip install '.[all]'   # core + optional backends available via Python
```

Harness note: pnpm applies to new Node projects; this tool is Python.

## CLI

```bash
blueaudit --version
blueaudit --no-banner scan --adapter fake --formats json,html,pdf --report-dir reports
```

Real BLE scan (owned/authorized scope required for `--active`):

```bash
blueaudit --no-banner scan --adapter bleak --timeout 5
blueaudit --no-banner scan --adapter bleak --active --owned AA:BB:CC:DD:EE:FF --formats json,html,pdf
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

## Python API

```python
from blueaudit.adapters.fake import FakeAdapter
from blueaudit.orchestrator import run_pipeline
from blueaudit.scope import AuthorizationScope
from blueaudit.report import write_reports

scope = AuthorizationScope(owned_addresses={"AA:BB:CC:DD:EE:FF"}, authorized_addresses=set())
result = await run_pipeline(FakeAdapter(), scope, active=False)
write_reports(result, "reports", formats={"json", "html", "pdf"})
```

## Safety model

- Passive discovery is not permission to audit.
- Active GATT/pairing/classic audit requires `AuthorizationScope.require_authorized`.
- Fuzzing requires `owned_test=True`, authorized scope, rate limits, max payload, restore-original attempt, and no third-party targets.
- Capture requires authorized address or `authorized_environment=True`.
- Weak-PIN checks don't print the PIN; don't brute-force third-party pairing; don't bypass lockout.
- No third-party attribution is injected; own links are optional (`--own-link`, `own_links`).
- Local reports may contain sensitive identifiers; protect/delete them.

## Testing

```bash
python3 -m unittest discover -s tests -v
python3 -m compileall blueaudit
```

No Bluetooth hardware is required for offline tests. Hardware behavior is not claimed verified by offline tests.

## Not claimed

No full Wireshark-class BLE/classic decoder, no exhaustive SDP parser, no vendor firmware signature verification without vendor keys, no automatic CVE correlation without a source, no guarantee that unknown security flags mean insecure, no safe fuzzing of non-owned devices, no proof of reconnect security without hardware verification.
