# Changelog

## v0.3.0

- Stream scan results to the terminal instead of generating automatic scan report files; human view and newline-delimited JSON are available.
- Add guided scan setup, adapter power and rfkill checks when available, and live BLE and BlueZ discovery notifications.
- Add opt-in inventory observations and last-seen timestamps, plus authorized snapshot baseline comparisons for GATT and pairing changes.
- Surface unverified pairing and GATT read protection, finding evidence, severity summaries, and optional explained offline advisory matches.
- Update the README with usage, limitations, and a physical-adapter verification checklist.
- Hardware compatibility has not been verified against physical Bluetooth controllers. Unsupported capability, pairing and permission data remain unknown, not secure.
- Explicit capture, snapshot and history commands still save data when requested. Legacy Python report APIs remain available, but scans do not generate reports.

## v0.2.0

- Detect Linux Bluetooth controllers and offer interactive selection before hardware operations; allow an explicit interface or automatic selection for non-interactive use.
- List kernel-visible controllers with `adapters`; power, block status and capabilities remain unknown where not verified.
- Manage an explicit local SQLite device inventory. Inventory entries do not grant authorization; active operations still require explicit scope.
- Match offline firmware advisories only when both package and version match exactly; a match alone is not proof of vulnerability.
- Add the logo, support QR code, project links and step-by-step Kali Linux installation guide.
- Physical Bluetooth hardware behavior has not been verified for these changes. The broader ten-feature roadmap remains in progress.

## v0.1.0

- Initial `blueaudit` release.
- Authorized-only Bluetooth security auditing core; no offensive capability.
- Classic + BLE discovery, RSSI/proximity, advertising/privacy review, device classification incl. TWS.
- Pairing/bonding auditing; no PIN output; no brute-force; owned reconnect test.
- GATT enumeration + permission/encryption auditing; exposed service review; owned isolated safe fuzzing with restore + read-back.
- Classic SDP: A2DP/HFP/AVRCP/HSP; firmware version/authenticity where public; no flashing.
- Authorized HCI capture + safe pcap filtering + read-only local replay + minimal decode + timeline + stats; no raw secret output; `btmon` output suppressed; raw temp removed.
- Read-only legal firmware analysis + SBOM-style output + secret marker scan without values + known-key marker + sha256 + no CVE invented + no flashing.
- 20 defensive attack-class readiness checks: BlueSnarfing, BlueBugging, BlueBorne, BlueJacking, Bluetooth MITM, Bluetooth spoofing, Bluetooth eavesdropping, pairing downgrade, PIN brute-force readiness, Bluetooth DoS readiness, KNOB, BIAS, BLESA, SweynTooth, GATT Unauthorized Access, GATT Write Abuse, Replay Attack, BLE Tracking, BLE Relay Attack, Just Works Pairing Abuse.
- `threat-check`; `scan --threat-profile attack-classes`.
- `monitor`, `snapshot`, `diff`, `gatt-diff`, `classic-diff`, `bonding-diff`, `pairing-review`, `probe`, `capture`, `capture-safe`, `decode`, `pcap-stats`, `replay`, `fuzz`, `firmware`, `firmware-sbom`, `firmware-verify`, `firmware-diff`, `firmware-advisories`, `policy`, `finding-diff`, `history`.
- JSON, HTML, PDF, SARIF, CSV, Markdown local reports; `blueaudit-report-v1`; no remote assets; no telemetry; no secret output.
- `redact_sensitive`; `AuditResult`/`Finding` redaction; `firmware-advisories --fw-version`.
- Fail-closed `AuthorizationScope`; owned-only writes; `unknown`/`unverified`; no hardware claims; `check_update_authenticity` requires signature + matching hashes; `evaluate_policy` fail-closed; `BLUETOOTH_MITM` hardened only with verified pairing/encryption.
- Optional `bleak` BLE; BlueZ classic; `btmon`; Linux-first; offline `FakeAdapter`.
