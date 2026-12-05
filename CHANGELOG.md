# Changelog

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
