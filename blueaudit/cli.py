"""Command-line interface for blueaudit."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sqlite3
import sys
import time
from pathlib import Path

from .adapters.bleak_adapter import BleakAdapter
from .adapters.bluez import BluezClassicAdapter
from .adapters.fake import FakeAdapter
from .adapters.controllers import controller_health, list_controllers, select_controller
from .advisories import explain_advisory_matches, load_offline_advisories, match_advisories
from .capture import CaptureUnavailable, capture_hci, require_capture_authorized
from .baselines import compare_authorized_baseline
from .classic import SdpRecord
from .decode import read_pcap, timeline_events
from .diffing import classic_profile_diff, diff_devices, diff_gatt, finding_baseline, finding_diff
from .firmware import analyze_firmware
from .firmware_diff import diff_firmware
from .firmware_sbom import firmware_sbom
from .firmware_verify import verify_firmware_authenticity
from .fuzz import GattFuzzer
from .fuzz_profiles import fuzz_anomaly_report
from .gatt import GattCharacteristic, GattProfile, GattService
from .guided import guided_scan_args
from .history import DeviceHistory
from .inventory import Inventory
from .models import Device
from .monitor import monitor_devices
from .orchestrator import run_pipeline
from .pairing import PairingInfo, PairingMode, bonding_diff, pairing_review
from .pcap_stats import pcap_stats
from .policy import evaluate_policy
from .probing import probe_protected_operation
from .redact import redact_sensitive
from .replay import replay_pcap_annotations
from .scope import AuthorizationScope, ScopeViolation
from .threat_checks import AttackClass, check_attack_readiness, readiness_profile
from .terminal import render_event

__version__ = "0.3.0"


AUTHOR_LINKS = (
    ("GitHub", "https://github.com/mrdineshpathro"),
    ("Instagram", "https://www.instagram.com/mr_dineshpatro"),
    ("Buy Me a Coffee", "https://buymeacoffee.com/mrdineshpathro"),
)


def render_banner(tool_name: str = "blueaudit", own_links: list[str] | None = None, *, color: bool = False) -> str:
    """Render local attribution; caller enables ANSI only for compatible terminals."""
    def clean(value: str) -> str:
        return ''.join(ch if ch.isprintable() else f'\\x{ord(ch):02x}' for ch in value)

    art = [
        r"  ____  _    _   _ _____    _    _   _ ____ ___ _____",
        r" | __ )| |  | | | | ____|  / \  | | | |  _ \_ _|_   _|",
        r" |  _ \| |  | | | |  _|   / _ \ | | | | | | | |  | |  ",
        r" | |_) | |__| |_| | |___ / ___ \| |_| | |_| | |  | |  ",
        r" |____/|_____\___/|_____/_/   \_\___/|____/___| |_|  ",
    ]
    title = "\n".join(art)
    if color:
        title = f"\033[1;36m{title}\033[0m"
    lines = [title, f"  {clean(tool_name)} v{__version__}  |  Bluetooth security auditing",
             "  ------------------------------------------------------------",
             "  Authorized testing only  |  Local-first  |  No telemetry",
             "  Passive discovery is not permission for active auditing.",
             "", "  Created by Dinesh Pathro"]
    lines.extend(f"  {label:<15} {url}" for label, url in AUTHOR_LINKS)
    lines.extend(f"  Additional link {clean(link)}" for link in (own_links or []))
    return "\n".join(lines)


def _split(value: str | None) -> set[str]:
    if not value:
        return set()
    return {part.strip() for part in value.split(",") if part.strip()}


def _gatt_from_dict(data: dict) -> GattProfile:
    services = []
    for s in data.get("services", []):
        chars = [
            GattCharacteristic(
                uuid=c.get("uuid", ""),
                service_uuid=c.get("service_uuid", s.get("uuid", "")),
                properties=set(c.get("properties", [])),
                value_hex=c.get("value_hex"),
                secure_read=c.get("secure_read"),
                secure_write=c.get("secure_write"),
                authenticated_read=c.get("authenticated_read"),
                authenticated_write=c.get("authenticated_write"),
                descriptors=c.get("descriptors", []),
            )
            for c in s.get("characteristics", [])
        ]
        services.append(GattService(uuid=s.get("uuid", ""), characteristics=chars, primary=s.get("primary", True)))
    return GattProfile(address=data.get("address", ""), services=services)


def _sdp_from_list(data) -> list[SdpRecord]:
    if isinstance(data, dict):
        data = data.get("services", data.get("records", []))
    return [SdpRecord(uuid=x.get("uuid", ""), service_name=x.get("service_name"), attributes=x.get("attributes", {})) for x in data]


def _adapter(name: str, scope: AuthorizationScope | None = None, interface: str | None = None):
    if name == "fake":
        if interface is not None:
            raise ValueError("--interface cannot be used with the fake adapter.")
        return FakeAdapter()  # in-memory only; run_pipeline still applies scope.
    selected = select_controller(interface)
    if selected:
        print(f"Using Bluetooth controller: {selected}", file=sys.stderr)
    if name == "bleak":
        return BleakAdapter(scope=scope, interface=selected)
    if name == "bluez":
        return BluezClassicAdapter(scope=scope, interface=selected)
    raise ValueError(f"Unknown adapter: {name}")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="blueaudit", description="Authorized Bluetooth security auditing")
    parser.add_argument("--version", action="store_true", help="print version and exit")
    parser.add_argument("--no-banner", action="store_true", help="suppress startup banner")
    parser.add_argument("--own-link", action="append", default=[], help="add an attribution link to the banner")
    sub = parser.add_subparsers(dest="command")

    adapters = sub.add_parser("adapters", help="list kernel-visible Linux Bluetooth controllers")
    adapters.add_argument("--health", action="store_true", help="query BlueZ for controller name and power state")
    sub.add_parser("guided", help="interactive scan setup")

    scan = sub.add_parser("scan", help="discover and audit; stream terminal events")
    scan.add_argument("--adapter", choices=["bleak", "bluez", "fake"], default="bleak")
    scan.add_argument("--interface", default=None, help="Linux HCI controller (default: auto-select)")
    scan.add_argument("--timeout", type=float, default=5.0)
    scan.add_argument("--baseline", default=None, help="compare authorized active results to an existing snapshot JSON")
    scan.add_argument("--inventory-db", default=None, help="explicit local inventory for observation alerts")
    scan.add_argument("--output-style", choices=["auto", "human", "json"], default="auto", help="terminal format; auto uses JSON when redirected")
    scan.add_argument("--active", action="store_true", help="active audit authorized targets")
    scan.add_argument("--owned", default="", help="comma-separated owned addresses")
    scan.add_argument("--authorized", default="", help="comma-separated authorized addresses")
    scan.add_argument("--classic", action=argparse.BooleanOptionalAction, default=True)
    scan.add_argument("--threat-profile", choices=["attack-classes"], default=None)
    scan.add_argument("--owned-test", action="store_true")

    cap = sub.add_parser("capture", help="authorized HCI capture via btmon to pcap")
    cap.add_argument("--output", required=True)
    cap.add_argument("--duration", type=float, default=10.0)
    cap.add_argument("--interface", default=None, help="Linux HCI controller (default: auto-select)")
    cap.add_argument("--owned", default="")
    cap.add_argument("--authorized", default="")
    cap.add_argument("--address", default=None)
    cap.add_argument("--authorized-environment", action="store_true")

    dec = sub.add_parser("decode", help="read pcap and emit timeline JSON")
    dec.add_argument("pcap")

    fw = sub.add_parser("firmware", help="read-only static analysis of legally obtained firmware")
    fw.add_argument("path")

    fuzz = sub.add_parser("fuzz", help="safe GATT fuzzing on owned isolated test peripheral")
    fuzz.add_argument("--interface", default=None, help="Linux HCI controller (default: auto-select)")
    fuzz.add_argument("--address", required=True)
    fuzz.add_argument("--service", required=True)
    fuzz.add_argument("--characteristic", required=True)
    fuzz.add_argument("--owned", default="")
    fuzz.add_argument("--authorized", default="")
    fuzz.add_argument("--owned-test", action="store_true")
    fuzz.add_argument("--max-writes", type=int, default=32)
    fuzz.add_argument("--rate-limit", type=float, default=0.05)
    fuzz.add_argument("--max-payload", type=int, default=64)
    fuzz.add_argument("--profile", default=None, choices=["empty", "boundary", "long", "malformed", "unicode", "deterministic-random"])

    mon = sub.add_parser("monitor", help="continuous authorized RSSI/advertising monitor")
    mon.add_argument("--adapter", choices=["bleak", "bluez", "fake"], default="bleak")
    mon.add_argument("--interface", default=None, help="Linux HCI controller (default: auto-select)")
    mon.add_argument("--owned", default="")
    mon.add_argument("--authorized", default="")
    mon.add_argument("--max-samples", type=int, default=10)
    mon.add_argument("--interval", type=float, default=1.0)
    mon.add_argument("--timeout", type=float, default=5.0)
    mon.add_argument("--history-db", default=None)

    snap = sub.add_parser("snapshot", help="single scan snapshot JSON")
    snap.add_argument("--adapter", choices=["bleak", "bluez", "fake"], default="bleak")
    snap.add_argument("--interface", default=None, help="Linux HCI controller (default: auto-select)")
    snap.add_argument("--owned", default="")
    snap.add_argument("--authorized", default="")
    snap.add_argument("--timeout", type=float, default=5.0)
    snap.add_argument("--active", action="store_true")
    snap.add_argument("--output", required=True)

    diff = sub.add_parser("diff", help="diff two blueaudit snapshot/result JSON files")
    diff.add_argument("before")
    diff.add_argument("after")

    gdiff = sub.add_parser("gatt-diff", help="diff two GATT profile JSON files")
    gdiff.add_argument("before")
    gdiff.add_argument("after")

    cdiff = sub.add_parser("classic-diff", help="diff two SDP record lists JSON files")
    cdiff.add_argument("before")
    cdiff.add_argument("after")

    bdiff = sub.add_parser("bonding-diff", help="diff bonding/trusted state")
    bdiff.add_argument("--before-bonded", action=argparse.BooleanOptionalAction, default=None)
    bdiff.add_argument("--after-bonded", action=argparse.BooleanOptionalAction, default=None)
    bdiff.add_argument("--before-trusted", action=argparse.BooleanOptionalAction, default=None)
    bdiff.add_argument("--after-trusted", action=argparse.BooleanOptionalAction, default=None)

    prev = sub.add_parser("pairing-review", help="pairing review without PIN output or brute-force")
    prev.add_argument("--address", default="")
    prev.add_argument("--mode", choices=["just_works", "passkey", "numeric_comparison", "oob", "legacy_pin", "unknown"], default="unknown")
    prev.add_argument("--secure-connections", action=argparse.BooleanOptionalAction, default=None)
    prev.add_argument("--mitm", action=argparse.BooleanOptionalAction, default=None)
    prev.add_argument("--legacy", action=argparse.BooleanOptionalAction, default=None)
    prev.add_argument("--bonding", action=argparse.BooleanOptionalAction, default=None)
    prev.add_argument("--trusted", action=argparse.BooleanOptionalAction, default=None)

    probe = sub.add_parser("probe", help="owned protected-operation probe; unknown not secure")
    probe.add_argument("--address", required=True)
    probe.add_argument("--service", required=True)
    probe.add_argument("--characteristic", required=True)
    probe.add_argument("--owned", default="")
    probe.add_argument("--authorized", default="")
    probe.add_argument("--owned-test", action="store_true")
    probe.add_argument("--adapter", choices=["bleak", "bluez", "fake"], default="bleak")
    probe.add_argument("--interface", default=None, help="Linux HCI controller (default: auto-select)")

    capsafe = sub.add_parser("capture-safe", help="safe authorized capture v2")
    capsafe.add_argument("--output", required=True)
    capsafe.add_argument("--duration", type=float, default=10.0)
    capsafe.add_argument("--interface", default=None, help="Linux HCI controller (default: auto-select)")
    capsafe.add_argument("--owned", default="")
    capsafe.add_argument("--authorized", default="")
    capsafe.add_argument("--address", default=None)
    capsafe.add_argument("--authorized-environment", action="store_true")

    stats = sub.add_parser("pcap-stats", help="PCAP timeline stats; no raw secret output")
    stats.add_argument("pcap")

    replay = sub.add_parser("replay", help="read-only local replay + annotations; no device replay")
    replay.add_argument("pcap")
    replay.add_argument("--annotations", default="{}", help="JSON {index: note}")

    fsbom = sub.add_parser("firmware-sbom", help="read-only local firmware SBOM; no secret values")
    fsbom.add_argument("path")

    fverify = sub.add_parser("firmware-verify", help="firmware authenticity; unknown not verified")
    fverify.add_argument("--actual-hash", default=None)
    fverify.add_argument("--public-hash", default=None)
    fverify.add_argument("--signature-verified", action=argparse.BooleanOptionalAction, default=None)

    fdiff = sub.add_parser("firmware-diff", help="binary diff for legal firmware; read-only")
    fdiff.add_argument("before")
    fdiff.add_argument("after")

    fadv = sub.add_parser("firmware-advisories", help="optional offline advisory matching; no network; no fabricated CVE")
    fadv.add_argument("advisories")
    fadv.add_argument("--package", required=True)
    fadv.add_argument("--fw-version", required=True)
    fadv.add_argument("--explain", action="store_true", help="show evidence and uncertainty for possible matches")

    policy = sub.add_parser("policy", help="evaluate findings policy; cannot weaken authorization/redaction")
    policy.add_argument("findings")
    policy.add_argument("--minimum-severity", default="info")

    fdiffing = sub.add_parser("finding-diff", help="finding baseline/dedup/diff")
    fdiffing.add_argument("baseline")
    fdiffing.add_argument("current")

    threat = sub.add_parser("threat-check", help="defensive readiness for authorized Bluetooth attack classes; no attacks")
    threat.add_argument("--threat", required=True, choices=[c.value for c in AttackClass])
    threat.add_argument("--evidence", default="{}", help="JSON object or @path.json")
    threat.add_argument("--scope-authorized", action=argparse.BooleanOptionalAction, default=False)
    threat.add_argument("--owned-test", action="store_true")
    threat.add_argument("--owned", default="")
    threat.add_argument("--authorized", default="")

    inventory = sub.add_parser("inventory", help="manage explicitly recorded local device inventory")
    inventory.add_argument("--db", required=True, help="local SQLite inventory file")
    inv_sub = inventory.add_subparsers(dest="inventory_command", required=True)
    inv_add = inv_sub.add_parser("put", help="add or replace an inventory entry")
    inv_add.add_argument("--address", required=True)
    inv_add.add_argument("--name", default="")
    inv_add.add_argument("--ownership", choices=["owned", "authorized", "unknown"], default="unknown")
    inv_add.add_argument("--tag", action="append", default=[])
    inv_add.add_argument("--notes", default="", help="local notes; do not enter secrets")
    inv_sub.add_parser("list", help="list entries")
    inv_remove = inv_sub.add_parser("remove", help="remove an entry")
    inv_remove.add_argument("--address", required=True)

    hist = sub.add_parser("history", help="local SQLite history (no secrets/raw payloads)")
    hist.add_argument("--db", required=True)
    hist.add_argument("history_command", choices=["timeline", "purge"])
    hist.add_argument("--address", default="")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "firmware-advisories":
        # Do not let top-level --version short-circuit this subcommand.
        pass
    elif args.version:
        print(f"blueaudit {__version__}")
        return 0

    if not args.no_banner:
        banner_output = sys.stdout if sys.stdout.isatty() else sys.stderr
        use_color = banner_output.isatty() and "NO_COLOR" not in os.environ and os.environ.get("TERM") != "dumb"
        print(render_banner(own_links=args.own_link, color=use_color), file=banner_output, flush=True)

    try:
        if args.command == "guided":
            return main(["--no-banner", *guided_scan_args()])

        if args.command == "adapters":
            controllers = list_controllers()
            print(json.dumps(controller_health(controllers) if args.health else controllers, indent=2))
            return 0

        if args.command == "scan":
            scope = AuthorizationScope(owned_addresses=_split(args.owned), authorized_addresses=_split(args.authorized))
            if args.baseline and (not args.active or not (scope.owned_addresses or scope.authorized_addresses)):
                raise ValueError('--baseline requires an explicitly scoped --active scan.')
            baseline = None
            if args.baseline:
                baseline = json.loads(Path(args.baseline).read_text())
                if not isinstance(baseline, dict):
                    raise ValueError('Baseline must be a snapshot JSON object.')
            adapter = _adapter(args.adapter, scope=scope, interface=args.interface)
            style = ("human" if sys.stdout.isatty() else "json") if args.output_style == "auto" else args.output_style
            def emit_event(kind: str, data: dict) -> None:
                render_event(kind, data, style=style)

            emit_event("scan_started", {"timeout_seconds": args.timeout, "active": args.active})
            result = asyncio.run(run_pipeline(adapter, scope, timeout=args.timeout, active=args.active, classic=args.classic, on_event=emit_event))
            if result.notes and result.notes[0].startswith("Discovery failed;"):
                print(f"error: {result.notes[0]}", file=sys.stderr)
                return 2
            if args.threat_profile == "attack-classes":
                scope_authorized = bool(scope.owned_addresses or scope.authorized_addresses)
                threat_results = readiness_profile(evidence={}, scope_authorized=scope_authorized, owned_test=args.owned_test)
                for threat in threat_results:
                    for finding in threat.findings:
                        result.findings.append(finding)
                        emit_event("finding", finding.to_dict())
                emit_event("note", {"message": "Attack-class readiness profile added; no attacks performed; unknown not secure.", "scope_authorized": scope_authorized})
            if baseline is not None:
                for change in compare_authorized_baseline(baseline, result.to_dict(), scope):
                    emit_event("baseline_alert", change)
            if args.inventory_db:
                inventory = Inventory(args.inventory_db)
                try:
                    observation = inventory.observe([device.address for device in result.devices], time.time())
                finally:
                    inventory.close()
                emit_event("inventory_observation", {**observation, "note": "Not seen means not observed during this scan, not proof of absence. Unrecognized does not imply hostile; addresses can rotate."})
            severity_counts = {level: sum(f.severity.value == level for f in result.findings) for level in ("critical", "high", "medium", "low", "info")}
            emit_event("scan_complete", {"devices": len(result.devices), "findings": len(result.findings), "severity_counts": severity_counts})
            return 0

        if args.command == "capture":
            scope = AuthorizationScope(owned_addresses=_split(args.owned), authorized_addresses=_split(args.authorized))
            require_capture_authorized(scope, address=args.address, authorized_environment=args.authorized_environment)
            interface = select_controller(args.interface)
            if interface is None:
                raise CaptureUnavailable("HCI capture requires a Linux Bluetooth controller.")
            print(f"Using Bluetooth controller: {interface}", file=sys.stderr)
            out = capture_hci(
                output=args.output,
                duration_seconds=args.duration,
                scope=scope,
                address=args.address,
                authorized_environment=args.authorized_environment,
                interface=interface,
            )
            print(json.dumps({"pcap": str(out)}, indent=2))
            return 0

        if args.command == "decode":
            packets = read_pcap(Path(args.pcap).read_bytes())
            print(json.dumps(timeline_events(packets), indent=2))
            return 0

        if args.command == "firmware":
            print(json.dumps(redact_sensitive(analyze_firmware(args.path).to_dict()), indent=2))
            return 0

        if args.command == "fuzz":
            owned = _split(args.owned)
            scope = AuthorizationScope(owned_addresses=owned, authorized_addresses=_split(args.authorized))
            scope.require_authorized(args.address, active=True)
            if not args.owned_test or not scope.is_owned(args.address):
                raise ScopeViolation("GATT fuzzing requires --owned-test and an owned target.")
            adapter = _adapter("bleak", scope=scope, interface=args.interface)
            fuzzer = GattFuzzer(adapter=adapter, scope=scope)
            result = asyncio.run(
                fuzzer.fuzz_characteristic(
                    address=args.address,
                    service_uuid=args.service,
                    characteristic_uuid=args.characteristic,
                    owned_test=args.owned_test,
                    max_writes=args.max_writes,
                    rate_limit_seconds=args.rate_limit,
                    max_payload=args.max_payload,
                    profile=args.profile,
                )
            )
            print(json.dumps(redact_sensitive(fuzz_anomaly_report(result.to_dict()) if args.profile else result.to_dict()), indent=2))
            return 0

        if args.command == "monitor":
            scope = AuthorizationScope(owned_addresses=_split(args.owned), authorized_addresses=_split(args.authorized))
            adapter = _adapter(args.adapter, scope=scope, interface=args.interface)
            history = DeviceHistory(args.history_db) if args.history_db else None
            def emit_sample(sample) -> None:
                if history is not None:
                    for device in sample.devices:
                        if device.rssi is not None:
                            history.record_rssi(device.address, device.rssi, sample.timestamp)
                print(json.dumps(redact_sensitive({"event": "sample", "data": sample.to_dict()}), default=str), flush=True)
            try:
                asyncio.run(monitor_devices(adapter, scope, max_samples=args.max_samples, interval=args.interval, timeout=args.timeout, on_sample=emit_sample))
            finally:
                if history is not None:
                    history.conn.close()
            return 0

        if args.command == "snapshot":
            scope = AuthorizationScope(owned_addresses=_split(args.owned), authorized_addresses=_split(args.authorized))
            adapter = _adapter(args.adapter, scope=scope, interface=args.interface)
            result = asyncio.run(run_pipeline(adapter, scope, timeout=args.timeout, active=args.active))
            if result.notes and result.notes[0].startswith("Discovery failed;"):
                print(f"error: {result.notes[0]}", file=sys.stderr)
                return 2
            output = Path(args.output)
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(json.dumps(redact_sensitive(result.to_dict()), indent=2, default=str))
            print(json.dumps({"snapshot": str(output)}, indent=2))
            return 0

        if args.command == "diff":
            before = json.loads(Path(args.before).read_text())
            after = json.loads(Path(args.after).read_text())
            b = [Device.from_dict(x) for x in before.get("devices", before if isinstance(before, list) else [])]
            a = [Device.from_dict(x) for x in after.get("devices", after if isinstance(after, list) else [])]
            print(json.dumps(redact_sensitive(diff_devices(b, a)), indent=2))
            return 0

        if args.command == "gatt-diff":
            before = _gatt_from_dict(json.loads(Path(args.before).read_text()))
            after = _gatt_from_dict(json.loads(Path(args.after).read_text()))
            print(json.dumps(diff_gatt(before, after), indent=2))
            return 0

        if args.command == "classic-diff":
            before = _sdp_from_list(json.loads(Path(args.before).read_text()))
            after = _sdp_from_list(json.loads(Path(args.after).read_text()))
            print(json.dumps(redact_sensitive(classic_profile_diff(before, after)), indent=2))
            return 0

        if args.command == "bonding-diff":
            print(json.dumps(bonding_diff(args.before_bonded, args.after_bonded, args.before_trusted, args.after_trusted), indent=2))
            return 0

        if args.command == "pairing-review":
            info = PairingInfo(
                address=args.address,
                mode=PairingMode(args.mode),
                secure_connections=args.secure_connections,
                mitm_protection=args.mitm,
                bonding=args.bonding,
                trusted=args.trusted,
                legacy_pairing=args.legacy,
            )
            print(json.dumps(redact_sensitive(pairing_review(info)), indent=2))
            return 0

        if args.command == "probe":
            scope = AuthorizationScope(owned_addresses=_split(args.owned), authorized_addresses=_split(args.authorized))
            adapter = _adapter(args.adapter, scope=scope, interface=args.interface)
            result = asyncio.run(probe_protected_operation(adapter, args.address, args.service, args.characteristic, scope, owned_test=args.owned_test))
            print(json.dumps(result, indent=2))
            return 0

        if args.command == "capture-safe":
            scope = AuthorizationScope(owned_addresses=_split(args.owned), authorized_addresses=_split(args.authorized))
            require_capture_authorized(scope, address=args.address, authorized_environment=args.authorized_environment)
            interface = select_controller(args.interface)
            if interface is None:
                raise CaptureUnavailable("HCI capture requires a Linux Bluetooth controller.")
            print(f"Using Bluetooth controller: {interface}", file=sys.stderr)
            out = capture_hci(output=args.output, duration_seconds=args.duration, scope=scope, address=args.address, authorized_environment=args.authorized_environment, interface=interface)
            print(json.dumps({"pcap": str(out)}, indent=2))
            return 0

        if args.command == "pcap-stats":
            packets = read_pcap(Path(args.pcap).read_bytes())
            events = timeline_events(packets)
            print(json.dumps(pcap_stats(events), indent=2))
            return 0

        if args.command == "replay":
            packets = read_pcap(Path(args.pcap).read_bytes())
            events = timeline_events(packets)
            annotations = {int(k): str(v) for k, v in json.loads(args.annotations).items()}
            print(json.dumps(replay_pcap_annotations(events, annotations=annotations), indent=2))
            return 0

        if args.command == "firmware-sbom":
            print(json.dumps(firmware_sbom(args.path), indent=2))
            return 0

        if args.command == "firmware-verify":
            print(json.dumps({"update_authenticity": verify_firmware_authenticity(args.actual_hash, args.public_hash, args.signature_verified)}, indent=2))
            return 0

        if args.command == "firmware-diff":
            print(json.dumps(diff_firmware(args.before, args.after), indent=2))
            return 0

        if args.command == "firmware-advisories":
            advisories = load_offline_advisories(args.advisories)
            matches = explain_advisory_matches(advisories, args.package, args.fw_version) if args.explain else match_advisories([], advisories, package=args.package, version=args.fw_version)
            print(json.dumps(redact_sensitive(matches), indent=2))
            return 0

        if args.command == "policy":
            findings = json.loads(Path(args.findings).read_text())
            if isinstance(findings, dict):
                findings = findings.get("findings", [])
            print(json.dumps(evaluate_policy(findings, {"minimum_severity": args.minimum_severity}), indent=2))
            return 0

        if args.command == "finding-diff":
            baseline = json.loads(Path(args.baseline).read_text())
            current = json.loads(Path(args.current).read_text())
            if isinstance(baseline, dict):
                baseline = baseline.get("findings", [])
            if isinstance(current, dict):
                current = current.get("findings", [])
            print(json.dumps(redact_sensitive(finding_diff(finding_baseline(baseline), current)), indent=2))
            return 0

        if args.command == "threat-check":
            evidence_text = args.evidence
            if evidence_text.startswith("@"):
                evidence_text = Path(evidence_text[1:]).read_text()
            evidence = json.loads(evidence_text)
            scope_authorized = bool(args.scope_authorized)
            result = check_attack_readiness(AttackClass(args.threat), evidence=evidence, scope_authorized=scope_authorized, owned_test=args.owned_test)
            print(json.dumps(redact_sensitive(result.to_dict()), indent=2))
            return 0

        if args.command == "inventory":
            inventory = Inventory(args.db)
            try:
                if args.inventory_command == "put":
                    inventory.put(args.address, args.name, args.ownership, args.tag, args.notes)
                    print(json.dumps({"saved": True, "authorization_granted": False}))
                elif args.inventory_command == "remove":
                    print(json.dumps({"removed": inventory.remove(args.address)}))
                else:
                    print(json.dumps(inventory.list(), indent=2))
            finally:
                inventory.close()
            return 0

        if args.command == "history":
            history = DeviceHistory(args.db)
            if args.history_command == "purge":
                history.purge()
                print(json.dumps({"purged": True}, indent=2))
            else:
                print(json.dumps(history.rssi_timeline(args.address), indent=2))
            return 0

        parser.print_help()
        return 0
    except (ScopeViolation, CaptureUnavailable, ValueError, OSError, RuntimeError, KeyError, TypeError, sqlite3.Error, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
