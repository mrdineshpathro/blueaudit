"""PCAP reading, minimal HCI decoding, and timeline generation."""
from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any

PCAP_MAGIC_USEC_LE = 0xA1B2C3D4
PCAP_MAGIC_USEC_BE = 0xD4C3B2A1
PCAP_MAGIC_NSEC_LE = 0xA1B23C4D
PCAP_MAGIC_NSEC_BE = 0x4D3CB2A1


@dataclass
class Packet:
    timestamp: float
    data: bytes
    linktype: int
    original_length: int

    def to_dict(self) -> dict[str, Any]:
        return {"timestamp": self.timestamp, "data_hex": self.data.hex(), "linktype": self.linktype, "original_length": self.original_length}


def read_pcap(data: bytes) -> list[Packet]:
    if len(data) < 24:
        raise ValueError("Truncated pcap global header")
    magic_le = struct.unpack_from("<I", data, 0)[0]
    magic_be = struct.unpack_from(">I", data, 0)[0]
    if magic_le in (PCAP_MAGIC_USEC_LE, PCAP_MAGIC_NSEC_LE):
        endian = "<"
        nano = magic_le == PCAP_MAGIC_NSEC_LE
    elif magic_be in (PCAP_MAGIC_USEC_BE, PCAP_MAGIC_NSEC_BE):
        endian = ">"
        nano = magic_be == PCAP_MAGIC_NSEC_BE
    else:
        raise ValueError("Not a pcap file (unknown magic)")

    _version_major, _version_minor, _thiszone, _sigfigs, _snaplen, linktype = struct.unpack_from(endian + "HHIIII", data, 4)
    packets: list[Packet] = []
    idx = 24
    n = len(data)
    while idx < n:
        if idx + 16 > n:
            raise ValueError("Truncated pcap packet record header")
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack_from(endian + "IIII", data, idx)
        idx += 16
        if idx + incl_len > n:
            raise ValueError("Truncated pcap packet data")
        payload = data[idx : idx + incl_len]
        idx += incl_len
        fraction = ts_frac / (1_000_000_000 if nano else 1_000_000)
        packets.append(Packet(timestamp=ts_sec + fraction, data=payload, linktype=linktype, original_length=orig_len))
    return packets


def write_pcap(packets: list[Packet], linktype: int = 201) -> bytes:
    global_header = struct.pack("<IHHIIII", PCAP_MAGIC_USEC_LE, 2, 4, 0, 0, 65535, linktype)
    out = bytearray(global_header)
    for packet in packets:
        sec = int(packet.timestamp)
        usec = int(round((packet.timestamp - sec) * 1_000_000))
        out += struct.pack("<IIII", sec, usec, len(packet.data), packet.original_length or len(packet.data))
        out += packet.data
    return bytes(out)


def _address_variants(address: str) -> set[bytes]:
    norm = address.strip().upper().replace("-", ":").replace(".", ":")
    parts = [p for p in norm.split(":") if p]
    if len(parts) == 1 and len(parts[0]) == 12:
        hex_bytes = parts[0]
    else:
        hex_bytes = "".join(parts)
    try:
        raw = bytes.fromhex(hex_bytes)
    except ValueError:
        return set()
    if len(raw) != 6:
        return set()
    return {raw, raw[::-1]}


def filter_packets_to_addresses(packets: list[Packet], addresses: set[str] | list[str]) -> list[Packet]:
    variants: set[bytes] = set()
    for address in addresses:
        variants |= _address_variants(address)
    if not variants:
        # If caller requested in-scope filtering but no valid 6-byte address could be parsed, fail closed.
        return []
    return [p for p in packets if any(v in p.data for v in variants)]


def filter_pcap_to_addresses(data: bytes, addresses: set[str] | list[str]) -> bytes:
    packets = read_pcap(data)
    filtered = filter_packets_to_addresses(packets, addresses)
    linktype = packets[0].linktype if packets else 201
    return write_pcap(filtered, linktype=linktype)


def decode_packet(packet: Packet) -> dict[str, Any]:
    data = packet.data
    event: dict[str, Any] = {"linktype": packet.linktype, "length": len(data), "decoded": {}}
    if packet.linktype == 201 and len(data) >= 2:
        hci_type = data[0]
        event["hci_type"] = hci_type
        if hci_type == 0x04 and len(data) >= 2:
            event["decoded"]["event_code"] = data[1]
            event["decoded"]["kind"] = "hci_event"
        elif hci_type in (0x01, 0x02):
            event["decoded"]["kind"] = "hci_command" if hci_type == 0x01 else "hci_acl"
        else:
            event["decoded"]["kind"] = "unknown"
    return event


def timeline_events(packets: list[Packet]) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for packet in sorted(packets, key=lambda p: p.timestamp):
        decoded = decode_packet(packet)
        events.append(
            {
                "timestamp": packet.timestamp,
                "timeline": decoded.get("decoded", {}).get("kind", "unknown"),
                "length": len(packet.data),
                # raw_hex intentionally omitted; pcap remains separate evidence.
            }
        )
    return events
