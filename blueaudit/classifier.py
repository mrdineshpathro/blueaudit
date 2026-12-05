"""Bluetooth device classification and rough RSSI proximity."""
from __future__ import annotations

from .models import Device, DeviceType

HEADPHONE_WORDS = ("headphone", "headphones", "headset", "earphone", "earphones", "wh-", "wf-", "qc", "momentum", "freelace", "linkbuds")
SPEAKER_WORDS = ("speaker", "jbl", "bose", "sonos", "flip", "charge", "pulse", "partybox", "echo", "homepod", "nest audio", "soundlink")
PHONE_WORDS = ("phone", "pixel", "iphone", "galaxy", "oneplus", "xiaomi", "redmi", "motorola", "samsung", "oppo", "vivo")
TWS_WORDS = ("tws", "airpods", "freebuds", "galaxy buds", "pixel buds", "nothing ear", "wf-", "ear (", "linkbuds s", "openfit")
EARBUD_WORDS = ("earbud", "earbuds", "freebuds")


def _has(name: str, word: str) -> bool:
    return word in name


def classify_device(device: Device) -> DeviceType:
    name = (device.name or "").lower()

    if any(_has(name, w) for w in TWS_WORDS):
        return DeviceType.TWS_EARBUDS
    if any(_has(name, w) for w in EARBUD_WORDS):
        return DeviceType.EARBUDS
    if any(_has(name, w) for w in HEADPHONE_WORDS):
        return DeviceType.HEADPHONES
    if any(_has(name, w) for w in SPEAKER_WORDS):
        return DeviceType.SPEAKER
    if any(_has(name, w) for w in PHONE_WORDS):
        return DeviceType.PHONE

    if device.appearance is not None:
        # GAP Appearance: category in upper 10 bits. Do not map HID (0x03C0) to audio.
        category = device.appearance & 0xFFC0
        if device.appearance == 0x0941 or category == 0x0940:
            return DeviceType.HEADPHONES
        if category == 0x03C0:
            return DeviceType.OTHER  # HID keyboard/mouse/joystick/gamepad, not audio.
        if category == 0x0040:
            return DeviceType.PHONE
        if category == 0x0080:
            return DeviceType.COMPUTER

    if device.classic and device.class_of_device is not None:
        major = (device.class_of_device >> 8) & 0x1F
        minor = (device.class_of_device >> 2) & 0x3F
        if major == 0x01:
            return DeviceType.COMPUTER
        if major == 0x02:
            return DeviceType.PHONE
        if major == 0x04:
            # Audio/Video major class. Minor 0x01 headset, 0x02 hands-free, 0x04 microphone,
            # 0x05 speaker, 0x06 headphones, 0x07 portable audio, 0x0A hifi.
            if minor in (0x01, 0x02, 0x06):
                return DeviceType.HEADPHONES
            if minor in (0x05, 0x07, 0x0A):
                return DeviceType.SPEAKER
            if minor == 0x0B:
                return DeviceType.TWS_EARBUDS
            return DeviceType.OTHER

    if device.advertised_services:
        svc = " ".join(device.advertised_services).lower()
        if "0000111e" in svc or "0000111f" in svc:  # HFP
            return DeviceType.HEADPHONES
        if "0000110b" in svc or "0000110a" in svc:  # A2DP sink/source
            if _has(name, "speaker") or not any(_has(name, w) for w in HEADPHONE_WORDS):
                return DeviceType.SPEAKER
            return DeviceType.HEADPHONES

    return DeviceType.UNKNOWN


def proximity_label(rssi: int | None) -> str:
    if rssi is None:
        return "unknown"
    if rssi >= -50:
        return "very_close"
    if rssi >= -65:
        return "close"
    if rssi >= -80:
        return "nearby"
    return "far"


def rssi_fluctuation(samples: list[int]) -> dict[str, float | int | None]:
    if not samples:
        return {"min": None, "max": None, "mean": None, "range": None, "samples": 0}
    return {
        "min": min(samples),
        "max": max(samples),
        "mean": sum(samples) / len(samples),
        "range": max(samples) - min(samples),
        "samples": len(samples),
    }
