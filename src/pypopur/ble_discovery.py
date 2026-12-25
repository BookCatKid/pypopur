"""Tuya P4 advertisement identification recovered from Popur Android 2.1.0.

The app's qpqqdbp parses manufacturer 0x07D0 and FD50 service data,
and AES-CBC-encoded IDs; pdbpbdq matches bound devices by UUID or MAC.
Do not confuse the distinct S7 LB24KCTRL inter-board BLE radio with this.
"""

from __future__ import annotations

import asyncio
import hashlib
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

P4_MANUFACTURER = 0x07D0
P4_SERVICE_UUID = "0000fd50-0000-1000-8000-00805f9b34fb"
P4_GATT_UUID = P4_SERVICE_UUID
_BASE62 = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"


@dataclass(frozen=True)
class TuyaBleAdvertisement:
    """Decoded device identity and connection hints, without any GATT I/O."""

    address: str
    name: str
    rssi: int | None
    device_uuid: str | None
    mac: str | None
    product_id: str | None
    device_type: int | None
    protocol_version: int | None
    is_bound: bool | None
    flags: int = 0


def _unpack_uuid(data: bytes) -> str:
    """Inverse of the APK's qqqbbqq six-bit Tuya UUID encoder."""
    bits = f"{int.from_bytes(data, 'big'):0{len(data) * 8}b}"
    result = []
    for i in range(0, len(bits) - 5, 6):
        value = int(bits[i : i + 6], 2)
        if value < len(_BASE62):
            result.append(_BASE62[value])
    return "".join(result)


def _scan_uuid(data: bytes, *, packed: bool) -> str | None:
    if packed:
        result = _unpack_uuid(data)
    else:
        try:
            result = data.rstrip(b"\x00\xff").decode("utf-8")
        except UnicodeError:
            return None
    return result if result and all(c.isprintable() for c in result) else None


def parse_tuya_p4_advertisement(
    address: str,
    name: str,
    manufacturer_data: dict[int, bytes],
    service_data: dict[str, bytes],
    *,
    rssi: int | None = None,
) -> TuyaBleAdvertisement | None:
    """Decode Tuya P4 manufacturer and FD50 service-data advertisements.

    Bleak exposes manufacturer ID 0x07D0 as a dict key and strips its two
    company-ID bytes. It likewise strips the FD50 AD service UUID from
    service_data: the value starts at the v4 frame-control bytes.
    The actual S7 advertising format was independently captured with BlueZ.
    """
    raw = manufacturer_data.get(P4_MANUFACTURER)
    service = next(
        (value for uuid, value in service_data.items() if uuid.lower() == P4_SERVICE_UUID),
        None,
    )
    if raw is None or service is None or len(raw) < 10 or len(service) < 2:
        return None
    adv_mode, option0, option1, control = raw[:4]
    # qpqqdbp.pdqppqb(): only these P4 advertisement modes are accepted.
    if adv_mode not in (0, 4, 5, 6, 7, 8) or option1 & 0x02:
        return None
    pv = service[0] >> 4
    if pv not in (4, 5):
        return None

    wifi = bool(option1 & 0x0C or option0 & 0x01)
    cellular = bool(option1 & 0x10)
    cat1 = bool(option1 & 0x40)
    roam_wifi = bool(option0 & 0x02)
    if option1 & 0x01:
        if cellular and not wifi:
            return None
        device_type = 400
    elif wifi:
        if control & 0x08:
            device_type = 405 if control & 0x10 else 404
        else:
            device_type = 414 if roam_wifi else 401
    elif roam_wifi:
        device_type = 415
    elif cellular:
        device_type = 403
    elif cat1:
        device_type = 413
    else:
        return None

    # FD50 service data begins with the v4 frame-control bytes; the
    # 0x01A2 UUID is an alternative AD 0x02/0x03 discovery marker.
    encrypted = bool(service[0] & 0x01)
    bound = bool(service[0] & 0x08)
    pos = 2 + (pv == 5)
    if len(service) < pos:
        return None
    product_id = None
    if encrypted and len(service) >= pos + 2:
        if pv == 5:
            field = service[pos]
            pid_format, pid_length = field >> 5, field & 31
            pos += 1
        else:
            pid_format, pid_length = service[pos], service[pos + 1]
            pos += 2
        if pid_length and len(service) >= pos + pid_length:
            pid = service[pos : pos + pid_length]
            try:
                product_id = pid.decode("ascii")
            except UnicodeError:
                product_id = None
            if product_id is not None and not product_id.isprintable():
                product_id = None
        _ = pid_format  # May indicate product-key vs product-ID, not used for matching.

    device_uuid: str | None = None
    mac: str | None = None
    payload = raw[4:]
    mark_by_mac = adv_mode in (6, 7, 8)
    if len(payload) == 16 and not mark_by_mac:
        key = hashlib.md5(service).digest()
        decryptor = Cipher(algorithms.AES(key), modes.CBC(key)).decryptor()
        plain = decryptor.update(payload) + decryptor.finalize()
        device_uuid = _scan_uuid(plain, packed=bool(control & 0x01))
    elif len(payload) in (6, 7):
        if mark_by_mac:
            mac = ":".join(f"{part:02X}" for part in payload[-6:])
        else:
            device_uuid = _scan_uuid(payload[:6], packed=False)
    else:
        return None

    flags = 0
    if control & 0x20:
        flags |= 256
    if service[1] & 0x04:
        flags |= 512
    if service[1] & 0x08:
        flags |= 1024
    return TuyaBleAdvertisement(
        address,
        name,
        rssi,
        device_uuid,
        mac,
        product_id,
        device_type,
        pv,
        bound,
        flags,
    )


async def scan_tuya_p4(
    timeout: float = 15.0,
) -> list[tuple[TuyaBleAdvertisement, Any]]:
    """Scan with Bleak; return verified P4 identities alongside BLEDevice objects."""
    if timeout <= 0:
        raise ValueError("BLE scan timeout must be positive")
    try:
        from bleak import BleakScanner
    except ImportError as exc:
        from .exceptions import TransportDependencyMissing

        raise TransportDependencyMissing(
            "Bluetooth discovery requires optional pypopur[bluetooth] dependency"
        ) from exc

    results = await BleakScanner.discover(timeout=timeout, return_adv=True)
    found = []
    for device, adv in results.values():
        result = parse_tuya_p4_advertisement(
            device.address,
            adv.local_name or device.name or "",
            adv.manufacturer_data,
            adv.service_data,
            rssi=adv.rssi,
        )
        if result is not None:
            found.append((result, device))
    return found


async def find_bound_tuya_ble(
    device_uuid: str,
    *,
    device_mac: str | None = None,
    timeout: float = 15.0,
) -> tuple[TuyaBleAdvertisement, Any] | None:
    """Locate an already-bound device by the identity Popur's SDK compares.

    No ambiguous 'first Tuya peripheral' fallback. Returns a BLEDevice for
    reliable Bleak connect (especially macOS/CoreBluetooth).
    """
    if timeout <= 0:
        raise ValueError("BLE scan timeout must be positive")
    try:
        from bleak import BleakScanner
    except ImportError as exc:
        from .exceptions import TransportDependencyMissing

        raise TransportDependencyMissing(
            "Bluetooth discovery requires optional pypopur[bluetooth] dependency"
        ) from exc

    normalized_mac = device_mac.replace(":", "").lower() if device_mac else None
    matched: tuple[TuyaBleAdvertisement, Any] | None = None
    matched_event = asyncio.Event()

    def on_advertisement(device: Any, adv: Any) -> None:
        nonlocal matched
        if matched is not None:
            return
        record = parse_tuya_p4_advertisement(
            device.address,
            adv.local_name or device.name or "",
            adv.manufacturer_data,
            adv.service_data,
            rssi=adv.rssi,
        )
        if record is None or not record.is_bound:
            return
        if (record.device_uuid and record.device_uuid.lower() == device_uuid.lower()) or (
            normalized_mac and record.mac and record.mac.replace(":", "").lower() == normalized_mac
        ):
            matched = (record, device)
            matched_event.set()

    # Stop as soon as this specific bound device is found, instead of
    # waiting out the full offline-fallback scan timeout.
    async with BleakScanner(detection_callback=on_advertisement):
        try:
            await asyncio.wait_for(matched_event.wait(), timeout)
        except TimeoutError:
            pass
    return matched
