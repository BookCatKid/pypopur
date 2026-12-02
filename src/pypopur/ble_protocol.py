"""Tuya BLE v4 packet codec, independently usable without Bluetooth hardware.

Packet format verified against the compiled Popur Android 2.1.0 SDK
and physically exercised against an already-bound Popur S7 3.0.30.
Generic Tuya firmware SDK C sources are a secondary reference; the live
S7 confirmed encryption flags 14/15, CRC, the six-byte DP write reply,
and nonzero encrypted-block tails. Initial activation remains excluded.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from enum import IntEnum
from typing import Any

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

TUYA_BLE_SERVICE = "0000fd50-0000-1000-8000-00805f9b34fb"
TUYA_BLE_WRITE = "00000001-0000-1001-8001-00805f9b07d0"
TUYA_BLE_NOTIFY = "00000002-0000-1001-8001-00805f9b07d0"

DEVICE_INFO = 0x0000
PAIR = 0x0001
STATE_QUERY = 0x0003
DP_WRITE = 0x0027
DP_REPORT = 0x8001
DP_REPORT_V4 = 0x8006
DP_REPORT_WITH_TIME_V4 = 0x8007

FLAG_LOGIN = 4
FLAG_SESSION = 5
FLAG_NEW_LOGIN = 14
FLAG_NEW_SESSION = 15
MAX_FRAME_SIZE = 1536
DEFAULT_FRAGMENT_SIZE = 20
FRAGMENT_VERSION = 2  # Transport framing version, independent of DP protocol v4.


class BleProtocolError(ValueError):
    """Malformed or unsupported Tuya BLE wire data."""


class DpType(IntEnum):
    RAW = 0
    BOOL = 1
    VALUE = 2
    STRING = 3
    ENUM = 4
    BITMAP = 5


@dataclass(frozen=True, slots=True)
class BleFrame:
    sequence: int
    acknowledgement: int
    command: int
    payload: bytes


@dataclass(frozen=True, slots=True)
class BleDatapoint:
    """Wire datapoint: preserve its type and raw payload without guessing an enum map."""

    dp_id: int
    dp_type: DpType
    data: bytes

    @property
    def value(self) -> Any:
        if self.dp_type == DpType.BOOL:
            if len(self.data) != 1:
                raise BleProtocolError("BLE BOOL must be exactly one byte")
            return bool(self.data[0])
        if self.dp_type == DpType.VALUE:
            if len(self.data) != 4:
                raise BleProtocolError("BLE VALUE must be exactly four bytes")
            return int.from_bytes(self.data, "big", signed=True)
        if self.dp_type == DpType.STRING:
            return self.data.decode("utf-8")
        if self.dp_type in (DpType.ENUM, DpType.BITMAP):
            if not 1 <= len(self.data) <= 4:
                raise BleProtocolError("BLE ENUM/BITMAP must contain 1–4 bytes")
            return int.from_bytes(self.data, "big")
        return self.data

    @classmethod
    def from_value(cls, dp_id: int, dp_type: DpType, value: Any) -> BleDatapoint:
        if dp_type == DpType.BOOL:
            if not isinstance(value, bool):
                raise BleProtocolError("BOOL datapoint requires bool")
            data = bytes([int(value)])
        elif dp_type == DpType.VALUE:
            if isinstance(value, bool) or not isinstance(value, int):
                raise BleProtocolError("VALUE datapoint requires int")
            data = value.to_bytes(4, "big", signed=True)
        elif dp_type == DpType.STRING:
            if not isinstance(value, str):
                raise BleProtocolError("STRING datapoint requires str")
            data = value.encode("utf-8")
        elif dp_type in (DpType.ENUM, DpType.BITMAP):
            if isinstance(value, bool) or not isinstance(value, int):
                raise BleProtocolError("ENUM/BITMAP datapoint requires numeric schema value")
            data = value.to_bytes(1 if dp_type == DpType.ENUM else 4, "big")
        else:
            if isinstance(value, str):
                # Android DpsParseHelper calls HexUtil.hexStringToBytes
                # for schema type raw. LAN-level packed setters send hex.
                try:
                    data = bytes.fromhex(value)
                except ValueError as exc:
                    raise BleProtocolError("RAW datapoint must be hexadecimal") from exc
                if not value or any(c.isspace() for c in value):
                    raise BleProtocolError("RAW datapoint must be compact hexadecimal")
            elif isinstance(value, bytes):
                data = value
            else:
                raise BleProtocolError("RAW datapoint requires bytes or hexadecimal string")
        return cls(dp_id, dp_type, data)


def crc16(data: bytes) -> int:
    """The firmware's CRC-16/Modbus, transmitted big endian."""
    result = 0xFFFF
    for item in data:
        result ^= item
        for _ in range(8):
            result = (result >> 1) ^ (0xA001 if result & 1 else 0)
    return result


def pack_varint(value: int) -> bytes:
    if not 0 <= value < 0x10000000:
        raise BleProtocolError("BLE fragment integer out of range")
    result = bytearray()
    while True:
        digit = value & 0x7F
        value >>= 7
        result.append(digit | (0x80 if value else 0))
        if not value:
            return bytes(result)


def unpack_varint(data: bytes, offset: int = 0) -> tuple[int, int]:
    value = 0
    for i in range(4):
        if offset + i >= len(data):
            raise BleProtocolError("truncated BLE fragment integer")
        digit = data[offset + i]
        value |= (digit & 0x7F) << (7 * i)
        if not digit & 0x80:
            return value, offset + i + 1
    raise BleProtocolError("BLE fragment integer too long")


def fragment(data: bytes, *, mtu: int = DEFAULT_FRAGMENT_SIZE) -> list[bytes]:
    """Android X2Request subpackets; *mtu* is data bytes per GATT write."""
    if mtu < 5 or not data or len(data) > MAX_FRAME_SIZE:
        raise BleProtocolError("invalid BLE payload size or fragment length")
    parts = []
    offset = 0
    index = 0
    while offset < len(data):
        header = bytearray(pack_varint(index))
        if index == 0:
            header += pack_varint(len(data))
            header.append(FRAGMENT_VERSION << 4)  # Android qqbdppb.bdpdqbp(2, ...)
        room = mtu - len(header)
        if room <= 0:
            raise BleProtocolError("fragment header exceeds GATT write limit")
        chunk = data[offset : offset + room]
        parts.append(bytes(header) + chunk)
        offset += len(chunk)
        index += 1
    return parts


class FragmentAssembler:
    """In-order C SDK reassembly; rejects gaps, overlaps and oversized frames."""

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self._length = 0
        self._next = 0
        self._data = bytearray()
        self._active = False
        self._previous_packet: bytes | None = None

    def feed(self, packet: bytes) -> bytes | None:
        try:
            index, offset = unpack_varint(packet)
            if index == 0:
                length, offset = unpack_varint(packet, offset)
                if offset >= len(packet):
                    raise BleProtocolError("missing BLE fragment version/sequence")
                version = packet[offset] >> 4
                if version not in (2, 4):
                    raise BleProtocolError(f"unsupported BLE fragment version {version}")
                offset += 1
                if not 1 <= length <= MAX_FRAME_SIZE:
                    raise BleProtocolError("invalid BLE frame length")
                self.reset()
                self._length = length
                self._active = True
            elif self._active and index == self._next - 1 and packet == self._previous_packet:
                # Firmware's trsmitr_recv_pkg_decode ignores duplicate subpacket numbers.
                return None
            elif not self._active or index != self._next:
                raise BleProtocolError("BLE fragment arrived out of order")
            content = packet[offset:]
            if not content or len(self._data) + len(content) > self._length:
                raise BleProtocolError("BLE fragment exceeded remaining frame size")
            self._data.extend(content)
            self._next = index + 1
            self._previous_packet = bytes(packet)
            if len(self._data) == self._length:
                result = bytes(self._data)
                self.reset()
                return result
            return None
        except BleProtocolError:
            self.reset()
            raise


def login_key(local_key: str) -> bytes:
    """Tuya BLE login AES key = MD5(first six ASCII bytes of local key)."""
    if len(local_key) != 16 or not local_key.isascii():
        raise BleProtocolError("Tuya local key must be 16 ASCII characters")
    return hashlib.md5(local_key[:6].encode("ascii")).digest()


def session_key(local_key: str, random6: bytes) -> bytes:
    if len(random6) != 6:
        raise BleProtocolError("Tuya BLE session random must be six bytes")
    login_key(local_key)  # validate format before derivation
    return hashlib.md5(local_key[:6].encode("ascii") + random6).digest()


def new_login_key(local_key: str, secret_key: str) -> bytes:
    """Tuya P4 new-security device-info key (flag 14)."""
    login_key(local_key)
    if len(secret_key) != 16 or not secret_key.isascii():
        raise BleProtocolError("new-security secret key must be 16 ASCII characters")
    return hashlib.md5((local_key + secret_key).encode("ascii")).digest()


def new_session_key(local_key: str, secret_key: str, random6: bytes) -> bytes:
    """Tuya P4 new-security session key (flag 15)."""
    if len(random6) != 6:
        raise BleProtocolError("Tuya BLE session random must be six bytes")
    new_login_key(local_key, secret_key)
    return hashlib.md5((local_key + secret_key).encode("ascii") + random6).digest()


def encode_device_uuid(uuid: str) -> bytes:
    """Tuya UUID wire format: ASCII or twenty packed base62 characters."""
    if len(uuid) == 20:
        alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
        if any(char not in alphabet for char in uuid):
            raise BleProtocolError("invalid Tuya encoded UUID")
        bits = "".join(f"{alphabet.index(char):06b}" for char in uuid)
        result = int(bits, 2).to_bytes(15, "big")
    elif 1 <= len(uuid) <= 16 and uuid.isascii():
        result = uuid.encode("ascii")
    else:
        raise BleProtocolError("BLE UUID must be 1–16 ASCII or 20 base62 characters")
    return result.ljust(16, b"\xff")


def decode_dp_write_ack(payload: bytes, sequence: int) -> None:
    """Validate Android P4's four-byte reply or the older six-byte firmware reply."""
    if len(payload) == 4:
        if int.from_bytes(payload[:2], "big") != sequence & 0xFFFF or payload[3] != 0:
            raise BleProtocolError("BLE datapoint write was rejected or mismatched")
    elif len(payload) == 6:
        if payload[0] != 0 or int.from_bytes(payload[1:5], "big") != sequence or payload[5] != 0:
            raise BleProtocolError("BLE datapoint write was rejected or mismatched")
    else:
        raise BleProtocolError("invalid BLE datapoint write acknowledgement")


def encode_frame(frame: BleFrame, key: bytes, *, flag: int, iv: bytes) -> bytes:
    """AES-128-CBC encrypted Tuya v4 frame with zero padding."""
    if (
        flag not in (FLAG_LOGIN, FLAG_SESSION, FLAG_NEW_LOGIN, FLAG_NEW_SESSION)
        or len(key) != 16
        or len(iv) != 16
    ):
        raise BleProtocolError("invalid BLE key, encryption flag, or IV")
    if len(frame.payload) > MAX_FRAME_SIZE - 48:
        raise BleProtocolError("BLE command payload too large")
    raw = (
        struct.pack(
            ">IIHH", frame.sequence, frame.acknowledgement, frame.command, len(frame.payload)
        )
        + frame.payload
    )
    raw += struct.pack(">H", crc16(raw))
    raw += b"\0" * ((-len(raw)) % 16)
    encrypted = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    result = bytes([flag]) + iv + encrypted.update(raw) + encrypted.finalize()
    if len(result) > MAX_FRAME_SIZE:
        raise BleProtocolError("encrypted BLE frame too large")
    return result


def decode_frame(data: bytes, key: bytes, *, expected_flag: int | None = None) -> BleFrame:
    if (
        len(data) < 33
        or data[0] not in (FLAG_LOGIN, FLAG_SESSION, FLAG_NEW_LOGIN, FLAG_NEW_SESSION)
        or (len(data) - 17) % 16
        or len(key) != 16
        or len(data) > MAX_FRAME_SIZE
    ):
        raise BleProtocolError("invalid encrypted BLE envelope")
    if expected_flag is not None and data[0] != expected_flag:
        raise BleProtocolError("unexpected BLE encryption key type")
    decryptor = Cipher(algorithms.AES(key), modes.CBC(data[1:17])).decryptor()
    plain = decryptor.update(data[17:]) + decryptor.finalize()
    seq, ack, cmd, count = struct.unpack_from(">IIHH", plain)
    end = 12 + count
    # The official Ret.parse() validates the declared payload length and
    # CRC, but does not require the unused decrypted block tail to be zero.
    # Real S7 firmware 3.0.30 returned a CRC-valid device-info frame with
    # nonzero trailing bytes. Rejecting it broke authenticated BLE sessions.
    if end + 2 > len(plain):
        raise BleProtocolError("invalid BLE payload length")
    if int.from_bytes(plain[end : end + 2], "big") != crc16(plain[:end]):
        raise BleProtocolError("BLE frame CRC mismatch")
    return BleFrame(seq, ack, cmd, plain[12:end])


def encode_klv(values: list[BleDatapoint], *, length_bytes: int = 2) -> bytes:
    if length_bytes not in (1, 2):
        raise BleProtocolError("unsupported BLE datapoint length encoding")
    result = bytearray()
    for dp in values:
        if not 1 <= dp.dp_id <= 255 or len(dp.data) >= 1 << (length_bytes * 8):
            raise BleProtocolError("invalid BLE datapoint ID or length")
        result.extend((dp.dp_id, int(dp.dp_type)))
        result.extend(len(dp.data).to_bytes(length_bytes, "big"))
        result.extend(dp.data)
    return bytes(result)


def decode_klv(data: bytes, *, length_bytes: int = 2) -> list[BleDatapoint]:
    if length_bytes not in (1, 2):
        raise BleProtocolError("unsupported BLE datapoint length encoding")
    offset = 0
    result = []
    while offset < len(data):
        if offset + 2 + length_bytes > len(data):
            raise BleProtocolError("truncated BLE datapoint header")
        dp_id, kind = data[offset], data[offset + 1]
        try:
            dp_type = DpType(kind)
        except ValueError as exc:
            raise BleProtocolError(f"unknown BLE datapoint type {kind}") from exc
        length = int.from_bytes(data[offset + 2 : offset + 2 + length_bytes], "big")
        offset += 2 + length_bytes
        if not dp_id or offset + length > len(data):
            raise BleProtocolError("truncated BLE datapoint data")
        result.append(BleDatapoint(dp_id, dp_type, data[offset : offset + length]))
        offset += length
    return result


def decode_report(frame: BleFrame) -> list[BleDatapoint]:
    if frame.command == DP_REPORT_V4:
        if len(frame.payload) < 7:
            raise BleProtocolError("truncated v4 datapoint-report header")
        return decode_klv(frame.payload[7:])
    if frame.command == DP_REPORT_WITH_TIME_V4:
        # Tuya SDK tuya_ble_dp_data_with_time_send: header is 7 bytes,
        # followed by time_type=0 + 13-byte millisecond string, OR
        # time_type=1 + 4-byte unsigned Unix timestamp.
        if len(frame.payload) < 8:
            raise BleProtocolError("truncated v4 timestamped datapoint-report header")
        time_type = frame.payload[7]
        if time_type not in (0, 1):
            raise BleProtocolError("unknown v4 datapoint timestamp type")
        offset = 21 if time_type == 0 else 12
        if len(frame.payload) < offset:
            raise BleProtocolError("truncated v4 datapoint timestamp")
        return decode_klv(frame.payload[offset:])
    if frame.command == DP_REPORT:
        return decode_klv(frame.payload, length_bytes=1)
    raise BleProtocolError(f"not a BLE datapoint report: 0x{frame.command:04x}")


def dp_write_payload(sequence: int, values: list[BleDatapoint]) -> bytes:
    """Firmware command 0x0027: version(0), write sequence(uint32), KLV2."""
    return b"\0" + struct.pack(">I", sequence) + encode_klv(values)
