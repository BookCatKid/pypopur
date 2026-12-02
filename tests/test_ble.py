"""Wire-format regression tests and independent simulated Tuya v4 peripheral.

No BLE hardware/network required. Fake peer decrypts requests and encodes replies
from the firmware-side specification; this is not a Popur S7 live test.
"""

from __future__ import annotations

import hashlib
import struct
import unittest
from types import SimpleNamespace

from pypopur.ble import BleTuyaTransport
from pypopur.ble_protocol import (
    DEVICE_INFO,
    DP_REPORT_V4,
    DP_REPORT_WITH_TIME_V4,
    DP_WRITE,
    FLAG_LOGIN,
    FLAG_SESSION,
    PAIR,
    STATE_QUERY,
    TUYA_BLE_NOTIFY,
    TUYA_BLE_SERVICE,
    TUYA_BLE_WRITE,
    BleDatapoint,
    BleFrame,
    BleProtocolError,
    DpType,
    FragmentAssembler,
    crc16,
    decode_frame,
    decode_klv,
    decode_report,
    dp_write_payload,
    encode_frame,
    encode_klv,
    fragment,
    login_key,
    pack_varint,
    session_key,
    unpack_varint,
)
from pypopur.ble_schema import ble_types_from_schema
from pypopur.exceptions import HandshakeError, TransportError
from pypopur.sdk.schema import SchemaBean

KEY = "0123456789abcdef"
RAND6 = b"ABCDEF"
FAKE_IV = bytes(range(16))


class FakeServices(list):
    def __init__(self, *, valid: bool = True):
        super().__init__([SimpleNamespace(uuid=TUYA_BLE_SERVICE)] if valid else [])

    def get_characteristic(self, value: str):
        return value if self and value in (TUYA_BLE_WRITE, TUYA_BLE_NOTIFY) else None


class FakeGatt:
    """Exact peer-side handshake, no caller implementation reuse for CRC/code layout."""

    def __init__(self, *, bound: bool = True, valid_service: bool = True, auth_flags: int = 0):
        self.services = FakeServices(valid=valid_service)
        self.assembler = FragmentAssembler()
        self.connected = False
        self._callback = None
        self.seq = 100
        self.info_bound = bound
        self.auth_flags = auth_flags
        self.writes: list[BleFrame] = []
        self.last_written_dps: list[BleDatapoint] = []
        self.query_dps: list[BleDatapoint] = [
            BleDatapoint.from_value(1, DpType.BOOL, True),
            BleDatapoint.from_value(25, DpType.VALUE, 256),
        ]
        self.last_type: int | None = None

    async def connect(self):
        self.connected = True

    async def disconnect(self):
        self.connected = False

    async def start_notify(self, uuid, callback):
        assert uuid == TUYA_BLE_NOTIFY
        self._callback = callback

    async def stop_notify(self, uuid):
        self._callback = None

    async def write_gatt_char(self, uuid, packet, response=False):
        assert uuid == TUYA_BLE_WRITE
        assert response is False
        blob = self.assembler.feed(packet)
        if blob is None:
            return
        flag = blob[0]
        self.last_type = flag
        crypt_key = (
            hashlib.md5(KEY[:6].encode()).digest()
            if flag == FLAG_LOGIN
            else hashlib.md5(KEY[:6].encode() + RAND6).digest()
        )
        incoming = decode_frame(blob, crypt_key)
        self.writes.append(incoming)
        if incoming.command == DEVICE_INFO:
            assert incoming.payload == b"\x00\x14"
            # firmware v4 response: firmwareVer2, protocol(4,2), flags, bound, rand6
            data = b"\x00\x00\x04\x02" + bytes([self.auth_flags, int(self.info_bound)]) + RAND6
            self._notify(DEVICE_INFO, data, acknowledgement=incoming.sequence, login=True)
        elif incoming.command == PAIR:
            assert len(incoming.payload) == 44
            self._notify(PAIR, b"\x02", acknowledgement=incoming.sequence)
        elif incoming.command == STATE_QUERY:
            assert incoming.payload == b""
            data = b"\x00\x00\x00\x00\x01\x80\x00" + encode_klv(self.query_dps)
            self._notify(DP_REPORT_V4, data)
        elif incoming.command == DP_WRITE:
            assert incoming.payload[0] == 0
            dp_seq = int.from_bytes(incoming.payload[1:5], "big")
            assert dp_seq == incoming.sequence
            self.last_written_dps = decode_klv(incoming.payload[5:])
            assert self.last_written_dps
            self._notify(
                DP_WRITE, incoming.payload[:5] + b"\x00", acknowledgement=incoming.sequence
            )

    def _notify(self, command, payload, *, acknowledgement=0, login=False):
        self.seq += 1
        crypt_key = (
            hashlib.md5(KEY[:6].encode()).digest()
            if login
            else hashlib.md5(KEY[:6].encode() + RAND6).digest()
        )
        encoded = encode_frame(
            BleFrame(self.seq, acknowledgement, command, payload),
            crypt_key,
            flag=FLAG_LOGIN if login else FLAG_SESSION,
            iv=FAKE_IV,
        )
        for fragment_part in fragment(encoded, sequence=self.seq):
            assert self._callback is not None
            self._callback(None, bytearray(fragment_part))


class WireTests(unittest.TestCase):
    def test_crc16_from_reference_vector(self):
        self.assertEqual(crc16(b"123456789"), 0x4B37)

    def test_device_info_packet_matches_independent_openssl_vector(self):
        # This ciphertext was cross-checked independently with the openssl
        # CLI (`openssl enc -aes-128-cbc -nopad`) rather than generated by
        # the fake BLE peer or the implementation under test.
        frame = BleFrame(3, 0, DEVICE_INFO, b"\x00\x14")
        encoded = encode_frame(frame, login_key(KEY), flag=FLAG_LOGIN, iv=bytes(16))
        self.assertEqual(
            encoded.hex(),
            "04000000000000000000000000000000003cd93d94fc3377bfe39e3eb99cf33e24",
        )

    def test_varint_range_boundaries_and_roundtrip(self):
        for number in (0, 127, 128, 255, 16383, 16384, 0xFFFFFFF):
            value = pack_varint(number)
            self.assertEqual(unpack_varint(value), (number, len(value)))
        self.assertEqual(pack_varint(128), b"\x80\x01")
        with self.assertRaises(BleProtocolError):
            unpack_varint(b"\x80")
        with self.assertRaises(BleProtocolError):
            pack_varint(-1)

    def test_crypto_fragmentation_and_corruption(self):
        aes_key = login_key(KEY)
        self.assertEqual(aes_key, hashlib.md5(b"012345").digest())
        self.assertEqual(session_key(KEY, RAND6), hashlib.md5(b"012345ABCDEF").digest())
        frame = BleFrame(0x11223344, 0, 0x0027, b"x" * 180)
        encoded = encode_frame(frame, aes_key, flag=FLAG_LOGIN, iv=FAKE_IV)
        pieces = fragment(encoded, mtu=20, sequence=0x11223344)
        self.assertTrue(all(1 <= len(p) <= 20 for p in pieces))
        self.assertEqual(pieces[0][0], 0)
        self.assertEqual(pieces[0][3], 0x44)
        assembler = FragmentAssembler()
        for fragment_part in pieces[:-1]:
            self.assertIsNone(assembler.feed(fragment_part))
        self.assertEqual(decode_frame(assembler.feed(pieces[-1]), aes_key), frame)
        with self.assertRaises(BleProtocolError):
            decode_frame(encoded[:-1] + b"\x00", aes_key)

    def test_fragment_missing_part_and_oversize(self):
        pieces = fragment(b"0" * 80)
        assembler = FragmentAssembler()
        assembler.feed(pieces[0])
        with self.assertRaisesRegex(BleProtocolError, "out of order"):
            assembler.feed(pieces[2])
        with self.assertRaises(BleProtocolError):
            fragment(b"0" * 1537)

    def test_duplicate_fragment_is_not_appended_twice(self):
        pieces = fragment(b"x" * 100)
        assembler = FragmentAssembler()
        self.assertIsNone(assembler.feed(pieces[0]))
        self.assertIsNone(assembler.feed(pieces[1]))
        self.assertIsNone(assembler.feed(pieces[1]))
        result = None
        for part in pieces[2:]:
            result = assembler.feed(part)
        self.assertEqual(result, b"x" * 100)

    def test_timestamped_v4_reports_use_firmware_offsets(self):
        dp = BleDatapoint.from_value(101, DpType.VALUE, 123)
        block = encode_klv([dp])
        header = b"\x00\x00\x00\x00\x01\x00\x00"
        # TUYA_BLE_DP_TIME_TYPE_UNIX_TIMESTAMP == 1, timestamp length 4.
        unix_frame = BleFrame(
            1, 0, DP_REPORT_WITH_TIME_V4, header + b"\x01" + struct.pack(">I", 1700000000) + block
        )
        self.assertEqual(decode_report(unix_frame), [dp])
        # TUYA_BLE_DP_TIME_TYPE_MS_STRING == 0, timestamp length 13.
        millis_frame = BleFrame(
            1, 0, DP_REPORT_WITH_TIME_V4, header + b"\x00" + b"1700000000000" + block
        )
        self.assertEqual(decode_report(millis_frame), [dp])
        with self.assertRaisesRegex(BleProtocolError, "timestamp type"):
            decode_report(BleFrame(1, 0, DP_REPORT_WITH_TIME_V4, header + b"\x02"))

    def test_klv_values_and_v4_report_header(self):
        expected = [
            BleDatapoint.from_value(1, DpType.BOOL, True),
            BleDatapoint.from_value(2, DpType.VALUE, -11),
            BleDatapoint.from_value(3, DpType.STRING, "cat"),
            BleDatapoint.from_value(4, DpType.ENUM, 2),
            BleDatapoint.from_value(5, DpType.RAW, b"\x00\x02"),
        ]
        self.assertEqual(decode_klv(encode_klv(expected)), expected)
        self.assertEqual([d.value for d in expected], [True, -11, "cat", 2, b"\x00\x02"])
        report = BleFrame(1, 0, DP_REPORT_V4, b"\x00" * 7 + encode_klv(expected))
        self.assertEqual(decode_report(report), expected)
        self.assertEqual(dp_write_payload(17, expected)[:5], b"\0\0\0\0\x11")
        with self.assertRaises(BleProtocolError):
            decode_klv(b"\x01\x02\x00\x10\x00")


class SchemaTests(unittest.TestCase):
    def test_product_schema_parity_with_android_dps_parse_helper(self):
        schema = {
            "101": SchemaBean(id="101", type="raw", mode="rw"),
            "103": SchemaBean(id="103", type="obj", schema_type="bool", property='{"type":"bool"}'),
            "108": SchemaBean(
                id="108",
                type="obj",
                schema_type="enum",
                property='{"type":"enum","range":["open","close","start_scoop","pause_scoop"]}',
            ),
            "109": SchemaBean(
                id="109", type="obj", schema_type="value", property='{"type":"value"}'
            ),
        }
        types, ranges = ble_types_from_schema(schema)
        self.assertEqual(
            types, {101: DpType.RAW, 103: DpType.BOOL, 108: DpType.ENUM, 109: DpType.VALUE}
        )
        self.assertEqual(ranges, {108: ("open", "close", "start_scoop", "pause_scoop")})
        transport = BleTuyaTransport(
            "fake-address",
            KEY,
            device_uuid="0123456789abcdef",
            device_id="a" * 22,
            product_schema=schema,
        )
        self.assertEqual(transport._dp_types, types)
        self.assertEqual(transport._enum_ranges, ranges)

    def test_schema_errors_fail_before_bluetooth_io(self):
        schema = {
            "1": SchemaBean(
                id="1", type="obj", schema_type="enum", property='{"type":"enum","range":["a","a"]}'
            )
        }
        with self.assertRaisesRegex(BleProtocolError, "ordered enum"):
            ble_types_from_schema(schema)
        schema["1"].property = '{"type":"bool","range":["a"]}'
        with self.assertRaisesRegex(BleProtocolError, "inconsistent"):
            ble_types_from_schema(schema)
        with self.assertRaisesRegex(ValueError, "product_schema OR"):
            BleTuyaTransport(
                "fake-address",
                KEY,
                device_uuid="0123456789abcdef",
                device_id="a" * 22,
                product_schema={},
                dp_types={},
            )


class BleTransportTests(unittest.IsolatedAsyncioTestCase):
    def test_public_factory_does_not_connect_or_activate(self):
        from pypopur import PopurClient

        client = PopurClient.ble(
            "fake-address", KEY, device_uuid="0123456789abcdef", device_id="a" * 22
        )
        self.assertIsInstance(client.transport, BleTuyaTransport)
        self.assertFalse(client.transport.connected)

    async def test_read_and_verified_write(self):
        fake = FakeGatt()
        transport = BleTuyaTransport(
            "fake-address",
            KEY,
            device_uuid="0123456789abcdef",
            device_id="a" * 22,
            dp_types={1: DpType.BOOL},
            gatt_factory=lambda address, timeout: fake,
        )
        self.assertEqual(await transport.read_dps(), {1: True, 25: 256})
        self.assertEqual(await transport.read_dps({25}), {25: 256})
        await transport.write_dps({1: False})
        self.assertEqual(
            [f.command for f in fake.writes],
            [DEVICE_INFO, PAIR, STATE_QUERY, STATE_QUERY, DP_WRITE],
        )
        self.assertEqual(fake.last_type, FLAG_SESSION)
        await transport.close()
        self.assertFalse(fake.connected)

    async def test_required_existing_bound_pair_ack(self):
        fake = FakeGatt()
        transport = BleTuyaTransport(
            "fake-address",
            KEY,
            device_uuid="0123456789abcdef",
            device_id="a" * 22,
            gatt_factory=lambda address, timeout: fake,
        )
        await transport.connect()
        self.assertEqual([f.command for f in fake.writes], [DEVICE_INFO, PAIR])
        await transport.close()

    async def test_refuse_unbound_device_without_pair(self):
        fake = FakeGatt(bound=False)
        transport = BleTuyaTransport(
            "fake-address",
            KEY,
            device_uuid="0123456789abcdef",
            device_id="a" * 22,
            gatt_factory=lambda address, timeout: fake,
        )
        with self.assertRaisesRegex(HandshakeError, "unbound"):
            await transport.connect()
        self.assertEqual([f.command for f in fake.writes], [DEVICE_INFO])
        self.assertFalse(fake.connected)

    async def test_advanced_ble_authentication_is_explicitly_rejected(self):
        for flags in (0x02, 0x08, 0x0A):
            fake = FakeGatt(auth_flags=flags)
            transport = BleTuyaTransport(
                "fake-address",
                KEY,
                device_uuid="0123456789abcdef",
                device_id="a" * 22,
                gatt_factory=lambda address, timeout, peer=fake: peer,
            )
            with self.assertRaisesRegex(HandshakeError, "advanced BLE authentication"):
                await transport.connect()
            self.assertEqual([f.command for f in fake.writes], [DEVICE_INFO])
            self.assertFalse(fake.connected)

    async def test_require_fd50_service(self):
        fake = FakeGatt(valid_service=False)
        transport = BleTuyaTransport(
            "fake-address",
            KEY,
            device_uuid="0123456789abcdef",
            device_id="a" * 22,
            gatt_factory=lambda address, timeout: fake,
        )
        with self.assertRaisesRegex(TransportError, "FD50"):
            await transport.connect()
        self.assertEqual(fake.writes, [])
        self.assertFalse(fake.connected)

    async def test_exact_ordered_enum_schema_roundtrip(self):
        fake = FakeGatt()
        fake.query_dps = [
            BleDatapoint.from_value(108, DpType.ENUM, 2),
            BleDatapoint.from_value(101, DpType.RAW, b"\x00\xa1\xff"),
        ]
        transport = BleTuyaTransport(
            "fake-address",
            KEY,
            device_uuid="0123456789abcdef",
            device_id="a" * 22,
            dp_types={108: DpType.ENUM, 101: DpType.RAW},
            enum_ranges={108: ["open", "close", "start_scoop", "pause_scoop"]},
            gatt_factory=lambda address, timeout: fake,
        )
        self.assertEqual(await transport.read_dps(), {108: "start_scoop", 101: "00a1ff"})
        await transport.write_dps({108: "pause_scoop", 101: "0123ab"})
        self.assertEqual(
            fake.last_written_dps,
            [
                BleDatapoint.from_value(108, DpType.ENUM, 3),
                BleDatapoint.from_value(101, DpType.RAW, b"\x01\x23\xab"),
            ],
        )
        with self.assertRaisesRegex(BleProtocolError, "absent from supplied product schema"):
            await transport.write_dps({108: "start_Scoop"})
        await transport.close()

    def test_enum_range_requires_exact_schema(self):
        with self.assertRaisesRegex(ValueError, "ordered, unique"):
            BleTuyaTransport(
                "fake-address",
                KEY,
                device_uuid="0123456789abcdef",
                device_id="a" * 22,
                dp_types={108: DpType.ENUM},
                enum_ranges={108: ["open", "open"]},
            )

    async def test_refuse_unsupported_write_without_io(self):
        fake = FakeGatt()
        transport = BleTuyaTransport(
            "fake-address",
            KEY,
            device_uuid="0123456789abcdef",
            device_id="a" * 22,
            gatt_factory=lambda address, timeout: fake,
        )
        with self.assertRaisesRegex(BleProtocolError, "exact BLE type"):
            await transport.write_dps({108: "start_scoop"})
        self.assertEqual(fake.writes, [])
