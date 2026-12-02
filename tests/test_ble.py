"""Wire-format regression tests and independent simulated Tuya v4 peripheral.

No BLE hardware/network required. Fake peer decrypts requests and encodes replies
from the firmware-side specification; this is not a Popur S7 live test.
"""

from __future__ import annotations

import asyncio
import hashlib
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pypopur.ble import BleTuyaTransport, discover_tuya_ble
from pypopur.ble_protocol import (
    DEVICE_INFO,
    DP_REPORT_V4,
    DP_REPORT_WITH_TIME_V4,
    DP_WRITE,
    FLAG_LOGIN,
    FLAG_NEW_LOGIN,
    FLAG_NEW_SESSION,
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
    decode_dp_write_ack,
    decode_frame,
    decode_klv,
    decode_report,
    dp_write_payload,
    encode_device_uuid,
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
SECRET_KEY = "abcdef0123456789"
RAND6 = b"ABCDEF"
FAKE_IV = bytes(range(16))


class FakeServices(list):
    def __init__(self, *, valid: bool = True, properties: tuple[str, ...] = ()):
        super().__init__([SimpleNamespace(uuid=TUYA_BLE_SERVICE)] if valid else [])
        self.properties = properties

    def get_characteristic(self, value: str):
        if not self or value not in (TUYA_BLE_WRITE, TUYA_BLE_NOTIFY):
            return None
        return SimpleNamespace(properties=self.properties) if self.properties else value


class FakeGatt:
    """Exact peer-side handshake, no caller implementation reuse for CRC/code layout."""

    def __init__(
        self,
        *,
        bound: bool = True,
        valid_service: bool = True,
        auth_flags: int = 0,
        pair_status: int = 2,
        ack_style: str = "android",
        mtu_size: int = 23,
        expected_pair: bytes | None = None,
        new_security: bool = False,
        properties: tuple[str, ...] = (),
    ):
        self.services = FakeServices(valid=valid_service, properties=properties)
        self.new_security = new_security
        self.write_with_response = (
            "write-without-response" not in properties or "write" in properties
        )
        self.assembler = FragmentAssembler()
        self.connected = False
        self._callback = None
        self.seq = 100
        self.info_bound = bound
        self.auth_flags = auth_flags
        self.pair_status = pair_status
        self.expected_pair = expected_pair
        self.ack_style = ack_style
        self.mtu_size = mtu_size
        self.writes: list[BleFrame] = []
        self.last_written_dps: list[BleDatapoint] = []
        self.query_payloads: list[bytes] = []
        self.malformed_report = False
        self.report_needs_ack = False
        self.expected_dp_sn = 0
        self.report_acks: list[BleFrame] = []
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
        assert response is self.write_with_response
        if packet[0] == 0:
            # Independent fixture: qqbdppb.bdpdqbp(2, ...) sends 0x20.
            index_end = 1
            while packet[index_end] & 0x80:
                index_end += 1
            assert packet[index_end + 1] == 0x20
        blob = self.assembler.feed(packet)
        if blob is None:
            return
        flag = blob[0]
        self.last_type = flag
        if flag == FLAG_NEW_LOGIN:
            crypt_key = hashlib.md5((KEY + SECRET_KEY).encode()).digest()
        elif flag == FLAG_NEW_SESSION:
            crypt_key = hashlib.md5((KEY + SECRET_KEY).encode() + RAND6).digest()
        elif flag == FLAG_LOGIN:
            crypt_key = hashlib.md5(KEY[:6].encode()).digest()
        else:
            assert flag == FLAG_SESSION
            crypt_key = hashlib.md5(KEY[:6].encode() + RAND6).digest()
        incoming = decode_frame(blob, crypt_key)
        self.writes.append(incoming)
        if incoming.command == DEVICE_INFO:
            assert incoming.payload == struct.pack(">H", max(20, self.mtu_size - 3))
            # firmware v4 response: firmwareVer2, protocol(4,2), flags, bound, rand6
            data = b"\x00\x00\x04\x02" + bytes([self.auth_flags, int(self.info_bound)]) + RAND6
            self._notify(DEVICE_INFO, data, acknowledgement=incoming.sequence, login=True)
        elif incoming.command == PAIR:
            self.expected_dp_sn = 0
            expected = self.expected_pair or (
                b"0123456789abcdef" + KEY[:6].encode() + b"a" * 22 + b"\x00\x01"
            )
            assert incoming.payload == expected
            self._notify(PAIR, bytes([self.pair_status]), acknowledgement=incoming.sequence)
        elif incoming.command == STATE_QUERY:
            self.query_payloads.append(incoming.payload)
            selected = (
                [dp for dp in self.query_dps if dp.dp_id in incoming.payload]
                if incoming.payload
                else self.query_dps
            )
            header = (
                b"\x00\x00\x00\x00\x01" + (b"\x00" if self.report_needs_ack else b"\x80") + b"\x00"
            )
            data = header + (b"\x01\x01\x00" if self.malformed_report else encode_klv(selected))
            self._notify(DP_REPORT_V4, data)
        elif incoming.command in (DP_REPORT_V4, DP_REPORT_WITH_TIME_V4):
            self.report_acks.append(incoming)
        elif incoming.command == DP_WRITE:
            assert incoming.payload[0] == 0
            dp_seq = int.from_bytes(incoming.payload[1:5], "big")
            self.expected_dp_sn += 1
            assert dp_seq == self.expected_dp_sn
            assert dp_seq != incoming.sequence  # Independent DP and BLE frame sequences.
            self.last_written_dps = decode_klv(incoming.payload[5:])
            assert self.last_written_dps
            payload = (
                struct.pack(">HBB", dp_seq, 0, 0)
                if self.ack_style == "android"
                else incoming.payload[:5] + b"\x00"
            )
            self._notify(DP_WRITE, payload, acknowledgement=incoming.sequence)

    def _notify(self, command, payload, *, acknowledgement=0, login=False):
        self.seq += 1
        if self.new_security:
            crypt_key = hashlib.md5(
                (KEY + SECRET_KEY).encode() + (b"" if login else RAND6)
            ).digest()
            auth_flag = FLAG_NEW_LOGIN if login else FLAG_NEW_SESSION
        else:
            crypt_key = hashlib.md5(KEY[:6].encode() + (b"" if login else RAND6)).digest()
            auth_flag = FLAG_LOGIN if login else FLAG_SESSION
        encoded = encode_frame(
            BleFrame(self.seq, acknowledgement, command, payload),
            crypt_key,
            flag=auth_flag,
            iv=FAKE_IV,
        )
        for fragment_part in fragment(encoded):
            assert self._callback is not None
            self._callback(None, bytearray(fragment_part))


class WireTests(unittest.TestCase):
    def test_android_transport_version_is_not_application_version(self):
        # APK qqbdppb.bdpdqbp(2, ...) is independent of Tuya's v4 DP codec.
        packets = fragment(bytes(range(64)))
        self.assertEqual(packets[0][:8], bytes.fromhex("00 40 20 00 01 02 03 04"))
        rx = FragmentAssembler()
        for item in packets[:-1]:
            self.assertIsNone(rx.feed(item))
        self.assertEqual(rx.feed(packets[-1]), bytes(range(64)))
        # A generic firmware SDK may also emit transport v4.
        self.assertEqual(FragmentAssembler().feed(b"\x00\x03\x40cat"), b"cat")

    def test_android_uuid_packing_vectors(self):
        self.assertEqual(encode_device_uuid("abc"), b"abc" + b"\xff" * 13)
        self.assertEqual(encode_device_uuid("0" * 20), b"\x00" * 15 + b"\xff")
        self.assertEqual(encode_device_uuid("0" * 19 + "A"), b"\x00" * 14 + b"\x24\xff")
        with self.assertRaisesRegex(BleProtocolError, "encoded UUID"):
            encode_device_uuid("!" * 20)

    def test_android_and_firmware_dp_ack_formats(self):
        decode_dp_write_ack(bytes.fromhex("00 01 80 00"), 1)
        decode_dp_write_ack(bytes.fromhex("00 00 00 00 01 00"), 1)
        for bad in (
            bytes.fromhex("00 02 80 00"),
            bytes.fromhex("00 01 80 01"),
            bytes.fromhex("00 00 00 00 02 00"),
            bytes.fromhex("00 00 00 00 01 01"),
            b"\x00",
        ):
            with self.assertRaises(BleProtocolError):
                decode_dp_write_ack(bad, 1)

    def test_real_s7_crc_valid_device_info_with_nonzero_padding(self):
        # Installed S7 3.0.30 returned a valid 121-byte device-info frame
        # whose extra decrypted CBC tail is nonzero. The Android Ret.parse()
        # accepts it, checking the payload CRC without checking padding.
        key = login_key(KEY)
        encoded = encode_frame(
            BleFrame(4, 1, DEVICE_INFO, bytes(range(121))),
            key,
            flag=FLAG_LOGIN,
            iv=FAKE_IV,
        )
        decryptor = Cipher(algorithms.AES(key), modes.CBC(FAKE_IV)).decryptor()
        plain = bytearray(decryptor.update(encoded[17:]) + decryptor.finalize())
        self.assertEqual(plain[12 + 121 : 14 + 121], crc16(plain[: 12 + 121]).to_bytes(2, "big"))
        plain[-1] = 0xA5  # Unused tail, not covered by the declared CRC
        encryptor = Cipher(algorithms.AES(key), modes.CBC(FAKE_IV)).encryptor()
        reply = encoded[:17] + encryptor.update(plain) + encryptor.finalize()
        decoded = decode_frame(reply, key, expected_flag=FLAG_LOGIN)
        self.assertEqual(decoded.payload, bytes(range(121)))
        self.assertEqual(decoded.acknowledgement, 1)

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
        pieces = fragment(encoded, mtu=20)
        self.assertTrue(all(1 <= len(p) <= 20 for p in pieces))
        self.assertEqual(pieces[0][0], 0)
        self.assertEqual(pieces[0][3], 0x20)  # Android X2Request transport version 2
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

    async def test_official_pair_status_zero_and_firmware_ack_fallback(self):
        fake = FakeGatt(pair_status=0, ack_style="firmware")
        transport = BleTuyaTransport(
            "fake-address",
            KEY,
            device_uuid="0123456789abcdef",
            device_id="a" * 22,
            dp_types={1: DpType.BOOL},
            gatt_factory=lambda address, timeout: fake,
        )
        await transport.connect()
        await transport.write_dps({1: True})
        self.assertEqual(len(fake.writes[1].payload), 46)
        self.assertEqual(int.from_bytes(fake.writes[-1].payload[1:5], "big"), 1)
        await transport.close()

    async def test_beacon_key_is_required_only_if_device_requests_it(self):
        fake = FakeGatt(auth_flags=0x10)
        transport = BleTuyaTransport(
            "fake-address",
            KEY,
            device_uuid="0123456789abcdef",
            device_id="a" * 22,
            gatt_factory=lambda address, timeout: fake,
        )
        with self.assertRaisesRegex(HandshakeError, "beacon key"):
            await transport.connect()
        self.assertEqual([frame.command for frame in fake.writes], [DEVICE_INFO])
        beacon = b"B" * 16
        fake2 = FakeGatt(
            auth_flags=0x10,
            expected_pair=b"0123456789abcdef"
            + KEY[:6].encode()
            + b"a" * 22
            + b"\x10"
            + beacon
            + b"\x01",
        )
        transport = BleTuyaTransport(
            "fake-address",
            KEY,
            device_uuid="0123456789abcdef",
            device_id="a" * 22,
            beacon_key=beacon,
            gatt_factory=lambda address, timeout: fake2,
        )
        await transport.connect()
        self.assertTrue(transport.connected)
        await transport.close()

    async def test_new_security_uses_full_keys_and_new_flag(self):
        pair_data = (
            b"0123456789abcdef"
            + KEY[:6].encode()
            + b"a" * 22
            + b"\x00\x01"
            + KEY.encode()
            + SECRET_KEY.encode()
            + bytes(4)
        )
        fake = FakeGatt(new_security=True, expected_pair=pair_data)
        transport = BleTuyaTransport(
            "fake-address",
            KEY,
            device_uuid="0123456789abcdef",
            device_id="a" * 22,
            new_security=True,
            secret_key=SECRET_KEY,
            dp_types={1: DpType.BOOL},
            gatt_factory=lambda address, timeout: fake,
        )
        await transport.connect()
        await transport.write_dps({1: True})
        self.assertEqual(fake.last_type, FLAG_NEW_SESSION)
        self.assertEqual(fake.writes[1].payload, pair_data)
        await transport.close()
        with self.assertRaisesRegex(ValueError, "existing secret key"):
            BleTuyaTransport(
                "fake-address",
                KEY,
                device_uuid="0123456789abcdef",
                device_id="a" * 22,
                new_security=True,
            )

    async def test_characteristic_write_modes_use_bleak_metadata(self):
        fake = FakeGatt(properties=("write-without-response",))
        transport = BleTuyaTransport(
            "fake-address",
            KEY,
            device_uuid="0123456789abcdef",
            device_id="a" * 22,
            gatt_factory=lambda address, timeout: fake,
        )
        await transport.connect()
        self.assertFalse(transport._write_with_response)
        await transport.close()

    async def test_bleak_negotiated_mtu_is_used(self):
        fake = FakeGatt(mtu_size=247)
        transport = BleTuyaTransport(
            "fake-address",
            KEY,
            device_uuid="0123456789abcdef",
            device_id="a" * 22,
            gatt_factory=lambda address, timeout: fake,
        )
        await transport.connect()
        self.assertEqual(transport._fragment_size, 244)
        await transport.close()

    async def test_bleak_scanner_discovers_only_decoded_tuya_p4(self):
        # Fixed fixture from qbqqdbd P4 advertisement decoder:
        # 0x07D0 manufacturer + FD50 service data + AES-encoded UUID.
        service = bytes.fromhex("4900001074616b6575386b6b61336e617730726b")
        manufacturer = bytes.fromhex("04000808359baa89863429ca52e007d1fe6f61b3")

        class FakeScanner:
            @staticmethod
            async def discover(*, timeout, return_adv):
                self.assertEqual(timeout, 3.0)
                self.assertTrue(return_adv)
                return {
                    "a": (
                        SimpleNamespace(address="A", name="Invalid generic Tuya"),
                        SimpleNamespace(
                            service_uuids=[],
                            manufacturer_data={2000: b"abc"},
                            service_data={},
                            local_name="",
                            rssi=-70,
                        ),
                    ),
                    "b": (
                        SimpleNamespace(address="B", name="Tuya S7"),
                        SimpleNamespace(
                            service_uuids=[],
                            manufacturer_data={2000: manufacturer},
                            service_data={
                                "0000fd50-0000-1000-8000-00805f9b34fb": service,
                            },
                            local_name="BLE S7",
                            rssi=-51,
                        ),
                    ),
                    "c": (
                        SimpleNamespace(address="C", name="LB24KCTRL"),
                        SimpleNamespace(
                            service_uuids=[],
                            manufacturer_data={},
                            service_data={},
                            local_name="LB24KCTRL",
                            rssi=-35,
                        ),
                    ),
                }

        with patch.dict("sys.modules", {"bleak": SimpleNamespace(BleakScanner=FakeScanner)}):
            candidates = await discover_tuya_ble(timeout=3.0)
        self.assertEqual(candidates, [("B", "BLE S7")])

    async def test_connect_auto_scans_for_bound_uuid_instead_of_guessing_mac(self):
        from pypopur.ble_discovery import TuyaBleAdvertisement

        fake = FakeGatt()
        backend_device = SimpleNamespace(address="randomized-ble-address")
        captured = []

        def create_client(device, timeout):
            captured.append(device)
            return fake

        transport = BleTuyaTransport(
            None,
            KEY,
            device_uuid="0123456789abcdef",
            device_id="a" * 22,
            gatt_factory=create_client,
        )
        advertisement = TuyaBleAdvertisement(
            "randomized-ble-address",
            "Tuya S7",
            -53,
            "0123456789abcdef",
            None,
            "takeu8kka3naw0rk",
            404,
            4,
            True,
        )

        async def lookup(uuid, *, device_mac, timeout):
            self.assertEqual(uuid, "0123456789abcdef")
            self.assertIsNone(device_mac)
            self.assertEqual(timeout, 15.0)
            return advertisement, backend_device

        with patch("pypopur.ble.find_bound_tuya_ble", new=lookup):
            await transport.connect()
        self.assertEqual(captured, [backend_device])
        self.assertTrue(transport.connected)
        self.assertEqual(transport._last_discovered_address, backend_device.address)
        await transport.close()

    async def test_auto_select_new_security_from_live_s7_advertising_bits(self):
        from pypopur.ble_discovery import TuyaBleAdvertisement

        # Real S7 advertising flags were 0x700 (security level 2).
        adv = TuyaBleAdvertisement(
            "rotating-radio",
            "TUYA_",
            -70,
            "0123456789abcdef",
            None,
            None,
            404,
            4,
            True,
            0x700,
        )
        target = SimpleNamespace(address="rotating-radio")

        async def found(uuid, *, device_mac, timeout):
            return adv, target

        pair_data = (
            b"0123456789abcdef"
            + KEY[:6].encode()
            + b"a" * 22
            + b"\x00\x01"
            + KEY.encode()
            + SECRET_KEY.encode()
            + bytes(4)
        )
        fake = FakeGatt(new_security=True, expected_pair=pair_data)
        transport = BleTuyaTransport(
            None,
            KEY,
            device_uuid="0123456789abcdef",
            device_id="a" * 22,
            secret_key=SECRET_KEY,
            gatt_factory=lambda device, timeout: fake,
        )
        with patch("pypopur.ble.find_bound_tuya_ble", new=found):
            await transport.connect()
        self.assertEqual(transport._login_flag, FLAG_NEW_LOGIN)
        self.assertEqual(transport._session_flag, FLAG_NEW_SESSION)
        self.assertEqual(fake.writes[1].payload, pair_data)
        await transport.close()

        missing_secret = BleTuyaTransport(
            None, KEY, device_uuid="0123456789abcdef", device_id="a" * 22
        )
        with (
            patch("pypopur.ble.find_bound_tuya_ble", new=found),
            self.assertRaisesRegex(HandshakeError, "existing secret_key"),
        ):
            await missing_secret.connect()
        self.assertIsNone(missing_secret._gatt)

    async def test_auto_scan_fails_closed_without_bound_identity_match(self):
        transport = BleTuyaTransport(
            None,
            KEY,
            device_uuid="0123456789abcdef",
            device_id="a" * 22,
        )

        async def no_match(uuid, *, device_mac, timeout):
            return None

        with (
            patch("pypopur.ble.find_bound_tuya_ble", new=no_match),
            self.assertRaisesRegex(TransportError, "No advertising bound Tuya"),
        ):
            await transport.connect()
        self.assertFalse(transport.connected)
        self.assertIsNone(transport._gatt)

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
        self.assertEqual(fake.query_payloads, [b"", b"\x19"])
        await transport.write_dps({1: False})
        self.assertEqual(
            [f.command for f in fake.writes],
            [DEVICE_INFO, PAIR, STATE_QUERY, STATE_QUERY, DP_WRITE],
        )
        self.assertEqual(fake.last_type, FLAG_SESSION)
        await transport.close()
        self.assertFalse(fake.connected)

    async def test_targeted_query_uses_exact_requested_wire_ids(self):
        fake = FakeGatt()
        transport = BleTuyaTransport(
            "fake-address",
            KEY,
            device_uuid="0123456789abcdef",
            device_id="a" * 22,
            gatt_factory=lambda address, timeout: fake,
        )
        self.assertEqual(await transport.read_dps({25, 1}), {1: True, 25: 256})
        self.assertEqual(fake.query_payloads, [b"\x01\x19"])
        self.assertEqual(await transport.read_dps({25}), {25: 256})
        self.assertEqual(fake.query_payloads[-1], b"\x19")
        await transport.close()

    async def test_query_rejects_invalid_ids_before_bluetooth_io(self):
        fake = FakeGatt()
        transport = BleTuyaTransport(
            "fake-address",
            KEY,
            device_uuid="0123456789abcdef",
            device_id="a" * 22,
            gatt_factory=lambda address, timeout: fake,
        )
        for bad in ({0}, {-1}, {256}, {True}, {"25"}, {1, 300}):
            with self.subTest(bad=bad), self.assertRaisesRegex(BleProtocolError, "DP IDs"):
                await transport.read_dps(bad)
        self.assertEqual(await transport.read_dps(set()), {})
        self.assertFalse(fake.connected)
        self.assertEqual(fake.writes, [])

    async def test_malformed_v4_report_sends_apk_negative_ack(self):
        fake = FakeGatt()
        fake.malformed_report = True
        transport = BleTuyaTransport(
            "fake-address",
            KEY,
            device_uuid="0123456789abcdef",
            device_id="a" * 22,
            gatt_factory=lambda address, timeout: fake,
        )
        with self.assertRaises(BleProtocolError):
            await transport.read_dps()
        # The negative ACK is queued from the non-async Bleak notify callback.
        for _ in range(10):
            if fake.report_acks:
                break
            await asyncio.sleep(0.01)
        self.assertEqual(len(fake.report_acks), 1)
        ack = fake.report_acks[0]
        self.assertEqual(ack.payload, b"\0" * 7 + b"\x01")
        self.assertGreater(ack.acknowledgement, 0)
        self.assertEqual(ack.command, DP_REPORT_V4)
        await transport.close()

    async def test_multiple_write_sequences_are_independent_of_frame_sn(self):
        fake = FakeGatt()
        transport = BleTuyaTransport(
            "fake-address",
            KEY,
            device_uuid="0123456789abcdef",
            device_id="a" * 22,
            dp_types={1: DpType.BOOL},
            gatt_factory=lambda address, timeout: fake,
        )
        await transport.connect()
        await transport.write_dps({1: True})
        await transport.write_dps({1: False})
        writes = [frame for frame in fake.writes if frame.command == DP_WRITE]
        self.assertEqual(
            [frame.payload[:5] for frame in writes],
            [b"\x00\x00\x00\x00\x01", b"\x00\x00\x00\x00\x02"],
        )
        self.assertNotEqual(writes[0].sequence, writes[1].sequence)
        await transport.close()

    async def test_valid_v4_report_ack_matches_compiled_apk(self):
        fake = FakeGatt()
        fake.report_needs_ack = True
        transport = BleTuyaTransport(
            "fake-address",
            KEY,
            device_uuid="0123456789abcdef",
            device_id="a" * 22,
            gatt_factory=lambda address, timeout: fake,
        )
        result = await transport.read_dps({1})
        self.assertEqual(result, {1: True})
        self.assertEqual(len(fake.report_acks), 1)
        reply = fake.report_acks[0]
        self.assertEqual(reply.command, DP_REPORT_V4)
        self.assertEqual(reply.payload, b"\x00\x00\x00\x00\x01\x00\x00\x00")
        self.assertGreater(reply.acknowledgement, 0)
        await transport.close()

    async def test_encoded_uuid_pair_writes_packed_bytes(self):
        fake = FakeGatt(
            expected_pair=b"\x00" * 15 + b"\xff" + KEY[:6].encode() + b"a" * 22 + b"\x00\x01",
        )
        transport = BleTuyaTransport(
            "fake-address",
            KEY,
            device_uuid="0" * 20,
            device_id="a" * 22,
            gatt_factory=lambda address, timeout: fake,
        )
        await transport.connect()
        self.assertEqual(fake.writes[1].payload[:16], b"\x00" * 15 + b"\xff")
        await transport.close()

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

    async def test_certificate_authentication_only_when_both_bits_are_set(self):
        for flags in (0x02, 0x08, 0x0A):
            fake = FakeGatt(auth_flags=flags)
            transport = BleTuyaTransport(
                "fake-address",
                KEY,
                device_uuid="0123456789abcdef",
                device_id="a" * 22,
                gatt_factory=lambda address, timeout, peer=fake: peer,
            )
            if flags == 0x0A:
                with self.assertRaisesRegex(HandshakeError, "server-assisted"):
                    await transport.connect()
                self.assertEqual([f.command for f in fake.writes], [DEVICE_INFO])
                self.assertFalse(fake.connected)
            else:
                await transport.connect()
                self.assertTrue(transport.connected)
                await transport.close()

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
