"""Popur APK 2.1.0 P4 advertisement parsing and bound-device selection.

Vectors encode an independent encrypted advertisement (MD5 + AES-128-CBC)
matching the compiled qpqqdbp decoder, not the library's frame encoder.
"""

from __future__ import annotations

import hashlib
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pypopur.ble_discovery import (
    P4_MANUFACTURER,
    P4_SERVICE_UUID,
    TuyaBleAdvertisement,
    find_bound_tuya_ble,
    parse_tuya_p4_advertisement,
)

P4_SERVICE = bytes.fromhex("4900001074616b6575386b6b61336e617730726b")
P4_MANUFACTURER_DATA = bytes.fromhex("04000808359baa89863429ca52e007d1fe6f61b3")


class ScanWireTests(unittest.TestCase):
    def test_android_p4_decodes_identity_and_protocol_type(self):
        result = parse_tuya_p4_advertisement(
            "C0:00:00:00:00:01",
            "Unimportant name",
            {P4_MANUFACTURER: P4_MANUFACTURER_DATA},
            {P4_SERVICE_UUID: P4_SERVICE},
            rssi=-54,
        )
        self.assertEqual(
            result,
            TuyaBleAdvertisement(
                "C0:00:00:00:00:01",
                "Unimportant name",
                -54,
                "0123456789abcdef",
                None,
                "takeu8kka3naw0rk",
                404,
                4,
                True,
                0,
            ),
        )

    def test_real_s7_fd50_advertising_layout_with_synthetic_uuid(self):
        # The live S7 advertised 0x07D0 manufacturer data, FD50 service
        # data and frame-control bytes 0x4b 0x0c. This fixture deliberately
        # uses synthetic identity data, not the user's device UUID.
        service = bytes.fromhex("4b0c0010") + bytes(range(0x80, 0x90))
        key = hashlib.md5(service).digest()
        encryptor = Cipher(algorithms.AES(key), modes.CBC(key)).encryptor()
        encrypted_uuid = encryptor.update(b"0123456789abcdef") + encryptor.finalize()
        manufacturer = bytes.fromhex("00000ca8") + encrypted_uuid
        adv = parse_tuya_p4_advertisement(
            "synthetic",
            "TUYA_",
            {P4_MANUFACTURER: manufacturer},
            {P4_SERVICE_UUID: service},
        )
        self.assertIsNotNone(adv)
        assert adv is not None
        self.assertEqual(adv.device_uuid, "0123456789abcdef")
        self.assertEqual(adv.device_type, 404)
        self.assertEqual(adv.protocol_version, 4)
        self.assertTrue(adv.is_bound)
        self.assertEqual(adv.flags, 0x700)
        self.assertIsNone(adv.product_id)

    def test_twenty_character_encoded_uuid_from_encrypted_advertisement(self):
        # Fixed vector generated from the APK's base62 packing and AES-CBC layout.
        # A trailing 0xff byte is padding, not part of the twenty-character ID.
        encoded = bytes.fromhex("040008093329613da7c1d4bf9ec1f93a95b92f2f")
        result = parse_tuya_p4_advertisement(
            "rotating-ble-mac",
            "No name",
            {P4_MANUFACTURER: encoded},
            {P4_SERVICE_UUID: P4_SERVICE},
        )
        self.assertIsNotNone(result)
        assert result is not None
        self.assertEqual(result.device_uuid, "0" * 20)
        self.assertTrue(result.is_bound)

    def test_bound_status_is_frame_control_not_app_name(self):
        result = parse_tuya_p4_advertisement(
            "A",
            "Popur S7",
            {P4_MANUFACTURER: P4_MANUFACTURER_DATA},
            {P4_SERVICE_UUID: bytes([P4_SERVICE[0] & ~8]) + P4_SERVICE[1:]},
        )
        self.assertIsNotNone(result)
        assert result is not None
        self.assertFalse(result.is_bound)
        # The extra service bytes are part of the advertisement AES key,
        # so the old UUID ciphertext cannot be trusted after this change.
        self.assertNotEqual(result.device_uuid, "0123456789abcdef")

    def test_mac_marked_p4_identity(self):
        data = bytes([6, 0, 8, 8, 1, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])
        result = parse_tuya_p4_advertisement(
            "random-private-address",
            "Unknown",
            {P4_MANUFACTURER: data},
            {P4_SERVICE_UUID: P4_SERVICE},
        )
        self.assertIsNotNone(result)
        assert result is not None
        self.assertEqual(result.mac, "AA:BB:CC:DD:EE:FF")
        self.assertEqual(result.device_type, 404)
        self.assertIsNone(result.device_uuid)

    def test_reject_missing_or_wrong_service_data(self):
        cases = (
            ({P4_MANUFACTURER: P4_MANUFACTURER_DATA}, {}),
            ({P4_MANUFACTURER: b"xx"}, {P4_SERVICE_UUID: P4_SERVICE}),
            ({P4_MANUFACTURER: P4_MANUFACTURER_DATA}, {"fd50": P4_SERVICE}),
            ({P4_MANUFACTURER: P4_MANUFACTURER_DATA}, {P4_SERVICE_UUID: b"\x30\x00"}),
            (
                {P4_MANUFACTURER: bytes([1, 0, 8, 8]) + P4_MANUFACTURER_DATA[4:]},
                {P4_SERVICE_UUID: P4_SERVICE},
            ),
        )
        for manufacturer, service in cases:
            with self.subTest(manufacturer=manufacturer, service=service):
                self.assertIsNone(
                    parse_tuya_p4_advertisement("any", "LB24KCTRL", manufacturer, service)
                )


class KnownDeviceScanTests(unittest.IsolatedAsyncioTestCase):
    async def test_match_bound_uuid_or_mac_without_guessing(self):
        matching = TuyaBleAdvertisement(
            "mac-randomized",
            "Unknown",
            -50,
            "0123456789abcdef",
            None,
            "takeu8kka3naw0rk",
            404,
            4,
            True,
        )
        wrong = TuyaBleAdvertisement(
            "other",
            "Popur S7",
            -10,
            "not-our-device",
            None,
            None,
            404,
            4,
            True,
        )
        unbound = TuyaBleAdvertisement(
            "unbound",
            "Popur S7",
            -5,
            "0123456789abcdef",
            None,
            None,
            404,
            4,
            False,
        )
        good_device = SimpleNamespace(address="mac-randomized")

        async def fake_scan(timeout):
            self.assertEqual(timeout, 4.0)
            return (
                (wrong, SimpleNamespace(address="other")),
                (unbound, SimpleNamespace(address="unbound")),
                (matching, good_device),
            )

        with patch("pypopur.ble_discovery.scan_tuya_p4", new=fake_scan):
            found = await find_bound_tuya_ble("0123456789ABCDEF", timeout=4.0)
        self.assertEqual(found, (matching, good_device))

        mac_record = TuyaBleAdvertisement(
            "random", "Other", -55, None, "AA:BB:CC:DD:EE:FF", None, 404, 4, True
        )

        async def mac_scan(timeout):
            return [(mac_record, good_device)]

        with patch("pypopur.ble_discovery.scan_tuya_p4", new=mac_scan):
            found = await find_bound_tuya_ble("unavailable-uuid", device_mac="aabbccddeeff")
        self.assertEqual(found, (mac_record, good_device))

    async def test_never_pick_a_different_tuya_product(self):
        other = TuyaBleAdvertisement(
            "AA:AA",
            "Popur",
            -10,
            "not-a-match",
            None,
            "takeu8kka3naw0rk",
            404,
            4,
            True,
        )

        async def scan(timeout):
            return [(other, SimpleNamespace(address="AA:AA"))]

        with patch("pypopur.ble_discovery.scan_tuya_p4", new=scan):
            self.assertIsNone(await find_bound_tuya_ble("our-device-uuid"))
