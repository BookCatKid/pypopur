# Bluetooth transport (experimental)

The optional `pypopur[bluetooth]` transport uses **Bleak** for BLE scanning, GATT connections, writes and notifications. Framing, encryption and datapoint parsing are pure Python; no Android runtime or SDK is required.

**Status (live S7 verification, 2026-12-01):** The S7's Tuya Bluetooth radio **was discovered and connected over GATT** after temporarily blocking only its Wi-Fi association on the owner's router. BLE advertising resumed, the APK's advertisement decryption yielded the actual cached S7 UUID, and Bleak enumerated the FD50 service and its write/notify/read characteristics. The router's timed rollback restored normal Wi-Fi and LAN connectivity. **The encrypted Tuya pairing handshake and datapoint commands are still not live-verified.** The internal `LB24KCTRL` inter-board radio is a separate device.

## Install and discover

```sh
pip install 'pypopur[bluetooth]'
```

```python
import asyncio
from pypopur import discover_tuya_ble

async def main():
    print(await discover_tuya_ble(timeout=12))

asyncio.run(main())
```

This performs scanning only, returning `(address, name)` candidates with a **valid P4 advertisement**: Tuya manufacturer ID `0x07D0` **and** service data for `FD50`, parsed using the Popur APK's field layout and confirmed by a live S7 capture. It rejects unrelated radios, including the S7's internal `LB24KCTRL` advertisement. Other Tuya products may still match; this does **not** prove that a candidate is an S7. Linux/Windows typically return BLE MAC addresses, macOS returns CoreBluetooth UUIDs. The scanner does not connect, provision, reset, or manipulate the device or Wi-Fi.

## Use with an already-activated device

```python
from pypopur import PopurClient, DpType

client = PopurClient.ble(
    None,                         # scan for this specific already-bound S7
    "EXISTING-16-CHAR-LOCAL-KEY",
    device_uuid="EXISTING-DEVICE-UUID",
    device_id="EXISTING-CLOUD-DEVICE-ID",
    secret_key="EXISTING-DEVICE-SECRET-KEY",  # needed for this S7's security level 2
    dp_types={1: DpType.BOOL},  # use your verified device schema instead
)
async with client:
    print(await client.read_dps())
```

Passing `address=None` is the **official-style discovery path** for an existing device. The library scans with Bleak, parses manufacturer and service-data fields, decrypts the advertised P4 UUID, and matches it to `device_uuid` (or optionally `device_mac="AA:BB:..."` if the device uses MAC-marked advertising). Only a **bound identity match** is accepted; it never chooses the first Tuya device or infers identity from the peripheral name. The returned Bleak `BLEDevice` object is used directly for GATT connection, including on macOS. Reconnection scans again to handle changing BLE addresses. If you already know the Bluetooth address, you can still supply it to skip discovery.

`device_uuid` supports an ordinary ASCII UUID up to 16 bytes or a Tuya 20-character encoded UUID. `device_id` is a different identifier, up to 22 ASCII bytes. Do not interchange them. For writes, prefer `product_schema=verified_schema_map` (an existing `SchemaBean` mapping); otherwise supply `dp_types` and ordered `enum_ranges` from the real product schema, not guesses.

If the activated device requires its existing 16-byte beacon key, pass `beacon_key=key_bytes`. The code stops before pairing if the device requests that key and it is missing.

For **newer symmetric security**, provide the device's *existing* `secret_key`. When using `address=None`, the library reads the device's advertisement and automatically chooses the actual legacy or level-2 security mode (default `new_security=None`). The live S7 advertised capability flags `0x700`, selecting security level 2, so its existing secret key is needed to establish a P4 session. This selects the APK's MD5(full local key + secret key) device-info key (flag 14) and session key (flag 15). With a manually supplied address that skips scanning, use `new_security=True` if the device is known to require it. Explicit `new_security=False` selects classic local-key mode. Level-1 security-update (flags 11/12) is not yet implemented. The presence of a secret key alone never determines the mode.

## Implemented

- Tuya P4 service `FD50`, characteristic `00000001-0000-1001-8001-00805F9B07D0` for writes and `00000002-0000-1001-8001-00805F9B07D0` for notifications
- Actual APK **transport fragment version 2** (separate from application protocol v4), support for Android's 20-byte framing and Bleak's negotiated MTU
- AES-128-CBC, CRC16, MD5 key derivation, in-order fragment reassembly, existing-bound handshake, standard P4 datapoint read/write/report paths
- Official 46-byte basic PAIR payload and conditional beacon/new-security fields; 16-byte ordinary or 20-character packed UUID; separate wire-frame and datapoint sequences
- Android four-byte and older firmware six-byte DP-write acknowledgements, ordered enum/schema conversion, RAW hexadecimal datapoints, and report acknowledgements
- Characteristic writes with response where supported, falling back to no-response where that is the only advertised GATT property

## Why an already-bound S7 may not appear while Wi-Fi/cloud is online

**Observed on the user's already-paired S7 (2026-12-01, read-only):** the authenticated mobile API reports `cloudOnline=True`, firmware `3.0.30`, firmware key `keyukmh93ew3retr`, and communication-mode entries `0=LAN`, `1=MQTT`, `3=BLE` (mode IDs confirmed by the APK's compiled `CommunicationEnum`). Product metadata reports `bluetooth_capability="000120"`, `bluetooth_support_lan="0"`, and `bt_scy_channel={"enable":1,"version":"1.0"}`. The latter fields' precise bit semantics have not been reversed, so their names alone do **not** establish advertising behavior.

The S7 accepted a LAN TCP connection on `192.168.1.167:6668`. On the Pi 5, a **raw unfiltered 23-second Bleak scan while it was cloud-connected** found 53 BLE radios but no Tuya `0x07D0` manufacturer advertisements. The Pi did detect the unrelated S7 internal `LB24KCTRL` control-board radio at −91 dBm.

**Controlled offline test (same date):** After arming a router-local 110-second automatic rollback, a per-client MAC deny was installed only for the S7's known `wl0` Wi-Fi station and that station was deauthenticated. At approximately 49 seconds from BLE capture start the Pi began receiving **continuous `TUYA_`** advertisements with manufacturer `0x07D0`, `FD50` service data, RSSI approximately −69 to −76 dBm, and a Bluetooth address matching the S7's Wi-Fi MAC. The SDK's MD5/AES-CBC advertisement decryptor recovered a 16-character device UUID matching the account's actual saved UUID. Bleak completed a real GATT connection and enumerated `FD50` plus characteristics `00000001` (write), `00000002` (notify), and `00000003` (read). The rollback executed automatically, router MAC filtering returned to its original disabled state, and the S7's LAN TCP/ICMP connectivity was verified restored. A fresh **13-second BLE scan after recovery** again saw **zero S7 Tuya advertisements** among 45 radios. This gives a reproducible **online → no advertising, offline → FD50 advertising and successful GATT, online → no advertising** transition on the actual S7. **No device datapoints were changed.**

**Binary-derived explanation:** the installed `3.0.30` networking image is still unavailable. Two **different** real, disassembled Tuya RTL8721CS/DN comparison binaries (near-platform TuyaOS 3.8.38 and newer same-firmware-key general firmware `3.0.57`) have executable BLE monitor branches with messages `cloud connected, stop adv!` and `cloud disconnected, start adv!`. In the same-key newer binary, the `wifi.net.stat` callback runs a branch that resumes BLE advertising on Wi-Fi disconnection (verified via ARM Thumb machine-code audit, not just string searching). Tuya's combo-device documentation also describes Bluetooth control when Wi-Fi/cloud is unavailable. The **real S7 test now confirms** that the installed `3.0.30` firmware advertises phone-facing BLE after Wi-Fi loss. The exact advertising-state transitions are still best documented by the comparator binaries rather than a dump of the installed firmware. Do not claim that S7 BLE can be forced active concurrently with LAN.

**Consequences:** Bleak cannot connect to an undiscoverable radio while the S7 is cloud-connected. Once its Wi-Fi association was blocked, its phone-facing FD50 peripheral appeared and was successfully connected. **Encrypted session establishment and actual datapoint reads/writes remain to be proven**, and device Wi-Fi must not be repeatedly disrupted for testing without a controlled restoration mechanism. The separate `LB24KCTRL` radio is not a Tuya control peripheral.

Evidence: `Popur Android 2.1.0` APK's `CommunicationEnum`, `qpqqdbp`, `pdbpbdq`; direct read-only `thing.m.device.meta.get` and `m.life.my.group.device.list` responses; Pi 5 BlueZ/Bleak raw advertisements; independent ARM Thumb analysis in `/home/pi5/popur_s7_reverse_engineering/REPORT.md` and `ble_offline_advertising_audit.py` against two comparator binaries. Official Tuya references: [combo firmware v3.0.30](https://developer.tuya.com/en/docs/mcu-standard-protocol/version_history?id=Keso963kpkr9o), [combo control priorities](https://developer.tuya.com/en/docs/iot-device-dev/tuyaos-package-networking-wifible?id=Kbfxri1h48k7f).

## Limitations

This is the **P4** implementation, not Tuya's distinct P2 (`1910/2B11/2B10`) protocol. Initial activation, Wi-Fi provisioning, unbinding, factory reset, and BLE-only first-time setup are deliberately excluded. Device-info must report an already-bound device before `PAIR` is sent.

The official APK has additional **server-assisted certificate authentication** for devices with **both** relevant flags set (`0x02` and `0x08`). This offline transport does not implement that cloud-assisted challenge sequence and raises a clear handshake error in that case. Additional v4.8 structured datapoint capabilities have not been verified on S7 hardware.

The tests validate APK-derived wire encodings, including a **synthetic** advertisement fixture using the real S7's observed FD50 layout, and a fake BLE peripheral. The live S7 has now advertised FD50 and accepted a physical GATT connection following Wi-Fi loss. **The session authentication and real datapoint exchange have not yet succeeded on hardware**; no motor or other device datapoints were changed. Do not put the user's actual advertised UUID or encrypted advertisement bytes into public test fixtures.

Reverse engineering references: the compiled 2.1.0 APK classes `qqbdppb`, `bpbqbqp`, `qbdbdbd`, `ddbpdpq`, `DpsSendRep`; the generic firmware-side [Tuya BLE SDK](https://github.com/hjytry/tuya-ble-sdk) is a secondary reference, not a substitute for the compiled app.
