# Bluetooth transport (experimental)

The optional `pypopur[bluetooth]` transport uses **Bleak** for BLE scanning, GATT connections, writes and notifications. Framing, encryption and datapoint parsing are pure Python; no Android runtime or SDK is required.

**Status:** The P4 transport now matches the packet paths recovered from Popur Android 2.1.0 and passes offline tests with an independent simulated BLE peripheral. **A real authenticated Popur S7 BLE connection has not yet been demonstrated.** Its installed networking module firmware is 3.0.30; the radio might stop advertising while the cloud is connected. An internal S7 MCU BLE peripheral named `LB24KCTRL…` has been discovered from a Pi 5, but this is **not** the Tuya control GATT service.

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

This performs scanning only, returning `(address, name)` candidates with a **valid P4 advertisement**: Tuya manufacturer ID `0x07D0` **and** service data for `0x01A2`, parsed using the Popur APK's field layout. It rejects unrelated radios, including the S7's internal `LB24KCTRL` advertisement. Other Tuya products may still match; this does **not** prove that a candidate is an S7. Linux/Windows typically return BLE MAC addresses, macOS returns CoreBluetooth UUIDs. The scanner does not connect, provision, reset, or manipulate the device or Wi-Fi.

## Use with an already-activated device

```python
from pypopur import PopurClient, DpType

client = PopurClient.ble(
    None,                         # scan for this specific already-bound S7
    "EXISTING-16-CHAR-LOCAL-KEY",
    device_uuid="EXISTING-DEVICE-UUID",
    device_id="EXISTING-CLOUD-DEVICE-ID",
    dp_types={1: DpType.BOOL},  # use your verified device schema instead
)
async with client:
    print(await client.read_dps())
```

Passing `address=None` is the **official-style discovery path** for an existing device. The library scans with Bleak, parses manufacturer and service-data fields, decrypts the advertised P4 UUID, and matches it to `device_uuid` (or optionally `device_mac="AA:BB:..."` if the device uses MAC-marked advertising). Only a **bound identity match** is accepted; it never chooses the first Tuya device or infers identity from the peripheral name. The returned Bleak `BLEDevice` object is used directly for GATT connection, including on macOS. Reconnection scans again to handle changing BLE addresses. If you already know the Bluetooth address, you can still supply it to skip discovery.

`device_uuid` supports an ordinary ASCII UUID up to 16 bytes or a Tuya 20-character encoded UUID. `device_id` is a different identifier, up to 22 ASCII bytes. Do not interchange them. For writes, prefer `product_schema=verified_schema_map` (an existing `SchemaBean` mapping); otherwise supply `dp_types` and ordered `enum_ranges` from the real product schema, not guesses.

If the activated device requires its existing 16-byte beacon key, pass `beacon_key=key_bytes`. The code stops before pairing if the device requests that key and it is missing.

For **newer symmetric security only**, additionally pass `secret_key=existing_secret_key, new_security=True`. This selects the compiled APK's MD5(full local key + secret key) device-info key (flag 14) and session key (flag 15), and includes the extended pairing fields. Leave `new_security=False` for classic local-key mode. Supplying a cloud secret key does not itself establish which mode the device uses.

## Implemented

- Tuya P4 service `FD50`, characteristic `00000001-0000-1001-8001-00805F9B07D0` for writes and `00000002-0000-1001-8001-00805F9B07D0` for notifications
- Actual APK **transport fragment version 2** (separate from application protocol v4), support for Android's 20-byte framing and Bleak's negotiated MTU
- AES-128-CBC, CRC16, MD5 key derivation, in-order fragment reassembly, existing-bound handshake, standard P4 datapoint read/write/report paths
- Official 46-byte basic PAIR payload and conditional beacon/new-security fields; 16-byte ordinary or 20-character packed UUID; separate wire-frame and datapoint sequences
- Android four-byte and older firmware six-byte DP-write acknowledgements, ordered enum/schema conversion, RAW hexadecimal datapoints, and report acknowledgements
- Characteristic writes with response where supported, falling back to no-response where that is the only advertised GATT property

## Why an already-bound S7 may not appear while Wi-Fi/cloud is online

**Observed on the user's already-paired S7 (2026-12-01, read-only):** the authenticated mobile API reports `cloudOnline=True`, firmware `3.0.30`, firmware key `keyukmh93ew3retr`, and communication-mode entries `0=LAN`, `1=MQTT`, `3=BLE` (mode IDs confirmed by the APK's compiled `CommunicationEnum`). Product metadata reports `bluetooth_capability="000120"`, `bluetooth_support_lan="0"`, and `bt_scy_channel={"enable":1,"version":"1.0"}`. The latter fields' precise bit semantics have not been reversed, so their names alone do **not** establish advertising behavior.

The S7 accepted a LAN TCP connection on `192.168.1.167:6668`. On the Pi 5, a **raw unfiltered 23-second Bleak scan** found 53 separate BLE radios but **no** Tuya manufacturer `0x07D0` or advertising service `0x01A2`. It did detect `LB24KCTRLC762631094C7`, the separate S7 inter-board control radio, at `-91 dBm`. Therefore the absence of Tuya advertisements is *upstream of* Python P4 advertisement parsing/identity matching. Very weak radio reception is a residual possibility.

**Binary-derived explanation:** the installed `3.0.30` networking image is still unavailable. Two **different** real, disassembled Tuya RTL8721CS/DN comparison binaries (near-platform TuyaOS 3.8.38 and newer same-firmware-key general firmware `3.0.57`) have executable BLE monitor branches with messages `cloud connected, stop adv!` and `cloud disconnected, start adv!`. In the same-key newer binary, the `wifi.net.stat` callback runs a branch that resumes BLE advertising on Wi-Fi disconnection (verified via ARM Thumb machine-code audit, not just string searching). Tuya's combo-device documentation also describes Bluetooth control when Wi-Fi/cloud is unavailable. The live combination of `cloudOnline=True` and no Tuya advertisements therefore **strongly supports Wi-Fi/cloud-connected advertising suppression**, but the precise installed `3.0.30` path and offline recovery **remain untested**. Do not claim that S7 BLE can be forced active concurrently with LAN.

**Consequences:** a Bleak library cannot find or connect to a radio that is not advertising, irrespective of correct GATT/DP code. Once offline, the Tuya combo firmware might resume BLE advertisements and permit bound-device control, but this requires live validation on this device. **Do not reset, unbind, disable Wi-Fi, change router access policies, or interrupt the litter box simply to test discovery without an explicit plan.** The internal `LB24KCTRL` interface is not interchangeable with the Tuya P4 transport.

Evidence: `Popur Android 2.1.0` APK's `CommunicationEnum`, `qpqqdbp`, `pdbpbdq`; direct read-only `thing.m.device.meta.get` and `m.life.my.group.device.list` responses; Pi 5 BlueZ/Bleak raw advertisements; independent ARM Thumb analysis in `/home/pi5/popur_s7_reverse_engineering/REPORT.md` and `ble_offline_advertising_audit.py` against two comparator binaries. Official Tuya references: [combo firmware v3.0.30](https://developer.tuya.com/en/docs/mcu-standard-protocol/version_history?id=Keso963kpkr9o), [combo control priorities](https://developer.tuya.com/en/docs/iot-device-dev/tuyaos-package-networking-wifible?id=Kbfxri1h48k7f).

## Limitations

This is the **P4** implementation, not Tuya's distinct P2 (`1910/2B11/2B10`) protocol. Initial activation, Wi-Fi provisioning, unbinding, factory reset, and BLE-only first-time setup are deliberately excluded. Device-info must report an already-bound device before `PAIR` is sent.

The official APK has additional **server-assisted certificate authentication** for devices with **both** relevant flags set (`0x02` and `0x08`). This offline transport does not implement that cloud-assisted challenge sequence and raises a clear handshake error in that case. Additional v4.8 structured datapoint capabilities have not been verified on S7 hardware.

The tests validate independently documented APK wire encodings and a fake peripheral; they do **not** prove that the real S7 currently advertises the Tuya FD50 GATT service or can be controlled over it. The Pi 5 has found the distinct `LB24KCTRL` control-board radio, **not** an authenticated Tuya BLE peripheral. The S7 may advertise the Tuya service only when its usual network/cloud transport is unavailable.

Reverse engineering references: the compiled 2.1.0 APK classes `qqbdppb`, `bpbqbqp`, `qbdbdbd`, `ddbpdpq`, `DpsSendRep`; the generic firmware-side [Tuya BLE SDK](https://github.com/hjytry/tuya-ble-sdk) is a secondary reference, not a substitute for the compiled app.
