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

This performs scanning only, returning `(address, name)` candidates with Tuya manufacturer ID `0x07D0`, advertising service `0x01A2`, or GATT service `FD50`. Other Tuya products may match; this does **not** prove that a candidate is an S7. Linux/Windows typically return BLE MAC addresses, macOS returns CoreBluetooth UUIDs. The scanner does not connect, provision, reset, or manipulate the device or Wi-Fi.

## Use with an already-activated device

```python
from pypopur import PopurClient, DpType

client = PopurClient.ble(
    "BLE-ADDRESS-OR-COREBLUETOOTH-UUID",
    "EXISTING-16-CHAR-LOCAL-KEY",
    device_uuid="EXISTING-DEVICE-UUID",
    device_id="EXISTING-CLOUD-DEVICE-ID",
    dp_types={1: DpType.BOOL},  # use your verified device schema instead
)
async with client:
    print(await client.read_dps())
```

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

## Limitations

This is the **P4** implementation, not Tuya's distinct P2 (`1910/2B11/2B10`) protocol. Initial activation, Wi-Fi provisioning, unbinding, factory reset, and BLE-only first-time setup are deliberately excluded. Device-info must report an already-bound device before `PAIR` is sent.

The official APK has additional **server-assisted certificate authentication** for devices with **both** relevant flags set (`0x02` and `0x08`). This offline transport does not implement that cloud-assisted challenge sequence and raises a clear handshake error in that case. Additional v4.8 structured datapoint capabilities have not been verified on S7 hardware.

The tests validate independently documented APK wire encodings and a fake peripheral; they do **not** prove that the real S7 currently advertises the Tuya FD50 GATT service or can be controlled over it. The Pi 5 has found the distinct `LB24KCTRL` control-board radio, **not** an authenticated Tuya BLE peripheral. The S7 may advertise the Tuya service only when its usual network/cloud transport is unavailable.

Reverse engineering references: the compiled 2.1.0 APK classes `qqbdppb`, `bpbqbqp`, `qbdbdbd`, `ddbpdpq`, `DpsSendRep`; the generic firmware-side [Tuya BLE SDK](https://github.com/hjytry/tuya-ble-sdk) is a secondary reference, not a substitute for the compiled app.
