# Bluetooth transport (experimental)

The optional Tuya BLE v4 transport in this draft is based on firmware-side reverse engineering. **It has not been tested against an S7**. In particular, the Popur S7 MCU 4.4/4.6 OTA contains an internal LB24KCTRL-to-LB24KPWRB Bluetooth link; this is not the phone's Tuya BLE GATT channel.

## Proven packet format

The S7 reports Tuya's generic Wi-Fi/BLE combo firmware **v3.0.30**
(firmware key `keyukmh93ew3retr`), released January 9, 2025 according to
[Tuya's version history](https://developer.tuya.com/en/docs/mcu-standard-protocol/version_history?id=Keso963kpkr9o).
[Tuya documents](https://developer.tuya.com/en/docs/mcu-standard-protocol/mcusdk-wifi-ble?id=Kd6dslc934si1)
that combo modules enable BLE when cloud and LAN are unavailable, but this
is **generic guidance**—S7-specific BLE behavior and DP support are unknown.
A public v1.1.11 reference firmware (not the S7's installed v3.0.30) has the
strings `tuya_ble_monitor_timer_cb`, `cloud connected, stop adv` and
`cloud disconnected, start adv`; this supports a generic offline BLE mode,
not a validated S7 feature.

The Tuya BLE firmware SDK (https://github.com/hjytry/tuya-ble-sdk) implements GATT service `0000FD50-0000-1000-8000-00805F9B34FB`, write characteristic `00000001-0000-1001-8001-00805F9B07D0`, and notify characteristic `00000002-0000-1001-8001-00805F9B07D0`. The C sources `tuya_ble_mutli_tsf_protocol.c`, `tuya_ble_data_handler.c`, `tuya_ble_utils.c`, and `tuya_ble_api.c` define fragment envelopes, AES-128-CBC/CRC16 frames, and the BLE v4 device-info, datapoint read/write and report layouts. The MD5 login/session-key convention is cross-checked with the open ha_tuya_ble implementation, not yet proven on an S7. See Tuya's [GATT documentation](https://developer.tuya.com/en/docs/iot-device-dev/Porting-Guide-BLE?id=Kam0xjtz4n6e0).

Android 2.0.0 and 2.1.0's BLE handler `com.thingclips.sdk.device.bqpdbqq` has identical DEX disassembly except for build metadata, and both APKs have the same 20 native libraries. That SDK handler uses `isBleLocalOnline` before calling `IThingBleManager.publishDps`. It is generic Tuya SDK code, not evidence that the S7 accepts post-pairing BLE DP writes.

## Usage

Install optional dependencies with `pip install 'pypopur[bluetooth]'`. The device must already be activated, and the user must have its existing 16-character local key. The BLE address is a CoreBluetooth UUID on macOS, or a Bluetooth address on Linux/Windows, **not the device's LAN IP**.

```python
from pypopur import PopurClient, DpType

client = PopurClient.ble(
    "YOUR-BLE-ADDRESS", "your-local-key",
    device_uuid="YOUR-DEVICE-UUID",   # 16 ASCII bytes
    device_id="YOUR-CLOUD-DEVICE-ID", # 22 ASCII bytes
    dp_types={1: DpType.BOOL},   # or use product_schema=verified_schema_map
)
async with client:
    print(await client.read_dps())
```

The transport never configures Wi-Fi, uses cloud APIs, unbinds, resets or activates a device. The existing-bound session handshake **requires** both `device_uuid` (16 ASCII bytes) and `device_id` (22 ASCII bytes) for the same owned device; the firmware only enters `BONDING_CONN` after accepting `PAIR` on an already-bound device (result `2`). The code refuses it when device-info reports unbound. These values cannot be interchanged. The Android SDK's `DeviceInfoRep` flag bits 1 and 3 also indicate advanced certificate/server authentication; that protocol is not implemented, and the transport rejects such devices instead of guessing credentials.

DP writes require explicit BLE type information. The official app's `DpsParseHelper` and `bbdbqqd` translate string enums to their **index in the ordered ThingClips product schema**. If an existing verified `SchemaBean` map is available (e.g. from `DevUtil.get_schema_bean`), pass `product_schema=that_schema_map` instead of setting `dp_types`/`enum_ranges` separately. This is a local conversion; no account/device lookup is performed. An unknown range is rejected rather than guessed. Raw DPs use compact hexadecimal strings, consistent with the Android SDK. The tests verify this translation against a simulated peer, **not live S7 compatibility**.

## Remaining reverse engineering

1. Determine the S7 Tuya networking module's actual GATT service and protocol version from available firmware or a permitted passive advertisement capture.
2. Establish whether its saved communication modes include BLE as a control channel (not just onboarding).
3. Reverse the Popur-specific DP type/enum mapping and whether a 2.1.0 SDK v4 frame is accepted in its current activated state.
4. If Tuya GATT control is absent, trace the MCU OTA's `AT+SEND`/`OK+RX` parser and commands for the distinct inter-board BLE path.

Initial pairing and activation of an unbound device are deliberately **out of scope** and are not being implemented.
