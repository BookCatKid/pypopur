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
    dp_types={1: DpType.BOOL},
)
async with client:
    print(await client.read_dps())
```

The transport never configures Wi-Fi, uses cloud APIs, unbinds, resets or activates a device. An optional **already-bound** session acknowledgement can use `ble_device_id` (16 ASCII bytes) and `virtual_id` (22 ASCII bytes) from the same owned device. It refuses that command when device-info reports unbound. These identity fields are not interchangeable with the 22-character cloud dev ID.

DP writes require explicit BLE type information. S7's LAN enum strings are **not** necessarily the numeric values used in BLE enum KLV; do not guess mapping. The simulation tests verify the packet codec and an independent fake peer, **not live S7 compatibility**.

## Remaining reverse engineering

1. Determine the S7 Tuya networking module's actual GATT service and protocol version from available firmware or a permitted passive advertisement capture.
2. Establish whether its saved communication modes include BLE as a control channel (not just onboarding).
3. Reverse the Popur-specific DP type/enum mapping and whether a 2.1.0 SDK v4 frame is accepted in its current activated state.
4. If Tuya GATT control is absent, trace the MCU OTA's `AT+SEND`/`OK+RX` parser and commands for the distinct inter-board BLE path.

A device that has never been cloud activated is **not supported** by this draft. That remains a separate firmware/provisioning investigation.
