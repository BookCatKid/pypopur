# Bluetooth transport (experimental)

The optional `pypopur[bluetooth]` transport uses **Bleak** for BLE scanning, GATT connections, writes and notifications. Framing, encryption and datapoint parsing are pure Python; no Android runtime or SDK is required.

**Status (fully authenticated S7 protocol test, 2026-12-01):** On the physical S7 running networking firmware **3.0.30**, a Pi 5 running Bleak successfully **discovered the bound FD50 radio, decrypted the device-information reply, completed the existing-device pairing handshake (security flags 14/15), queried 24 actual datapoints, acknowledged v4 asynchronous reports, sent one same-value DP112 notification-preference write, received its six-byte write acknowledgement, and verified an unchanged readback**. It then closed, rediscovered, reauthenticated and read DP112 again successfully. The S7 was temporarily disconnected from Wi-Fi using a targeted MAC filter with an automatic rollback; Wi-Fi, LAN and the original router filter state were restored after the test. No motor commands, resets, initial activation or intentional state changes were performed. The distinct `LB24KCTRL` board-to-board Bluetooth radio is not involved.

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
from pypopur import PopurClient

client = PopurClient.ble(
    None,  # scan for this particular already-bound S7
    "EXISTING-16-CHAR-LOCAL-KEY",
    device_uuid="EXISTING-DEVICE-UUID",
    device_id="EXISTING-CLOUD-DEVICE-ID",
    secret_key="EXISTING-DEVICE-SECRET-KEY",
    product_id="63mvaowa9snym978",
)
async with client:
    snapshot = await client.refresh()  # same DeviceSnapshot as LAN/cloud
    print(snapshot.notifications)
    print(snapshot.raw_dps)
    print(await client.read_dps({112, 113}))  # selective BLE DP query
    # Same high-level methods, when you deliberately want to operate it:
    # await client.start_cleaning()
    # await client.control_sifter("open")
    # await client.set_notifications(snapshot.notifications)
```

Passing `address=None` is the **official-style discovery path** for an existing device. Bleak streams advertisements and **stops immediately when the matching bound identity is found**, instead of waiting the full scan timeout. The library decodes manufacturer/FD50 service data, decrypts the P4 UUID, and matches it to `device_uuid` or `device_mac="AA:BB:..."`. It never selects the first arbitrary Tuya device or trusts a peripheral name. It passes the Bleak `BLEDevice` object directly to the GATT client (including on macOS) and rescans on reconnect. You can supply a known Bluetooth address instead of `None` to skip discovery, but then you must explicitly specify `new_security=True` for the S7.

`device_uuid` supports an ordinary ASCII UUID up to 16 bytes or a Tuya 20-character encoded UUID. `device_id` is a different identifier, up to 22 ASCII bytes. Do not interchange them. For **product `63mvaowa9snym978`**, the library now automatically uses the 56-property model fetched via the official read-only product ThingModel endpoint and stored in `pypopur.s7_ble_schema`. It includes the actual BLE wire types and ordered enum choices, so the same `PopurClient` methods work with BLE without manually supplying `dp_types` or `enum_ranges`, and without a cloud connection at control time. This applies by default when `product_id` is omitted or matches that verified model. **Pass the actual product ID**, especially when working with another device variant. For a different product model, supply `thing_model=await account.thing_model(product_id)` while credentials and cloud are available, or `product_schema=verified_schema_map` / explicit `dp_types` and `enum_ranges`. You can cache either model offline; a deliberately different `product_id` does not get the wrong default S7 schema.

If the activated device requires its existing 16-byte beacon key, pass `beacon_key=key_bytes`. The code stops before pairing if the device requests that key and it is missing.

For **newer symmetric security**, provide the device's *existing* `secret_key`. When using `address=None`, the library reads the device's advertisement and automatically chooses the actual legacy or level-2 security mode (default `new_security=None`). The live S7 advertised capability flags `0x700`, selecting security level 2, so its existing secret key is needed to establish a P4 session. This selects the APK's MD5(full local key + secret key) device-info key (flag 14) and session key (flag 15). With a manually supplied address that skips scanning, use `new_security=True` if the device is known to require it. Explicit `new_security=False` selects classic local-key mode. Level-1 security-update (flags 11/12) is not yet implemented. The presence of a secret key alone never determines the mode.

## High-level API parity and data availability

**Compiled Android app proof (Popur v2.1.0):** `UnifiedDeviceControlHelper.sendDeviceCommand` accepts a device ID and DP map, with no BLE-vs-LAN branch. It dispatches via `UnifiedDeviceControlManager` to `ThingHomeSdk.newDeviceInstance(devId)` and `publishDps(String, IResultCallback)`. The SDK's `ThingCommPipeline` chooses a currently available communication channel. Its BLE channel tests `isBleLocalOnline(devId)`, then forwards **the identical DP JSON** to `IThingBleManager.publishDps`. App controls for cleaning, sifter, power, locks, schedules, notifications, and settings therefore share the **same command API** on LAN and BLE. This proves *app-level feature parity* and says nothing about whether a particular command was physically actuated.

**App reads are not direct BLE DP queries.** `UnifiedDeviceControlHelper.queryDeviceDp` calls `UnifiedDeviceControlManager.n`, which obtains `TuyaDeviceBeanDpsReader.a` output from the SDK object's `getDps()` map or fallback fields. The app also merges listener reports into `DeviceState` and explicitly tells callers to use stored state/listeners if it cannot actively retrieve an ID. Therefore, the SDK's 40 cached DPs versus Python's 24 live `0x0003` BLE results are **not a test of control parity**. Python deliberately exposes fresh transport responses without maintaining app-level state.

`PopurClient.ble()` is a normal `PopurClient`; the same `refresh()`, `read_dps()`, `write_dps()`, `start_cleaning()`, `pause_cleaning()`, `control_sifter()`, `set_machine_control()`, `set_power()`, `set_notifications()`, packed-settings setters and read-modify-write helpers exist for BLE just as for LAN/cloud. The bundled model provides the real product types for **56 DP properties**, including the exact enum string-to-index encodings for DP22, DP28, DP107, DP108 and DP109. This is local codec support; **it is not a claim that every command has been physically actuated**. Mechanical and reboot controls have been tested against a simulated peer only. Physical BLE writes verified so far are same-value notification preferences (including DP112 and DP113) with six-byte acknowledgements and correct readbacks.

**Real-device read results:** S7 firmware `3.0.30` returned 24 IDs in the normal BLE state query: `1, 7, 8, 12, 15, 22, 109, 110, 112–125 (except 116 is a numeric counter, not a notification switch), 146, 152`. All 24 transmitted BLE type tags matched the bundled cloud ThingModel. `refresh()` decodes the returned data into the same `DeviceSnapshot` object as LAN/cloud. The absent fields remain absent; no artificial values are inserted.

**Cloud-vs-BLE data coverage:** the same bound S7's authenticated mobile-device record currently contains **40 cached DP IDs**; the physical full-state BLE query returned **24 of those 40**. The 16 present only in the cloud-cached state were `10, 14, 19, 20, 31, 101, 102, 103, 104, 105, 106, 107, 108, 111, 126, 150`. This is a snapshot of the current device state, not proof that every unreported DP is permanently unavailable through every BLE command.

**Direct-query limitation (not a BLE control limitation):** targeted `0x0003` requests for DP101–106, 31, 108 and 111 individually produced no BLE report; other grouped requests for unreported properties also timed out. This limits **Python's current direct-read operation**, not the corresponding commands' availability over BLE. Python's read-modify-write helpers (`set_status_light()`, `set_buzzer()`, `set_clean_delay()`, `update_dustbin_settings()`, `set_key_lock()`) require a current packed-settings payload and fail if it cannot be read; they do not overwrite unknown fields. Complete-setting writes (`set_system_settings(settings)`, `set_dustbin_settings(settings)`, `set_key_settings(settings)`) have encoded BLE support but are not physically verified. The Android app draws these settings from the SDK's device-state map and listener events, rather than sending those direct queries.

Cloud-only history, pet profiles, account management, and server-side records are separate `PopurAccount` operations, not data exposed by the BLE datapoint protocol. Bluetooth still cannot connect while the Wi-Fi/cloud-connected S7 stops advertising its `FD50` interface.

## Implemented

- Tuya P4 service `FD50`, characteristic `00000001-0000-1001-8001-00805F9B07D0` for writes and `00000002-0000-1001-8001-00805F9B07D0` for notifications
- Actual APK **transport fragment version 2** (separate from application protocol v4), support for Android's 20-byte framing and Bleak's negotiated MTU
- AES-128-CBC, CRC16, MD5 key derivation, in-order fragment reassembly, real-S7 existing-bound handshake, standard P4 datapoint read/write/report paths; CRC-valid nonzero encrypted-frame padding is accepted as in Android `Ret.parse()`
- Official 46-byte basic PAIR payload and conditional beacon/new-security fields; 16-byte ordinary or 20-character packed UUID; separate wire-frame and datapoint sequences
- Android four-byte and **S7-tested six-byte** DP-write acknowledgements, ordered enum/schema conversion, RAW hexadecimal datapoints, and report acknowledgements. The APK's **v4 malformed-report negative ACK** is implemented and unit-tested.
- **APK-derived selective datapoint queries:** `read_dps({112, 113})` sends ID bytes `70 71` in BLE command `0x0003`, instead of querying everything and filtering. An empty payload still queries all DPs; invalid IDs are rejected before I/O. Verified against the physical S7.
- Characteristic writes with response where supported, falling back to no-response where that is the only advertised GATT property

## Why an already-bound S7 may not appear while Wi-Fi/cloud is online

**Observed on the user's already-paired S7 (2026-12-01, read-only):** the authenticated mobile API reports `cloudOnline=True`, firmware `3.0.30`, firmware key `keyukmh93ew3retr`, and communication-mode entries `0=LAN`, `1=MQTT`, `3=BLE` (mode IDs confirmed by the APK's compiled `CommunicationEnum`). Product metadata reports `bluetooth_capability="000120"`, `bluetooth_support_lan="0"`, and `bt_scy_channel={"enable":1,"version":"1.0"}`. The latter fields' precise bit semantics have not been reversed, so their names alone do **not** establish advertising behavior.

The S7 accepted a LAN TCP connection on `192.168.1.167:6668`. On the Pi 5, a **raw unfiltered 23-second Bleak scan while it was cloud-connected** found 53 BLE radios but no Tuya `0x07D0` manufacturer advertisements. The Pi did detect the unrelated S7 internal `LB24KCTRL` control-board radio at −91 dBm.

**Controlled offline test (same date):** After arming a router-local 110-second automatic rollback, a per-client MAC deny was installed only for the S7's known `wl0` Wi-Fi station and that station was deauthenticated. At approximately 49 seconds from BLE capture start the Pi began receiving **continuous `TUYA_`** advertisements with manufacturer `0x07D0`, `FD50` service data, RSSI approximately −69 to −76 dBm, and a Bluetooth address matching the S7's Wi-Fi MAC. The SDK's MD5/AES-CBC advertisement decryptor recovered a 16-character device UUID matching the account's actual saved UUID. Bleak completed a real GATT connection and enumerated `FD50` plus characteristics `00000001` (write), `00000002` (notify), and `00000003` (read). The rollback executed automatically, router MAC filtering returned to its original disabled state, and the S7's LAN TCP/ICMP connectivity was verified restored. A fresh **13-second BLE scan after recovery** again saw **zero S7 Tuya advertisements** among 45 radios. This gives a reproducible **online → no advertising, offline → FD50 advertising and successful GATT, online → no advertising** transition on the actual S7. **No device datapoints were changed.**

**Live encrypted handshake and datapoint test (same date):** A later controlled outage verified the exact installed S7's P4 protocol. Its `0x0000` device-info reply arrived in nine BLE fragments as a 161-byte envelope with security flag `14`; decrypting using MD5(local key + existing secret key) yielded a CRC-valid 121-byte response with **nonzero unused decrypted block padding**, which the APK's `Ret.parse()` accepts. Rejecting that tail had been a Python implementation bug. The device then accepted the `0x0001` existing-bound PAIR, returned session-flag-`15` replies, reported 24 datapoints after `0x0003`, and accepted an `0x0027` write of DP112 back to its **current** Boolean value. Its actual reply was a **six-byte** write acknowledgement; another read and a fresh authenticated reconnection both confirmed the original value was unchanged. The optimized Bleak scanner found the bound device within approximately two seconds when it was already advertising. MAC filtering was restored immediately after testing and the device's LAN TCP and ICMP were confirmed healthy.

**Additional live validation (same date):** The APK's `qbdbdbd.queryDps()` constructs command `0x0003` from one byte per requested DP ID; the Python transport now follows that path. On the actual S7, queries for `{112}`, `{112, 113}`, `{7, 8, 12, 15}`, and `{146, 152}` each returned **exactly the requested IDs** (0.63 s, 0.68 s, 1.07 s, 0.98 s respectively). A direct `BleakClient` connection using the known BLE MAC and explicit `new_security=True` also authenticated. In that session, the S7 acknowledged a **single multi-DP write of unchanged notification preferences DP112 and DP113** with its six-byte response, preserved both settings on readback, then accepted a second sequential same-value write to DP112 and preserved it on readback. This validates multiple BLE datapoints per encrypted write and the independent incrementing DP transaction SN. One earlier raw-MAC attempt returned ATT error 14 before authentication; a later attempt succeeded without changing the wire protocol, so the origin of that transient GATT error remains unconfirmed. Router isolation was limited to this S7 and restored with a timed rollback; after an additional brief reconnection period its LAN control port resumed responding. No motor command, provisioning, unbinding, factory reset or intentional preference changes were performed.

**Binary-derived explanation:** the installed `3.0.30` networking image is still unavailable. Two **different** real, disassembled Tuya RTL8721CS/DN comparison binaries (near-platform TuyaOS 3.8.38 and newer same-firmware-key general firmware `3.0.57`) have executable BLE monitor branches with messages `cloud connected, stop adv!` and `cloud disconnected, start adv!`. In the same-key newer binary, the `wifi.net.stat` callback runs a branch that resumes BLE advertising on Wi-Fi disconnection (verified via ARM Thumb machine-code audit, not just string searching). Tuya's combo-device documentation also describes Bluetooth control when Wi-Fi/cloud is unavailable. The **real S7 test now confirms** that the installed `3.0.30` firmware advertises phone-facing BLE after Wi-Fi loss. The exact advertising-state transitions are still best documented by the comparator binaries rather than a dump of the installed firmware. Do not claim that S7 BLE can be forced active concurrently with LAN.

**Consequences:** The S7's Tuya BLE fallback now works **end to end** for authenticated data reads and same-value configuration writes when it is offline from Wi-Fi. A normal Wi-Fi-connected S7 does not advertise its Tuya BLE service, so a Python client cannot force a simultaneous BLE session using scanning alone. Live testing does not establish support for every possible command or firmware/security variant. Do not repeatedly interrupt the device's network access without a reliable, limited-duration restoration mechanism. The separate `LB24KCTRL` radio is not the Tuya control interface.

Evidence: `Popur Android 2.1.0` APK's `CommunicationEnum`, `qpqqdbp`, `pdbpbdq`; direct read-only `thing.m.device.meta.get` and `m.life.my.group.device.list` responses; Pi 5 BlueZ/Bleak raw advertisements; independent ARM Thumb analysis in `/home/pi5/popur_s7_reverse_engineering/REPORT.md` and `ble_offline_advertising_audit.py` against two comparator binaries. Official Tuya references: [combo firmware v3.0.30](https://developer.tuya.com/en/docs/mcu-standard-protocol/version_history?id=Keso963kpkr9o), [combo control priorities](https://developer.tuya.com/en/docs/iot-device-dev/tuyaos-package-networking-wifible?id=Kbfxri1h48k7f).

## Limitations

This is the **P4** implementation, not Tuya's distinct P2 (`1910/2B11/2B10`) protocol. Initial activation, Wi-Fi provisioning, unbinding, factory reset, and BLE-only first-time setup are deliberately excluded. Device-info must report an already-bound device before `PAIR` is sent.

The official APK has additional **server-assisted certificate authentication** for devices with **both** relevant flags set (`0x02` and `0x08`). This offline transport does not implement that cloud-assisted challenge sequence and raises a clear handshake error in that case. Additional v4.8 structured datapoint capabilities have not been verified on S7 hardware.

The automated tests use APK-derived encodings and a simulated peer, including **synthetic**, non-private advertising fixtures and high-level `PopurClient` command tests against the full 56-property S7 ThingModel. Separate live, authenticated verification against the real S7 succeeded for device-info decryption, bound pairing, session-key exchanges, 24-datapoint state reports, report acknowledgements, a six-byte acknowledged no-op write of DP112, readback, disconnect and reconnection. **Unverified:** motor/actuator commands (deliberately not tested), certificate-server authentication, level-1 security, P2 hardware, unbinding, initial provisioning, and non-default negotiated ATT MTUs on this Pi's BlueZ adapter. No actual device secret, UUID or captured encrypted packet should be committed to public fixtures.

Reverse engineering references: the compiled 2.1.0 APK classes `qqbdppb`, `bpbqbqp`, `qbdbdbd`, `ddbpdpq`, `DpsSendRep`; the generic firmware-side [Tuya BLE SDK](https://github.com/hjytry/tuya-ble-sdk) is a secondary reference, not a substitute for the compiled app.
