"""Experimental already-bound Tuya BLE v4 datapoint transport.

Tuya FD50 wire protocol, physically verified on the bound S7 in Wi-Fi fallback.
Internal LB24KCTRL <-> LB24KPWRB radio is NOT the Tuya GATT interface.
No cloud calls, Wi-Fi configuration, activation, unbinding, or resets.
"""

from __future__ import annotations

import asyncio
import secrets
import struct
from collections.abc import Callable, Collection, Mapping, Sequence
from typing import Any

from .ble_discovery import find_bound_tuya_ble, scan_tuya_p4
from .ble_protocol import (
    DEFAULT_FRAGMENT_SIZE,
    DEVICE_INFO,
    DP_REPORT,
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
    decode_dp_write_ack,
    decode_frame,
    decode_report,
    dp_write_payload,
    encode_device_uuid,
    encode_frame,
    fragment,
    login_key,
    new_login_key,
    new_session_key,
    session_key,
)
from .ble_schema import ble_types_from_schema
from .exceptions import HandshakeError, TransportDependencyMissing, TransportError
from .sdk.schema import SchemaBean
from .transport import PopurTransport


async def discover_tuya_ble(timeout: float = 10.0) -> list[tuple[str, str]]:
    """Scan using Bleak for candidate Tuya peripherals; never connects or activates.

    Addresses are MACs on BlueZ/Windows and CoreBluetooth identifiers on macOS.
    This is not S7-specific identification: other Tuya products can match.
    """
    if timeout <= 0:
        raise ValueError("BLE scan timeout must be positive")
    return sorted((adv.address, adv.name) for adv, _ in await scan_tuya_p4(timeout))


def _default_gatt_client(address: Any, timeout: float) -> Any:
    try:
        from bleak import BleakClient
    except ImportError as exc:
        raise TransportDependencyMissing(
            "Bluetooth transport requires optional pypopur[bluetooth] dependency"
        ) from exc
    return BleakClient(address, timeout=timeout)


class BleTuyaTransport(PopurTransport):
    """V4 BLE transport for an already-bound Tuya device.

    address: optional BLE address or CoreBluetooth device UUID; None scans by identity.
    local_key: existing, user-owned 16-character Tuya local key.
    device_uuid: Tuya UUID (ordinary ASCII or 20-character encoded format).
    device_id: cloud identity of the already-bound device, up to 22 bytes.
    They are different identifiers used in the authenticated PAIR request.
    An unbound device is NEVER paired or activated by this implementation.
    Explicit dp_types are required to write; enum_ranges must be the exact
    ordered range from the product's ThingClips device schema (not a guess).
    """

    def __init__(
        self,
        address: str | None,
        local_key: str,
        *,
        device_uuid: str,
        device_id: str,
        device_mac: str | None = None,
        scan_timeout: float = 15.0,
        dp_types: Mapping[int, DpType] | None = None,
        enum_ranges: Mapping[int, Sequence[str]] | None = None,
        product_schema: Mapping[str, SchemaBean] | None = None,
        beacon_key: bytes | None = None,
        secret_key: str | None = None,
        new_security: bool | None = None,
        timeout: float = 7.0,
        fragment_size: int = DEFAULT_FRAGMENT_SIZE,
        gatt_factory: Callable[[Any, float], Any] = _default_gatt_client,
    ) -> None:
        if address is not None and not address:
            raise ValueError("BLE address must not be empty")
        if scan_timeout <= 0:
            raise ValueError("BLE scan timeout must be positive")
        login_key(local_key)
        try:
            uuid_bytes = encode_device_uuid(device_uuid)
        except BleProtocolError as exc:
            raise ValueError(str(exc)) from exc
        if not device_id or len(device_id) > 22 or not device_id.isascii():
            raise ValueError("bound BLE cloud device ID must be 1–22 ASCII characters")
        if beacon_key is not None and len(beacon_key) != 16:
            raise ValueError("Tuya BLE beacon key must be exactly 16 bytes")
        if new_security:
            if secret_key is None:
                raise ValueError("new-security BLE requires the device's existing secret key")
            new_login_key(local_key, secret_key)
        if timeout <= 0 or not 5 <= fragment_size <= 247:
            raise ValueError("invalid BLE timeout or fragment size")
        self.address = address
        self._scan_uuid = device_uuid
        self._scan_mac = device_mac
        self._scan_timeout = scan_timeout
        self._last_discovered_address: str | None = None
        self._local_key = local_key
        self._device_uuid = uuid_bytes
        self._device_id = device_id
        self._beacon_key = beacon_key
        self._secret_key = secret_key
        self._requested_new_security = new_security
        self._new_security = bool(new_security)
        self._login_key = (
            new_login_key(local_key, secret_key)
            if new_security and secret_key is not None
            else login_key(local_key)
        )
        self._login_flag = FLAG_NEW_LOGIN if new_security else FLAG_LOGIN
        self._session_flag = FLAG_NEW_SESSION if new_security else FLAG_SESSION
        if product_schema is not None:
            if dp_types is not None or enum_ranges is not None:
                raise ValueError("provide product_schema OR dp_types/enum_ranges, not both")
            dp_types, enum_ranges = ble_types_from_schema(product_schema)
        self._dp_types = dict(dp_types or {})
        self._enum_ranges = {
            int(dp_id): tuple(values) for dp_id, values in (enum_ranges or {}).items()
        }
        for dp_id, choices in self._enum_ranges.items():
            if (
                self._dp_types.get(dp_id) != DpType.ENUM
                or not 1 <= len(choices) <= 256
                or not all(isinstance(x, str) and x for x in choices)
                or len(set(choices)) != len(choices)
            ):
                raise ValueError("BLE enum range must be an ordered, unique product-schema enum")
        self._timeout = timeout
        self._fragment_size = fragment_size
        self._requested_fragment_size = fragment_size
        self._write_with_response = True
        self._gatt_factory = gatt_factory
        self._gatt: Any = None
        self._connected = False
        self._session_key: bytes | None = None
        self._assembler = FragmentAssembler()
        self._sequence = 0
        self._dp_sequence = 0
        self._requests: dict[int, asyncio.Future[BleFrame]] = {}
        self._dps: dict[int, BleDatapoint] = {}
        self._dp_event = asyncio.Event()
        self._io_lock = asyncio.Lock()
        self._send_lock = asyncio.Lock()
        self.last_protocol_error: BleProtocolError | None = None

    @property
    def connected(self) -> bool:
        return (
            self._connected
            and self._gatt is not None
            and bool(getattr(self._gatt, "is_connected", True))
        )

    async def connect(self) -> None:
        async with self._io_lock:
            if self.connected:
                return
            if self._gatt is not None:
                await self._disconnect()
            self._fragment_size = self._requested_fragment_size
            self._session_key = None
            self._assembler.reset()
            self.last_protocol_error = None
            target: Any = self.address
            if target is None:
                match = await find_bound_tuya_ble(
                    self._scan_uuid,
                    device_mac=self._scan_mac,
                    timeout=self._scan_timeout,
                )
                if match is None:
                    raise TransportError(
                        "No advertising bound Tuya P4 device matched this UUID/MAC"
                    )
                record, target = match
                self._last_discovered_address = record.address
                if self._requested_new_security is None:
                    # Controller-level security: 512 means upgraded security,
                    # and 1024 together with 512 selects security level 2.
                    level = (
                        2 if record.flags & 0x600 == 0x600 else (1 if record.flags & 0x200 else 0)
                    )
                    if level == 1:
                        raise HandshakeError(
                            "BLE security level 1 (flags 11/12) is not implemented"
                        )
                    if level == 2 and self._secret_key is None:
                        raise HandshakeError(
                            "BLE device requires new-security credentials; pass existing secret_key"
                        )
                    self._new_security = level == 2
                    self._login_key = (
                        new_login_key(self._local_key, self._secret_key)
                        if self._new_security and self._secret_key is not None
                        else login_key(self._local_key)
                    )
                    self._login_flag = FLAG_NEW_LOGIN if self._new_security else FLAG_LOGIN
                    self._session_flag = FLAG_NEW_SESSION if self._new_security else FLAG_SESSION
            client = self._gatt_factory(target, self._timeout)
            self._gatt = client
            try:
                await client.connect()
                # Bleak exposes the negotiated ATT MTU on supported backends.
                if self._fragment_size == DEFAULT_FRAGMENT_SIZE:
                    mtu = getattr(client, "mtu_size", 23)
                    if isinstance(mtu, int) and mtu > 23:
                        self._fragment_size = min(244, mtu - 3)
                services = client.services
                if not any(str(service.uuid).lower() == TUYA_BLE_SERVICE for service in services):
                    raise TransportError("BLE peripheral does not expose Tuya FD50")
                write_char = services.get_characteristic(TUYA_BLE_WRITE)
                if write_char is None or services.get_characteristic(TUYA_BLE_NOTIFY) is None:
                    raise TransportError("BLE peripheral lacks Tuya v4 GATT characteristics")
                properties = getattr(write_char, "properties", ())
                if properties:
                    if "write" in properties:
                        self._write_with_response = True
                    elif "write-without-response" in properties:
                        self._write_with_response = False
                    else:
                        raise TransportError("BLE characteristic cannot be written")
                await client.start_notify(TUYA_BLE_NOTIFY, self._on_notification)
                # v4 dev_info payload MUST be two bytes: firmware disconnects otherwise.
                info = (
                    await self._request(
                        DEVICE_INFO, struct.pack(">H", self._fragment_size), login=True
                    )
                ).payload
                if len(info) < 12 or info[2] != 4:
                    raise HandshakeError("device did not return Tuya BLE v4 information")
                if info[5] != 1:
                    raise HandshakeError(
                        "BLE device is unbound; refusing to initiate device activation"
                    )
                # The app uses the server-assisted certificate exchange only
                # when both flags are set in an already-bound connection.
                if info[4] & 0x0A == 0x0A:
                    raise HandshakeError("device requires server-assisted BLE authentication")
                if info[4] & 0x10 and self._beacon_key is None:
                    raise HandshakeError("device requires its existing BLE beacon key")
                self._session_key = (
                    new_session_key(self._local_key, self._secret_key, info[6:12])
                    if self._new_security and self._secret_key is not None
                    else session_key(self._local_key, info[6:12])
                )
                # Mirror the actual already-bound P4 PAIR payload. The extra
                # beacon-length and app flag bytes were missing in the draft.
                pair_data = (
                    self._device_uuid
                    + self._local_key[:6].encode("ascii")
                    + self._device_id.encode("ascii").ljust(22, b"\0")
                    + (bytes([16]) + self._beacon_key if self._beacon_key else b"\0")
                    + b"\x01"
                )
                if self._new_security and self._secret_key is not None:
                    pair_data += self._local_key.encode("ascii") + self._secret_key.encode("ascii")
                    pair_data += b"\0" * 4
                if info[3] >= 8:
                    # For 4.8+, no structured-DP request and no mesh node ID.
                    pair_data += b"\0\0\0"
                pair = await self._request(PAIR, pair_data)
                if len(pair.payload) != 1 or pair.payload[0] not in (0, 2):
                    raise HandshakeError("already-bound BLE session not acknowledged")
                self._dp_sequence = 0
                self._connected = True
            except BaseException:
                await self._disconnect()
                raise

    async def close(self) -> None:
        async with self._io_lock:
            await self._disconnect()

    async def _disconnect(self) -> None:
        client, self._gatt = self._gatt, None
        self._connected = False
        self._session_key = None
        self._dp_sequence = 0
        self._assembler.reset()
        self._dps.clear()
        self._dp_event.clear()
        for waiter in self._requests.values():
            if not waiter.done():
                waiter.cancel()
        self._requests.clear()
        if client is not None:
            try:
                await client.stop_notify(TUYA_BLE_NOTIFY)
            except Exception:
                pass
            try:
                await client.disconnect()
            except Exception:
                pass

    def _next_sequence(self) -> int:
        self._sequence = self._sequence % 0xFFFFFFFF + 1
        return self._sequence

    def _next_dp_sequence(self) -> int:
        self._dp_sequence = self._dp_sequence % 0xFFFFFFFF + 1
        return self._dp_sequence

    async def _write_frame(
        self,
        sequence: int,
        command: int,
        payload: bytes,
        *,
        acknowledgement: int = 0,
        login: bool = False,
    ) -> None:
        if self._gatt is None:
            raise TransportError("BLE GATT is disconnected")
        key = self._login_key if login else self._session_key
        if key is None:
            raise HandshakeError("BLE session key unavailable")
        frame = encode_frame(
            BleFrame(sequence, acknowledgement, command, payload),
            key,
            flag=self._login_flag if login else self._session_flag,
            iv=secrets.token_bytes(16),
        )
        for packet in fragment(frame, mtu=self._fragment_size):
            # Tuya's normal XRequest uses characteristic writes *with* response.
            await self._gatt.write_gatt_char(
                TUYA_BLE_WRITE, packet, response=self._write_with_response
            )

    async def _send(
        self,
        command: int,
        payload: bytes,
        *,
        acknowledgement: int = 0,
    ) -> int:
        async with self._send_lock:
            sequence = self._next_sequence()
            await self._write_frame(sequence, command, payload, acknowledgement=acknowledgement)
            return sequence

    async def _request(
        self, command: int, payload: bytes | Callable[[int], bytes], *, login: bool = False
    ) -> BleFrame:
        async with self._send_lock:
            seq = self._next_sequence()
            waiter: asyncio.Future[BleFrame] = asyncio.get_running_loop().create_future()
            self._requests[seq] = waiter
            try:
                payload_bytes = payload(seq) if callable(payload) else payload
                await self._write_frame(seq, command, payload_bytes, login=login)
            except BaseException:
                self._requests.pop(seq, None)
                raise
        try:
            response = await asyncio.wait_for(waiter, self._timeout)
            if response.command != command:
                raise BleProtocolError("BLE reply command does not match request")
            return response
        finally:
            self._requests.pop(seq, None)

    def _on_notification(self, _sender: Any, data: bytearray) -> None:
        try:
            complete = self._assembler.feed(bytes(data))
            if complete is None:
                return
            flag = complete[0]
            key = (
                self._login_key
                if flag == self._login_flag
                else self._session_key
                if flag == self._session_flag
                else None
            )
            if key is None:
                raise BleProtocolError("unsupported BLE encryption mode")
            frame = decode_frame(complete, key, expected_flag=flag)
            if frame.command in (DP_REPORT, DP_REPORT_V4, DP_REPORT_WITH_TIME_V4):
                try:
                    decoded_dps = decode_report(frame)
                except BleProtocolError:
                    # The compiled P4 qbdbdbd.dealWithResponse() explicitly
                    # acknowledges malformed 0x8006/0x8007 reports with
                    # version/SN/type/flag all zero and status 1.
                    if frame.command in (DP_REPORT_V4, DP_REPORT_WITH_TIME_V4):
                        self._queue_report_ack(frame, b"\0" * 7 + b"\x01")
                    raise
                for dp in decoded_dps:
                    self._dps[dp.dp_id] = dp
                self._dp_event.set()
                if frame.command == DP_REPORT:
                    self._queue_report_ack(frame, b"")
                elif not (frame.payload[5] & 0x80):
                    # Android replayDpsReportAck(): report header and success 0.
                    self._queue_report_ack(frame, frame.payload[:7] + b"\0")
            if frame.acknowledgement:
                waiting = self._requests.get(frame.acknowledgement)
                if waiting is not None and not waiting.done():
                    waiting.set_result(frame)
        except BleProtocolError as exc:
            self.last_protocol_error = exc
            self._dp_event.set()
            for waiter in self._requests.values():
                if not waiter.done():
                    waiter.set_exception(exc)

    def _queue_report_ack(self, frame: BleFrame, payload: bytes) -> None:
        asyncio.get_running_loop().create_task(
            self._send(frame.command, payload, acknowledgement=frame.sequence)
        ).add_done_callback(self._observe_ack)

    @staticmethod
    def _observe_ack(task: asyncio.Task[int]) -> None:
        try:
            task.result()
        except Exception:
            pass

    async def read_dps(self, ids: Collection[int] | None = None) -> Mapping[int, Any]:
        # Compiled P4 qbdbdbd.queryDps sends one byte per requested DP ID.
        # An empty payload requests all DPs. Validate before any radio I/O.
        if ids is None:
            query_ids: tuple[int, ...] | None = None
            query_payload = b""
        else:
            if any(type(dp_id) is not int or not 1 <= dp_id <= 255 for dp_id in ids):
                raise BleProtocolError("BLE query DP IDs must be integers from 1 to 255")
            query_ids = tuple(sorted(set(ids)))
            if not query_ids:
                return {}
            query_payload = bytes(query_ids)
        await self.connect()
        async with self._io_lock:
            self._dps.clear()  # never treat a stale report as the current query response
            self._dp_event.clear()
            self.last_protocol_error = None
            # The P4 SDK sends the exact requested DP IDs in command 3.
            # An empty payload requests all DPs. Reports are asynchronous.
            await self._send(STATE_QUERY, query_payload)
            try:
                await asyncio.wait_for(self._dp_event.wait(), self._timeout)
            except TimeoutError as exc:
                raise TransportError("no BLE datapoint reports after query") from exc
            if self.last_protocol_error is not None:
                raise self.last_protocol_error
            # A single state query may elicit multiple uncounted reports.
            # Allow an additional short burst; completeness is not guaranteed.
            await asyncio.sleep(0.15)
            if self.last_protocol_error is not None:
                raise self.last_protocol_error
            snapshot: dict[int, Any] = {}
            for dp_id, dp in self._dps.items():
                value = dp.value
                if dp.dp_type == DpType.RAW:
                    value = dp.data.hex()  # Android's HexUtil uses lowercase hex
                elif dp.dp_type == DpType.ENUM and dp_id in self._enum_ranges:
                    choices = self._enum_ranges[dp_id]
                    if not 0 <= value < len(choices):
                        raise BleProtocolError(f"DP{dp_id}: enum index outside device schema")
                    value = choices[value]
                snapshot[dp_id] = value
            if ids is not None:
                wanted = set(ids)
                snapshot = {dp_id: value for dp_id, value in snapshot.items() if dp_id in wanted}
            return snapshot

    async def write_dps(self, values: Mapping[int, Any]) -> None:
        if not values:
            return
        dps: list[BleDatapoint] = []
        for dp_id, value in values.items():
            dp_type = self._dp_types.get(dp_id)
            if dp_type is None:
                raise BleProtocolError(f"DP{dp_id}: exact BLE type not provided, refusing to guess")
            if isinstance(value, BleDatapoint):
                if value.dp_id != dp_id or value.dp_type != dp_type:
                    raise BleProtocolError("BLE datapoint identity/type mismatch")
                dps.append(value)
            else:
                if dp_type == DpType.ENUM and isinstance(value, str):
                    choices = self._enum_ranges.get(dp_id)
                    if not choices or value not in choices:
                        raise BleProtocolError(
                            f"DP{dp_id}: enum string absent from supplied product schema"
                        )
                    value = choices.index(value)
                dps.append(BleDatapoint.from_value(dp_id, dp_type, value))
        await self.connect()
        async with self._io_lock:
            # The DP transaction counter is separate from the BLE frame SN.
            dp_seq = self._next_dp_sequence()
            response = await self._request(DP_WRITE, dp_write_payload(dp_seq, dps))
            try:
                decode_dp_write_ack(response.payload, dp_seq)
            except BleProtocolError as exc:
                raise TransportError("BLE datapoint write was rejected") from exc
