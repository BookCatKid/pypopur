"""Experimental already-bound Tuya BLE v4 datapoint transport.

Implements firmware SDK's FD50 wire protocol, not yet demonstrated on the S7.
Internal LB24KCTRL <-> LB24KPWRB radio is NOT the Tuya GATT interface.
No cloud calls, Wi-Fi configuration, activation, unbinding, or resets.
"""

from __future__ import annotations

import asyncio
import secrets
import struct
from collections.abc import Callable, Collection, Mapping, Sequence
from typing import Any

from .ble_protocol import (
    DEFAULT_FRAGMENT_SIZE,
    DEVICE_INFO,
    DP_REPORT,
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
    decode_frame,
    decode_report,
    dp_write_payload,
    encode_frame,
    fragment,
    login_key,
    session_key,
)
from .ble_schema import ble_types_from_schema
from .exceptions import HandshakeError, TransportDependencyMissing, TransportError
from .sdk.schema import SchemaBean
from .transport import PopurTransport


def _default_gatt_client(address: str, timeout: float) -> Any:
    try:
        from bleak import BleakClient
    except ImportError as exc:
        raise TransportDependencyMissing(
            "Bluetooth transport requires optional pypopur[bluetooth] dependency"
        ) from exc
    return BleakClient(address, timeout=timeout)


class BleTuyaTransport(PopurTransport):
    """V4 BLE transport for an already-bound Tuya device.

    address: BLE address or macOS CoreBluetooth device UUID.
    local_key: existing, user-owned 16-character Tuya local key.
    device_uuid and device_id: 16/22-character identifiers of the already-bound
    device, needed for the firmware's PAIR command to enter BONDING_CONN.
    The 16-character UUID is not the 22-character cloud device ID.
    An unbound device is NEVER paired or activated by this implementation.
    Explicit dp_types are required to write; enum_ranges must be the exact
    ordered range from the product's ThingClips device schema (not a guess).
    """

    def __init__(
        self,
        address: str,
        local_key: str,
        *,
        device_uuid: str,
        device_id: str,
        dp_types: Mapping[int, DpType] | None = None,
        enum_ranges: Mapping[int, Sequence[str]] | None = None,
        product_schema: Mapping[str, SchemaBean] | None = None,
        timeout: float = 7.0,
        fragment_size: int = DEFAULT_FRAGMENT_SIZE,
        gatt_factory: Callable[[str, float], Any] = _default_gatt_client,
    ) -> None:
        if not address:
            raise ValueError("BLE address must not be empty")
        login_key(local_key)
        if (
            len(device_uuid) != 16
            or len(device_id) != 22
            or not device_uuid.isascii()
            or not device_id.isascii()
        ):
            raise ValueError("bound BLE UUID and device ID must be ASCII, 16 and 22 characters")
        if timeout <= 0 or not 5 <= fragment_size <= 247:
            raise ValueError("invalid BLE timeout or fragment size")
        self.address = address
        self._local_key = local_key
        self._device_uuid = device_uuid
        self._device_id = device_id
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
        self._gatt_factory = gatt_factory
        self._gatt: Any = None
        self._connected = False
        self._session_key: bytes | None = None
        self._assembler = FragmentAssembler()
        self._sequence = 0
        self._requests: dict[int, asyncio.Future[BleFrame]] = {}
        self._dps: dict[int, BleDatapoint] = {}
        self._dp_event = asyncio.Event()
        self._io_lock = asyncio.Lock()
        self._send_lock = asyncio.Lock()
        self.last_protocol_error: BleProtocolError | None = None

    @property
    def connected(self) -> bool:
        return self._connected

    async def connect(self) -> None:
        async with self._io_lock:
            if self._connected:
                return
            self._session_key = None
            self._assembler.reset()
            self.last_protocol_error = None
            client = self._gatt_factory(self.address, self._timeout)
            self._gatt = client
            try:
                await client.connect()
                services = client.services
                if not any(str(service.uuid).lower() == TUYA_BLE_SERVICE for service in services):
                    raise TransportError("BLE peripheral does not expose Tuya FD50")
                if (
                    services.get_characteristic(TUYA_BLE_WRITE) is None
                    or services.get_characteristic(TUYA_BLE_NOTIFY) is None
                ):
                    raise TransportError("BLE peripheral lacks Tuya v4 GATT characteristics")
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
                # Android DeviceInfoRep.parseRep: bits 1 and 3 signal
                # advanced BLE certificate/server authentication. Those
                # modes involve SecurityAuth1/2/3, NOT the classic key flow.
                if info[4] & 0x0A:
                    raise HandshakeError(
                        "device requires advanced BLE authentication not implemented here"
                    )
                self._session_key = session_key(self._local_key, info[6:12])
                # Firmware tuya_ble_handle_pair_req only transitions to
                # BONDING_CONN after matching auth_settings.device_id (16-byte
                # UUID). It returns status 2 for an already-bound device.
                pair_data = (
                    self._device_uuid.encode("ascii")
                    + self._local_key[:6].encode("ascii")
                    + self._device_id.encode("ascii")
                )
                pair = await self._request(PAIR, pair_data)
                if len(pair.payload) != 1 or pair.payload[0] != 2:
                    raise HandshakeError("already-bound BLE session not acknowledged")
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
        key = login_key(self._local_key) if login else self._session_key
        if key is None:
            raise HandshakeError("BLE session key unavailable")
        frame = encode_frame(
            BleFrame(sequence, acknowledgement, command, payload),
            key,
            flag=FLAG_LOGIN if login else FLAG_SESSION,
            iv=secrets.token_bytes(16),
        )
        for packet in fragment(frame, mtu=self._fragment_size, sequence=sequence):
            await self._gatt.write_gatt_char(TUYA_BLE_WRITE, packet, response=False)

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
                login_key(self._local_key)
                if flag == FLAG_LOGIN
                else self._session_key
                if flag == FLAG_SESSION
                else None
            )
            if key is None:
                raise BleProtocolError("unsupported BLE encryption mode")
            frame = decode_frame(complete, key, expected_flag=flag)
            if frame.command in (DP_REPORT, DP_REPORT_V4, DP_REPORT_WITH_TIME_V4):
                for dp in decode_report(frame):
                    self._dps[dp.dp_id] = dp
                self._dp_event.set()
                reply = b"" if frame.command == DP_REPORT else frame.payload[:7] + b"\0"
                if frame.command == DP_REPORT or not (frame.payload[5] & 0x80):
                    asyncio.get_running_loop().create_task(
                        self._send(frame.command, reply, acknowledgement=frame.sequence)
                    ).add_done_callback(self._observe_ack)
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

    @staticmethod
    def _observe_ack(task: asyncio.Task[int]) -> None:
        try:
            task.result()
        except Exception:
            pass

    async def read_dps(self, ids: Collection[int] | None = None) -> Mapping[int, Any]:
        await self.connect()
        async with self._io_lock:
            self._dps.clear()  # never treat a stale report as the current query response
            self._dp_event.clear()
            self.last_protocol_error = None
            # Firmware reports 0x8006 asynchronously after 0x0003; it may
            # send no direct response to 0x0003.
            await self._send(STATE_QUERY, b"")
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
            # Build DP write's transaction SN under the same send lock as its
            # BLE frame; unsolicited report ACKs can otherwise advance the SN.
            response = await self._request(DP_WRITE, lambda seq: dp_write_payload(seq, dps))
            if (
                len(response.payload) != 6
                or response.payload[0] != 0
                or int.from_bytes(response.payload[1:5], "big") != response.acknowledgement
                or response.payload[5] != 0
            ):
                raise TransportError("BLE datapoint write was rejected")
