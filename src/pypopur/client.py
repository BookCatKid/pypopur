"""High-level async Popur client."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from typing import TYPE_CHECKING, Any, Self

from .ble_protocol import DpType
from .dps import (
    DpId,
    decode_dp102,
    decode_dp104,
    decode_dp105,
    decode_snapshot,
    encode_dp102,
    encode_dp103,
    encode_dp104,
    encode_dp105,
    encode_notification_settings,
    with_key_lock,
)
from .exceptions import ProtocolError
from .local import LocalTuyaTransport
from .models import (
    DeviceSnapshot,
    DustbinSettings,
    KeySettings,
    MachineControl,
    NotificationSettings,
    SifterControl,
    SpecialOperation,
    SystemSettings,
    TimePowerSettings,
)
from .sdk.schema import SchemaBean
from .transport import PopurTransport

if TYPE_CHECKING:
    from .sdk.thing_model import ThingSmartThingModel


class PopurClient:
    """Async client over a pluggable Popur datapoint transport."""

    def __init__(self, transport: PopurTransport) -> None:
        self.transport = transport
        self._connected = False
        self._lifecycle_lock = asyncio.Lock()
        self._mutation_lock = asyncio.Lock()
        self.last_snapshot: DeviceSnapshot | None = None

    @classmethod
    def local(
        cls,
        host: str,
        device_id: str,
        local_key: str,
        *,
        protocol_version: str | None = None,
        timeout: float = 5.0,
    ) -> PopurClient:
        """Create a LAN client using a legitimate user-supplied local key."""

        return cls(
            LocalTuyaTransport(
                host,
                device_id,
                local_key,
                protocol_version=protocol_version,
                timeout=timeout,
            )
        )

    @classmethod
    def ble(
        cls,
        address: str | None,
        local_key: str,
        *,
        device_uuid: str,
        device_id: str,
        device_mac: str | None = None,
        product_id: str | None = None,
        scan_timeout: float = 15.0,
        dp_types: Mapping[int, DpType] | None = None,
        enum_ranges: Mapping[int, Sequence[str]] | None = None,
        product_schema: Mapping[str, SchemaBean] | None = None,
        thing_model: ThingSmartThingModel | None = None,
        beacon_key: bytes | None = None,
        secret_key: str | None = None,
        new_security: bool | None = None,
        timeout: float = 7.0,
    ) -> PopurClient:
        """Tuya BLE-v4 transport for an already-bound device.

        Verified on a real S7 running 3.0.30 in Wi-Fi-offline fallback,
        including encrypted auth, datapoint read, no-op write, and reconnect.
        The separate board-to-board radio is not this GATT interface.
        With no explicit schema, use the bundled, owner-verified product
        model for S7 63mvaowa9snym978 (56 datapoint definitions). A different
        explicit product_id requires a caller-supplied schema or DP types.
        This constructor performs no I/O, pairing or cloud activation.
        """
        from .ble import BleTuyaTransport
        from .ble_schema import ble_types_from_thing_model
        from .s7_ble_schema import S7_PRODUCT_ID, s7_ble_schema

        if thing_model is not None:
            if product_schema is not None or dp_types is not None or enum_ranges is not None:
                raise ValueError("provide thing_model OR product_schema/DP types, not both")
            if product_id is not None and product_id != thing_model.product_id:
                raise ValueError("thing_model product ID does not match BLE product_id")
            dp_types, enum_ranges = ble_types_from_thing_model(thing_model)

        if (
            product_schema is None
            and dp_types is None
            and enum_ranges is None
            and (product_id is None or product_id == S7_PRODUCT_ID)
        ):
            dp_types, enum_ranges = s7_ble_schema()

        return cls(
            BleTuyaTransport(
                address,
                local_key,
                device_uuid=device_uuid,
                device_id=device_id,
                device_mac=device_mac,
                scan_timeout=scan_timeout,
                dp_types=dp_types,
                enum_ranges=enum_ranges,
                product_schema=product_schema,
                beacon_key=beacon_key,
                secret_key=secret_key,
                new_security=new_security,
                timeout=timeout,
            )
        )

    @classmethod
    def pipeline(
        cls,
        device_id: str,
        *,
        local: Any = None,
        cloud: Any = None,
        **kwargs: Any,
    ) -> PopurClient:
        """Create a client on the app's ``publishDps`` channel router.

        ``local``/``cloud`` are a :class:`LocalTuyaTransport` and a
        ``CloudChannelBackend``-compatible backend; writes route
        LAN-first with the 500 ms watchdog → MQTT/HTTP fallback,
        mirroring the APK's ``publishDpsInPipeline``.
        """

        from .pipeline import PipelineTransport

        return cls(PipelineTransport(device_id, local=local, cloud=cloud, **kwargs))

    @property
    def connected(self) -> bool:
        return self._connected

    async def connect(self) -> None:
        """Connect idempotently; suitable for HA config-entry setup."""

        async with self._lifecycle_lock:
            if self._connected:
                return
            await self.transport.connect()
            self._connected = True

    async def close(self) -> None:
        """Close idempotently; suitable for HA config-entry unload."""

        async with self._lifecycle_lock:
            if not self._connected:
                # Transport close itself is required to be idempotent, and this
                # also cleans up a partially failed backend connect.
                await self.transport.close()
                return
            try:
                await self.transport.close()
            finally:
                self._connected = False

    async def __aenter__(self) -> Self:
        await self.connect()
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
        await self.close()

    async def refresh(self) -> DeviceSnapshot:
        await self.connect()
        snapshot = decode_snapshot(await self.transport.read_dps())
        self.last_snapshot = snapshot
        return snapshot

    async def read_dps(self, ids: set[int] | None = None) -> Mapping[int, Any]:
        await self.connect()
        return await self.transport.read_dps(ids)

    async def write_dps(self, values: Mapping[int, Any]) -> None:
        await self.connect()
        await self.transport.write_dps(values)

    async def set_cleaning(self, running: bool) -> None:
        await self.write_dps({int(DpId.CLEAN_CONTROL): bool(running)})

    async def start_cleaning(self) -> None:
        await self.set_cleaning(True)

    async def continue_cleaning(self) -> None:
        await self.set_cleaning(True)

    async def pause_cleaning(self) -> None:
        await self.set_cleaning(False)

    async def start_self_check(self) -> None:
        await self.write_dps({int(DpId.SELF_CHECK_CONTROL): True})

    async def stop_self_check(self) -> None:
        await self.write_dps({int(DpId.SELF_CHECK_CONTROL): False})

    async def set_machine_control(self, command: MachineControl | str) -> None:
        await self.write_dps({int(DpId.MACHINE_CONTROL): MachineControl(command).value})

    async def set_power(self, enabled: bool) -> None:
        await self.set_machine_control(
            MachineControl.POWER_ON if enabled else MachineControl.POWER_OFF
        )

    async def reboot(self) -> None:
        await self.set_machine_control(MachineControl.REBOOT)

    async def control_sifter(self, command: SifterControl | str) -> None:
        await self.write_dps({int(DpId.SIFTER_CONTROL): SifterControl(command).value})

    async def open_sifter(self) -> None:
        await self.control_sifter(SifterControl.OPEN)

    async def close_sifter(self) -> None:
        await self.control_sifter(SifterControl.CLOSE)

    async def start_scoop(self) -> None:
        await self.control_sifter(SifterControl.START_SCOOP)

    async def pause_scoop(self) -> None:
        await self.control_sifter(SifterControl.PAUSE_SCOOP)

    async def set_dustbin_open(self, opened: bool) -> None:
        await self.write_dps({int(DpId.TRASH_BIN_CONTROL): bool(opened)})

    async def zero_bin(self) -> None:
        await self.write_dps({int(DpId.SPECIAL_OPERATE): SpecialOperation.ZERO_BIN.value})

    async def recalibrate_spin_sensor(self) -> None:
        await self.write_dps(
            {int(DpId.SPECIAL_OPERATE): (SpecialOperation.RECALIBRATE_SPIN_SENSOR.value)}
        )

    async def recalibrate_scale(self) -> None:
        await self.write_dps({int(DpId.SCALE_RECALIBRATE): True})

    async def set_system_settings(self, settings: SystemSettings) -> None:
        """Write a complete DP102 model.

        Callers performing a partial update should prefer ``update_system_settings`` or one of
        the targeted setters so the fresh read and write are serialized as one transaction.
        """

        await self.write_dps({int(DpId.SYSTEM_SETTINGS): encode_dp102(settings)})

    async def _mutate_system_settings(
        self, mutate: Callable[[SystemSettings], SystemSettings]
    ) -> SystemSettings:
        async with self._mutation_lock:
            values = await self.read_dps({int(DpId.SYSTEM_SETTINGS)})
            current = decode_dp102(values.get(int(DpId.SYSTEM_SETTINGS)))
            if current is None:
                raise ProtocolError(
                    "DP102 is unavailable; refusing to overwrite unknown system settings"
                )
            updated = mutate(current)
            await self.write_dps({int(DpId.SYSTEM_SETTINGS): encode_dp102(updated)})
            return updated

    async def update_system_settings(self, **changes: Any) -> SystemSettings:
        return await self._mutate_system_settings(lambda current: replace(current, **changes))

    async def set_status_light(self, enabled: bool) -> SystemSettings:
        return await self._mutate_system_settings(
            lambda current: replace(
                current,
                panel=replace(current.panel, status_light_enabled=bool(enabled)),
            )
        )

    async def set_buzzer(self, enabled: bool) -> SystemSettings:
        return await self._mutate_system_settings(
            lambda current: replace(
                current,
                panel=replace(current.panel, buzzer_enabled=bool(enabled)),
            )
        )

    async def set_clean_delay(self, minutes: int) -> SystemSettings:
        minutes = max(1, min(60, int(minutes)))
        return await self._mutate_system_settings(
            lambda current: replace(current, delay_minutes=minutes)
        )

    async def set_radar_sensitivity(self, value: int) -> SystemSettings:
        value = max(1, min(10, int(value)))
        return await self._mutate_system_settings(
            lambda current: replace(
                current,
                active_shield=replace(current.active_shield, sensitivity=value),
            )
        )

    async def set_radar_range(self, value: int) -> SystemSettings:
        value = max(1, min(5, int(value)))
        return await self._mutate_system_settings(
            lambda current: replace(
                current,
                active_shield=replace(current.active_shield, range=value),
            )
        )

    async def set_anti_interference(self, enabled: bool) -> SystemSettings:
        return await self._mutate_system_settings(
            lambda current: replace(
                current,
                active_shield=replace(
                    current.active_shield,
                    anti_interference=bool(enabled),
                ),
            )
        )

    async def set_time_power(self, settings: TimePowerSettings) -> None:
        await self.write_dps({int(DpId.TIME_POWER_ON_OFF): encode_dp103(settings)})

    async def set_dustbin_settings(self, settings: DustbinSettings) -> None:
        await self.write_dps({int(DpId.DUSTBIN_SETTINGS): encode_dp104(settings)})

    async def update_dustbin_settings(self, **changes: Any) -> DustbinSettings:
        async with self._mutation_lock:
            values = await self.read_dps({int(DpId.DUSTBIN_SETTINGS)})
            current = decode_dp104(values.get(int(DpId.DUSTBIN_SETTINGS)))
            if current is None:
                raise ProtocolError(
                    "DP104 is unavailable; refusing to overwrite unknown dustbin settings"
                )
            updated = replace(current, **changes)
            await self.write_dps({int(DpId.DUSTBIN_SETTINGS): encode_dp104(updated)})
            return updated

    async def set_key_settings(self, settings: KeySettings) -> None:
        await self.write_dps({int(DpId.KEY_SETTINGS): encode_dp105(settings)})

    async def set_key_lock(self, key_index: int, locked: bool) -> KeySettings:
        async with self._mutation_lock:
            values = await self.read_dps({int(DpId.KEY_SETTINGS)})
            current = decode_dp105(values.get(int(DpId.KEY_SETTINGS)))
            if current is None:
                raise ProtocolError(
                    "DP105 is unavailable; refusing to overwrite unknown key settings"
                )
            updated = with_key_lock(current, key_index, locked)
            await self.write_dps({int(DpId.KEY_SETTINGS): encode_dp105(updated)})
            return updated

    async def set_all_keys_locked(self, locked: bool) -> KeySettings:
        async with self._mutation_lock:
            values = await self.read_dps({int(DpId.KEY_SETTINGS)})
            current = decode_dp105(values.get(int(DpId.KEY_SETTINGS)))
            if current is None:
                raise ProtocolError(
                    "DP105 is unavailable; refusing to overwrite unknown key settings"
                )
            updated = replace(current, lock_mask=0x0F if locked else 0)
            await self.write_dps({int(DpId.KEY_SETTINGS): encode_dp105(updated)})
            return updated

    async def set_notifications(self, settings: NotificationSettings) -> None:
        await self.write_dps(encode_notification_settings(settings))
