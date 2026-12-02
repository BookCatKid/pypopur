"""Translate a locally available ThingClips product schema to BLE DP types.

The official Android SDK's DpsParseHelper and bbdbqqd serializes enum
strings as their index in SchemaBean.property's *ordered* JSON range.
Never use EnumSchemaBean.range (a Python set in our SDK reconstruction),
which loses ordering and would send incorrect actuator commands.
No cloud lookups, activation, network traffic, or device access occur here.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from .ble_protocol import BleProtocolError, DpType
from .sdk.schema import SchemaBean

if TYPE_CHECKING:
    from .sdk.thing_model import ThingSmartThingModel

_TYPES = {
    "raw": DpType.RAW,
    "bool": DpType.BOOL,
    "value": DpType.VALUE,
    "string": DpType.STRING,
    "enum": DpType.ENUM,
    "bitmap": DpType.BITMAP,
}


def ble_types_from_schema(
    schema_map: Mapping[str, SchemaBean],
) -> tuple[dict[int, DpType], dict[int, tuple[str, ...]]]:
    """Extract only verified BLE types and ordered enum ranges from SchemaBean.

    Requires a schema already obtained by an authenticated user; this
    function neither retrieves it nor assumes a Popur device has BLE DP
    capability. Malformed/ambiguous schemas fail rather than guess.
    """
    types: dict[int, DpType] = {}
    enum_ranges: dict[int, tuple[str, ...]] = {}
    for key, bean in schema_map.items():
        try:
            dp_id = int(key)
        except (TypeError, ValueError) as exc:
            raise BleProtocolError("BLE schema DP ID must be numeric") from exc
        if not 1 <= dp_id <= 255 or dp_id in types:
            raise BleProtocolError("invalid or duplicate BLE schema DP ID")
        if bean.type == "raw":
            kind = DpType.RAW
        elif bean.type == "obj":
            try:
                prop: Any = json.loads(bean.property or "{}")
            except (TypeError, ValueError) as exc:
                raise BleProtocolError(f"DP{dp_id}: invalid product schema JSON") from exc
            if not isinstance(prop, dict):
                raise BleProtocolError(f"DP{dp_id}: invalid product schema object")
            name = bean.schema_type or prop.get("type")
            if name not in _TYPES or (
                bean.schema_type and prop.get("type") and bean.schema_type != prop.get("type")
            ):
                raise BleProtocolError(f"DP{dp_id}: unsupported or inconsistent schema type")
            kind = _TYPES[name]
            if kind == DpType.ENUM:
                choices = prop.get("range")
                if (
                    not isinstance(choices, list)
                    or not 1 <= len(choices) <= 256
                    or not all(isinstance(x, str) and x for x in choices)
                    or len(set(choices)) != len(choices)
                ):
                    raise BleProtocolError(f"DP{dp_id}: ordered enum range unavailable")
                enum_ranges[dp_id] = tuple(choices)
        else:
            raise BleProtocolError(f"DP{dp_id}: unsupported product schema representation")
        types[dp_id] = kind
    return types, enum_ranges


def ble_types_from_thing_model(
    model: ThingSmartThingModel,
) -> tuple[dict[int, DpType], dict[int, tuple[str, ...]]]:
    """Use the SDK's read-only ThingSmartThingModel as a BLE wire schema.

    `PopurAccount.thing_model(product_id)` returns this model. The caller
    can cache it while online and pass it to `PopurClient.ble` later:
    neither this function nor the BLE transport contacts the cloud.

    Enum `typeSpec.range` order is essential: the APK transmits enum indexes
    and not the string values themselves.
    """
    types: dict[int, DpType] = {}
    enums: dict[int, tuple[str, ...]] = {}
    for service in model.services or ():
        for prop in service.properties or ():
            dp_id = prop.ability_id
            if type(dp_id) is not int or not 1 <= dp_id <= 255 or dp_id in types:
                raise BleProtocolError("invalid or duplicate ThingModel BLE DP ID")
            spec = prop.type_spec
            if not isinstance(spec, Mapping):
                raise BleProtocolError(f"DP{dp_id}: missing ThingModel typeSpec")
            kind_name = spec.get("type")
            kind = _TYPES.get(kind_name) if isinstance(kind_name, str) else None
            if kind is None:
                raise BleProtocolError(f"DP{dp_id}: unsupported ThingModel typeSpec")
            if kind == DpType.ENUM:
                choices = spec.get("range")
                if (
                    not isinstance(choices, list)
                    or not 1 <= len(choices) <= 256
                    or not all(isinstance(x, str) and x for x in choices)
                    or len(set(choices)) != len(choices)
                ):
                    raise BleProtocolError(f"DP{dp_id}: ordered ThingModel enum range unavailable")
                enums[dp_id] = tuple(choices)
            types[dp_id] = kind
    if not types:
        raise BleProtocolError("ThingModel contains no BLE datapoint definitions")
    return types, enums
