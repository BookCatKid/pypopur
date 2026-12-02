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
from typing import Any

from .ble_protocol import BleProtocolError, DpType
from .sdk.schema import SchemaBean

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
