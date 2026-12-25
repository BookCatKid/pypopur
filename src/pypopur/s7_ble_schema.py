"""Offline BLE type and enum metadata for the verified Popur S7 product.

Recovered from the existing owner account using the same read-only
`thing.m.product.thing.model` endpoint as Popur Android 2.1.0.
Product ID and product model version are non-secret. The module includes
no account identifiers, device UUIDs, local/secret keys, or state values.
The model describes 56 available properties, not 56 guaranteed BLE reports.
"""

from __future__ import annotations

from .ble_protocol import DpType

S7_PRODUCT_ID = "63mvaowa9snym978"
S7_PRODUCT_MODEL_VERSION = "1.0.0"

# Wire types supplied directly by this firmware-4 product model.
S7_BLE_TYPES: dict[int, DpType] = {
    1: DpType.BOOL,  # manual_clean
    2: DpType.BOOL,  # empty_cat_litter
    3: DpType.BOOL,  # add_cat_litter
    4: DpType.BOOL,  # auto_clean
    5: DpType.BOOL,  # pause
    6: DpType.VALUE,  # cat_weight
    7: DpType.VALUE,  # excretion_times_day
    8: DpType.VALUE,  # excretion_time_day
    9: DpType.BOOL,  # sleep
    10: DpType.RAW,  # light_do_not_disurb_set
    11: DpType.VALUE,  # sleep_start_time
    12: DpType.VALUE,  # sleep_end_time
    13: DpType.BOOL,  # uv
    14: DpType.RAW,  # clean_plan
    15: DpType.VALUE,  # uv_end_time
    16: DpType.BOOL,  # light
    17: DpType.BOOL,  # deodorization
    18: DpType.VALUE,  # deo_start_time
    19: DpType.VALUE,  # deo_end_time
    20: DpType.RAW,  # toilet_usage_data
    22: DpType.ENUM,  # status
    26: DpType.BOOL,  # factory_reset
    28: DpType.ENUM,  # master_language
    31: DpType.BOOL,  # switch
    32: DpType.BITMAP,  # notification
    51: DpType.STRING,  # todays_report
    57: DpType.VALUE,  # cat_litter_calibration
    101: DpType.RAW,  # run_mode_set
    102: DpType.RAW,  # system_settings
    103: DpType.RAW,  # time_power_on_off
    104: DpType.RAW,  # dustbin_settings
    105: DpType.RAW,  # key_settings
    106: DpType.RAW,  # self_check_status
    107: DpType.ENUM,  # special_operate
    108: DpType.ENUM,  # valve_state
    109: DpType.ENUM,  # work_mode
    110: DpType.BOOL,  # start
    111: DpType.BOOL,  # switch_spray
    112: DpType.BOOL,  # notify_all
    113: DpType.BOOL,  # notify_pet_detected
    114: DpType.BOOL,  # notify_pet_done_business
    115: DpType.BOOL,  # notify_pet_left
    116: DpType.VALUE,  # use_time
    117: DpType.BOOL,  # notify_clean_started
    118: DpType.BOOL,  # notify_clean_paused
    119: DpType.BOOL,  # notify_clean_resumed
    120: DpType.BOOL,  # notify_automatic_clean
    121: DpType.BOOL,  # notify_schedule_clean
    122: DpType.BOOL,  # notify_manual_clean
    123: DpType.BOOL,  # notify_bin_full
    124: DpType.BOOL,  # notify_self_check_done
    125: DpType.BITMAP,  # device_alert
    126: DpType.VALUE,  # err_weight
    146: DpType.VALUE,  # remain_time
    150: DpType.VALUE,  # fault_value
    152: DpType.VALUE,  # times_total
}

# Ordered enum choices: SDK DpsParseHelper writes indexes, not strings.
S7_BLE_ENUM_RANGES: dict[int, tuple[str, ...]] = {
    22: (
        "no_activity",
        "cat_exist",
        "cat_left",
        "cat_done_business",
        "manual_clean_completed",
        "scheduled_clean_completed",
        "auttomatic_clean_completed",
        "bin_ful",
        "Self_check_completed",
        "cleaning_started",
        "cleanning_paused",
        "cleaning_resumed",
    ),
    28: (
        "chinese_simplified",
        "chinese_traditional",
        "english",
        "french",
        "italian",
        "german",
        "spanish",
        "portuguese",
        "russian",
        "japanese",
        "thai",
        "korean",
        "arabic",
        "turkish",
        "polish",
    ),
    107: ("no_operate", "zeoring", "specail_calibrate"),
    108: ("close", "open", "start_scoop", "pause_scoop"),
    109: ("power_on", "power_off", "reboot"),
}

# Android product model access modes, retained for introspection.
S7_BLE_ACCESS: dict[int, str] = {
    6: "ro",  # cat_weight
    7: "ro",  # excretion_times_day
    8: "ro",  # excretion_time_day
    32: "ro",  # notification
    106: "ro",  # self_check_status
    116: "ro",  # use_time
    125: "ro",  # device_alert
    126: "ro",  # err_weight
    146: "ro",  # remain_time
    150: "ro",  # fault_value
    152: "ro",  # times_total
}


def s7_ble_schema() -> tuple[dict[int, DpType], dict[int, tuple[str, ...]]]:
    """Return independent maps for the verified S7 product without cloud I/O."""
    return dict(S7_BLE_TYPES), dict(S7_BLE_ENUM_RANGES)
