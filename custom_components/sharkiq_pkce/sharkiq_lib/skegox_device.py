"""Device model for Shark vacuums on the Skegox API."""

from __future__ import annotations

import json
import logging
from typing import TYPE_CHECKING, Any

from .const import AYLA_TO_SKEGOX_POWER, SKEGOX_TO_AYLA_POWER
from .sharkiq import ERROR_MESSAGES

if TYPE_CHECKING:
    from .skegox_api import SkegoxApi

_LOGGER = logging.getLogger(__name__)

PROP_OPERATING_MODE = "GET_Operating_Mode"
PROP_CHARGING_STATUS = "GET_Charging_Status"
PROP_BATTERY_CAPACITY = "GET_Battery_Capacity"
PROP_ERROR_CODE = "GET_Error_Code"
PROP_POWER_MODE = "GET_Power_Mode"
PROP_RSSI = "GET_RSSI"
PROP_ROBOT_ROOM_LIST = "GET_Robot_Room_List"
PROP_LOW_LIGHT_MISSION = "GET_LowLightMission"
PROP_RECHARGE_RESUME = "GET_Recharge_Resume"
PROP_RECHARGING_TO_RESUME = "GET_Recharging_To_Resume"
PROP_ROBOT_FIRMWARE_VERSION = "GET_Robot_Firmware_Version"
PROP_DEVICE_MODEL_NUMBER = "GET_Device_Model_Number"
SET_OPERATING_MODE = "Operating_Mode"
SET_FIND_DEVICE = "Find_Device"


class SkegoxDevice:
    """Shark vacuum represented by data from the Skegox API."""

    @staticmethod
    def extract_snd(registry: dict[str, Any]) -> str:
        bsn = registry.get("Battery_Serial_Num", "")
        return bsn.split("-")[-1] if "-" in bsn else bsn

    @staticmethod
    def _merge_properties(target: dict[str, Any], source: dict[str, Any], prefix: str = "") -> None:
        for key, value in source.items():
            prop_key = f"{prefix}{key}"
            target[prop_key] = value if isinstance(value, dict) else {"value": value}

    def __init__(self, api: SkegoxApi, device_data: dict[str, Any]) -> None:
        self._api = api
        self._raw = device_data
        metadata = device_data.get("metadata", {})
        registry = device_data.get("registry", {})
        telemetry = device_data.get("telemetry", {})
        connectivity = device_data.get("connectivityStatus", {})
        shadow = device_data.get("shadow", {})
        reported = shadow.get("properties", {}).get("reported", {})
        self._snd = device_data.get("_snd", "") or self.extract_snd(registry)
        self._dsn = self._snd
        self._name = metadata.get("deviceName", "Shark Robot")
        self._oem_model = registry.get("Device_Serial_Num", "")
        self._connection_status = "Online" if connectivity.get("connected") else "Offline"
        self.properties_full: dict[str, Any] = {}
        self._merge_properties(self.properties_full, telemetry, prefix="GET_")
        self._merge_properties(self.properties_full, reported, prefix="GET_")
        fw = registry.get("FW_VERSION", "")
        if fw:
            self.properties_full[PROP_ROBOT_FIRMWARE_VERSION] = {"value": fw}
        model = registry.get("Device_Model_Number", "")
        if model:
            self.properties_full[PROP_DEVICE_MODEL_NUMBER] = {"value": model}
        self._floor_id = ""
        self._rooms: list[str] = []
        self._has_areas_v3 = "AreasToClean_V3" in reported
        self._parse_room_list(reported)

    @property
    def serial_number(self) -> str:
        return self._dsn

    @property
    def name(self) -> str:
        return self._name

    @property
    def oem_model_number(self) -> str:
        return self._oem_model

    @property
    def vac_model_number(self) -> str | None:
        model = self.get_property_value(PROP_DEVICE_MODEL_NUMBER)
        return str(model) if model else None

    @property
    def error_code(self) -> int | None:
        return self.get_property_value(PROP_ERROR_CODE)

    @property
    def error_text(self) -> str | None:
        err = self.error_code
        if err:
            return ERROR_MESSAGES.get(err, f"Unknown error ({err})")
        return None

    @property
    def connection_status(self) -> str:
        return self._connection_status

    def get_property_value(self, property_name: str | Any) -> Any:
        name = property_name.value if hasattr(property_name, "value") else property_name
        prop = self.properties_full.get(name)
        if prop is None and not name.startswith("GET_"):
            prop = self.properties_full.get(f"GET_{name}")
        if prop is None:
            return None
        value = prop.get("value") if isinstance(prop, dict) else prop
        if name in (PROP_POWER_MODE, "Power_Mode", "GET_Power_Mode") and value in SKEGOX_TO_AYLA_POWER:
            return SKEGOX_TO_AYLA_POWER[value]
        return value

    async def async_set_property_value(self, property_name: str | Any, value: Any) -> None:
        name = property_name.value if hasattr(property_name, "value") else property_name
        if name.startswith("GET_"):
            name = name[4:]
        if hasattr(value, "value"):
            value = value.value
        if name == "Power_Mode" and value in AYLA_TO_SKEGOX_POWER:
            value = AYLA_TO_SKEGOX_POWER[value]
        await self._api.set_desired_property(self._snd, name, value)

    async def async_set_operating_mode(self, mode: Any) -> None:
        mode_val = mode.value if hasattr(mode, "value") else mode
        await self._api.set_desired_property(self._snd, SET_OPERATING_MODE, mode_val)

    async def async_find_device(self) -> None:
        await self._api.set_desired_property(self._snd, SET_FIND_DEVICE, 1)

    async def async_clean_rooms(self, rooms: list[str]) -> None:
        await self._api.clean_rooms(snd=self._snd, rooms=rooms, floor_id=self._floor_id, use_v3=self._has_areas_v3)

    def _parse_room_list(self, reported: dict[str, Any]) -> None:
        room_list_raw = reported.get("Robot_Room_List", {})
        room_list_val = room_list_raw.get("value", room_list_raw) if isinstance(room_list_raw, dict) else room_list_raw
        if room_list_val and isinstance(room_list_val, str) and ":" in room_list_val:
            parts = room_list_val.split(":")
            self._floor_id = parts[0]
            self._rooms = parts[1:]
            return
        for prop_name in ("AreasToClean_V3", "AreasToClean_V2", "Areas_To_Clean"):
            floor_id, rooms = self._parse_areas_json(prop_name, reported)
            if rooms:
                self._floor_id = floor_id or ""
                self._rooms = rooms
                return

    def _parse_areas_json(self, prop_name: str, reported: dict[str, Any]) -> tuple[str | None, list[str] | None]:
        prop_data = reported.get(prop_name, {})
        prop_val = prop_data.get("value", prop_data) if isinstance(prop_data, dict) else prop_data
        if not prop_val:
            return None, None
        try:
            parsed = json.loads(prop_val) if isinstance(prop_val, str) else prop_val
            if not isinstance(parsed, dict):
                return None, None
            floor_id = parsed.get("floor_id", "")
            areas = parsed.get("areas_to_clean", {})
            if isinstance(areas, dict):
                all_rooms: list[str] = []
                for room_list in areas.values():
                    if isinstance(room_list, list):
                        all_rooms.extend(room_list)
                if all_rooms:
                    return floor_id, all_rooms
            elif isinstance(areas, list):
                rooms = [item.split(":", 1)[-1] if ":" in item else item for item in areas]
                return floor_id, rooms
        except (ValueError, TypeError):
            pass
        return None, None

    def update_from_response(self, device_data: dict[str, Any]) -> None:
        telemetry = device_data.get("telemetry", {})
        shadow = device_data.get("shadow", {})
        reported = shadow.get("properties", {}).get("reported", {})
        connectivity = device_data.get("connectivityStatus", {})
        self._connection_status = "Online" if connectivity.get("connected") else "Offline"
        for key, value in telemetry.items():
            self.properties_full[f"GET_{key}"] = {"value": value}
        for key, val_obj in reported.items():
            self.properties_full[f"GET_{key}"] = val_obj if isinstance(val_obj, dict) else {"value": val_obj}
        self._has_areas_v3 = "AreasToClean_V3" in reported
        self._parse_room_list(reported)
