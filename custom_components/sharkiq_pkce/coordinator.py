"""Data update coordinator for Shark IQ (PKCE) vacuums."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .const import API_TIMEOUT, CONF_AUTH0_REFRESH_TOKEN, DOMAIN, LOGGER, UPDATE_INTERVAL
from .sharkiq_lib import (
    AylaApi,
    SharkIqAuthError,
    SharkIqAuthExpiringError,
    SharkIqNotAuthedError,
    SharkIqVacuum,
    SkegoxApi,
    SkegoxAuthManager,
    SkegoxDevice,
)

SharkIqConfigEntry = ConfigEntry["SharkIqUpdateCoordinator"]


class SharkIqUpdateCoordinator(DataUpdateCoordinator[bool]):
    """Update Ayla and Skegox devices under one coordinator."""

    config_entry: SharkIqConfigEntry

    def __init__(
        self,
        hass: HomeAssistant,
        config_entry: SharkIqConfigEntry,
        ayla_api: AylaApi | None,
        shark_vacs: list[SharkIqVacuum],
        skegox_api: SkegoxApi | None = None,
        skegox_auth: SkegoxAuthManager | None = None,
        skegox_devices: list[SkegoxDevice] | None = None,
    ) -> None:
        self.ayla_api = ayla_api
        self.skegox_api = skegox_api
        self.skegox_auth = skegox_auth
        self.shark_vacs: dict[str, SharkIqVacuum | SkegoxDevice] = {}
        self._ayla_dsns: set[str] = set()
        self._skegox_dsns: set[str] = set()
        self._online_dsns: set[str] = set()
        skegox_list = list(skegox_devices or [])
        skegox_by_serial = {device.serial_number: device for device in skegox_list}
        skegox_names = {device.name.casefold() for device in skegox_list if device.name}
        for device in skegox_list:
            self.shark_vacs[device.serial_number] = device
            self._skegox_dsns.add(device.serial_number)
        for device in shark_vacs:
            if device.serial_number in skegox_by_serial:
                continue
            if device.name and device.name.casefold() in skegox_names:
                # Prefer the Skegox record when Ayla still lists a stale duplicate.
                LOGGER.debug("Ignoring Ayla device %s because Skegox has the same name", device.name)
                continue
            self.shark_vacs[device.serial_number] = device
            self._ayla_dsns.add(device.serial_number)
        super().__init__(
            hass, LOGGER, config_entry=config_entry, name=DOMAIN, update_interval=UPDATE_INTERVAL
        )

    @property
    def online_dsns(self) -> set[str]:
        return self._online_dsns

    def device_is_online(self, dsn: str) -> bool:
        return dsn in self._online_dsns

    @staticmethod
    async def _async_update_vacuum(sharkiq: SharkIqVacuum) -> None:
        async with asyncio.timeout(API_TIMEOUT):
            await sharkiq.async_update()

    def _persist_refresh_token_if_changed(self) -> None:
        if self.ayla_api is None:
            return
        current = self.ayla_api.auth0_refresh_token
        if not current:
            return
        stored = self.config_entry.data.get(CONF_AUTH0_REFRESH_TOKEN)
        if stored == current:
            return
        new_data = {**self.config_entry.data, CONF_AUTH0_REFRESH_TOKEN: current}
        self.hass.config_entries.async_update_entry(self.config_entry, data=new_data)

    async def _async_update_ayla(self) -> set[str]:
        if self.ayla_api is None:
            return set()
        if (
            self.ayla_api.token_expiring_soon
            or datetime.now() > self.ayla_api.auth_expiration - timedelta(seconds=600)
        ):
            await self.ayla_api.async_refresh_auth()
            self._persist_refresh_token_if_changed()
        all_vacuums = await self.ayla_api.async_list_devices()
        online = {
            v["dsn"]
            for v in all_vacuums
            if v["connection_status"] == "Online" and v["dsn"] in self._ayla_dsns
        }
        online_vacs = [
            self.shark_vacs[dsn]
            for dsn in online
            if isinstance(self.shark_vacs.get(dsn), SharkIqVacuum)
        ]
        await asyncio.gather(*(self._async_update_vacuum(v) for v in online_vacs))
        return online

    async def _async_update_skegox(self) -> set[str]:
        if self.skegox_api is None or self.skegox_auth is None:
            return set()
        await self.skegox_auth.ensure_authenticated()
        raw_devices = await self.skegox_api.get_all_devices()
        online: set[str] = set()
        for raw in raw_devices:
            registry = raw.get("registry", {})
            snd = raw.get("_snd") or SkegoxDevice.extract_snd(registry)
            if not snd:
                continue
            existing = self.shark_vacs.get(snd)
            if isinstance(existing, SkegoxDevice):
                existing.update_from_response(raw)
                device = existing
            else:
                if existing is not None:
                    self._ayla_dsns.discard(snd)
                device = SkegoxDevice(self.skegox_api, raw)
                self.shark_vacs[snd] = device
                self._skegox_dsns.add(snd)
                self._ayla_dsns.discard(snd)
            if raw.get("connectivityStatus", {}).get("connected"):
                online.add(snd)
        return online

    async def _async_update_data(self) -> bool:
        ayla_online: set[str] = set()
        skegox_online: set[str] = set()
        ayla_error: Exception | None = None
        skegox_error: Exception | None = None
        if self.ayla_api is not None:
            try:
                ayla_online = await self._async_update_ayla()
            except (
                SharkIqAuthError,
                SharkIqNotAuthedError,
                SharkIqAuthExpiringError,
            ) as err:
                ayla_error = err
                LOGGER.warning("Ayla authentication error during update: %s", err)
            except Exception as err:  # noqa: BLE001
                ayla_error = err
                LOGGER.exception("Unexpected error updating Ayla devices")
        if self.skegox_api is not None:
            try:
                skegox_online = await self._async_update_skegox()
            except Exception as err:  # noqa: BLE001
                skegox_error = err
                LOGGER.warning("Skegox update failed: %s", err)
        self._online_dsns = ayla_online | skegox_online
        if self.ayla_api is not None and self.skegox_api is not None:
            if ayla_error is not None and skegox_error is not None:
                raise UpdateFailed(f"Both Shark backends failed: {ayla_error}; {skegox_error}")
        elif self.ayla_api is None and self.skegox_api is not None:
            if skegox_error is not None:
                raise UpdateFailed(str(skegox_error)) from skegox_error
        elif self.ayla_api is not None:
            if isinstance(ayla_error, (SharkIqAuthError, SharkIqNotAuthedError, SharkIqAuthExpiringError)):
                raise ConfigEntryAuthFailed from ayla_error
            if ayla_error is not None:
                raise UpdateFailed(str(ayla_error)) from ayla_error
        else:
            raise UpdateFailed("No Shark backend is configured")
        LOGGER.debug(
            "Updated %d Shark device(s): %d Ayla online, %d Skegox online",
            len(self.shark_vacs), len(ayla_online), len(skegox_online)
        )
        return True
