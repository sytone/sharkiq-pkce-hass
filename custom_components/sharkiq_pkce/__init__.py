"""Shark IQ (PKCE) integration setup."""

from __future__ import annotations

import asyncio
from contextlib import suppress

import aiohttp

from homeassistant import exceptions
from homeassistant.const import CONF_PASSWORD, CONF_REGION, CONF_USERNAME
from homeassistant.core import HomeAssistant
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.aiohttp_client import async_create_clientsession
from homeassistant.helpers.device_registry import DeviceEntry
from homeassistant.helpers.typing import ConfigType

from .const import (
    API_TIMEOUT,
    CONF_AUTH0_REFRESH_TOKEN,
    DOMAIN,
    LOGGER,
    PLATFORMS,
    SHARKIQ_REGION_DEFAULT,
    SHARKIQ_REGION_EUROPE,
)
from .coordinator import SharkIqConfigEntry, SharkIqUpdateCoordinator
from .services import async_setup_services
from .sharkiq_lib import (
    AylaApi,
    SharkIqAuthError,
    SharkIqAuthExpiringError,
    SharkIqNotAuthedError,
    SkegoxApi,
    SkegoxApiError,
    SkegoxAuthError,
    SkegoxAuthLockedError,
    SkegoxAuthManager,
    SkegoxAuthRequiresVerificationError,
    SkegoxDevice,
    get_ayla_api,
)

CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)


class CannotConnect(exceptions.HomeAssistantError):
    """Cannot reach Shark IQ."""


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    async_setup_services(hass)
    return True


async def _async_build_api(hass: HomeAssistant, entry: SharkIqConfigEntry) -> AylaApi:
    websession = async_create_clientsession(hass, cookie_jar=aiohttp.CookieJar(unsafe=True, quote_cookie=False))
    api = get_ayla_api(
        username=entry.data[CONF_USERNAME],
        password=entry.data.get(CONF_PASSWORD, ""),
        websession=websession,
        europe=(entry.data[CONF_REGION] == SHARKIQ_REGION_EUROPE),
    )
    cached = entry.data.get(CONF_AUTH0_REFRESH_TOKEN)
    if cached:
        api._auth0_refresh_token = cached  # noqa: SLF001
    return api


async def _async_connect_or_timeout(api: AylaApi) -> bool:
    try:
        async with asyncio.timeout(API_TIMEOUT):
            await api.async_sign_in()
    except SharkIqAuthError as err:
        if api.requires_interactive_login:
            LOGGER.warning("Auth0 demands interactive verification; triggering reauth flow")
            raise exceptions.ConfigEntryAuthFailed from err
        LOGGER.error("Shark IQ auth error: %s", err)
        raise exceptions.ConfigEntryAuthFailed from err
    except TimeoutError as err:
        raise CannotConnect from err
    return True


async def async_setup_entry(hass: HomeAssistant, entry: SharkIqConfigEntry) -> bool:
    if CONF_REGION not in entry.data:
        hass.config_entries.async_update_entry(entry, data={**entry.data, CONF_REGION: SHARKIQ_REGION_DEFAULT})
    region = entry.data.get(CONF_REGION, SHARKIQ_REGION_DEFAULT)
    api = await _async_build_api(hass, entry)
    ayla_ok = False
    try:
        await _async_connect_or_timeout(api)
        ayla_ok = True
    except (exceptions.ConfigEntryAuthFailed, CannotConnect) as err:
        LOGGER.warning("Ayla sign-in failed; continuing with Skegox: %s", err)
    except Exception as err:  # noqa: BLE001
        LOGGER.warning("Unexpected Ayla sign-in error: %s", err)

    if api.auth0_refresh_token and api.auth0_refresh_token != entry.data.get(CONF_AUTH0_REFRESH_TOKEN):
        hass.config_entries.async_update_entry(
            entry, data={**entry.data, CONF_AUTH0_REFRESH_TOKEN: api.auth0_refresh_token}
        )

    def _persist_skegox_tokens(tokens: dict) -> None:
        new_refresh = tokens.get("auth0_refresh_token")
        if new_refresh and new_refresh != entry.data.get(CONF_AUTH0_REFRESH_TOKEN):
            hass.config_entries.async_update_entry(
                entry, data={**entry.data, CONF_AUTH0_REFRESH_TOKEN: new_refresh}
            )

    stored_refresh = api.auth0_refresh_token or entry.data.get(CONF_AUTH0_REFRESH_TOKEN)
    auth_manager = SkegoxAuthManager(
        username=entry.data[CONF_USERNAME],
        password="",
        region=region,
        token_store={"auth0_refresh_token": stored_refresh} if stored_refresh else None,
        on_tokens_changed=_persist_skegox_tokens,
    )
    ayla_id_token = getattr(api, "_auth0_id_token", None)
    if ayla_ok and ayla_id_token:
        auth_manager.set_auth0_tokens(ayla_id_token, stored_refresh)

    skegox_api = SkegoxApi(auth_manager)
    skegox_devices: list[SkegoxDevice] = []
    try:
        await auth_manager.ensure_authenticated()
        await skegox_api.discover()
        raw_devices = await skegox_api.get_all_devices()
        skegox_devices = [SkegoxDevice(skegox_api, raw) for raw in raw_devices]
        LOGGER.debug(
            "Found %d Shark IQ device(s) via Skegox: %s",
            len(skegox_devices), ", ".join(d.name for d in skegox_devices),
        )
    except (SkegoxAuthRequiresVerificationError, SkegoxAuthLockedError, SkegoxAuthError, SkegoxApiError) as err:
        LOGGER.warning("Skegox setup failed: %s", err)
    except Exception as err:  # noqa: BLE001
        LOGGER.exception("Unexpected Skegox setup error: %s", err)

    if not skegox_devices:
        await skegox_api.close()
        await auth_manager.close()
        skegox_api = None
        skegox_auth = None
    else:
        skegox_auth = auth_manager

    ayla_vacs = []
    if ayla_ok:
        try:
            ayla_vacs = await api.async_get_devices(False)
        except Exception as err:  # noqa: BLE001
            LOGGER.warning("Could not read Ayla devices: %s", err)
            ayla_ok = False
        else:
            LOGGER.debug(
                "Found %d Shark IQ device(s) via Ayla: %s",
                len(ayla_vacs), ", ".join(d.name for d in ayla_vacs),
            )

    if not ayla_vacs and not skegox_devices:
        raise exceptions.ConfigEntryNotReady("No Shark IQ devices were found on Ayla or Skegox.")

    coordinator = SharkIqUpdateCoordinator(
        hass, entry, api if ayla_ok else None, ayla_vacs, skegox_api, skegox_auth, skegox_devices
    )
    await coordinator.async_config_entry_first_refresh()
    entry.runtime_data = coordinator
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    return True


async def async_remove_config_entry_device(
    hass: HomeAssistant, entry: SharkIqConfigEntry, device_entry: DeviceEntry
) -> bool:
    """Allow removing devices no longer returned by either backend."""
    coordinator = entry.runtime_data
    identifiers = {identifier for domain, identifier in device_entry.identifiers if domain == DOMAIN}
    return not any(identifier in coordinator.shark_vacs for identifier in identifiers)


async def _async_disconnect_or_timeout(coordinator: SharkIqUpdateCoordinator) -> None:
    if coordinator.ayla_api is not None:
        async with asyncio.timeout(5):
            with suppress(SharkIqAuthError, SharkIqAuthExpiringError, SharkIqNotAuthedError):
                await coordinator.ayla_api.async_sign_out()
    if coordinator.skegox_api is not None:
        await coordinator.skegox_api.close()
    if coordinator.skegox_auth is not None:
        await coordinator.skegox_auth.close()


async def async_update_options(hass: HomeAssistant, entry: SharkIqConfigEntry) -> None:
    await hass.config_entries.async_reload(entry.entry_id)


async def async_unload_entry(hass: HomeAssistant, entry: SharkIqConfigEntry) -> bool:
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unload_ok:
        await _async_disconnect_or_timeout(entry.runtime_data)
    return unload_ok
