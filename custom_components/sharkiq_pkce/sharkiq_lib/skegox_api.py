"""SharkNinja Skegox cloud API client for newer robot vacuums."""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import secrets
import time
from typing import Any

import aiohttp

from .const import API_TIMEOUT
from .exc import SkegoxApiError

SKEGOX_CALLER = "ENDUSER_MOBILEAPP"
_LOGGER = logging.getLogger(__name__)


class SkegoxApi:
    """Async client for the SharkNinja Skegox cloud API."""

    def __init__(self, auth_manager: Any) -> None:
        self._auth = auth_manager
        self._session: aiohttp.ClientSession | None = None

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession()
        return self._session

    async def close(self) -> None:
        if self._session and not self._session.closed:
            await self._session.close()
        self._session = None

    def _headers(self) -> dict[str, str]:
        now = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        region = self._auth.region
        return {
            "Authorization": f"Bearer {self._auth.id_token}",
            "content-type": "application/json",
            "x-api-key": region.skegox_api_key,
            "x-iotn-request-signature": (
                f"SN-HMAC-SHA256 Credential=x/{now}/*/end-user-api/sn_request, "
                f"SignedHeaders=host;x-sn-date;x-sn-nonce, "
                f"Signature={secrets.token_hex(32)}"
            ),
            "x-iotn-caller": SKEGOX_CALLER,
            "x-sn-nonce": secrets.token_hex(16),
            "x-sn-date": now,
        }

    async def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        session = await self._get_session()
        url = f"{self._auth.region.skegox_base}{path}"
        async with session.request(
            method,
            url,
            headers=self._headers(),
            timeout=aiohttp.ClientTimeout(total=API_TIMEOUT),
            **kwargs,
        ) as resp:
            if resp.status == 401:
                _LOGGER.warning("Skegox 401 - refreshing auth and retrying")
                await self._auth.ensure_authenticated(force_refresh=True)
                async with session.request(
                    method,
                    url,
                    headers=self._headers(),
                    timeout=aiohttp.ClientTimeout(total=API_TIMEOUT),
                    **kwargs,
                ) as retry_resp:
                    if retry_resp.status >= 300:
                        text = await retry_resp.text()
                        raise SkegoxApiError(f"Skegox error ({retry_resp.status}): {text}")
                    return await retry_resp.json()
            if resp.status >= 300:
                text = await resp.text()
                raise SkegoxApiError(f"Skegox error ({resp.status}): {text}")
            return await resp.json()

    async def discover(self) -> None:
        """Find user ID from the Auth0 token and the household ID."""
        token = self._auth.id_token
        if not token:
            await self._auth.ensure_authenticated()
            token = self._auth.id_token
        if not token:
            raise SkegoxApiError("Missing Auth0 id_token")
        parts = token.split(".")
        payload = parts[1] + "=" * (4 - len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload))
        sub = claims.get("sub", "")
        user_id = sub.split("|", 1)[1] if "|" in sub else sub
        self._auth.set_user_id(user_id)
        _LOGGER.debug("Discovered Skegox user ID: %s", user_id)
        if not self._auth.household_id:
            data = await self._request("GET", f"/householdsEndUser?userId={user_id}")
            households = data.get("households", []) if isinstance(data, dict) else []
            if households:
                self._auth.set_household_id(households[0])
                _LOGGER.debug("Discovered Skegox household ID: %s", households[0])
            else:
                raise SkegoxApiError("No households found for this account")

    async def list_devices(self) -> list[dict[str, Any]]:
        if not self._auth.user_id or not self._auth.household_id:
            await self.discover()
        path = f"/devicesEndUserController/{self._auth.household_id}/users/{self._auth.user_id}"
        data = await self._request("GET", path)
        items = data.get("items", data) if isinstance(data, dict) else data
        return items if isinstance(items, list) else [items]

    async def get_device(self, snd: str) -> dict[str, Any]:
        if not self._auth.household_id:
            raise SkegoxApiError("No household ID set")
        path = f"/devicesEndUserController/{self._auth.household_id}/devices/{snd}"
        return await self._request("GET", path)

    async def get_all_devices(self) -> list[dict[str, Any]]:
        device_list = await self.list_devices()

        async def _fetch_full(dev: dict[str, Any]) -> dict[str, Any]:
            snd = dev.get("deviceId", dev.get("snd"))
            if not snd:
                return dev
            full = await self.get_device(snd)
            full["_snd"] = snd
            return full

        results = await asyncio.gather(
            *[_fetch_full(dev) for dev in device_list], return_exceptions=True
        )
        devices: list[dict[str, Any]] = []
        for result in results:
            if isinstance(result, Exception):
                _LOGGER.warning("Skegox device fetch failed: %s", result)
            else:
                devices.append(result)
        return devices

    async def set_desired_property(self, snd: str, property_name: str, value: Any) -> None:
        if not self._auth.household_id:
            raise SkegoxApiError("No household ID set")
        path = f"/devicesEndUserController/{self._auth.household_id}/devices/{snd}"
        payload = {"shadow": {"properties": {"desired": {property_name: value}}}}
        await self._request("PATCH", path, json=payload)

    async def clean_rooms(
        self,
        snd: str,
        rooms: list[str],
        floor_id: str,
        clean_type: str = "dry",
        clean_count: int = 1,
        mode: str = "UserRoom",
        use_v3: bool = False,
    ) -> None:
        if use_v3:
            areas_payload = json.dumps(
                {
                    "areas_to_clean": {mode: rooms},
                    "clean_count": clean_count,
                    "floor_id": floor_id,
                    "cleantype": clean_type,
                }
            )
            await self.set_desired_property(snd, "AreasToClean_V3", areas_payload)
        else:
            areas_payload = json.dumps(
                {
                    "floor_id": floor_id,
                    "areas_to_clean": [f"{mode}:{room}" for room in rooms],
                    "clean_count": clean_count,
                }
            )
            await self.set_desired_property(snd, "Areas_To_Clean", areas_payload)
            await self.set_desired_property(snd, "Operating_Mode", 2)
