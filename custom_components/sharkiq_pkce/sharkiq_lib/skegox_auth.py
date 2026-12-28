"""Auth0 token manager for the Skegox API.

This fork never uses the Auth0 password grant. It starts from the refresh token
saved by the PKCE login and can reuse an Auth0 id_token already obtained by the
Ayla client.
"""

from __future__ import annotations

import base64
import json
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

import aiohttp

from .const import REGION_CONFIGS, RegionConfig, REGION_ELSEWHERE
from .exc import (
    SkegoxAuthError,
    SkegoxAuthLockedError,
    SkegoxAuthRequiresVerificationError,
)

_LOGGER = logging.getLogger(__name__)


@dataclass
class AuthTokens:
    """Holds all authentication tokens for a session."""

    auth0_id_token: str | None = None
    auth0_refresh_token: str | None = None
    auth0_access_token: str | None = None
    auth0_expiry: datetime | None = None
    ayla_access_token: str | None = None
    ayla_refresh_token: str | None = None
    ayla_expiry: datetime | None = None
    household_id: str | None = None
    user_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "auth0_id_token": self.auth0_id_token,
            "auth0_refresh_token": self.auth0_refresh_token,
            "auth0_access_token": self.auth0_access_token,
            "auth0_expiry": self.auth0_expiry.isoformat() if self.auth0_expiry else None,
            "ayla_access_token": self.ayla_access_token,
            "ayla_refresh_token": self.ayla_refresh_token,
            "ayla_expiry": self.ayla_expiry.isoformat() if self.ayla_expiry else None,
            "household_id": self.household_id,
            "user_id": self.user_id,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AuthTokens:
        tokens = cls()
        tokens.auth0_id_token = data.get("auth0_id_token")
        tokens.auth0_refresh_token = data.get("auth0_refresh_token")
        tokens.auth0_access_token = data.get("auth0_access_token")
        if expiry_str := data.get("auth0_expiry"):
            try:
                dt = datetime.fromisoformat(expiry_str)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                tokens.auth0_expiry = dt
            except (ValueError, TypeError):
                pass
        tokens.ayla_access_token = data.get("ayla_access_token")
        tokens.ayla_refresh_token = data.get("ayla_refresh_token")
        if expiry_str := data.get("ayla_expiry"):
            try:
                dt = datetime.fromisoformat(expiry_str)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                tokens.ayla_expiry = dt
            except (ValueError, TypeError):
                pass
        tokens.household_id = data.get("household_id")
        tokens.user_id = data.get("user_id")
        return tokens

    @property
    def auth0_token_valid(self) -> bool:
        if not self.auth0_id_token or not self.auth0_expiry:
            return False
        return datetime.now(timezone.utc) < self.auth0_expiry


class SkegoxAuthManager:
    """Manage Auth0 refresh tokens for the Skegox API."""

    def __init__(
        self,
        username: str,
        password: str = "",
        region: str = REGION_ELSEWHERE,
        token_store: dict[str, Any] | None = None,
        on_tokens_changed: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self._username = username
        self._password = password
        if region not in REGION_CONFIGS:
            raise SkegoxAuthError(
                f"Unknown region '{region}'. Valid regions: {list(REGION_CONFIGS.keys())}"
            )
        self._region_config = REGION_CONFIGS[region]
        self._tokens = AuthTokens.from_dict(token_store) if token_store else AuthTokens()
        self._on_tokens_changed = on_tokens_changed
        self._session: aiohttp.ClientSession | None = None

    @property
    def region(self) -> RegionConfig:
        return self._region_config

    @property
    def id_token(self) -> str | None:
        return self._tokens.auth0_id_token

    @property
    def household_id(self) -> str | None:
        return self._tokens.household_id

    @property
    def user_id(self) -> str | None:
        return self._tokens.user_id

    @property
    def tokens(self) -> AuthTokens:
        return self._tokens

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession()
        return self._session

    async def close(self) -> None:
        if self._session and not self._session.closed:
            await self._session.close()
        self._session = None

    def _save_tokens(self) -> None:
        if self._on_tokens_changed is not None:
            self._on_tokens_changed(self._tokens.to_dict())

    def set_auth0_tokens(self, id_token: str, refresh_token: str | None) -> None:
        """Reuse Auth0 tokens already obtained by the Ayla client."""
        self._tokens.auth0_id_token = id_token
        self._tokens.auth0_refresh_token = refresh_token
        self._tokens.auth0_expiry = self._decode_jwt_expiry(id_token)
        self._save_tokens()

    def set_household_id(self, household_id: str) -> None:
        self._tokens.household_id = household_id
        self._save_tokens()

    def set_user_id(self, user_id: str) -> None:
        self._tokens.user_id = user_id
        self._save_tokens()

    async def ensure_authenticated(self, force_refresh: bool = False) -> str:
        """Return a valid Auth0 id_token, refreshing it when needed."""
        if not force_refresh and self._tokens.auth0_token_valid:
            assert self._tokens.auth0_id_token is not None
            return self._tokens.auth0_id_token

        refresh_error: SkegoxAuthError | None = None
        if self._tokens.auth0_refresh_token:
            try:
                await self._refresh_auth0_token()
                assert self._tokens.auth0_id_token is not None
                return self._tokens.auth0_id_token
            except SkegoxAuthLockedError:
                raise
            except SkegoxAuthError as err:
                refresh_error = err
                _LOGGER.warning("Auth0 refresh_token grant failed: %s", err)

        if self._password:
            try:
                await self._password_grant_sign_in()
                assert self._tokens.auth0_id_token is not None
                return self._tokens.auth0_id_token
            except SkegoxAuthRequiresVerificationError:
                raise
            except SkegoxAuthError as err:
                refresh_error = err
                _LOGGER.warning("Auth0 password grant failed: %s", err)

        if refresh_error is not None:
            raise refresh_error
        raise SkegoxAuthError("No usable Auth0 token. Complete the PKCE sign-in again.")

    async def _password_grant_sign_in(self) -> None:
        payload = {
            "grant_type": "password",
            "client_id": self._region_config.auth0_client_id,
            "username": self._username,
            "password": self._password,
            "scope": "openid email profile offline_access",
        }
        session = await self._get_session()
        async with session.post(
            self._region_config.auth0_token_url,
            json=payload,
            timeout=aiohttp.ClientTimeout(total=15),
        ) as resp:
            data = await resp.json()
            if resp.status >= 400:
                if data.get("error") == "requires_verification":
                    raise SkegoxAuthRequiresVerificationError(
                        data.get("error_description", "Verification required")
                    )
                if resp.status == 429:
                    raise SkegoxAuthLockedError(
                        f"Auth0 rate limited: {data.get('error')} {data.get('error_description', '')}"
                    )
                raise SkegoxAuthError(
                    f"Auth0 password grant failed ({resp.status}): {data.get('error')} {data.get('error_description', '')}"
                )
            if "id_token" not in data:
                raise SkegoxAuthError("Auth0 response missing id_token")
            self._tokens.auth0_id_token = data["id_token"]
            self._tokens.auth0_access_token = data.get("access_token")
            if data.get("refresh_token"):
                self._tokens.auth0_refresh_token = data["refresh_token"]
            self._tokens.auth0_expiry = self._decode_jwt_expiry(data["id_token"])
            self._save_tokens()

    async def _refresh_auth0_token(self) -> None:
        if not self._tokens.auth0_refresh_token:
            raise SkegoxAuthError("No Auth0 refresh token available")
        payload = {
            "grant_type": "refresh_token",
            "client_id": self._region_config.auth0_client_id,
            "refresh_token": self._tokens.auth0_refresh_token,
        }
        session = await self._get_session()
        async with session.post(
            self._region_config.auth0_token_url,
            json=payload,
            timeout=aiohttp.ClientTimeout(total=15),
        ) as resp:
            data = await resp.json()
            if resp.status != 200:
                if resp.status == 429:
                    raise SkegoxAuthLockedError(
                        f"Auth0 rate limited: {data.get('error')} {data.get('error_description', '')}"
                    )
                raise SkegoxAuthError(
                    f"Auth0 refresh failed ({resp.status}): {data.get('error')} {data.get('error_description', '')}"
                )
            if "id_token" not in data:
                raise SkegoxAuthError("Auth0 refresh response missing id_token")
            self._tokens.auth0_id_token = data["id_token"]
            self._tokens.auth0_access_token = data.get("access_token")
            if data.get("refresh_token"):
                self._tokens.auth0_refresh_token = data["refresh_token"]
            self._tokens.auth0_expiry = self._decode_jwt_expiry(data["id_token"])
            self._save_tokens()

    @staticmethod
    def _decode_jwt_expiry(token: str) -> datetime:
        try:
            parts = token.split(".")
            payload = parts[1] + "=" * (4 - len(parts[1]) % 4)
            claims = json.loads(base64.urlsafe_b64decode(payload))
            exp = claims.get("exp")
            if exp:
                return datetime.fromtimestamp(exp, tz=timezone.utc)
        except Exception:
            _LOGGER.debug("Failed to decode JWT expiry", exc_info=True)
        return datetime.now(timezone.utc) + timedelta(hours=1)
