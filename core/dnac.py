"""Client Catalyst Center (Intent API), lecture seule."""
from __future__ import annotations

import time
from typing import Any, Iterator

from requests.auth import HTTPBasicAuth

from .config import Platform
from .http import ApiError, ReadOnlySession, raise_for_status

AUTH_PATH = "/dna/system/api/v1/auth/token"
TOKEN_TTL = 50 * 60  # jeton valable 60 min, renouvelé à 50 min


class DnacClient:
    def __init__(self, platform: Platform, ca_bundle: str | None = None, timeout: int = 30):
        if not platform.configured:
            raise ApiError("Catalyst Center : URL, utilisateur ou mot de passe manquant dans .env")
        self._p = platform
        self._s = ReadOnlySession(ca_bundle, timeout, auth_post_paths=(AUTH_PATH,))
        self._token_at = 0.0

    # --- authentification -------------------------------------------------
    def _login(self) -> None:
        r = self._s.post(self._p.url + AUTH_PATH, auth=HTTPBasicAuth(self._p.username, self._p.password))
        raise_for_status(r, "Catalyst Center")
        token = r.json().get("Token")
        if not token:
            raise ApiError("Catalyst Center : réponse d'authentification sans jeton")
        self._s.headers["X-Auth-Token"] = token
        self._token_at = time.monotonic()

    def _ensure_token(self) -> None:
        if not self._token_at or time.monotonic() - self._token_at > TOKEN_TTL:
            self._login()

    # --- lecture ------------------------------------------------------------
    def get(self, path: str, params: dict | None = None) -> Any:
        self._ensure_token()
        r = self._s.get(self._p.url + path, params=params)
        if r.status_code == 401:  # jeton expiré : une seule nouvelle tentative
            self._login()
            r = self._s.get(self._p.url + path, params=params)
        raise_for_status(r, "Catalyst Center")
        return r.json()

    def get_paged(self, path: str, params: dict | None = None, limit: int = 500) -> Iterator[dict]:
        """Pagination offset/limit (offset commence à 1 sur Catalyst Center)."""
        offset = 1
        while True:
            data = self.get(path, {**(params or {}), "offset": offset, "limit": limit}).get("response", [])
            yield from data
            if len(data) < limit:
                return
            offset += limit

    def ping(self) -> dict:
        """Test minimal : authentification + nombre d'équipements visibles."""
        count = self.get("/dna/intent/api/v1/network-device/count").get("response")
        return {"platform": "Catalyst Center", "url": self._p.url, "devices": count}
