"""Client Cisco ISE (ERS, OpenAPI, MnT), lecture seule."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any, Iterator

from requests.auth import HTTPBasicAuth

from .config import Platform
from .http import ApiError, ReadOnlySession, raise_for_status


class IseClient:
    def __init__(self, platform: Platform, ca_bundle: str | None = None, timeout: int = 30):
        if not platform.configured:
            raise ApiError("ISE : URL, utilisateur ou mot de passe manquant dans .env")
        self._p = platform
        self._s = ReadOnlySession(ca_bundle, timeout)
        self._s.auth = HTTPBasicAuth(platform.username, platform.password)

    def _get(self, path: str, params: dict | None = None, accept: str = "application/json"):
        r = self._s.get(self._p.url + path, params=params, headers={"Accept": accept})
        raise_for_status(r, "ISE")
        return r

    # --- ERS / OpenAPI (JSON) -----------------------------------------------
    def get(self, path: str, params: dict | None = None) -> Any:
        return self._get(path, params).json()

    def ers_paged(self, path: str, size: int = 100) -> Iterator[dict]:
        """Pagination ERS (page/size, size max 100)."""
        page = 1
        while True:
            res = self.get(path, {"page": page, "size": size}).get("SearchResult", {})
            items = res.get("resources", [])
            yield from items
            if "nextPage" not in res or not items:
                return
            page += 1

    # --- MnT (XML) ----------------------------------------------------------
    def mnt(self, path: str) -> ET.Element:
        r = self._get("/admin/API/mnt" + path, accept="application/xml")
        return ET.fromstring(r.content)

    def ping(self) -> dict:
        """Test minimal : version ISE via OpenAPI, puis ERS en secours."""
        try:
            v = self.get("/api/v1/deployment/node")  # liste des nœuds
            nodes = [n.get("hostname") for n in v.get("response", [])]
            return {"platform": "ISE", "url": self._p.url, "api": "OpenAPI", "nodes": nodes}
        except ApiError:
            v = self.get("/ers/config/op/systemconfig/iseversion")
            return {"platform": "ISE", "url": self._p.url, "api": "ERS", "version": v}
