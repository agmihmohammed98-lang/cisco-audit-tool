"""Session HTTP commune : TLS vérifié (magasin Windows), timeouts, reprises, garde lecture seule."""
from __future__ import annotations

import logging
import ssl

import requests
import truststore
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

log = logging.getLogger("cisco_audit")


class ApiError(Exception):
    """Erreur API lisible, sans aucun secret dans le message."""


class ReadOnlyViolation(ApiError):
    """Tentative d'appel autre que GET (hors authentification autorisée)."""


class _TrustStoreAdapter(HTTPAdapter):
    """Adaptateur qui vérifie les certificats avec le magasin Windows (+ CA optionnelle)."""

    def __init__(self, ca_bundle: str | None = None, **kw):
        self._ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        if ca_bundle:
            self._ctx.load_verify_locations(ca_bundle)
        super().__init__(**kw)

    def init_poolmanager(self, *a, **kw):
        kw["ssl_context"] = self._ctx
        return super().init_poolmanager(*a, **kw)

    def proxy_manager_for(self, *a, **kw):
        kw["ssl_context"] = self._ctx
        return super().proxy_manager_for(*a, **kw)


class ReadOnlySession(requests.Session):
    """Session qui n'autorise que GET, plus les POST d'authentification explicitement listés."""

    def __init__(self, ca_bundle: str | None, timeout: int, auth_post_paths: tuple[str, ...] = ()):
        super().__init__()
        self.timeout = timeout
        self._auth_post_paths = auth_post_paths
        retry = Retry(total=3, backoff_factor=1, status_forcelist=(429, 502, 503, 504),
                      allowed_methods=frozenset({"GET"}), respect_retry_after_header=True)
        self.mount("https://", _TrustStoreAdapter(ca_bundle, max_retries=retry))
        self.headers.update({"Accept": "application/json"})

    def request(self, method, url, *a, **kw):
        m = method.upper()
        if m != "GET" and not (m == "POST" and any(url.endswith(p) for p in self._auth_post_paths)):
            raise ReadOnlyViolation(f"Appel {m} refusé (mode lecture seule) : {url}")
        if not url.lower().startswith("https://"):
            raise ApiError("Seul HTTPS est autorisé")
        kw.setdefault("timeout", self.timeout)
        kw.pop("verify", None)  # impossible de désactiver la vérification TLS
        try:
            resp = super().request(m, url, *a, **kw)
        except requests.exceptions.SSLError as e:
            raise ApiError(f"Certificat TLS refusé pour {url} : {e.__class__.__name__}") from None
        except requests.exceptions.Timeout:
            raise ApiError(f"Délai dépassé ({self.timeout}s) : {url}") from None
        except requests.exceptions.ConnectionError:
            raise ApiError(f"Connexion impossible : {url}") from None
        log.debug("%s %s -> %s", m, url, resp.status_code)  # jamais d'en-têtes ni de corps
        return resp


def raise_for_status(resp: requests.Response, platform: str) -> None:
    if resp.ok:
        return
    hints = {
        401: "identifiants refusés ou jeton expiré",
        403: "droits insuffisants pour ce compte API",
        404: "ressource ou API introuvable (version / API non activée ?)",
        429: "trop de requêtes, limite de débit atteinte",
    }
    hint = hints.get(resp.status_code, "erreur serveur" if resp.status_code >= 500 else "requête refusée")
    path = requests.utils.urlparse(resp.url).path
    raise ApiError(f"{platform} HTTP {resp.status_code} sur {path} : {hint}")
