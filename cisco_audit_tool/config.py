"""Chargement de la configuration depuis .env (sans jamais exposer les secrets)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

# Working folder holding .env, data/ and reports/: current directory, or CISCO_AUDIT_HOME.
BASE_DIR = Path(os.getenv("CISCO_AUDIT_HOME") or Path.cwd()).resolve()
ENV_FILE = BASE_DIR / ".env"


def mask(value: str | None) -> str:
    """Retourne une version masquée d'un secret, pour l'affichage."""
    return "(vide)" if not value else "********"


@dataclass(frozen=True)
class Platform:
    name: str
    url: str
    username: str
    password: str = field(repr=False)  # jamais affiché par repr()

    @property
    def configured(self) -> bool:
        return bool(self.url and self.url != "https://" and self.username and self.password)

    def __str__(self) -> str:
        return f"{self.name}: url={self.url or '(vide)'} user={self.username or '(vide)'} password={mask(self.password)}"


@dataclass(frozen=True)
class Settings:
    dnac: Platform
    ise: Platform
    ca_bundle: str | None
    timeout: int


def load_settings() -> Settings:
    load_dotenv(ENV_FILE, override=False)
    g = lambda k, d="": os.getenv(k, d).strip()
    ca = g("CA_BUNDLE") or None
    if ca and not Path(ca).is_file():
        raise FileNotFoundError(f"CA_BUNDLE introuvable : {ca}")
    return Settings(
        dnac=Platform("Catalyst Center", g("DNAC_URL").rstrip("/"), g("DNAC_USERNAME"), g("DNAC_PASSWORD")),
        ise=Platform("ISE", g("ISE_URL").rstrip("/"), g("ISE_USERNAME"), g("ISE_PASSWORD")),
        ca_bundle=ca,
        timeout=int(g("HTTP_TIMEOUT", "30") or 30),
    )
