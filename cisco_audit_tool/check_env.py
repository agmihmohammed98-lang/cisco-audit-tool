"""Étape 1 : vérification de l'environnement. Aucune authentification, aucun appel API."""
from __future__ import annotations

import importlib.metadata as md
import socket
import ssl
import sys
from urllib.parse import urlparse

REQUIRED = ["requests", "truststore", "python-dotenv", "pandas", "openpyxl", "reportlab"]
OPTIONAL = ["plotly", "streamlit"]  # dashboard only: pip install "cisco-audit-tool[dashboard]"


def check_python() -> bool:
    ok = sys.version_info >= (3, 10)
    print(f"[{'OK' if ok else 'KO'}] Python {sys.version.split()[0]} ({sys.executable})")
    return ok


def check_packages() -> bool:
    ok = True
    for p in REQUIRED:
        try:
            print(f"[OK] {p} {md.version(p)}")
        except md.PackageNotFoundError:
            print(f"[KO] {p} absent")
            ok = False
    for p in OPTIONAL:
        try:
            print(f"[OK] {p} {md.version(p)} (dashboard)")
        except md.PackageNotFoundError:
            print(f"[--] {p} absent (dashboard only)")
    return ok


def check_tls(name: str, url: str, ca_bundle: str | None, timeout: int) -> bool:
    """Connexion TCP + poignée de main TLS avec vérification du certificat (sans identifiants)."""
    if not url or url == "https://":
        print(f"[--] {name} : URL non renseignée dans .env")
        return False
    u = urlparse(url)
    host, port = u.hostname, u.port or 443
    import truststore  # magasin de certificats Windows

    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if ca_bundle:
        ctx.load_verify_locations(ca_bundle)
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            with ctx.wrap_socket(s, server_hostname=host) as t:
                print(f"[OK] {name} {host}:{port} joignable, certificat TLS vérifié ({t.version()})")
                return True
    except ssl.SSLError as e:
        print(f"[KO] {name} {host}:{port} certificat refusé : {e}")
    except OSError as e:
        print(f"[KO] {name} {host}:{port} injoignable : {e}")
    return False


def main() -> int:
    print("== Python ==")
    ok = check_python()
    print("\n== Paquets ==")
    ok &= check_packages()
    print("\n== Configuration (.env) ==")
    from cisco_audit_tool.config import ENV_FILE, load_settings

    print(f"[{'OK' if ENV_FILE.exists() else '--'}] {ENV_FILE} {'présent' if ENV_FILE.exists() else 'absent (copier .env.example)'}")
    st = load_settings()
    for p in (st.dnac, st.ise):
        print(f"[{'OK' if p.configured else '--'}] {p}")
    print("\n== Réseau / TLS ==")
    check_tls("Catalyst Center", st.dnac.url, st.ca_bundle, min(st.timeout, 10))
    check_tls("ISE", st.ise.url, st.ca_bundle, min(st.timeout, 10))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
