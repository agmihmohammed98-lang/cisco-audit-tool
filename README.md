# cisco-audit-tool

**Read-only audit toolkit for Cisco Catalyst Center (DNA Center) and Cisco ISE.**

It connects to the Catalyst Center Intent API and the ISE ERS, OpenAPI and MnT APIs, collects inventory and configuration data, and is designed to produce audit reports (Excel, PDF and a Streamlit dashboard) **without ever changing anything on the network**.

> **Status: early stage.** The API clients, the read-only safety layer and the environment check are done and tested. The reports and the dashboard are in progress (see [Roadmap](#roadmap)).

## Why read-only matters

Audit tools often run with admin credentials on production controllers. This toolkit makes write access impossible by design:

| Guarantee | How |
|---|---|
| **No write calls** | `ReadOnlySession` rejects every `PUT`, `PATCH`, `DELETE` and `POST`, except the explicitly allow-listed authentication endpoint. |
| **TLS always verified** | `verify=False` is silently dropped. Certificates are checked against the OS trust store (via `truststore`), with an optional custom CA bundle. |
| **HTTPS only** | Plain `http://` URLs are refused. |
| **No secret leakage** | Passwords never appear in `repr()`, `str()`, logs or error messages. Logs record method, URL and status only, never headers or bodies. |
| **Resilient** | Timeouts, retries with backoff on 429/502/503/504 (GET only), `Retry-After` honoured, automatic token renewal on Catalyst Center. |

## Requirements

- Python 3.10+
- Network access to Catalyst Center and/or ISE
- An API account. A **read-only** role is strongly recommended.

## Installation

```bash
git clone https://github.com/<your-account>/cisco-audit-tool.git
cd cisco-audit-tool
python -m venv .venv
# Windows: .venv\Scripts\activate   |   Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env      # then fill in URLs and credentials
```

## Usage

Check the environment, which makes no API calls and uses no credentials:

```bash
python check_env.py
```

This checks the Python version, the installed packages and the `.env` file. It also runs a TCP and TLS handshake against each controller, with full certificate verification.

Use the clients from Python:

```python
from core.config import load_settings
from core.dnac import DnacClient
from core.ise import IseClient

s = load_settings()
dnac = DnacClient(s.dnac, s.ca_bundle, s.timeout)
print(dnac.ping())                                   # {'devices': 42, ...}
for dev in dnac.get_paged("/dna/intent/api/v1/network-device"):
    print(dev["hostname"], dev["softwareVersion"])

ise = IseClient(s.ise, s.ca_bundle, s.timeout)
print(ise.ping())                                    # OpenAPI, falls back to ERS
for ep in ise.ers_paged("/ers/config/endpoint"):
    print(ep["name"])
```

## Tests

The tests run fully offline (`requests` is mocked):

```bash
python -m unittest discover -s tests -v
```

## Configuration

All settings come from `.env` (see `.env.example`):

| Variable | Description |
|---|---|
| `DNAC_URL`, `DNAC_USERNAME`, `DNAC_PASSWORD` | Catalyst Center |
| `ISE_URL`, `ISE_USERNAME`, `ISE_PASSWORD` | ISE (ERS/OpenAPI/MnT must be enabled) |
| `CA_BUNDLE` | Optional PEM file for your internal CA |
| `HTTP_TIMEOUT` | Seconds, default 30 |

**Never commit `.env`.** It is already in `.gitignore`, together with `certs/`, `data/`, `logs/` and `reports/`.

## Roadmap

- [x] Environment and TLS check
- [x] Read-only API clients (Catalyst Center, ISE) with offline tests
- [ ] Inventory collection: devices, software versions, sites, ISE nodes, endpoints, policies
- [ ] Audit rules: outdated software, unreachable devices, inconsistent profiles…
- [ ] Excel and PDF reports
- [ ] Streamlit dashboard

## Contributing

Issues and pull requests are welcome. Please keep the read-only guarantee intact and add an offline test for every new API call.

## Disclaimer

Not affiliated with or endorsed by Cisco Systems. "Cisco", "Catalyst Center" and "ISE" are trademarks of Cisco Systems, Inc.

## License

[MIT](LICENSE)
