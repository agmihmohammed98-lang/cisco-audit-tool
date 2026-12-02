# cisco-audit-tool

**Read-only audit toolkit for Cisco Catalyst Center (DNA Center) and Cisco ISE.**

It connects to the Catalyst Center Intent API and the ISE ERS, OpenAPI and MnT APIs, collects inventory and configuration data, and is designed to produce audit reports (Excel, PDF and a Streamlit dashboard) **without ever changing anything on the network**.

> **Status: early stage (v0.1).** Works end to end: collection, 7 audit rules, Excel and PDF reports, and a Streamlit dashboard, all covered by offline tests. It has been tested against fictional demo data, not yet against many real deployments. Feedback is welcome.

[![tests](https://github.com/agmihmohammed98-lang/cisco-audit-tool/actions/workflows/tests.yml/badge.svg)](https://github.com/agmihmohammed98-lang/cisco-audit-tool/actions/workflows/tests.yml)
[![PyPI](https://img.shields.io/pypi/v/cisco-audit-tool)](https://pypi.org/project/cisco-audit-tool/)

**Try it in 30 seconds, no Cisco gear needed:**

```bash
pip install "cisco-audit-tool[dashboard]"
cisco-audit --demo            # Excel and PDF reports in ./reports
cisco-audit-dashboard         # dashboard, "Demo data" is preselected
```

## Audit rules

| Rule | Severity | What it detects |
|---|---|---|
| `dnac_unreachable` | HIGH | Catalyst Center device not reachable (with the failure reason) |
| `dnac_not_managed` | MEDIUM | Reachable device whose inventory collection is failing |
| `dnac_software_drift` | MEDIUM | Device running a different version from most devices of the same platform (stacks are handled) |
| `ise_node_status` | HIGH | ISE node not `Connected` |
| `ise_admin_redundancy` | LOW | No Secondary Admin node in the deployment |
| `dnac_missing_in_ise` | MEDIUM | **Cross-check:** device managed by Catalyst Center but not defined in ISE (no RADIUS/TACACS+). ISE subnets are taken into account. |
| `ise_stale_nad` | LOW | **Cross-check:** ISE network device (single host) unknown to Catalyst Center, possibly decommissioned |

Rules are plain Python functions in [`cisco_audit_tool/rules.py`](cisco_audit_tool/rules.py) that take a snapshot and return findings, so adding one only takes a few lines.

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

From PyPI:

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate   |   Linux/macOS: source .venv/bin/activate
pip install cisco-audit-tool              # CLI and reports
pip install "cisco-audit-tool[dashboard]" # + Streamlit dashboard
```

Then create a working folder with a `.env` file, using [`.env.example`](.env.example) as a template. The tool reads `.env` and writes `data/` and `reports/` in the **current directory**. Set `CISCO_AUDIT_HOME` to use another folder.

From source:

```bash
git clone https://github.com/agmihmohammed98-lang/cisco-audit-tool.git
cd cisco-audit-tool
pip install -e ".[dashboard]"
cp .env.example .env      # then fill in URLs and credentials
```

| Command | From a git clone |
|---|---|
| `cisco-audit` | `python audit.py` |
| `cisco-audit-check` | `python check_env.py` |
| `cisco-audit-dashboard` | `streamlit run dashboard.py` |

## Usage

### Run an audit

```bash
python audit.py                       # live read-only collection using .env, then rules and reports
python audit.py --snapshot data/snapshot_live_XXXX.json   # re-audit a saved snapshot offline
python audit.py --formats pdf         # only the PDF report
python audit.py --ise-device-limit 200  # cap ISE device detail calls (1 GET per device)
python audit.py --fail-on high        # exit code 1 if a HIGH finding exists (cron/CI)
```

Each run saves a JSON snapshot in `data/` and writes the reports in `reports/`. Both folders are git-ignored, because they contain your inventory.

### Dashboard

```bash
streamlit run dashboard.py
```

The dashboard only reads the snapshots and never calls the Cisco APIs. It shows KPIs, findings with a severity filter, reachability, software versions per platform and the ISE inventory, and offers Excel and PDF downloads.

### Check the environment

Check the environment, which makes no API calls and uses no credentials:

```bash
python check_env.py
```

This checks the Python version, the installed packages and the `.env` file. It also runs a TCP and TLS handshake against each controller, with full certificate verification.

Use the clients from Python:

```python
from cisco_audit_tool.config import load_settings
from cisco_audit_tool.dnac import DnacClient
from cisco_audit_tool.ise import IseClient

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
- [x] Inventory collection: Catalyst Center devices, ISE nodes, ISE network devices
- [x] 7 audit rules, including Catalyst Center and ISE cross-checks
- [x] Excel and PDF reports
- [x] Streamlit dashboard and demo mode
- [ ] More data: sites, interfaces, ISE endpoints, policy sets, certificate expiry
- [ ] More rules: end-of-life software, ISE certificate expiry, unused policy sets
- [ ] Trend comparison between two snapshots
- [x] PyPI package (`pip install cisco-audit-tool`) and CI on Linux/Windows, Python 3.10–3.13

## Contributing

Issues and pull requests are welcome. Please keep the read-only guarantee intact and add an offline test for every new API call.

## Disclaimer

Not affiliated with or endorsed by Cisco Systems. "Cisco", "Catalyst Center" and "ISE" are trademarks of Cisco Systems, Inc.

## License

[MIT](LICENSE)
