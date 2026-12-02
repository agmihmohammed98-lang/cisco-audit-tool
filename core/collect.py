"""Read-only inventory collection from Catalyst Center and ISE, saved as a JSON snapshot."""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import Settings
from .dnac import DnacClient
from .http import ApiError
from .ise import IseClient

log = logging.getLogger("cisco_audit")

DNAC_FIELDS = (
    "id", "hostname", "managementIpAddress", "platformId", "family", "role", "series",
    "softwareType", "softwareVersion", "serialNumber", "reachabilityStatus",
    "reachabilityFailureReason", "collectionStatus", "upTime", "lastUpdated",
)


def empty_snapshot(source: str) -> dict[str, Any]:
    return {
        "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": source,
        "dnac_devices": [],
        "ise_nodes": [],
        "ise_network_devices": [],
        "errors": [],
    }


# --- Catalyst Center ---------------------------------------------------------
def collect_dnac_devices(client: DnacClient) -> list[dict]:
    return [{k: d.get(k) for k in DNAC_FIELDS} for d in client.get_paged("/dna/intent/api/v1/network-device")]


# --- ISE -----------------------------------------------------------------------
def _join(v: Any) -> str:
    return ", ".join(str(x) for x in v) if isinstance(v, (list, tuple)) else (v or "")


def collect_ise_nodes(client: IseClient) -> list[dict]:
    nodes = client.get("/api/v1/deployment/node").get("response", [])
    return [
        {
            "hostname": n.get("hostname"),
            "fqdn": n.get("fqdn"),
            "ipAddress": n.get("ipAddress"),
            "roles": _join(n.get("roles")),
            "services": _join(n.get("services")),
            "nodeStatus": n.get("nodeStatus"),
        }
        for n in nodes
    ]


def collect_ise_network_devices(client: IseClient, limit: int | None = None) -> list[dict]:
    """ERS list only returns id/name, so each device detail is read (one GET per device)."""
    out = []
    for i, r in enumerate(client.ers_paged("/ers/config/networkdevice")):
        if limit is not None and i >= limit:
            log.warning("ISE network devices: stopped at limit=%s", limit)
            break
        d = client.get(f"/ers/config/networkdevice/{r['id']}").get("NetworkDevice", {})
        out.append(
            {
                "name": d.get("name") or r.get("name"),
                "ips": [f"{x.get('ipaddress')}/{x.get('mask', 32)}" for x in d.get("NetworkDeviceIPList") or []],
                "profileName": d.get("profileName"),
                "groups": "; ".join(d.get("NetworkDeviceGroupList") or []),
            }
        )
    return out


# --- Orchestration -------------------------------------------------------------
def collect(settings: Settings, ise_device_limit: int | None = None) -> dict[str, Any]:
    """Collect everything that is configured. A failing platform is recorded in 'errors', not raised."""
    snap = empty_snapshot("live")
    if settings.dnac.configured:
        try:
            snap["dnac_devices"] = collect_dnac_devices(DnacClient(settings.dnac, settings.ca_bundle, settings.timeout))
        except ApiError as e:
            snap["errors"].append(f"Catalyst Center: {e}")
    if settings.ise.configured:
        ise = IseClient(settings.ise, settings.ca_bundle, settings.timeout)
        for key, fn in (("ise_nodes", collect_ise_nodes),
                        ("ise_network_devices", lambda c: collect_ise_network_devices(c, ise_device_limit))):
            try:
                snap[key] = fn(ise)
            except ApiError as e:
                snap["errors"].append(f"ISE ({key}): {e}")
    if not (settings.dnac.configured or settings.ise.configured):
        snap["errors"].append("No platform configured in .env")
    return snap


def save_snapshot(snap: dict, directory: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    stamp = snap["collected_at"].replace(":", "").replace("-", "")[:15]
    path = directory / f"snapshot_{snap['source']}_{stamp}.json"
    path.write_text(json.dumps(snap, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def load_snapshot(path: Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def list_snapshots(directory: Path) -> list[Path]:
    return sorted(Path(directory).glob("snapshot_*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
