"""Fictional demo data (RFC 5737 documentation addresses) to try the tool without any Cisco gear."""
from __future__ import annotations

import zlib

from .collect import empty_snapshot


def _dev(host, ip, platform, family, role, version, reach="Reachable", coll="Managed", reason=None):
    return {
        "id": f"demo-{host}", "hostname": host, "managementIpAddress": ip, "platformId": platform,
        "family": family, "role": role, "series": platform.split("-")[0], "softwareType": "IOS-XE",
        "softwareVersion": version, "serialNumber": f"FOC{zlib.crc32(host.encode()) % 10**8:08d}",
        "reachabilityStatus": reach, "reachabilityFailureReason": reason, "collectionStatus": coll,
        "upTime": "41 days, 3:12:09.00", "lastUpdated": "2026-12-01 08:00:00",
    }


def demo_snapshot() -> dict:
    sw = "Switches and Hubs"
    snap = empty_snapshot("demo")
    snap["dnac_devices"] = [
        _dev("core-sw-01", "192.0.2.1", "C9500-24Y4C", sw, "CORE", "17.9.4a"),
        _dev("core-sw-02", "192.0.2.2", "C9500-24Y4C", sw, "CORE", "17.9.4a"),
        _dev("dist-sw-01", "192.0.2.11", "C9300-48P, C9300-48P", sw, "DISTRIBUTION", "17.9.4a"),
        _dev("dist-sw-02", "192.0.2.12", "C9300-48P", sw, "DISTRIBUTION", "17.6.5"),
        _dev("dist-sw-03", "192.0.2.13", "C9300-48P", sw, "DISTRIBUTION", "17.9.4a"),
        _dev("acc-sw-01", "192.0.2.21", "C9200L-48P-4G", sw, "ACCESS", "17.9.4a"),
        _dev("acc-sw-02", "192.0.2.22", "C9200L-48P-4G", sw, "ACCESS", "17.9.4a"),
        _dev("acc-sw-03", "192.0.2.23", "C9200L-48P-4G", sw, "ACCESS", "17.9.4a"),
        _dev("acc-sw-04", "192.0.2.24", "C9200L-48P-4G", sw, "ACCESS", "17.9.4a"),
        _dev("acc-sw-05", "192.0.2.25", "C9200L-48P-4G", sw, "ACCESS", "17.9.4a",
             reach="Unreachable", coll="Could Not Synchronize", reason="SNMP timeout"),
        _dev("acc-sw-06", "192.0.2.26", "C9200L-48P-4G", sw, "ACCESS", "17.9.4a", coll="Partial Collection Failure"),
        _dev("wlc-01", "192.0.2.40", "C9800-40-K9", "Wireless Controller", "ACCESS", "17.9.4a"),
        _dev("rtr-01", "192.0.2.50", "ISR4451-X/K9", "Routers", "BORDER ROUTER", "17.6.5"),
    ]
    snap["ise_nodes"] = [
        {"hostname": "ise-pan-01", "fqdn": "ise-pan-01.example.com", "ipAddress": "198.51.100.10",
         "roles": "PrimaryAdmin, PrimaryMonitoring", "services": "Session, Profiler", "nodeStatus": "Connected"},
        {"hostname": "ise-psn-01", "fqdn": "ise-psn-01.example.com", "ipAddress": "198.51.100.11",
         "roles": "", "services": "Session, Profiler", "nodeStatus": "Connected"},
        {"hostname": "ise-psn-02", "fqdn": "ise-psn-02.example.com", "ipAddress": "198.51.100.12",
         "roles": "", "services": "Session, Profiler", "nodeStatus": "Disconnected"},
    ]
    covered = [d for d in snap["dnac_devices"] if d["hostname"] not in ("acc-sw-06", "wlc-01")]
    snap["ise_network_devices"] = [
        {"name": d["hostname"], "ips": [f"{d['managementIpAddress']}/32"], "profileName": "Cisco",
         "groups": "Location#All Locations; Device Type#All Device Types"} for d in covered
    ] + [{"name": "old-sw-99", "ips": ["198.51.100.99/32"], "profileName": "Cisco", "groups": ""}]
    return snap
