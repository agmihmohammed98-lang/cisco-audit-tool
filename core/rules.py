"""Audit rules: pure functions over a snapshot, no network access."""
from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from typing import Callable, Iterable

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}


@dataclass(frozen=True)
class Finding:
    severity: str        # HIGH / MEDIUM / LOW
    rule: str
    source: str          # Catalyst Center / ISE / Cross-check
    item: str
    message: str
    recommendation: str

    def to_dict(self) -> dict:
        return asdict(self)


def _platform(dev: dict) -> str:
    """Stacks report 'C9300-48P, C9300-48P': keep the first member."""
    return (dev.get("platformId") or "unknown").split(",")[0].strip()


# --- Catalyst Center -----------------------------------------------------------
def dnac_unreachable(snap: dict) -> Iterable[Finding]:
    for d in snap.get("dnac_devices", []):
        if (d.get("reachabilityStatus") or "").lower() != "reachable":
            reason = d.get("reachabilityFailureReason") or "no reason reported"
            yield Finding("HIGH", "dnac_unreachable", "Catalyst Center", d.get("hostname") or d.get("managementIpAddress"),
                          f"Device is {d.get('reachabilityStatus') or 'unknown'} ({reason})",
                          "Check connectivity, SNMP/SSH/NETCONF credentials and ACLs from Catalyst Center.")


def dnac_not_managed(snap: dict) -> Iterable[Finding]:
    ok = {"managed", "in progress"}
    for d in snap.get("dnac_devices", []):
        if (d.get("reachabilityStatus") or "").lower() != "reachable":
            continue  # already reported by dnac_unreachable
        status = d.get("collectionStatus") or "unknown"
        if status.lower() not in ok:
            yield Finding("MEDIUM", "dnac_not_managed", "Catalyst Center", d.get("hostname"),
                          f"Inventory collection status is '{status}'",
                          "Resync the device and review the collection error in Catalyst Center.")


def dnac_software_drift(snap: dict) -> Iterable[Finding]:
    groups: dict[str, list[dict]] = defaultdict(list)
    for d in snap.get("dnac_devices", []):
        if d.get("softwareVersion"):
            groups[_platform(d)].append(d)
    for platform, devs in sorted(groups.items()):
        versions = Counter(d["softwareVersion"] for d in devs)
        if len(devs) < 2 or len(versions) < 2:
            continue
        reference, count = versions.most_common(1)[0]
        for d in devs:
            if d["softwareVersion"] != reference:
                yield Finding("MEDIUM", "dnac_software_drift", "Catalyst Center", d.get("hostname"),
                              f"Runs {d['softwareVersion']} while {count}/{len(devs)} {platform} devices run {reference}",
                              "Align the software image (SWIM golden image) across the same platform.")


# --- ISE -----------------------------------------------------------------------
def ise_node_status(snap: dict) -> Iterable[Finding]:
    for n in snap.get("ise_nodes", []):
        if (n.get("nodeStatus") or "").lower() != "connected":
            yield Finding("HIGH", "ise_node_status", "ISE", n.get("hostname"),
                          f"Node status is '{n.get('nodeStatus') or 'unknown'}' (roles: {n.get('roles') or '-'})",
                          "Check node services, replication and certificates in Administration > Deployment.")


def ise_admin_redundancy(snap: dict) -> Iterable[Finding]:
    nodes = snap.get("ise_nodes", [])
    if nodes and not any("secondaryadmin" in (n.get("roles") or "").lower().replace(" ", "") for n in nodes):
        yield Finding("LOW", "ise_admin_redundancy", "ISE", "deployment",
                      f"No Secondary Admin node among {len(nodes)} node(s)",
                      "Consider a secondary PAN for high availability of the admin persona.")


# --- Cross-check -----------------------------------------------------------------
def _networks(nad: dict) -> list:
    nets = []
    for cidr in nad.get("ips", []):
        try:
            nets.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            pass
    return nets


def dnac_missing_in_ise(snap: dict) -> Iterable[Finding]:
    nads = snap.get("ise_network_devices", [])
    if not nads:
        return  # ISE inventory not collected: nothing to compare
    nets = [n for nad in nads for n in _networks(nad)]
    for d in snap.get("dnac_devices", []):
        try:
            ip = ipaddress.ip_address(d.get("managementIpAddress") or "")
        except ValueError:
            continue
        if not any(ip in n for n in nets):
            yield Finding("MEDIUM", "dnac_missing_in_ise", "Cross-check", d.get("hostname"),
                          f"Management IP {ip} is not covered by any ISE network device",
                          "Add the device to ISE (RADIUS/TACACS+) or confirm it does not need network access control.")


def ise_stale_nad(snap: dict) -> Iterable[Finding]:
    devs = snap.get("dnac_devices", [])
    if not devs:
        return  # Catalyst Center inventory not collected
    known = set()
    for d in devs:
        try:
            known.add(ipaddress.ip_address(d.get("managementIpAddress") or ""))
        except ValueError:
            pass
    for nad in snap.get("ise_network_devices", []):
        hosts = [n for n in _networks(nad) if n.num_addresses == 1]  # subnets cannot be judged
        if hosts and not any(h.network_address in known for h in hosts):
            yield Finding("LOW", "ise_stale_nad", "Cross-check", nad.get("name"),
                          f"ISE network device {', '.join(map(str, hosts))} is unknown to Catalyst Center",
                          "Remove it from ISE if decommissioned, or onboard it in Catalyst Center.")


RULES: list[Callable[[dict], Iterable[Finding]]] = [
    dnac_unreachable, dnac_not_managed, dnac_software_drift,
    ise_node_status, ise_admin_redundancy,
    dnac_missing_in_ise, ise_stale_nad,
]


def run_rules(snap: dict) -> list[Finding]:
    findings = [f for rule in RULES for f in rule(snap)]
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.rule, str(f.item)))


def summarize(snap: dict, findings: list[Finding]) -> dict:
    sev = Counter(f.severity for f in findings)
    devs = snap.get("dnac_devices", [])
    return {
        "collected_at": snap.get("collected_at"),
        "source": snap.get("source"),
        "dnac_devices": len(devs),
        "dnac_reachable": sum((d.get("reachabilityStatus") or "").lower() == "reachable" for d in devs),
        "ise_nodes": len(snap.get("ise_nodes", [])),
        "ise_network_devices": len(snap.get("ise_network_devices", [])),
        "findings": len(findings),
        "high": sev.get("HIGH", 0),
        "medium": sev.get("MEDIUM", 0),
        "low": sev.get("LOW", 0),
        "errors": list(snap.get("errors", [])),
    }
