"""Command line: collect (read-only), run audit rules, write Excel/PDF reports.

Examples:
    python audit.py --demo                      # fictional data, no Cisco gear needed
    python audit.py                             # live collection using .env
    python audit.py --snapshot data/snapshot_live_20261202T101500.json
    python audit.py --fail-on high              # exit code 1 if any HIGH finding (CI / scheduled runs)
"""
from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from core.collect import collect, load_snapshot, save_snapshot
from core.config import BASE_DIR, load_settings
from core.demo import demo_snapshot
from core.report import write_excel, write_pdf
from core.rules import SEVERITY_ORDER, run_rules, summarize


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Read-only audit of Cisco Catalyst Center and ISE")
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--demo", action="store_true", help="use fictional demo data")
    src.add_argument("--snapshot", type=Path, help="re-audit an existing snapshot JSON instead of collecting")
    ap.add_argument("--out", type=Path, default=BASE_DIR / "reports", help="report directory (default: reports/)")
    ap.add_argument("--data", type=Path, default=BASE_DIR / "data", help="snapshot directory (default: data/)")
    ap.add_argument("--formats", default="xlsx,pdf", help="comma list: xlsx,pdf (default: both)")
    ap.add_argument("--ise-device-limit", type=int, default=None, help="max ISE network devices to read")
    ap.add_argument("--fail-on", choices=["high", "medium", "low"], help="exit 1 if a finding of this severity or worse exists")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.WARNING, format="%(levelname)s %(message)s")

    if a.snapshot:
        snap = load_snapshot(a.snapshot)
    else:
        snap = demo_snapshot() if a.demo else collect(load_settings(), a.ise_device_limit)
        print(f"Snapshot saved: {save_snapshot(snap, a.data)}")

    findings = run_rules(snap)
    s = summarize(snap, findings)
    a.out.mkdir(parents=True, exist_ok=True)
    base = a.out / f"audit_{snap['source']}_{snap['collected_at'].replace(':', '').replace('-', '')[:15]}"
    formats = {f.strip().lower() for f in a.formats.split(",") if f.strip()}
    if "xlsx" in formats:
        write_excel(snap, findings, base.with_suffix(".xlsx"))
        print(f"Excel report: {base.with_suffix('.xlsx')}")
    if "pdf" in formats:
        write_pdf(snap, findings, str(base.with_suffix(".pdf")))
        print(f"PDF report:   {base.with_suffix('.pdf')}")

    print(f"\nCatalyst Center devices: {s['dnac_devices']} ({s['dnac_reachable']} reachable) | "
          f"ISE nodes: {s['ise_nodes']} | ISE network devices: {s['ise_network_devices']}")
    print(f"Findings: {s['findings']}  (HIGH {s['high']}, MEDIUM {s['medium']}, LOW {s['low']})")
    for f in findings:
        print(f"  [{f.severity:<6}] {f.source:<15} {str(f.item):<15} {f.message}")
    for e in s["errors"]:
        print(f"  [ERROR ] {e}", file=sys.stderr)

    if a.fail_on:
        limit = SEVERITY_ORDER[a.fail_on.upper()]
        if any(SEVERITY_ORDER[f.severity] <= limit for f in findings):
            return 1
    return 2 if s["errors"] and not (s["dnac_devices"] or s["ise_nodes"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
