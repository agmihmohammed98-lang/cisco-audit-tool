"""Offline tests for collection, audit rules, reports and CLI (no network access)."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from openpyxl import load_workbook

from cisco_audit_tool import cli as audit
from cisco_audit_tool import collect as col
from cisco_audit_tool.config import Platform, Settings
from cisco_audit_tool.demo import demo_snapshot
from cisco_audit_tool.http import ApiError
from cisco_audit_tool.report import excel_bytes, pdf_bytes
from cisco_audit_tool.rules import run_rules, summarize


def by_rule(findings):
    out = {}
    for f in findings:
        out.setdefault(f.rule, []).append(f.item)
    return out


class Rules(unittest.TestCase):
    def setUp(self):
        self.snap = demo_snapshot()
        self.f = run_rules(self.snap)
        self.r = by_rule(self.f)

    def test_expected_findings_on_demo(self):
        self.assertEqual(self.r["dnac_unreachable"], ["acc-sw-05"])
        self.assertEqual(self.r["dnac_not_managed"], ["acc-sw-06"])  # acc-sw-05 not reported twice
        self.assertEqual(self.r["dnac_software_drift"], ["dist-sw-02"])  # stack platformId normalised
        self.assertEqual(self.r["ise_node_status"], ["ise-psn-02"])
        self.assertEqual(self.r["ise_admin_redundancy"], ["deployment"])
        self.assertEqual(sorted(self.r["dnac_missing_in_ise"]), ["acc-sw-06", "wlc-01"])
        self.assertEqual(self.r["ise_stale_nad"], ["old-sw-99"])

    def test_sorted_by_severity_and_summary(self):
        sev = [f.severity for f in self.f]
        self.assertEqual(sev, sorted(sev, key=["HIGH", "MEDIUM", "LOW"].index))
        s = summarize(self.snap, self.f)
        self.assertEqual((s["high"], s["medium"], s["low"]), (2, 4, 2))
        self.assertEqual((s["dnac_devices"], s["dnac_reachable"]), (13, 12))

    def test_no_drift_for_single_device_platform(self):
        self.assertNotIn("rtr-01", self.r.get("dnac_software_drift", []))

    def test_subnet_nad_covers_device_and_is_not_stale(self):
        snap = demo_snapshot()
        snap["ise_network_devices"].append({"name": "access-range", "ips": ["192.0.2.0/24"]})
        r = by_rule(run_rules(snap))
        self.assertNotIn("dnac_missing_in_ise", r)
        self.assertNotIn("access-range", r.get("ise_stale_nad", []))

    def test_cross_checks_skipped_when_one_side_missing(self):
        snap = demo_snapshot()
        snap["ise_network_devices"] = []
        self.assertNotIn("dnac_missing_in_ise", by_rule(run_rules(snap)))
        snap = demo_snapshot()
        snap["dnac_devices"] = []
        self.assertNotIn("ise_stale_nad", by_rule(run_rules(snap)))

    def test_empty_snapshot(self):
        self.assertEqual(run_rules(col.empty_snapshot("live")), [])


class FakeIse:
    def __init__(self):
        self.calls = []

    def get(self, path, params=None):
        self.calls.append(path)
        if path == "/api/v1/deployment/node":
            return {"response": [{"hostname": "n1", "roles": ["PrimaryAdmin"], "services": ["Session"], "nodeStatus": "Connected"}]}
        return {"NetworkDevice": {"name": "sw1", "NetworkDeviceIPList": [{"ipaddress": "192.0.2.1", "mask": 32}],
                                  "NetworkDeviceGroupList": ["Location#All Locations"]}}

    def ers_paged(self, path, size=100):
        yield from ({"id": f"id{i}", "name": f"sw{i}"} for i in range(3))


class Collect(unittest.TestCase):
    def test_ise_collectors(self):
        c = FakeIse()
        nodes = col.collect_ise_nodes(c)
        self.assertEqual(nodes[0]["roles"], "PrimaryAdmin")
        nads = col.collect_ise_network_devices(c, limit=2)
        self.assertEqual(len(nads), 2)
        self.assertEqual(nads[0]["ips"], ["192.0.2.1/32"])
        self.assertIn("/ers/config/networkdevice/id1", c.calls)

    def test_dnac_collector_keeps_only_known_fields(self):
        class FakeDnac:
            def get_paged(self, path):
                yield {"hostname": "a", "managementIpAddress": "192.0.2.1", "secretThing": "x"}
        devs = col.collect_dnac_devices(FakeDnac())
        self.assertEqual(devs[0]["hostname"], "a")
        self.assertNotIn("secretThing", devs[0])

    def test_platform_error_is_recorded_not_raised(self):
        st = Settings(Platform("Catalyst Center", "https://dnac.example.com", "u", "p"),
                      Platform("ISE", "", "", ""), None, 5)
        with mock.patch.object(col, "collect_dnac_devices", side_effect=ApiError("HTTP 401")):
            snap = col.collect(st)
        self.assertEqual(snap["dnac_devices"], [])
        self.assertIn("HTTP 401", snap["errors"][0])

    def test_snapshot_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            p = col.save_snapshot(demo_snapshot(), Path(d))
            self.assertEqual(col.load_snapshot(p)["source"], "demo")
            self.assertEqual(col.list_snapshots(Path(d)), [p])


class Reports(unittest.TestCase):
    def test_excel_sheets_and_rows(self):
        snap = demo_snapshot()
        f = run_rules(snap)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "r.xlsx"
            p.write_bytes(excel_bytes(snap, f))
            wb = load_workbook(p)
            self.assertEqual(wb.sheetnames, ["Summary", "Findings", "Catalyst Center", "ISE nodes", "ISE network devices"])
            self.assertEqual(wb["Findings"].max_row, len(f) + 1)
            self.assertEqual(wb["Catalyst Center"].max_row, 14)

    def test_pdf_is_generated(self):
        snap = demo_snapshot()
        data = pdf_bytes(snap, run_rules(snap))
        self.assertTrue(data.startswith(b"%PDF"))
        self.assertGreater(len(data), 2000)

    def test_reports_with_no_data(self):
        snap = col.empty_snapshot("live")
        self.assertTrue(pdf_bytes(snap, []).startswith(b"%PDF"))
        self.assertTrue(excel_bytes(snap, []).startswith(b"PK"))


class Cli(unittest.TestCase):
    def test_demo_run_and_fail_on(self):
        with tempfile.TemporaryDirectory() as d, mock.patch("builtins.print"):
            args = ["--demo", "--out", d, "--data", d]
            self.assertEqual(audit.main(args), 0)
            self.assertEqual(audit.main(args + ["--fail-on", "high"]), 1)
            snap_file = next(Path(d).glob("snapshot_demo_*.json"))
            self.assertEqual(json.loads(snap_file.read_text(encoding="utf-8"))["source"], "demo")
            self.assertTrue(list(Path(d).glob("audit_demo_*.xlsx")))
            self.assertTrue(list(Path(d).glob("audit_demo_*.pdf")))
            self.assertEqual(audit.main(["--snapshot", str(snap_file), "--out", d, "--formats", "xlsx"]), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
