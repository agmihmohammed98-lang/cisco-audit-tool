"""Streamlit dashboard:  streamlit run dashboard.py

Reads snapshots saved by audit.py in data/ (or the built-in demo data). It never calls the Cisco APIs itself.
"""
from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

from cisco_audit_tool.collect import list_snapshots, load_snapshot
from cisco_audit_tool.config import BASE_DIR
from cisco_audit_tool.demo import demo_snapshot
from cisco_audit_tool.report import excel_bytes, findings_frame, pdf_bytes
from cisco_audit_tool.rules import run_rules, summarize

SEV_COLOR = {"HIGH": "#dc3545", "MEDIUM": "#ffc107", "LOW": "#17a2b8"}

st.set_page_config(page_title="Cisco audit", page_icon="🛡️", layout="wide")
st.title("Cisco Catalyst Center & ISE audit")

snapshots = list_snapshots(BASE_DIR / "data")
choice = st.sidebar.selectbox("Snapshot", ["Demo data"] + [p.name for p in snapshots])
snap = demo_snapshot() if choice == "Demo data" else load_snapshot(BASE_DIR / "data" / choice)
st.sidebar.caption("Create a snapshot with `python audit.py` (read-only collection).")

findings = run_rules(snap)
s = summarize(snap, findings)
st.caption(f"Collected at {s['collected_at']} · source: {s['source']}")
for e in s["errors"]:
    st.error(e)

c = st.columns(5)
c[0].metric("Catalyst Center devices", s["dnac_devices"])
c[1].metric("Reachable", s["dnac_reachable"], delta=s["dnac_reachable"] - s["dnac_devices"] or None)
c[2].metric("ISE nodes", s["ise_nodes"])
c[3].metric("HIGH findings", s["high"])
c[4].metric("MEDIUM / LOW", f"{s['medium']} / {s['low']}")

tab_f, tab_d, tab_i = st.tabs(["Findings", "Catalyst Center", "ISE"])

with tab_f:
    fdf = findings_frame(findings)
    sev = st.multiselect("Severity", ["HIGH", "MEDIUM", "LOW"], default=["HIGH", "MEDIUM", "LOW"])
    view = fdf[fdf["severity"].isin(sev)]
    if not fdf.empty:
        counts = fdf.groupby(["rule", "severity"]).size().reset_index(name="count")
        st.plotly_chart(px.bar(counts, x="count", y="rule", color="severity", orientation="h",
                               color_discrete_map=SEV_COLOR), width="stretch")
    st.dataframe(view, width="stretch", hide_index=True)
    d1, d2 = st.columns(2)
    d1.download_button("Download Excel report", excel_bytes(snap, findings), "cisco_audit.xlsx",
                       "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    d2.download_button("Download PDF report", pdf_bytes(snap, findings), "cisco_audit.pdf", "application/pdf")

with tab_d:
    ddf = pd.DataFrame(snap.get("dnac_devices", []))
    if ddf.empty:
        st.info("No Catalyst Center data in this snapshot.")
    else:
        ddf["platform"] = ddf["platformId"].fillna("unknown").str.split(",").str[0].str.strip()
        a, b = st.columns(2)
        a.plotly_chart(px.pie(ddf, names="reachabilityStatus", title="Reachability"), width="stretch")
        vers = ddf.groupby(["platform", "softwareVersion"]).size().reset_index(name="devices")
        b.plotly_chart(px.bar(vers, x="platform", y="devices", color="softwareVersion",
                              title="Software versions per platform"), width="stretch")
        st.dataframe(ddf, width="stretch", hide_index=True)

with tab_i:
    st.subheader("Nodes")
    st.dataframe(pd.DataFrame(snap.get("ise_nodes", [])), width="stretch", hide_index=True)
    st.subheader("Network devices")
    nads = [{**d, "ips": ", ".join(d.get("ips", []))} for d in snap.get("ise_network_devices", [])]
    st.dataframe(pd.DataFrame(nads), width="stretch", hide_index=True)
