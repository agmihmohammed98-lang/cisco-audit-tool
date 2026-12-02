"""Excel and PDF reports built from a snapshot and its findings."""
from __future__ import annotations

from io import BytesIO
from pathlib import Path
from typing import BinaryIO

import pandas as pd
from openpyxl.styles import Font, PatternFill
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .rules import Finding, summarize

SEV_COLORS = {"HIGH": "F8D7DA", "MEDIUM": "FFF3CD", "LOW": "D1ECF1"}
FINDING_COLS = ["severity", "rule", "source", "item", "message", "recommendation"]


def findings_frame(findings: list[Finding]) -> pd.DataFrame:
    return pd.DataFrame([f.to_dict() for f in findings], columns=FINDING_COLS)


def _ise_devices_frame(snap: dict) -> pd.DataFrame:
    rows = [{**d, "ips": ", ".join(d.get("ips", []))} for d in snap.get("ise_network_devices", [])]
    return pd.DataFrame(rows, columns=["name", "ips", "profileName", "groups"])


# --- Excel -------------------------------------------------------------------------
def write_excel(snap: dict, findings: list[Finding], target: str | Path | BinaryIO) -> None:
    summary = summarize(snap, findings)
    summary_df = pd.DataFrame(
        [(k, "; ".join(v) if isinstance(v, list) else v) for k, v in summary.items()], columns=["metric", "value"]
    )
    sheets = {
        "Summary": summary_df,
        "Findings": findings_frame(findings),
        "Catalyst Center": pd.DataFrame(snap.get("dnac_devices", [])),
        "ISE nodes": pd.DataFrame(snap.get("ise_nodes", [])),
        "ISE network devices": _ise_devices_frame(snap),
    }
    with pd.ExcelWriter(target, engine="openpyxl") as xw:
        for name, df in sheets.items():
            df.to_excel(xw, sheet_name=name, index=False)
            ws = xw.sheets[name]
            for cell in ws[1]:
                cell.font = Font(bold=True)
            ws.freeze_panes = "A2"
            if len(df.columns):
                ws.auto_filter.ref = ws.dimensions
            for i, col in enumerate(df.columns, start=1):
                width = max([len(str(col))] + [len(str(v)) for v in df[col].head(500)]) + 2
                ws.column_dimensions[ws.cell(1, i).column_letter].width = min(width, 70)
            if name == "Findings":
                for row in ws.iter_rows(min_row=2):
                    color = SEV_COLORS.get(row[0].value)
                    if color:
                        row[0].fill = PatternFill("solid", fgColor=color)


def excel_bytes(snap: dict, findings: list[Finding]) -> bytes:
    buf = BytesIO()
    write_excel(snap, findings, buf)
    return buf.getvalue()


# --- PDF ---------------------------------------------------------------------------
def write_pdf(snap: dict, findings: list[Finding], target: str | Path | BinaryIO, max_rows: int = 300) -> None:
    s = summarize(snap, findings)
    st = getSampleStyleSheet()
    cell = st["BodyText"].clone("cell", fontSize=8, leading=10)
    doc = SimpleDocTemplate(str(target) if isinstance(target, Path) else target, pagesize=landscape(A4), leftMargin=1.5 * cm, rightMargin=1.5 * cm,
                            topMargin=1.5 * cm, bottomMargin=1.5 * cm, title="Cisco audit report")
    story = [
        Paragraph("Cisco Catalyst Center &amp; ISE audit report", st["Title"]),
        Paragraph(f"Collected at {s['collected_at']} (source: {s['source']})", st["Normal"]),
        Spacer(1, 0.4 * cm),
    ]
    kpis = [
        ["Catalyst Center devices", s["dnac_devices"], "Reachable", s["dnac_reachable"]],
        ["ISE nodes", s["ise_nodes"], "ISE network devices", s["ise_network_devices"]],
        ["Findings HIGH", s["high"], "MEDIUM / LOW", f"{s['medium']} / {s['low']}"],
    ]
    t = Table(kpis, colWidths=[6 * cm, 3 * cm, 6 * cm, 3 * cm])
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                           ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                           ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold")]))
    story += [t, Spacer(1, 0.4 * cm)]
    for err in s["errors"]:
        story.append(Paragraph(f"<font color='red'>Collection error: {err}</font>", st["Normal"]))

    story.append(Paragraph("Findings", st["Heading2"]))
    if not findings:
        story.append(Paragraph("No finding.", st["Normal"]))
    else:
        header = ["Severity", "Source", "Item", "Message", "Recommendation"]
        rows = [header] + [
            [f.severity, f.source, Paragraph(str(f.item), cell), Paragraph(f.message, cell), Paragraph(f.recommendation, cell)]
            for f in findings[:max_rows]
        ]
        ft = Table(rows, colWidths=[2 * cm, 2.6 * cm, 4 * cm, 8.4 * cm, 9.6 * cm], repeatRows=1)
        style = [("GRID", (0, 0), (-1, -1), 0.3, colors.grey),
                 ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#343A40")),
                 ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                 ("FONTSIZE", (0, 0), (-1, -1), 8), ("VALIGN", (0, 0), (-1, -1), "TOP")]
        for i, f in enumerate(findings[:max_rows], start=1):
            style.append(("BACKGROUND", (0, i), (0, i), colors.HexColor("#" + SEV_COLORS.get(f.severity, "FFFFFF"))))
        ft.setStyle(TableStyle(style))
        story.append(ft)
        if len(findings) > max_rows:
            story.append(Paragraph(f"... {len(findings) - max_rows} more findings in the Excel report.", st["Normal"]))
    doc.build(story)


def pdf_bytes(snap: dict, findings: list[Finding]) -> bytes:
    buf = BytesIO()
    write_pdf(snap, findings, buf)
    return buf.getvalue()
