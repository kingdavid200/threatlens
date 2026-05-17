"""PDF and CSV report generation for ThreatLens investigations."""

from __future__ import annotations

import csv
import io
from datetime import datetime
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    HRFlowable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
)

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import config

_DARK = colors.HexColor("#0f172a")
_MID = colors.HexColor("#1e293b")
_BORDER = colors.HexColor("#334155")
_TEXT = colors.HexColor("#e2e8f0")
_MUTED = colors.HexColor("#94a3b8")
_SAFE = colors.HexColor(config.COLOUR_SAFE)
_SUSPICIOUS = colors.HexColor(config.COLOUR_SUSPICIOUS)
_MALICIOUS = colors.HexColor(config.COLOUR_MALICIOUS)

_VERDICT_COL = {
    config.VERDICT_SAFE: _SAFE,
    config.VERDICT_SUSPICIOUS: _SUSPICIOUS,
    config.VERDICT_MALICIOUS: _MALICIOUS,
}


def generate_pdf(
    indicator: str,
    itype: str,
    score: int,
    verdict: str,
    summary: str,
    breakdown: list[dict[str, Any]],
    vt: dict[str, Any] | None,
    abuse: dict[str, Any] | None,
    shodan: dict[str, Any] | None,
    whois: dict[str, Any] | None,
) -> bytes:
    """Return a PDF report as bytes."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4,
                            rightMargin=2*cm, leftMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm)
    styles = getSampleStyleSheet()
    elements = []

    title_style = ParagraphStyle("TL_Title", parent=styles["Title"],
                                 fontSize=22, textColor=_TEXT, spaceAfter=4)
    sub_style = ParagraphStyle("TL_Sub", parent=styles["Normal"],
                               fontSize=10, textColor=_MUTED, spaceAfter=2)
    h2_style = ParagraphStyle("TL_H2", parent=styles["Heading2"],
                              fontSize=13, textColor=_TEXT, spaceBefore=14, spaceAfter=4)
    body_style = ParagraphStyle("TL_Body", parent=styles["Normal"],
                                fontSize=9, textColor=colors.HexColor("#cbd5e1"), spaceAfter=3)

    verdict_colour = _VERDICT_COL.get(verdict, _TEXT)

    # Header
    elements.append(Paragraph(f"{config.APP_NAME} — {config.APP_TAGLINE}", title_style))
    elements.append(Paragraph(f"Investigation Report  ·  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", sub_style))
    elements.append(Spacer(1, 0.3*cm))
    elements.append(HRFlowable(width="100%", thickness=1, color=_BORDER))
    elements.append(Spacer(1, 0.3*cm))

    # Meta
    meta = [
        ["Indicator", indicator],
        ["Type", itype.upper()],
        ["Analysed", datetime.now().strftime("%Y-%m-%d %H:%M UTC")],
        ["Version", config.APP_VERSION],
    ]
    meta_t = Table(meta, colWidths=[3.5*cm, 13.5*cm])
    meta_t.setStyle(TableStyle([
        ("FONTNAME", (0,0), (-1,-1), "Helvetica"),
        ("FONTSIZE", (0,0), (-1,-1), 9),
        ("TEXTCOLOR", (0,0), (0,-1), _MUTED.clone()),
        ("TEXTCOLOR", (1,0), (1,-1), _TEXT.clone()),
        ("TOPPADDING", (0,0), (-1,-1), 3),
        ("BOTTOMPADDING", (0,0), (-1,-1), 3),
    ]))
    elements.append(meta_t)
    elements.append(Spacer(1, 0.5*cm))

    # Verdict box
    elements.append(Paragraph("Verdict", h2_style))
    v_data = [[
        Paragraph(f"<font size='20' color='{verdict_colour.hexval()}'><b>{verdict}</b></font>", styles["Normal"]),
        Paragraph(f"<font size='32' color='{verdict_colour.hexval()}'><b>{score}</b>/100</font>", styles["Normal"]),
    ]]
    v_t = Table(v_data, colWidths=[9*cm, 8*cm])
    v_t.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,-1), _MID),
        ("BOX", (0,0), (-1,-1), 0.5, _BORDER),
        ("TOPPADDING", (0,0), (-1,-1), 12),
        ("BOTTOMPADDING", (0,0), (-1,-1), 12),
        ("LEFTPADDING", (0,0), (-1,-1), 14),
    ]))
    elements.append(v_t)
    elements.append(Spacer(1, 0.3*cm))
    elements.append(Paragraph(summary, body_style))
    elements.append(Spacer(1, 0.4*cm))

    # Score breakdown
    if breakdown:
        elements.append(Paragraph("Score Breakdown", h2_style))
        bd_data = [["Source", "Signal", "Contribution", "Max Weight"]]
        for b in breakdown:
            bd_data.append([
                b["source"], b["label"],
                f"+{b['contribution']:.1f} pts", f"{b['weight']} pts",
            ])
        bd_t = Table(bd_data, colWidths=[3.5*cm, 9*cm, 2.5*cm, 2*cm])
        _style_table(bd_t)
        elements.append(bd_t)
        elements.append(Spacer(1, 0.4*cm))

    # VirusTotal
    if vt and vt.get("available"):
        elements.append(Paragraph("VirusTotal", h2_style))
        vt_rows = [["Metric", "Value"]]
        for label, key in [
            ("Detection", f"{vt.get('malicious',0)}/{vt.get('total_engines',0)} engines ({vt.get('detection_pct','')})"),
            ("Reputation", str(vt.get("reputation", ""))),
            ("Country", vt.get("country", "")),
            ("ASN", str(vt.get("asn", ""))),
            ("AS Owner", vt.get("as_owner", "")),
        ]:
            vt_rows.append([label, key])
        vt_t = Table(vt_rows, colWidths=[4*cm, 13*cm])
        _style_table(vt_t)
        elements.append(vt_t)
        elements.append(Spacer(1, 0.4*cm))

    # AbuseIPDB
    if abuse and abuse.get("available"):
        elements.append(Paragraph("AbuseIPDB", h2_style))
        ab_rows = [["Metric", "Value"],
                   ["Abuse Confidence", f"{abuse.get('abuse_confidence', 0)}%"],
                   ["Total Reports", str(abuse.get("total_reports", 0))],
                   ["ISP", abuse.get("isp", "")],
                   ["Country", abuse.get("country_code", "")],
                   ["Usage Type", abuse.get("usage_type", "")],
                   ["Last Reported", abuse.get("last_reported", "")]]
        ab_t = Table(ab_rows, colWidths=[4*cm, 13*cm])
        _style_table(ab_t)
        elements.append(ab_t)
        elements.append(Spacer(1, 0.4*cm))

    # Shodan
    if shodan and shodan.get("available"):
        elements.append(Paragraph("Shodan", h2_style))
        ports = ", ".join(str(p) for p in (shodan.get("open_ports") or [])[:20]) or "None"
        vulns = ", ".join(shodan.get("vulnerabilities") or []) or "None"
        sh_rows = [["Metric", "Value"],
                   ["Open Ports", ports],
                   ["Vulnerabilities (CVEs)", vulns],
                   ["Organisation", shodan.get("org", "")],
                   ["Country", shodan.get("country", "")],
                   ["OS", shodan.get("os", "") or "Unknown"]]
        sh_t = Table(sh_rows, colWidths=[4*cm, 13*cm])
        _style_table(sh_t)
        elements.append(sh_t)
        elements.append(Spacer(1, 0.4*cm))

    # WHOIS
    if whois and whois.get("available"):
        elements.append(Paragraph("WHOIS", h2_style))
        age_label = f"{whois.get('age_years', '?')} years ({whois.get('age_days', '?')} days)" if whois.get("age_days") else "Unknown"
        wh_rows = [["Metric", "Value"],
                   ["Registrar", whois.get("registrar", "")],
                   ["Created", whois.get("creation_date", "")],
                   ["Expires", whois.get("expiry_date", "")],
                   ["Domain Age", age_label],
                   ["Country", whois.get("country", "")],
                   ["Name Servers", ", ".join(whois.get("name_servers") or [])]]
        wh_t = Table(wh_rows, colWidths=[4*cm, 13*cm])
        _style_table(wh_t)
        elements.append(wh_t)

    # Footer
    elements.append(Spacer(1, 1*cm))
    elements.append(HRFlowable(width="100%", thickness=0.5, color=_BORDER))
    elements.append(Paragraph(
        f"{config.APP_NAME} v{config.APP_VERSION} — For portfolio and educational purposes only.",
        ParagraphStyle("Footer", parent=styles["Normal"], fontSize=7, textColor=_MUTED),
    ))

    doc.build(elements)
    return buf.getvalue()


def generate_csv(
    indicator: str,
    itype: str,
    score: int,
    verdict: str,
    breakdown: list[dict[str, Any]],
    vt: dict[str, Any] | None,
    abuse: dict[str, Any] | None,
    shodan: dict[str, Any] | None,
    whois: dict[str, Any] | None,
) -> str:
    """Return CSV report as a string."""
    out = io.StringIO()
    w = csv.writer(out)

    w.writerow([f"{config.APP_NAME} Investigation Report"])
    w.writerow(["Generated", datetime.now().isoformat()])
    w.writerow([])

    w.writerow(["SUMMARY"])
    w.writerow(["Indicator", indicator])
    w.writerow(["Type", itype])
    w.writerow(["Risk Score", score])
    w.writerow(["Verdict", verdict])
    w.writerow([])

    w.writerow(["SCORE BREAKDOWN"])
    w.writerow(["Source", "Signal", "Contribution", "Weight"])
    for b in breakdown:
        w.writerow([b["source"], b["label"], b["contribution"], b["weight"]])
    w.writerow([])

    if vt and vt.get("available"):
        w.writerow(["VIRUSTOTAL"])
        w.writerow(["Malicious", vt.get("malicious", 0)])
        w.writerow(["Suspicious", vt.get("suspicious", 0)])
        w.writerow(["Harmless", vt.get("harmless", 0)])
        w.writerow(["Total Engines", vt.get("total_engines", 0)])
        w.writerow(["Detection %", vt.get("detection_pct", "")])
        w.writerow([])

    if abuse and abuse.get("available"):
        w.writerow(["ABUSEIPDB"])
        w.writerow(["Abuse Confidence", abuse.get("abuse_confidence", 0)])
        w.writerow(["Total Reports", abuse.get("total_reports", 0)])
        w.writerow(["ISP", abuse.get("isp", "")])
        w.writerow(["Country", abuse.get("country_code", "")])
        w.writerow([])

    if shodan and shodan.get("available"):
        w.writerow(["SHODAN"])
        w.writerow(["Open Ports", ", ".join(str(p) for p in (shodan.get("open_ports") or []))])
        w.writerow(["CVEs", ", ".join(shodan.get("vulnerabilities") or [])])
        w.writerow(["Organisation", shodan.get("org", "")])
        w.writerow([])

    if whois and whois.get("available"):
        w.writerow(["WHOIS"])
        w.writerow(["Registrar", whois.get("registrar", "")])
        w.writerow(["Created", whois.get("creation_date", "")])
        w.writerow(["Domain Age (days)", whois.get("age_days", "")])
        w.writerow([])

    return out.getvalue()


def _style_table(t: Table) -> None:
    t.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), _MID),
        ("TEXTCOLOR", (0,0), (-1,0), _TEXT.clone()),
        ("FONTNAME", (0,0), (-1,0), "Helvetica-Bold"),
        ("FONTSIZE", (0,0), (-1,-1), 9),
        ("TEXTCOLOR", (0,1), (0,-1), _MUTED.clone()),
        ("TEXTCOLOR", (1,1), (1,-1), colors.HexColor("#cbd5e1")),
        ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.HexColor("#0f172a"), colors.HexColor("#1e293b")]),
        ("GRID", (0,0), (-1,-1), 0.3, _BORDER),
        ("TOPPADDING", (0,0), (-1,-1), 5),
        ("BOTTOMPADDING", (0,0), (-1,-1), 5),
        ("LEFTPADDING", (0,0), (-1,-1), 6),
    ]))
