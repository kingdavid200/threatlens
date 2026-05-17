"""
ThreatLens — Threat Intelligence Dashboard
"""

from __future__ import annotations

import sys
import time
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT))

import config
from src import (
    abuseipdb_client,
    database,
    input_analyzer,
    report_generator,
    scoring_engine,
    shodan_client,
    virustotal_client,
    visualizations,
    whois_client,
)
from src.ui import (
    inject_css,
    verdict_tag,
    score_colour,
    score_bar,
    kv_table,
    stat_row,
    section_label,
    source_tag,
    breakdown_rows,
    port_tags,
    cve_tags,
    SURFACE, BORDER, TEXT_PRIMARY, TEXT_SECONDARY, TEXT_MUTED,
    SAFE_FG, SUSPICIOUS_FG, MALICIOUS_FG,
)
from src.utils import truncate

# ── Bootstrap ─────────────────────────────────────────────────────────────────

database.initialise()

st.set_page_config(
    page_title="ThreatLens",
    page_icon=None,
    layout="wide",
    initial_sidebar_state="expanded",
)

inject_css()

# ── Backend helpers ───────────────────────────────────────────────────────────

def _run_analysis(indicator: str, itype: str) -> dict[str, Any]:
    vt = virustotal_client.query(indicator, itype)

    abuse: dict | None = None
    if itype == "ip":
        abuse = abuseipdb_client.query(indicator)

    shodan: dict | None = None
    if itype == "ip":
        shodan = shodan_client.query_ip(indicator)
    elif itype in ("domain", "url"):
        shodan = shodan_client.query_domain(indicator)

    whois: dict | None = None
    if itype in ("domain", "url"):
        whois = whois_client.query(indicator)

    result = scoring_engine.compute(vt, abuse, shodan, whois, itype)

    row_id = database.save(
        indicator=indicator,
        itype=itype,
        score=result.score,
        verdict=result.verdict,
        vt=vt,
        abuse=abuse,
        shodan=shodan,
        whois=whois,
        summary=result.summary,
        breakdown=result.breakdown,
    )

    return {
        "row_id": row_id,
        "indicator": indicator,
        "itype": itype,
        "score": result.score,
        "verdict": result.verdict,
        "colour": result.colour,
        "summary": result.summary,
        "breakdown": result.breakdown,
        "vt": vt,
        "abuse": abuse,
        "shodan": shodan,
        "whois": whois,
    }


def _load_from_db(row_id: int) -> dict[str, Any] | None:
    row = database.get_by_id(row_id)
    if not row:
        return None
    score = row["score"]
    verdict = row["verdict"]
    colour = (
        config.COLOUR_SAFE if score <= config.SCORE_SAFE
        else config.COLOUR_SUSPICIOUS if score <= config.SCORE_SUSPICIOUS
        else config.COLOUR_MALICIOUS
    )
    return {
        "row_id": row_id,
        "indicator": row["indicator"],
        "itype": row["itype"],
        "score": score,
        "verdict": verdict,
        "colour": colour,
        "summary": row.get("summary", ""),
        "breakdown": row.get("breakdown") or [],
        "vt": row.get("vt_data"),
        "abuse": row.get("abuse_data"),
        "shodan": row.get("shodan_data"),
        "whois": row.get("whois_data"),
    }


# ── Sidebar ───────────────────────────────────────────────────────────────────

with st.sidebar:
    # App identity
    st.markdown(f"""
    <div style="padding: 1rem 0.25rem 0.75rem;">
        <div class="tl-header-title">ThreatLens</div>
        <div class="tl-header-sub">{config.APP_TAGLINE}</div>
    </div>
    <hr style="margin:0 0 1rem;">
    """, unsafe_allow_html=True)

    # API source status
    st.markdown('<span class="tl-sidebar-label">Data Sources</span>', unsafe_allow_html=True)
    sources = [
        ("VirusTotal",  bool(config.VIRUSTOTAL_API_KEY)),
        ("AbuseIPDB",   bool(config.ABUSEIPDB_API_KEY)),
        ("Shodan",      bool(config.SHODAN_API_KEY)),
        ("WHOIS",       True),
    ]
    rows = ""
    for name, live in sources:
        dot_class = "tl-api-dot-live" if live else "tl-api-dot-demo"
        status = "Live" if live else "Demo"
        rows += (
            f'<div style="display:flex;justify-content:space-between;'
            f'align-items:center;padding:3px 0;font-size:12px;">'
            f'<span style="color:{TEXT_SECONDARY};">'
            f'<span class="{dot_class}">&#9679;</span>{name}</span>'
            f'<span style="color:{TEXT_MUTED};font-size:11px;">{status}</span></div>'
        )
    st.markdown(rows, unsafe_allow_html=True)

    st.markdown('<hr style="margin:1rem 0;">', unsafe_allow_html=True)

    # Investigation history
    history = database.get_history(limit=40)
    st.markdown('<span class="tl-sidebar-label">Investigations</span>', unsafe_allow_html=True)

    if not history:
        st.markdown(
            f'<div style="font-size:12px;color:{TEXT_MUTED};padding:0.25rem 0;">No records.</div>',
            unsafe_allow_html=True,
        )
    else:
        for item in history:
            score = item["score"]
            verdict = item["verdict"]
            indicator = item["indicator"]
            ts = item["timestamp"][:16].replace("T", " ")

            colour = (
                SAFE_FG if verdict == config.VERDICT_SAFE
                else SUSPICIOUS_FG if verdict == config.VERDICT_SUSPICIOUS
                else MALICIOUS_FG
            )
            label = truncate(indicator, 28)
            btn_label = f"{score:>3}  {label}"

            if st.button(btn_label, key=f"h_{item['id']}", use_container_width=True):
                st.session_state["result"] = _load_from_db(item["id"])
                st.session_state["elapsed"] = None
                st.rerun()

        st.markdown('<hr style="margin:0.75rem 0 0.5rem;">', unsafe_allow_html=True)
        if st.button("Clear history", use_container_width=True):
            database.delete_all()
            st.session_state.pop("result", None)
            st.rerun()

    # Help text at bottom
    st.markdown(f"""
    <div style="position:fixed;bottom:1rem;left:0;width:240px;padding:0 1rem;
                font-size:11px;color:{TEXT_MUTED};line-height:1.5;">
        IPv4/6 &nbsp;·&nbsp; Domain &nbsp;·&nbsp; URL<br>
        MD5 / SHA1 / SHA256
    </div>
    """, unsafe_allow_html=True)


# ── Header ────────────────────────────────────────────────────────────────────

st.markdown("""
<div class="tl-header">
    <div class="tl-header-title">ThreatLens</div>
    <div class="tl-header-sub">Threat Intelligence Dashboard</div>
</div>
""", unsafe_allow_html=True)


# ── Input ─────────────────────────────────────────────────────────────────────

st.markdown('<div class="tl-input-section">', unsafe_allow_html=True)

input_col, btn_col = st.columns([5, 1])
with input_col:
    raw_input = st.text_input(
        "indicator",
        placeholder="IP address, domain, URL, or file hash",
        label_visibility="collapsed",
        key="main_input",
    )
with btn_col:
    analyze_btn = st.button("Analyze", type="primary", use_container_width=True)

# Sample quick-loads — text only, minimal
sc1, sc2, sc3, sc4 = st.columns(4)
samples = {
    sc1: ("IP",     "185.220.101.47"),
    sc2: ("Domain", "google.com"),
    sc3: ("URL",    "https://github.com"),
    sc4: ("Hash",   "44d88612fea8a8f36de82e1278abb02f"),
}
for col, (label, value) in samples.items():
    with col:
        if st.button(label, use_container_width=True):
            st.session_state["prefill"] = value

if "prefill" in st.session_state:
    raw_input = st.session_state.pop("prefill")

st.markdown('</div>', unsafe_allow_html=True)


# ── Run analysis ──────────────────────────────────────────────────────────────

if analyze_btn and raw_input and raw_input.strip():
    try:
        cleaned, itype = input_analyzer.validate(raw_input)
    except ValueError as exc:
        st.error(str(exc))
        st.stop()

    with st.spinner("Querying intelligence sources..."):
        t0 = time.time()
        result = _run_analysis(cleaned, itype)
        elapsed = round(time.time() - t0, 1)

    st.session_state["result"] = result
    st.session_state["elapsed"] = elapsed
    st.rerun()


# ── Empty state ───────────────────────────────────────────────────────────────

if "result" not in st.session_state:
    st.markdown(f"""
    <div class="tl-empty-state">
        <div class="tl-empty-state-title">No indicator analyzed</div>
        <div class="tl-empty-state-sub">
            Enter an IP address, domain, URL, or file hash above and click Analyze.
        </div>
    </div>
    """, unsafe_allow_html=True)
    st.stop()


# ── Result rendering ──────────────────────────────────────────────────────────

res      = st.session_state["result"]
elapsed  = st.session_state.get("elapsed")
vt       = res.get("vt")
abuse    = res.get("abuse")
shodan   = res.get("shodan")
whois    = res.get("whois")
breakdown = res.get("breakdown", [])
score    = res["score"]
verdict  = res["verdict"]
itype    = res["itype"]

st.markdown('<hr class="tl-divider">', unsafe_allow_html=True)


# ── Overview row ──────────────────────────────────────────────────────────────

ov_left, ov_right = st.columns([2, 3], gap="large")

with ov_left:
    sc = score_colour(score)
    elapsed_str = f"  ·  {elapsed}s" if elapsed else ""
    st.markdown(f"""
    <div style="margin-bottom:0.5rem;">
        {section_label("Overview")}
    </div>
    <div class="tl-indicator-value">{res['indicator']}</div>
    <div class="tl-meta-row" style="margin-bottom:1rem;">
        <span>Type <strong>{itype.upper()}</strong></span>
        <span>Score <strong style="color:{sc};">{score}/100</strong></span>
        <span>Verdict {verdict_tag(verdict)}</span>
        {f'<span style="color:{TEXT_MUTED};">{elapsed_str}</span>' if elapsed else ''}
    </div>
    {score_bar(score)}
    <div style="display:flex;justify-content:space-between;font-size:10px;
                color:{TEXT_MUTED};margin-top:3px;">
        <span>0</span><span>Safe</span><span>Suspicious</span><span>Malicious</span><span>100</span>
    </div>
    """, unsafe_allow_html=True)

    if res.get("summary"):
        st.markdown(f"""
        <div style="margin-top:1rem;padding:0.75rem;background:{SURFACE};
                    border:1px solid {BORDER};border-radius:4px;
                    font-size:12px;color:{TEXT_SECONDARY};line-height:1.55;">
            {res['summary']}
        </div>
        """, unsafe_allow_html=True)

with ov_right:
    gauge_fig = visualizations.risk_gauge(score, verdict)
    st.plotly_chart(gauge_fig, use_container_width=True, config={"displayModeBar": False})


# ── Score breakdown ───────────────────────────────────────────────────────────

if breakdown:
    st.markdown('<hr class="tl-divider">', unsafe_allow_html=True)
    bd_left, bd_right = st.columns([3, 2], gap="large")

    with bd_left:
        st.markdown(section_label("Score Breakdown"), unsafe_allow_html=True)
        st.markdown(f"""
        <div class="tl-card" style="padding:0.75rem 1rem;">
            {breakdown_rows(breakdown)}
        </div>
        """, unsafe_allow_html=True)

    with bd_right:
        bd_fig = visualizations.breakdown_chart(breakdown)
        st.plotly_chart(bd_fig, use_container_width=True, config={"displayModeBar": False})


# ── Intelligence source cards ─────────────────────────────────────────────────

st.markdown('<hr class="tl-divider">', unsafe_allow_html=True)
st.markdown(section_label("Intelligence Sources"), unsafe_allow_html=True)

tab_vt, tab_abuse, tab_shodan, tab_whois = st.tabs(
    ["VirusTotal", "AbuseIPDB", "Shodan", "WHOIS"]
)


# ── VirusTotal tab ────────────────────────────────────────────────────────────

with tab_vt:
    if not vt:
        st.markdown(
            f'<div style="font-size:12px;color:{TEXT_MUTED};padding:0.75rem 0;">'
            f'VirusTotal not queried for this indicator type.</div>',
            unsafe_allow_html=True,
        )
    elif not vt.get("available"):
        st.error(f"VirusTotal — {vt.get('error', 'unavailable')}")
    else:
        is_demo = vt.get("_demo", False)
        vt_c1, vt_c2 = st.columns([3, 2], gap="large")

        with vt_c1:
            st.markdown(f"""
            <div style="margin-bottom:0.6rem;">
                <span style="font-size:12px;font-weight:500;color:{TEXT_PRIMARY};">
                    Engine Detection
                </span>
                {source_tag(is_demo)}
            </div>
            {stat_row(
                (vt.get('malicious', 0),  'Malicious'),
                (vt.get('suspicious', 0), 'Suspicious'),
                (vt.get('harmless', 0),   'Harmless'),
                (vt.get('undetected', 0), 'Undetected'),
                (vt.get('total_engines', 0), 'Total'),
            )}
            """, unsafe_allow_html=True)

            meta = [
                ("Detection",  f"{vt.get('malicious',0)}/{vt.get('total_engines',0)} engines  ({vt.get('detection_pct','0%')})"),
                ("Reputation", str(vt.get("reputation", "")) or "—"),
                ("Country",    vt.get("country", "") or "—"),
                ("ASN",        str(vt.get("asn", "")) or "—"),
                ("AS Owner",   vt.get("as_owner", "") or "—"),
                ("Network",    vt.get("network", "") or "—"),
                ("File Name",  vt.get("file_name", "") or "—"),
                ("File Type",  vt.get("file_type", "") or "—"),
                ("SHA256",     vt.get("sha256", "") or "—"),
            ]
            st.markdown(f"""
            <div class="tl-card">
                <div class="tl-card-label">Details</div>
                {kv_table([(k, v) for k, v in meta if v and v != "—" or True])}
            </div>
            """, unsafe_allow_html=True)

        with vt_c2:
            donut = visualizations.detection_donut(vt)
            st.plotly_chart(donut, use_container_width=True, config={"displayModeBar": False})


# ── AbuseIPDB tab ─────────────────────────────────────────────────────────────

with tab_abuse:
    if not abuse:
        st.markdown(
            f'<div style="font-size:12px;color:{TEXT_MUTED};padding:0.75rem 0;">'
            f'AbuseIPDB is queried for IP addresses only.</div>',
            unsafe_allow_html=True,
        )
    elif not abuse.get("available"):
        st.error(f"AbuseIPDB — {abuse.get('error', 'unavailable')}")
    else:
        is_demo = abuse.get("_demo", False)
        st.markdown(f"""
        <div style="margin-bottom:0.6rem;">
            <span style="font-size:12px;font-weight:500;color:{TEXT_PRIMARY};">
                IP Abuse Report
            </span>
            {source_tag(is_demo)}
        </div>
        {stat_row(
            (f"{abuse.get('abuse_confidence', 0)}%", 'Abuse Confidence'),
            (abuse.get('total_reports', 0),           'Total Reports'),
            (abuse.get('num_distinct_users', 0),      'Distinct Reporters'),
            (abuse.get('country_code', '—'),          'Country'),
        )}
        <div class="tl-card">
            <div class="tl-card-label">Host Details</div>
            {kv_table([
                ("IP Address",  abuse.get("ip", "")),
                ("ISP",         abuse.get("isp", "")),
                ("Domain",      abuse.get("domain", "")),
                ("Usage Type",  abuse.get("usage_type", "")),
                ("Last Report", abuse.get("last_reported", "")),
                ("Whitelisted", "Yes" if abuse.get("is_whitelisted") else "No"),
                ("IP Version",  str(abuse.get("ip_version", ""))),
            ])}
        </div>
        """, unsafe_allow_html=True)


# ── Shodan tab ────────────────────────────────────────────────────────────────

with tab_shodan:
    if not shodan:
        st.markdown(
            f'<div style="font-size:12px;color:{TEXT_MUTED};padding:0.75rem 0;">'
            f'Shodan is queried for IP addresses and domains.</div>',
            unsafe_allow_html=True,
        )
    elif not shodan.get("available"):
        st.error(f"Shodan — {shodan.get('error', 'unavailable')}")
    elif shodan.get("error"):
        st.markdown(
            f'<div style="font-size:12px;color:{TEXT_MUTED};padding:0.75rem 0;">'
            f'{shodan["error"]}</div>',
            unsafe_allow_html=True,
        )
    else:
        is_demo = shodan.get("_demo", False)
        sh_left, sh_right = st.columns([2, 3], gap="large")

        with sh_left:
            st.markdown(f"""
            <div style="margin-bottom:0.6rem;">
                <span style="font-size:12px;font-weight:500;color:{TEXT_PRIMARY};">
                    Host Exposure
                </span>
                {source_tag(is_demo)}
            </div>
            {stat_row(
                (shodan.get('port_count', 0), 'Open Ports'),
                (shodan.get('vuln_count', 0), 'CVEs'),
            )}
            <div class="tl-card">
                <div class="tl-card-label">Host Info</div>
                {kv_table([
                    ("Organisation", shodan.get("org", "")),
                    ("ISP",          shodan.get("isp", "")),
                    ("Country",      shodan.get("country", "")),
                    ("City",         shodan.get("city", "")),
                    ("ASN",          shodan.get("asn", "")),
                    ("OS",           shodan.get("os", "") or "Unknown"),
                    ("Last Seen",    shodan.get("last_update", "")),
                    ("Hostnames",    ", ".join(shodan.get("hostnames", [])[:3])),
                ])}
            </div>
            """, unsafe_allow_html=True)

        with sh_right:
            ports = shodan.get("open_ports", [])
            if ports:
                st.markdown(f"""
                <div class="tl-card">
                    <div class="tl-card-label">Open Ports</div>
                    <div style="margin-top:0.25rem;">{port_tags(ports)}</div>
                </div>
                """, unsafe_allow_html=True)

            cves = shodan.get("vulnerabilities", [])
            if cves:
                st.markdown(f"""
                <div class="tl-card">
                    <div class="tl-card-label">CVEs Detected</div>
                    <div style="margin-top:0.25rem;">{cve_tags(cves)}</div>
                </div>
                """, unsafe_allow_html=True)

            services = shodan.get("services", [])
            if services:
                svc_df = pd.DataFrame(services)
                cols = [c for c in ["port", "transport", "product", "version"] if c in svc_df.columns]
                st.markdown(f'<div class="tl-card"><div class="tl-card-label">Services</div>',
                            unsafe_allow_html=True)
                st.dataframe(svc_df[cols], hide_index=True, use_container_width=True)
                st.markdown('</div>', unsafe_allow_html=True)


# ── WHOIS tab ─────────────────────────────────────────────────────────────────

with tab_whois:
    if not whois:
        st.markdown(
            f'<div style="font-size:12px;color:{TEXT_MUTED};padding:0.75rem 0;">'
            f'WHOIS is queried for domains and URLs.</div>',
            unsafe_allow_html=True,
        )
    elif not whois.get("available"):
        st.error(f"WHOIS — {whois.get('error', 'unavailable')}")
    else:
        age_days = whois.get("age_days")
        age_text = (
            f"{whois.get('age_years', '?')} years  ({age_days:,} days)"
            if age_days else "Unknown"
        )
        age_colour = (
            MALICIOUS_FG if (age_days and age_days < 30)
            else SUSPICIOUS_FG if (age_days and age_days < 180)
            else TEXT_SECONDARY
        )

        wh_left, wh_right = st.columns(2, gap="large")

        with wh_left:
            st.markdown(f"""
            <div class="tl-card">
                <div class="tl-card-label">Registration</div>
                {kv_table([
                    ("Registrar",  whois.get("registrar", "")),
                    ("Registrant", whois.get("registrant", "")),
                    ("Country",    whois.get("country", "")),
                    ("DNSSEC",     whois.get("dnssec", "")),
                    ("Status",     (whois.get("status") or [""])[0]),
                ])}
            </div>
            """, unsafe_allow_html=True)

        with wh_right:
            st.markdown(f"""
            <div class="tl-card">
                <div class="tl-card-label">Domain Age</div>
                <div style="font-family:'JetBrains Mono',monospace;font-size:1.05rem;
                            font-weight:600;color:{age_colour};margin-bottom:0.6rem;">
                    {age_text}
                </div>
                {kv_table([
                    ("Created", whois.get("creation_date", "")),
                    ("Expires", whois.get("expiry_date", "")),
                    ("Updated", whois.get("updated_date", "")),
                ])}
            </div>
            """, unsafe_allow_html=True)

        ns = whois.get("name_servers", [])
        if ns:
            st.markdown(f"""
            <div class="tl-card">
                <div class="tl-card-label">Name Servers</div>
                <div style="font-family:'JetBrains Mono',monospace;font-size:12px;
                            color:{TEXT_SECONDARY};line-height:1.8;">
                    {"<br>".join(ns)}
                </div>
            </div>
            """, unsafe_allow_html=True)


# ── History chart ─────────────────────────────────────────────────────────────

all_history = database.get_history(limit=50)
if len(all_history) > 2:
    st.markdown('<hr class="tl-divider">', unsafe_allow_html=True)
    st.markdown(section_label("Investigation History"), unsafe_allow_html=True)
    timeline = visualizations.history_timeline(all_history)
    st.plotly_chart(timeline, use_container_width=True, config={"displayModeBar": False})


# ── Reports ───────────────────────────────────────────────────────────────────

st.markdown('<hr class="tl-divider">', unsafe_allow_html=True)
st.markdown(section_label("Export"), unsafe_allow_html=True)

rep_left, rep_right, _ = st.columns([1, 1, 3])

safe_name = res["indicator"][:24].replace("/", "_").replace(":", "_")

with rep_left:
    pdf_bytes = report_generator.generate_pdf(
        indicator=res["indicator"],
        itype=res["itype"],
        score=score,
        verdict=verdict,
        summary=res.get("summary", ""),
        breakdown=breakdown,
        vt=vt,
        abuse=abuse,
        shodan=shodan,
        whois=whois,
    )
    st.download_button(
        "Download PDF",
        data=pdf_bytes,
        file_name=f"threatlens_{safe_name}.pdf",
        mime="application/pdf",
        use_container_width=True,
    )

with rep_right:
    csv_str = report_generator.generate_csv(
        indicator=res["indicator"],
        itype=res["itype"],
        score=score,
        verdict=verdict,
        breakdown=breakdown,
        vt=vt,
        abuse=abuse,
        shodan=shodan,
        whois=whois,
    )
    st.download_button(
        "Download CSV",
        data=csv_str,
        file_name=f"threatlens_{safe_name}.csv",
        mime="text/csv",
        use_container_width=True,
    )
