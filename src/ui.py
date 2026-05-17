"""
ThreatLens UI design system.

All CSS, design tokens, and HTML component helpers live here.
app.py imports from this module — keeping layout logic and styling separate.
"""

from __future__ import annotations

from typing import Any

import streamlit as st

# ── Design tokens ─────────────────────────────────────────────────────────────

BG           = "#0d1117"
SURFACE      = "#161b22"
SURFACE_ALT  = "#1c2128"
BORDER       = "#30363d"
BORDER_MUTED = "#21262d"

TEXT_PRIMARY   = "#e6edf3"
TEXT_SECONDARY = "#8b949e"
TEXT_MUTED     = "#484f58"

MONO_FONT = "'JetBrains Mono', 'Courier New', monospace"
SANS_FONT = "'Inter', 'Segoe UI', system-ui, sans-serif"

# Risk colours — restrained, not vivid
SAFE_FG       = "#3fb950"
SAFE_BG       = "#0d2119"
SAFE_BORDER   = "#1f4d2e"

SUSPICIOUS_FG     = "#d29922"
SUSPICIOUS_BG     = "#1f1700"
SUSPICIOUS_BORDER = "#4d3800"

MALICIOUS_FG     = "#f85149"
MALICIOUS_BG     = "#1f0d0d"
MALICIOUS_BORDER = "#5c1a1a"


# ── Global stylesheet ─────────────────────────────────────────────────────────

GLOBAL_CSS = f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500&display=swap');

/* ── Reset and base ── */
html, body, [class*="css"] {{
    font-family: {SANS_FONT};
    background-color: {BG};
    color: {TEXT_PRIMARY};
    font-size: 14px;
    line-height: 1.5;
}}

/* ── Scrollbar ── */
::-webkit-scrollbar {{ width: 6px; height: 6px; }}
::-webkit-scrollbar-track {{ background: {BG}; }}
::-webkit-scrollbar-thumb {{ background: {BORDER}; border-radius: 3px; }}

/* ── Hide Streamlit chrome ── */
#MainMenu, footer, header {{ visibility: hidden; }}
.stDeployButton {{ display: none; }}
div[data-testid="stDecoration"] {{ display: none; }}
div[data-testid="stToolbar"] {{ display: none; }}

/* ── Sidebar ── */
section[data-testid="stSidebar"] {{
    background: {SURFACE} !important;
    border-right: 1px solid {BORDER} !important;
    padding-top: 0 !important;
}}
section[data-testid="stSidebar"] > div:first-child {{
    padding-top: 1rem !important;
}}

/* ── Main content area ── */
.main .block-container {{
    padding: 1.5rem 2rem 3rem !important;
    max-width: 1400px !important;
}}

/* ── Text input ── */
div[data-testid="stTextInput"] > div > div > input {{
    background: {SURFACE} !important;
    border: 1px solid {BORDER} !important;
    border-radius: 4px !important;
    color: {TEXT_PRIMARY} !important;
    font-family: {MONO_FONT} !important;
    font-size: 13px !important;
    padding: 0.55rem 0.75rem !important;
    transition: border-color 0.15s ease !important;
}}
div[data-testid="stTextInput"] > div > div > input:focus {{
    border-color: #388bfd !important;
    box-shadow: none !important;
    outline: none !important;
}}
div[data-testid="stTextInput"] > div > div > input::placeholder {{
    color: {TEXT_MUTED} !important;
}}

/* ── Primary button ── */
div[data-testid="stButton"] > button[kind="primary"],
.stButton button[kind="primary"] {{
    background: #1f6feb !important;
    color: #ffffff !important;
    border: 1px solid #388bfd !important;
    border-radius: 4px !important;
    font-size: 13px !important;
    font-weight: 500 !important;
    padding: 0.5rem 1.25rem !important;
    letter-spacing: 0 !important;
    transition: background 0.15s ease !important;
}}
div[data-testid="stButton"] > button[kind="primary"]:hover,
.stButton button[kind="primary"]:hover {{
    background: #388bfd !important;
}}

/* ── Secondary button ── */
.stButton button:not([kind="primary"]) {{
    background: {SURFACE} !important;
    color: {TEXT_SECONDARY} !important;
    border: 1px solid {BORDER} !important;
    border-radius: 4px !important;
    font-size: 12px !important;
    font-weight: 400 !important;
    padding: 0.4rem 0.9rem !important;
}}
.stButton button:not([kind="primary"]):hover {{
    background: {SURFACE_ALT} !important;
    color: {TEXT_PRIMARY} !important;
    border-color: #8b949e !important;
}}

/* ── Download buttons ── */
div[data-testid="stDownloadButton"] > button {{
    background: {SURFACE} !important;
    color: {TEXT_PRIMARY} !important;
    border: 1px solid {BORDER} !important;
    border-radius: 4px !important;
    font-size: 13px !important;
    font-weight: 500 !important;
    width: 100% !important;
    text-align: center !important;
}}
div[data-testid="stDownloadButton"] > button:hover {{
    background: {SURFACE_ALT} !important;
    border-color: #8b949e !important;
}}

/* ── Tabs ── */
div[data-baseweb="tab-list"] {{
    background: transparent !important;
    border-bottom: 1px solid {BORDER} !important;
    gap: 0 !important;
    padding: 0 !important;
}}
button[data-baseweb="tab"] {{
    background: transparent !important;
    border: none !important;
    border-bottom: 2px solid transparent !important;
    color: {TEXT_SECONDARY} !important;
    font-size: 13px !important;
    font-weight: 500 !important;
    padding: 0.6rem 1rem !important;
    margin-bottom: -1px !important;
    border-radius: 0 !important;
}}
button[data-baseweb="tab"]:hover {{
    color: {TEXT_PRIMARY} !important;
}}
button[data-baseweb="tab"][aria-selected="true"] {{
    color: {TEXT_PRIMARY} !important;
    border-bottom-color: #1f6feb !important;
}}

/* ── Alerts ── */
div[data-testid="stAlert"] {{
    background: {SURFACE} !important;
    border: 1px solid {BORDER} !important;
    border-radius: 4px !important;
    font-size: 13px !important;
}}

/* ── Dataframe / tables ── */
div[data-testid="stDataFrame"] {{
    border: 1px solid {BORDER};
    border-radius: 4px;
    overflow: hidden;
}}
div[data-testid="stDataFrame"] table {{
    border-collapse: collapse;
}}
div[data-testid="stDataFrame"] th {{
    background: {SURFACE_ALT} !important;
    color: {TEXT_SECONDARY} !important;
    font-size: 11px !important;
    font-weight: 600 !important;
    text-transform: uppercase !important;
    letter-spacing: 0.06em !important;
    border-bottom: 1px solid {BORDER} !important;
    padding: 0.5rem 0.75rem !important;
}}
div[data-testid="stDataFrame"] td {{
    font-size: 12px !important;
    color: {TEXT_PRIMARY} !important;
    border-bottom: 1px solid {BORDER_MUTED} !important;
    padding: 0.4rem 0.75rem !important;
    font-family: {MONO_FONT} !important;
}}

/* ── Spinner ── */
div[data-testid="stSpinner"] {{ color: {TEXT_SECONDARY} !important; }}

/* ── Horizontal rule ── */
hr {{ border: none; border-top: 1px solid {BORDER}; margin: 1.25rem 0; }}

/* ── Expander ── */
div[data-testid="stExpander"] {{
    border: 1px solid {BORDER} !important;
    border-radius: 4px !important;
    background: {SURFACE} !important;
}}

/* ── ThreatLens components ── */

.tl-header {{
    border-bottom: 1px solid {BORDER};
    padding-bottom: 1rem;
    margin-bottom: 1.5rem;
}}
.tl-header-title {{
    font-size: 18px;
    font-weight: 600;
    color: {TEXT_PRIMARY};
    letter-spacing: -0.2px;
    margin: 0;
}}
.tl-header-sub {{
    font-size: 12px;
    color: {TEXT_MUTED};
    margin: 2px 0 0;
}}

.tl-section-label {{
    font-size: 11px;
    font-weight: 600;
    color: {TEXT_MUTED};
    text-transform: uppercase;
    letter-spacing: 0.08em;
    margin: 0 0 0.75rem;
    padding-bottom: 0.4rem;
    border-bottom: 1px solid {BORDER_MUTED};
}}

.tl-card {{
    background: {SURFACE};
    border: 1px solid {BORDER};
    border-radius: 6px;
    padding: 1rem 1.1rem;
    margin-bottom: 0.75rem;
}}

.tl-card-label {{
    font-size: 11px;
    font-weight: 600;
    color: {TEXT_MUTED};
    text-transform: uppercase;
    letter-spacing: 0.07em;
    margin: 0 0 0.6rem;
}}

.tl-stat-row {{
    display: flex;
    gap: 1px;
    background: {BORDER};
    border: 1px solid {BORDER};
    border-radius: 4px;
    overflow: hidden;
    margin-bottom: 0.75rem;
}}
.tl-stat {{
    flex: 1;
    background: {SURFACE};
    padding: 0.65rem 0.5rem;
    text-align: center;
}}
.tl-stat-val {{
    font-size: 1.35rem;
    font-weight: 600;
    color: {TEXT_PRIMARY};
    font-family: {MONO_FONT};
    line-height: 1;
}}
.tl-stat-lbl {{
    font-size: 10px;
    color: {TEXT_MUTED};
    text-transform: uppercase;
    letter-spacing: 0.06em;
    margin-top: 3px;
}}

.tl-kv {{
    width: 100%;
    border-collapse: collapse;
    font-size: 12.5px;
}}
.tl-kv tr {{
    border-bottom: 1px solid {BORDER_MUTED};
}}
.tl-kv tr:last-child {{
    border-bottom: none;
}}
.tl-kv td {{
    padding: 0.3rem 0;
    vertical-align: top;
}}
.tl-kv td:first-child {{
    color: {TEXT_SECONDARY};
    width: 36%;
    padding-right: 1rem;
    white-space: nowrap;
}}
.tl-kv td:last-child {{
    color: {TEXT_PRIMARY};
    font-family: {MONO_FONT};
    font-size: 12px;
    word-break: break-all;
}}

.tl-verdict {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 3px;
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.07em;
}}
.tl-verdict-safe       {{ background: {SAFE_BG};       color: {SAFE_FG};       border: 1px solid {SAFE_BORDER}; }}
.tl-verdict-suspicious {{ background: {SUSPICIOUS_BG}; color: {SUSPICIOUS_FG}; border: 1px solid {SUSPICIOUS_BORDER}; }}
.tl-verdict-malicious  {{ background: {MALICIOUS_BG};  color: {MALICIOUS_FG};  border: 1px solid {MALICIOUS_BORDER}; }}

.tl-score-display {{
    font-family: {MONO_FONT};
    font-size: 3rem;
    font-weight: 600;
    line-height: 1;
}}

.tl-indicator-value {{
    font-family: {MONO_FONT};
    font-size: 13px;
    color: {TEXT_PRIMARY};
    word-break: break-all;
    padding: 0.5rem 0.75rem;
    background: {SURFACE_ALT};
    border: 1px solid {BORDER};
    border-radius: 4px;
    margin-bottom: 0.6rem;
}}

.tl-meta-row {{
    display: flex;
    gap: 1.5rem;
    flex-wrap: wrap;
    font-size: 12px;
    color: {TEXT_SECONDARY};
}}
.tl-meta-row span {{ white-space: nowrap; }}
.tl-meta-row strong {{ color: {TEXT_PRIMARY}; font-weight: 500; }}

.tl-source-tag {{
    display: inline-block;
    font-size: 10px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: {TEXT_MUTED};
    border: 1px solid {BORDER_MUTED};
    border-radius: 3px;
    padding: 1px 5px;
    margin-left: 6px;
    vertical-align: middle;
}}
.tl-source-tag.demo {{ color: #9e6a03; border-color: #4d3800; }}

.tl-score-bar-track {{
    width: 100%;
    height: 6px;
    background: {SURFACE_ALT};
    border-radius: 3px;
    overflow: hidden;
    margin: 0.5rem 0;
}}
.tl-score-bar-fill {{
    height: 100%;
    border-radius: 3px;
    transition: width 0.4s ease;
}}

.tl-breakdown-row {{
    display: flex;
    align-items: center;
    padding: 0.45rem 0;
    border-bottom: 1px solid {BORDER_MUTED};
    font-size: 12.5px;
    gap: 0.75rem;
}}
.tl-breakdown-row:last-child {{ border-bottom: none; }}
.tl-breakdown-source {{
    width: 90px;
    flex-shrink: 0;
    color: {TEXT_SECONDARY};
    font-weight: 500;
}}
.tl-breakdown-label {{
    flex: 1;
    color: {TEXT_PRIMARY};
}}
.tl-breakdown-pts {{
    font-family: {MONO_FONT};
    font-size: 12px;
    color: {TEXT_MUTED};
    white-space: nowrap;
}}
.tl-breakdown-bar {{
    width: 80px;
    flex-shrink: 0;
    height: 4px;
    background: {SURFACE_ALT};
    border-radius: 2px;
    overflow: hidden;
}}
.tl-breakdown-bar-inner {{
    height: 100%;
    border-radius: 2px;
}}

.tl-history-item {{
    padding: 0.45rem 0;
    border-bottom: 1px solid {BORDER_MUTED};
    font-size: 12px;
}}
.tl-history-item:last-child {{ border-bottom: none; }}
.tl-history-indicator {{
    font-family: {MONO_FONT};
    color: {TEXT_PRIMARY};
    font-size: 12px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    max-width: 180px;
    display: block;
}}
.tl-history-meta {{
    color: {TEXT_MUTED};
    font-size: 11px;
    margin-top: 1px;
}}

.tl-sidebar-label {{
    font-size: 11px;
    font-weight: 600;
    color: {TEXT_MUTED};
    text-transform: uppercase;
    letter-spacing: 0.08em;
    margin-bottom: 0.5rem;
    display: block;
}}

.tl-api-dot-live  {{ color: {SAFE_FG}; font-size: 8px; vertical-align: middle; margin-right: 4px; }}
.tl-api-dot-demo  {{ color: {SUSPICIOUS_FG}; font-size: 8px; vertical-align: middle; margin-right: 4px; }}

.tl-empty-state {{
    padding: 3.5rem 2rem;
    text-align: center;
    color: {TEXT_MUTED};
    border: 1px dashed {BORDER};
    border-radius: 6px;
    margin-top: 1.5rem;
}}
.tl-empty-state-title {{
    font-size: 14px;
    font-weight: 500;
    color: {TEXT_SECONDARY};
    margin-bottom: 0.4rem;
}}
.tl-empty-state-sub {{
    font-size: 12px;
}}

.tl-cve-tag {{
    display: inline-block;
    font-family: {MONO_FONT};
    font-size: 11px;
    color: {MALICIOUS_FG};
    background: {MALICIOUS_BG};
    border: 1px solid {MALICIOUS_BORDER};
    border-radius: 3px;
    padding: 2px 6px;
    margin: 2px 3px 2px 0;
}}

.tl-port-tag {{
    display: inline-block;
    font-family: {MONO_FONT};
    font-size: 11px;
    color: {TEXT_SECONDARY};
    background: {SURFACE_ALT};
    border: 1px solid {BORDER};
    border-radius: 3px;
    padding: 2px 6px;
    margin: 2px 3px 2px 0;
}}
.tl-port-tag.risky {{
    color: {MALICIOUS_FG};
    background: {MALICIOUS_BG};
    border-color: {MALICIOUS_BORDER};
}}

.tl-divider {{
    border: none;
    border-top: 1px solid {BORDER};
    margin: 1.25rem 0;
}}

.tl-input-section {{
    max-width: 700px;
    margin: 0 auto 1.75rem;
}}

.tl-report-section {{
    border-top: 1px solid {BORDER};
    padding-top: 1.25rem;
    margin-top: 0.5rem;
}}
</style>
"""


# ── HTML component helpers ─────────────────────────────────────────────────────

def verdict_tag(verdict: str) -> str:
    css = {
        "Safe": "tl-verdict-safe",
        "Suspicious": "tl-verdict-suspicious",
        "Malicious": "tl-verdict-malicious",
    }.get(verdict, "tl-verdict-safe")
    return f'<span class="tl-verdict {css}">{verdict}</span>'


def score_colour(score: int) -> str:
    if score <= 30:
        return SAFE_FG
    elif score <= 70:
        return SUSPICIOUS_FG
    return MALICIOUS_FG


def score_bar(score: int) -> str:
    colour = score_colour(score)
    return f"""
    <div class="tl-score-bar-track">
        <div class="tl-score-bar-fill" style="width:{score}%;background:{colour};"></div>
    </div>"""


def kv_table(rows: list[tuple[str, str]]) -> str:
    cells = "".join(
        f"<tr><td>{k}</td><td>{v or '—'}</td></tr>"
        for k, v in rows
        if k
    )
    return f'<table class="tl-kv">{cells}</table>'


def stat_row(*stats: tuple[Any, str]) -> str:
    cells = "".join(
        f'<div class="tl-stat"><div class="tl-stat-val">{val}</div>'
        f'<div class="tl-stat-lbl">{lbl}</div></div>'
        for val, lbl in stats
    )
    return f'<div class="tl-stat-row">{cells}</div>'


def section_label(text: str) -> str:
    return f'<div class="tl-section-label">{text}</div>'


def source_tag(is_demo: bool) -> str:
    if is_demo:
        return '<span class="tl-source-tag demo">Demo</span>'
    return '<span class="tl-source-tag">Live</span>'


def breakdown_rows(breakdown: list[dict[str, Any]]) -> str:
    if not breakdown:
        return f'<div style="color:{TEXT_MUTED};font-size:12px;">No breakdown available.</div>'

    max_contrib = max((b.get("contribution", 0) for b in breakdown), default=1) or 1
    rows = []
    for b in breakdown:
        contrib = b.get("contribution", 0)
        raw = b.get("raw_score", 0)
        colour = SAFE_FG if raw < 33 else SUSPICIOUS_FG if raw < 66 else MALICIOUS_FG
        bar_pct = int((contrib / max_contrib) * 100)
        rows.append(f"""
        <div class="tl-breakdown-row">
            <div class="tl-breakdown-source">{b.get('source','')}</div>
            <div class="tl-breakdown-label">{b.get('label','')}</div>
            <div class="tl-breakdown-bar">
                <div class="tl-breakdown-bar-inner" style="width:{bar_pct}%;background:{colour};"></div>
            </div>
            <div class="tl-breakdown-pts">+{contrib:.1f} pt{"s" if contrib != 1 else ""}</div>
        </div>""")
    return "".join(rows)


def port_tags(ports: list[int]) -> str:
    risky = {21, 22, 23, 25, 53, 111, 445, 1433, 1521, 2375, 3306, 3389,
             4444, 5432, 5900, 6379, 8080, 8443, 9200, 27017}
    tags = []
    for p in sorted(ports)[:24]:
        cls = "tl-port-tag risky" if p in risky else "tl-port-tag"
        tags.append(f'<span class="{cls}">{p}</span>')
    return "".join(tags)


def cve_tags(cves: list[str]) -> str:
    return "".join(f'<span class="tl-cve-tag">{c}</span>' for c in cves[:12])


def inject_css() -> None:
    st.markdown(GLOBAL_CSS, unsafe_allow_html=True)
