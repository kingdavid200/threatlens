"""Plotly chart builders — minimal enterprise style."""

from __future__ import annotations

from typing import Any

import plotly.graph_objects as go

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import config

# Design tokens aligned with ui.py
_BG       = "#0d1117"
_SURFACE  = "#161b22"
_BORDER   = "#30363d"
_TEXT     = "#8b949e"
_FONT     = "Inter, system-ui, sans-serif"
_MONO     = "JetBrains Mono, Courier New, monospace"

_SAFE_COL       = "#3fb950"
_SUSPICIOUS_COL = "#d29922"
_MALICIOUS_COL  = "#f85149"
_NEUTRAL_COL    = "#484f58"


def _verdict_colour(score: int) -> str:
    if score <= config.SCORE_SAFE:
        return _SAFE_COL
    elif score <= config.SCORE_SUSPICIOUS:
        return _SUSPICIOUS_COL
    return _MALICIOUS_COL


def _base(height: int = 200, t: int = 32, b: int = 16) -> dict:
    return dict(
        paper_bgcolor=_BG,
        plot_bgcolor=_BG,
        font=dict(family=_FONT, color=_TEXT, size=11),
        margin=dict(l=12, r=12, t=t, b=b),
        height=height,
    )


def risk_gauge(score: int, verdict: str) -> go.Figure:
    """Minimal arc gauge for risk score."""
    colour = _verdict_colour(score)

    fig = go.Figure(go.Indicator(
        mode="gauge+number",
        value=score,
        number={
            "font": {"size": 42, "color": colour, "family": _MONO},
            "suffix": " / 100",
        },
        gauge={
            "axis": {
                "range": [0, 100],
                "tickvals": [0, 30, 70, 100],
                "ticktext": ["0", "30", "70", "100"],
                "tickwidth": 1,
                "tickcolor": _BORDER,
                "tickfont": {"size": 10, "color": _TEXT},
            },
            "bar": {"color": colour, "thickness": 0.22},
            "bgcolor": _SURFACE,
            "borderwidth": 1,
            "bordercolor": _BORDER,
            "steps": [
                {"range": [0, 30],   "color": "#0d2119"},
                {"range": [30, 70],  "color": "#1a1400"},
                {"range": [70, 100], "color": "#1a0d0d"},
            ],
        },
        title={
            "text": verdict.upper(),
            "font": {"size": 11, "color": colour, "family": _FONT},
        },
    ))
    fig.update_layout(**_base(height=230, t=24, b=8))
    return fig


def detection_donut(vt: dict[str, Any]) -> go.Figure:
    """VirusTotal engine results — restrained donut."""
    if not vt.get("available") or vt.get("total_engines", 0) == 0:
        return _empty("No engine data")

    labels  = ["Malicious", "Suspicious", "Harmless", "Undetected"]
    values  = [vt.get(k, 0) for k in ("malicious", "suspicious", "harmless", "undetected")]
    colours = [_MALICIOUS_COL, _SUSPICIOUS_COL, _SAFE_COL, _NEUTRAL_COL]

    fig = go.Figure(go.Pie(
        labels=labels,
        values=values,
        hole=0.62,
        marker={"colors": colours, "line": {"color": _BG, "width": 2}},
        textinfo="percent",
        textfont={"size": 10, "color": "#e6edf3"},
        hovertemplate="<b>%{label}</b>: %{value}<extra></extra>",
        sort=False,
    ))
    total = vt.get("total_engines", 0)
    fig.update_layout(
        **_base(height=220, t=32, b=8),
        legend=dict(
            font={"size": 10, "color": _TEXT},
            bgcolor="rgba(0,0,0,0)",
            orientation="v",
            x=1.02,
            y=0.5,
        ),
        annotations=[dict(
            text=f"<b>{total}</b><br><span style='font-size:9px'>engines</span>",
            x=0.5, y=0.5,
            font={"size": 12, "color": "#e6edf3", "family": _MONO},
            showarrow=False,
        )],
        title=dict(text="Engine Results", font=dict(size=11, color=_TEXT)),
    )
    return fig


def history_timeline(history: list[dict[str, Any]]) -> go.Figure:
    """Score over time — scatter with connecting line."""
    if not history:
        return _empty("No history")

    import pandas as pd
    df = pd.DataFrame(history).sort_values("timestamp")

    cmap = {
        config.VERDICT_SAFE:       _SAFE_COL,
        config.VERDICT_SUSPICIOUS: _SUSPICIOUS_COL,
        config.VERDICT_MALICIOUS:  _MALICIOUS_COL,
    }
    colours = [cmap.get(v, _NEUTRAL_COL) for v in df["verdict"]]

    fig = go.Figure()
    fig.add_trace(go.Scatter(
        x=df["timestamp"],
        y=df["score"],
        mode="lines",
        line=dict(color=_BORDER, width=1),
        showlegend=False,
        hoverinfo="skip",
    ))
    fig.add_trace(go.Scatter(
        x=df["timestamp"],
        y=df["score"],
        mode="markers",
        marker=dict(color=colours, size=7, line=dict(color=_BG, width=1)),
        text=df["indicator"],
        customdata=df["verdict"],
        hovertemplate="<b>%{text}</b><br>Score: %{y}  |  %{customdata}<br>%{x}<extra></extra>",
        showlegend=False,
    ))
    fig.add_hline(y=30, line=dict(color=_SAFE_COL, width=1, dash="dot"), opacity=0.3)
    fig.add_hline(y=70, line=dict(color=_MALICIOUS_COL, width=1, dash="dot"), opacity=0.3)
    fig.update_xaxes(
        gridcolor=_SURFACE, zeroline=False,
        tickfont=dict(size=10, color=_TEXT),
        showline=True, linecolor=_BORDER,
    )
    fig.update_yaxes(
        range=[0, 105], gridcolor=_SURFACE, zeroline=False,
        tickfont=dict(size=10, color=_TEXT),
        title_text="Score", title_font=dict(size=10, color=_TEXT),
        showline=True, linecolor=_BORDER,
        tickvals=[0, 30, 70, 100],
    )
    fig.update_layout(
        **_base(height=190, t=32, b=24),
        title=dict(text="Investigation History", font=dict(size=11, color=_TEXT)),
    )
    return fig


def breakdown_chart(breakdown: list[dict[str, Any]]) -> go.Figure:
    """Horizontal bar — one bar per intelligence source."""
    if not breakdown:
        return _empty("No breakdown data")

    sources = [b["source"] for b in breakdown]
    contribs = [b["contribution"] for b in breakdown]
    weights = [b["weight"] for b in breakdown]
    raw_scores = [b.get("raw_score", 0) for b in breakdown]

    colours = [
        _SAFE_COL if r < 33 else _SUSPICIOUS_COL if r < 66 else _MALICIOUS_COL
        for r in raw_scores
    ]

    fig = go.Figure(go.Bar(
        x=contribs,
        y=sources,
        orientation="h",
        marker=dict(color=colours, line=dict(color=_BG, width=1)),
        text=[f"{c:.1f}" for c in contribs],
        textposition="outside",
        textfont=dict(size=10, color=_TEXT),
        hovertemplate="<b>%{y}</b>: %{x:.1f} pts contributed (max %{customdata})<extra></extra>",
        customdata=weights,
    ))
    fig.update_xaxes(
        range=[0, max(weights) + 5],
        gridcolor=_SURFACE, zeroline=False,
        tickfont=dict(size=10, color=_TEXT),
        title_text="Points contributed",
        title_font=dict(size=10, color=_TEXT),
        showline=True, linecolor=_BORDER,
    )
    fig.update_yaxes(
        gridcolor=_SURFACE, zeroline=False,
        tickfont=dict(size=11, color="#e6edf3"),
        showline=False,
    )
    fig.update_layout(
        **_base(height=max(160, len(breakdown) * 48 + 48), t=32, b=32),
        title=dict(text="Score Contribution by Source", font=dict(size=11, color=_TEXT)),
        bargap=0.35,
    )
    return fig


def _empty(message: str) -> go.Figure:
    fig = go.Figure()
    fig.add_annotation(
        text=message, xref="paper", yref="paper",
        x=0.5, y=0.5, showarrow=False,
        font={"color": _TEXT, "size": 12, "family": _FONT},
    )
    fig.update_layout(**_base(height=140))
    return fig


# Keep old name as alias so existing callers don't break
score_breakdown_bar = breakdown_chart
port_bar = _empty  # replaced by HTML tag display in ui.py
