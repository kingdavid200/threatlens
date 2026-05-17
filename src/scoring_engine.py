"""Risk scoring engine — combines multi-source signals into 0–100 score."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import config


@dataclass
class ScoreResult:
    score: int
    verdict: str
    colour: str
    breakdown: list[dict[str, Any]] = field(default_factory=list)
    summary: str = ""


# Weight budget — sum = 100
_WEIGHTS = {
    "virustotal": 45,
    "abuseipdb": 25,
    "shodan": 20,
    "whois": 10,
}


def compute(
    vt: dict[str, Any],
    abuse: dict[str, Any] | None,
    shodan: dict[str, Any] | None,
    whois: dict[str, Any] | None,
    itype: str,
) -> ScoreResult:
    """Combine all source signals into a unified risk score."""
    breakdown: list[dict[str, Any]] = []
    weighted_total = 0.0
    weight_used = 0.0

    # ── VirusTotal ────────────────────────────────────────────────────────────
    vt_contrib = 0.0
    if vt.get("available") and vt.get("error") is None:
        ratio = float(vt.get("detection_ratio", 0.0))
        # Aggressive scaling: 10% detection → already high score
        vt_raw = min(ratio * 5, 1.0)  # 20% detection = max VT score
        vt_contrib = vt_raw * _WEIGHTS["virustotal"]
        weighted_total += vt_contrib
        weight_used += _WEIGHTS["virustotal"]
        breakdown.append({
            "source": "VirusTotal",
            "label": f"{vt.get('malicious', 0)}/{vt.get('total_engines', 0)} engines flagged",
            "raw_score": round(vt_raw * 100),
            "contribution": round(vt_contrib, 1),
            "weight": _WEIGHTS["virustotal"],
            "detail": f"Detection ratio: {vt.get('detection_pct', '0%')}",
        })

    # ── AbuseIPDB ─────────────────────────────────────────────────────────────
    if abuse and abuse.get("available") and itype == "ip":
        confidence = float(abuse.get("abuse_confidence", 0)) / 100.0
        abuse_raw = confidence
        abuse_contrib = abuse_raw * _WEIGHTS["abuseipdb"]
        weighted_total += abuse_contrib
        weight_used += _WEIGHTS["abuseipdb"]
        breakdown.append({
            "source": "AbuseIPDB",
            "label": f"Abuse confidence: {abuse.get('abuse_confidence', 0)}%",
            "raw_score": int(abuse.get("abuse_confidence", 0)),
            "contribution": round(abuse_contrib, 1),
            "weight": _WEIGHTS["abuseipdb"],
            "detail": f"{abuse.get('total_reports', 0)} report(s) from {abuse.get('num_distinct_users', 0)} user(s)",
        })

    # ── Shodan ────────────────────────────────────────────────────────────────
    if shodan and shodan.get("available") and itype in ("ip", "domain"):
        port_count = int(shodan.get("port_count", 0))
        vuln_count = int(shodan.get("vuln_count", 0))
        # Score based on exposure: many open ports + CVEs
        port_score = min(port_count / 20.0, 1.0)  # 20+ ports = max
        vuln_score = min(vuln_count / 5.0, 1.0)   # 5+ CVEs = max
        shodan_raw = (port_score * 0.4) + (vuln_score * 0.6)
        shodan_contrib = shodan_raw * _WEIGHTS["shodan"]
        weighted_total += shodan_contrib
        weight_used += _WEIGHTS["shodan"]
        vuln_label = f"{vuln_count} CVE(s)" if vuln_count else "no CVEs"
        breakdown.append({
            "source": "Shodan",
            "label": f"{port_count} open port(s), {vuln_label}",
            "raw_score": round(shodan_raw * 100),
            "contribution": round(shodan_contrib, 1),
            "weight": _WEIGHTS["shodan"],
            "detail": f"Ports: {', '.join(str(p) for p in (shodan.get('open_ports') or [])[:8])}",
        })

    # ── WHOIS ─────────────────────────────────────────────────────────────────
    if whois and whois.get("available") and itype in ("domain", "url"):
        age_days = whois.get("age_days")
        if age_days is not None:
            # Newly registered domains are higher risk
            if age_days < 30:
                whois_raw = 1.0
                age_label = f"{age_days} days old — very new"
            elif age_days < 180:
                whois_raw = 0.6
                age_label = f"{age_days} days old — relatively new"
            elif age_days < 365:
                whois_raw = 0.3
                age_label = f"{age_days} days old"
            else:
                whois_raw = max(0.0, 1.0 - (age_days / 3650.0))  # 10yr = 0
                age_label = f"{whois.get('age_years', '?')} years old"

            whois_contrib = whois_raw * _WEIGHTS["whois"]
            weighted_total += whois_contrib
            weight_used += _WEIGHTS["whois"]
            breakdown.append({
                "source": "WHOIS",
                "label": age_label,
                "raw_score": round(whois_raw * 100),
                "contribution": round(whois_contrib, 1),
                "weight": _WEIGHTS["whois"],
                "detail": f"Registered: {whois.get('creation_date', 'unknown')} | Registrar: {whois.get('registrar', 'unknown')}",
            })

    # Normalise against weight actually used (graceful degradation)
    if weight_used > 0:
        normalised = (weighted_total / weight_used) * 100
    else:
        normalised = 0.0

    score = max(0, min(100, round(normalised)))
    verdict, colour = _classify(score)
    summary = _build_summary(score, verdict, breakdown)

    return ScoreResult(
        score=score,
        verdict=verdict,
        colour=colour,
        breakdown=breakdown,
        summary=summary,
    )


def _classify(score: int) -> tuple[str, str]:
    if score <= config.SCORE_SAFE:
        return config.VERDICT_SAFE, config.COLOUR_SAFE
    elif score <= config.SCORE_SUSPICIOUS:
        return config.VERDICT_SUSPICIOUS, config.COLOUR_SUSPICIOUS
    else:
        return config.VERDICT_MALICIOUS, config.COLOUR_MALICIOUS


def _build_summary(score: int, verdict: str, breakdown: list[dict]) -> str:
    top = sorted(breakdown, key=lambda x: x["contribution"], reverse=True)
    drivers = [b["source"] for b in top[:2]]
    driver_str = " and ".join(drivers) if drivers else "heuristic signals"
    return (
        f"Risk score {score}/100 — verdict: {verdict}. "
        f"Primary signal driver(s): {driver_str}."
    )
