"""VirusTotal API client — v3 API."""

from __future__ import annotations

import time
from typing import Any

import requests

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import config
from src.utils import get_logger, safe_get

logger = get_logger(__name__)

BASE_URL = "https://www.virustotal.com/api/v3"

_ENDPOINT = {
    "ip":     "/ip_addresses/{indicator}",
    "domain": "/domains/{indicator}",
    "url":    "/urls/{indicator}",
    "hash":   "/files/{indicator}",
}


def _headers() -> dict[str, str]:
    return {"x-apikey": config.VIRUSTOTAL_API_KEY}


def _url_id(url: str) -> str:
    """VirusTotal requires base64url-encoded URL (no padding)."""
    import base64
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def query(indicator: str, itype: str) -> dict[str, Any]:
    """Query VirusTotal and return a clean structured result."""
    if not config.VIRUSTOTAL_API_KEY:
        logger.warning("VirusTotal API key not set — returning mock data")
        return _mock(indicator, itype)

    try:
        path = _ENDPOINT.get(itype, "")
        if not path:
            return _error("Unsupported indicator type for VirusTotal")

        target = _url_id(indicator) if itype == "url" else indicator
        url = BASE_URL + path.format(indicator=target)
        resp = requests.get(url, headers=_headers(), timeout=config.REQUEST_TIMEOUT)

        if resp.status_code == 429:
            logger.warning("VirusTotal rate limit hit — waiting 15s")
            time.sleep(15)
            resp = requests.get(url, headers=_headers(), timeout=config.REQUEST_TIMEOUT)

        if resp.status_code == 404:
            return _not_found(indicator)

        resp.raise_for_status()
        data = resp.json()
        return _parse(data, itype)

    except requests.exceptions.Timeout:
        return _error("VirusTotal request timed out")
    except requests.exceptions.RequestException as exc:
        logger.error("VirusTotal error: %s", exc)
        return _error(str(exc))


def _parse(data: dict, itype: str) -> dict[str, Any]:
    attrs = safe_get(data, "data", "attributes", default={})
    stats = safe_get(attrs, "last_analysis_stats", default={})

    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    harmless = int(stats.get("harmless", 0))
    undetected = int(stats.get("undetected", 0))
    total = malicious + suspicious + harmless + undetected

    detection_ratio = (malicious + suspicious) / total if total > 0 else 0.0

    result: dict[str, Any] = {
        "source": "VirusTotal",
        "available": True,
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected,
        "total_engines": total,
        "detection_ratio": round(detection_ratio, 4),
        "detection_pct": f"{detection_ratio * 100:.1f}%",
        "reputation": attrs.get("reputation", 0),
        "error": None,
    }

    if itype in ("ip", "domain"):
        result["country"] = attrs.get("country", "")
        result["asn"] = attrs.get("asn", "")
        result["as_owner"] = attrs.get("as_owner", "")
        result["network"] = attrs.get("network", "")
        result["categories"] = attrs.get("categories", {})
        result["tags"] = attrs.get("tags", [])

    if itype == "hash":
        result["file_name"] = safe_get(attrs, "meaningful_name", default="")
        result["file_type"] = attrs.get("type_description", "")
        result["file_size"] = attrs.get("size", 0)
        result["sha256"] = attrs.get("sha256", "")
        result["md5"] = attrs.get("md5", "")

    if itype == "url":
        result["final_url"] = attrs.get("last_final_url", "")
        result["title"] = attrs.get("title", "")

    return result


def _mock(indicator: str, itype: str) -> dict[str, Any]:
    """Realistic mock for demo mode."""
    return {
        "source": "VirusTotal",
        "available": True,
        "malicious": 3,
        "suspicious": 1,
        "harmless": 65,
        "undetected": 21,
        "total_engines": 90,
        "detection_ratio": 0.044,
        "detection_pct": "4.4%",
        "reputation": -5,
        "country": "US",
        "asn": "AS15169",
        "as_owner": "Google LLC",
        "network": "8.8.8.0/24",
        "categories": {},
        "tags": [],
        "error": None,
        "_demo": True,
    }


def _error(msg: str) -> dict[str, Any]:
    return {"source": "VirusTotal", "available": False, "error": msg, "detection_ratio": 0.0,
            "malicious": 0, "suspicious": 0, "total_engines": 0}


def _not_found(indicator: str) -> dict[str, Any]:
    return {"source": "VirusTotal", "available": True, "error": "Not found in VirusTotal database",
            "malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 0,
            "total_engines": 0, "detection_ratio": 0.0, "detection_pct": "0.0%", "reputation": 0}
