"""AbuseIPDB API client — checks IP reputation and abuse reports."""

from __future__ import annotations

from typing import Any

import requests

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import config
from src.utils import get_logger

logger = get_logger(__name__)

BASE_URL = "https://api.abuseipdb.com/api/v2/check"


def query(ip: str) -> dict[str, Any]:
    """Query AbuseIPDB for IP reputation. Returns clean structured dict."""
    if not config.ABUSEIPDB_API_KEY:
        logger.warning("AbuseIPDB API key not set — returning mock data")
        return _mock(ip)

    try:
        resp = requests.get(
            BASE_URL,
            headers={"Key": config.ABUSEIPDB_API_KEY, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": True},
            timeout=config.REQUEST_TIMEOUT,
        )

        if resp.status_code == 429:
            return _error("AbuseIPDB rate limit reached")
        if resp.status_code == 422:
            return _error(f"Invalid IP address: {ip}")

        resp.raise_for_status()
        data = resp.json().get("data", {})
        return _parse(data)

    except requests.exceptions.Timeout:
        return _error("AbuseIPDB request timed out")
    except requests.exceptions.RequestException as exc:
        logger.error("AbuseIPDB error: %s", exc)
        return _error(str(exc))


def _parse(data: dict) -> dict[str, Any]:
    return {
        "source": "AbuseIPDB",
        "available": True,
        "ip": data.get("ipAddress", ""),
        "is_public": data.get("isPublic", True),
        "ip_version": data.get("ipVersion", 4),
        "is_whitelisted": data.get("isWhitelisted", False),
        "abuse_confidence": int(data.get("abuseConfidenceScore", 0)),
        "country_code": data.get("countryCode", ""),
        "isp": data.get("isp", ""),
        "domain": data.get("domain", ""),
        "total_reports": int(data.get("totalReports", 0)),
        "num_distinct_users": int(data.get("numDistinctUsers", 0)),
        "last_reported": data.get("lastReportedAt", ""),
        "usage_type": data.get("usageType", ""),
        "error": None,
    }


def _mock(ip: str) -> dict[str, Any]:
    return {
        "source": "AbuseIPDB",
        "available": True,
        "ip": ip,
        "is_public": True,
        "ip_version": 4,
        "is_whitelisted": False,
        "abuse_confidence": 12,
        "country_code": "US",
        "isp": "Cloudflare, Inc.",
        "domain": "cloudflare.com",
        "total_reports": 4,
        "num_distinct_users": 3,
        "last_reported": "2026-04-01T12:00:00+00:00",
        "usage_type": "Data Center/Web Hosting/Transit",
        "error": None,
        "_demo": True,
    }


def _error(msg: str) -> dict[str, Any]:
    return {"source": "AbuseIPDB", "available": False, "error": msg,
            "abuse_confidence": 0, "total_reports": 0}
