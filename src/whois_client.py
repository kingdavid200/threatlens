"""WHOIS lookup client — domain registration and age data."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from src.utils import get_logger

logger = get_logger(__name__)


def query(domain: str) -> dict[str, Any]:
    """Perform WHOIS lookup and return structured data."""
    try:
        import whois as python_whois
        data = python_whois.whois(domain)
        return _parse(data, domain)
    except ImportError:
        return _error("python-whois not installed")
    except Exception as exc:
        logger.warning("WHOIS lookup failed for %s: %s", domain, exc)
        return _error(str(exc))


def _parse(data: Any, domain: str) -> dict[str, Any]:
    creation = _first_date(getattr(data, "creation_date", None))
    expiry = _first_date(getattr(data, "expiration_date", None))
    updated = _first_date(getattr(data, "updated_date", None))

    age_days: int | None = None
    if creation:
        try:
            now = datetime.now(timezone.utc)
            created_aware = creation.replace(tzinfo=timezone.utc) if creation.tzinfo is None else creation
            age_days = (now - created_aware).days
        except Exception:
            age_days = None

    registrar = getattr(data, "registrar", None)
    if isinstance(registrar, list):
        registrar = registrar[0] if registrar else ""

    name_servers = getattr(data, "name_servers", []) or []
    if isinstance(name_servers, str):
        name_servers = [name_servers]
    name_servers = [ns.lower() for ns in name_servers]

    registrant = getattr(data, "org", None) or getattr(data, "name", None) or ""
    if isinstance(registrant, list):
        registrant = registrant[0] if registrant else ""

    emails = getattr(data, "emails", []) or []
    if isinstance(emails, str):
        emails = [emails]

    country = getattr(data, "country", None) or ""
    if isinstance(country, list):
        country = country[0] if country else ""

    status = getattr(data, "status", []) or []
    if isinstance(status, str):
        status = [status]

    return {
        "source": "WHOIS",
        "available": True,
        "domain": domain,
        "registrar": registrar or "",
        "registrant": registrant,
        "creation_date": creation.isoformat() if creation else "",
        "expiry_date": expiry.isoformat() if expiry else "",
        "updated_date": updated.isoformat() if updated else "",
        "age_days": age_days,
        "age_years": round(age_days / 365.25, 1) if age_days is not None else None,
        "name_servers": name_servers[:6],
        "emails": emails[:4],
        "country": country,
        "status": status[:4],
        "dnssec": str(getattr(data, "dnssec", "")),
        "error": None,
    }


def _first_date(val: Any) -> datetime | None:
    if val is None:
        return None
    if isinstance(val, list):
        val = val[0] if val else None
    if isinstance(val, datetime):
        return val
    if isinstance(val, str):
        try:
            from dateutil import parser as dtparser
            return dtparser.parse(val)
        except Exception:
            return None
    return None


def _error(msg: str) -> dict[str, Any]:
    return {
        "source": "WHOIS",
        "available": False,
        "error": msg,
        "age_days": None,
        "age_years": None,
        "registrar": "",
        "creation_date": "",
        "name_servers": [],
    }
