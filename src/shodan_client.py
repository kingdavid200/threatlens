"""Shodan API client — exposed services and host information."""

from __future__ import annotations

from typing import Any

import requests

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import config
from src.utils import get_logger

logger = get_logger(__name__)

BASE_URL = "https://api.shodan.io/shodan/host/{ip}?key={key}"
DNS_URL = "https://api.shodan.io/dns/resolve?hostnames={domain}&key={key}"


def query_ip(ip: str) -> dict[str, Any]:
    """Query Shodan for an IP address."""
    if not config.SHODAN_API_KEY:
        logger.warning("Shodan API key not set — returning mock data")
        return _mock_ip(ip)

    try:
        url = BASE_URL.format(ip=ip, key=config.SHODAN_API_KEY)
        resp = requests.get(url, timeout=config.REQUEST_TIMEOUT)

        if resp.status_code == 404:
            return _not_found(ip)
        if resp.status_code == 401:
            return _error("Invalid Shodan API key")
        if resp.status_code == 429:
            return _error("Shodan rate limit reached")

        resp.raise_for_status()
        return _parse_ip(resp.json())

    except requests.exceptions.Timeout:
        return _error("Shodan request timed out")
    except requests.exceptions.RequestException as exc:
        logger.error("Shodan error: %s", exc)
        return _error(str(exc))


def query_domain(domain: str) -> dict[str, Any]:
    """Resolve domain to IP via Shodan DNS, then query host info."""
    if not config.SHODAN_API_KEY:
        return _mock_domain(domain)

    try:
        url = DNS_URL.format(domain=domain, key=config.SHODAN_API_KEY)
        resp = requests.get(url, timeout=config.REQUEST_TIMEOUT)
        resp.raise_for_status()
        resolved = resp.json().get(domain, "")
        if resolved:
            return query_ip(resolved)
        return _not_found(domain)
    except requests.exceptions.RequestException as exc:
        return _error(str(exc))


def _parse_ip(data: dict) -> dict[str, Any]:
    ports = data.get("ports", [])
    services = [
        {
            "port": svc.get("port", ""),
            "transport": svc.get("transport", "tcp"),
            "product": svc.get("product", ""),
            "version": svc.get("version", ""),
            "banner": (svc.get("data") or "")[:200],
        }
        for svc in data.get("data", [])
    ]
    vulns = list(data.get("vulns", {}).keys())

    return {
        "source": "Shodan",
        "available": True,
        "ip": data.get("ip_str", ""),
        "org": data.get("org", ""),
        "isp": data.get("isp", ""),
        "country": data.get("country_name", ""),
        "city": data.get("city", ""),
        "asn": data.get("asn", ""),
        "os": data.get("os", ""),
        "open_ports": ports,
        "port_count": len(ports),
        "services": services,
        "vulnerabilities": vulns,
        "vuln_count": len(vulns),
        "tags": data.get("tags", []),
        "last_update": data.get("last_update", ""),
        "hostnames": data.get("hostnames", []),
        "domains": data.get("domains", []),
        "error": None,
    }


def _mock_ip(ip: str) -> dict[str, Any]:
    return {
        "source": "Shodan",
        "available": True,
        "ip": ip,
        "org": "Cloudflare, Inc.",
        "isp": "Cloudflare, Inc.",
        "country": "United States",
        "city": "San Francisco",
        "asn": "AS13335",
        "os": None,
        "open_ports": [80, 443, 8080],
        "port_count": 3,
        "services": [
            {"port": 80, "transport": "tcp", "product": "nginx", "version": "1.24", "banner": ""},
            {"port": 443, "transport": "tcp", "product": "nginx", "version": "1.24", "banner": ""},
            {"port": 8080, "transport": "tcp", "product": "", "version": "", "banner": ""},
        ],
        "vulnerabilities": [],
        "vuln_count": 0,
        "tags": [],
        "last_update": "2026-05-10T00:00:00",
        "hostnames": [],
        "domains": [],
        "error": None,
        "_demo": True,
    }


def _mock_domain(domain: str) -> dict[str, Any]:
    return _mock_ip("1.2.3.4")


def _not_found(target: str) -> dict[str, Any]:
    return {"source": "Shodan", "available": True,
            "error": f"No Shodan data for {target}",
            "open_ports": [], "port_count": 0, "vuln_count": 0, "vulnerabilities": []}


def _error(msg: str) -> dict[str, Any]:
    return {"source": "Shodan", "available": False, "error": msg,
            "open_ports": [], "port_count": 0, "vuln_count": 0, "vulnerabilities": []}
