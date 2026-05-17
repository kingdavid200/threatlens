"""Detect and validate indicator type: IP, domain, URL, or file hash."""

from __future__ import annotations

import re
import socket
from urllib.parse import urlparse


# ── Regex patterns ────────────────────────────────────────────────────────────

_IPV4 = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
_IPV6 = re.compile(r"^[0-9a-fA-F:]{2,39}$")
_MD5 = re.compile(r"^[0-9a-fA-F]{32}$")
_SHA1 = re.compile(r"^[0-9a-fA-F]{40}$")
_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
_DOMAIN = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)
_URL = re.compile(r"^https?://", re.IGNORECASE)

VALID_TYPES = {"ip", "domain", "url", "hash"}


def detect_type(indicator: str) -> str:
    """Return 'ip', 'domain', 'url', or 'hash'. Raises ValueError if unrecognised."""
    indicator = indicator.strip()

    if _URL.match(indicator):
        return "url"

    if _IPV4.match(indicator):
        parts = indicator.split(".")
        if all(0 <= int(p) <= 255 for p in parts):
            return "ip"

    if _MD5.match(indicator) or _SHA1.match(indicator) or _SHA256.match(indicator):
        return "hash"

    if _DOMAIN.match(indicator):
        return "domain"

    # IPv6
    try:
        socket.inet_pton(socket.AF_INET6, indicator)
        return "ip"
    except (OSError, AttributeError):
        pass

    raise ValueError(
        f"Cannot determine indicator type for: '{indicator}'\n"
        "Expected: IPv4/IPv6 address, domain name, URL (http/https), or MD5/SHA1/SHA256 hash."
    )


def validate(indicator: str) -> tuple[str, str]:
    """Clean input and return (cleaned_indicator, detected_type).

    Raises ValueError with a user-facing message on invalid input.
    """
    cleaned = indicator.strip().rstrip("/")
    if not cleaned:
        raise ValueError("Input is empty.")
    if len(cleaned) > 2048:
        raise ValueError("Input exceeds maximum allowed length.")

    itype = detect_type(cleaned)
    return cleaned, itype


def hash_length_label(h: str) -> str:
    n = len(h)
    return {32: "MD5", 40: "SHA1", 64: "SHA256"}.get(n, f"{n}-char hash")
