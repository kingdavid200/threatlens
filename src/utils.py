"""Shared utilities: logging, formatting, timestamp helpers."""

from __future__ import annotations

import logging
import sys
from datetime import datetime, timezone


def get_logger(name: str) -> logging.Logger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
    return logger


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def utcnow_str() -> str:
    return utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")


def timestamp_to_display(ts: str) -> str:
    """Convert stored ISO timestamp to readable form."""
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt.strftime("%d %b %Y  %H:%M UTC")
    except Exception:
        return ts


def truncate(text: str, max_len: int = 60) -> str:
    return text if len(text) <= max_len else text[:max_len - 3] + "..."


def safe_get(d: dict, *keys, default=None):
    """Safely traverse nested dict."""
    for k in keys:
        if not isinstance(d, dict):
            return default
        d = d.get(k, default)
        if d is None:
            return default
    return d
