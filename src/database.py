"""SQLite persistence layer for investigation history."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Generator

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import config
from src.utils import get_logger

logger = get_logger(__name__)

_CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS investigations (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator   TEXT    NOT NULL,
    itype       TEXT    NOT NULL,
    timestamp   TEXT    NOT NULL,
    score       INTEGER NOT NULL,
    verdict     TEXT    NOT NULL,
    vt_data     TEXT,
    abuse_data  TEXT,
    shodan_data TEXT,
    whois_data  TEXT,
    summary     TEXT,
    breakdown   TEXT
);
"""

_CREATE_INDEX = """
CREATE INDEX IF NOT EXISTS idx_indicator ON investigations (indicator);
"""


@contextmanager
def _conn() -> Generator[sqlite3.Connection, None, None]:
    con = sqlite3.connect(config.DB_PATH)
    con.row_factory = sqlite3.Row
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def initialise() -> None:
    """Create tables if they don't exist."""
    with _conn() as con:
        con.execute(_CREATE_TABLE)
        con.execute(_CREATE_INDEX)
    logger.info("Database initialised at %s", config.DB_PATH)


def save(
    indicator: str,
    itype: str,
    score: int,
    verdict: str,
    vt: dict | None,
    abuse: dict | None,
    shodan: dict | None,
    whois: dict | None,
    summary: str,
    breakdown: list[dict],
) -> int:
    """Insert one investigation record. Returns new row ID."""
    ts = datetime.now(timezone.utc).isoformat()
    with _conn() as con:
        cur = con.execute(
            """INSERT INTO investigations
               (indicator, itype, timestamp, score, verdict,
                vt_data, abuse_data, shodan_data, whois_data, summary, breakdown)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (
                indicator, itype, ts, score, verdict,
                _j(vt), _j(abuse), _j(shodan), _j(whois),
                summary, _j(breakdown),
            ),
        )
        return cur.lastrowid


def get_history(limit: int = 100) -> list[dict[str, Any]]:
    """Return recent investigations, newest first."""
    with _conn() as con:
        rows = con.execute(
            "SELECT id, indicator, itype, timestamp, score, verdict, summary "
            "FROM investigations ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_by_id(row_id: int) -> dict[str, Any] | None:
    """Fetch a full investigation record by primary key."""
    with _conn() as con:
        row = con.execute(
            "SELECT * FROM investigations WHERE id = ?", (row_id,)
        ).fetchone()
    if not row:
        return None
    d = dict(row)
    for key in ("vt_data", "abuse_data", "shodan_data", "whois_data", "breakdown"):
        d[key] = _uj(d.get(key))
    return d


def get_by_indicator(indicator: str) -> dict[str, Any] | None:
    """Return the most recent investigation for a given indicator."""
    with _conn() as con:
        row = con.execute(
            "SELECT * FROM investigations WHERE indicator = ? ORDER BY id DESC LIMIT 1",
            (indicator,),
        ).fetchone()
    if not row:
        return None
    d = dict(row)
    for key in ("vt_data", "abuse_data", "shodan_data", "whois_data", "breakdown"):
        d[key] = _uj(d.get(key))
    return d


def delete_all() -> int:
    """Wipe all records. Returns count deleted."""
    with _conn() as con:
        cur = con.execute("DELETE FROM investigations")
        return cur.rowcount


def _j(obj: Any) -> str | None:
    return json.dumps(obj, default=str) if obj is not None else None


def _uj(s: str | None) -> Any:
    return json.loads(s) if s else None
