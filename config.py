"""Central configuration — loads env vars, defines constants."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).parent
load_dotenv(ROOT / ".env")

# API keys — empty string means demo/mock mode for that source
VIRUSTOTAL_API_KEY: str = os.getenv("VIRUSTOTAL_API_KEY", "")
ABUSEIPDB_API_KEY: str = os.getenv("ABUSEIPDB_API_KEY", "")
SHODAN_API_KEY: str = os.getenv("SHODAN_API_KEY", "")

# Storage
DB_PATH: Path = ROOT / "threatlens.db"
REPORTS_DIR: Path = ROOT / "reports"
REPORTS_DIR.mkdir(exist_ok=True)

# Scoring thresholds
SCORE_SAFE = 30
SCORE_SUSPICIOUS = 70

# Verdict labels
VERDICT_SAFE = "Safe"
VERDICT_SUSPICIOUS = "Suspicious"
VERDICT_MALICIOUS = "Malicious"

# Verdict colours (hex)
COLOUR_SAFE = "#16a34a"
COLOUR_SUSPICIOUS = "#d97706"
COLOUR_MALICIOUS = "#dc2626"

# Request timeout
REQUEST_TIMEOUT = 10

# App meta
APP_NAME = "ThreatLens"
APP_VERSION = "1.0.0"
APP_TAGLINE = "Threat Intelligence Dashboard"
