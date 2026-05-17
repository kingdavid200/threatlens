# ThreatLens

A SOC-analyst-grade threat intelligence dashboard built in Python. Analyses IP addresses, domains, URLs, and file hashes across multiple external intelligence sources, generates a unified risk score, and presents results in a professional dark-themed dashboard.

---

## Features

- Single input box with automatic indicator type detection (IPv4/6, domain, URL, MD5/SHA1/SHA256)
- Queries VirusTotal, AbuseIPDB, Shodan, and WHOIS in parallel
- Weighted risk scoring engine producing a 0–100 score with full breakdown
- Verdict categories: Safe, Suspicious, Malicious
- Dark SOC-style Streamlit interface with Plotly charts
- SQLite-backed investigation history (sidebar, timeline chart)
- One-click PDF and CSV report download
- Demo mode — works without API keys using realistic mock data

---

## Architecture

```
threatlens/
├── app.py                       # Streamlit dashboard
├── config.py                    # Keys, paths, thresholds
├── requirements.txt
├── .env.example                 # API key template
├── threatlens.db                # SQLite (auto-created)
├── reports/                     # Report output directory
└── src/
    ├── input_analyzer.py        # Detect + validate indicator type
    ├── virustotal_client.py     # VT v3 API client
    ├── abuseipdb_client.py      # AbuseIPDB v2 API client
    ├── shodan_client.py         # Shodan API client
    ├── whois_client.py          # WHOIS lookup (python-whois)
    ├── scoring_engine.py        # Weighted risk score aggregation
    ├── database.py              # SQLite CRUD layer
    ├── visualizations.py        # Plotly chart builders
    ├── report_generator.py      # PDF (ReportLab) + CSV export
    └── utils.py                 # Logging, formatting helpers
```

---

## Quick start

### 1. Clone and install

```bash
git clone https://github.com/yourusername/threatlens.git
cd threatlens
python -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Configure API keys (optional)

```bash
cp .env.example .env
```

Edit `.env`:

```
VIRUSTOTAL_API_KEY=your_key_here
ABUSEIPDB_API_KEY=your_key_here
SHODAN_API_KEY=your_key_here
```

The app runs fully in **demo mode** without keys — mock data is injected for each missing source.

### 3. Run

```bash
streamlit run app.py
```

Open http://localhost:8501.

---

## API Keys — Where to Get Them

| Source | Free Tier | URL |
|---|---|---|
| VirusTotal | 4 lookups/min | virustotal.com |
| AbuseIPDB | 1,000/day | abuseipdb.com |
| Shodan | 100 query credits/month | shodan.io |

---

## Risk Scoring Model

Signals are normalised to 0–1 and multiplied by their weight:

| Source | Weight | Signal |
|---|---|---|
| VirusTotal | 45 pts | Detection ratio (malicious + suspicious / total engines) |
| AbuseIPDB | 25 pts | Abuse confidence score (0–100%) |
| Shodan | 20 pts | Open port exposure + CVE count |
| WHOIS | 10 pts | Domain age (newer = higher risk) |

Sources that are unavailable or not applicable to the indicator type are excluded and the remaining weights are renormalised.

### Verdict thresholds

| Score | Verdict |
|---|---|
| 0–30 | Safe |
| 31–70 | Suspicious |
| 71–100 | Malicious |

---

## Supported Indicator Types

| Type | Examples |
|---|---|
| IPv4 | `8.8.8.8`, `185.220.101.47` |
| IPv6 | `2001:4860:4860::8888` |
| Domain | `google.com`, `malware-domain.xyz` |
| URL | `https://github.com`, `http://evil.tk/phish` |
| MD5 | 32-character hex |
| SHA1 | 40-character hex |
| SHA256 | 64-character hex |

---

## Tech Stack

- **Python 3.12+**
- **Streamlit** — dark SOC-style dashboard
- **Plotly** — interactive charts (gauge, donut, bar, timeline)
- **ReportLab** — PDF generation
- **SQLite** — local investigation history
- **python-whois** — domain WHOIS data
- **python-dotenv** — environment variable management

---

## Demo Mode

When API keys are absent, each source returns realistic mock data so the full UI and scoring pipeline can be demonstrated. The sidebar shows each source as "Demo" vs "Live".

---

## Future Improvements

- URLScan.io integration for URL screenshot and DOM analysis
- OTX (AlienVault Open Threat Exchange) threat feed
- Bulk analysis mode (CSV input)
- Email / Slack alert on high-risk findings
- Docker container with gunicorn deployment
- API key rotation and rate limit queuing
- Geolocation map for IP/domain origin

---

## Disclaimer

Portfolio and educational project. Do not rely solely on this tool for production security decisions.
