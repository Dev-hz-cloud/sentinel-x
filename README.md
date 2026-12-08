# SENTINEL X

> **Digital Threat Detection System** — a lightweight, offline cybersecurity demonstration platform with a GTA VI × Nothing OS inspired dark dashboard.

SENTINEL X is a self-contained web app for exploring three core detection workflows:

1. **Message & phishing detection** — rule-based language and link analysis.
2. **URL threat analysis** — structural inspection without ever visiting the link.
3. **Network anomaly detection** — CSV log analysis with statistical rules and optional Isolation Forest.

The UI is a single-page dark dashboard built with Flask, HTML, CSS, and vanilla JavaScript. Analysis history is stored locally in SQLite. Everything runs on your machine — no URLs are opened, no traffic is intercepted, and no data leaves the device.

---

## Screenshots

| Dashboard | Message & phishing detection |
| --- | --- |
| ![Dashboard](docs/screenshots/dashboard.png) | ![Message scan](docs/screenshots/message.png) |

| URL threat analysis | Network anomaly detection |
| --- | --- |
| ![URL analysis](docs/screenshots/url.png) | ![Network logs](docs/screenshots/network.png) |

> The interface uses a high-contrast black canvas, neon-magenta accents, monospace telemetry, and a stylised neon skyline — a blend of the **GTA VI** vibe and **Nothing OS** minimalism.

---

## Features

- **Unified dashboard** — total analyses, high-risk findings, network anomalies, suspicious findings, recent activity, and an overall status banner.
- **Message & phishing scanner** — scores urgency, financial lures, credential requests, impersonation, threats, secrecy, and embedded links, then returns matched terms, an explanation, and recommended precautions.
- **URL analyser** — inspects scheme, host structure, IP hosts, punycode, `@` tricks, subdomain depth, high-abuse TLDs, shorteners, ports, redirect params, encoding, and executable downloads. URLs are parsed as text only and never requested.
- **Network log analyser** — upload a CSV (max 2 MB / 5,000 rows) or run the bundled synthetic demo. Flags unusual volume, connection frequency, risky ports, unusual durations, and optional multivariate outliers via Isolation Forest.
- **Explainable results** — every finding comes with the signals that triggered it.
- **Local history** — every scan is stored in SQLite and surfaced on the dashboard.
- **Deterministic fallbacks** — Pandas and Scikit-learn are optional; the app degrades gracefully to built-in CSV parsing and statistical rules.
- **Hardened by default** — CSP and security headers, escaped dynamic output, validated and size-limited uploads.

---

## Tech stack

- **Backend:** Python 3.10+, Flask
- **Analysis:** Python standard library (`re`, `urllib`, `ipaddress`, `csv`, `sqlite3`), Pandas *(optional)*, Scikit-learn *(optional)*
- **Frontend:** HTML5, CSS3, vanilla JavaScript (no build step)
- **Storage:** SQLite (`sentinel.db`, created automatically)
- **Theme:** GTA VI × Nothing OS inspired dark UI

---

## Requirements

- Python 3.10+
- Flask
- Pandas (optional, used for CSV parsing)
- Scikit-learn (optional, used for Isolation Forest)

The analyser automatically falls back to Python's built-in CSV reader and transparent statistical rules when Pandas or Scikit-learn is unavailable.

---

## Setup

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Open <http://127.0.0.1:5000>.

For a more minimal install, `pip install Flask` is enough. The network module will still work using the built-in statistical fallback.

---

## Project structure

```text
sentinel-x/
├── app.py                  Flask routes and API endpoints
├── detection.py            Message and URL rule engines
├── network_analysis.py     CSV parsing and anomaly detection
├── database.py             SQLite history and dashboard statistics
├── requirements.txt
├── README.md
├── .gitignore
├── templates/
│   └── index.html
├── static/
│   ├── style.css
│   ├── script.js
│   ├── palms.svg
│   └── skyline.svg
├── docs/
│   └── screenshots/
│       ├── dashboard.png
│       ├── message.png
│       ├── url.png
│       └── network.png
└── sample_data/
    └── network_logs.csv
```

A `sentinel.db` SQLite file is created automatically on first run and is intentionally git-ignored.

---

## Demo flow

1. Open the **Dashboard** to see total analyses, high-risk findings, network anomalies, recent activity, and overall status.
2. Use **Message scan** with the built-in sample button.
3. Use **URL analysis** with the built-in risky-URL sample.
4. Use **Network logs** and click **Run synthetic demo log**, or upload `sample_data/network_logs.csv`.

---

## Detection logic

### Messages

Deterministic rule groups score urgency, financial lures, credential requests, impersonation, threats, generic phishing phrasing, secrecy, and embedded links. Each rule contributes a documented weight. The total is clamped to 0–100:

- **65–100:** High Risk
- **30–64:** Suspicious
- **0–29:** Safe

The response includes the matched terms, explanation, and recommended precautions.

### URLs

The URL is parsed as text only and is never requested or resolved. Indicators include:

- HTTP instead of HTTPS, missing scheme, IP-address hosts
- Punycode, `@` tricks, nested subdomains, hyphenated or digit-heavy hosts
- High-abuse TLDs, URL shorteners, non-standard ports
- Redirect parameters, sensitive path keywords, heavy encoding
- Very long URLs, executable downloads, and other structural oddities

A clean result is **not** a guarantee of safety, and a risky result is **not** proof of malice. No live threat-intelligence service is used.

### Network logs

The CSV parser accepts these columns (aliases are supported):

| Column | Required | Notes |
| --- | --- | --- |
| `source_ip` | Yes | Used for connection-frequency analysis |
| `destination_port` | Yes | Numeric value, 0–65535 |
| `bytes` | Yes | Numeric byte count |
| `destination_ip` | No | Shown in flagged rows |
| `timestamp` | No | Shown if present |
| `protocol` | No | Shown if present |
| `duration` | No | Numeric seconds |

Every event is evaluated for:

- Unusual traffic volume (robust IQR on log-transformed bytes)
- Abnormal connection frequency per source IP
- Uncommon or high-risk destination ports
- Unusual connection duration
- Multivariate outliers via Isolation Forest (when available)

Limits: CSV only, maximum 2 MB, maximum 5,000 rows, minimum 5 valid rows. Invalid or non-numeric rows are skipped and reported. Uploaded files are never executed.

---

## Security notes

- Submitted URLs are never opened, resolved, or downloaded.
- Only authorised or synthetic network logs should be analysed; the app does not scan or intercept traffic.
- Inputs and uploads are validated and size-limited.
- Dynamic output is escaped in the browser to reduce XSS risk.
- No API keys, credentials, or `.env` files are required or stored in this repository.
- The bundled sample data uses reserved / documentation IP ranges and synthetic values.
- Detection results are heuristic and explainable, not a claim of verified maliciousness.

---

## Ideas for future expansion

- Add user-defined detection rules and thresholds.
- Export analysis history to CSV/JSON.
- Add time-window features and richer network baselines.
- Add optional threat-intelligence lookups with explicit API configuration.
- Add unit tests for the rule engines and CSV parser.

---

## License

This project is provided for educational and demonstration purposes.
