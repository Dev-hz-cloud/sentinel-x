# SENTINEL X

> **Digital Threat Detection System** — a lightweight, offline cybersecurity demonstration platform with a GTA VI × Nothing OS inspired dark dashboard.

SENTINEL X is a self-contained web app for exploring three core detection workflows:

1. **Message & phishing detection** — rule-based language and link analysis.
2. **URL & phishing analysis** — domain validation, typosquatting checks, optional SSRF-protected live inspection, TLS and security-header review.
3. **Network anomaly detection** — CSV log analysis with statistical rules and optional Isolation Forest.

The UI is a single-page dark dashboard built with Flask, HTML, CSS, and vanilla JavaScript. Analysis history is stored locally in SQLite. Message and network analysis stay local. URL analysis makes bounded, SSRF-protected outbound requests only when you run a scan, and never executes downloaded JavaScript.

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
- **URL & phishing analyser** — normalises the URL, extracts the registrable domain, checks DNS A/AAAA records, reachability, HTTP status, redirects, HTTPS, TLS certificate validity and expiry, security headers, cookies, page metadata, login forms and brand/domain mismatches.
- **Typosquatting detection** — edit-distance checks, leetspeak substitutions, duplicated/missing/substituted characters, punycode and Unicode look-alikes, suspicious subdomains, and a small transparent brand list.
- **Optional reputation lookup** — Google Safe Browsing support through a server-side API key. Clean, unavailable and inconclusive results are shown distinctly; no result is fabricated.
- **Explainable risk scoring** — every finding includes the check name, result, risk level, reason, evidence and suggested defensive action. Low, Medium, High, Critical and Unknown verdicts are supported.
- **Network log analyser** — upload a CSV (max 2 MB / 5,000 rows) or run the bundled synthetic demo. Flags unusual volume, connection frequency, risky ports, unusual durations, and optional multivariate outliers via Isolation Forest.
- **Local history** — every scan is stored in SQLite, including URL scan status and individual findings (evidence and page content are not stored).
- **Deterministic fallbacks** — Pandas and Scikit-learn are optional; the app degrades gracefully to built-in CSV parsing and statistical rules.
- **Hardened by default** — CSP and security headers, escaped dynamic output, validated and size-limited uploads, and SSRF-safe outbound URL fetching.

---

## Tech stack

- **Backend:** Python 3.10+, Flask
- **Analysis:** Python standard library (`re`, `urllib`, `ipaddress`, `socket`, `ssl`, `http.client`, `html.parser`, `csv`, `sqlite3`), Pandas *(optional)*, Scikit-learn *(optional)*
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

## Environment variables

All variables are optional. Keys are read server-side only and are never sent to the browser.

| Variable | Default | Purpose |
| --- | --- | --- |
| `GOOGLE_SAFE_BROWSING_API_KEY` | unset | Enables the optional Google Safe Browsing reputation lookup. `SAFE_BROWSING_API_KEY` is accepted as an alias. |
| `SENTINEL_DISABLE_LIVE_SCAN` | `false` | Set to `1`/`true` to disable all live DNS/HTTP/TLS inspection and keep structural-only analysis. |
| `SENTINEL_DISABLE_REPUTATION` | `false` | Set to `1`/`true` to skip the optional reputation provider while keeping live inspection. |

When no Safe Browsing key is present, the UI reports the reputation check as **not configured**, not as clean.

For Render or another host, add these as environment variables/secrets in the service settings. Do not commit them.

---

## Tests

The test suite uses the standard library `unittest` module and mocks all outbound network calls.

```bash
python -m unittest discover -s tests -v
```

Coverage includes URL normalisation and malformed input, IPv4/IPv6 private-address blocking, mixed DNS answers, redirect validation, typosquatting variants, TLS/HTTP failure states, security headers and cookies, Safe Browsing success/failure timeouts, database migration/persistence, and regression checks for the existing message and network modules.

---

## Project structure

```text
sentinel-x/
├── app.py                  Flask routes and API endpoints
├── detection.py            Message and structural URL rule engines
├── url_analysis.py         SSRF-safe URL, DNS, TLS, header and reputation analysis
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
├── tests/
│   ├── test_existing_modules.py
│   └── test_url_analysis.py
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
3. Use **URL analysis** with the built-in risky sample. The sample demonstrates an HTTP link, a brand-like subdomain and a shortener; live DNS/TLS inspection may report that the domain does not resolve.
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

URL analysis combines passive structure checks with an optional, bounded live inspection.

**Validation and domain information.** The URL is normalised, restricted to `http`/`https`, and the host is IDNA-encoded if necessary. DNS `A` and `AAAA` records, resolution status, HTTP status and redirects are reported separately. The scanner clearly distinguishes a valid, reachable site from an unreachable server, a domain that does not resolve, an HTTP error such as 404, and a blocked private/internal destination.

**Phishing and typosquatting.** A small, editable brand list (`BRAND_DOMAINS` in `url_analysis.py`) is compared against the registrable domain and subdomains. Checks include Levenshtein edit distance, missing/duplicated/substituted/additional characters, leetspeak substitutions such as `faceb00k` → `facebook`, punycode decoding, confusable Unicode characters and mixed scripts. Similarity produces an explanatory finding, not an automatic malicious verdict.

**Live website inspection.** When live scanning is enabled, the scanner makes a pinned, SSRF-safe request and inspects the page title, metadata, HTTPS availability, TLS certificate validity/expiry, redirect chain, security headers, observable cookie flags, and login/password form indicators. Downloaded JavaScript is never executed, forms are never submitted, executable/binary bodies are not downloaded, and response bodies are limited to 256 KiB.

**Threat intelligence.** If `GOOGLE_SAFE_BROWSING_API_KEY` is configured, the exact submitted URL is checked against Google Safe Browsing. The response distinguishes `clean`, `malicious`, `unavailable`, `inconclusive` and `not_configured`. No API result is invented when the provider cannot be reached.

**Risk levels.** Overall classification is derived from the highest finding severity and a transparent weighted score:

- **Critical Risk** — a critical finding such as a reputation threat match, or a very high combined score.
- **High Risk** — strong impersonation, invalid certificate, or other high findings.
- **Medium Risk** — one or more medium findings that require review.
- **Low Risk** — no strong indicators, or only low/info findings.
- **Unknown** — insufficient information (blocked, unresolvable or unreachable destination) without high-risk evidence.

Every finding includes a check name, result, risk level, reason, evidence and suggested defensive action. HTTPS and reachability are never treated as proof of legitimacy. An unreachable or non-resolving site is **not** labelled malicious.

### URL scanner safety controls

- Only HTTP and HTTPS are accepted; other schemes are rejected.
- Localhost, single-label hosts, `.local`/`.internal`-style names, and private, loopback, link-local, reserved, multicast, CGNAT and documentation IP ranges are blocked over both IPv4 and IPv6.
- Every DNS answer is validated. If any answer is non-public, the whole host is rejected.
- The TCP connection is pinned to a validated IP address while TLS SNI and certificate verification still use the original hostname, preventing DNS-rebinding/TOCTOU bypasses.
- Redirects are not followed automatically. Each destination is parsed, resolved and validated before a new pinned connection is made, with a redirect limit.
- Live inspection is restricted to ports 80 and 443, with strict connection/read timeouts and a bounded response size.
- Unsafe or unparseable input is rejected with a clear message. Internal/private destinations return a blocked result rather than a malicious verdict.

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

- URL analysis only connects to public HTTP/HTTPS destinations after validating every resolved IPv4/IPv6 address. Private, loopback, link-local, reserved and internal destinations are blocked.
- Outbound connections are pinned to validated addresses, redirects are validated individually, and response size/time are limited.
- The URL scanner never executes JavaScript, submits forms, enters credentials, or downloads executable bodies.
- Only authorised or synthetic network logs should be analysed; the app does not scan or intercept traffic.
- Inputs and uploads are validated and size-limited.
- Dynamic output is escaped in the browser to reduce XSS risk.
- API keys are read from environment variables, never hardcoded, and never exposed to frontend JavaScript.
- Scan history stores the submitted URL, timestamp, classification, scan status and finding summaries. It does **not** store page content, evidence strings, cookie values, passwords or tokens.
- The bundled sample data uses reserved / documentation IP ranges and synthetic values.
- Detection results are heuristic and explainable, not a claim of verified maliciousness.

---

## Limitations

- Reputation checks require `GOOGLE_SAFE_BROWSING_API_KEY` and outbound access to Google. Without them the result is explicitly unavailable/not configured.
- Live inspection depends on the target site being reachable from the server. Some sites block automated clients or return bot challenges.
- Domain similarity uses a small built-in brand list and edit-distance heuristics; it cannot know every legitimate domain or every phishing pattern.
- TLS inspection validates the certificate presented to the server, but cannot assess the organisation's internal security.
- Security-header and cookie checks describe only what is observable on the fetched response. Cookies set later via JavaScript or other responses are not visible.
- A clean result is not a guarantee of safety; a risky result is not proof of malice.

---

## Ideas for future expansion

- Add user-defined detection rules, brand lists and thresholds.
- Export analysis history to CSV/JSON.
- Add time-window features and richer network baselines.
- Add additional reputation providers behind server-side configuration.
- Add scheduled rescans and reputation-result caching.

---

## License

This project is provided for educational and demonstration purposes.
