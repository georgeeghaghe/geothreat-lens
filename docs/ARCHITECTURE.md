# GeoThreatLens∞ architecture

The system was designed by hand on a whiteboard before any code was written.

![GeoThreatLens system architecture, drawn on a whiteboard by George Eghaghe](architecture-board.jpg)

*Original design board, 2026. Drawn by George Eghaghe.*

## The seven layers

| Layer | On the board | In the code today |
|---|---|---|
| 0. Assessment request | Vendor domain, sector, crown jewels, optional alert email. No login. | Same. Nothing personal is required. |
| 1. Evidence ingestion | Parallel queries to public sources | Certificate logs (crt.sh, Cert Spotter as backup), a live certificate check per host, Shodan InternetDB, NVD with CISA's exploited list, Have I Been Pwned, Hudson Rock (stolen logins), SSL Labs, email and website security settings, look-alike domains, and AbuseIPDB (optional key). DeHashed, drawn on the board, was replaced by Hudson Rock: counts and dates only, never passwords. |
| 2. Risk scoring | 0 to 100 per dimension, business impact = sector × crown jewels | Six scored dimensions (vulnerabilities, exposed services, stolen logins, TLS, breaches, email and web security), critical minimum scores, and a sector and crown-jewel multiplier. Every CVE is checked against the products and versions NVD lists as affected. |
| 3. AI narrative | Technical, executive and procurement reports, remediation list | Same, with any provider (Ollama locally, or your own OpenAI, Claude, Gemini or Mistral key). Every statement must cite evidence, and a checker removes anything not supported by it. Optional: everything also works without AI. |
| 4. Results and delivery | Dashboard, PDF, JSON export, email alert | Dashboard, three tailored PDF reports, approval audit record, JSON export, evidence bundle with SHA-256 fingerprints, Re-verify now, and vendor disputes. |
| 5. Schedule and store | Weekly re-scan, store history, compare, alert when the score changes by more than 10 points | SQLite history and "What changed" between scans. Automatic re-scan every 7 days while the app is open (`monitor.py`), alerts for a score rise of more than 10 points, a new critical finding, an overdue approval condition and a renewal due, shown in the app and optionally emailed through your own mail server. |
| 6. Gated ML prediction | Activates only with enough weekly scans; risk trajectory and anomaly detection | In progress for v1.0: a machine learning forecast from each vendor's own scan history, with a confidence range and the reasons behind it, shown only once enough scans exist. |

## Principles carried from the board into the code

- **Local first.** Runs on your own computer. No accounts, no tracking, no server.
- **Evidence first.** Every finding says how sure it is (confirmed, reported or possible), where it came from, when, and how anyone can check it.
- **Passive.** Public sources and the same requests a browser makes. No port scanning, no exploitation.
