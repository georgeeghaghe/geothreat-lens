# GeoThreatLens∞

**Open-source, local-first vendor risk intelligence.**
Score any vendor's security posture from public OSINT, weight it by what matters to your business, and explain it for engineers, executives and procurement. Runs on your own computer: no account, no tracking, your scans never leave your machine.

[![tests](https://github.com/georgeeghaghe/geothreat-lens/actions/workflows/tests.yml/badge.svg)](https://github.com/georgeeghaghe/geothreat-lens/actions/workflows/tests.yml)
![Windows](https://img.shields.io/badge/Windows-supported-0078D6)
![macOS](https://img.shields.io/badge/macOS-supported-000000)
![Linux](https://img.shields.io/badge/Linux-supported-FCC624)
![Docker](https://img.shields.io/badge/Docker-supported-2496ED)
![Licence: MIT](https://img.shields.io/badge/licence-MIT-green)

[View the architecture diagram](docs/architecture.pdf)

---

## Quick start

You need **Python 3.10 or newer** ([download](https://www.python.org/downloads/)). On Windows, tick **"Add python.exe to PATH"** during installation.

First download the project: click the green **Code** button above, then **Download ZIP**, and unzip it. Or, with Git:

```
git clone https://github.com/georgeeghaghe/geothreat-lens.git
cd geothreat-lens
```

### Windows

Double-click **`run.bat`**.

### macOS and Linux

Open a terminal in the project folder and run:

```
bash run.sh
```

The first start takes about a minute while it sets everything up. After that it starts in seconds, and your browser opens at **http://localhost:5000**. Press `Ctrl+C` in the window to stop it.

### Docker

```
docker compose up -d
```

Then open **http://localhost:5000**. Your scans are kept in a Docker volume, so they survive restarts and updates. Stop with `docker compose down`.

---

## Configuration

Settings live in a `.env` file, created automatically from `.env.example` on first start.

| Setting | What it does |
|---|---|
| `SSLLABS_EMAIL` | Your email registered with the [SSL Labs API](https://github.com/ssllabs/ssllabs-scan/blob/master/ssllabs-api-docs-v4.md). Free work or school email; Gmail and similar are refused. |
| `NVD_API_KEY` | Optional free key from [NVD](https://nvd.nist.gov/developers/request-an-api-key). Makes vulnerability lookups faster. |
| `HOST`, `PORT` | Where the app listens. Default `127.0.0.1:5000` (this computer only). |

Breach data needs no key.

## Languages

The interface is available in **English** and **French**, with more languages on the way. Pick yours from the globe menu in the header; your browser's language is used by default.

## What it checks

| Dimension | Source | Key needed |
|---|---|---|
| Attack surface (subdomains) | Certificate Transparency logs via crt.sh | No |
| Exposed services | Shodan InternetDB | No |
| Known vulnerabilities | NVD, with CISA's actively exploited list | Optional, free |
| TLS configuration | Qualys SSL Labs | Free registration |
| Breach history | Have I Been Pwned | No |
| Stolen logins (infostealers) | Hudson Rock free OSINT lookup, counts and dates only | No |

Every check is passive: GeoThreatLens asks public sources what they already know and never probes the vendor itself.

## For developers

```
python -m unittest discover tests -v
```

Tests run automatically on Windows, macOS and Linux for every push.

## Author

Created and maintained by **George Eghaghe** ([github.com/georgeeghaghe](https://github.com/georgeeghaghe)).

## Licence and name

Code: MIT. Copyright (c) 2026 George Eghaghe. Copies and forks must keep this copyright notice.

The name GeoThreatLens∞ and its infinity logo identify this project and its author. The MIT licence covers the code, not the name or logo: forks and redistributions must use a different name and logo.

Breach data from [Have I Been Pwned](https://haveibeenpwned.com), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Infostealer data from [Hudson Rock](https://www.hudsonrock.com/free-tools). Subdomains from [crt.sh](https://crt.sh).
