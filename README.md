# GeoThreatLens∞

**Open-source, local-first vendor risk intelligence.**
Score any vendor's security posture from public OSINT, weight it by what matters to your business, and explain it for engineers, executives and procurement. Runs on your own computer: no account, no tracking, your scans never leave your machine.

[![tests](https://github.com/georgeeghaghe/geothreat-lens/actions/workflows/tests.yml/badge.svg)](https://github.com/georgeeghaghe/geothreat-lens/actions/workflows/tests.yml)
![Windows](https://img.shields.io/badge/Windows-supported-0078D6)
![macOS](https://img.shields.io/badge/macOS-supported-000000)
![Linux](https://img.shields.io/badge/Linux-supported-FCC624)
![Docker](https://img.shields.io/badge/Docker-supported-2496ED)
![Licence: MIT](https://img.shields.io/badge/licence-MIT-green)

[View the architecture (original whiteboard design)](docs/ARCHITECTURE.md)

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
| `APP_PASSWORD` | Optional. Asks for a password before showing any page. Set it whenever `HOST` is not `127.0.0.1`. |
| `ALLOWED_HOSTS` | Extra names the app answers to, comma separated. `localhost` always works. |
| `GEOTHREAT_KEY_FILE` | Optional. Where the key that encrypts saved API keys is kept. Default: your user profile, outside the project folder. |

Breach data needs no key.

## Weekly re-scans and alerts

While GeoThreatLens is open, it checks every hour. Any vendor scanned 7 or more days ago is scanned again, one at a time. If the computer was off, the missed re-scans run a few minutes after the app starts. Turn this off in **Settings → Weekly re-scans and email alerts**.

An alert is raised once, and shown on the vendor's **Monitoring** tab, when:

- the business risk rises by more than 10 points since the previous scan,
- a critical finding appears that the previous scan did not have,
- an approval condition passes its due date,
- the renewal date is within 30 days, or reached.

Email is optional. Enter your own SMTP server in Settings (for example your company's server, or Gmail with an app password) and use **Send a test email**. The password is encrypted on this computer. Alerts go to the vendor's own alert email, or to the default address. Emails contain the vendor, the score and finding titles only, never credentials or evidence. `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD` and `SMTP_FROM` in `.env` also work.

## Verify your download

Official releases are published on the [Releases page](https://github.com/georgeeghaghe/geothreat-lens/releases) with a `SHA256SUMS` file and a signed build provenance attestation, so you can check that what you downloaded is exactly what this repository built and was not altered.

**1. Check the checksum**

Windows PowerShell:

```powershell
Get-FileHash -Algorithm SHA256 geothreat-lens-v1.0.0.zip
```

Compare the result with the line for that file in `SHA256SUMS`.

macOS / Linux:

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

**2. Check the signature (optional, needs the GitHub CLI)**

```bash
gh attestation verify geothreat-lens-v1.0.0.zip --repo georgeeghaghe/geothreat-lens
```

It confirms the file was built by this repository's release workflow from the tagged source.

## Security of the app itself

GeoThreatLens handles API keys and vendor findings, so it protects itself too:

- **Local only by default.** It listens on `127.0.0.1` and only answers requests addressed to `localhost`, which blocks DNS-rebinding attacks from malicious websites.
- **Encrypted API keys.** Keys saved in Settings are encrypted (Fernet: AES with HMAC) before they reach `geothreat.db`. The encryption key is kept in a separate file in your user profile, so a copied or shared database reveals no key. If that file is lost, the app asks you to enter your keys again.
- **Browser protections.** Content-Security-Policy with a fresh nonce on every page, no inline event handlers, clickjacking and MIME-sniffing protection, no referrer leaks, and a same-origin check on every form.
- **Safe network checks.** The tool only connects to public internet addresses. A vendor name pointing to a private address (for example `192.168.x.x`) is reported as "Private address" and never contacted.
- **Optional password.** Set `APP_PASSWORD` if the app is reachable from other computers. Development mode (`FLASK_DEBUG=1`) refuses to start on anything but `127.0.0.1`.
- **Checked on every push.** GitHub Actions run pip-audit (known vulnerable dependencies), Bandit (insecure code patterns) and Gitleaks (secrets committed by mistake). Dependabot proposes security updates weekly.
- **Passive by design.** No exploitation, no brute force, no port scanning by the tool itself: findings come from public sources and one normal HTTPS handshake per host.

Found a security problem? Please open a private report via GitHub's "Report a vulnerability" button on the Security tab rather than a public issue.

## Languages

The interface is available in **English** and **French**, with more languages on the way. Pick yours from the globe menu in the header; your browser's language is used by default.

## What it checks

| Dimension | Source | Key needed |
|---|---|---|
| Attack surface (subdomains) | Certificate Transparency logs via crt.sh (Cert Spotter as backup when crt.sh is busy) | No |
| Exposed services | Shodan InternetDB | No |
| Known vulnerabilities | NVD, with CISA's actively exploited list. Each CVE Shodan suggests is checked against the products and versions NVD lists as affected: CVEs for add-ons, other applications or versions the server is not running are shown as "Unlikely match" and not counted | Optional, free |
| TLS configuration | Qualys SSL Labs | Free registration |
| Breach history | Have I Been Pwned | No |
| Stolen logins (infostealers) | Hudson Rock free OSINT lookup, counts and dates only | No |
| Certificates on every host | One TLS handshake per live host, like a browser | No |
| Email spoofing (SPF, DMARC, DKIM), DNSSEC | Public DNS (DNS over HTTPS) | No |
| Website security headers, security.txt | One normal HTTPS page request | No |
| Exposed AI services (Ollama, Ray, vector databases...) | Shodan InternetDB (same lookup as exposed services) | No |
| Look-alike domains (fake-invoice domains such as vendor-invoice.com) | Public DNS and the public domain registry (RDAP) for registration dates. Domains on the vendor's own servers or DNS are treated as the vendor's; domains registered over two years ago are listed as probably unrelated | No |
| Abuse reports against the vendor's servers | AbuseIPDB (shared-hosting results labelled and weighed lower) | Optional, free (Settings page) |

Every check is passive: public sources, public DNS, and the same requests a browser makes when visiting the site. No port scanning, no exploitation, no password guessing.

## Evidence a vendor can check

Every finding carries a confidence label and a "Verify it yourself" panel, in the app and in the technical PDF:

| Label | Meaning | Examples |
|---|---|---|
| **Confirmed** | Observed directly by GeoThreatLens | Expired certificate, missing SPF or DMARC, missing HSTS |
| **Reported** | Observed by a trusted third-party source | Open ports (Shodan), TLS grade (SSL Labs), breaches (HIBP), infostealer data (Hudson Rock) |
| **Possible** | Inferred, not proven | A CVE matched from a software version, which may already be patched |

Each finding also shows the source, when it was checked (UTC), a command the vendor can run to see the same thing (for example `nslookup -type=TXT _dmarc.vendor.com`), and links to the public record (crt.sh, NVD, CISA, Shodan, HIBP). Reports summarise the evidence strength, for example "Evidence: 9 confirmed, 2 reported, 1 possible".

Three more tools make findings hard to dismiss:

- **Re-verify now** (Reports tab): re-checks certificates, email, website, DNS and look-alike findings in seconds before you send a report, and marks each one *Still present*, *Fixed* or *Could not re-check*. A check that cannot run is never counted as fixed.
- **Evidence bundle (ZIP)**: the raw answer of every source, the findings with their proof, and a `manifest.sha256`. Its fingerprint is printed in the technical PDF, so anyone can prove the evidence was not edited (`Get-FileHash` on Windows, `sha256sum -c manifest.sha256` on macOS and Linux).
- **Vendor disputes**: record the vendor's reply against a finding. Re-verify or the next scan settles it as *Confirmed* or *Fixed*; you can also *Accept the risk* with a reason. Disputes appear in the reports, the evidence bundle and the approval audit record.

Ports and software on **shared hosting platforms** (an address that visibly serves several other organisations and not the vendor) belong to the hosting provider, so they are shown but not counted against the vendor.

"What changed" never reports something as fixed when it was not looked at again: hosts missing from a shorter subdomain list, or checks that did not answer, are listed as *Not checked this time*.

## Compliance references

Every recommended fix shows which requirements its findings are **evidence relevant to**, in the app, the technical PDF and the evidence given to the AI. The executive PDF summarises them per framework.

| Framework | References used |
|---|---|
| ISO/IEC 27001:2022 Annex A | Supplier controls 5.19 and 5.22 on every finding, plus the technical control concerned (for example 8.8 vulnerabilities, 8.24 cryptography, 8.20 network security) |
| DORA (EU 2022/2554) | Art. 28, ICT third-party risk |
| NIS2 (EU 2022/2555) | Art. 21(2)(d) supply chain security, plus (e) vulnerability handling, (h) cryptography, (j) multi-factor authentication where relevant |
| GDPR (EU 2016/679) | Art. 28 processors and Art. 32 security of processing, when the vendor processes personal data for you |

The wording is deliberate: an external scan is evidence, not an audit. GeoThreatLens never says a vendor is "compliant" or "non-compliant". The mapping lives in `compliance.py`, and the AI may not add references of its own.

Set `GEOTHREAT_OFFLINE=1` to stop the app downloading the public breach feed in the background (useful on air-gapped machines).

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
