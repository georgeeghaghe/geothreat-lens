"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

infostealers.py: credentials stolen by malware and sold on criminal markets
(Layer 1, "credentials" dimension)

Infostealer malware copies saved logins from infected computers; the stolen
"logs" are traded on dark-web markets and Telegram channels. Hudson Rock
collects those logs and offers a free lookup by domain. This collector asks
that lookup; GeoThreatLens never visits criminal markets itself.

Privacy by design (GDPR): only COUNTS and DATES are kept, never usernames,
emails, URLs or passwords.

Data: Hudson Rock (free Cavalier OSINT tools), https://www.hudsonrock.com/free-tools
Run on its own:  python -m collectors.infostealers example.com
"""

import sys
import hashlib
import json
import time
from datetime import date, datetime, timezone
from urllib.parse import urlparse

import requests

from collectors.common import normalise_domain, result

API = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain"
TIMEOUT = 30
ATTRIBUTION = "Hudson Rock"


def _int(value):
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _day(value):
    """'2025-12-01T20:37:15.000Z' -> '2025-12-01'."""
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).date().isoformat()
    except ValueError:
        return str(value)[:10] or None


def _hosts(urls, counts, domain, limit=10):
    """Turn parallel lists of login URLs and counts into [{host, count}] for the
    vendor's own hostnames. Paths, query strings and anything else are dropped."""
    totals = {}
    for i, url in enumerate(urls or []):
        if not isinstance(url, str) or not url.strip():
            continue
        text = url.strip() if "://" in url else "https://" + url.strip()
        try:
            host = (urlparse(text).hostname or "").lower()
        except ValueError:
            continue
        if not domain or not (host == domain or host.endswith("." + domain)) or "*" in host:
            continue
        count = counts[i] if i < len(counts or []) and isinstance(counts[i], int) else 1
        totals[host] = totals.get(host, 0) + count
    ranked = sorted(totals.items(), key=lambda kv: -kv[1])[:limit]
    return [{"host": h, "count": c} for h, c in ranked]


def summarise(data, domain=None):
    """Keep counts, dates and the vendor's own login hostnames. Nothing personal.

    Note: the response's "totalStealers" is the size of Hudson Rock's whole
    database (tens of millions of computers), not this domain, so it is not kept.
    """
    stats = data.get("stats") if isinstance(data.get("stats"), dict) else {}
    return {
        "employee_login_hosts": _hosts(stats.get("employees_urls"), stats.get("employees_count"), domain),
        "user_login_hosts": _hosts(stats.get("clients_urls"), stats.get("clients_count"), domain),
        "employees": _int(data.get("employees")),
        "users": _int(data.get("users")),
        "third_parties": _int(data.get("third_parties")),
        "total": _int(data.get("total")),
        "last_employee": _day(data.get("last_employee_compromised")),
        "last_user": _day(data.get("last_user_compromised")),
        "source": ATTRIBUTION,
    }


def score(s, today=None):
    """Employees matter most: one stolen staff login can open the company network."""
    today = today or date.today()
    e, u = s["employees"], s["users"]
    if e == 0 and u == 0:
        return 0
    if e == 0:
        points = 15
    elif e <= 5:
        points = 45
    elif e <= 20:
        points = 60
    elif e <= 100:
        points = 75
    else:
        points = 85
    if u >= 1000:
        points += 10
    elif u >= 100:
        points += 5
    if s["last_employee"]:
        try:
            age = (today - date.fromisoformat(s["last_employee"])).days
            if age > 730:
                points -= 15          # infections more than two years old matter less
        except ValueError:
            pass
    return max(0, min(100, points))


def describe(s):
    e, u = s["employees"], s["users"]
    if e == 0 and u == 0:
        return "No infostealer infections linked to this domain"
    parts = []
    if e:
        parts.append(f"{e} employee{'s' if e != 1 else ''}")
    if u:
        parts.append(f"{u:,} user{'s' if u != 1 else ''}")
    text = "Logins of " + " and ".join(parts) + " stolen by infostealer malware"
    top = (s.get("employee_login_hosts") or [])[:1]
    if top:
        text += f"; most used on {top[0]['host']}"
    if s["last_employee"]:
        text += f" (latest employee infection {s['last_employee']})"
    return text


def collect(domain, session=None, today=None):
    """Never raises: errors are returned."""
    http = session or requests.Session()
    try:
        domain = normalise_domain(domain)
        resp = http.get(API, params={"domain": domain},
                        headers={"User-Agent": "GeoThreatLens-OSINT"}, timeout=TIMEOUT)
        if resp.status_code == 404:
            data = {}
        else:
            resp.raise_for_status()
            data = resp.json() or {}
        s = summarise(data, domain)
        # Evidence anyone can re-check: when we asked, a fingerprint of the exact answer, and where to verify
        s["queried_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        body = resp.content if isinstance(getattr(resp, "content", None), bytes) else json.dumps(data, sort_keys=True).encode()
        s["snapshot_sha256"] = hashlib.sha256(body).hexdigest()
        s["verify_url"] = f"https://www.hudsonrock.com/search?domain={domain}"
        return result("hudsonrock", "credentials", score(s, today), describe(s), s)
    except ValueError as e:
        return result("hudsonrock", "credentials", error=str(e))
    except requests.RequestException as e:
        return result("hudsonrock", "credentials", error=f"Hudson Rock lookup failed: {e}")


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "esaip.org"
    print(json.dumps(collect(target), indent=2))


# ---------------------------------------------------------------- per-account check (authorised users only)

EMAIL_API = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email"
MAX_EMAILS = 20
KEEP = ("date_compromised", "operating_system", "stealer_family", "antiviruses", "date_uploaded")


def mask_email(email):
    local, _, dom = email.partition("@")
    return (local[:1] + "***@" + dom) if local else "***@" + dom


def _infections(data):
    """Pull per-infection records from the free answer, keeping only non-identifying fields."""
    items = []
    for key in ("stealers", "data", "results"):
        if isinstance(data.get(key), list):
            items = data[key]
            break
    out = []
    for it in items:
        if not isinstance(it, dict):
            continue
        rec = {}
        for k in KEEP:
            v = it.get(k)
            if v in (None, "", []):
                continue
            if k.startswith("date"):
                v = _day(v)
            elif isinstance(v, list):
                v = ", ".join(str(x) for x in v[:4])
            rec[k] = str(v)[:80]
        if rec:
            out.append(rec)
    return out


def check_emails(emails, domain, session=None, pause=0.6):
    """Check staff emails of the vendor's own domain. Returns masked results; never stores full emails."""
    http = session or requests.Session()
    domain = normalise_domain(domain)
    results = []
    for email in emails[:MAX_EMAILS]:
        email = email.strip().lower()
        row = {"email": mask_email(email), "status": "error", "infections": [], "message": ""}
        dom = email.rpartition("@")[2]
        if "@" not in email or not (dom == domain or dom.endswith("." + domain)):
            row["message"] = "not an address of this vendor's domain, skipped"
            results.append(row)
            continue
        try:
            resp = http.get(EMAIL_API, params={"email": email}, headers={"User-Agent": "GeoThreatLens-OSINT"},
                            timeout=TIMEOUT)
            data = resp.json() if getattr(resp, "content", b"x") else {}
            infections = _infections(data if isinstance(data, dict) else {})
            row["infections"] = infections
            row["status"] = "found" if infections or (isinstance(data, dict) and data.get("stealers")) else "not_found"
            row["message"] = str((data or {}).get("message") or "")[:160] if isinstance(data, dict) else ""
            body = resp.content if isinstance(getattr(resp, "content", None), bytes) else json.dumps(data, sort_keys=True).encode()
            row["snapshot_sha256"] = hashlib.sha256(body).hexdigest()
        except (requests.RequestException, ValueError) as e:
            row["message"] = f"lookup failed: {str(e)[:100]}"
        row["checked_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        results.append(row)
        time.sleep(pause)
    return results
