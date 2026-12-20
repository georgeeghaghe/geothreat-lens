"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

nvd.py: known vulnerabilities collector (Layer 1, "cves" dimension)

Takes the CVE IDs that Shodan InternetDB matched to the vendor's exposed
software versions and asks the NIST National Vulnerability Database (CVE API 2.0)
for each one's severity (CVSS), description, and whether CISA lists it as
actively exploited (Known Exploited Vulnerabilities catalogue).

- Free. An API key (NVD_API_KEY) raises the limit from about 5 to 50 requests
  per 30 seconds; without one this collector waits 6 s between lookups.
- Results are cached in SQLite for 7 days, so re-scans are fast.
- These are *potential* vulnerabilities: matched from version banners, which a
  vendor may have patched without changing the version string.

Run on its own:  python -m collectors.nvd CVE-2021-44228 CVE-2014-0160
"""

import json
import re
import sqlite3
import sys
import time
from datetime import datetime, timedelta, timezone

import requests

import cve_match
from collectors.common import result

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
TIMEOUT = 30
CACHE_DAYS = 7
MAX_LOOKUPS_WITH_KEY = 60
MAX_LOOKUPS_NO_KEY = 15
DELAY_WITH_KEY = 0.7
DELAY_NO_KEY = 6.0
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
AFFECTS_VERSION = 2      # bump when cve_match reads NVD configurations differently: cached records are refetched


# ---------------------------------------------------------------- cache

def _cache_get(db_path, cve_id):
    if not db_path:
        return None
    try:
        conn = sqlite3.connect(db_path)
        try:
            row = conn.execute("SELECT data, fetched_at FROM nvd_cache WHERE cve_id = ?", (cve_id,)).fetchone()
        finally:
            conn.close()
    except sqlite3.Error:
        return None
    if not row:
        return None
    if datetime.now(timezone.utc) - datetime.fromisoformat(row[1]) > timedelta(days=CACHE_DAYS):
        return None
    data = json.loads(row[0])
    return data if data.get("affects_v") == AFFECTS_VERSION else None   # older format: fetch again


def _cache_put(db_path, cve_id, data):
    if not db_path:
        return
    try:
        conn = sqlite3.connect(db_path)
        try:
            conn.execute("INSERT INTO nvd_cache(cve_id, data, fetched_at) VALUES (?, ?, ?) "
                         "ON CONFLICT(cve_id) DO UPDATE SET data = excluded.data, fetched_at = excluded.fetched_at",
                         (cve_id, json.dumps(data), datetime.now(timezone.utc).isoformat()))
            conn.commit()
        finally:
            conn.close()
    except sqlite3.Error:
        pass


# ---------------------------------------------------------------- parsing

def _cvss(metrics):
    """Best available CVSS score: v4.0, then v3.1, v3.0, v2. Primary source first."""
    for key, version in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"),
                         ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        entries = metrics.get(key) or []
        entries = sorted(entries, key=lambda m: m.get("type") != "Primary")
        for m in entries:
            data = m.get("cvssData") or {}
            score = data.get("baseScore")
            if score is not None:
                severity = data.get("baseSeverity") or m.get("baseSeverity")
                return float(score), (severity or "").upper() or None, version
    return None, None, None


def parse(cve):
    """Keep only what the page, the scoring and the AI report need."""
    desc = next((d["value"] for d in cve.get("descriptions") or [] if d.get("lang") == "en"), "")
    score, severity, version = _cvss(cve.get("metrics") or {})
    return {
        "id": cve.get("id"),
        "published": (cve.get("published") or "")[:10],
        "cvss": score,
        "severity": severity,
        "cvss_version": version,
        "description": desc[:400],
        "kev": bool(cve.get("cisaExploitAdd")),
        "kev_added": cve.get("cisaExploitAdd"),
        "kev_due": cve.get("cisaActionDue"),
        "kev_action": cve.get("cisaRequiredAction"),
        "url": f"https://nvd.nist.gov/vuln/detail/{cve.get('id')}",
        "affects": cve_match.affects_from_nvd(cve),     # products and versions NVD lists as vulnerable
        "affects_v": AFFECTS_VERSION,
    }


# ---------------------------------------------------------------- lookups

class NVDError(Exception):
    pass


def fetch(cve_id, api_key, session, sleep=time.sleep):
    headers = {"User-Agent": "GeoThreatLens-OSINT"}
    if api_key:
        headers["apiKey"] = api_key
    for attempt in range(2):
        resp = session.get(API, params={"cveId": cve_id}, headers=headers, timeout=TIMEOUT)
        if resp.status_code in (403, 429, 503) and attempt == 0:
            sleep(10)                # rate limited or busy: wait once, then retry
            continue
        if resp.status_code >= 400:
            # NVD explains refusals in a "message" header (for example an invalid API key)
            reason = resp.headers.get("message") or resp.reason or ""
            raise NVDError(f"HTTP {resp.status_code} {reason}".strip())
        items = resp.json().get("vulnerabilities") or []
        return parse(items[0]["cve"]) if items else None
    return None


def _order(cve_ids):
    """Newest CVEs first, so the most relevant ones are looked up if there are many."""
    def key(c):
        _, year, num = c.split("-")
        return (int(year), int(num))
    return sorted({c for c in cve_ids if CVE_RE.match(c)}, key=key, reverse=True)


# ---------------------------------------------------------------- scoring

def score_cves(items):
    """0 to 100. Driven by the worst vulnerability, raised by volume, and set to
    at least 85 if any is on CISA's actively exploited list.
    CVEs judged "unlikely" for the software seen (cve_match.py) are left out."""
    items = [i for i in items if cve_match.counts(i)]
    if not items:
        return 0
    scored = [i for i in items if i.get("cvss") is not None]
    worst = max((i["cvss"] for i in scored), default=5.0)
    score = worst * 7                                     # 9.8 -> 69, 7.5 -> 53, 5.0 -> 35
    serious = sum(1 for i in scored if i["cvss"] >= 7.0)
    score += min(15, 3 * max(0, serious - 1))
    if any(i.get("kev") for i in items):
        score = max(score, 85)
    return min(100, round(score))


def describe(items, total, checked):
    if total == 0:
        return "No known vulnerabilities in the services Shodan has seen"
    unlikely = [i for i in items if not cve_match.counts(i)]
    items = [i for i in items if cve_match.counts(i)]
    kev = [i for i in items if i.get("kev")]
    crit = sum(1 for i in items if (i.get("cvss") or 0) >= 9.0)
    high = sum(1 for i in items if 7.0 <= (i.get("cvss") or 0) < 9.0)
    parts = []
    if kev:
        parts.append(f"{len(kev)} actively exploited ({', '.join(i['id'] for i in kev[:2])})")
    if crit:
        parts.append(f"{crit} critical")
    if high:
        parts.append(f"{high} high")
    text = f"{total} potential CVE{'s' if total != 1 else ''} from exposed software versions"
    if parts:
        text += ": " + ", ".join(parts)
    if unlikely:
        text += (f"; {len(unlikely)} set aside as unlikely matches (they affect other products or versions "
                 f"than those seen)")
    if checked < total:
        text += f" ({checked} checked)"
    return text


def seen_cpes(cve_id, hosts):
    """Software Shodan saw on the hosts where it suggested this CVE (all hosts if not recorded)."""
    hosts = hosts or []
    on = [h for h in hosts if cve_id in (h.get("vulns") or [])]
    return sorted({c for h in (on or hosts) for c in h.get("cpes") or []})


# ---------------------------------------------------------------- entry point

def collect(cve_ids, api_key=None, db_path=None, session=None, sleep=time.sleep, hosts=None):
    """Enrich CVE IDs from the Shodan collector. Never raises: errors are returned."""
    http = session or requests.Session()
    ordered = _order(cve_ids or [])
    if not ordered:
        return result("nvd", "cves", 0, describe([], 0, 0), {"cves": [], "total": 0, "checked": 0})

    limit = MAX_LOOKUPS_WITH_KEY if api_key else MAX_LOOKUPS_NO_KEY
    delay = DELAY_WITH_KEY if api_key else DELAY_NO_KEY
    items, failures, called, last_error = [], 0, False, ""
    try:
        for cve_id in ordered[:limit]:
            item = _cache_get(db_path, cve_id)
            if item is None:
                if called:
                    sleep(delay)
                called = True
                try:
                    item = fetch(cve_id, api_key, http, sleep)
                except (requests.RequestException, NVDError) as e:
                    last_error = str(e)
                    failures += 1
                    if failures >= 3:
                        break
                    continue
                if item:
                    _cache_put(db_path, cve_id, item)
            if item:
                items.append(item)
    except Exception as e:  # noqa: BLE001  never let one CVE break a scan
        return result("nvd", "cves", error=f"NVD lookup failed: {e}")

    if not items and failures:
        return result("nvd", "cves", error=f"NVD could not be reached ({last_error}). Try again later or add NVD_API_KEY")

    for i in items:
        i["match"] = cve_match.assess(i.get("affects"), seen_cpes(i["id"], hosts))
        i["seen_software"] = seen_cpes(i["id"], hosts)[:6]
    items.sort(key=lambda i: (not cve_match.counts(i), not i["kev"], -(i["cvss"] or 0)))
    summary = {"cves": items, "total": len(ordered), "checked": len(items),
               "kev_count": sum(1 for i in items if i["kev"] and cve_match.counts(i)),
               "unlikely_count": sum(1 for i in items if not cve_match.counts(i)), "api_key_used": bool(api_key)}
    return result("nvd", "cves", score_cves(items), describe(items, len(ordered), len(items)), summary)


if __name__ == "__main__":
    import os

    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from config import Config

    ids = sys.argv[1:] or ["CVE-2021-44228"]
    out = collect(ids, Config.NVD_API_KEY, None)
    print(json.dumps(out, indent=2))
