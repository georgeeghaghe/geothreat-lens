"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

collectors/abuseipdb.py: have the vendor's servers been reported for attacking others?

Shodan shows which doors are open on the vendor's servers. AbuseIPDB shows what
those servers have done: other organisations report addresses that attacked
them, sent spam or scanned their systems. Reports against a vendor's own server
can mean it has been taken over.

Optional: needs a free AbuseIPDB key (Settings page, 1,000 checks a day). Only
the vendor's addresses already found by the scan are checked, at most 10.

Shared hosting caution: when an address belongs to a hosting or cloud provider
and does not carry the vendor's own name, the reports may concern another
customer of the same provider. Such results are labelled and weighed lower.
"""

from datetime import datetime, timezone

import requests

from collectors.common import result

API = "https://api.abuseipdb.com/api/v2/check"
TIMEOUT = 15
MAX_IPS = 10
DAYS = 90


def check(ip, key, session):
    resp = session.get(API, params={"ipAddress": ip, "maxAgeInDays": DAYS},
                       headers={"Key": key, "Accept": "application/json"}, timeout=TIMEOUT)
    if resp.status_code == 429:
        raise RuntimeError("AbuseIPDB daily limit reached (free plan: 1,000 checks a day)")
    if resp.status_code in (401, 403):
        raise RuntimeError("AbuseIPDB key refused: check it on the Settings page")
    resp.raise_for_status()
    return resp.json().get("data") or {}


def shared(data, domain):
    """True when the address belongs to a hosting or cloud provider, not visibly to the vendor."""
    names = [h.lower() for h in data.get("hostnames") or []]
    own = any(n == domain or n.endswith("." + domain) for n in names) or (data.get("domain") or "").lower() == domain
    hosting = "hosting" in (data.get("usageType") or "").lower() or "data center" in (data.get("usageType") or "").lower()
    return hosting and not own


def severity(score, is_shared):
    if score >= 50:
        return "medium" if is_shared else "high"
    return "low"


def collect(domain, ips, key, session=None):
    """Check the vendor's addresses. Never raises."""
    if not key:
        return result("abuseipdb", "abuse", error="AbuseIPDB not configured (optional): add a free key on the Settings page")
    http = session or requests.Session()
    rows, errors = [], []
    for ip in list(dict.fromkeys(ips or []))[:MAX_IPS]:
        try:
            d = check(ip, key, http)
        except (requests.RequestException, RuntimeError, ValueError) as e:
            errors.append(f"{ip}: {str(e)[:120]}")
            if "limit" in str(e) or "refused" in str(e):
                break
            continue
        is_shared = shared(d, domain)
        score = int(d.get("abuseConfidenceScore") or 0)
        rows.append({
            "ip": ip, "score": score, "reports": int(d.get("totalReports") or 0),
            "reporters": int(d.get("numDistinctUsers") or 0), "last_reported": (d.get("lastReportedAt") or "")[:10] or None,
            "usage": d.get("usageType"), "isp": d.get("isp"), "owner_domain": d.get("domain"),
            "hostnames": (d.get("hostnames") or [])[:3], "shared": is_shared,
            "severity": severity(score, is_shared) if d.get("totalReports") else None,
            "link": f"https://www.abuseipdb.com/check/{ip}",
        })
    if not rows and errors:
        return result("abuseipdb", "abuse", error="AbuseIPDB check failed: " + "; ".join(errors[:2]))
    reported = [r for r in rows if r["reports"]]
    if reported:
        worst = max(reported, key=lambda r: r["score"])
        finding = (f"{len(reported)} of {len(rows)} addresses reported for abuse in the last {DAYS} days "
                   f"(worst {worst['ip']}: confidence {worst['score']}%, {worst['reports']} reports)")
    else:
        finding = f"No abuse reports in the last {DAYS} days for the {len(rows)} addresses checked"
    return result("abuseipdb", "abuse", None, finding, {
        "addresses": rows, "errors": errors, "days": DAYS,
        "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")})
