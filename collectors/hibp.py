"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

hibp.py: Have I Been Pwned collector (Layer 1, breach dimension)

Uses the public breach catalogue: GET /api/v3/breaches?Domain=<domain>
  - No API key and no domain verification needed.
  - Returns breaches of the vendor's own website, not individual accounts.
  - Searching breached email addresses on a domain is a different endpoint
    that needs ownership verification, so it is not used here.

Run on its own to test:  python -m collectors.hibp adobe.com
"""

import sys
import time
from datetime import date

import requests

from collectors.common import normalise_domain, result

API_URL = "https://haveibeenpwned.com/api/v3/breaches"
TIMEOUT = 15

# Data types that make a breach more damaging if the vendor holds our data
SENSITIVE_CLASSES = {
    "Passwords": 12,
    "Credit cards": 12,
    "Partial credit card data": 8,
    "Bank account numbers": 12,
    "Social security numbers": 12,
    "Government issued IDs": 12,
    "Passport numbers": 12,
    "Health records": 12,
    "Security questions and answers": 6,
    "Auth tokens": 8,
    "Physical addresses": 4,
    "Dates of birth": 4,
    "Phone numbers": 3,
}


# ---------------------------------------------------------------- fetching

def fetch_breaches(domain, user_agent="GeoThreatLens-OSINT", session=None):
    """Return the raw list of breaches HIBP holds for this domain."""
    http = session or requests
    headers = {"User-Agent": user_agent, "Accept": "application/json"}
    params = {"Domain": domain}

    for attempt in range(2):
        resp = http.get(API_URL, params=params, headers=headers, timeout=TIMEOUT)
        if resp.status_code == 429 and attempt == 0:
            wait = int(resp.headers.get("Retry-After", "2"))
            time.sleep(min(wait, 10))
            continue
        if resp.status_code == 404:
            return []
        resp.raise_for_status()
        return resp.json() or []
    resp.raise_for_status()
    return []


# ---------------------------------------------------------------- scoring

def _recency_weight(breach_date, today):
    """Recent breaches count more than old ones."""
    try:
        years = (today - date.fromisoformat(breach_date)).days / 365.25
    except (TypeError, ValueError):
        return 0.5
    if years < 1:
        return 1.0
    if years < 3:
        return 0.75
    if years < 5:
        return 0.5
    return 0.3


def _size_bonus(pwn_count):
    if pwn_count >= 10_000_000:
        return 10
    if pwn_count >= 1_000_000:
        return 6
    if pwn_count >= 100_000:
        return 3
    return 0


def score_breaches(breaches, today=None):
    """Turn HIBP breaches into a 0 to 100 risk score plus a readable summary.

    Each genuine breach starts at 20 points, plus points for sensitive data
    and size, then is scaled down the older it is. The total is capped at 100.
    """
    today = today or date.today()
    genuine = [b for b in breaches
               if not b.get("IsSpamList") and not b.get("IsFabricated") and not b.get("IsRetired")]

    if not genuine:
        return 0, {"breach_count": 0, "breaches": []}

    total = 0.0
    items = []
    all_classes = set()
    for b in genuine:
        classes = b.get("DataClasses") or []
        all_classes.update(classes)
        sensitive = sum(SENSITIVE_CLASSES.get(c, 0) for c in classes)
        points = (20 + min(sensitive, 30) + _size_bonus(b.get("PwnCount", 0)))
        points *= _recency_weight(b.get("BreachDate"), today)
        if not b.get("IsVerified", True):
            points *= 0.6
        total += points
        items.append({
            "title": b.get("Title") or b.get("Name"),
            "date": b.get("BreachDate"),
            "accounts": b.get("PwnCount", 0),
            "data_classes": classes,
            "verified": b.get("IsVerified", True),
            "points": round(points, 1),
        })

    items.sort(key=lambda i: i["date"] or "", reverse=True)
    summary = {
        "breach_count": len(items),
        "most_recent": items[0]["date"],
        "total_accounts": sum(i["accounts"] for i in items),
        "sensitive_data": sorted(c for c in all_classes if c in SENSITIVE_CLASSES),
        "breaches": items,
    }
    return min(100, round(total)), summary


def describe(summary):
    """One-line finding for the Overview page and the AI prompt."""
    n = summary["breach_count"]
    if n == 0:
        return "No known breaches of this domain in Have I Been Pwned"
    words = "breach" if n == 1 else "breaches"
    text = f"{n} {words}, most recent {summary['most_recent']}"
    if summary["sensitive_data"]:
        text += f" ({', '.join(summary['sensitive_data'][:3]).lower()})"
    return text


# ---------------------------------------------------------------- entry point

def collect(domain, user_agent="GeoThreatLens-OSINT", session=None, today=None):
    """Run the full HIBP check for one vendor. Never raises: errors are returned."""
    try:
        domain = normalise_domain(domain)
        breaches = fetch_breaches(domain, user_agent, session)
        score, summary = score_breaches(breaches, today)
        return result("hibp", "breach", score, describe(summary), summary)
    except ValueError as e:
        return result("hibp", "breach", error=str(e))
    except requests.RequestException as e:
        return result("hibp", "breach", error=f"Have I Been Pwned request failed: {e}")


if __name__ == "__main__":
    import json

    target = sys.argv[1] if len(sys.argv) > 1 else "adobe.com"
    out = collect(target)
    print(json.dumps(out, indent=2))
