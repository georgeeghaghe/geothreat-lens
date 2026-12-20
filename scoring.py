"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

scoring.py: Layer 2 scoring engine (transparent by design)

  1. Weighted average  Each source scores 0 to 100 (higher = more risk). Sources are
                       weighted by how directly they lead to a compromise. Sources that
                       failed or are not configured are left out, not counted as zero.
  2. Critical floor    Some single findings are serious on their own, so they set a
                       minimum technical score that clean results cannot average away
                       (for example an actively exploited CVE sets at least 85).
  3. Business impact   technical score x sector weight x crown jewel weight, capped at 100.

Every floor that applies is returned as a "driver" with its evidence, so the page
and the AI report can say exactly why a vendor scored what it did.
"""

from datetime import date

SCORING_VERSION = 6   # bump when the method changes; stored scans are re-scored on start


def N_(text):
    """Mark text for translation (extracted by pybabel; translated in the templates)."""
    return text


DIMENSIONS = [
    ("breach", "Breach history", "Have I Been Pwned"),
    ("ports", "Exposed services", "Shodan"),
    ("tls", "TLS configuration", "SSL Labs"),
    ("cves", "Known vulnerabilities", "NVD / CVE"),
    ("credentials", "Leaked credentials", "Hudson Rock"),
    ("posture", "Email and web security", "DNS and HTTPS"),
]

# How directly each dimension leads to a compromise. Sums to 1.0.
WEIGHTS = {"cves": 0.27, "ports": 0.23, "tls": 0.13, "breach": 0.13, "credentials": 0.14, "posture": 0.10}

# Email and web security (collectors/posture.py): risk points per weak setting, capped at 100.
# Email spoofing weighs most: fake invoices and bank-detail changes from a vendor's domain
# are a common, costly fraud. Browser headers and security.txt weigh little.
POSTURE_POINTS = {
    "spf": {"high": 35, "medium": 15},          # missing, '+all' or two records / does not reject others
    "dmarc": {"medium": 30, "low": 10},         # missing or p=none / applied to part of the mail only
    "hsts": {"medium": 15, "low": 5},           # missing / max-age under 180 days
    "csp": {"low": 5},
    "clickjacking": {"low": 5},
    "nosniff": {"low": 3},
    "dnssec": {"medium": 10, "low": 5},         # published but invalid / not signed
    "security_txt": {"low": 3},
}


def posture_score(evidence):
    """Risk 0-100 from the posture checks, or None if nothing was checked."""
    items = (evidence or {}).get("checks") or []
    if not any(i.get("status") in ("ok", "issue") for i in items):
        return None
    points = sum(POSTURE_POINTS.get(i["id"], {}).get(i.get("severity"), 0)
                 for i in items if i.get("status") == "issue")
    return min(100, points)

SECTOR_WEIGHTS = {"Fintech": 1.25, "Healthcare": 1.3, "Government": 1.3, "Retail": 1.1,
                  "Energy": 1.2, "Education": 1.05, "Other": 1.0}
CROWN_WEIGHTS = {"PII": 1.1, "Payments": 1.15, "IP": 1.05}

# Minimum technical score set by a single serious finding
FLOOR_EXPLOITED_CVE = 85
FLOOR_CRITICAL_CVE = 70
FLOOR_CRITICAL_SERVICE = 70
FLOOR_UNTRUSTED_TLS = 60
FLOOR_RECENT_SENSITIVE_BREACH = 60
FLOOR_CERT_EXPIRING = 45
FLOOR_STOLEN_EMPLOYEE_LOGINS = 65
FLOOR_EXPIRED_SUBDOMAIN_CERT = 45

CRITICAL_SERVICE_POINTS = 35          # RDP, Telnet, VNC, SMB, Docker API, open databases
SENSITIVE_BREACH_DATA = {"Passwords", "Credit cards", "Bank account numbers", "Social security numbers",
                         "Government issued IDs", "Passport numbers", "Health records"}


def risk_level(score):
    if score is None:
        return "pending"
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def multiplier(sector, crown_jewels):
    sector_w = SECTOR_WEIGHTS.get(sector, 1.0)
    crown_w = max([CROWN_WEIGHTS.get(c, 1.0) for c in crown_jewels] or [1.0])
    return sector_w, crown_w, round(sector_w * crown_w, 2)


# ---------------------------------------------------------------- critical findings

def _driver(floor, dimension, reason, **params):
    return {"floor": floor, "dimension": dimension, "reason": reason, "params": params}


def find_drivers(dimensions, today=None):
    """dimensions: {key: {"score": n or None, "evidence": {...}}}. Returns drivers, worst first."""
    today = today or date.today()
    drivers = []

    cves = (dimensions.get("cves") or {}).get("evidence") or {}
    likely = [c for c in cves.get("cves") or [] if (c.get("match") or {}).get("status") != "unlikely"]
    for c in likely:
        if c.get("kev"):
            drivers.append(_driver(FLOOR_EXPLOITED_CVE, "cves",
                                   N_("Actively exploited vulnerability %(cve)s"), cve=c["id"]))
            break
    else:
        for c in likely:
            if (c.get("cvss") or 0) >= 9.0:
                drivers.append(_driver(FLOOR_CRITICAL_CVE, "cves",
                                       N_("Critical vulnerability %(cve)s (CVSS %(cvss)s)"),
                                       cve=c["id"], cvss=c["cvss"]))
                break

    ports = (dimensions.get("ports") or {}).get("evidence") or {}
    for h in ports.get("hosts") or []:
        worst = max((r for r in h.get("risky") or [] if r.get("points", 0) >= CRITICAL_SERVICE_POINTS),
                    key=lambda r: r["points"], default=None)
        if worst:
            drivers.append(_driver(FLOOR_CRITICAL_SERVICE, "ports",
                                   N_("%(service)s exposed to the internet on %(host)s"),
                                   service=worst["service"],
                                   host=f"{h['names'][0]} ({h['ip']})" if h.get("names") else h["ip"]))
            break

    tls = (dimensions.get("tls") or {}).get("evidence") or {}
    for e in tls.get("endpoints") or []:
        cert = e.get("certificate") or {}
        if e.get("grade") in ("T", "M", "F") or (cert and cert.get("trusted") is False):
            drivers.append(_driver(FLOOR_UNTRUSTED_TLS, "tls",
                                   N_("Untrusted or invalid TLS certificate on %(ip)s"), ip=e.get("ip")))
            break
    else:
        for e in tls.get("endpoints") or []:
            days = (e.get("certificate") or {}).get("days_left")
            if days is not None and days <= 14:
                drivers.append(_driver(FLOOR_CERT_EXPIRING, "tls",
                                       N_("TLS certificate expires in %(days)s days on %(ip)s"),
                                       days=days, ip=e.get("ip")))
                break

    breach = (dimensions.get("breach") or {}).get("evidence") or {}
    for b in breach.get("breaches") or []:
        try:
            age = (today - date.fromisoformat(b.get("date") or "")).days
        except ValueError:
            continue
        sensitive = sorted(set(b.get("data_classes") or []) & SENSITIVE_BREACH_DATA)
        if age <= 365 and sensitive:
            drivers.append(_driver(FLOOR_RECENT_SENSITIVE_BREACH, "breach",
                                   N_("Breach in the last year exposing %(data)s"),
                                   data=", ".join(sensitive[:3]).lower()))
            break

    creds = (dimensions.get("credentials") or {}).get("evidence") or {}
    if creds.get("employees") and creds.get("last_employee"):
        try:
            if (today - date.fromisoformat(creds["last_employee"])).days <= 365:
                drivers.append(_driver(FLOOR_STOLEN_EMPLOYEE_LOGINS, "credentials",
                                       N_("Employee logins stolen by malware in the last year (%(count)s employees)"),
                                       count=creds["employees"]))
        except ValueError:
            pass

    # Expired certificate on a live host. The live HTTPS check (certs) shows what each host
    # presents today; certificate logs only list certificates ever issued, including ones
    # since replaced, so they are used only when the live check did not run.
    live = ((dimensions.get("certs") or {}).get("evidence") or {}).get("hosts")
    surface = (dimensions.get("surface") or {}).get("evidence") or {}
    expired = ([r["host"] for r in live if r.get("status") == "expired"] if live
               else surface.get("expired_certs") or [])
    if expired:
        drivers.append(_driver(FLOOR_EXPIRED_SUBDOMAIN_CERT, "surface",
                               N_("Expired certificate on live subdomain %(host)s"), host=expired[0]))

    drivers.sort(key=lambda d: -d["floor"])
    return drivers


# ---------------------------------------------------------------- full assessment

def assess(dimensions, sector, crown_jewels, today=None):
    """Score one scan. dimensions: {key: {"score": n or None, "evidence": {...}}}."""
    sector_w, crown_w, mult = multiplier(sector, crown_jewels)
    post = dimensions.get("posture")
    if post and not post.get("error") and post.get("evidence"):
        # scored from the stored evidence, so scans saved before scoring version 4 count too
        dimensions = {**dimensions, "posture": {**post, "score": posture_score(post["evidence"])}}
    available = {k: d["score"] for k, d in dimensions.items()
                 if d and d.get("score") is not None and k in WEIGHTS}
    base = {"sector_weight": sector_w, "crown_weight": crown_w, "multiplier": mult,
            "scored": len(available), "weights_used": {k: WEIGHTS[k] for k in available}}
    if not available:
        return {**base, "weighted": None, "floor": 0, "technical": None, "overall": None,
                "drivers": [], "raised_by_floor": False}

    total_w = sum(WEIGHTS[k] for k in available)
    weighted = round(sum(s * WEIGHTS[k] for k, s in available.items()) / total_w, 1)
    drivers = find_drivers(dimensions, today)
    floor = drivers[0]["floor"] if drivers else 0
    technical = max(weighted, floor)
    return {
        **base,
        "weighted": weighted,
        "floor": floor,
        "technical": round(technical, 1),
        "raised_by_floor": floor > weighted,
        "drivers": drivers,
        "overall": min(100, round(technical * sector_w * crown_w)),   # exact product, not the rounded display value
    }

