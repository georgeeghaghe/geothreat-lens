"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

sample_data.py: SAMPLE DATA ONLY.
Fictional vendors on the reserved .example domain so every page can be
designed and navigated before the real collectors exist. Each phase
replaces part of this with real results from SQLite:
  Phase 2 -> dimensions, multiplier, overall score
  Phase 3 -> reports
  Phase 4 -> history and alerts
  Phase 5 -> prediction
"""

from datetime import date, timedelta

from scoring import CROWN_WEIGHTS, DIMENSIONS, SECTOR_WEIGHTS, assess, risk_level  # noqa: E402,F401

TODAY = date(2026, 12, 7)


def _weeks(scores):
    """Pair weekly scores with dates, oldest first, ending today."""
    n = len(scores)
    return [{"date": (TODAY - timedelta(weeks=n - 1 - i)).isoformat(), "score": s}
            for i, s in enumerate(scores)]


VENDORS = [
    {
        "id": 1,
        "domain": "northwind-pay.example",
        "sector": "Fintech",
        "crown_jewels": ["PII", "Payments"],
        "alert_email": "security@yourcompany.example",
        "dimensions": {
            "breach": {"score": 62, "finding": "3 breaches, 1 in the last year (emails, passwords)",
                       "evidence": {"breaches": [
                           {"title": "Northwind Pay", "date": (TODAY - timedelta(days=240)).isoformat(),
                            "added": (TODAY - timedelta(days=200)).isoformat(), "accounts": 184_000,
                            "data_classes": ["Email addresses", "Passwords"], "verified": True},
                           {"title": "Northwind Forum", "date": (TODAY - timedelta(days=900)).isoformat(),
                            "added": (TODAY - timedelta(days=700)).isoformat(), "accounts": 22_500,
                            "data_classes": ["Email addresses", "Usernames"], "verified": True},
                           {"title": "Northwind Legacy Shop", "date": (TODAY - timedelta(days=2700)).isoformat(),
                            "added": (TODAY - timedelta(days=2500)).isoformat(), "accounts": 9_800,
                            "data_classes": ["Email addresses", "Physical addresses"], "verified": True},
                       ]}},
            "ports": {"score": 48, "finding": "RDP (3389) and FTP (21) exposed on 2 hosts",
                      "evidence": {"hosts": [
                          {"ip": "203.0.113.20", "ip_version": "IPv4", "names": ["vpn.northwind-pay.example"],
                           "hostnames": ["vpn.northwind-pay.example"], "known": True, "tags": [], "cpes": [],
                           "ports": [443, 3389], "risky": [{"port": 3389, "service": "RDP", "points": 40,
                                                           "why": "Remote desktop open to the internet"}]},
                          {"ip": "203.0.113.31", "ip_version": "IPv4", "names": ["files.northwind-pay.example"],
                           "hostnames": ["files.northwind-pay.example"], "known": True, "tags": [], "cpes": [],
                           "ports": [21, 443], "risky": [{"port": 21, "service": "FTP", "points": 15,
                                                         "why": "File transfer without encryption"}]}]}},
            "tls": {"score": 20, "finding": "Grade A-, TLS 1.0 still enabled on a legacy subdomain"},
            "cves": {"score": 71, "finding": "3 critical CVEs on exposed nginx and OpenSSH versions"},
            "credentials": {"score": 55, "finding": "41 leaked credential indicators on the domain"},
        },
        "history": _weeks([46, 47, 47, 49, 50, 50, 52, 51, 55, 58, 60, 74]),
        "alerts": [{"date": TODAY.isoformat(), "change": 14, "text": "Score rose 14 points after 2 new critical CVEs appeared"}],
        "reports": {
            "technical": [
                "Two internet-facing hosts run nginx 1.18 and OpenSSH 8.2, matching three critical CVEs including remote code execution paths.",
                "RDP on port 3389 is reachable from the internet on one host. This is a common ransomware entry point.",
                "TLS is mostly sound (A-) but legacy.northwind-pay.example still accepts TLS 1.0.",
                "41 leaked credential indicators tied to the domain suggest password reuse risk for staff accounts.",
            ],
            "executive": (
                "Northwind Pay processes payment and personal data for us, and its external security posture "
                "has worsened this month. Unpatched critical vulnerabilities and an exposed remote desktop service "
                "raise the likelihood of a breach that could expose our customers' payment data. We recommend "
                "a formal security review before renewing or expanding the contract."
            ),
            "procurement": [
                "When will the three critical CVEs on your internet-facing servers be patched?",
                "Why is RDP exposed to the internet, and is it protected by MFA or a VPN?",
                "Do you hold a current SOC 2 Type II or ISO 27001 certificate covering payment processing?",
                "How do you detect and reset accounts found in credential leaks?",
                "What is your breach notification timeline under our contract?",
            ],
            "remediation": [
                "Patch nginx and OpenSSH on both exposed hosts within 7 days.",
                "Remove RDP from the internet; require VPN plus MFA for remote access.",
                "Disable TLS 1.0 and 1.1 on legacy.northwind-pay.example.",
                "Force password resets for accounts matching leaked credentials and enforce MFA.",
                "Request evidence of fixes and re-scan in 2 weeks.",
            ],
        },
        "prediction": {"enabled": True, "confidence": 0.78, "anomaly": True,
                       "anomaly_text": "Latest weekly jump is far outside this vendor's normal week-to-week variation."},
    },
    {
        "id": 2,
        "domain": "medicore-health.example",
        "sector": "Healthcare",
        "crown_jewels": ["PII"],
        "dimensions": {
            "breach": {"score": 30, "finding": "1 breach in 2022 (names, email addresses)"},
            "ports": {"score": 20, "finding": "Only HTTPS (443) and SMTP (25) exposed"},
            "tls": {"score": 10, "finding": "Grade A+, HSTS enabled"},
            "cves": {"score": 25, "finding": "1 medium CVE on mail server"},
            "credentials": {"score": 23, "finding": "9 leaked credential indicators"},
        },
        "history": _weeks([38, 37, 36, 36, 35, 34, 33, 33, 32, 32, 31, 31]),
        "alerts": [],
        "reports": {
            "technical": [
                "Small attack surface: only HTTPS and SMTP are reachable.",
                "TLS configuration is strong (A+ with HSTS).",
                "One medium-severity CVE affects the mail server version in use.",
            ],
            "executive": (
                "MediCore Health shows a low and steadily improving risk profile. No urgent action is needed, "
                "but as it handles patient personal data we should keep it under weekly monitoring."
            ),
            "procurement": [
                "What is the patch timeline for the medium CVE on your mail server?",
                "Are you compliant with GDPR Article 32 and do you have a named DPO?",
                "How often do you run external penetration tests?",
            ],
            "remediation": [
                "Patch the mail server within 30 days.",
                "Reset passwords for the 9 accounts found in leak indicators.",
                "Keep weekly monitoring active.",
            ],
        },
        "prediction": {"enabled": True, "confidence": 0.84, "anomaly": False, "anomaly_text": ""},
    },
    {
        "id": 3,
        "domain": "brightcart.example",
        "sector": "Retail",
        "crown_jewels": ["Payments"],
        "dimensions": {
            "breach": {"score": 15, "finding": "No known breaches"},
            "ports": {"score": 40, "finding": "Admin panel on port 8080 exposed"},
            "tls": {"score": 45, "finding": "Grade B, weak cipher suites"},
            "cves": {"score": 38, "finding": "2 high CVEs on outdated CMS plugins"},
            "credentials": {"score": 12, "finding": "2 leaked credential indicators"},
        },
        "history": _weeks([36, 38]),
        "alerts": [],
        "reports": {
            "technical": [
                "Admin interface exposed on port 8080.",
                "TLS grade B due to weak cipher suites.",
                "Two high-severity CVEs in outdated CMS plugins.",
            ],
            "executive": (
                "BrightCart is a new vendor with moderate risk. The issues found are common and fixable, "
                "but they affect the checkout platform that handles our payments."
            ),
            "procurement": [
                "Can the admin panel on port 8080 be restricted to an internal network?",
                "Are you PCI DSS compliant, and at which level?",
                "When will the outdated CMS plugins be updated?",
            ],
            "remediation": [
                "Restrict the admin panel to VPN or an IP allow list.",
                "Remove weak cipher suites to reach TLS grade A.",
                "Update CMS plugins and enable automatic security updates.",
            ],
        },
        "prediction": {"enabled": False},
    },
]


# ---------- helpers used by the routes and templates ----------



def _enrich(v):
    dims = {k: {"score": d["score"], "evidence": d.get("evidence", {})} for k, d in v["dimensions"].items()}
    calc = assess(dims, v["sector"], v["crown_jewels"])
    overall = calc["overall"]
    history = v["history"][:-1] + [{"date": v["history"][-1]["date"], "score": overall}]
    previous = history[-2]["score"] if len(history) > 1 else overall
    return {
        **v,
        "history": history,
        "base_score": calc["technical"],
        "weighted_score": calc["weighted"],
        "raised_by_floor": calc["raised_by_floor"],
        "drivers": calc["drivers"],
        "weights_used": calc["weights_used"],
        "scored_dimensions": calc["scored"],
        "sector_weight": calc["sector_weight"],
        "crown_weight": calc["crown_weight"],
        "multiplier": calc["multiplier"],
        "overall": overall,
        "previous": previous,
        "delta": overall - previous,
        "level": risk_level(overall),
        "last_scan": history[-1]["date"],
        "scan_count": len(history),
    }


def all_vendors():
    return [_enrich(v) for v in VENDORS]


def get_vendor(vid):
    for v in VENDORS:
        if v["id"] == vid:
            return _enrich(v)
    return None


def sparkline_points(history, width=120, height=32):
    """SVG polyline points for a small trend line."""
    scores = [h["score"] for h in history]
    if len(scores) < 2:
        return ""
    lo, hi = min(scores), max(scores)
    span = (hi - lo) or 1
    step = width / (len(scores) - 1)
    return " ".join(f"{i * step:.1f},{height - (s - lo) / span * (height - 4) - 2:.1f}"
                    for i, s in enumerate(scores))


MIN_WEEKS_FOR_PREDICTION = 8


def predict(history, days=30):
    """Least squares trend for the sample prediction panel. Phase 5 swaps in scikit-learn."""
    ys = [h["score"] for h in history]
    n = len(ys)
    xs = list(range(n))
    mx, my = sum(xs) / n, sum(ys) / n
    slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / (sum((x - mx) ** 2 for x in xs) or 1)
    weeks_ahead = round(days / 7)
    last = date.fromisoformat(history[-1]["date"])
    points = [{"date": history[-1]["date"], "score": ys[-1]}]
    for k in range(1, weeks_ahead + 1):
        val = max(0, min(100, round(ys[-1] + slope * k, 1)))
        points.append({"date": (last + timedelta(weeks=k)).isoformat(), "score": val})
    return {"points": points, "slope_per_week": round(slope, 2), "in_30_days": points[-1]["score"]}


# ---------- sample approval decisions (shown read-only until the first real scan) ----------

SAMPLE_APPROVALS = {
    1: {
        "approval": {"id": 0, "decision": "conditional", "decided_by": "A. Martin",
                     "decided_at": (TODAY - timedelta(days=40)).isoformat() + " 10:12",
                     "rationale": "Short pilot with fake data only. Remote desktop must be closed before any real data.",
                     "data_class": "test", "environment": "pilot", "access": "read", "users": 5,
                     "purpose": "Payment gateway pilot", "renewal_date": (TODAY + timedelta(days=20)).isoformat(),
                     "score_at_decision": 60, "criticals": []},
        "conditions": [
            {"id": 0, "text": "Close remote desktop (3389) on the exposed host",
             "due_date": (TODAY - timedelta(days=3)).isoformat(), "status": "open",
             "finding": "RDP (3389) open on vpn.northwind-pay.example (203.0.113.20)"},
            {"id": 0, "text": "Patch OpenSSH and nginx to versions without the critical CVEs",
             "due_date": (TODAY + timedelta(days=25)).isoformat(), "status": "open"},
            {"id": 0, "text": "Confirm MFA is enforced for staff logins",
             "due_date": (TODAY - timedelta(days=10)).isoformat(), "status": "met",
             "status_note": "Vendor sent MFA policy on " + (TODAY - timedelta(days=12)).isoformat()},
        ],
        "scope": {"data_class": "personal", "environment": "production", "access": "read", "users": 40,
                  "purpose": "Payment gateway in production"},
        "notes": [{"note": "Vendor says RDP will be behind VPN by end of month.", "author": "A. Martin",
                   "finding": "RDP (3389) open on vpn.northwind-pay.example (203.0.113.20)",
                   "created_at": (TODAY - timedelta(days=5)).isoformat() + " 09:30"}],
    },
}
