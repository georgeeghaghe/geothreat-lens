"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

ssllabs.py: Qualys SSL Labs collector (Layer 1, TLS dimension)

Uses SSL Labs API v4. Every call sends the registered email in an
"email" header. A fresh assessment usually takes 1 to 3 minutes, so:
  1. ask for a cached report from the last 24 hours first (instant)
  2. otherwise start one new assessment and poll until READY or ERROR

Run on its own to test:  python -m collectors.ssllabs esaip.org
"""

import sys
import time
from datetime import datetime, timezone

import requests

from collectors.common import normalise_domain, result

API = "https://api.ssllabs.com/api/v4"
TIMEOUT = 30
MAX_WAIT = 6 * 60          # give up after 6 minutes
CACHE_HOURS = 24

# Grade -> risk points (higher means more risk)
GRADE_RISK = {
    "A+": 0, "A": 5, "A-": 15,
    "B": 35, "C": 55, "D": 70, "E": 80, "F": 90,
    "T": 85,   # certificate not trusted
    "M": 85,   # certificate name mismatch
}
GRADE_ORDER = ["A+", "A", "A-", "B", "C", "D", "E", "T", "M", "F"]


class SSLLabsError(Exception):
    pass


# ---------------------------------------------------------------- API calls

def _get(session, path, email, params):
    resp = session.get(f"{API}/{path}", params=params, headers={"email": email}, timeout=TIMEOUT)
    if resp.status_code == 441:
        raise SSLLabsError("Email not registered with SSL Labs. Register it, then set SSLLABS_EMAIL in .env")
    if resp.status_code == 429:
        raise SSLLabsError("SSL Labs rate limit reached. Try again in a few minutes")
    if resp.status_code in (503, 529):
        raise SSLLabsError("SSL Labs is busy or down. Try again in about 15 minutes")
    resp.raise_for_status()
    return resp.json()


def assess(domain, email, session=None, sleep=time.sleep, on_status=None):
    """Return the final SSL Labs host report for this domain."""
    http = session or requests.Session()

    # 1. Cached report, if SSL Labs has a recent one
    report = _get(http, "analyze", email,
                  {"host": domain, "fromCache": "on", "maxAge": CACHE_HOURS, "all": "done"})

    # 2. Otherwise start a new assessment once, then poll
    if report.get("status") not in ("READY", "ERROR", "IN_PROGRESS", "DNS"):
        report = _get(http, "analyze", email, {"host": domain, "startNew": "on", "all": "done"})

    waited = 0
    while report.get("status") not in ("READY", "ERROR"):
        if on_status:
            on_status(report.get("status"))
        if waited >= MAX_WAIT:
            raise SSLLabsError("SSL Labs assessment took longer than 6 minutes")
        delay = 10 if report.get("status") == "IN_PROGRESS" else 5
        sleep(delay)
        waited += delay
        report = _get(http, "analyze", email, {"host": domain, "all": "done"})

    if report.get("status") == "ERROR":
        raise SSLLabsError(f"SSL Labs could not assess {domain}: {report.get('statusMessage', 'unknown error')}")
    return report


# ---------------------------------------------------------------- scoring

# SSL Labs certificate "issues" bit flags
CERT_ISSUES = {
    0: "no chain of trust",
    1: "not yet valid",
    2: "expired",
    3: "hostname mismatch",
    4: "revoked",
    5: "bad common name",
    6: "self-signed",
    7: "blacklisted",
    8: "insecure signature",
    9: "insecure key",
}
EXPIRY_WARNING_DAYS = 30


def _worst_grade(grades):
    known = [g for g in grades if g in GRADE_ORDER]
    return max(known, key=GRADE_ORDER.index) if known else None


def _ms_to_date(ms):
    try:
        return datetime.fromtimestamp(int(ms) / 1000, tz=timezone.utc).date()
    except (TypeError, ValueError, OSError):
        return None


def _first(names):
    return names[0] if isinstance(names, list) and names else None


def _cn(subject):
    """Pull the CN out of 'CN=www.acme.com, O=Acme, C=FR'."""
    for part in (subject or "").split(","):
        part = part.strip()
        if part.upper().startswith("CN="):
            return part[3:]
    return subject or None


def _leaf_cert(report, endpoint):
    """Certificate this endpoint actually served, with its trust result."""
    certs = {c.get("id"): c for c in report.get("certs") or []}
    chains = (endpoint.get("details") or {}).get("certChains") or []
    if not chains:
        return None
    chain = chains[0]
    ids = chain.get("certIds") or []
    leaf = certs.get(ids[0]) if ids else None
    if not leaf:
        return None

    # SSL Labs tests several possible chains against several root stores.
    # A certificate is trusted if any chain validates; alternative chains that
    # fail (for example old cross-signs) do not make it untrusted.
    trusted, trust_errors = False, set()
    for path in chain.get("trustPaths") or []:
        for t in path.get("trust") or []:
            if t.get("isTrusted"):
                trusted = True
            else:
                msg = (t.get("trustErrorMessage") or "").split("[")[0].strip()
                if msg:
                    trust_errors.add(msg)
    if trusted:
        trust_errors = set()

    issues = [label for bit, label in CERT_ISSUES.items() if int(leaf.get("issues") or 0) & (1 << bit)]
    expires = _ms_to_date(leaf.get("notAfter"))
    days_left = (expires - datetime.now(timezone.utc).date()).days if expires else None
    return {
        "subject": _first(leaf.get("commonNames")) or _cn(leaf.get("subject")),
        "issuer": _cn(leaf.get("issuerSubject")),
        "expires": expires.isoformat() if expires else None,
        "days_left": days_left,
        "trusted": trusted and not issues,
        "trust_errors": sorted(trust_errors),
        "issues": issues,
        "key": f"{leaf.get('keyAlg', '')} {leaf.get('keySize', '')}".strip() or None,
        "signature": leaf.get("sigAlg"),
    }


def _protocols(endpoint):
    out = []
    for p in (endpoint.get("details") or {}).get("protocols") or []:
        out.append(f"{p.get('name', '')} {p.get('version', '')}".strip())
    return out


def score_report(report):
    """Turn an SSL Labs report into a 0 to 100 TLS risk score and an evidence summary.

    The score follows the weakest endpoint, because an attacker only needs one
    weak door. The summary keeps per-endpoint evidence (grade, certificate,
    issuer, expiry, trust errors, protocols) so the page and the AI report can
    explain exactly what was found and where.
    """
    endpoints = report.get("endpoints") or []
    ready = [e for e in endpoints if e.get("statusMessage") == "Ready" and e.get("grade")]
    if not ready:
        msgs = sorted({e.get("statusMessage", "") for e in endpoints if e.get("statusMessage")})
        raise SSLLabsError("No endpoint could be graded" + (f" ({'; '.join(msgs)})" if msgs else ""))

    details = []
    old = set()
    expiring = False
    for e in ready:
        ip = e.get("ipAddress") or ""
        protocols = _protocols(e)
        weak = [p for p in protocols if p.startswith("SSL") or p.endswith(("1.0", "1.1"))]
        old.update(weak)
        cert = _leaf_cert(report, e)
        if cert and cert["days_left"] is not None and 0 <= cert["days_left"] <= EXPIRY_WARNING_DAYS:
            expiring = True
        details.append({
            "ip": ip,
            "ip_version": "IPv6" if ":" in ip else "IPv4",
            "server_name": e.get("serverName"),
            "grade": e.get("grade"),
            "grade_ignoring_trust": e.get("gradeTrustIgnored"),
            "protocols": protocols,
            "weak_protocols": weak,
            "certificate": cert,
        })

    grade = _worst_grade([d["grade"] for d in details])
    score = GRADE_RISK.get(grade, 50)
    if old:
        score += 10
    if expiring:
        score += 10

    summary = {
        "grade": grade,
        "best_grade": min((d["grade"] for d in details if d["grade"] in GRADE_ORDER),
                          key=GRADE_ORDER.index, default=None),
        "endpoints": details,
        "old_protocols": sorted(old),
        "certificate_expiring_soon": expiring,
        "has_warnings": any(e.get("hasWarnings") for e in ready),
    }
    return min(100, score), summary


def _why(d):
    """Short reason an endpoint got its grade."""
    cert = d.get("certificate") or {}
    reasons = []
    if d["grade"] == "T" or (cert and not cert.get("trusted")):
        r = "certificate not trusted"
        extra = (cert.get("issues") or []) + (cert.get("trust_errors") or [])
        if extra:
            r += f" ({'; '.join(extra[:2])})"
        reasons.append(r)
    if d["grade"] == "M":
        reasons.append("certificate name does not match the domain")
    if d.get("weak_protocols"):
        reasons.append(f"{', '.join(d['weak_protocols'])} enabled")
    if cert.get("days_left") is not None and cert["days_left"] <= EXPIRY_WARNING_DAYS:
        reasons.append(f"certificate expires in {cert['days_left']} days")
    return "; ".join(reasons)


def describe(summary):
    eps = summary["endpoints"]
    worst = summary["grade"]
    bad = [d for d in eps if d["grade"] == worst]
    n = len(eps)

    if len(bad) == n:
        text = f"Grade {worst} on all {n} endpoint{'s' if n != 1 else ''}" if n > 1 else f"Grade {worst}"
    else:
        where = ", ".join(f"{d['ip_version']} {d['ip']}" for d in bad)
        text = f"Grade {worst} on {len(bad)} of {n} endpoints ({where})"
    why = _why(bad[0])
    if why:
        text += f": {why}"
    if len(bad) < n and summary.get("best_grade"):
        others = sorted({d["ip_version"] for d in eps if d not in bad})
        text += f". {summary['best_grade']} on {', '.join(others)}"
    return text


# ---------------------------------------------------------------- entry point

def collect(domain, email, session=None, sleep=time.sleep, on_status=None):
    """Run the TLS check for one vendor. Never raises: errors are returned."""
    if not email or "@" not in email or email.endswith("example.com"):
        return result("ssllabs", "tls", error="Set SSLLABS_EMAIL in .env to your registered SSL Labs email")
    try:
        domain = normalise_domain(domain)
        report = assess(domain, email, session, sleep, on_status)
        score, summary = score_report(report)
        return result("ssllabs", "tls", score, describe(summary), summary)
    except (ValueError, SSLLabsError) as e:
        return result("ssllabs", "tls", error=str(e))
    except requests.RequestException as e:
        return result("ssllabs", "tls", error=f"SSL Labs request failed: {e}")


if __name__ == "__main__":
    import json
    import os

    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from config import Config

    target = sys.argv[1] if len(sys.argv) > 1 else "esaip.org"
    print(f"Assessing {target} with SSL Labs. This can take 1 to 3 minutes...")
    out = collect(target, Config.SSLLABS_EMAIL, on_status=lambda s: print(f"  status: {s}"))
    print(json.dumps(out, indent=2))
