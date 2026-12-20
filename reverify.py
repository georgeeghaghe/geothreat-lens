"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

reverify.py: "Re-verify now", re-check the findings of the latest scan just before a report

Only what GeoThreatLens observes itself can be re-checked live, in seconds:
  cert-host   the certificate each problem host presents (one TLS handshake)
  posture     email, website and DNS settings (public DNS + one page request)
  lookalike   whether each look-alike domain still exists (public DNS)

Each finding gets: present (still there), fixed (checked and gone) or
not_checked (could not be checked now). Findings from third-party sources
(Shodan, NVD, SSL Labs, HIBP, Hudson Rock, AbuseIPDB) update on those
sources' own schedule, so they are marked "source" and refreshed by a full re-scan.
"""

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from collectors import certs, lookalike, posture

LIVE_KINDS = ("cert-host", "posture", "lookalike")


def ensure_tables(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS reverify (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        vendor_id INTEGER NOT NULL,
        scan_id INTEGER NOT NULL,
        checked_at TEXT NOT NULL,
        results_json TEXT NOT NULL)""")


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def run(domain, findings):
    """findings: from changes.extract(). Returns {"checked_at", "results": {fp: status}, "details": {fp: text}}."""
    results, details = {}, {}
    live = [f for f in findings if f["kind"] in LIVE_KINDS]
    for f in findings:
        if f["kind"] not in LIVE_KINDS:
            results[f["fp"]] = "source"

    cert_hosts = [f["fp"].split("|", 1)[1] for f in live if f["kind"] == "cert-host"]
    if cert_hosts:
        with ThreadPoolExecutor(max_workers=8) as pool:
            rows = dict(zip(cert_hosts, pool.map(certs.check_host, cert_hosts)))
        for host, row in rows.items():
            fp = f"cert-host|{host}"
            if row["status"] in certs.PROBLEMS:
                results[fp], details[fp] = "present", row["status"]
            elif row["status"] == "valid":
                results[fp], details[fp] = "fixed", "valid"
            else:
                results[fp], details[fp] = "not_checked", row.get("error") or row["status"]

    post = [f for f in live if f["kind"] == "posture"]
    if post:
        res = posture.collect(domain)
        items = {i["id"]: i for i in (res.get("raw") or {}).get("checks") or []}
        for f in post:
            cid = f["fp"].split("|", 1)[1]
            item = items.get(cid)
            if not item or item["status"] not in ("ok", "issue"):
                results[f["fp"]] = "not_checked"
            else:
                results[f["fp"]] = "present" if item["status"] == "issue" else "fixed"
                details[f["fp"]] = item["observed"]

    looks = [f["fp"].split("|", 1)[1] for f in live if f["kind"] == "lookalike"]
    if looks:
        # If DNS cannot even find the vendor's own domain, DNS is not working here:
        # a look-alike that "cannot be found" proves nothing, so nothing is marked fixed.
        dns_ok = bool(lookalike.resolve(domain))
        with ThreadPoolExecutor(max_workers=8) as pool:
            addrs = dict(zip(looks, pool.map(lookalike.resolve, looks)))
        for d in looks:
            fp = f"lookalike|{d}"
            if addrs.get(d):
                results[fp] = "present"
                continue
            mail = lookalike.mx(d)
            if mail:
                results[fp] = "present"
            elif dns_ok and mail is not None:
                results[fp] = "fixed"
            else:
                results[fp], details[fp] = "not_checked", "DNS not available"

    return {"checked_at": _now(), "results": results, "details": details}


def save(conn, vendor_id, scan_id, outcome):
    conn.execute("INSERT INTO reverify(vendor_id, scan_id, checked_at, results_json) VALUES(?, ?, ?, ?)",
                 (vendor_id, scan_id, outcome["checked_at"],
                  json.dumps({"results": outcome["results"], "details": outcome["details"]})))


def latest(conn, vendor_id, scan_id):
    row = conn.execute("SELECT checked_at, results_json FROM reverify WHERE vendor_id = ? AND scan_id = ? "
                       "ORDER BY id DESC LIMIT 1", (vendor_id, scan_id)).fetchone()
    if not row:
        return None
    data = json.loads(row["results_json"])
    return {"checked_at": row["checked_at"], **data}


def apply(cards, outcome):
    """Attach the re-check status to every finding of the fix cards."""
    if not outcome:
        return cards
    for c in cards or []:
        for f in c.get("findings") or []:
            st = outcome["results"].get(f["fp"])
            if st:
                f["reverify"] = {"status": st, "at": outcome["checked_at"], "detail": outcome["details"].get(f["fp"])}
    return cards


def summary(outcome):
    if not outcome:
        return None
    vals = list(outcome["results"].values())
    return {"at": outcome["checked_at"], **{k: vals.count(k) for k in ("present", "fixed", "not_checked", "source")}}
